//! The decisions that refresh a checkpoint pin past its age limit. A fresh finalized root from the
//! anchor is taken only when sources on other hosts confirm it. reth-lite and the light-client
//! data server share these rules; each caller fetches the answers itself.

use crate::{checkpoint::stale_days, json::HeaderAnswer, sync_committee::BeaconBlockHeader};
use alloy_primitives::B256;
use reth_pulsechain_forks::network::PulsechainBeacon;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The oldest anchor root that seeds a store on a re-bootstrap or a refresh, by its wall-clock age.
pub const MAX_ANCHOR_AGE: Duration = Duration::from_secs(60 * 60);

/// What a source off the anchor's host says about the anchor's finalized root.
#[derive(Debug)]
pub enum HeaderVerdict {
    /// The source gives the root's header, marked finalized and canonical.
    Confirms(BeaconBlockHeader),
    /// The source does not confirm yet, and neither confirms nor refuses: it does not answer, or
    /// it has the root's canonical header but not yet finalized (it lags behind the anchor).
    Silent(String),
    /// The source answers, but not as the root. The start is refused.
    Disagrees(String),
}

/// A source's answer for the root's canonical header that it has not finalized yet.
pub const NOT_FINALIZED: &str = "it does not mark the block finalized";

/// Classifies a source's answer for the header of `root`. `fetched` is the answer, or the reason
/// the source gave none, which makes the source silent.
pub fn header_verdict(fetched: Result<HeaderAnswer, String>, root: B256) -> HeaderVerdict {
    match fetched {
        Err(reason) => HeaderVerdict::Silent(reason),
        // The right header, canonical, not finalized yet: the source lags, so it is skipped.
        Ok(answer)
            if !answer.finalized &&
                answer.canonical &&
                answer.root == root &&
                answer.header.hash_tree_root() == root =>
        {
            HeaderVerdict::Silent(NOT_FINALIZED.to_owned())
        }
        Ok(answer) => match header_fault(&answer, root) {
            Some(reason) => HeaderVerdict::Disagrees(reason.to_owned()),
            None => HeaderVerdict::Confirms(answer.header),
        },
    }
}

/// Why `answer` does not confirm `root`: it must be finalized and canonical, and its header must
/// hash to `root`. `None` when it does.
fn header_fault(answer: &HeaderAnswer, root: B256) -> Option<&'static str> {
    if !answer.finalized {
        return Some(NOT_FINALIZED);
    }
    if !answer.canonical {
        return Some("it does not mark the block canonical");
    }
    if answer.root != root || answer.header.hash_tree_root() != root {
        return Some("it gives a different header for the root");
    }
    None
}

/// An anchor root that the anchor and the sources off its host agree on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedRoot {
    /// The anchor's finalized block root.
    pub root: B256,
    /// The root's header, as a confirming source gives it.
    pub header: BeaconBlockHeader,
    /// The indices of the sources that confirmed the root, in the order of the beacon URLs.
    pub confirming: Vec<usize>,
}

/// Why the sources off the anchor's host did not confirm a root. A disagreement is definitive: the
/// root is refused for good, while the anchor gives it. A source that is silent or lags is not:
/// it may answer on the next pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmFailure {
    /// A source answers with something other than the root: the root is refused.
    Disagrees(String),
    /// No source confirmed, and none disagrees: silent or lagging sources, or none off the host.
    Unconfirmed(String),
}

impl ConfirmFailure {
    /// The reason, for the log and the refusal.
    pub fn into_reason(self) -> String {
        match self {
            Self::Disagrees(reason) | Self::Unconfirmed(reason) => reason,
        }
    }
}

/// Decides what the sources off the anchor's host say about `root`. A source that answers with
/// anything but the root's header disagrees. A silent source, or one that lags, is skipped. At
/// least one source must confirm. `same_host` names the sources on the anchor's host, which are
/// not independent, for the reason.
pub fn decide_confirmation(
    root: B256,
    verdicts: Vec<(usize, String, HeaderVerdict)>,
    same_host: Vec<String>,
) -> Result<ConfirmedRoot, ConfirmFailure> {
    let (mut confirmed, mut silent, mut disagrees) = (Vec::new(), Vec::new(), Vec::new());
    for (idx, host, verdict) in verdicts {
        match verdict {
            HeaderVerdict::Confirms(header) => confirmed.push((idx, header)),
            HeaderVerdict::Silent(reason) => silent.push(format!("{host}: {reason}")),
            HeaderVerdict::Disagrees(reason) => disagrees.push(format!("{host}: {reason}")),
        }
    }
    if !disagrees.is_empty() {
        return Err(ConfirmFailure::Disagrees(format!(
            "a source off the anchor's host disagrees about the root {root:#x} ({})",
            disagrees.join("; ")
        )));
    }
    let Some(&(_, header)) = confirmed.first() else {
        silent.extend(
            same_host
                .into_iter()
                .map(|host| format!("{host}: on the anchor's host, so not independent")),
        );
        let sources = if silent.is_empty() { "no source".to_owned() } else { silent.join("; ") };
        return Err(ConfirmFailure::Unconfirmed(format!(
            "no source off the anchor's host confirmed the root {root:#x} ({sources})"
        )));
    };
    Ok(ConfirmedRoot { root, header, confirming: confirmed.iter().map(|&(idx, _)| idx).collect() })
}

/// Whether a fresh root at `slot` may start or replace a store. It must be newer than
/// `floor_slot`, inside the chain's age limit, and under `max_anchor_age` old: a store seeds only
/// from a bootstrap block that recent, so an older root would be replaced at once. A start passes
/// [`MAX_ANCHOR_AGE`]; a re-bootstrap passes the follower's configured anchor age.
pub fn check_fresh_root(
    slot: u64,
    floor_slot: u64,
    pins: &PulsechainBeacon,
    now: SystemTime,
    max_anchor_age: Duration,
) -> Result<(), String> {
    if slot <= floor_slot {
        return Err(format!(
            "the anchor's finalized root is at slot {slot}, not newer than the pin's slot {floor_slot}"
        ));
    }
    if let Some(days) = stale_days(slot, pins, now) {
        return Err(format!(
            "the anchor's finalized root is at slot {slot}, {days} days old, more than the limit"
        ));
    }
    let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let slot_secs = pins.genesis_time.saturating_add(slot.saturating_mul(pins.seconds_per_slot));
    let age_secs = now_secs.saturating_sub(slot_secs);
    let max_secs = max_anchor_age.as_secs();
    if age_secs > max_secs {
        return Err(format!(
            "the anchor's finalized root is at slot {slot}, {} minutes old: it must be under {} \
             minutes old to seed a store",
            age_secs / 60,
            max_secs / 60
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reth_pulsechain_forks::network::pulsechain_network;

    /// The chain of the 369 pin.
    fn pins() -> PulsechainBeacon {
        pulsechain_network(369).unwrap().beacon
    }

    /// The wall-clock time of `slot`, plus `after`.
    fn at(slot: u64, after: Duration) -> SystemTime {
        let genesis = pins().genesis_time;
        UNIX_EPOCH + Duration::from_secs(genesis + slot * pins().seconds_per_slot) + after
    }

    const HOUR: Duration = Duration::from_secs(60 * 60);
    const SLOT: u64 = 1_000_000;

    #[test]
    fn a_newer_root_under_an_hour_old_is_fresh() {
        let now = at(SLOT, Duration::from_secs(60));
        assert_eq!(check_fresh_root(SLOT, SLOT - 1, &pins(), now, HOUR), Ok(()));
    }

    #[test]
    fn a_root_not_newer_than_the_pin_is_refused() {
        let now = at(SLOT, Duration::from_secs(60));
        let err = check_fresh_root(SLOT, SLOT, &pins(), now, HOUR).unwrap_err();
        assert!(err.contains("not newer than the pin's slot 1000000"), "{err}");
    }

    #[test]
    fn a_root_older_than_the_wall_clock_limit_is_refused() {
        let now = at(SLOT, Duration::from_secs(2 * 60 * 60));
        let err = check_fresh_root(SLOT, SLOT - 1, &pins(), now, HOUR).unwrap_err();
        assert!(err.contains("must be under 60 minutes old to seed a store"), "{err}");
    }

    #[test]
    fn a_root_past_the_checkpoint_age_limit_is_refused() {
        let now = at(SLOT, Duration::from_secs(31 * 24 * 60 * 60));
        let err = check_fresh_root(SLOT, SLOT - 1, &pins(), now, HOUR).unwrap_err();
        assert!(err.contains("days old, more than the limit"), "{err}");
    }
}
