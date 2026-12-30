//! The beacon API's light-client endpoints, and the checks `--head.verify=sync-committee` runs at
//! start.
//!
//! Each answer is bounded and read by [`reth_pulsechain_light_client::json`] into the
//! [`crate::sync_committee`] types. Nothing here checks a signature or a branch:
//! [`LightClientStore`] does that. The start checks compare
//! every source and the anchor with the pinned chain values, and fail closed when no source serves
//! the light-client data the store needs.
//!
//! The first bootstrap starts from a [`Checkpoint`]: the chain's pin in the network table, whose
//! bootstrap ships in the binary, or `--checkpoint`, whose bootstrap a source must serve. Only a
//! chain with neither bootstraps at the anchor's finalized root.

use crate::{
    beacon::{
        BeaconClient, SourceError, BLOCK_TIMEOUT, MAX_ANCHOR_AGE, MAX_SMALL_BODY, SMALL_TIMEOUT,
    },
    sync_committee::{
        BeaconBlockHeader, LightClientBootstrap, LightClientStore, LightClientUpdate, Preset,
    },
};
use alloy_primitives::B256;
use reth_pulsechain_forks::network::{
    BeaconCheckpoint, PulsechainBeacon, ETHEREUM_NETWORKS, PULSECHAIN_NETWORKS,
};
pub(crate) use reth_pulsechain_light_client::json::UpdateKind;
pub use reth_pulsechain_light_client::{
    checkpoint::{max_checkpoint_age, Checkpoint, MAX_CHECKPOINT_AGE},
    json::{Genesis, ScheduledFork},
};
use reth_pulsechain_light_client::{
    checkpoint::{shipped_bootstrap, stale_days, REFRESH_HINT},
    json::{self, JsonError},
};
use serde::Deserialize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `/eth/v1/beacon/genesis`.
pub const GENESIS_PATH: &str = "/eth/v1/beacon/genesis";
/// `/eth/v1/config/fork_schedule`.
pub const FORK_SCHEDULE_PATH: &str = "/eth/v1/config/fork_schedule";
/// `/eth/v1/beacon/light_client/bootstrap`, followed by `/{block_root}`.
pub const BOOTSTRAP_PATH: &str = "/eth/v1/beacon/light_client/bootstrap";
/// `/eth/v1/beacon/headers`, followed by `/{block_id}`.
pub const HEADERS_PATH: &str = "/eth/v1/beacon/headers";
/// `/eth/v1/beacon/light_client/updates`, with `start_period` and `count`.
pub const UPDATES_PATH: &str = "/eth/v1/beacon/light_client/updates";
/// `/eth/v1/beacon/light_client/optimistic_update`.
pub const OPTIMISTIC_UPDATE_PATH: &str = "/eth/v1/beacon/light_client/optimistic_update";
/// `/eth/v1/beacon/light_client/finality_update`.
pub const FINALITY_UPDATE_PATH: &str = "/eth/v1/beacon/light_client/finality_update";

/// The largest bootstrap, and the largest share of an `updates` answer per update. Each holds a
/// committee of 512 keys, about 52 KB of JSON hex; the headers and branches add under 8 KB.
pub const MAX_LIGHT_CLIENT_BODY: usize = 256 << 10;
/// The most updates one `updates` request asks for. A store or a checkpoint at the age limit is
/// about 32 periods behind: two or three requests.
pub const MAX_UPDATES: usize = 16;

/// How a source or the anchor differs from the pinned chain values, or why it did not answer.
pub type PinError = json::PinError<SourceError>;

/// Refuses `checkpoint` when the block at `slot` is older than [`max_checkpoint_age`] at `now`.
fn check_age(
    checkpoint: Checkpoint,
    slot: u64,
    pins: &PulsechainBeacon,
    now: SystemTime,
) -> Result<(), SyncCommitteeStartError> {
    match stale_days(slot, pins, now) {
        None => Ok(()),
        Some(age_days) => Err(SyncCommitteeStartError::StaleCheckpoint {
            checkpoint,
            slot,
            age_days,
            max_days: max_checkpoint_age(pins).as_secs() / 86_400,
        }),
    }
}

/// What the first store of a start comes from.
#[derive(Debug, Clone)]
pub enum StartFrom {
    /// The store file of an earlier run.
    Saved(Box<LightClientStore>),
    /// A bootstrap at a trusted root.
    Checkpoint(Checkpoint),
    /// A bootstrap at the anchor's finalized root, for a chain with no pin and no
    /// `--checkpoint`. The anchor alone then decides the first committee.
    Anchor,
    /// The chain's pin, which is older than the limit: `age_days` is its age. The first store
    /// starts from the anchor's finalized root only when a second source confirms it (see
    /// [`refresh_stale_pin`]). Without that confirmation the start is refused.
    RefreshPin {
        /// The pin.
        pin: BeaconCheckpoint,
        /// The pin's age in days, rounded up.
        age_days: u64,
    },
}

impl From<JsonError> for SourceError {
    fn from(error: JsonError) -> Self {
        match error {
            JsonError::Malformed => Self::Body,
            JsonError::UnsupportedFork => Self::UnsupportedFork,
        }
    }
}

/// Why `--head.verify=sync-committee` does not start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncCommitteeStartError {
    /// The finalized anchor differs from the pinned chain values, or did not answer.
    #[error("the finalized anchor {host} does not match the pinned chain values: {error}")]
    AnchorPins {
        /// The anchor's host label.
        host: String,
        /// How it differs.
        error: PinError,
    },
    /// The anchor did not give its finalized block root.
    #[error("the finalized anchor {host} did not answer {endpoint}: {error}")]
    AnchorRoot {
        /// The anchor's host label.
        host: String,
        /// The endpoint.
        endpoint: &'static str,
        /// What went wrong.
        error: SourceError,
    },
    /// Every beacon source differs from the pinned chain values.
    #[error("no beacon source matches the pinned chain values: {sources}")]
    NoSource {
        /// Each source's host label and how it differs.
        sources: String,
    },
    /// The checkpoint's block is older than [`max_checkpoint_age`].
    #[error("{}", stale_checkpoint(.checkpoint, *.slot, *.age_days, *.max_days))]
    StaleCheckpoint {
        /// The checkpoint.
        checkpoint: Checkpoint,
        /// Its block's slot.
        slot: u64,
        /// Its block's age in days, rounded up.
        age_days: u64,
        /// The chain's limit in days: [`max_checkpoint_age`].
        max_days: u64,
    },
    /// The chain's pin is older than [`max_checkpoint_age`], and no fresh finalized root from the
    /// anchor is confirmed by a second source. `reason` says why.
    #[error("{}", pin_refresh_refused(.pin, *.age_days, *.max_days, .reason))]
    PinRefreshRefused {
        /// The pin.
        pin: BeaconCheckpoint,
        /// The pin's age in days, rounded up.
        age_days: u64,
        /// The chain's limit in days.
        max_days: u64,
        /// Why no fresh root was confirmed.
        reason: String,
    },
    /// No source served a usable bootstrap at a [`Checkpoint`] root.
    #[error("{}", checkpoint_not_served(.checkpoint, .sources))]
    CheckpointNotServed {
        /// The checkpoint.
        checkpoint: Checkpoint,
        /// Each source's host label and what went wrong.
        sources: String,
    },
    /// No source served usable light-client data at this endpoint.
    #[error(
        "no beacon source served a usable {endpoint}: {sources}. Enable --light-client-server on \
         a lighthouse-pulse source (with light_client/updates support), or use \
         --head.verify=quorum"
    )]
    NotServed {
        /// The endpoint.
        endpoint: &'static str,
        /// Each source's host label and what went wrong.
        sources: String,
    },
}

/// The text of [`SyncCommitteeStartError::StaleCheckpoint`].
fn stale_checkpoint(checkpoint: &Checkpoint, slot: u64, age_days: u64, max: u64) -> String {
    match checkpoint {
        Checkpoint::Pinned(pin) => format!(
            "the checkpoint pinned for this chain (slot {slot}, taken {}) is {age_days} days old, \
             more than the {max}-day limit: use a newer reth-lite release, or give \
             --checkpoint=<root> with a recent finalized block root you trust ({REFRESH_HINT})",
            pin.taken
        ),
        Checkpoint::Flag(root) => format!(
            "--checkpoint={root:#x} is a block at slot {slot}, {age_days} days old, more than the \
             {max}-day limit: give a recent finalized block root you trust ({REFRESH_HINT})"
        ),
    }
}

/// The text of [`SyncCommitteeStartError::PinRefreshRefused`].
fn pin_refresh_refused(pin: &BeaconCheckpoint, age_days: u64, max: u64, reason: &str) -> String {
    format!(
        "{} No fresh finalized root was confirmed: {reason}.",
        stale_checkpoint(&Checkpoint::Pinned(*pin), pin.slot, age_days, max)
    )
}

/// The text of [`SyncCommitteeStartError::CheckpointNotServed`].
fn checkpoint_not_served(checkpoint: &Checkpoint, sources: &str) -> String {
    let at = match checkpoint {
        Checkpoint::Pinned(pin) => format!(
            "the checkpoint pinned for this chain ({:#x}, slot {}, taken {})",
            pin.root, pin.slot, pin.taken
        ),
        Checkpoint::Flag(root) => format!("--checkpoint={root:#x}"),
    };
    format!(
        "no beacon source served a usable {BOOTSTRAP_PATH} at {at}: {sources}. lighthouse-pulse \
         builds a bootstrap from the block's state and prunes that state about one epoch after \
         the block is finalized, so a source may hold no bootstrap for a root this old: give \
         --checkpoint=<root> with the source's current finalized root ({REFRESH_HINT})"
    )
}

/// Where the store of a start came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreOrigin {
    /// A bootstrap at the anchor's finalized block root. The store is only as good as that root:
    /// the follower's seed checks cover the execution block under it, not the committee.
    Bootstrap {
        /// The anchor's finalized block root.
        anchor_root: B256,
    },
    /// A bootstrap at a trusted [`Checkpoint`]. Like a saved store, it seeds from its own
    /// verified finality, not from the anchor.
    Checkpoint {
        /// The checkpoint's block root.
        root: B256,
    },
    /// The store file of an earlier run. Its finalized header was verified then, so the anchor
    /// is not trusted again.
    Saved,
}

/// A stale pin replaced by the anchor's finalized root, which a second source confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRefresh {
    /// The fresh finalized block root the store starts from.
    pub root: B256,
    /// Its slot.
    pub slot: u64,
    /// The host labels of the sources that confirmed it, in the order of the beacon URLs.
    pub confirmed_by: Vec<String>,
}

/// What the start checks of `--head.verify=sync-committee` hand to the follower.
#[derive(Debug, Clone)]
pub struct SyncCommitteeStart {
    /// The indices of the sources that match the pinned chain values or did not answer them, in
    /// the given order.
    pub sources: Vec<usize>,
    /// The indices of the sources that did not answer the pinned chain values. The follower
    /// checks them again before it uses them.
    pub unchecked: Vec<usize>,
    /// Where `store` came from.
    pub origin: StoreOrigin,
    /// The store the follower verifies updates with.
    pub store: LightClientStore,
    /// Set when the start replaced a stale pin with a fresh finalized root, see
    /// [`CheckpointRefresh`].
    pub refresh: Option<CheckpointRefresh>,
}

impl SyncCommitteeStart {
    /// The positions in `sources` of the unchecked sources: their indices among the follower's
    /// beacon URLs, which are the URLs of `sources`.
    pub fn unchecked_positions(&self) -> Vec<usize> {
        self.sources
            .iter()
            .enumerate()
            .filter(|(_, idx)| self.unchecked.contains(idx))
            .map(|(pos, _)| pos)
            .collect()
    }
}

impl BeaconClient {
    /// The source's genesis values (`/eth/v1/beacon/genesis`).
    pub async fn genesis(&self) -> Result<Genesis, SourceError> {
        let body = self.small_body(GENESIS_PATH, None).await?;
        Ok(json::parse_genesis(&body)?)
    }

    /// The source's fork schedule (`/eth/v1/config/fork_schedule`).
    pub async fn fork_schedule(&self) -> Result<Vec<ScheduledFork>, SourceError> {
        let body = self.small_body(FORK_SCHEDULE_PATH, None).await?;
        Ok(json::parse_fork_schedule(&body)?)
    }

    /// The root of block `id` (`/eth/v1/beacon/blocks/{id}/root`), unless the source has not
    /// validated its payload. For `finalized`, a source that marks the block not finalized is
    /// refused.
    pub async fn block_root(&self, id: &str) -> Result<B256, SourceError> {
        let body = self.small_body(&format!("/eth/v1/beacon/blocks/{id}/root"), None).await?;
        let answer: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| SourceError::Body)?;
        match crate::beacon::optimistic(&answer) {
            Some(false) => {}
            Some(true) => return Err(SourceError::Optimistic),
            None => return Err(SourceError::Body),
        }
        match crate::beacon::flag(&answer, "finalized", true) {
            Some(false) if id == "finalized" => return Err(SourceError::NotFinalized),
            Some(_) => {}
            None => return Err(SourceError::Body),
        }
        let answer: RootAnswer = serde_json::from_value(answer).map_err(|_| SourceError::Body)?;
        Ok(answer.data.root)
    }

    /// The header of block `root` (`/eth/v1/beacon/headers/{root}`), unless the source has not
    /// validated its payload. Whether the header is finalized and canonical is for the caller.
    pub async fn block_header(&self, root: B256) -> Result<json::HeaderAnswer, SourceError> {
        let body = self.small_body(&format!("{HEADERS_PATH}/{root:#x}"), None).await?;
        let answer: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| SourceError::Body)?;
        match crate::beacon::optimistic(&answer) {
            Some(false) => {}
            Some(true) => return Err(SourceError::Optimistic),
            None => return Err(SourceError::Body),
        }
        Ok(json::parse_header_answer(&body)?)
    }

    /// The bootstrap at block `root`, for a committee of `preset`'s size.
    pub async fn light_client_bootstrap(
        &self,
        root: B256,
        preset: Preset,
    ) -> Result<LightClientBootstrap, SourceError> {
        let path = format!("{BOOTSTRAP_PATH}/{root:#x}");
        let body =
            self.get_body(&path, None, MAX_LIGHT_CLIENT_BODY, SMALL_TIMEOUT, BLOCK_TIMEOUT).await?;
        parse_bootstrap(&body, preset)
    }

    /// At most `count` updates from period `start_period` on, `count` capped at [`MAX_UPDATES`].
    /// An answer with more updates than asked for is refused.
    pub async fn light_client_updates(
        &self,
        start_period: u64,
        count: usize,
        preset: Preset,
    ) -> Result<Vec<LightClientUpdate>, SourceError> {
        let count = count.clamp(1, MAX_UPDATES);
        let query = format!("start_period={start_period}&count={count}");
        let limit = count * MAX_LIGHT_CLIENT_BODY;
        let body =
            self.get_body(UPDATES_PATH, Some(&query), limit, SMALL_TIMEOUT, BLOCK_TIMEOUT).await?;
        parse_updates(&body, preset, count)
    }

    /// The latest optimistic update, as an update with no finality and no next committee.
    pub async fn light_client_optimistic_update(
        &self,
        preset: Preset,
    ) -> Result<LightClientUpdate, SourceError> {
        let body = self.small_body(OPTIMISTIC_UPDATE_PATH, None).await?;
        parse_update(&body, preset, UpdateKind::Optimistic)
    }

    /// The latest finality update, as an update with no next committee.
    pub async fn light_client_finality_update(
        &self,
        preset: Preset,
    ) -> Result<LightClientUpdate, SourceError> {
        let body = self.small_body(FINALITY_UPDATE_PATH, None).await?;
        parse_update(&body, preset, UpdateKind::Finality)
    }

    /// The body of a small answer: at most [`MAX_SMALL_BODY`] within [`SMALL_TIMEOUT`].
    async fn small_body(&self, path: &str, query: Option<&str>) -> Result<Vec<u8>, SourceError> {
        self.get_body(path, query, MAX_SMALL_BODY, SMALL_TIMEOUT, SMALL_TIMEOUT).await
    }
}

/// Checks a source's genesis and fork schedule against `pins`, as [`json::check_pins`] does.
pub fn check_pins(
    genesis: &Genesis,
    schedule: &[ScheduledFork],
    pins: &PulsechainBeacon,
) -> Result<(), PinError> {
    json::check_pins(genesis, schedule, pins)
}

/// Reads a source's genesis and fork schedule and checks them against `pins`.
pub(crate) async fn source_pins(
    client: &BeaconClient,
    pins: &PulsechainBeacon,
) -> Result<(), PinError> {
    let unreadable = |endpoint| move |error| PinError::Unreadable { endpoint, error };
    let genesis = client.genesis().await.map_err(unreadable(GENESIS_PATH))?;
    let schedule = client.fork_schedule().await.map_err(unreadable(FORK_SCHEDULE_PATH))?;
    check_pins(&genesis, &schedule, pins)
}

/// Reads a source's genesis and checks it against `pins`. It does not check the fork schedule:
/// with `--head.verify=quorum` no signature depends on it.
pub(crate) async fn source_genesis(
    client: &BeaconClient,
    pins: &PulsechainBeacon,
) -> Result<(), PinError> {
    let genesis = client
        .genesis()
        .await
        .map_err(|error| PinError::Unreadable { endpoint: GENESIS_PATH, error })?;
    json::check_genesis(&genesis, pins)
}

/// Beacon sources on another chain, each as its host label and how its genesis differs.
#[derive(Debug, thiserror::Error)]
#[error("beacon sources are not on the configured chain: {0}")]
pub struct WrongChain(String);

/// The start check of `--head.verify=quorum`: no source may serve another chain's genesis.
///
/// Returns the positions of the sources whose genesis could not be read. They stay in use and are
/// checked again: one timeout must not stop the node, and a provider may not serve the endpoint.
pub async fn check_quorum_start(
    clients: &[BeaconClient],
    pins: &PulsechainBeacon,
) -> Result<Vec<usize>, WrongChain> {
    let checks =
        futures::future::join_all(clients.iter().map(|client| source_genesis(client, pins))).await;
    let (mut unread, mut wrong) = (Vec::new(), Vec::new());
    for (idx, (client, checked)) in clients.iter().zip(checks).enumerate() {
        match checked {
            Ok(()) => {}
            Err(error @ PinError::Unreadable { .. }) => {
                tracing::warn!(
                    source = client.host(),
                    %error,
                    "could not check which chain the beacon source is on; it is used, and \
                     checked again in the background"
                );
                unread.push(idx);
            }
            Err(error) => wrong.push(format!("{}: {error}", client.host())),
        }
    }
    if wrong.is_empty() {
        Ok(unread)
    } else {
        Err(WrongChain(wrong.join("; ")))
    }
}

/// The start checks of `--head.verify=sync-committee`. Fails closed.
///
/// Each source must match `pins`. A source that differs is dropped, and the log names its host
/// label. A source that does not answer is kept as unchecked: one timeout must not drop an honest
/// source for good. At least one source must match.
///
/// The first store comes from `from`. A saved store (from [`crate::sync_committee_file`]) is used
/// as it is. A [`Checkpoint`] must be at most [`max_checkpoint_age`] old at `now`, and one source
/// must serve a bootstrap at its root that [`LightClientStore::bootstrap`] accepts. In both cases
/// the anchor is not asked anything. With [`StartFrom::Anchor`] the anchor must match the pins
/// too, and the bootstrap is at its finalized root. One source must then serve `updates` for the
/// store's period. When a saved or checkpoint store is behind the wall clock's period, the answer
/// must hold an update signed in the store's period. Otherwise the error names the endpoint and
/// each source's host label.
pub async fn check_sync_committee_start(
    clients: &[BeaconClient],
    anchor: &BeaconClient,
    pins: PulsechainBeacon,
    preset: Preset,
    from: StartFrom,
    now: SystemTime,
) -> Result<SyncCommitteeStart, SyncCommitteeStartError> {
    let from = match from {
        StartFrom::Checkpoint(Checkpoint::Pinned(pin)) => match stale_days(pin.slot, &pins, now) {
            Some(age_days) => StartFrom::RefreshPin { pin, age_days },
            None => StartFrom::Checkpoint(Checkpoint::Pinned(pin)),
        },
        from => from,
    };
    let anchor_pins = async {
        match &from {
            StartFrom::Anchor => source_pins(anchor, &pins).await,
            // The anchor gives only the root, so a refresh checks its genesis alone. Each
            // confirming source still checks its fork schedule.
            StartFrom::RefreshPin { .. } => source_genesis(anchor, &pins).await,
            StartFrom::Saved(_) | StartFrom::Checkpoint(_) => Ok(()),
        }
    };
    let (anchor_pins, source_pins) = futures::join!(
        anchor_pins,
        futures::future::join_all(clients.iter().map(|c| source_pins(c, &pins)))
    );
    if let Err(error) = anchor_pins {
        return Err(match from {
            StartFrom::RefreshPin { pin, age_days } => pin_refused(
                pin,
                age_days,
                &pins,
                format!(
                    "the anchor {} does not match the pinned chain values: {error}",
                    anchor.host()
                ),
            ),
            _ => SyncCommitteeStartError::AnchorPins { host: anchor.host().to_owned(), error },
        });
    }
    let (mut sources, mut matched, mut unchecked) = (Vec::new(), Vec::new(), Vec::new());
    let mut dropped = Vec::new();
    for (idx, (client, checked)) in clients.iter().zip(source_pins).enumerate() {
        match checked {
            Ok(()) => {
                sources.push(idx);
                matched.push(idx);
            }
            Err(error @ PinError::Unreadable { .. }) => {
                tracing::warn!(
                    source = client.host(),
                    %error,
                    "the beacon source did not answer the pinned chain values; it is kept and \
                     checked again before it is used"
                );
                sources.push(idx);
                unchecked.push(idx);
                dropped.push(format!("{}: {error}", client.host()));
            }
            Err(error) => {
                tracing::error!(
                    source = client.host(),
                    %error,
                    "the beacon source does not match the pinned chain values; it is dropped"
                );
                dropped.push(format!("{}: {error}", client.host()));
            }
        }
    }
    if matched.is_empty() {
        let sources = dropped.join("; ");
        return Err(match from {
            StartFrom::RefreshPin { pin, age_days } => pin_refused(
                pin,
                age_days,
                &pins,
                format!("no beacon source matches the pinned chain values: {sources}"),
            ),
            _ => SyncCommitteeStartError::NoSource { sources },
        });
    }

    let (origin, store, refresh) = match from {
        StartFrom::Saved(store) => (StoreOrigin::Saved, *store, None),
        StartFrom::RefreshPin { pin, age_days } => {
            let (origin, store, refresh) =
                refresh_stale_pin(clients, &matched, anchor, pin, age_days, pins, preset, now)
                    .await?;
            (origin, store, Some(refresh))
        }
        StartFrom::Checkpoint(checkpoint) => {
            let root = checkpoint.root();
            let shipped = shipped_bootstrap(root, preset).map(|bootstrap| {
                LightClientStore::bootstrap(preset, pins, root, &bootstrap).inspect_err(|error| {
                    tracing::error!(%root, %error, "the shipped light-client bootstrap is refused")
                })
            });
            let store = match shipped {
                Some(Ok(store)) => store,
                Some(Err(_)) | None => bootstrap_at_root(clients, &matched, root, pins, preset)
                    .await
                    .map_err(|sources| SyncCommitteeStartError::CheckpointNotServed {
                        checkpoint,
                        sources,
                    })?,
            };
            // The header hashes to the root, so its slot is the checkpoint's real one.
            check_age(checkpoint, store.finalized_header().beacon.slot, &pins, now)?;
            (StoreOrigin::Checkpoint { root }, store, None)
        }
        StartFrom::Anchor => {
            tracing::warn!(
                anchor = anchor.host(),
                "no checkpoint is pinned for this chain and no --checkpoint is given: the first \
                 sync committee trusts the anchor's finalized root"
            );
            let (origin, store) =
                bootstrap_at_anchor(clients, &matched, anchor, pins, preset).await?;
            (origin, store, None)
        }
    };

    let period = store.period();
    // A saved or checkpoint store behind the wall clock learns its next committee only from an
    // update of its own period. lighthouse-pulse skips a period it holds no update for, so `[]`
    // or a later period first means the store could never leave its period. An anchor bootstrap
    // is at the current finality, and is bootstrapped again when it cannot seed.
    let now_slot = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_sub(pins.genesis_time) /
        pins.seconds_per_slot;
    let needs_period = !matches!(origin, StoreOrigin::Bootstrap { .. }) &&
        period < preset.period_at_slot(now_slot);
    let mut failures = Vec::new();
    let mut served = false;
    for &idx in &matched {
        let client = &clients[idx];
        match client.light_client_updates(period, 1, preset).await {
            Ok(updates)
                if needs_period &&
                    updates
                        .first()
                        .is_none_or(|u| preset.period_at_slot(u.signature_slot) != period) =>
            {
                tracing::warn!(
                    source = client.host(),
                    period,
                    "no light-client update for the period"
                );
                failures.push(format!("{}: no update for period {period}", client.host()));
            }
            Ok(_) => {
                served = true;
                break;
            }
            Err(error) => {
                tracing::warn!(source = client.host(), %error, period, "no light-client updates");
                failures.push(format!("{}: {error}", client.host()));
            }
        }
    }
    if !served {
        return Err(SyncCommitteeStartError::NotServed {
            endpoint: UPDATES_PATH,
            sources: failures.join("; "),
        });
    }
    tracing::info!(
        sources = sources.len(),
        unchecked = unchecked.len(),
        period,
        slot = store.finalized_header().beacon.slot,
        origin = ?origin,
        "sync-committee start checks passed"
    );
    Ok(SyncCommitteeStart { sources, unchecked, origin, store, refresh })
}

/// Why a stale pin is refused, with `reason` why no fresh root was confirmed.
fn pin_refused(
    pin: BeaconCheckpoint,
    age_days: u64,
    pins: &PulsechainBeacon,
    reason: String,
) -> SyncCommitteeStartError {
    SyncCommitteeStartError::PinRefreshRefused {
        pin,
        age_days,
        max_days: max_checkpoint_age(pins).as_secs() / 86_400,
        reason,
    }
}

/// What a source off the anchor's host says about the anchor's finalized root.
#[derive(Debug)]
enum HeaderVerdict {
    /// The source gives the root's header, marked finalized and canonical.
    Confirms(BeaconBlockHeader),
    /// The source does not confirm yet, and neither confirms nor refuses: it does not answer, or
    /// it has the root's canonical header but not yet finalized (it lags behind the anchor).
    Silent(String),
    /// The source answers, but not as the root. The start is refused.
    Disagrees(String),
}

/// A source's answer for the root's canonical header that it has not finalized yet.
const NOT_FINALIZED: &str = "it does not mark the block finalized";

/// Asks `client` for the header of `root` and says what the answer means for the start.
async fn header_verdict(client: &BeaconClient, root: B256) -> HeaderVerdict {
    match client.block_header(root).await {
        Err(error) => {
            HeaderVerdict::Silent(format!("did not answer {HEADERS_PATH}/{root:#x}: {error}"))
        }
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
fn header_fault(answer: &json::HeaderAnswer, root: B256) -> Option<&'static str> {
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
pub(crate) struct ConfirmedRoot {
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
pub(crate) enum ConfirmFailure {
    /// A source answers with something other than the root: the root is refused.
    Disagrees(String),
    /// No source confirmed, and none disagrees: silent or lagging sources, or none off the host.
    Unconfirmed(String),
}

impl ConfirmFailure {
    /// The reason, for the log and the refusal.
    pub(crate) fn into_reason(self) -> String {
        match self {
            Self::Disagrees(reason) | Self::Unconfirmed(reason) => reason,
        }
    }
}

/// Decides what the sources off the anchor's host say about `root`. A source that answers with
/// anything but the root's header disagrees. A silent source, or one that lags, is skipped. At
/// least one source must confirm. `same_host` names the sources on the anchor's host, which are
/// not independent, for the reason.
fn decide_confirmation(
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

/// Asks each of `matched` that is off the anchor's host for the header of `root`, and decides
/// with [`decide_confirmation`].
async fn confirm_root(
    clients: &[BeaconClient],
    matched: &[usize],
    anchor: &BeaconClient,
    root: B256,
) -> Result<ConfirmedRoot, ConfirmFailure> {
    let (independent, same_host): (Vec<usize>, Vec<usize>) =
        matched.iter().copied().partition(|&idx| !clients[idx].same_host(anchor));
    let verdicts = futures::future::join_all(independent.iter().map(|&idx| {
        let client = &clients[idx];
        async move { (idx, client.host().to_owned(), header_verdict(client, root).await) }
    }))
    .await;
    let same_host = same_host.iter().map(|&idx| clients[idx].host().to_owned()).collect();
    decide_confirmation(root, verdicts, same_host)
}

/// Takes the anchor's finalized root, and confirms it with [`confirm_root`]. An anchor that gives
/// no root is a transient failure, so it is returned as [`ConfirmFailure::Unconfirmed`].
pub(crate) async fn confirm_anchor_root(
    clients: &[BeaconClient],
    matched: &[usize],
    anchor: &BeaconClient,
) -> Result<ConfirmedRoot, ConfirmFailure> {
    let root = anchor.block_root("finalized").await.map_err(|error| {
        ConfirmFailure::Unconfirmed(format!(
            "the anchor {} gave no finalized root: {error}",
            anchor.host()
        ))
    })?;
    confirm_root(clients, matched, anchor, root).await
}

/// Whether the chain of `pins` has a built-in checkpoint pin (369 and Ethereum mainnet today). The
/// chain is named by its genesis validators root, as [`max_checkpoint_age`] names it. On such a
/// chain the anchor alone never chooses a new bootstrap root. A chain without one (943, Sepolia)
/// keeps the anchor's root alone.
pub fn chain_has_pin(pins: &PulsechainBeacon) -> bool {
    let networks = PULSECHAIN_NETWORKS
        .iter()
        .map(|n| (n.beacon, n.checkpoint))
        .chain(ETHEREUM_NETWORKS.iter().map(|n| (n.beacon, n.checkpoint)));
    networks.into_iter().any(|(beacon, checkpoint)| {
        checkpoint.is_some() && beacon.genesis_validators_root == pins.genesis_validators_root
    })
}

/// Whether a fresh root at `slot` may start or replace a store. It must be newer than
/// `floor_slot`, inside the chain's age limit, and under `max_anchor_age` old: a store seeds only
/// from a bootstrap block that recent, so an older root would be replaced at once. A start passes
/// [`MAX_ANCHOR_AGE`]; a re-bootstrap passes the follower's configured anchor age.
pub(crate) fn check_fresh_root(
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

/// Replaces a stale pin with the anchor's finalized root, when sources off the anchor's host
/// confirm that root.
///
/// The anchor gives only the root. Each source off its host that matches the pins is asked for
/// the root's header (see [`confirm_anchor_root`]). The root must then pass [`check_fresh_root`]
/// against the pin, and the bootstrap at it must prove it.
#[expect(clippy::too_many_arguments)]
async fn refresh_stale_pin(
    clients: &[BeaconClient],
    matched: &[usize],
    anchor: &BeaconClient,
    pin: BeaconCheckpoint,
    age_days: u64,
    pins: PulsechainBeacon,
    preset: Preset,
    now: SystemTime,
) -> Result<(StoreOrigin, LightClientStore, CheckpointRefresh), SyncCommitteeStartError> {
    let refused = |reason: String| pin_refused(pin, age_days, &pins, reason);
    let confirmed = confirm_anchor_root(clients, matched, anchor)
        .await
        .map_err(|failure| refused(failure.into_reason()))?;
    check_fresh_root(confirmed.header.slot, pin.slot, &pins, now, MAX_ANCHOR_AGE)
        .map_err(refused)?;
    let store = bootstrap_at_root(clients, &confirmed.confirming, confirmed.root, pins, preset)
        .await
        .map_err(|sources| {
            refused(format!("the confirmed root has no usable bootstrap: {sources}"))
        })?;
    let slot = confirmed.header.slot;
    let confirmed_by: Vec<String> =
        confirmed.confirming.iter().map(|&idx| clients[idx].host().to_owned()).collect();
    tracing::info!(
        anchor = anchor.host(),
        root = %confirmed.root,
        slot,
        pin_slot = pin.slot,
        sources = ?confirmed_by,
        "the checkpoint pin is older than the limit: a fresh finalized root from the anchor is \
         confirmed by independent beacon sources, and the store starts from it"
    );
    let origin = StoreOrigin::Bootstrap { anchor_root: confirmed.root };
    Ok((origin, store, CheckpointRefresh { root: confirmed.root, slot, confirmed_by }))
}

/// The outcome of a re-bootstrap on a pinned chain. See [`rebootstrap_confirmed`].
#[derive(Debug)]
pub(crate) enum Rebootstrap {
    /// A new store, at a root the anchor and the sources off its host confirmed.
    Store(Box<LightClientStore>),
    /// The anchor's root is the root refused last time: nothing was asked of the sources.
    Unchanged(B256),
    /// The root is refused for good: a source disagrees, a pin does not match, or the root is not
    /// fresh enough. The next pass skips it while the anchor still gives it.
    Refused {
        /// The refused anchor root.
        root: B256,
        /// Why.
        reason: String,
    },
    /// No store yet, for a reason that may pass: a source did not answer or lags, or a bootstrap
    /// fetch failed. The next pass asks again.
    Pending {
        /// Why.
        reason: String,
    },
}

/// Bootstraps a store again at a fresh anchor root, on a pinned chain. The start's confirmation
/// runs again, whatever the store's origin, so the anchor alone never chooses the root.
/// `floor_slot` is the store's finalized slot now: the new root must be newer. `refused` is the
/// root that an earlier pass refused for good: while the anchor still gives it, no source is asked.
#[expect(clippy::too_many_arguments)]
pub(crate) async fn rebootstrap_confirmed(
    clients: &[BeaconClient],
    anchor: &BeaconClient,
    pins: PulsechainBeacon,
    preset: Preset,
    floor_slot: u64,
    now: SystemTime,
    max_anchor_age: Duration,
    refused: Option<B256>,
) -> Rebootstrap {
    let pending = |reason: String| Rebootstrap::Pending { reason };
    let refuse = |root: B256, reason: String| Rebootstrap::Refused { root, reason };
    let root = match anchor.block_root("finalized").await {
        Ok(root) => root,
        Err(error) => {
            return pending(format!("the anchor {} gave no finalized root: {error}", anchor.host()))
        }
    };
    if refused == Some(root) {
        return Rebootstrap::Unchanged(root);
    }
    match source_genesis(anchor, &pins).await {
        Ok(()) => {}
        Err(error @ PinError::Unreadable { .. }) => {
            return pending(format!("the anchor {} did not answer: {error}", anchor.host()))
        }
        Err(error) => {
            return refuse(
                root,
                format!(
                    "the anchor {} does not match the pinned chain values: {error}",
                    anchor.host()
                ),
            )
        }
    }
    let checks = futures::future::join_all(clients.iter().map(|c| source_pins(c, &pins))).await;
    let matched: Vec<usize> =
        checks.iter().enumerate().filter(|(_, c)| c.is_ok()).map(|(idx, _)| idx).collect();
    if matched.is_empty() {
        let reason = "no beacon source matches the pinned chain values".to_owned();
        // A source that did not answer its pins may match them on the next pass.
        let unreadable = checks.iter().any(|c| matches!(c, Err(PinError::Unreadable { .. })));
        return if unreadable { pending(reason) } else { refuse(root, reason) };
    }
    let confirmed = match confirm_root(clients, &matched, anchor, root).await {
        Ok(confirmed) => confirmed,
        Err(ConfirmFailure::Disagrees(reason)) => return refuse(root, reason),
        Err(ConfirmFailure::Unconfirmed(reason)) => return pending(reason),
    };
    if let Err(reason) =
        check_fresh_root(confirmed.header.slot, floor_slot, &pins, now, max_anchor_age)
    {
        return refuse(root, reason);
    }
    match bootstrap_at_root(clients, &confirmed.confirming, root, pins, preset).await {
        Ok(store) => Rebootstrap::Store(Box::new(store)),
        Err(sources) => pending(format!("the confirmed root has no usable bootstrap: {sources}")),
    }
}

/// Bootstraps a store at the anchor's finalized root from the first of `sources` that serves a
/// bootstrap the store accepts.
pub(crate) async fn bootstrap_at_anchor(
    clients: &[BeaconClient],
    sources: &[usize],
    anchor: &BeaconClient,
    pins: PulsechainBeacon,
    preset: Preset,
) -> Result<(StoreOrigin, LightClientStore), SyncCommitteeStartError> {
    let root_path = "/eth/v1/beacon/blocks/finalized/root";
    let anchor_root = anchor.block_root("finalized").await.map_err(|error| {
        SyncCommitteeStartError::AnchorRoot {
            host: anchor.host().to_owned(),
            endpoint: root_path,
            error,
        }
    })?;
    let store = bootstrap_at_root(clients, sources, anchor_root, pins, preset).await.map_err(
        |sources| SyncCommitteeStartError::NotServed { endpoint: BOOTSTRAP_PATH, sources },
    )?;
    Ok((StoreOrigin::Bootstrap { anchor_root }, store))
}

/// Bootstraps a store at `root` from the first of `sources` that serves a bootstrap the store
/// accepts. Otherwise gives each source's host label and what went wrong.
pub(crate) async fn bootstrap_at_root(
    clients: &[BeaconClient],
    sources: &[usize],
    root: B256,
    pins: PulsechainBeacon,
    preset: Preset,
) -> Result<LightClientStore, String> {
    let mut failures = Vec::new();
    for &idx in sources {
        let client = &clients[idx];
        let verified = match client.light_client_bootstrap(root, preset).await {
            Ok(bootstrap) => LightClientStore::bootstrap(preset, pins, root, &bootstrap)
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        match verified {
            Ok(store) => return Ok(store),
            Err(error) => {
                tracing::warn!(source = client.host(), %error, "no usable light-client bootstrap");
                failures.push(format!("{}: {error}", client.host()));
            }
        }
    }
    Err(failures.join("; "))
}

/// Parses a `bootstrap` answer.
pub(crate) fn parse_bootstrap(
    bytes: &[u8],
    preset: Preset,
) -> Result<LightClientBootstrap, SourceError> {
    Ok(json::parse_bootstrap(bytes, preset)?)
}

/// Parses an `updates` answer of at most `count` updates.
pub(crate) fn parse_updates(
    bytes: &[u8],
    preset: Preset,
    count: usize,
) -> Result<Vec<LightClientUpdate>, SourceError> {
    Ok(json::parse_updates(bytes, preset, count)?)
}

/// Parses one update answer of `kind`: a REST answer or the data of an event.
pub(crate) fn parse_update(
    bytes: &[u8],
    preset: Preset,
    kind: UpdateKind,
) -> Result<LightClientUpdate, SourceError> {
    Ok(json::parse_update(bytes, preset, kind)?)
}

#[derive(Deserialize)]
struct RootAnswer {
    data: RootJson,
}

#[derive(Deserialize)]
struct RootJson {
    root: B256,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        beacon::{parse_sse_block, Event, Topics},
        fake_beacon::Fake,
        sync_committee::{
            test_utils::{hash, Real369},
            BeaconBlockHeader, Gindices, SyncAggregate,
        },
    };
    use alloy_primitives::hex;
    use reth_pulsechain_forks::network::{BeaconCheckpoint, BeaconFork};
    use reth_pulsechain_light_client::json::test_utils::{as_kind, capella_case};
    use serde_json::{json, Value};
    use std::time::Duration;

    /// The all-zero branch of `gindex`, which marks a field an update does not carry.
    fn zero_branch(gindex: u64) -> Vec<B256> {
        vec![B256::ZERO; gindex.ilog2() as usize]
    }

    pub(crate) fn pins_369() -> PulsechainBeacon {
        reth_pulsechain_forks::network::pulsechain_network(369).unwrap().beacon
    }

    /// A beacon API number.
    pub(crate) fn n(value: u64) -> Value {
        Value::String(value.to_string())
    }

    pub(crate) fn bootstrap_json(b: &LightClientBootstrap, fork: BeaconFork) -> Value {
        json::bootstrap_json(b, fork).unwrap()
    }

    /// An update as the endpoint for `kind` sends it: without the fields `kind` does not carry.
    pub(crate) fn update_json(u: &LightClientUpdate, kind: UpdateKind) -> Value {
        json::update_json(u, BeaconFork::Capella, kind).unwrap()
    }

    fn real_369_bootstrap_json() -> (B256, Value) {
        let real = Real369::load();
        let root = hash(&real.json["block_root"]);
        (root, bootstrap_json(&real.bootstrap(), BeaconFork::Capella))
    }

    pub(crate) fn genesis_json(pins: &PulsechainBeacon) -> Value {
        json!({ "data": {
            "genesis_time": n(pins.genesis_time),
            "genesis_validators_root": pins.genesis_validators_root,
            "genesis_fork_version": hex::encode_prefixed(pins.forks[0].version),
        }})
    }

    /// A fork schedule as Checkpointz sends it for 369: the pinned forks, then Deneb and Electra
    /// at `FAR_FUTURE_EPOCH`.
    pub(crate) fn fork_schedule_json(pins: &PulsechainBeacon) -> Value {
        let mut previous = pins.forks[0].version;
        let mut forks: Vec<Value> = pins
            .forks
            .iter()
            .map(|f| {
                let entry = json!({
                    "previous_version": hex::encode_prefixed(previous),
                    "current_version": hex::encode_prefixed(f.version),
                    "epoch": n(f.epoch),
                });
                previous = f.version;
                entry
            })
            .collect();
        for version in ["0xffffffff", "0xffffffff"] {
            forks.push(json!({
                "previous_version": version,
                "current_version": version,
                "epoch": n(u64::MAX),
            }));
        }
        json!({ "data": forks })
    }

    pub(crate) fn serve_pins(fake: &Fake, genesis: &Value, schedule: &Value) {
        fake.answer(GENESIS_PATH, "200 OK", genesis.to_string());
        fake.answer(FORK_SCHEDULE_PATH, "200 OK", schedule.to_string());
    }

    /// The real 369 period: slot 11167808 is in period 1363.
    const REAL_PERIOD_UPDATES: &str =
        "/eth/v1/beacon/light_client/updates?start_period=1363&count=1";

    /// A beacon source with the 369 pins and, when `light_client`, the real 369 bootstrap and an
    /// `updates` answer for its period.
    pub(crate) async fn pinned_source(light_client: bool) -> Fake {
        let fake = Fake::start(false, false).await;
        let pins = pins_369();
        serve_pins(&fake, &genesis_json(&pins), &fork_schedule_json(&pins));
        if light_client {
            let (root, bootstrap) = real_369_bootstrap_json();
            fake.answer(&format!("{BOOTSTRAP_PATH}/{root:#x}"), "200 OK", bootstrap.to_string());
            let updates = json!([real_369_update_json(real_369_slot() + 1)]);
            fake.answer(REAL_PERIOD_UPDATES, "200 OK", updates.to_string());
        }
        fake
    }

    /// An update over the real 369 block signed at `signature_slot`, as `updates` sends it. Its
    /// signature and branches are not real: the start checks read an update, they do not verify
    /// it.
    fn real_369_update_json(signature_slot: u64) -> Value {
        let real = Real369::load().bootstrap();
        let gindices = Gindices::for_fork(BeaconFork::Capella).unwrap();
        let update = LightClientUpdate {
            attested_header: real.header.clone(),
            next_sync_committee: real.current_sync_committee,
            next_sync_committee_branch: zero_branch(gindices.next_sync_committee),
            finalized_header: real.header,
            finality_branch: zero_branch(gindices.finalized_root),
            sync_aggregate: SyncAggregate::from_ssz_bytes(&[0; 64 + 96], Preset::PULSECHAIN)
                .unwrap(),
            signature_slot,
        };
        update_json(&update, UpdateKind::Full)
    }

    /// An anchor with the 369 pins whose finalized root is the real 369 block.
    pub(crate) async fn pinned_anchor() -> Fake {
        let fake = Fake::start(false, true).await;
        let pins = pins_369();
        serve_pins(&fake, &genesis_json(&pins), &fork_schedule_json(&pins));
        let (root, _) = real_369_bootstrap_json();
        let answer =
            json!({"execution_optimistic": false, "finalized": true, "data": {"root": root}});
        fake.answer("/eth/v1/beacon/blocks/finalized/root", "200 OK", answer.to_string());
        fake
    }

    async fn start(
        sources: &[&Fake],
        anchor: &Fake,
    ) -> Result<SyncCommitteeStart, SyncCommitteeStartError> {
        let clients: Vec<BeaconClient> =
            sources.iter().map(|f| BeaconClient::new(f.beacon_url())).collect();
        let anchor = BeaconClient::new(anchor.anchor_url());
        check_sync_committee_start(
            &clients,
            &anchor,
            pins_369(),
            Preset::PULSECHAIN,
            StartFrom::Anchor,
            SystemTime::now(),
        )
        .await
    }

    /// Runs the start checks with `checkpoint` against `source`, at `days` and `secs` after the
    /// real 369 block. The anchor answers nothing.
    async fn start_at_checkpoint(
        source: &Fake,
        anchor: &Fake,
        checkpoint: Checkpoint,
        days: u64,
        secs: u64,
    ) -> Result<SyncCommitteeStart, SyncCommitteeStartError> {
        let clients = [BeaconClient::new(source.beacon_url())];
        let block_time = pins_369().genesis_time + real_369_slot() * 10;
        let now = UNIX_EPOCH + Duration::from_secs(block_time + days * 86_400 + secs);
        check_sync_committee_start(
            &clients,
            &BeaconClient::new(anchor.anchor_url()),
            pins_369(),
            Preset::PULSECHAIN,
            StartFrom::Checkpoint(checkpoint),
            now,
        )
        .await
    }

    fn real_369_slot() -> u64 {
        Real369::load().bootstrap().header.beacon.slot
    }

    /// The real 369 block as a pin taken on its day.
    fn real_369_pin() -> Checkpoint {
        let (root, _) = real_369_bootstrap_json();
        Checkpoint::Pinned(BeaconCheckpoint { root, slot: real_369_slot(), taken: "2026-11-23" })
    }

    /// A pin bootstraps the first store at its root. The anchor answers nothing here, and is not
    /// asked: it does not decide the first committee.
    #[tokio::test]
    async fn a_pinned_checkpoint_is_used_over_the_anchor() {
        let (source, anchor) = (pinned_source(true).await, Fake::start(false, true).await);
        let started = start_at_checkpoint(&source, &anchor, real_369_pin(), 1, 0).await.unwrap();
        let (root, _) = real_369_bootstrap_json();
        assert_eq!(started.origin, StoreOrigin::Checkpoint { root });
        assert_eq!(started.store.finalized_header().beacon.hash_tree_root(), root);
        assert!(anchor.state.lock().calls.is_empty(), "the anchor was asked");
        assert_eq!(source.calls(&format!("{BOOTSTRAP_PATH}/{root:#x}")), 1);
        assert_eq!(source.calls(UPDATES_PATH), 1);
    }

    /// A pin older than the limit with no source off the anchor's host is refused, with the way
    /// to refresh it and why no root was confirmed. One at the limit is still used.
    #[tokio::test]
    async fn a_stale_pin_is_refused_with_how_to_refresh_it() {
        let (source, anchor) = (pinned_source(true).await, pinned_anchor().await);
        let err = start_at_checkpoint(&source, &anchor, real_369_pin(), 30, 1).await.unwrap_err();
        let text = err.to_string();
        assert!(
            text.starts_with(
                "the checkpoint pinned for this chain (slot 11167808, taken 2026-11-23) is 31 days \
                 old, more than the 30-day limit: use a newer reth-lite release, or give \
                 --checkpoint=<root> with a recent finalized block root you trust"
            ),
            "{text}"
        );
        assert!(
            text.contains("No fresh finalized root was confirmed: no source off the anchor's host confirmed the root"),
            "{text}"
        );
        assert!(anchor.state.lock().calls.contains_key("/eth/v1/beacon/blocks/finalized/root"));
        assert!(start_at_checkpoint(&source, &anchor, real_369_pin(), 30, 0).await.is_ok());
    }

    /// The anchor of a refresh, as the real Checkpointz answers: its finalized root is the real
    /// 369 block, and it answers 404 on `headers`.
    async fn refresh_anchor() -> Fake {
        pinned_anchor().await
    }

    fn real_369_header() -> BeaconBlockHeader {
        Real369::load().bootstrap().header.beacon
    }

    /// Serves `headers/{root}` on `fake` as the endpoint answers it, with `header` and the flags.
    fn serve_header(
        fake: &Fake,
        root: B256,
        header: &BeaconBlockHeader,
        finalized: bool,
        canonical: bool,
    ) {
        let answer = json!({
            "execution_optimistic": false,
            "finalized": finalized,
            "data": {
                "root": root,
                "canonical": canonical,
                "header": { "message": {
                    "slot": n(header.slot),
                    "proposer_index": n(header.proposer_index),
                    "parent_root": header.parent_root,
                    "state_root": header.state_root,
                    "body_root": header.body_root,
                }, "signature": format!("0x{}", "00".repeat(96)) },
            },
        });
        fake.answer(&format!("{HEADERS_PATH}/{root:#x}"), "200 OK", answer.to_string());
    }

    /// A pin at the real 369 block's slot less 300,000 (about 35 days before it), with a root no
    /// source serves. A refresh never asks for it.
    fn stale_pin() -> BeaconCheckpoint {
        BeaconCheckpoint {
            root: B256::repeat_byte(9),
            slot: real_369_slot() - 300_000,
            taken: "2026-11-01",
        }
    }

    /// Starts from `pin` against `sources` and `anchor`, `secs` after the real 369 block.
    async fn start_from_pin(
        sources: &[BeaconClient],
        anchor: &Fake,
        pin: BeaconCheckpoint,
        secs: u64,
    ) -> Result<SyncCommitteeStart, SyncCommitteeStartError> {
        let block_time = pins_369().genesis_time + real_369_slot() * 10;
        let now = UNIX_EPOCH + Duration::from_secs(block_time + secs);
        check_sync_committee_start(
            sources,
            &BeaconClient::new(anchor.anchor_url()),
            pins_369(),
            Preset::PULSECHAIN,
            StartFrom::Checkpoint(Checkpoint::Pinned(pin)),
            now,
        )
        .await
    }

    /// `source` under another host name. Loopback names and addresses are one host, so the
    /// anchor's `127.0.0.1` and every `localhost` are the same host. `0.0.0.0` is not loopback, and
    /// it reaches the loopback fake, so it is a host of its own for an independent source.
    fn on_host(source: &Fake, host: &str) -> BeaconClient {
        let mut url = source.beacon_url();
        url.set_host(Some(host)).unwrap();
        BeaconClient::new(url)
    }

    /// `source` as an independent beacon source, off the anchor's host.
    fn on_other_host(source: &Fake) -> BeaconClient {
        on_host(source, "0.0.0.0")
    }

    /// The host label of [`on_other_host`].
    const OTHER_HOST: &str = "http://0.0.0.0";

    /// A fresh root's age in the tests: a root under [`MAX_ANCHOR_AGE`] old, which seeds.
    const FRESH_SECS: u64 = 600;

    /// Starts from the stale pin, a day after the real block, with one source off the anchor's
    /// host that `setup` sets up. Returns the refusal, which must be one.
    async fn refused_by_source(setup: fn(&Fake, B256)) -> String {
        let (root, _) = real_369_bootstrap_json();
        let anchor = refresh_anchor().await;
        let source = pinned_source(true).await;
        setup(&source, root);
        let err = start_from_pin(&[on_other_host(&source)], &anchor, stale_pin(), FRESH_SECS)
            .await
            .unwrap_err();
        assert!(matches!(err, SyncCommitteeStartError::PinRefreshRefused { .. }), "{err}");
        err.to_string()
    }

    /// A pin older than the limit starts from the anchor's finalized root when a second source
    /// off the anchor's host confirms it: the same finalized, canonical header.
    #[tokio::test]
    async fn a_stale_pin_starts_from_a_fresh_root_that_two_sources_confirm() {
        let (root, _) = real_369_bootstrap_json();
        let anchor = refresh_anchor().await;
        let source = pinned_source(true).await;
        serve_header(&source, root, &real_369_header(), true, true);
        let started = start_from_pin(&[on_other_host(&source)], &anchor, stale_pin(), FRESH_SECS)
            .await
            .unwrap();
        assert_eq!(started.origin, StoreOrigin::Bootstrap { anchor_root: root });
        assert_eq!(started.store.finalized_header().beacon.hash_tree_root(), root);
        assert_eq!(
            started.refresh,
            Some(CheckpointRefresh {
                root,
                slot: real_369_slot(),
                confirmed_by: vec![OTHER_HOST.into()],
            })
        );
        assert_eq!(source.calls(&format!("{HEADERS_PATH}/{root:#x}")), 1);
        assert_eq!(source.calls(&format!("{BOOTSTRAP_PATH}/{root:#x}")), 1);
    }

    /// A second source that disagrees with the anchor, or does not answer, refuses the start,
    /// and the reason names it.
    #[tokio::test]
    async fn a_stale_pin_is_refused_when_the_second_source_disagrees_or_is_silent() {
        let not_finalized: fn(&Fake, B256) =
            |s, root| serve_header(s, root, &real_369_header(), false, true);
        let not_canonical: fn(&Fake, B256) =
            |s, root| serve_header(s, root, &real_369_header(), true, false);
        let other_header: fn(&Fake, B256) = |s, root| {
            let mut header = real_369_header();
            header.state_root = B256::repeat_byte(1);
            serve_header(s, root, &header, true, true);
        };
        let silent: fn(&Fake, B256) = |_, _| {};
        let cases = [
            (not_finalized, "does not mark the block finalized"),
            (not_canonical, "does not mark the block canonical"),
            (other_header, "gives a different header for the root"),
            (silent, "did not answer"),
        ];
        for (setup, reason) in cases {
            let text = refused_by_source(setup).await;
            assert!(text.contains(reason), "{text}");
            assert!(text.contains(OTHER_HOST), "{text}");
            assert!(text.contains(REFRESH_HINT), "{text}");
        }
    }

    /// The anchor alone, or a source on the anchor's host, confirms nothing: both are refused,
    /// and the source on the anchor's host is not asked for the header.
    #[tokio::test]
    async fn a_stale_pin_is_not_confirmed_by_the_anchor_or_its_own_host() {
        let (root, _) = real_369_bootstrap_json();
        let anchor = refresh_anchor().await;
        let silent = pinned_source(true).await;
        let err = start_from_pin(&[on_other_host(&silent)], &anchor, stale_pin(), FRESH_SECS)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no source off the anchor's host confirmed"), "{err}");

        let same_host = pinned_source(true).await;
        serve_header(&same_host, root, &real_369_header(), true, true);
        let err = start_from_pin(
            &[BeaconClient::new(same_host.beacon_url())],
            &anchor,
            stale_pin(),
            86_400,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("on the anchor's host, so not independent"), "{err}");
        assert_eq!(same_host.calls(&format!("{HEADERS_PATH}/{root:#x}")), 0);
    }

    /// A fresh root must be newer than the pin and inside the age limit. Both are refused: the
    /// first when the root is older than the pin, the second when the root is too old.
    #[tokio::test]
    async fn a_refresh_root_must_be_newer_than_the_pin_and_within_the_limit() {
        let (root, _) = real_369_bootstrap_json();
        let anchor = refresh_anchor().await;
        let source = pinned_source(true).await;
        serve_header(&source, root, &real_369_header(), true, true);
        let clients = [on_other_host(&source)];
        // The pin is 1,000 slots newer than the root, and 31 days old: stale, with a root older.
        let newer_pin = BeaconCheckpoint { slot: real_369_slot() + 1_000, ..stale_pin() };
        let err = start_from_pin(&clients, &anchor, newer_pin, 31 * 86_400).await.unwrap_err();
        assert!(err.to_string().contains("not newer than the pin's slot"), "{err}");
        // The root is 31 days old: past the 30-day limit.
        let err = start_from_pin(&clients, &anchor, stale_pin(), 31 * 86_400).await.unwrap_err();
        assert!(err.to_string().contains("31 days old, more than the limit"), "{err}");
    }

    /// The anchor gives the root only, so a refresh needs just the anchor's genesis: a fork
    /// schedule that differs from the pins does not stop it. The confirming source's schedule is
    /// still checked against the pins.
    #[tokio::test]
    async fn a_refresh_needs_only_the_anchors_genesis() {
        let (root, _) = real_369_bootstrap_json();
        let pins = pins_369();
        let anchor = Fake::start(false, true).await;
        anchor.answer(GENESIS_PATH, "200 OK", genesis_json(&pins).to_string());
        anchor.answer(FORK_SCHEDULE_PATH, "200 OK", json!({"data": []}).to_string());
        let finalized =
            json!({"execution_optimistic": false, "finalized": true, "data": {"root": root}});
        anchor.answer("/eth/v1/beacon/blocks/finalized/root", "200 OK", finalized.to_string());
        let source = pinned_source(true).await;
        serve_header(&source, root, &real_369_header(), true, true);
        let started = start_from_pin(&[on_other_host(&source)], &anchor, stale_pin(), FRESH_SECS)
            .await
            .unwrap();
        assert_eq!(started.refresh.map(|r| r.root), Some(root));

        let source = pinned_source(true).await;
        serve_header(&source, root, &real_369_header(), true, true);
        source.answer(FORK_SCHEDULE_PATH, "200 OK", json!({"data": []}).to_string());
        let err = start_from_pin(&[on_other_host(&source)], &anchor, stale_pin(), FRESH_SECS)
            .await
            .unwrap_err();
        assert!(matches!(err, SyncCommitteeStartError::PinRefreshRefused { .. }), "{err}");
    }

    /// A stale pin with no source that matches the pinned chain values is refused with the
    /// refresh hint, as the other refusals of a stale pin are.
    #[tokio::test]
    async fn a_stale_pin_with_no_matching_source_keeps_the_refresh_hint() {
        let (root, _) = real_369_bootstrap_json();
        let anchor = refresh_anchor().await;
        let source = pinned_source(true).await;
        serve_header(&source, root, &real_369_header(), true, true);
        let mut genesis = genesis_json(&pins_369());
        genesis["data"]["genesis_validators_root"] = json!(B256::repeat_byte(3));
        source.answer(GENESIS_PATH, "200 OK", genesis.to_string());
        let err = start_from_pin(&[on_other_host(&source)], &anchor, stale_pin(), FRESH_SECS)
            .await
            .unwrap_err();
        assert!(matches!(err, SyncCommitteeStartError::PinRefreshRefused { .. }), "{err}");
        let text = err.to_string();
        assert!(text.contains("no beacon source matches the pinned chain values"), "{text}");
        assert!(text.contains(REFRESH_HINT), "{text}");
    }

    /// The start over a root more than [`MAX_ANCHOR_AGE`] old is refused: such a store could never
    /// seed, and a seed would replace it at once.
    #[tokio::test]
    async fn a_refresh_root_older_than_the_seed_limit_is_refused() {
        let (root, _) = real_369_bootstrap_json();
        let anchor = refresh_anchor().await;
        let source = pinned_source(true).await;
        serve_header(&source, root, &real_369_header(), true, true);
        let two_hours = 2 * 3600;
        let err = start_from_pin(&[on_other_host(&source)], &anchor, stale_pin(), two_hours)
            .await
            .unwrap_err();
        assert!(matches!(err, SyncCommitteeStartError::PinRefreshRefused { .. }), "{err}");
        assert!(err.to_string().contains("minutes old: it must be under 60 minutes old"), "{err}");
    }

    /// The anchor of a re-bootstrap, with the finalized root answered both ways the follower reads
    /// it.
    async fn anchor_with_finality(root: B256) -> Fake {
        let anchor = refresh_anchor().await;
        let finality = json!({"data": {"finalized": {"root": root}}});
        anchor.answer(
            "/eth/v1/beacon/states/head/finality_checkpoints",
            "200 OK",
            finality.to_string(),
        );
        anchor
    }

    /// The number of requests a fake has answered, to any path.
    fn total_calls(fake: &Fake) -> usize {
        fake.state.lock().calls.values().sum()
    }

    /// A chain's pin decides whether the anchor alone may choose a re-bootstrap root. 369 and
    /// Ethereum mainnet have a pin; 943 and Sepolia have none. The re-bootstrap on a pinned chain
    /// takes the confirmation whatever the store's origin (see the pinned re-bootstrap test).
    #[test]
    fn only_the_chains_with_a_pin_gate_the_anchor_root() {
        assert!(chain_has_pin(&pins_369()));
        for chain_id in [943, 1] {
            let beacon = reth_pulsechain_forks::network::beacon_network(chain_id).unwrap().beacon;
            assert_eq!(chain_has_pin(&beacon), chain_id == 1, "chain {chain_id}");
        }
        let sepolia = reth_pulsechain_forks::network::beacon_network(11_155_111).unwrap().beacon;
        assert!(!chain_has_pin(&sepolia));
    }

    /// A source that gives the root's canonical header but has not finalized it yet lags behind
    /// the anchor. It is skipped, not counted as a disagreement, so another source's confirmation
    /// still starts the node.
    #[tokio::test]
    async fn a_source_that_has_not_finalized_the_root_yet_is_skipped() {
        let (root, _) = real_369_bootstrap_json();
        let lagging = pinned_source(true).await;
        serve_header(&lagging, root, &real_369_header(), false, true);
        let verdict = header_verdict(&on_other_host(&lagging), root).await;
        assert!(matches!(verdict, HeaderVerdict::Silent(_)), "{verdict:?}");
        let confirms = pinned_source(true).await;
        serve_header(&confirms, root, &real_369_header(), true, true);
        let verdict = header_verdict(&on_other_host(&confirms), root).await;
        assert!(matches!(verdict, HeaderVerdict::Confirms(_)), "{verdict:?}");
    }

    /// The decision on the verdicts of the sources off the anchor's host, with no network.
    #[test]
    fn the_verdicts_of_off_host_sources_decide_the_root() {
        let root = B256::repeat_byte(4);
        let header = real_369_header();
        let ok = || HeaderVerdict::Confirms(header);
        let silent = || HeaderVerdict::Silent("did not answer".into());
        let bad = || HeaderVerdict::Disagrees("it does not mark the block finalized".into());
        let v = |idx: usize, verdict: HeaderVerdict| (idx, format!("host{idx}"), verdict);
        let confirmed = decide_confirmation(root, vec![v(0, ok())], vec![]).unwrap();
        assert_eq!(confirmed.confirming, vec![0]);
        assert_eq!(confirmed.header, header);
        // A silent source is skipped; it neither confirms nor refuses.
        let confirmed =
            decide_confirmation(root, vec![v(0, silent()), v(1, ok())], vec![]).unwrap();
        assert_eq!(confirmed.confirming, vec![1]);
        // A disagreeing source refuses, even beside a confirming one, whichever order.
        for verdicts in [vec![v(0, bad()), v(1, ok())], vec![v(0, ok()), v(1, bad())]] {
            let err = decide_confirmation(root, verdicts, vec![]).unwrap_err().into_reason();
            assert!(err.contains("host") && err.contains("disagrees"), "{err}");
        }
        let err = decide_confirmation(root, vec![v(0, silent())], vec!["same".into()])
            .unwrap_err()
            .into_reason();
        assert!(err.contains("host0: did not answer; same: on the anchor's host"), "{err}");
        let err = decide_confirmation(root, vec![], vec![]).unwrap_err().into_reason();
        assert!(err.ends_with("(no source)"), "{err}");
    }

    /// A re-bootstrap on a pinned chain repeats the confirmation. An independent source that
    /// disagrees refuses the root, and a refused root is skipped while the anchor still gives it:
    /// the second pass asks no source. Once the source answers correctly, a pass at a new anchor
    /// root confirms and makes the store.
    #[tokio::test]
    async fn a_pinned_rebootstrap_repeats_the_confirmation_and_skips_a_refused_root() {
        let (root, _) = real_369_bootstrap_json();
        let pins = pins_369();
        let anchor = anchor_with_finality(root).await;
        let anchor_client = BeaconClient::new(anchor.anchor_url());
        let source = pinned_source(true).await;
        let mut other = real_369_header();
        other.state_root = B256::repeat_byte(1);
        serve_header(&source, root, &other, true, true);
        let block_time = pins.genesis_time + real_369_slot() * 10;
        let now = UNIX_EPOCH + Duration::from_secs(block_time + FRESH_SECS);
        let floor = real_369_slot() - 300_000;
        let independent = [on_other_host(&source)];
        let refused = rebootstrap_confirmed(
            &independent,
            &anchor_client,
            pins,
            Preset::PULSECHAIN,
            floor,
            now,
            MAX_ANCHOR_AGE,
            None,
        )
        .await;
        let Rebootstrap::Refused { root: refused_root, reason } = refused else {
            panic!("expected a refusal: {refused:?}")
        };
        assert_eq!(refused_root, root);
        assert!(reason.contains("disagrees about the root"), "{reason}");

        // The second pass, with the same root refused, asks no source.
        let asked = total_calls(&source);
        let again = rebootstrap_confirmed(
            &independent,
            &anchor_client,
            pins,
            Preset::PULSECHAIN,
            floor,
            now,
            MAX_ANCHOR_AGE,
            Some(root),
        )
        .await;
        assert!(matches!(again, Rebootstrap::Unchanged(r) if r == root), "{again:?}");
        assert_eq!(total_calls(&source), asked, "a source was asked again");

        // The source now answers correctly, and a pass at a new anchor root (no memory) makes the
        // store.
        serve_header(&source, root, &real_369_header(), true, true);
        let made = rebootstrap_confirmed(
            &independent,
            &anchor_client,
            pins,
            Preset::PULSECHAIN,
            floor,
            now,
            MAX_ANCHOR_AGE,
            None,
        )
        .await;
        let Rebootstrap::Store(store) = made else { panic!("expected a store: {made:?}") };
        assert_eq!(store.finalized_header().beacon.hash_tree_root(), root);
    }

    /// A pass that fails only because its one source did not answer is not remembered: the next
    /// pass at the same anchor root asks again, and once the source answers it confirms and makes
    /// the store.
    #[tokio::test]
    async fn a_silent_pass_is_not_remembered_and_the_next_pass_confirms() {
        let (root, _) = real_369_bootstrap_json();
        let pins = pins_369();
        let anchor = anchor_with_finality(root).await;
        let anchor_client = BeaconClient::new(anchor.anchor_url());
        // No header route: the source is silent (its answers are 404).
        let source = pinned_source(true).await;
        let block_time = pins.genesis_time + real_369_slot() * 10;
        let now = UNIX_EPOCH + Duration::from_secs(block_time + FRESH_SECS);
        let floor = real_369_slot() - 300_000;
        let independent = [on_other_host(&source)];
        let first = rebootstrap_confirmed(
            &independent,
            &anchor_client,
            pins,
            Preset::PULSECHAIN,
            floor,
            now,
            MAX_ANCHOR_AGE,
            None,
        )
        .await;
        // What the follower remembers after this pass: only a definitive refusal.
        let remembered = match first {
            Rebootstrap::Refused { root, .. } => Some(root),
            _ => None,
        };
        assert_eq!(remembered, None, "a silent source must not be remembered: {first:?}");
        serve_header(&source, root, &real_369_header(), true, true);
        let second = rebootstrap_confirmed(
            &independent,
            &anchor_client,
            pins,
            Preset::PULSECHAIN,
            floor,
            now,
            MAX_ANCHOR_AGE,
            remembered,
        )
        .await;
        let Rebootstrap::Store(store) = second else { panic!("expected a store: {second:?}") };
        assert_eq!(store.finalized_header().beacon.hash_tree_root(), root);
    }

    /// A source off the anchor's host that does not answer, or does not match the pins, is
    /// skipped: it neither confirms the root nor refuses the start.
    #[tokio::test]
    async fn a_silent_or_mismatched_source_off_the_anchor_host_is_skipped() {
        let (root, _) = real_369_bootstrap_json();
        let anchor = refresh_anchor().await;
        let confirms = pinned_source(true).await;
        serve_header(&confirms, root, &real_369_header(), true, true);
        let silent = pinned_source(true).await;
        // The pins refuse this source before any header is asked, so its host label is not
        // compared.
        let mismatched = pinned_source(true).await;
        let mut header = real_369_header();
        header.state_root = B256::repeat_byte(1);
        serve_header(&mismatched, root, &header, false, false);
        let mut genesis = genesis_json(&pins_369());
        genesis["data"]["genesis_validators_root"] = json!(B256::repeat_byte(3));
        mismatched.answer(GENESIS_PATH, "200 OK", genesis.to_string());
        let clients = [
            on_other_host(&confirms),
            on_host(&silent, "0.0.0.0"),
            on_host(&mismatched, "localhost"),
        ];
        let started = start_from_pin(&clients, &anchor, stale_pin(), FRESH_SECS).await.unwrap();
        let refresh = started.refresh.unwrap();
        assert_eq!(refresh.confirmed_by, vec![OTHER_HOST.to_owned()]);
    }

    /// `--checkpoint` gives a root only: the bootstrap header it proves gives the slot, and so
    /// the age.
    #[tokio::test]
    async fn a_checkpoint_flag_is_used_and_its_bootstrap_header_gives_its_age() {
        let (source, anchor) = (pinned_source(true).await, Fake::start(false, true).await);
        let (root, _) = real_369_bootstrap_json();
        let started =
            start_at_checkpoint(&source, &anchor, Checkpoint::Flag(root), 2, 0).await.unwrap();
        assert_eq!(started.origin, StoreOrigin::Checkpoint { root });
        assert!(anchor.state.lock().calls.is_empty(), "the anchor was asked");

        let err =
            start_at_checkpoint(&source, &anchor, Checkpoint::Flag(root), 45, 0).await.unwrap_err();
        assert_eq!(
            err,
            SyncCommitteeStartError::StaleCheckpoint {
                checkpoint: Checkpoint::Flag(root),
                slot: 11_167_808,
                age_days: 45,
                max_days: 30,
            }
        );
        assert_eq!(
            err.to_string(),
            format!(
                "--checkpoint={root:#x} is a block at slot 11167808, 45 days old, more than the \
                 30-day limit: give a recent finalized block root you trust \
                 (crates/pulsechain/lite/scripts/checkpoint-root.sh <beacon-url> <check-url> in \
                 the reth source prints a recent finalized root and checks it against a second \
                 source)"
            )
        );
    }

    /// A checkpoint that no source serves a bootstrap for fails the start; the anchor's root is
    /// not used instead. The error names the root, says why a source may not hold it, and does
    /// not point to quorum mode.
    #[tokio::test]
    async fn a_checkpoint_without_a_bootstrap_does_not_fall_back_to_the_anchor() {
        let (source, anchor) = (pinned_source(true).await, pinned_anchor().await);
        let root = B256::repeat_byte(7);
        let err =
            start_at_checkpoint(&source, &anchor, Checkpoint::Flag(root), 1, 0).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "no beacon source served a usable {BOOTSTRAP_PATH} at --checkpoint={root:#x}: \
                 http://127.0.0.1: http status 404. lighthouse-pulse builds a bootstrap from the \
                 block's state and prunes that state about one epoch after the block is \
                 finalized, so a source may hold no bootstrap for a root this old: give \
                 --checkpoint=<root> with the source's current finalized root \
                 (crates/pulsechain/lite/scripts/checkpoint-root.sh <beacon-url> <check-url> in \
                 the reth source prints a recent finalized root and checks it against a second \
                 source)"
            )
        );
        assert!(anchor.state.lock().calls.is_empty(), "the anchor was asked");

        // A pin with no bootstrap in the binary names the pin.
        let pin = BeaconCheckpoint { root, slot: real_369_slot(), taken: "2026-11-23" };
        let err = start_at_checkpoint(&source, &anchor, Checkpoint::Pinned(pin), 1, 0)
            .await
            .unwrap_err()
            .to_string();
        let want = format!(
            "no beacon source served a usable {BOOTSTRAP_PATH} at the checkpoint pinned for this \
             chain ({root:#x}, slot 11167808, taken 2026-11-23): http://127.0.0.1: http status \
             404."
        );
        assert!(err.starts_with(&want), "{err}");
        assert!(!err.contains("quorum"), "{err}");
    }

    /// The chain's pin starts from the bootstrap in the binary. No source serves one here, as
    /// lighthouse-pulse does not once the pinned block's state is pruned.
    #[tokio::test]
    async fn the_369_pin_starts_without_a_source_bootstrap() {
        let pins = pins_369();
        let source = Fake::start(false, false).await;
        serve_pins(&source, &genesis_json(&pins), &fork_schedule_json(&pins));
        source.answer(PIN_PERIOD_UPDATES, "200 OK", "[]");
        let anchor = Fake::start(false, true).await;
        let pin = reth_pulsechain_forks::network::pulsechain_network(369).unwrap().checkpoint;
        let pin = pin.unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(pins.genesis_time + pin.slot * 10 + 60);
        let started = check_sync_committee_start(
            &[BeaconClient::new(source.beacon_url())],
            &BeaconClient::new(anchor.anchor_url()),
            pins,
            Preset::PULSECHAIN,
            StartFrom::Checkpoint(Checkpoint::Pinned(pin)),
            now,
        )
        .await
        .unwrap();
        assert_eq!(started.origin, StoreOrigin::Checkpoint { root: pin.root });
        assert_eq!(started.store.finalized_header().beacon.hash_tree_root(), pin.root);
        assert_eq!(source.calls(&format!("{BOOTSTRAP_PATH}/{:#x}", pin.root)), 0);
        assert!(anchor.state.lock().calls.is_empty(), "the anchor was asked");
    }

    /// A checkpoint behind the wall clock must learn its next committee from its own period. A
    /// source with no update for that period (`[]`, or a later period first) cannot move the
    /// store, so the start fails. In the checkpoint's own period `[]` is enough.
    #[tokio::test]
    async fn a_checkpoint_behind_the_wall_clock_needs_an_update_for_its_period() {
        let (source, anchor) = (pinned_source(true).await, Fake::start(false, true).await);
        let next_period_slot = 1364 * 8192 + 5;
        for answer in [json!([]), json!([real_369_update_json(next_period_slot)])] {
            source.answer(REAL_PERIOD_UPDATES, "200 OK", answer.to_string());
            let err =
                start_at_checkpoint(&source, &anchor, real_369_pin(), 1, 0).await.unwrap_err();
            assert_eq!(
                err,
                SyncCommitteeStartError::NotServed {
                    endpoint: UPDATES_PATH,
                    sources: "http://127.0.0.1: no update for period 1363".into(),
                }
            );
        }
        source.answer(REAL_PERIOD_UPDATES, "200 OK", "[]");
        assert!(start_at_checkpoint(&source, &anchor, real_369_pin(), 0, 60).await.is_ok());
    }

    /// The same holds for a saved store.
    #[tokio::test]
    async fn a_saved_store_behind_the_wall_clock_needs_an_update_for_its_period() {
        let (source, anchor) = (pinned_source(true).await, Fake::start(false, true).await);
        source.answer(REAL_PERIOD_UPDATES, "200 OK", "[]");
        let block_time = pins_369().genesis_time + real_369_slot() * 10;
        let err = check_sync_committee_start(
            &[BeaconClient::new(source.beacon_url())],
            &BeaconClient::new(anchor.anchor_url()),
            pins_369(),
            Preset::PULSECHAIN,
            StartFrom::Saved(Box::new(saved_store())),
            UNIX_EPOCH + Duration::from_secs(block_time + 86_400),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SyncCommitteeStartError::NotServed { endpoint: UPDATES_PATH, .. }));
    }

    /// The 369 pin's period: slot 11486912 is in period 1402.
    const PIN_PERIOD_UPDATES: &str =
        "/eth/v1/beacon/light_client/updates?start_period=1402&count=1";

    /// The 369 pin is the root of a real header, and its slot is that header's slot. The
    /// header fields are the ones the pin's comment in the network table names.
    #[test]
    fn the_369_checkpoint_is_the_root_of_its_header() {
        let network = reth_pulsechain_forks::network::pulsechain_network(369).unwrap();
        let pin = network.checkpoint.expect("369 has a pin");
        let header = BeaconBlockHeader {
            slot: 11_486_912,
            proposer_index: 30_141,
            parent_root: alloy_primitives::b256!(
                "0x8e44879d0002c9c1198b70f09cc26d585f9eabc31902d25998aa5d04e92be9d6"
            ),
            state_root: alloy_primitives::b256!(
                "0x64f519d6c8d6a6866602718666f820a399ac125993c34ad0ec4b4af37fd7892a"
            ),
            body_root: alloy_primitives::b256!(
                "0xe8bccc705753c6043e272f5608724a0684f736153b1f4ec3c5744c15335d376f"
            ),
        };
        assert_eq!(header.hash_tree_root(), pin.root);
        assert_eq!(header.slot, pin.slot);
        // The pin is a Capella block of the network's own chain.
        assert_eq!(network.beacon.fork_at_epoch(pin.slot / 32).fork, BeaconFork::Capella);
    }

    #[tokio::test]
    async fn a_real_369_bootstrap_is_read_from_json_and_starts_a_store() {
        let fake = pinned_source(true).await;
        let client = BeaconClient::new(fake.beacon_url());
        let (root, _) = real_369_bootstrap_json();
        let bootstrap = client.light_client_bootstrap(root, Preset::PULSECHAIN).await.unwrap();
        assert_eq!(bootstrap, Real369::load().bootstrap());
        let store =
            LightClientStore::bootstrap(Preset::PULSECHAIN, pins_369(), root, &bootstrap).unwrap();
        assert_eq!(store.finalized_header().execution.block_number, 28_133_431);
    }

    #[tokio::test]
    async fn spec_updates_are_read_from_the_updates_endpoint() {
        let (_, _, _, updates) = capella_case();
        let fake = Fake::start(false, false).await;
        let list: Vec<Value> =
            updates.iter().map(|(u, _)| update_json(u, UpdateKind::Full)).collect();
        let path = format!("{UPDATES_PATH}?start_period=0&count={}", list.len());
        fake.answer(&path, "200 OK", Value::Array(list).to_string());
        let client = BeaconClient::new(fake.beacon_url());
        let got = client.light_client_updates(0, updates.len(), Preset::MINIMAL).await.unwrap();
        let want: Vec<LightClientUpdate> = updates.into_iter().map(|(u, _)| u).collect();
        assert_eq!(got, want);
    }

    /// The optimistic and finality endpoints give updates whose defaults the store accepts: the
    /// spec's first update verifies in each form.
    #[tokio::test]
    async fn optimistic_and_finality_updates_verify_with_their_defaults() {
        let (beacon, trusted, bootstrap, updates) = capella_case();
        let (update, current_slot) = &updates[0];
        assert!(update.is_finality_update());
        let fake = Fake::start(false, false).await;
        fake.answer(
            OPTIMISTIC_UPDATE_PATH,
            "200 OK",
            update_json(update, UpdateKind::Optimistic).to_string(),
        );
        fake.answer(
            FINALITY_UPDATE_PATH,
            "200 OK",
            update_json(update, UpdateKind::Finality).to_string(),
        );
        let client = BeaconClient::new(fake.beacon_url());
        let store =
            LightClientStore::bootstrap(Preset::MINIMAL, beacon, trusted, &bootstrap).unwrap();
        let optimistic = client.light_client_optimistic_update(Preset::MINIMAL).await.unwrap();
        assert_eq!(optimistic, as_kind(update, UpdateKind::Optimistic));
        assert!(!optimistic.is_finality_update() && !optimistic.is_sync_committee_update());
        assert_eq!(store.validate_update(&optimistic, *current_slot), Ok(()));
        let finality = client.light_client_finality_update(Preset::MINIMAL).await.unwrap();
        assert_eq!(finality, as_kind(update, UpdateKind::Finality));
        assert!(finality.is_finality_update() && !finality.is_sync_committee_update());
        assert_eq!(store.validate_update(&finality, *current_slot), Ok(()));
    }

    #[test]
    fn malformed_light_client_json_is_refused() {
        let (_, _, _, updates) = capella_case();
        let update = &updates[0].0;
        let full = update_json(update, UpdateKind::Full);
        let parse_full =
            |v: &Value| parse_update(v.to_string().as_bytes(), Preset::MINIMAL, UpdateKind::Full);
        assert_eq!(parse_full(&full), Ok(update.clone()));

        // A Capella update labelled Deneb or Gloas does not decode in that fork's form.
        for label in ["deneb", "gloas"] {
            let mut other = full.clone();
            other["version"] = json!(label);
            assert_eq!(parse_full(&other), Err(SourceError::Body), "{label}");
        }
        let mut phase0 = full.clone();
        phase0["version"] = json!("phase0");
        assert_eq!(parse_full(&phase0), Err(SourceError::UnsupportedFork));

        // A Capella header without its execution part, and an Altair one with it.
        let mut bare = full.clone();
        bare["data"]["attested_header"].as_object_mut().unwrap().remove("execution");
        assert_eq!(parse_full(&bare), Err(SourceError::Body));
        let mut altair = full.clone();
        altair["version"] = json!("altair");
        assert_eq!(parse_full(&altair), Err(SourceError::Body));

        let mut short = full.clone();
        short["data"]["finality_branch"].as_array_mut().unwrap().pop();
        assert_eq!(parse_full(&short), Err(SourceError::Body));
        let mut keys = full.clone();
        keys["data"]["next_sync_committee"]["pubkeys"].as_array_mut().unwrap().pop();
        assert_eq!(parse_full(&keys), Err(SourceError::Body));
        let mut bits = full.clone();
        bits["data"]["sync_aggregate"]["sync_committee_bits"] = json!("0xffff");
        assert_eq!(parse_full(&bits), Err(SourceError::Body));
        let mut hex_slot = full.clone();
        hex_slot["data"]["signature_slot"] = json!("0x10");
        assert_eq!(parse_full(&hex_slot), Err(SourceError::Body));
        let mut extra = full;
        extra["data"]["attested_header"]["execution"]["extra_data"] =
            json!(hex::encode_prefixed([1u8; 33]));
        assert_eq!(parse_full(&extra), Err(SourceError::Body));

        // A full update needs its next committee; a finality update does not.
        let finality = update_json(update, UpdateKind::Finality);
        assert_eq!(parse_full(&finality), Err(SourceError::Body));
        let as_finality =
            parse_update(finality.to_string().as_bytes(), Preset::MINIMAL, UpdateKind::Finality);
        assert_eq!(as_finality, Ok(as_kind(update, UpdateKind::Finality)));
    }

    #[test]
    fn an_updates_answer_with_more_updates_than_asked_is_refused() {
        let (_, _, _, updates) = capella_case();
        let list: Vec<Value> =
            updates.iter().map(|(u, _)| update_json(u, UpdateKind::Full)).collect();
        let body = Value::Array(list).to_string();
        assert_eq!(
            parse_updates(body.as_bytes(), Preset::MINIMAL, updates.len()).unwrap().len(),
            5
        );
        assert_eq!(
            parse_updates(body.as_bytes(), Preset::MINIMAL, updates.len() - 1),
            Err(SourceError::Body)
        );
    }

    #[tokio::test]
    async fn a_bootstrap_over_the_size_limit_is_not_read() {
        let fake = Fake::start(false, false).await;
        let (root, bootstrap) = real_369_bootstrap_json();
        let mut padded = bootstrap.clone();
        padded["padding"] = json!("x".repeat(MAX_LIGHT_CLIENT_BODY));
        let path = format!("{BOOTSTRAP_PATH}/{root:#x}");
        fake.answer(&path, "200 OK", padded.to_string());
        let client = BeaconClient::new(fake.beacon_url());
        assert_eq!(
            client.light_client_bootstrap(root, Preset::PULSECHAIN).await,
            Err(SourceError::TooLarge)
        );
        // The same answer without the padding is read.
        fake.answer(&path, "200 OK", bootstrap.to_string());
        assert!(client.light_client_bootstrap(root, Preset::PULSECHAIN).await.is_ok());
    }

    #[tokio::test]
    async fn a_block_root_is_refused_when_optimistic_or_not_finalized() {
        let fake = Fake::start(false, false).await;
        let client = BeaconClient::new(fake.beacon_url());
        let root = B256::repeat_byte(7);
        let path = "/eth/v1/beacon/blocks/finalized/root";
        let answer = |optimistic: bool, finalized: bool| {
            json!({"execution_optimistic": optimistic, "finalized": finalized, "data": {"root": root}})
                .to_string()
        };
        fake.answer(path, "200 OK", answer(false, true));
        assert_eq!(client.block_root("finalized").await, Ok(root));
        fake.answer(path, "200 OK", answer(true, true));
        assert_eq!(client.block_root("finalized").await, Err(SourceError::Optimistic));
        fake.answer(path, "200 OK", answer(false, false));
        assert_eq!(client.block_root("finalized").await, Err(SourceError::NotFinalized));
        fake.answer("/eth/v1/beacon/blocks/head/root", "200 OK", answer(false, false));
        assert_eq!(client.block_root("head").await, Ok(root));
    }

    #[tokio::test]
    async fn the_quorum_start_checks_each_source_genesis() {
        let pins = pins_369();
        let ok = pinned_source(false).await;
        let unread = Fake::start(false, false).await;
        let wrong = Fake::start(false, false).await;
        let mut genesis = genesis_json(&pins);
        genesis["data"]["genesis_time"] = n(1);
        wrong.answer(GENESIS_PATH, "200 OK", genesis.to_string());
        let clients = |fakes: &[&Fake]| -> Vec<BeaconClient> {
            fakes.iter().map(|f| BeaconClient::new(f.beacon_url())).collect()
        };

        assert_eq!(check_quorum_start(&clients(&[&ok]), &pins).await.unwrap(), Vec::<usize>::new());
        assert_eq!(check_quorum_start(&clients(&[&unread]), &pins).await.unwrap(), vec![0]);
        assert_eq!(check_quorum_start(&clients(&[&ok, &unread]), &pins).await.unwrap(), vec![1]);

        let logs = crate::testing::logs::capture(tracing::Level::WARN);
        assert_eq!(check_quorum_start(&clients(&[&unread, &ok]), &pins).await.unwrap(), vec![0]);
        assert!(logs.text().contains("could not check which chain"), "{}", logs.text());

        let err = check_quorum_start(&clients(&[&ok, &wrong]), &pins).await.unwrap_err();
        let text = err.to_string();
        assert!(text.contains("not on the configured chain"), "{text}");
        assert!(text.contains("http://127.0.0.1"), "{text}");
        let err = check_quorum_start(&clients(&[&unread, &wrong]), &pins).await.unwrap_err();
        assert!(err.to_string().contains("http://127.0.0.1"), "{err}");
    }

    #[tokio::test]
    async fn the_quorum_start_does_not_check_the_fork_schedule() {
        let pins = pins_369();
        let fake = Fake::start(false, false).await;
        fake.answer(GENESIS_PATH, "200 OK", genesis_json(&pins).to_string());
        let mut schedule = fork_schedule_json(&pins);
        schedule["data"][3]["epoch"] = n(4);
        fake.answer(FORK_SCHEDULE_PATH, "200 OK", schedule.to_string());
        assert_eq!(
            check_quorum_start(&[BeaconClient::new(fake.beacon_url())], &pins).await.unwrap(),
            Vec::<usize>::new()
        );
    }

    #[tokio::test]
    async fn genesis_and_fork_schedule_are_read_and_checked_against_the_pins() {
        let pins = pins_369();
        let fake = pinned_source(false).await;
        let client = BeaconClient::new(fake.beacon_url());
        let genesis = client.genesis().await.unwrap();
        assert_eq!(genesis.genesis_validators_root, pins.genesis_validators_root);
        assert_eq!(genesis.genesis_fork_version, [0, 0, 3, 0x69]);
        let schedule = client.fork_schedule().await.unwrap();
        assert_eq!(schedule.len(), 6);
        assert_eq!(check_pins(&genesis, &schedule, &pins), Ok(()));

        let testnet = reth_pulsechain_forks::network::pulsechain_network(943).unwrap().beacon;
        assert_eq!(
            check_pins(&genesis, &schedule, &testnet),
            Err(PinError::GenesisValidatorsRoot {
                got: pins.genesis_validators_root,
                want: testnet.genesis_validators_root,
            })
        );
        let late = Genesis { genesis_time: pins.genesis_time + 1, ..genesis };
        assert_eq!(
            check_pins(&late, &schedule, &pins),
            Err(PinError::GenesisTime { got: pins.genesis_time + 1, want: pins.genesis_time })
        );
        let other = Genesis { genesis_fork_version: [0, 0, 0, 1], ..genesis };
        assert!(matches!(
            check_pins(&other, &schedule, &pins),
            Err(PinError::GenesisForkVersion { got: [0, 0, 0, 1], .. })
        ));

        // Deneb scheduled at a real epoch, or Capella at another epoch, is another chain.
        let mut deneb = schedule.clone();
        deneb[4].epoch = 100_000;
        let err = check_pins(&genesis, &deneb, &pins).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the fork schedule [0x00000369@0, 0x0000036a@1, 0x0000036b@2, 0x0000036c@3, \
             0xffffffff@100000] is not the pinned [0x00000369@0, 0x0000036a@1, 0x0000036b@2, \
             0x0000036c@3]"
        );
        let mut moved = schedule.clone();
        moved[3].epoch = 4;
        assert!(matches!(check_pins(&genesis, &moved, &pins), Err(PinError::ForkSchedule { .. })));
        let missing = &schedule[..3];
        assert!(matches!(check_pins(&genesis, missing, &pins), Err(PinError::ForkSchedule { .. })));
    }

    #[test]
    fn light_client_events_parse_only_on_a_light_client_stream() {
        let (_, _, _, updates) = capella_case();
        let update = &updates[0].0;
        let lc = Topics::LightClient(Preset::MINIMAL);
        let block =
            |event: &str, kind| format!("event: {event}\ndata: {}\n\n", update_json(update, kind));
        let optimistic = block("light_client_optimistic_update", UpdateKind::Optimistic);
        let finality = block("light_client_finality_update", UpdateKind::Finality);
        assert_eq!(
            parse_sse_block(&optimistic, lc),
            Some(Event::OptimisticUpdate(Box::new(as_kind(update, UpdateKind::Optimistic))))
        );
        assert_eq!(
            parse_sse_block(&finality, lc),
            Some(Event::FinalityUpdate(Box::new(as_kind(update, UpdateKind::Finality))))
        );
        assert_eq!(parse_sse_block(&optimistic, Topics::Head), None);
        assert_eq!(parse_sse_block(&finality, Topics::Head), None);
        let head = "event: head\ndata: {\"block\":\"0x1111111111111111111111111111111111111111111111111111111111111111\"}\n\n";
        assert_eq!(parse_sse_block(head, lc), None);
        assert_eq!(parse_sse_block("event: finalized_checkpoint\ndata: {}\n\n", lc), None);
        // A committee of another preset's size does not parse.
        assert_eq!(parse_sse_block(&optimistic, Topics::LightClient(Preset::PULSECHAIN)), None);
    }

    #[tokio::test]
    async fn a_light_client_event_stream_yields_updates() {
        let (_, _, _, updates) = capella_case();
        let update = &updates[0].0;
        let fake = Fake::start(true, false).await;
        let client = BeaconClient::new(fake.beacon_url());
        let topics = Topics::LightClient(Preset::MINIMAL);
        let mut events = client.events_of(topics, Duration::from_secs(5)).await.unwrap();
        fake.send_event("light_client_finality_update", &update_json(update, UpdateKind::Finality));
        let got = tokio::time::timeout(Duration::from_secs(5), events.next_event()).await.unwrap();
        assert_eq!(
            got,
            Some(Event::FinalityUpdate(Box::new(as_kind(update, UpdateKind::Finality))))
        );
    }

    #[tokio::test]
    async fn the_start_passes_with_one_light_client_source() {
        let (plain, served, anchor) =
            (pinned_source(false).await, pinned_source(true).await, pinned_anchor().await);
        let logs = crate::testing::logs::capture(tracing::Level::WARN);
        let started = start(&[&plain, &served], &anchor).await.unwrap();
        // With no checkpoint the anchor decides the first committee, and the log says so.
        let text = logs.text();
        assert!(
            text.contains("the first sync committee trusts the anchor's finalized root"),
            "{text}"
        );
        let (root, _) = real_369_bootstrap_json();
        assert_eq!(started.sources, vec![0, 1]);
        assert_eq!(started.origin, StoreOrigin::Bootstrap { anchor_root: root });
        assert_eq!(started.store.period(), 1363);
        assert_eq!(started.store.finalized_header().beacon.hash_tree_root(), root);
    }

    #[tokio::test]
    async fn a_404_on_every_source_fails_the_start_naming_the_endpoint_and_hosts() {
        let (a, b, anchor) =
            (pinned_source(false).await, pinned_source(false).await, pinned_anchor().await);
        let err = start(&[&a, &b], &anchor).await.unwrap_err();
        assert!(
            matches!(err, SyncCommitteeStartError::NotServed { endpoint: BOOTSTRAP_PATH, .. }),
            "{err}"
        );
        let text = err.to_string();
        let one = "http://127.0.0.1: http status 404";
        assert!(
            text.contains(&format!("{BOOTSTRAP_PATH}: {one}; {one}. Enable --light-client-server")),
            "{text}"
        );
        assert!(text.contains("--head.verify=quorum"), "{text}");
    }

    /// The real 369 store, as a restart loads it from its file.
    fn saved_store() -> LightClientStore {
        let (root, _) = real_369_bootstrap_json();
        let bootstrap = Real369::load().bootstrap();
        LightClientStore::bootstrap(Preset::PULSECHAIN, pins_369(), root, &bootstrap).unwrap()
    }

    /// A restart with a saved store does not ask the anchor anything and does not bootstrap: the
    /// anchor here answers nothing, and would fail the pins.
    #[tokio::test]
    async fn a_saved_store_starts_without_the_anchor_or_a_bootstrap() {
        let (source, anchor) = (pinned_source(true).await, Fake::start(false, true).await);
        let clients = [BeaconClient::new(source.beacon_url())];
        let started = check_sync_committee_start(
            &clients,
            &BeaconClient::new(anchor.anchor_url()),
            pins_369(),
            Preset::PULSECHAIN,
            StartFrom::Saved(Box::new(saved_store())),
            SystemTime::now(),
        )
        .await
        .unwrap();
        assert_eq!(started.origin, StoreOrigin::Saved);
        assert_eq!(started.sources, vec![0]);
        assert_eq!(started.store.period(), 1363);
        assert!(anchor.state.lock().calls.is_empty(), "the anchor was asked");
        let (root, _) = real_369_bootstrap_json();
        assert_eq!(source.calls(&format!("{BOOTSTRAP_PATH}/{root:#x}")), 0);
        assert_eq!(source.calls(GENESIS_PATH), 1);
        assert_eq!(source.calls(UPDATES_PATH), 1);
    }

    /// A saved store still needs a source that serves `updates`, and sources that match the pins.
    #[tokio::test]
    async fn a_saved_store_still_needs_updates_and_pinned_sources() {
        let anchor = BeaconClient::new(Fake::start(false, true).await.anchor_url());
        let start_saved = async |source: &Fake| {
            let clients = [BeaconClient::new(source.beacon_url())];
            let pins = pins_369();
            check_sync_committee_start(
                &clients,
                &anchor,
                pins,
                Preset::PULSECHAIN,
                StartFrom::Saved(Box::new(saved_store())),
                SystemTime::now(),
            )
            .await
            .unwrap_err()
        };
        let served = pinned_source(true).await;
        served.answer(REAL_PERIOD_UPDATES, "404 Not Found", "{}");
        assert!(matches!(
            start_saved(&served).await,
            SyncCommitteeStartError::NotServed { endpoint: UPDATES_PATH, .. }
        ));
        let unpinned = Fake::start(false, false).await;
        assert!(matches!(start_saved(&unpinned).await, SyncCommitteeStartError::NoSource { .. }));
    }

    #[tokio::test]
    async fn a_source_without_updates_fails_the_start_naming_the_updates_endpoint() {
        let (served, anchor) = (pinned_source(true).await, pinned_anchor().await);
        served.answer(REAL_PERIOD_UPDATES, "501 Not Implemented", "{\"code\":501}");
        let err = start(&[&served], &anchor).await.unwrap_err();
        assert_eq!(
            err,
            SyncCommitteeStartError::NotServed {
                endpoint: UPDATES_PATH,
                sources: "http://127.0.0.1: http status 501".into(),
            }
        );
    }

    #[tokio::test]
    async fn a_source_with_a_wrong_genesis_validators_root_is_dropped_and_named() {
        let logs = crate::testing::logs::capture(tracing::Level::ERROR);
        let (wrong, served, anchor) =
            (pinned_source(true).await, pinned_source(true).await, pinned_anchor().await);
        let mut genesis = genesis_json(&pins_369());
        genesis["data"]["genesis_validators_root"] = json!(B256::repeat_byte(1));
        serve_pins(&wrong, &genesis, &fork_schedule_json(&pins_369()));
        let started = start(&[&wrong, &served], &anchor).await.unwrap();
        assert_eq!(started.sources, vec![1]);
        let text = logs.text();
        assert!(
            text.contains(
                "the beacon source does not match the pinned chain values; it is dropped"
            ),
            "{text}"
        );
        assert!(text.contains("source=\"http://127.0.0.1\""), "{text}");
        assert!(
            text.contains(&format!("genesis_validators_root {}", B256::repeat_byte(1))),
            "{text}"
        );

        // With no source left, the node does not start.
        let err = start(&[&wrong], &anchor).await.unwrap_err();
        let want = format!(
            "no beacon source matches the pinned chain values: http://127.0.0.1: \
             genesis_validators_root {} is not the pinned {}",
            B256::repeat_byte(1),
            pins_369().genesis_validators_root
        );
        assert_eq!(err.to_string(), want);
    }

    /// A source that does not answer may be honest and only slow: it is kept, and the follower
    /// checks its pins again before it uses it. The start still needs one source that matches.
    #[tokio::test]
    async fn a_source_that_does_not_answer_the_pins_is_kept_unchecked() {
        let logs = crate::testing::logs::capture(tracing::Level::WARN);
        let (silent, served, anchor) =
            (Fake::start(false, false).await, pinned_source(true).await, pinned_anchor().await);
        let started = start(&[&silent, &served], &anchor).await.unwrap();
        assert_eq!(started.sources, vec![0, 1]);
        assert_eq!(started.unchecked, vec![0]);
        let text = logs.text();
        assert!(
            text.contains(
                "the beacon source did not answer the pinned chain values; it is kept and \
                 checked again before it is used"
            ),
            "{text}"
        );
        assert!(!text.contains("does not match"), "{text}");
        let (root, _) = real_369_bootstrap_json();
        assert_eq!(silent.calls(&format!("{BOOTSTRAP_PATH}/{root:#x}")), 0);
        assert_eq!(started.unchecked_positions(), vec![0]);

        // A dropped source moves the follower's indices: the unchecked one is second there.
        let wrong = pinned_source(true).await;
        let mut genesis = genesis_json(&pins_369());
        genesis["data"]["genesis_time"] = n(1);
        serve_pins(&wrong, &genesis, &fork_schedule_json(&pins_369()));
        let started = start(&[&served, &wrong, &silent], &anchor).await.unwrap();
        assert_eq!((started.sources.clone(), started.unchecked.clone()), (vec![0, 2], vec![2]));
        assert_eq!(started.unchecked_positions(), vec![1]);
        let err = start(&[&silent], &anchor).await.unwrap_err();
        assert_eq!(
            err,
            SyncCommitteeStartError::NoSource {
                sources: format!("http://127.0.0.1: {GENESIS_PATH}: http status 404"),
            }
        );
    }

    #[tokio::test]
    async fn an_anchor_that_differs_from_the_pins_stops_the_start() {
        let (served, anchor) = (pinned_source(true).await, pinned_anchor().await);
        let mut schedule = fork_schedule_json(&pins_369());
        schedule["data"][3]["epoch"] = n(4);
        serve_pins(&anchor, &genesis_json(&pins_369()), &schedule);
        let err = start(&[&served], &anchor).await.unwrap_err();
        assert!(
            matches!(&err, SyncCommitteeStartError::AnchorPins { host, error: PinError::ForkSchedule { .. } } if host == "http://127.0.0.1"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_source_that_sends_too_much_data_is_not_used() {
        let (flood, served, anchor) =
            (pinned_source(true).await, pinned_source(true).await, pinned_anchor().await);
        let (root, bootstrap) = real_369_bootstrap_json();
        let mut padded = bootstrap;
        padded["padding"] = json!("x".repeat(MAX_LIGHT_CLIENT_BODY));
        flood.answer(&format!("{BOOTSTRAP_PATH}/{root:#x}"), "200 OK", padded.to_string());
        let started = start(&[&flood, &served], &anchor).await.unwrap();
        assert_eq!(started.store.finalized_header().beacon.hash_tree_root(), root);

        let err = start(&[&flood], &anchor).await.unwrap_err();
        assert_eq!(
            err,
            SyncCommitteeStartError::NotServed {
                endpoint: BOOTSTRAP_PATH,
                sources: "http://127.0.0.1: response body too large".into(),
            }
        );
    }

    #[tokio::test]
    async fn a_bootstrap_that_does_not_prove_into_the_anchor_root_is_not_used() {
        let (forged, anchor) = (pinned_source(true).await, pinned_anchor().await);
        let (root, mut bootstrap) = real_369_bootstrap_json();
        bootstrap["data"]["current_sync_committee_branch"][0] = json!(B256::ZERO);
        forged.answer(&format!("{BOOTSTRAP_PATH}/{root:#x}"), "200 OK", bootstrap.to_string());
        let err = start(&[&forged], &anchor).await.unwrap_err();
        let state_root = Real369::load().bootstrap().header.beacon.state_root;
        assert_eq!(
            err,
            SyncCommitteeStartError::NotServed {
                endpoint: BOOTSTRAP_PATH,
                sources: format!(
                    "http://127.0.0.1: the current sync committee branch does not prove into \
                     state root {state_root}"
                ),
            }
        );
    }
}
