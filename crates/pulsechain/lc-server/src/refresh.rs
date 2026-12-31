//! Refreshes a checkpoint pin that is past its age limit, as reth-lite does. The anchor's finalized
//! root is taken only when a source on another host confirms it. The rules are shared with
//! reth-lite in the light-client crate; this module fetches the answers.

use crate::upstream::Upstream;
use futures::future::join_all;
use reth_pulsechain_forks::network::PulsechainBeacon;
use reth_pulsechain_light_client::refresh::{
    decide_confirmation, header_verdict, ConfirmFailure, ConfirmedRoot,
};

/// Confirms the anchor's finalized root with the beacon URLs whose genesis matches `pins`. A beacon
/// on the anchor's host is not counted: it is not independent of the anchor.
pub async fn confirm_pin_root(
    anchor: &Upstream,
    beacons: &[Upstream],
    pins: &PulsechainBeacon,
) -> Result<ConfirmedRoot, ConfirmFailure> {
    let root = anchor.finalized_root().await.map_err(|error| {
        ConfirmFailure::Unconfirmed(format!(
            "the anchor {} gave no finalized root: {error}",
            anchor.host()
        ))
    })?;
    let genesis = join_all(beacons.iter().map(|upstream| upstream.genesis_matches(pins))).await;
    let matched = (0..beacons.len()).filter(|&idx| genesis[idx]);
    let (independent, same_host): (Vec<usize>, Vec<usize>) =
        matched.partition(|&idx| !beacons[idx].same_host(anchor));
    let verdicts = join_all(independent.iter().map(|&idx| async move {
        let fetched = beacons[idx]
            .header_answer(root)
            .await
            .map_err(|error| format!("did not answer /eth/v1/beacon/headers/{root:#x}: {error}"));
        (idx, beacons[idx].host().to_owned(), header_verdict(fetched, root))
    }))
    .await;
    let same_host = same_host.iter().map(|&idx| beacons[idx].host().to_owned()).collect();
    decide_confirmation(root, verdicts, same_host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        archive::Archive,
        fake::{Answer, Fake, PRESET},
        server::{checkpoint_for_start, self_check_store, RunError},
        upstream::Beacons,
    };
    use alloy_primitives::B256;
    use reth_pulsechain_forks::network::{pulsechain_network, BeaconCheckpoint};
    use reth_pulsechain_light_client::{checkpoint::Checkpoint, sync_committee::BeaconBlockHeader};
    use serde_json::{json, Value};
    use std::time::{Duration, SystemTime};

    /// The pin's network, whose genesis the fakes serve.
    fn beacon_pins() -> PulsechainBeacon {
        pulsechain_network(369).unwrap().beacon
    }

    /// A header at `slot`, which the roots below hash.
    fn header(slot: u64) -> BeaconBlockHeader {
        BeaconBlockHeader {
            slot,
            proposer_index: 7,
            parent_root: B256::repeat_byte(1),
            state_root: B256::repeat_byte(2),
            body_root: B256::repeat_byte(3),
        }
    }

    /// The `headers/{root}` path of `root`.
    fn header_path(root: B256) -> String {
        format!("/eth/v1/beacon/headers/{root:#x}")
    }

    /// The beacon API's `headers/{root}` answer for `header`, given as `root`.
    fn header_answer(
        root: B256,
        header: &BeaconBlockHeader,
        finalized: bool,
        canonical: bool,
    ) -> Value {
        json!({
            "execution_optimistic": false,
            "finalized": finalized,
            "data": {
                "root": format!("{root:#x}"),
                "canonical": canonical,
                "header": { "message": {
                    "slot": header.slot.to_string(),
                    "proposer_index": header.proposer_index.to_string(),
                    "parent_root": format!("{:#x}", header.parent_root),
                    "state_root": format!("{:#x}", header.state_root),
                    "body_root": format!("{:#x}", header.body_root),
                } },
            }
        })
    }

    /// A source that gives `header` for `root`, finalized and canonical. Its host name is the
    /// caller's to choose, through [`Fake::upstream_as`].
    async fn confirming(root: B256, header: &BeaconBlockHeader) -> Fake {
        let fake = Fake::start(&beacon_pins()).await;
        fake.answer(&header_path(root), Answer::json(&header_answer(root, header, true, true)));
        fake
    }

    /// The anchor, whose finalized root is `root`.
    async fn anchor_with(root: B256) -> Fake {
        let anchor = Fake::start(&beacon_pins()).await;
        anchor.finalize(root);
        anchor
    }

    #[tokio::test]
    async fn two_independent_sources_confirm_the_anchor_root() {
        let h = header(100);
        let root = h.hash_tree_root();
        let anchor = anchor_with(root).await;
        let source = confirming(root, &h).await;
        let anchor_up = anchor.upstream_as("anchor.example");
        let beacons = [source.upstream_as("beacon.example")];
        let confirmed = confirm_pin_root(&anchor_up, &beacons, &beacon_pins()).await.unwrap();
        assert_eq!(confirmed.root, root);
        assert_eq!(confirmed.header, h);
        assert_eq!(confirmed.confirming, vec![0]);
    }

    #[tokio::test]
    async fn a_lagging_source_is_skipped_and_the_next_confirms() {
        let h = header(100);
        let root = h.hash_tree_root();
        let anchor = anchor_with(root).await;
        let lagging = Fake::start(&beacon_pins()).await;
        lagging.answer(&header_path(root), Answer::json(&header_answer(root, &h, false, true)));
        let source = confirming(root, &h).await;
        let beacons =
            [lagging.upstream_as("lagging.example"), source.upstream_as("beacon.example")];
        let confirmed =
            confirm_pin_root(&anchor.upstream_as("anchor.example"), &beacons, &beacon_pins())
                .await
                .unwrap();
        assert_eq!(confirmed.confirming, vec![1]);
    }

    #[tokio::test]
    async fn a_disagreeing_source_refuses_even_beside_a_confirming_one() {
        let h = header(100);
        let root = h.hash_tree_root();
        let anchor = anchor_with(root).await;
        let other = Fake::start(&beacon_pins()).await;
        // Finalized and canonical, but the header is for another root.
        let wrong = B256::repeat_byte(9);
        other.answer(&header_path(root), Answer::json(&header_answer(wrong, &h, true, true)));
        let source = confirming(root, &h).await;
        let beacons = [other.upstream_as("other.example"), source.upstream_as("beacon.example")];
        let failure =
            confirm_pin_root(&anchor.upstream_as("anchor.example"), &beacons, &beacon_pins())
                .await
                .unwrap_err();
        assert!(matches!(failure, ConfirmFailure::Disagrees(_)), "{failure:?}");
    }

    #[tokio::test]
    async fn a_source_on_the_anchors_host_does_not_confirm() {
        let h = header(100);
        let root = h.hash_tree_root();
        let anchor = anchor_with(root).await;
        // Same host name as the anchor: it would confirm, but it is not independent.
        let same = confirming(root, &h).await;
        let beacons = [same.upstream_as("anchor.example")];
        let failure =
            confirm_pin_root(&anchor.upstream_as("anchor.example"), &beacons, &beacon_pins())
                .await
                .unwrap_err();
        let ConfirmFailure::Unconfirmed(reason) = failure else { panic!("{failure:?}") };
        assert!(reason.contains("on the anchor's host, so not independent"), "{reason}");
        // The source on the anchor's host is never asked for the header.
        assert_eq!(same.calls(&header_path(root)), 0);
    }

    #[tokio::test]
    async fn all_silent_sources_refuse_the_root_as_unconfirmed() {
        let h = header(100);
        let root = h.hash_tree_root();
        let anchor = anchor_with(root).await;
        // Answers nothing for the header.
        let silent = Fake::start(&beacon_pins()).await;
        let beacons = [silent.upstream_as("silent.example")];
        let failure =
            confirm_pin_root(&anchor.upstream_as("anchor.example"), &beacons, &beacon_pins())
                .await
                .unwrap_err();
        let ConfirmFailure::Unconfirmed(reason) = failure else { panic!("{failure:?}") };
        assert!(reason.contains("did not answer /eth/v1/beacon/headers/"), "{reason}");
        assert!(reason.contains("no source off the anchor's host confirmed"), "{reason}");
    }

    #[tokio::test]
    async fn an_optimistic_header_answer_is_not_a_confirmation() {
        let h = header(100);
        let root = h.hash_tree_root();
        let anchor = anchor_with(root).await;
        let source = Fake::start(&beacon_pins()).await;
        let mut answer = header_answer(root, &h, true, true);
        answer["execution_optimistic"] = json!(true);
        source.answer(&header_path(root), Answer::json(&answer));
        let beacons = [source.upstream_as("beacon.example")];
        let failure =
            confirm_pin_root(&anchor.upstream_as("anchor.example"), &beacons, &beacon_pins())
                .await
                .unwrap_err();
        let ConfirmFailure::Unconfirmed(reason) = failure else { panic!("{failure:?}") };
        assert!(reason.contains("the answer says it is optimistic"), "{reason}");
    }

    #[tokio::test]
    async fn a_flag_sent_as_a_string_or_not_at_all_is_read() {
        let h = header(100);
        let root = h.hash_tree_root();
        let anchor = anchor_with(root).await;
        let as_string = Fake::start(&beacon_pins()).await;
        let mut answer = header_answer(root, &h, true, true);
        answer["execution_optimistic"] = json!("false");
        as_string.answer(&header_path(root), Answer::json(&answer));
        let sources = [as_string.upstream_as("beacon.example")];
        let confirmed =
            confirm_pin_root(&anchor.upstream_as("anchor.example"), &sources, &beacon_pins())
                .await
                .unwrap();
        assert_eq!(confirmed.confirming, vec![0]);
        let missing = Fake::start(&beacon_pins()).await;
        let mut answer = header_answer(root, &h, true, true);
        answer.as_object_mut().unwrap().remove("execution_optimistic");
        missing.answer(&header_path(root), Answer::json(&answer));
        let sources = [missing.upstream_as("beacon.example")];
        let confirmed =
            confirm_pin_root(&anchor.upstream_as("anchor.example"), &sources, &beacon_pins())
                .await
                .unwrap();
        assert_eq!(confirmed.confirming, vec![0]);
    }

    #[tokio::test]
    async fn a_confirmed_root_with_no_bootstrap_is_refused_at_the_self_check() {
        let h = header(100);
        let root = h.hash_tree_root();
        let anchor = anchor_with(root).await;
        let source = confirming(root, &h).await;
        let anchor_up = anchor.upstream_as("anchor.example");
        let sources = vec![source.upstream_as("beacon.example")];
        let confirmed = confirm_pin_root(&anchor_up, &sources, &beacon_pins()).await.unwrap();
        assert_eq!(confirmed.root, root);
        // The source confirms the header but serves no block, so no bootstrap can be built.
        let datadir = tempfile::tempdir().unwrap();
        let archive =
            Archive::open(datadir.path(), 369, PRESET, beacon_pins(), None).await.unwrap();
        let beacons = Beacons::new(PRESET, beacon_pins(), sources);
        let err = self_check_store(
            Checkpoint::Flag(confirmed.root),
            &archive,
            &anchor_up,
            &beacons,
            SystemTime::now(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RunError::Checkpoint { .. }), "{err}");
    }

    #[tokio::test]
    async fn a_fresh_pin_needs_no_refresh_and_asks_no_source() {
        let pins = beacon_pins();
        let anchor = anchor_with(B256::repeat_byte(5)).await;
        let slot = 1_000_000;
        let taken = "2026-12-30";
        let pin = BeaconCheckpoint { root: B256::repeat_byte(4), slot, taken };
        let now = SystemTime::UNIX_EPOCH +
            Duration::from_secs(pins.genesis_time + slot * pins.seconds_per_slot + 3600);
        let beacons = Beacons::new(PRESET, pins, vec![anchor.upstream_as("beacon.example")]);
        let checkpoint = checkpoint_for_start(
            Checkpoint::Pinned(pin),
            &anchor.upstream_as("anchor.example"),
            &beacons,
            now,
        )
        .await
        .unwrap();
        assert_eq!(checkpoint, Checkpoint::Pinned(pin));
        assert_eq!(anchor.calls("/eth/v1/beacon/blocks/finalized/root"), 0);
    }
}
