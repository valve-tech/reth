//! The trusted roots that a light client's first store starts from: the chain's pin in the
//! network table with the bootstrap that ships at it, or an operator's root. reth-lite and the
//! light-client data server both start from one.

use crate::{
    json::parse_bootstrap,
    sync_committee::{LightClientBootstrap, Preset},
};
use alloy_primitives::B256;
use reth_pulsechain_forks::network::{
    beacon_network, BeaconCheckpoint, PulsechainBeacon, ETHEREUM_MAINNET_CHAIN_ID, SEPOLIA_CHAIN_ID,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The oldest [`Checkpoint`] a first store starts from on `PulseChain`, by its slot. See
/// [`max_checkpoint_age`] for every chain.
///
/// An old root is a risk. The older it is, the more past committees a hostile source can choose
/// from to sign a made-up chain of rotations, and sync-committee members are not slashed for
/// that. A month gives each release's pin a month of use and keeps the catch-up to about 32
/// periods: two or three `updates` requests.
///
/// The limit does not come from what the sources keep. lighthouse-pulse keeps less than the
/// spec's `MIN_EPOCHS_FOR_BLOCK_REQUESTS` (about 122 days). It builds a bootstrap from the block's
/// state, which a checkpoint-synced node deletes about one epoch after the block is finalized,
/// so a pin's bootstrap ships in the binary ([`shipped_bootstrap`]). It keeps the best update of
/// each period with no pruning, but only for periods it imported with `--light-client-server`
/// on, so the catch-up needs a source whose server ran since the checkpoint's period.
pub const MAX_CHECKPOINT_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The oldest checkpoint, or saved store, a first store of the chain of `pins` starts from.
///
/// On Ethereum it is inside the weak-subjectivity period of the Electra spec
/// (`compute_weak_subjectivity_period`): `256 + SAFETY_DECAY * T // (2 * delta * 100)` epochs,
/// where `T` is the total active balance and `delta = max(128 ETH, T // 65536)` is the churn
/// limit.
/// * Mainnet: about 34M ETH, so `delta = T // 65536` and the period is `256 + 10 * 65536 // 200 =
///   3532` epochs of 384 s, 15.7 days. The limit is 14 days.
/// * Sepolia: 60,918 ETH in 1873 active validators (finalized state, 2026-12-04), so `delta = 128
///   ETH` and the period is `256 + 609,180 // 25,600 = 279` epochs, 1.24 days. The limit is 1 day.
///
/// `PulseChain` keeps [`MAX_CHECKPOINT_AGE`] (30 days), past its [`ws_estimate`] of 3 days. A
/// start from a root older than the estimate does not serve until the finalized anchor agrees
/// with the store (see [`ws_estimate`]).
pub fn max_checkpoint_age(pins: &PulsechainBeacon) -> Duration {
    const DAY: u64 = 24 * 60 * 60;
    let ethereum = |chain_id| beacon_network(chain_id).map(|n| n.beacon.genesis_validators_root);
    let root = Some(pins.genesis_validators_root);
    if root == ethereum(ETHEREUM_MAINNET_CHAIN_ID) {
        Duration::from_secs(14 * DAY)
    } else if root == ethereum(SEPOLIA_CHAIN_ID) {
        Duration::from_secs(DAY)
    } else {
        MAX_CHECKPOINT_AGE
    }
}

/// The weak-subjectivity period of the chain of `pins`, rounded down. A store whose finalized
/// root is older than this, at a start or after no finality update for this long, is not
/// served until the finalized anchor reports the same root: the anchor check covers what the
/// checkpoint age limit ([`max_checkpoint_age`]) allows past it.
///
/// * Ethereum: as [`max_checkpoint_age`], 14 days on mainnet and 1 day on Sepolia.
/// * `PulseChain` runs Capella, so the phase0 `compute_weak_subjectivity_period` applies, with `D =
///   SAFETY_DECAY = 10`, `N` active validators, `t` the average and `T` the maximum effective
///   balance, the churn limit `delta = max(4, N // 65536)`, and `Delta = MAX_DEPOSITS *
///   SLOTS_PER_EPOCH = 512`. 369's finalized state on 2026-12-04 has `N = 46,540` and `t` about
///   31.9M PLS against `T = 32M`. So `T * (200 + 3D)` is less than `t * (200 + 12D)`, and the
///   period is `256 + max(N * (320t - 230T) // (600 * delta * (2t + T)), N * 230 // (600 *
///   Delta))`, which is `256 + max(577, 34) = 833` epochs of 320 s, 3.1 days. The churn constants
///   are mainnet's: the network's servers do not publish them. The estimate is 3 days.
pub fn ws_estimate(pins: &PulsechainBeacon) -> Duration {
    const DAY: u64 = 24 * 60 * 60;
    let age = max_checkpoint_age(pins);
    if age == MAX_CHECKPOINT_AGE {
        Duration::from_secs(3 * DAY)
    } else {
        age
    }
}

/// What an operator runs to get a fresh checkpoint root.
pub const REFRESH_HINT: &str = "crates/pulsechain/lite/scripts/checkpoint-root.sh <beacon-url> \
                                <check-url> in the reth source prints a recent finalized root \
                                and checks it against a second source";

/// A finalized beacon block root that a first store trusts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checkpoint {
    /// The chain's pin in the `PulseChain` network table.
    Pinned(BeaconCheckpoint),
    /// `--checkpoint`, an operator's root. Its slot comes from the bootstrap header it proves.
    Flag(B256),
}

impl Checkpoint {
    /// The trusted block root.
    pub const fn root(&self) -> B256 {
        match self {
            Self::Pinned(pin) => pin.root,
            Self::Flag(root) => *root,
        }
    }
}

/// Returns the age in days, rounded up, of the block at `slot` on the chain of `pins` when it is
/// older than [`max_checkpoint_age`] at `now`, and `None` when it is not.
pub fn stale_days(slot: u64, pins: &PulsechainBeacon, now: SystemTime) -> Option<u64> {
    let start = pins.genesis_time.saturating_add(slot.saturating_mul(pins.seconds_per_slot));
    let now = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let age_secs = now.saturating_sub(start);
    // Rounded up, so a refusal never names an age at the limit.
    (age_secs > max_checkpoint_age(pins).as_secs()).then(|| age_secs.div_ceil(86_400))
}

/// The bootstrap that ships with the binary at `root`, if one does.
///
/// A source may not serve a bootstrap at a pin: lighthouse-pulse builds one from the block's
/// state, and a node without `--reconstruct-historic-states` deletes that state at the next
/// finalization. So each pin ships with its bootstrap, made by
/// `crates/pulsechain/lite/scripts/checkpoint-bootstrap.py`. It is a source's answer like any
/// other: [`LightClientStore::bootstrap`](crate::sync_committee::LightClientStore::bootstrap)
/// checks it against the pinned root.
pub fn shipped_bootstrap(root: B256, preset: Preset) -> Option<LightClientBootstrap> {
    SHIPPED_BOOTSTRAPS
        .iter()
        .filter_map(|json| parse_bootstrap(json.as_bytes(), preset).ok())
        .find(|bootstrap| bootstrap.header.beacon.hash_tree_root() == root)
}

/// The bootstraps at the pins of the network table, as the beacon API gives them.
const SHIPPED_BOOTSTRAPS: [&str; 2] =
    [include_str!("../checkpoints/369.json"), include_str!("../checkpoints/1.json")];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_committee::LightClientStore;
    use reth_pulsechain_forks::network::{
        beacon_network, pulsechain_network, ETHEREUM_NETWORKS, PULSECHAIN_NETWORKS,
    };

    /// Each pin in the network table ships with its bootstrap, and the bootstrap proves a
    /// committee into the pinned root.
    #[test]
    fn every_pin_ships_a_bootstrap_that_proves_its_root() {
        let networks = PULSECHAIN_NETWORKS
            .iter()
            .map(|n| (n.chain_id, n.beacon, n.checkpoint))
            .chain(ETHEREUM_NETWORKS.iter().map(|n| (n.chain_id, n.beacon, n.checkpoint)));
        for (chain_id, beacon, pin) in networks {
            let Some(pin) = pin else { continue };
            let bootstrap = shipped_bootstrap(pin.root, Preset::MAINNET)
                .unwrap_or_else(|| panic!("chain {chain_id} ships no bootstrap"));
            let store =
                LightClientStore::bootstrap(Preset::MAINNET, beacon, pin.root, &bootstrap).unwrap();
            assert_eq!(store.finalized_header().beacon.slot, pin.slot);
        }
        // The 369 pin's execution block, as a public RPC gives it.
        let pin = pulsechain_network(369).unwrap().checkpoint;
        let execution = shipped_bootstrap(pin.unwrap().root, Preset::PULSECHAIN).unwrap().header;
        assert_eq!(execution.execution.block_number, 28_285_517);
        assert_eq!(
            execution.execution.block_hash,
            alloy_primitives::b256!(
                "0xf94d4bc09deff90c81d4e8f9423027abfca6cbd70e6626db75b7dd535889c765"
            )
        );
        // The mainnet pin's execution block, as a public RPC gives it.
        let pin = beacon_network(1).unwrap().checkpoint.unwrap();
        let execution = shipped_bootstrap(pin.root, Preset::MAINNET).unwrap().header.execution;
        assert_eq!(execution.block_number, 26_554_900);
        assert_eq!(
            execution.block_hash,
            alloy_primitives::b256!(
                "0x00575905ca03763ac075734122a4ad496b77e73ddc3389e584dcf75d34ed2b1a"
            )
        );
        assert!(shipped_bootstrap(B256::repeat_byte(7), Preset::PULSECHAIN).is_none());
    }

    /// A block at the limit is not stale; one a second older is, and its age is rounded up.
    #[test]
    fn a_checkpoint_past_the_limit_is_stale_by_whole_days() {
        let pins = pulsechain_network(369).unwrap().beacon;
        let at = |secs: u64| UNIX_EPOCH + Duration::from_secs(pins.genesis_time + 100 + secs);
        let limit = MAX_CHECKPOINT_AGE.as_secs();
        assert_eq!(stale_days(10, &pins, at(limit)), None);
        assert_eq!(stale_days(10, &pins, at(limit + 1)), Some(31));
        assert_eq!(stale_days(10, &pins, at(45 * 86_400)), Some(45));
        // A clock before the block is not an age.
        assert_eq!(stale_days(10, &pins, UNIX_EPOCH), None);
        // Ethereum's limits stay inside the weak-subjectivity period.
        for (chain_id, days) in [(1, 14), (11_155_111, 1)] {
            let pins = beacon_network(chain_id).unwrap().beacon;
            assert_eq!(max_checkpoint_age(&pins), Duration::from_secs(days * 86_400));
            let at = |secs: u64| UNIX_EPOCH + Duration::from_secs(pins.genesis_time + 120 + secs);
            assert_eq!(stale_days(10, &pins, at(days * 86_400)), None);
            assert_eq!(stale_days(10, &pins, at(days * 86_400 + 1)), Some(days + 1));
        }
        assert_eq!(max_checkpoint_age(&pins), MAX_CHECKPOINT_AGE);
        assert_eq!(ws_estimate(&pins), Duration::from_secs(3 * 86_400));
        for (chain_id, days) in [(1, 14), (11_155_111, 1)] {
            let pins = beacon_network(chain_id).unwrap().beacon;
            assert_eq!(ws_estimate(&pins), Duration::from_secs(days * 86_400));
        }
    }
}
