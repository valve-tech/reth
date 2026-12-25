//! One table entry per `PulseChain` network.
//!
//! Code that needs a per-network value looks it up here by chain ID, through
//! [`pulsechain_network`]. A new `PulseChain` network is one new entry in
//! [`PULSECHAIN_NETWORKS`], plus its chain spec static and hardfork list.
//!
//! Lookups go by chain ID, not by the hardfork list in a chain spec. A chain
//! spec read from a genesis file has no `PrimordialPulse` entry, but the node
//! still treats chain 369 or 943 as `PulseChain`.

use alloy_primitives::{b256, B256};
use reth_ethereum_forks::ChainHardforks;

use crate::{
    chainspec::{PULSECHAIN_MAINNET_CHAIN_ID, PULSECHAIN_TESTNET_V4_CHAIN_ID},
    hardfork::{
        PulsechainHardfork, PRIMORDIAL_PULSE_MAINNET_BLOCK, PRIMORDIAL_PULSE_MAINNET_TIMESTAMP,
        PRIMORDIAL_PULSE_TESTNET_V4_BLOCK, PRIMORDIAL_PULSE_TESTNET_V4_TIMESTAMP,
    },
};

/// The per-network values of one `PulseChain` network.
#[derive(Debug, Clone, Copy)]
pub struct PulsechainNetwork {
    /// The chain ID after `PrimordialPulse`.
    pub chain_id: u64,
    /// The `PrimordialPulse` block. Blocks below it are Ethereum blocks.
    pub primordial_pulse_block: u64,
    /// The timestamp of the `PrimordialPulse` block.
    pub primordial_pulse_timestamp: u64,
    /// The block gas limit the payload builder targets when `--builder.gaslimit` is unset.
    ///
    /// This is the live network's gas limit. reth's own default for a chain it does not
    /// name is 36M, which would vote the limit away from it.
    pub default_gas_limit: u64,
    /// The forks this binary implements for the network, with their activations.
    ///
    /// The chain spec parser refuses a spec for this chain ID whose forks differ.
    pub hardforks: fn() -> ChainHardforks,
    /// The beacon chain's genesis and fork schedule.
    pub beacon: PulsechainBeacon,
    /// A finalized beacon block that reth-lite's first sync-committee bootstrap trusts, or `None`
    /// when no beacon source for the chain was reachable to take one.
    pub checkpoint: Option<BeaconCheckpoint>,
}

/// A finalized beacon block root, pinned as a light client's trust root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconCheckpoint {
    /// The beacon block root.
    pub root: B256,
    /// The block's slot. Its age decides whether the pin is still usable.
    pub slot: u64,
    /// The UTC date the root was read, as `YYYY-MM-DD`.
    pub taken: &'static str,
}

/// A beacon-chain fork, in activation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BeaconFork {
    /// The genesis fork.
    Phase0,
    /// Adds the sync committee.
    Altair,
    /// Adds the execution payload.
    Bellatrix,
    /// Adds withdrawals to the execution payload.
    Capella,
    /// Adds blobs: the execution payload header gains `blob_gas_used` and `excess_blob_gas`.
    Deneb,
    /// Adds execution requests. The `BeaconState` grows past 32 fields, so the light-client
    /// state branches are one level deeper.
    Electra,
    /// Adds peer data-availability sampling. The light-client types are Electra's.
    Fulu,
    /// Adds enshrined proposer-builder separation: the beacon block carries a bid, not the
    /// execution payload, and a light-client header carries only the execution block hash.
    Gloas,
}

/// One beacon fork with its fork version and first epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconForkActivation {
    /// The fork.
    pub fork: BeaconFork,
    /// The fork version that goes into the signing domain from `epoch` on.
    pub version: [u8; 4],
    /// The first epoch of the fork.
    pub epoch: u64,
}

/// The beacon-chain values a light client checks sync-committee signatures with.
///
/// The `PulseChain` values come from the lighthouse-pulse network configs and `genesis.ssz`. The
/// 369 values also match `checkpoint.pulsechain.com` (`/eth/v1/beacon/genesis` and
/// `/eth/v1/config/fork_schedule`, read 2026-11-23). Neither `PulseChain` network schedules
/// Deneb. The Ethereum values are in [`ETHEREUM_NETWORKS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PulsechainBeacon {
    /// The root of the genesis validator set. Every signing domain includes it.
    pub genesis_validators_root: B256,
    /// The start of slot 0, in seconds since the Unix epoch.
    pub genesis_time: u64,
    /// `SECONDS_PER_SLOT`: 10 on `PulseChain`, 12 on Ethereum.
    pub seconds_per_slot: u64,
    /// Every fork the chain schedules, oldest first. The first entry is `Phase0` at epoch 0.
    pub forks: &'static [BeaconForkActivation],
}

impl PulsechainBeacon {
    /// Returns the fork that is active at `epoch`.
    pub fn fork_at_epoch(&self, epoch: u64) -> &BeaconForkActivation {
        self.forks.iter().rev().find(|fork| fork.epoch <= epoch).unwrap_or(&self.forks[0])
    }
}

/// Every `PulseChain` network this node knows.
///
/// Refresh each [`PulsechainNetwork::checkpoint`] for every release. reth-lite refuses a
/// checkpoint older than its age limit (30 days), so a release with an old pin cannot start a new
/// `--head.verify=sync-committee` node without `--checkpoint`. Run
/// `crates/pulsechain/lite/scripts/checkpoint-root.sh -o
/// crates/pulsechain/light-client/checkpoints/<chain>.json <beacon-url> <check-url>` against two
/// independent beacon sources of the chain. It prints a finalized root, its slot, the date and
/// the header fields. It checks that the block and the finalized state hash to the root, and that
/// the second source calls the root finalized with the same header. It then writes the
/// light-client bootstrap at the root, which reth-lite ships. Replace the entry and its comment,
/// with both sources, and the header fields in reth-lite's
/// `the_369_checkpoint_is_the_root_of_its_header` test.
pub const PULSECHAIN_NETWORKS: [PulsechainNetwork; 2] = [
    PulsechainNetwork {
        chain_id: PULSECHAIN_MAINNET_CHAIN_ID,
        primordial_pulse_block: PRIMORDIAL_PULSE_MAINNET_BLOCK,
        primordial_pulse_timestamp: PRIMORDIAL_PULSE_MAINNET_TIMESTAMP,
        default_gas_limit: 45_000_000,
        hardforks: PulsechainHardfork::mainnet,
        beacon: PulsechainBeacon {
            genesis_validators_root: b256!(
                "0x3357ba0018a2582aeabe4ae847aa17d50a3a99aaeb66293c01f80a83aecd0c90"
            ),
            genesis_time: 1_683_785_555,
            seconds_per_slot: 10,
            forks: &[
                BeaconForkActivation {
                    fork: BeaconFork::Phase0,
                    version: 0x0000_0369_u32.to_be_bytes(),
                    epoch: 0,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Altair,
                    version: 0x0000_036a_u32.to_be_bytes(),
                    epoch: 1,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Bellatrix,
                    version: 0x0000_036b_u32.to_be_bytes(),
                    epoch: 2,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Capella,
                    version: 0x0000_036c_u32.to_be_bytes(),
                    epoch: 3,
                },
            ],
        },
        // Read from `https://checkpoint.pulsechain.com` on 2026-12-21 with
        // `lite/scripts/checkpoint-root.sh`: the finalized root (epoch 356517), its block, and
        // the SSZ of `/eth/v2/debug/beacon/states/finalized` (slot 11408544). Checkpointz does
        // not serve `headers`, so the script hashed the root again from the header, with the
        // body root from the state's `latest_block_header`. That state hashes to the block's
        // state root, and `light-client/checkpoints/369.json` is the bootstrap built from it
        // (execution block 28365181, whose hash `https://rpc.pulsechain.com` gives too). A
        // second, independent beacon node, `https://pulsechain-beacon-api.publicnode.com`,
        // answers `headers/{root}` with `finalized: true`, `canonical: true` and the same header
        // fields.
        checkpoint: Some(BeaconCheckpoint {
            root: b256!("0x29e51b4359f9af520eae19a6def8245dbbcb436d770e3373fd1e74e55b65776e"),
            slot: 11_408_544,
            taken: "2026-12-21",
        }),
    },
    PulsechainNetwork {
        chain_id: PULSECHAIN_TESTNET_V4_CHAIN_ID,
        primordial_pulse_block: PRIMORDIAL_PULSE_TESTNET_V4_BLOCK,
        primordial_pulse_timestamp: PRIMORDIAL_PULSE_TESTNET_V4_TIMESTAMP,
        default_gas_limit: 30_000_000,
        hardforks: PulsechainHardfork::testnet_v4,
        beacon: PulsechainBeacon {
            genesis_validators_root: b256!(
                "0xd81664ba97279a6fa0832041b4aee6009172b4750a99467ff670a9faf3a34e64"
            ),
            genesis_time: 1_681_356_369,
            seconds_per_slot: 10,
            forks: &[
                BeaconForkActivation {
                    fork: BeaconFork::Phase0,
                    version: 0x0000_0943_u32.to_be_bytes(),
                    epoch: 0,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Altair,
                    version: 0x0000_0944_u32.to_be_bytes(),
                    epoch: 1,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Bellatrix,
                    version: 0x0000_0945_u32.to_be_bytes(),
                    epoch: 2,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Capella,
                    version: 0x0000_0946_u32.to_be_bytes(),
                    epoch: 4200,
                },
            ],
        },
        // No 943 beacon source was reachable to take a root from.
        checkpoint: None,
    },
];

/// Returns the `PulseChain` network with `chain_id`, or `None` for any other chain.
pub fn pulsechain_network(chain_id: u64) -> Option<&'static PulsechainNetwork> {
    PULSECHAIN_NETWORKS.iter().find(|network| network.chain_id == chain_id)
}

/// The beacon values of one chain that reth-lite follows, `PulseChain` or Ethereum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconNetwork {
    /// The execution chain ID.
    pub chain_id: u64,
    /// The beacon chain's genesis, slot length and fork schedule.
    pub beacon: PulsechainBeacon,
    /// A finalized beacon block that a first sync-committee bootstrap trusts, or `None`.
    pub checkpoint: Option<BeaconCheckpoint>,
}

/// The Ethereum chain ID.
pub const ETHEREUM_MAINNET_CHAIN_ID: u64 = 1;
/// The Sepolia chain ID.
pub const SEPOLIA_CHAIN_ID: u64 = 11_155_111;

/// The Ethereum networks that reth-lite follows. They are not `PulseChain` networks: pulse-reth
/// never looks them up, so they are not in [`PULSECHAIN_NETWORKS`].
///
/// The values were read on 2026-12-04 from the `eth-clients/mainnet` and `eth-clients/sepolia`
/// `metadata/config.yaml` files (the configs the consensus clients ship), and they match
/// `/eth/v1/beacon/genesis` and `/eth/v1/config/fork_schedule` of two independent beacon APIs per
/// chain: `ethereum-beacon-api.publicnode.com` and `lodestar-mainnet.chainsafe.io` for 1,
/// `ethereum-sepolia-beacon-api.publicnode.com` and `lodestar-sepolia.chainsafe.io` for
/// 11155111. Sepolia runs Gloas since epoch 353024 (2026-10-06). Mainnet's Gloas, epoch 505600
/// (2027-01-26 14:40:23 UTC), was read on 2026-12-25 from the same mainnet config and from the
/// `fork_schedule` of both mainnet APIs, and Lighthouse v9.0.0 schedules it. A new fork is one new
/// entry here, and a source that schedules a fork the entry lacks fails the start checks.
///
/// Mainnet has a checkpoint pin; refresh it as [`PulsechainNetwork::checkpoint`] says. Sepolia has
/// none: give `--checkpoint` (see the reth-lite README).
pub const ETHEREUM_NETWORKS: [BeaconNetwork; 2] = [
    BeaconNetwork {
        chain_id: ETHEREUM_MAINNET_CHAIN_ID,
        beacon: PulsechainBeacon {
            genesis_validators_root: b256!(
                "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"
            ),
            genesis_time: 1_606_824_023,
            seconds_per_slot: 12,
            forks: &[
                BeaconForkActivation { fork: BeaconFork::Phase0, version: [0, 0, 0, 0], epoch: 0 },
                BeaconForkActivation {
                    fork: BeaconFork::Altair,
                    version: [1, 0, 0, 0],
                    epoch: 74_240,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Bellatrix,
                    version: [2, 0, 0, 0],
                    epoch: 144_896,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Capella,
                    version: [3, 0, 0, 0],
                    epoch: 194_048,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Deneb,
                    version: [4, 0, 0, 0],
                    epoch: 269_568,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Electra,
                    version: [5, 0, 0, 0],
                    epoch: 364_032,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Fulu,
                    version: [6, 0, 0, 0],
                    epoch: 411_392,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Gloas,
                    version: [7, 0, 0, 0],
                    epoch: 505_600,
                },
            ],
        },
        // Made by `checkpoint-root.sh -o light-client/checkpoints/1.json
        // https://mainnet.checkpoint.sigp.io https://ethereum-beacon-api.publicnode.com` on
        // 2026-12-21: Sigma Prime's Checkpointz gave the finalized root, and publicnode called it
        // finalized and canonical with the same header and served the bootstrap, whose header
        // hashes to the root. A public RPC, `https://ethereum-rpc.publicnode.com`, gives its
        // execution block hash (block 26679992).
        checkpoint: Some(BeaconCheckpoint {
            root: b256!("0xc7ec781f617ca46fc73ab923947ea9bdd686316c966554482d49d8641a5ccf3d"),
            slot: 15_920_576,
            taken: "2026-12-21",
        }),
    },
    BeaconNetwork {
        chain_id: SEPOLIA_CHAIN_ID,
        beacon: PulsechainBeacon {
            genesis_validators_root: b256!(
                "0xd8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078"
            ),
            genesis_time: 1_655_733_600,
            seconds_per_slot: 12,
            forks: &[
                BeaconForkActivation {
                    fork: BeaconFork::Phase0,
                    version: 0x9000_0069_u32.to_be_bytes(),
                    epoch: 0,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Altair,
                    version: 0x9000_0070_u32.to_be_bytes(),
                    epoch: 50,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Bellatrix,
                    version: 0x9000_0071_u32.to_be_bytes(),
                    epoch: 100,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Capella,
                    version: 0x9000_0072_u32.to_be_bytes(),
                    epoch: 56_832,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Deneb,
                    version: 0x9000_0073_u32.to_be_bytes(),
                    epoch: 132_608,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Electra,
                    version: 0x9000_0074_u32.to_be_bytes(),
                    epoch: 222_464,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Fulu,
                    version: 0x9000_0075_u32.to_be_bytes(),
                    epoch: 272_640,
                },
                BeaconForkActivation {
                    fork: BeaconFork::Gloas,
                    version: 0x9000_0076_u32.to_be_bytes(),
                    epoch: 353_024,
                },
            ],
        },
        checkpoint: None,
    },
];

/// Returns the beacon values of chain `chain_id`: a `PulseChain` network or one of
/// [`ETHEREUM_NETWORKS`]. `None` for any other chain.
pub fn beacon_network(chain_id: u64) -> Option<BeaconNetwork> {
    pulsechain_network(chain_id)
        .map(|n| BeaconNetwork { chain_id, beacon: n.beacon, checkpoint: n.checkpoint })
        .or_else(|| ETHEREUM_NETWORKS.iter().find(|n| n.chain_id == chain_id).copied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        chainspec::{PULSECHAIN, PULSECHAIN_TESTNET_V4},
        hardfork::PulsechainHardfork,
    };
    use reth_chainspec::{ForkCondition, Hardforks};

    /// Each entry agrees with its chain spec static and hardfork list.
    #[test]
    fn entries_match_the_chain_specs() {
        for spec in [&*PULSECHAIN, &*PULSECHAIN_TESTNET_V4] {
            let network = pulsechain_network(spec.chain.id()).expect("a table entry");
            let table: Vec<_> =
                (network.hardforks)().forks_iter().map(|(f, c)| (f.name(), c)).collect();
            let static_spec: Vec<_> = spec.forks_iter().map(|(f, c)| (f.name(), c)).collect();
            assert_eq!(table, static_spec, "chain {}", network.chain_id);
            assert_eq!(
                spec.fork(PulsechainHardfork::PrimordialPulse),
                ForkCondition::Block(network.primordial_pulse_block),
                "chain {}",
                network.chain_id,
            );
        }
    }

    /// Each beacon schedule starts with `Phase0` at epoch 0 and lists every fork once, in order,
    /// with a distinct version.
    #[test]
    fn beacon_schedules_are_ordered_and_complete() {
        let order = [
            BeaconFork::Phase0,
            BeaconFork::Altair,
            BeaconFork::Bellatrix,
            BeaconFork::Capella,
            BeaconFork::Deneb,
            BeaconFork::Electra,
            BeaconFork::Fulu,
            BeaconFork::Gloas,
        ];
        let all = PULSECHAIN_NETWORKS
            .iter()
            .map(|n| (n.chain_id, n.beacon))
            .chain(ETHEREUM_NETWORKS.iter().map(|n| (n.chain_id, n.beacon)));
        for (chain_id, beacon) in all {
            let forks = beacon.forks;
            let names: Vec<_> = forks.iter().map(|f| f.fork).collect();
            assert_eq!(names, order[..forks.len()], "chain {chain_id}");
            assert!(forks.len() >= 4, "chain {chain_id}: every chain reaches Capella");
            assert_eq!(forks[0].epoch, 0, "chain {chain_id}");
            for pair in forks.windows(2) {
                assert!(pair[0].epoch < pair[1].epoch, "chain {chain_id}");
                assert_ne!(pair[0].version, pair[1].version, "chain {chain_id}");
            }
        }
    }

    /// The `PulseChain` entries keep 10 s slots and their four forks; the Ethereum ones have 12 s
    /// slots and the schedules of the consensus clients' configs.
    #[test]
    fn beacon_networks_cover_pulsechain_and_ethereum() {
        for id in [369, 943] {
            let network = beacon_network(id).unwrap();
            assert_eq!(network.beacon, pulsechain_network(id).unwrap().beacon);
            assert_eq!((network.beacon.seconds_per_slot, network.beacon.forks.len()), (10, 4));
        }
        let mainnet = beacon_network(ETHEREUM_MAINNET_CHAIN_ID).unwrap().beacon;
        assert_eq!(mainnet.seconds_per_slot, 12);
        assert_eq!(mainnet.fork_at_epoch(411_391).fork, BeaconFork::Electra);
        assert_eq!(mainnet.fork_at_epoch(411_392).fork, BeaconFork::Fulu);
        assert_eq!(mainnet.fork_at_epoch(505_599).fork, BeaconFork::Fulu);
        assert_eq!(mainnet.fork_at_epoch(505_600).fork, BeaconFork::Gloas);
        assert_eq!(mainnet.fork_at_epoch(u64::MAX).version, [7, 0, 0, 0]);
        // Gloas starts at the `amsterdamTime` of mainnet's execution spec.
        assert_eq!(mainnet.genesis_time + 505_600 * 32 * 12, 1_800_974_423);
        let sepolia = beacon_network(SEPOLIA_CHAIN_ID).unwrap().beacon;
        assert_eq!(sepolia.fork_at_epoch(353_023).fork, BeaconFork::Fulu);
        assert_eq!(sepolia.fork_at_epoch(353_024).fork, BeaconFork::Gloas);
        // Gloas starts at the `amsterdamTime` of Sepolia's execution genesis.
        assert_eq!(sepolia.genesis_time + 353_024 * 32 * 12, 1_791_294_816);
        for id in [0, 5, 17_000, 560_048] {
            assert!(beacon_network(id).is_none());
        }
    }

    /// The fork at an epoch is the last one that started at or before it.
    #[test]
    fn fork_at_epoch_picks_the_latest_started_fork() {
        let testnet = pulsechain_network(PULSECHAIN_TESTNET_V4_CHAIN_ID).unwrap().beacon;
        assert_eq!(testnet.fork_at_epoch(0).fork, BeaconFork::Phase0);
        assert_eq!(testnet.fork_at_epoch(1).fork, BeaconFork::Altair);
        assert_eq!(testnet.fork_at_epoch(4199).fork, BeaconFork::Bellatrix);
        assert_eq!(testnet.fork_at_epoch(4200).version, [0, 0, 9, 0x46]);
        assert_eq!(testnet.fork_at_epoch(u64::MAX).fork, BeaconFork::Capella);
        let mainnet = pulsechain_network(PULSECHAIN_MAINNET_CHAIN_ID).unwrap().beacon;
        assert_eq!(mainnet.fork_at_epoch(3).version, [0, 0, 3, 0x6c]);
    }

    /// Days since 1970-01-01 of the civil date `YYYY-MM-DD` (Howard Hinnant's algorithm).
    fn days_from_civil(date: &str) -> i64 {
        let mut parts = date.split('-').map(|p| p.parse::<i64>().expect("a YYYY-MM-DD date"));
        let (y, m, d) = (parts.next().unwrap(), parts.next().unwrap(), parts.next().unwrap());
        assert!(parts.next().is_none() && (1..=12).contains(&m) && (1..=31).contains(&d), "{date}");
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// Each pin is a Capella block on `PulseChain` and a Fulu block on Ethereum, and it was taken
    /// on or after the day of its slot, within a week: a later date would hide its real age.
    #[test]
    fn checkpoints_are_capella_blocks_taken_on_their_day() {
        assert_eq!(days_from_civil("1970-01-01"), 0);
        assert_eq!(days_from_civil("2026-11-24"), 20_781);
        let mut pinned = 0;
        for network in PULSECHAIN_NETWORKS {
            let Some(pin) = network.checkpoint else { continue };
            pinned += 1;
            let beacon = network.beacon;
            assert_eq!(beacon.fork_at_epoch(pin.slot / 32).fork, BeaconFork::Capella);
            let start = beacon.genesis_time + pin.slot * beacon.seconds_per_slot;
            let day = i64::try_from(start / 86_400).unwrap();
            let taken = days_from_civil(pin.taken);
            assert!((day..day + 7).contains(&taken), "chain {}: {}", network.chain_id, pin.taken);
        }
        assert_eq!(pinned, 1, "369 has a pin; 943 has none yet");
        let ethereum: Vec<_> =
            ETHEREUM_NETWORKS.iter().filter(|n| n.checkpoint.is_some()).collect();
        assert_eq!(ethereum.len(), 1, "mainnet has a pin; Sepolia has none yet");
        for network in ethereum {
            let (pin, beacon) = (network.checkpoint.unwrap(), network.beacon);
            assert_eq!(beacon.fork_at_epoch(pin.slot / 32).fork, BeaconFork::Fulu);
            let day = i64::try_from((beacon.genesis_time + pin.slot * 12) / 86_400).unwrap();
            assert!((day..day + 7).contains(&days_from_civil(pin.taken)));
        }
    }

    /// The upstream crates that cannot see this table ask
    /// `reth_chainspec::is_pulsechain_chain_id` instead. The two must agree.
    #[test]
    fn entries_match_the_upstream_chain_id_check() {
        for network in PULSECHAIN_NETWORKS {
            assert!(reth_chainspec::is_pulsechain_chain_id(network.chain_id));
        }
        for id in [1, 1337, 11_155_111, 32_382] {
            assert!(!reth_chainspec::is_pulsechain_chain_id(id));
            assert!(pulsechain_network(id).is_none());
        }
    }
}
