//! Firehose hooks for `PulseChain`.
//!
//! The block executor's `finish` pays the pre-Merge block and uncle rewards and applies the
//! `PrimordialPulse` fork block's changes outside the EVM, so the Firehose inspector never sees
//! them. [`PulsechainPostTxExtras`] captures the accounts they write before `finish` and emits
//! their changes after it, through [`reth_firehose::PostTxExtras::capture_post_block`].

use std::ops::DerefMut;

use reth_firehose::{
    capture_pre_merge_rewards, BlockFees, FirehoseInspector, PostBlockChanges, PostTxExtras,
};
use reth_trie_common::bundle_state::BundleState;

pub mod primordial_pulse;

use primordial_pulse::{emit_primordial_pulse_changes, fork_block_for, PrimordialPulsePreState};

/// The `PulseChain` [`PostTxExtras`]: no per-transaction extras, the pre-Merge block and uncle
/// rewards, and the `PrimordialPulse` transition at its fork block. The fork block runs under a
/// pre-Merge spec and pays a block reward too, so it has both.
#[derive(Debug, Clone, Copy, Default)]
pub struct PulsechainPostTxExtras;

impl<E: reth_evm::Evm> PostTxExtras<E> for PulsechainPostTxExtras {
    #[inline]
    fn emit_post_tx_extras<G: DerefMut<Target = firehose_tracer::Tracer>>(
        &self,
        _evm: &mut E,
        _inspector: &FirehoseInspector<G>,
        _gas_used: u64,
        _base_fee: u64,
    ) {
    }

    fn capture_post_block(
        &self,
        evm: &mut E,
        block: &BlockFees,
    ) -> Option<Box<dyn PostBlockChanges>> {
        let rewards = capture_pre_merge_rewards(evm, block);
        let (number, chain_id) = (block.block_number(), block.chain_id());
        let primordial_pulse = (fork_block_for(chain_id) == Some(number))
            .then(|| PrimordialPulsePreState::capture(evm.state_db_mut(), chain_id, number))
            .flatten();
        match primordial_pulse {
            Some(primordial_pulse) => {
                Some(Box::new(ForkBlockChanges { rewards, primordial_pulse }))
            }
            None => rewards,
        }
    }
}

/// The fork block's changes: its block reward, then the `PrimordialPulse` transition.
#[derive(Debug)]
struct ForkBlockChanges {
    rewards: Option<Box<dyn PostBlockChanges>>,
    primordial_pulse: PrimordialPulsePreState,
}

impl PostBlockChanges for ForkBlockChanges {
    fn emit(&self, tracer: &mut firehose_tracer::Tracer, state: &BundleState) {
        if let Some(rewards) = &self.rewards {
            rewards.emit(tracer, state);
        }
        emit_primordial_pulse_changes(tracer, &self.primordial_pulse, state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evm::PulsechainEvmConfig, spec::PulsechainChainSpec};
    use alloy_consensus::Header;
    use alloy_primitives::{Address, U256};
    use evm2::evm::InMemoryDB;
    use firehose_tracer::pb::sf::ethereum::r#type::v2::{balance_change::Reason, BigInt};
    use prost::Message;
    use reth_ethereum_primitives::{Block, BlockBody, EthPrimitives};
    use reth_firehose::{
        run_wrapped_block, FirehoseBlockTracer, FirehoseEvmConfig, FirehoseLiveHooks, NoPreTxAdjust,
    };
    use reth_primitives_traits::RecoveredBlock;
    use reth_pulsechain_forks::{chainspec::PULSECHAIN, hardfork::PRIMORDIAL_PULSE_MAINNET_BLOCK};
    use std::any::TypeId;

    /// The node runs `FirehoseEvmConfig<PulsechainEvmConfig>`. If that wrapper picked its own
    /// hooks again, the `PrimordialPulse` changes would silently vanish from both the engine and
    /// the pipeline output.
    #[test]
    fn firehose_wrapper_keeps_the_pulsechain_hooks() {
        type Wrapped = FirehoseEvmConfig<PulsechainEvmConfig<PulsechainChainSpec>>;
        assert_eq!(
            TypeId::of::<<Wrapped as FirehoseLiveHooks>::PostTxExtras>(),
            TypeId::of::<PulsechainPostTxExtras>()
        );
        assert_eq!(
            TypeId::of::<
                <PulsechainEvmConfig<PulsechainChainSpec> as FirehoseLiveHooks>::PostTxExtras,
            >(),
            TypeId::of::<PulsechainPostTxExtras>()
        );
    }

    /// The Firehose wrapper emits the block reward only for a spec before the Merge. Through the
    /// wrapper, the Ethereum post-Merge replay range must get the Merge spec, which pays no
    /// reward. The `PrimordialPulse` block must get a pre-Merge spec, because it pays one.
    #[test]
    fn firehose_wrapper_gets_the_spec_that_gates_the_block_reward() {
        use evm2::SpecId;
        use reth_evm::{ConfigureEvm, EvmEnv};
        use reth_pulsechain_forks::hardfork::ETH_MAINNET_MERGE_BLOCK;

        let config = FirehoseEvmConfig::new(PulsechainEvmConfig::new(PULSECHAIN.clone()));
        let spec = |number| -> SpecId {
            let header = Header {
                number,
                difficulty: U256::from(1),
                base_fee_per_gas: Some(1),
                ..Default::default()
            };
            config.evm_env(&header).unwrap().spec_id()
        };

        assert!(!spec(ETH_MAINNET_MERGE_BLOCK - 1).enables(SpecId::MERGE));
        assert!(spec(ETH_MAINNET_MERGE_BLOCK).enables(SpecId::MERGE));
        assert!(spec(PRIMORDIAL_PULSE_MAINNET_BLOCK - 1).enables(SpecId::MERGE));
        assert!(!spec(PRIMORDIAL_PULSE_MAINNET_BLOCK).enables(SpecId::MERGE));
        assert!(spec(PRIMORDIAL_PULSE_MAINNET_BLOCK + 1).enables(SpecId::MERGE));
    }

    const ETHER: u128 = 1_000_000_000_000_000_000;
    const MINER: Address = Address::repeat_byte(0xaa);
    const UNCLE: Address = Address::repeat_byte(0xbb);

    /// Traces an empty block with `ommers` through the node's hooks and returns the `reason`
    /// changes as `(address, old, new)`, with the position of each in the block's balance changes.
    fn traced_changes(
        number: u64,
        ommers: Vec<Header>,
        reasons: &[Reason],
    ) -> Vec<(usize, Address, U256, U256, Reason)> {
        let block = RecoveredBlock::new_unhashed(
            Block {
                header: Header {
                    number,
                    beneficiary: MINER,
                    gas_limit: 30_000_000,
                    difficulty: U256::from(1),
                    base_fee_per_gas: Some(1),
                    ..Default::default()
                },
                body: BlockBody { transactions: Vec::new(), ommers, withdrawals: None },
            },
            Vec::new(),
        );
        let (tracer, buffer) = firehose_tracer::Tracer::with_buffer(
            firehose_tracer::config::Config::default(),
            firehose_tracer::config::ChainConfig::new(369),
            "test",
            "0.0.0",
        );
        let mut guard = FirehoseBlockTracer::start_local::<EthPrimitives>(
            Box::new(tracer),
            block.sealed_block(),
            None,
        );
        run_wrapped_block(
            &PulsechainEvmConfig::new(PULSECHAIN.clone()),
            InMemoryDB::default(),
            &block,
            &mut guard,
            NoPreTxAdjust,
            PulsechainPostTxExtras,
        )
        .expect("the block executes");
        guard.mark_verified();

        let output = buffer.get_bytes();
        let line = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .find(|line| line.starts_with("FIRE BLOCK "))
            .expect("the block is emitted");
        let payload = line.split_whitespace().last().unwrap();
        let bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, payload).unwrap();
        let emitted =
            firehose_tracer::pb::sf::ethereum::r#type::v2::Block::decode(&*bytes).unwrap();
        let value = |value: Option<&BigInt>| {
            value.map(|value| U256::from_be_slice(&value.bytes)).unwrap_or_default()
        };
        emitted
            .balance_changes
            .iter()
            .enumerate()
            .filter(|(_, change)| reasons.contains(&change.reason()))
            .map(|(i, change)| {
                (
                    i,
                    Address::from_slice(&change.address),
                    value(change.old_value.as_ref()),
                    value(change.new_value.as_ref()),
                    change.reason(),
                )
            })
            .collect()
    }

    /// `PulseChain` shares Ethereum's proof-of-work history. Its hook replaces Ethereum's, so it
    /// must emit the uncle and block rewards itself.
    #[test]
    fn pre_merge_block_emits_its_rewards() {
        let ommer = Header { number: 99, beneficiary: UNCLE, ..Default::default() };
        let changes =
            traced_changes(100, vec![ommer], &[Reason::RewardMineUncle, Reason::RewardMineBlock]);
        let uncle = U256::from(7 * 5 * ETHER / 8); // (99 + 8 - 100) * 5 / 8
        let miner = U256::from(5 * ETHER + 5 * ETHER / 32);
        assert_eq!(
            changes,
            vec![
                (0, UNCLE, U256::ZERO, uncle, Reason::RewardMineUncle),
                (1, MINER, U256::ZERO, miner, Reason::RewardMineBlock),
            ]
        );
    }

    /// The fork block pays one block reward and applies the sacrifice credits. The reward comes
    /// first.
    #[test]
    fn fork_block_emits_its_reward_before_the_transition() {
        let changes = traced_changes(
            PRIMORDIAL_PULSE_MAINNET_BLOCK,
            Vec::new(),
            &[Reason::RewardMineBlock, Reason::GenesisBalance],
        );
        assert_eq!(
            changes[0],
            (0, MINER, U256::ZERO, U256::from(2 * ETHER), Reason::RewardMineBlock)
        );
        assert!(changes.len() > 1, "the transition emitted no credits");
        assert!(changes[1..].iter().all(|change| change.4 == Reason::GenesisBalance));
    }
}
