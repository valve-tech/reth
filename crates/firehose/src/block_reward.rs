//! Pre-Merge block and uncle rewards, which the block executor credits in its `finish`, outside
//! the EVM, where the Firehose inspector cannot see them.

use crate::{
    executor::{account_balance, BlockFees, Ommer, PostBlockChanges},
    prelude::warn,
};
use alloy_primitives::{Address, U256};
use evm2::block::ethereum::execution::{block_reward, ommer_reward};
use firehose_tracer::pb::sf::ethereum::r#type::v2::balance_change::Reason;
use reth_trie_common::bundle_state::BundleState;

/// Captures the pre-Merge block reward (`RewardMineBlock`) and uncle rewards (`RewardMineUncle`),
/// emitted in the order Geth's ethash `accumulateRewards` applies them. Meant to be returned from
/// [`crate::PostTxExtras::capture_post_block`], as [`crate::EthPostTxExtras`] does: a chain with
/// its own [`crate::PostTxExtras`] and a pre-Merge history calls it from its hook.
///
/// Reads the balance of each credited account from `evm`, the state before the inner finish.
/// Returns `None` from the Merge on, which has no static reward. The uncle rewards need the
/// block's ommers in [`BlockFees`], which [`crate::run_wrapped_block`] sets. Without them, only
/// the coinbase's `RewardMineBlock` change is emitted.
pub fn capture_pre_merge_rewards(
    evm: &mut impl reth_evm::Evm,
    block: &BlockFees,
) -> Option<Box<dyn PostBlockChanges>> {
    let base = base_block_reward(block.spec());
    if base == 0 {
        return None;
    }
    let credits = reward_credits(base, block.block_number(), block.coinbase(), block.ommers());
    let mut balances_before = Vec::<(Address, U256)>::new();
    for credit in &credits {
        if !balances_before.iter().any(|(address, _)| *address == credit.address) {
            balances_before.push((credit.address, account_balance(evm, credit.address)));
        }
    }
    Some(Box::new(BlockRewardChanges { credits, balances_before }))
}

/// The pre-Merge block reward credits and the pre-finish balance of each account they credit,
/// captured by [`capture_pre_merge_rewards`].
#[derive(Debug)]
struct BlockRewardChanges {
    /// In the order Geth applies them. See [`reward_credits`].
    credits: Vec<RewardCredit>,
    /// Each credited account once, in first-credit order.
    balances_before: Vec<(Address, U256)>,
}

impl PostBlockChanges for BlockRewardChanges {
    /// Emits the uncle rewards, then the block reward. See [`reward_balance_changes`].
    fn emit(&self, tracer: &mut firehose_tracer::Tracer, state: &BundleState) {
        // `on_balance_change` drops no-op changes itself.
        for (address, old, new, reason) in
            reward_balance_changes(self, |address, before| final_balance(state, address, before))
        {
            tracer.on_balance_change(address, old, new, reason);
        }
    }
}

/// One balance credit of the pre-Merge block reward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RewardCredit {
    address: Address,
    amount: U256,
    /// `RewardMineUncle` or `RewardMineBlock`.
    reason: Reason,
}

/// The pre-Merge base block reward of a spec in wei, as Geth's ethash `accumulateRewards` pays it:
/// 5 ETH, 3 ETH from Byzantium, 2 ETH from Constantinople, none from the Merge.
///
/// evm2 has no Constantinople spec, so this uses Petersburg, which activates at the same block on
/// Ethereum mainnet. On a chain where the two differ, the blocks in between take the fallback of
/// [`reward_balance_changes`].
const fn base_block_reward(spec: evm2::SpecId) -> u128 {
    const ETHER: u128 = 1_000_000_000_000_000_000;
    if spec.enables(evm2::SpecId::MERGE) {
        0
    } else if spec.enables(evm2::SpecId::PETERSBURG) {
        2 * ETHER
    } else if spec.enables(evm2::SpecId::BYZANTIUM) {
        3 * ETHER
    } else {
        5 * ETHER
    }
}

/// The block reward credits in the order Geth's `accumulateRewards` applies them: one
/// `RewardMineUncle` per ommer in block-body order, then the coinbase's `RewardMineBlock`. The
/// amounts use the inner executor's own rules.
fn reward_credits(
    base: u128,
    block_number: u64,
    coinbase: Address,
    ommers: &[Ommer],
) -> Vec<RewardCredit> {
    let mut credits = ommers
        .iter()
        .map(|ommer| RewardCredit {
            address: ommer.beneficiary,
            amount: U256::from(ommer_reward(base, block_number, ommer.number)),
            reason: Reason::RewardMineUncle,
        })
        .collect::<Vec<_>>();
    credits.push(RewardCredit {
        address: coinbase,
        amount: U256::from(block_reward(base, ommers.len())),
        reason: Reason::RewardMineBlock,
    });
    credits
}

/// Returns an account's balance in the block's final state, or `pre` when the block left the
/// account unchanged.
fn final_balance(state: &BundleState, address: Address, pre: U256) -> U256 {
    match state.account(&address) {
        Some(account) => account.info.as_ref().map(|info| info.balance).unwrap_or_default(),
        None => pre,
    }
}

/// The balance changes for the block reward: `(address, old, new, reason)` in Geth's order, each
/// spanning only its own credit, so an account credited twice gets two changes.
///
/// The inner executor pays the reward. When every credited account's increase is zero, it paid
/// none (a chain that replays post-Merge Ethereum blocks under a pre-Merge spec), so there is no
/// change. When an increase differs from the computed credits in any other way, the computed
/// split cannot be trusted, so each account gets one change over its whole increase instead, and
/// a warning is logged.
fn reward_balance_changes(
    pre: &BlockRewardChanges,
    final_of: impl Fn(Address, U256) -> U256,
) -> Vec<(Address, U256, U256, Reason)> {
    let increase = |address: Address, before: U256| final_of(address, before).checked_sub(before);
    let expected = |address: Address| {
        pre.credits.iter().filter(|c| c.address == address).map(|c| c.amount).sum::<U256>()
    };

    if pre
        .balances_before
        .iter()
        .all(|&(address, before)| increase(address, before) == Some(U256::ZERO))
    {
        return Vec::new();
    }

    if pre
        .balances_before
        .iter()
        .all(|&(address, before)| increase(address, before) == Some(expected(address)))
    {
        let mut balances = pre.balances_before.clone();
        return pre
            .credits
            .iter()
            .map(|credit| {
                let balance = &mut balances
                    .iter_mut()
                    .find(|(address, _)| *address == credit.address)
                    .expect("every credited account has a pre-finish balance")
                    .1;
                let old = *balance;
                *balance += credit.amount;
                (credit.address, old, *balance, credit.reason)
            })
            .collect();
    }

    warn!(
        target: "firehose",
        credits = ?pre.credits,
        "block reward does not match the computed credits; emitting whole-balance changes"
    );
    let mut changes = Vec::<(Address, U256, U256, Reason)>::new();
    for credit in &pre.credits {
        if changes.iter().any(|(address, ..)| *address == credit.address) {
            continue;
        }
        let before = pre
            .balances_before
            .iter()
            .find(|(a, _)| *a == credit.address)
            .map(|p| p.1)
            .unwrap_or_default();
        changes.push((credit.address, before, final_of(credit.address, before), credit.reason));
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    const ETHER: u128 = 1_000_000_000_000_000_000;
    const MINER: Address = Address::with_last_byte(1);
    const UNCLE_A: Address = Address::with_last_byte(2);
    const UNCLE_B: Address = Address::with_last_byte(3);

    fn eth(numerator: u128, denominator: u128) -> U256 {
        U256::from(numerator * ETHER / denominator)
    }

    const fn ommer(beneficiary: Address, number: u64) -> Ommer {
        Ommer { beneficiary, number }
    }

    /// Captured state built the way [`capture_pre_merge_rewards`] builds it.
    fn captured(base: u128, ommers: &[Ommer], balance: U256) -> BlockRewardChanges {
        let credits = reward_credits(base, 100, MINER, ommers);
        let mut balances_before = Vec::<(Address, U256)>::new();
        for credit in &credits {
            if !balances_before.iter().any(|(a, _)| *a == credit.address) {
                balances_before.push((credit.address, balance));
            }
        }
        BlockRewardChanges { credits, balances_before }
    }

    /// Final balances as the inner executor leaves them: each credit added to its account.
    fn paid(pre: &BlockRewardChanges) -> impl Fn(Address, U256) -> U256 + '_ {
        move |address, before| {
            before +
                pre.credits
                    .iter()
                    .filter(|c| c.address == address)
                    .map(|c| c.amount)
                    .sum::<U256>()
        }
    }

    #[test]
    fn base_reward_follows_the_spec() {
        assert_eq!(base_block_reward(evm2::SpecId::FRONTIER), 5 * ETHER);
        assert_eq!(base_block_reward(evm2::SpecId::SPURIOUS_DRAGON), 5 * ETHER);
        assert_eq!(base_block_reward(evm2::SpecId::BYZANTIUM), 3 * ETHER);
        assert_eq!(base_block_reward(evm2::SpecId::PETERSBURG), 2 * ETHER);
        assert_eq!(base_block_reward(evm2::SpecId::LONDON), 2 * ETHER);
        assert_eq!(base_block_reward(evm2::SpecId::MERGE), 0);
        assert_eq!(base_block_reward(evm2::SpecId::SHANGHAI), 0);
    }

    /// Geth credits each uncle in block-body order, then the miner.
    #[test]
    fn uncles_come_first_with_geth_amounts() {
        let credits =
            reward_credits(3 * ETHER, 100, MINER, &[ommer(UNCLE_A, 99), ommer(UNCLE_B, 98)]);
        let got: Vec<_> = credits.iter().map(|c| (c.address, c.amount, c.reason)).collect();
        assert_eq!(
            got,
            vec![
                (UNCLE_A, eth(21, 8), Reason::RewardMineUncle), // (99 + 8 - 100) * 3 / 8
                (UNCLE_B, eth(18, 8), Reason::RewardMineUncle), // (98 + 8 - 100) * 3 / 8
                (MINER, eth(3 * 32 + 6, 32), Reason::RewardMineBlock), // 3 + 2 * 3 / 32
            ]
        );
    }

    /// Each change spans only its own credit, so the ordinals and values match Geth's.
    #[test]
    fn changes_are_sequential_per_credit() {
        let start = U256::from(7u64);
        let pre = captured(2 * ETHER, &[ommer(UNCLE_A, 99)], start);
        let changes = reward_balance_changes(&pre, paid(&pre));
        let uncle = eth(14, 8);
        let miner = eth(2 * 32 + 2, 32);
        assert_eq!(
            changes,
            vec![
                (UNCLE_A, start, start + uncle, Reason::RewardMineUncle),
                (MINER, start, start + miner, Reason::RewardMineBlock)
            ]
        );
    }

    /// Two uncles with one beneficiary give two changes, the second starting where the first
    /// ended.
    #[test]
    fn an_account_credited_twice_gets_two_changes() {
        let pre = captured(2 * ETHER, &[ommer(UNCLE_A, 99), ommer(UNCLE_A, 98)], U256::ZERO);
        let changes = reward_balance_changes(&pre, paid(&pre));
        let (first, second) = (eth(14, 8), eth(12, 8));
        assert_eq!(changes[0], (UNCLE_A, U256::ZERO, first, Reason::RewardMineUncle));
        assert_eq!(changes[1], (UNCLE_A, first, first + second, Reason::RewardMineUncle));
        assert_eq!(changes[2].0, MINER);
        assert_eq!(changes.len(), 3);
    }

    /// A miner that is also an uncle beneficiary: the uncle credit first, then the block reward
    /// on top of it.
    #[test]
    fn a_miner_that_is_also_an_uncle_beneficiary() {
        let pre = captured(2 * ETHER, &[ommer(MINER, 99)], U256::ZERO);
        let changes = reward_balance_changes(&pre, paid(&pre));
        let (uncle, miner) = (eth(14, 8), eth(2 * 32 + 2, 32));
        assert_eq!(
            changes,
            vec![
                (MINER, U256::ZERO, uncle, Reason::RewardMineUncle),
                (MINER, uncle, uncle + miner, Reason::RewardMineBlock)
            ]
        );
    }

    /// A chain that replays post-Merge Ethereum blocks under a pre-Merge spec pays nothing.
    #[test]
    fn nothing_paid_means_no_change() {
        let pre = captured(2 * ETHER, &[ommer(UNCLE_A, 99)], U256::from(5u64));
        assert!(reward_balance_changes(&pre, |_, before| before).is_empty());
    }

    /// An increase the credits do not explain falls back to one whole-increase change per
    /// account, so the final balances stay right.
    #[test]
    fn a_mismatch_falls_back_to_whole_increases() {
        let pre = captured(2 * ETHER, &[ommer(MINER, 99)], U256::ZERO);
        let extra = U256::from(1u64);
        let changes =
            reward_balance_changes(&pre, |address, before| paid(&pre)(address, before) + extra);
        let total = eth(14, 8) + eth(2 * 32 + 2, 32) + extra;
        assert_eq!(changes, vec![(MINER, U256::ZERO, total, Reason::RewardMineUncle)]);
    }
}
