//! Setup guards: fail with a clear message when system calls stop reaching the inspector, or when a
//! Firehose EVM config gets a JIT backend.
//!
//! evm2 runs system calls without the inspector unless the executor opts in with
//! `set_inspect_system_calls(true)`. When that opt-in is lost, the Firehose block has no system
//! calls and every later ordinal shifts, which a golden diff shows only as an opaque mismatch.

use std::path::PathBuf;

use reth_chainspec::MAINNET;
use reth_evm::ConfigureEvm;
use reth_evm_ethereum::EthEvmConfig;
use reth_firehose::FirehoseEvmConfig;
use reth_firehose_tests::run_prestate;

/// `nop_transfer` is a Cancun block whose header carries a `parentBeaconBlockRoot`, so it runs the
/// EIP-4788 beacon root system call.
#[test]
fn cancun_block_emits_beacon_root_system_call() {
    let case = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/cases/nop_transfer");
    let outcome = run_prestate(&case).expect("running the nop_transfer prestate");

    assert!(
        !outcome.block.system_calls.is_empty(),
        "the Firehose block of a Cancun block has no system calls, so the EIP-4788 beacon root \
         call did not reach the inspector; check that FirehoseWrappedExecutor calls \
         set_inspect_system_calls(true)",
    );
}

/// Structural guard: the EVM config a firehose node actually builds must never expose a JIT
/// backend, and must not acquire one when asked to.
///
/// This mirrors `FirehoseExecutorBuilder::build_evm` (`bin/pulse-reth/src/firehose.rs`), which
/// wraps `EthEvmConfig::new(...)` — whose default factory is `alloy_evm::EthEvmFactory`, not reth's
/// `RethEvmFactory` — so revmc is structurally absent from a firehose node's type graph.
///
/// The hazard being guarded: revmc's compiled path never calls `Inspector::step`/`step_end` and
/// routes logs through `Inspector::log`, which firehose does not override (it implements
/// `log_full`). A JIT-backed firehose node would keep streaming blocks while silently dropping
/// every SSTORE storage change, KECCAK256 preimage, log and value-transfer balance change from
/// JIT-compiled contracts. `FirehoseEvmConfig::new` rejects a JIT-capable inner config outright;
/// this test pins the property from the other side, on the exact type the node constructs.
#[test]
fn firehose_evm_config_never_exposes_a_jit_backend() {
    let config = FirehoseEvmConfig::new(EthEvmConfig::new(MAINNET.clone()));

    assert!(
        config.jit_backend().is_none(),
        "a firehose EVM config handed out a JIT backend. revmc's compiled path drops the \
         Inspector step/step_end hooks, so firehose would emit silently incomplete blocks. See \
         reth_firehose::reject_jit_capable_inner.",
    );

    // `with_jit_support` must be swallowed by the wrapper rather than delegated to `inner`.
    let config = config.with_jit_support();

    assert!(
        config.jit_backend().is_none(),
        "a firehose EVM config acquired a JIT backend after with_jit_support(). \
         FirehoseEvmConfig must override with_jit_support_enabled as a no-op — delegating it to \
         the inner config reintroduces the silent-data-loss hazard.",
    );
}
