# Vendored evm2

This directory holds a patched copy of the evm2 execution engine crates, so the
fork builds without fetching anything from GitHub at this revision.

## Base

Base revision: `66687c18b34d3bdbb899f5eb7605070615c03475` from
`https://github.com/alloy-rs/evm2` (the revision the fork used before this copy).

Crates copied: `crates/evm2`, `crates/inspectors` (package `evm2-inspectors`),
`crates/macros` (package `evm2-macros`, needed by `evm2`), and `crates/jit`
(package `evm2-jit`, with its sub-crates under `crates/jit/`). The JIT crates are
needed only because the optional `jit` feature of `reth-evm-ethereum` depends on
them, so Cargo must resolve them. The fleet build does not enable `jit`.
Tests, examples, benches, fuzz targets, and agent notes are not copied.

## Upstream commits applied, in order

Each commit is applied with `git cherry-pick -x` from the upstream repository.

- `e681662b` fix(evm2): drop EIP-8037 EIP-7702 refunds for state gas never charged (#898)
- `0b079aae` fix(bal): read an account removed by an earlier tx as absent (#1124)
- `2726e05b` fix(block): require Amsterdam builder contracts (#1167)
- `134bdfcc` fix(block): compare uncapped gas limit before EIP-8037 (#1228)
- `92176643` fix(gas): clamp negative refund to zero in function GasTracker::used() (#1249)
- `a333991a` fix(evm): exempt EIP-7702 designators from EIP-3607 only from Prague (#1107)
- `8ebead8b` fix(evm): use configured warm cost for delegates (#1247)
- `f5770bb8` feat(evm): lower default memory limit to 100 MiB (#1126)

The port of `2726e05b` to the test file was checked by hand against the commit's intent.

## How the fork uses it

The root `Cargo.toml` points `evm2`, `evm2-inspectors`, and `evm2-jit` at the
paths in this directory. The `[patch]` block for the upstream URL was removed.

## Dropping this copy

When the fork moves to evm2 1.0.0 (upstream reth v2.12.x, which needs rustc 1.100),
do these steps:

1. Restore the `evm2`, `evm2-inspectors`, and `evm2-jit` git entries in the root
   `Cargo.toml` at the 1.0.0 release tag.
2. Delete this `vendor/evm2/` directory.
3. Run `cargo update -p evm2 -p evm2-inspectors -p evm2-jit` and check that
   `Cargo.lock` has no `path` source for these crates.
