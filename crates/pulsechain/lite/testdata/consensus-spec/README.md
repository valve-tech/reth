# Consensus-specs light-client vectors (subset)

These files come from [consensus-specs](https://github.com/ethereum/consensus-specs/releases)
release **v1.6.1**, unchanged and in the release's own layout:

| Archive | sha256 |
|---|---|
| `minimal.tar.gz` | `e1d0c9dc3d09fb74a98b324c40b2587a17dc555e6149d3f9741601fffcf43901` |
| `mainnet.tar.gz` | `8401c58700c461154db2050c2a982af7aca259bd016c2184ec39c454edf6f1c5` |

`tests/consensus_spec.rs` runs them in every `cargo test`. The `ssz_static` cases keep only
`serialized.ssz_snappy` and `roots.yaml`.

| Kind | Cases here |
|---|---|
| `light_client/sync` | `light_client_sync` (Altair, Bellatrix, Capella), Capella `light_client_sync_no_force_update`, Bellatrix `capella_fork`, Capella `deneb_fork` (not applicable) |
| `light_client/single_merkle_proof` | every minimal Altair, Bellatrix and Capella case, mainnet Capella `execution_merkle_proof` |
| `ssz_static` | `ssz_random/case_0` of mainnet Capella `BeaconBlockHeader`, `ExecutionPayloadHeader`, `LightClientHeader`, `LightClientBootstrap`, `LightClientUpdate`, `SyncAggregate`, `SyncCommittee`, and minimal Altair `LightClientHeader`, `LightClientBootstrap`, `LightClientUpdate` |

To run a whole release, extract its `light_client` and `ssz_static` folders and run:

```sh
CONSENSUS_SPEC_TESTS=<dir that holds tests/> \
  cargo test -p reth-pulsechain-lite --test consensus_spec -- --ignored --nocapture
```

## What does not apply

- Forks after Capella. `BeaconFork` ends at Capella, so reth-lite has no Deneb or later
  light-client types, gindices or fork digests.
- `update_ranking`. reth-lite keeps no best update, so it ranks none.
- `data_collection`. reth-lite checks light-client data; it does not build or serve it.
- `ssz_static` `BeaconState`, `BeaconBlock`, `BeaconBlockBody`, `SignedBeaconBlock`. reth-lite reads
  blocks as beacon API JSON. Only the light-client data server hashes them in SSZ.
- Bellatrix `ExecutionPayloadHeader`. reth-lite has only the Capella form.
- A `force_update` whose checks expect the forced update. reth-lite never forces an update, so the
  case stops there and counts as "until a forced update".
