//! Real replies of `checkpoint.pulsechain.com` (Checkpointz v0.32.0, the default 369 anchor),
//! saved on 2026-12-06 under `testdata/checkpoint-369/`, read the way the node reads them.
//!
//! The source served the finalized block 28236852 (slot 11275584). It answered `headers/head`
//! with a 404 and `blocks/head/root` with a 500, and served no event stream and no light-client
//! endpoint. `testdata/erigon-369/block.json` is rpc.pulsechain.com's `eth_getBlockByNumber` of
//! the same block, a second source for its hash.

use super::*;
use crate::{
    fake_beacon::Fake,
    light_client::{check_pins, tests::pins_369, ScheduledFork},
    payload::{parse_beacon_block, ForkSchedule, PayloadError, Profile},
};

const BLOCK: &str = include_str!("../../testdata/checkpoint-369/blocks_finalized.json");
const BLOCK_ROOT: &str = include_str!("../../testdata/checkpoint-369/blocks_finalized_root.json");
const FINALITY: &str = include_str!("../../testdata/checkpoint-369/finality_checkpoints.json");
const GENESIS: &str = include_str!("../../testdata/checkpoint-369/genesis.json");
const FORK_SCHEDULE: &str = include_str!("../../testdata/checkpoint-369/fork_schedule.json");
const HEAD_404: &str = include_str!("../../testdata/checkpoint-369/headers_head.404.txt");
const HEAD_ROOT_500: &str = include_str!("../../testdata/checkpoint-369/blocks_head_root.500.json");
const ERIGON_BLOCK: &str = include_str!("../../testdata/erigon-369/block.json");

/// The finalized checkpoint root: the beacon root of [`BLOCK`].
const ROOT: B256 =
    alloy_primitives::b256!("7b727194109b25b095f179b02649e7f5a481b23a98150d0d07b95714e1f014a8");
/// The execution hash of block 28236852.
const HASH: B256 =
    alloy_primitives::b256!("f5af5f4824755e02cafa21d1cd2a136605f91cf15dc9b8feb09008f02bc7269b");

/// A fake anchor that answers each path with a saved body.
async fn anchor(answers: &[(&str, &'static str, &str)]) -> (Fake, BeaconClient) {
    let fake = Fake::start(false, true).await;
    for (path, status, body) in answers {
        fake.answer(path, status, *body);
    }
    let client = BeaconClient::new(fake.anchor_url());
    (fake, client)
}

/// [`BLOCK`] with `"execution_optimistic": flag` added first, as a source that sends the flag.
fn with_flag(flag: &str) -> String {
    format!("{{\"execution_optimistic\":{flag},{}", &BLOCK[1..])
}

fn schedule() -> ForkSchedule {
    ForkSchedule::for_chain(369).unwrap()
}

#[tokio::test]
async fn the_real_finalized_block_parses_to_the_block_erigon_serves() {
    let (_fake, client) = anchor(&[("/eth/v2/beacon/blocks/finalized", "200 OK", BLOCK)]).await;
    let v = client.finalized_block().await.unwrap();
    let parsed = parse_beacon_block(&v, ROOT, &schedule()).unwrap();
    let b = &parsed.block;
    assert_eq!((b.hash, b.header.number), (HASH, 28_236_852));
    assert_eq!(b.beacon_root, ROOT);
    assert_eq!((b.body.transactions.len(), b.body.withdrawals.as_ref().unwrap().len()), (105, 16));
    // Capella on the beacon side is Shanghai on the execution side: withdrawals, no blob gas.
    assert_eq!(schedule().at(b.header.timestamp), Profile::Shanghai);
    assert!(b.header.withdrawals_root.is_some() && b.header.blob_gas_used.is_none());
    let raw: Value = serde_json::from_str(BLOCK).unwrap();
    assert_eq!(
        parsed.parent_root,
        raw["data"]["message"]["parent_root"].as_str().unwrap().parse::<B256>().unwrap()
    );

    // rpc.pulsechain.com serves the same header.
    let erigon: Value = serde_json::from_str(ERIGON_BLOCK).unwrap();
    let erigon: alloy_rpc_types_eth::Block =
        serde_json::from_value(erigon["result"].clone()).unwrap();
    assert_eq!(erigon.header.hash, HASH);
    assert_eq!(erigon.header.inner, b.header);
    assert_eq!(erigon.header.inner.hash_slow(), HASH);
    assert_eq!(erigon.transactions.hashes().collect::<Vec<_>>().len(), 105);
    for (tx, want) in b.body.transactions.iter().zip(erigon.transactions.hashes()) {
        assert_eq!(*tx.tx_hash(), want);
    }

    // Under any other fork the same block is refused.
    for other in [Profile::Paris, Profile::Cancun, Profile::Prague] {
        assert_eq!(
            parse_beacon_block(&v, ROOT, &ForkSchedule::fixed(other)).unwrap_err(),
            PayloadError::ForkMismatch,
            "{other:?}"
        );
    }
}

#[tokio::test]
async fn the_real_finalized_root_and_checkpoint_agree() {
    let (_fake, client) = anchor(&[
        ("/eth/v1/beacon/blocks/finalized/root", "200 OK", BLOCK_ROOT),
        ("/eth/v1/beacon/states/head/finality_checkpoints", "200 OK", FINALITY),
    ])
    .await;
    // Checkpointz sends the root without its `0x`.
    assert!(BLOCK_ROOT.contains("\"7b72"));
    assert_eq!(client.block_root("finalized").await, Ok(ROOT));
    assert_eq!(client.finalized_root().await, Ok(ROOT));
}

#[tokio::test]
async fn the_real_genesis_and_fork_schedule_match_the_369_pins() {
    let (_fake, client) = anchor(&[
        (crate::light_client::GENESIS_PATH, "200 OK", GENESIS),
        (crate::light_client::FORK_SCHEDULE_PATH, "200 OK", FORK_SCHEDULE),
    ])
    .await;
    let genesis = client.genesis().await.unwrap();
    let schedule = client.fork_schedule().await.unwrap();
    assert_eq!(genesis.genesis_time, 1_683_785_555);
    assert_eq!(schedule.len(), 4);
    check_pins(&genesis, &schedule, &pins_369()).unwrap();
    // Checkpointz leaves out the genesis fork at epoch 0: the genesis answer still pins it.
    assert!(schedule.iter().all(|f| f.epoch != 0));
    let mut other = genesis;
    other.genesis_fork_version = [0, 0, 3, 0x6a];
    assert!(check_pins(&other, &schedule, &pins_369()).is_err());
    // A schedule that does list epoch 0 must list the pinned version there.
    let mut wrong = schedule.clone();
    wrong.push(ScheduledFork { epoch: 0, ..wrong[0] });
    assert!(check_pins(&genesis, &wrong, &pins_369()).is_err());
}

#[tokio::test]
async fn the_real_head_and_head_root_refusals_are_status_errors() {
    let (_fake, client) = anchor(&[
        ("/eth/v1/beacon/headers/head", "404 Not Found", HEAD_404),
        ("/eth/v1/beacon/blocks/head/root", "500 Internal Server Error", HEAD_ROOT_500),
    ])
    .await;
    assert_eq!(client.head_root().await, Err(SourceError::Status(404)));
    assert_eq!(client.block_root("head").await, Err(SourceError::Status(500)));
}

/// checkpoint.pulsechain.com has been seen to send `"execution_optimistic":"false"`, a string.
/// A string `"true"` or `"false"` reads as the bool. Any other value is still malformed.
#[tokio::test]
async fn a_string_execution_optimistic_flag_reads_as_its_bool() {
    let real: Value = serde_json::from_str(BLOCK).unwrap();
    assert!(real.get("execution_optimistic").is_none(), "the saved reply has no flag");
    for (flag, want) in [("false", Ok(HASH)), ("\"false\"", Ok(HASH))] {
        let (_fake, client) =
            anchor(&[("/eth/v2/beacon/blocks/finalized", "200 OK", &with_flag(flag))]).await;
        let v = client.finalized_block().await.unwrap();
        let got = parse_beacon_block(&v, ROOT, &schedule()).map(|p| p.block.hash);
        assert_eq!(got, want, "{flag}");
    }
    for (flag, want) in [
        ("true", PayloadError::Optimistic),
        ("\"true\"", PayloadError::Optimistic),
        ("\"False\"", PayloadError::Malformed("execution_optimistic")),
        ("\"yes\"", PayloadError::Malformed("execution_optimistic")),
        ("0", PayloadError::Malformed("execution_optimistic")),
        ("null", PayloadError::Malformed("execution_optimistic")),
    ] {
        let v: Value = serde_json::from_str(&with_flag(flag)).unwrap();
        assert_eq!(parse_beacon_block(&v, ROOT, &schedule()).unwrap_err(), want, "{flag}");
    }

    // `headers/head`, `blocks/{id}/root` and a head event read the flag the same way.
    let head =
        |flag: &str| format!(r#"{{"execution_optimistic":{flag},"data":{{"root":"{ROOT}"}}}}"#);
    let event = |flag: &str| {
        format!("event: head\ndata: {{\"block\":\"{ROOT}\",\"execution_optimistic\":{flag}}}\n\n")
    };
    for (flag, want) in [
        ("\"false\"", Ok(ROOT)),
        ("\"true\"", Err(SourceError::Optimistic)),
        ("\"no\"", Err(SourceError::Body)),
    ] {
        let (_fake, client) = anchor(&[
            ("/eth/v1/beacon/headers/head", "200 OK", &head(flag)),
            ("/eth/v1/beacon/blocks/finalized/root", "200 OK", &head(flag)),
        ])
        .await;
        assert_eq!(client.head_root().await, want, "headers/head {flag}");
        assert_eq!(client.block_root("finalized").await, want, "blocks/finalized/root {flag}");
        assert_eq!(
            parse_sse_block(&event(flag), Topics::Head),
            want.ok().map(Event::Head),
            "head event {flag}"
        );
    }
}

/// A source that sends `execution_optimistic` as a string may send `finalized` the same way. A
/// block marked `"false"` is not finalized, whatever the type of the mark.
#[tokio::test]
async fn a_string_finalized_flag_reads_as_its_bool() {
    let block = |flag: &str| format!("{{\"finalized\":{flag},{}", &BLOCK[1..]);
    let root = |flag: &str| format!(r#"{{"finalized":{flag},"data":{{"root":"{ROOT}"}}}}"#);
    for (flag, want) in [
        ("true", Ok(ROOT)),
        ("\"true\"", Ok(ROOT)),
        ("false", Err(SourceError::NotFinalized)),
        ("\"false\"", Err(SourceError::NotFinalized)),
        ("\"no\"", Err(SourceError::Body)),
        ("1", Err(SourceError::Body)),
    ] {
        let (_fake, client) = anchor(&[
            ("/eth/v2/beacon/blocks/finalized", "200 OK", &block(flag)),
            ("/eth/v1/beacon/blocks/finalized/root", "200 OK", &root(flag)),
        ])
        .await;
        let got = client
            .finalized_block()
            .await
            .map(|v| parse_beacon_block(&v, ROOT, &schedule()).unwrap().block.beacon_root);
        assert_eq!(got, want, "blocks/finalized {flag}");
        assert_eq!(client.block_root("finalized").await, want, "blocks/finalized/root {flag}");
    }
}
