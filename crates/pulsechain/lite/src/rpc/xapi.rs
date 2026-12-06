//! Replays the execution-apis conformance tests (`ethereum/execution-apis`, folder `tests/`)
//! against the API, on the tests' own chain, with a geth on that chain as the state source.
//!
//! The node follows only 369 and 943, and its follower refuses pre-Shanghai and Amsterdam
//! payloads, so this harness does the follower's job: it reads the chain's blocks from geth,
//! checks each block hash and body, and inserts them. The API is built for 943 and then given
//! the test chain's id and EVM spec. State comes through the real upstream path
//! ([`UpstreamFetcher`], proofs checked against the headers). Receipts come from geth's raw
//! receipts, checked against the header with [`verify_receipts`], as the peer path checks them.
//!
//! Replies are compared with the rules of hive's `rpc-compat` simulator: error messages are
//! dropped where both sides have an error, numbers compare by value, and a `speconly` case
//! passes on any reply without an error. Hive's schema checks and validation scripts are not
//! run. A case is skipped when it calls a method outside [`SERVED`], when it needs receipts
//! of a pre-Byzantium block, or when it sends a transaction (that needs a peer, and no peer can
//! join on this chain).
//!
//! Run it with `crates/pulsechain/lite/scripts/execution-apis.sh`, which sets `XAPI_TESTS` (the
//! `tests/` folder) and `XAPI_GETH` (geth's HTTP URL, at the chain's head per `headfcu.json`).

use super::*;
use crate::{
    net::client::WireReceipt,
    store::Store,
    upstream::{UpstreamFetcher, Upstreams},
    verify::{verify_body, verify_receipts},
};
use alloy_consensus::Block;
use alloy_rlp::Decodable;
use std::{collections::BTreeMap, path::Path};

/// `method` with `params` at geth.
async fn geth(url: &str, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let reply = reqwest::Client::new()
        .post(url)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .expect("geth answers");
    let v: Value = serde_json::from_slice(&reply.bytes().await.unwrap()).unwrap();
    v.get("result").cloned().unwrap_or_else(|| panic!("geth {method}: {v}"))
}

fn hex_bytes(v: &Value) -> Vec<u8> {
    alloy_primitives::hex::decode(v.as_str().expect("hex string")).unwrap()
}

/// Receipts read from geth, checked against the header root before they are used.
struct GethReceipts {
    url: String,
    /// Set when a pre-Byzantium block was asked for: its receipts carry a state root, which
    /// [`WireReceipt`] cannot hold, so no source can serve them.
    pre_byzantium: std::sync::atomic::AtomicBool,
}

/// The tests' Byzantium block (`genesis.json`, `byzantiumBlock`).
const BYZANTIUM: u64 = 9;

#[async_trait]
impl ReceiptSource for GethReceipts {
    async fn receipts(&self, header: &Header) -> Result<Vec<WireReceipt>, FetchError> {
        if header.number < BYZANTIUM {
            self.pre_byzantium.store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(FetchError::NoSource)
        }
        let raw = geth(&self.url, "debug_getRawReceipts", json!([header.hash_slow()])).await;
        let receipts: Vec<WireReceipt> = raw
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let bytes = hex_bytes(r);
                // A typed receipt travels as an RLP string on the wire; wrap it the same way.
                let mut wire = Vec::new();
                if bytes[0] < 0x80 {
                    alloy_rlp::Header { list: false, payload_length: bytes.len() }
                        .encode(&mut wire);
                }
                wire.extend_from_slice(&bytes);
                WireReceipt::decode(&mut wire.as_slice()).expect("a receipt")
            })
            .collect();
        verify_receipts(header, &receipts).expect("geth's receipts match the receipts root");
        Ok(receipts)
    }
}

/// The API on the test chain, held at the head `headfcu.json` names.
async fn api_on_test_chain(tests: &Path, url: &str) -> (Arc<Api>, Arc<GethReceipts>) {
    let genesis: alloy_genesis::Genesis =
        serde_json::from_slice(&std::fs::read(tests.join("genesis.json")).unwrap()).unwrap();
    let chain_id = genesis.config.chain_id;
    let spec = Arc::new(reth_chainspec::ChainSpec::from(genesis));
    let fcu: Value =
        serde_json::from_slice(&std::fs::read(tests.join("headfcu.json")).unwrap()).unwrap();
    let head: B256 = serde_json::from_value(fcu["params"][0]["headBlockHash"].clone()).unwrap();

    let chain = Arc::new(HeaderChain::new());
    for number in 0u64.. {
        let raw = hex_bytes(&geth(url, "debug_getRawBlock", json!([format!("{number:#x}")])).await);
        let block = Block::<TxEnvelope>::decode(&mut raw.as_slice()).expect("a block");
        let (header, body) = (block.header, block.body);
        verify_body(&header, &body).expect("the body matches the header");
        let held = HeldBlock {
            hash: header.hash_slow(),
            header,
            beacon_root: B256::ZERO,
            body: Arc::new(body),
        };
        if number == 0 {
            assert_eq!(held.hash, spec.genesis_hash(), "geth's genesis is the tests' genesis");
            chain.seed(held.clone());
        } else {
            chain.insert(held.clone()).unwrap();
            chain.set_head(held.hash).unwrap();
        }
        if held.hash == head {
            // headfcu.json makes the head safe and finalized.
            assert!(chain.confirm_finalized(&held));
            break
        }
    }

    let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 26));
    let metrics = LiteMetrics::new();
    let fetcher = Arc::new(UpstreamFetcher::new(
        Upstreams::new(vec![url.parse().unwrap()]),
        chain.clone(),
        store.clone(),
        metrics.clone(),
    ));
    let cfg = LiteConfig {
        chain_id: 943,
        // The chain's timestamps start at 0: never call its head stale.
        head_max_age: Duration::from_secs(100 * 365 * 24 * 3600),
        ..LiteConfig::default()
    };
    let receipts = Arc::new(GethReceipts { url: url.into(), pre_byzantium: Default::default() });
    let mut api = Api::new(ApiParts {
        cfg,
        chain,
        store,
        fetcher,
        receipts: receipts.clone(),
        metrics,
        hot: Arc::new(HotSet::new(0)),
        net: Arc::new(NoPeers),
        trust_label: "follows execution-apis test chain".into(),
    })
    .unwrap();
    // The API is built only for 369 and 943; give it the test chain.
    let inner = Arc::get_mut(&mut api).unwrap();
    inner.cfg.chain_id = chain_id;
    inner.exec.chain_id = chain_id;
    inner.exec.evm = reth_evm_ethereum::EthEvmConfig::new(spec);
    (api, receipts)
}

/// One `.io` case: requests (`>>`) and expected replies (`<<`).
struct Case {
    name: String,
    speconly: bool,
    script: bool,
    lines: Vec<(bool, String)>,
}

fn load_cases(tests: &Path) -> Vec<Case> {
    let mut cases = Vec::new();
    let mut dirs: Vec<_> = std::fs::read_dir(tests).unwrap().map(|e| e.unwrap().path()).collect();
    dirs.sort();
    for dir in dirs.into_iter().filter(|d| d.is_dir()) {
        let mut files: Vec<_> =
            std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
        files.sort();
        for file in files.into_iter().filter(|f| f.extension().is_some_and(|e| e == "io")) {
            let text = std::fs::read_to_string(&file).unwrap();
            let mut case = Case {
                name: format!(
                    "{}/{}",
                    dir.file_name().unwrap().to_string_lossy(),
                    file.file_stem().unwrap().to_string_lossy()
                ),
                speconly: false,
                script: false,
                lines: Vec::new(),
            };
            for line in text.lines().map(str::trim) {
                if line == "--" {
                    case.script = true;
                    break
                }
                if let Some(c) = line.strip_prefix("//") {
                    case.speconly |= case.lines.is_empty() && c.trim().starts_with("speconly:");
                } else if let Some(l) = line.strip_prefix(">>") {
                    case.lines.push((true, l.trim().to_owned()));
                } else if let Some(l) = line.strip_prefix("<<") {
                    case.lines.push((false, l.trim().to_owned()));
                }
            }
            cases.push(case);
        }
    }
    cases
}

/// Drops `error.message` wherever both sides hold an error with a message (hive's
/// `redactErrorMessages`), walking the expected tree.
fn redact(got: &mut Value, want: &mut Value) {
    match (got, want) {
        (Value::Object(g), Value::Object(w)) => {
            for (k, wv) in w.iter_mut() {
                let Some(gv) = g.get_mut(k) else { continue };
                if k == "error" {
                    if let (Some(go), Some(wo)) = (gv.as_object_mut(), wv.as_object_mut()) &&
                        go.contains_key("message") &&
                        wo.contains_key("message")
                    {
                        go.remove("message");
                        wo.remove("message");
                    }
                } else {
                    redact(gv, wv);
                }
            }
        }
        (Value::Array(g), Value::Array(w)) => {
            g.iter_mut().zip(w.iter_mut()).for_each(|(g, w)| redact(g, w));
        }
        _ => {}
    }
}

/// JSON equality with numbers compared by value (hive's `numbersEqual`).
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| same(v, w)))
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(v, w)| same(v, w))
        }
        _ => a == b,
    }
}

enum Verdict {
    Pass,
    Skip(&'static str),
    Fail { request: String, got: String, want: String },
}

async fn run_case(api: &Arc<Api>, receipts: &GethReceipts, case: &Case) -> Verdict {
    receipts.pre_byzantium.store(false, std::sync::atomic::Ordering::Relaxed);
    let served = |v: &Value| v["method"].as_str().is_some_and(|m| SERVED.contains(&m));
    let all_served = case.lines.iter().filter(|(send, _)| *send).all(|(_, line)| {
        let request: Value = serde_json::from_str(line).unwrap();
        request.as_array().map_or_else(|| served(&request), |batch| batch.iter().all(served))
    });
    if !all_served {
        return Verdict::Skip("method not served")
    }
    let budget = Arc::new(tokio::sync::Semaphore::new(tokio::sync::Semaphore::MAX_PERMITS));
    let mut request = String::new();
    let mut reply = String::new();
    for (send, line) in &case.lines {
        if *send {
            request = line.clone();
            let deadline = Instant::now() + Duration::from_secs(60);
            reply = handle_body(api, line.as_bytes(), deadline, &budget)
                .await
                .map(|(r, _)| r.to_string())
                .unwrap_or_default();
            continue
        }
        let Ok(mut got) = serde_json::from_str::<Value>(&reply) else {
            return Verdict::Fail { request, got: reply, want: line.clone() }
        };
        if receipts.pre_byzantium.load(std::sync::atomic::Ordering::Relaxed) {
            return Verdict::Skip("pre-Byzantium receipts")
        }
        // The node sends transactions only to peers, and none can join on this chain.
        if got["error"]["message"] == json!("no peers to send the transaction to") {
            return Verdict::Skip("no peer to send a transaction to")
        }
        if case.speconly && got.get("error").is_none() && got.get("result").is_some() {
            continue
        }
        let mut want: Value = serde_json::from_str(line).unwrap();
        let (got_text, want_text) = (got.to_string(), want.to_string());
        redact(&mut got, &mut want);
        if !same(&got, &want) {
            return Verdict::Fail { request, got: got_text, want: want_text }
        }
    }
    Verdict::Pass
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a geth on the execution-apis chain: run scripts/execution-apis.sh"]
async fn execution_apis_replay() {
    let tests = std::path::PathBuf::from(std::env::var("XAPI_TESTS").expect("XAPI_TESTS"));
    let url = std::env::var("XAPI_GETH").expect("XAPI_GETH");
    let (api, receipts) = api_on_test_chain(&tests, &url).await;

    let cases = load_cases(&tests);
    let (mut passed, mut speconly, mut scripts) = (0, 0, 0);
    let mut skipped: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut failed = Vec::new();
    for case in &cases {
        match run_case(&api, &receipts, case).await {
            Verdict::Pass => {
                passed += 1;
                speconly += usize::from(case.speconly);
                scripts += usize::from(case.script);
            }
            Verdict::Skip(why) => skipped.entry(why).or_default().push(&case.name),
            Verdict::Fail { request, got, want } => {
                let why = EXPECTED_FAILURES.iter().find(|(n, _)| *n == case.name);
                let why = why.map_or("NOT EXPECTED", |(_, why)| why);
                println!("FAIL {} ({why})\n  >> {request}\n  got  {got}\n  want {want}", case.name);
                failed.push(&case.name);
            }
        }
    }
    for (why, names) in &skipped {
        let mut methods: Vec<_> = names.iter().map(|n| n.split('/').next().unwrap()).collect();
        methods.dedup();
        println!("SKIP {} ({why}): {}", names.len(), methods.join(" "));
    }
    println!(
        "cases {}: passed {passed} ({speconly} spec-only, {scripts} with a validation script \
         not run), skipped {}, failed {}",
        cases.len(),
        skipped.values().map(Vec::len).sum::<usize>(),
        failed.len()
    );
    let expected: Vec<&str> = EXPECTED_FAILURES.iter().map(|(name, _)| *name).collect();
    let failed: Vec<&str> = failed.into_iter().map(|n| n.as_str()).collect();
    assert_eq!(failed, expected, "the failures differ from the intended differences");
}

/// The cases the node fails on purpose, in case order, and why.
const EXPECTED_FAILURES: [(&str, &str); 12] = [
    ("eth_call/call-fork-inactive-authorization-list", "set-code (type 4) fields are refused"),
    ("eth_call/call-fork-inactive-blob-hashes", "blob (type 3) fields are refused"),
    ("eth_estimateGas/estimate-blockhash", "a fifth added, and Amsterdam gas pricing"),
    ("eth_estimateGas/estimate-eip7623-calldata-floor", "set-code (type 4) fields are refused"),
    ("eth_estimateGas/estimate-simple-transfer", "a fifth added, and Amsterdam gas pricing"),
    ("eth_estimateGas/estimate-type-blob-before-cancun", "a fifth added (go-pulse padResult)"),
    ("eth_estimateGas/estimate-unfunded-sender", "a fifth added, and Amsterdam gas pricing"),
    ("eth_estimateGas/estimate-with-eip4844", "blob (type 3) fields are refused"),
    ("eth_estimateGas/estimate-with-eip7702", "set-code (type 4) fields are refused"),
    ("eth_getBlockReceipts/get-block-receipts-latest", "receipts carry no blob gas fields"),
    ("eth_getTransactionReceipt/get-blob-tx", "receipts carry no blob gas fields"),
    ("eth_sendRawTransaction/send-blob-tx", "a blob (type 3) transaction is refused"),
];
