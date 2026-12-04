use super::*;
use crate::{
    chain::HeldBlock,
    state::{Lookup, PartialState},
    store::Store,
    testing::{world, Acct, World},
    verify::walk_path,
};
use alloy_consensus::{
    constants::{EMPTY_ROOT_HASH, KECCAK_EMPTY},
    Header, TrieAccount,
};
use alloy_primitives::{address, U256};
use alloy_trie::Nibbles;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const ALICE: Address = address!("00000000000000000000000000000000000a11ce");
const VIEW: Address = address!("00000000000000000000000000000000000c0de1");
const NOBODY: Address = address!("00000000000000000000000000000000000b0b00");
const VIEW_CODE: [u8; 11] = [0x60, 7, 0x54, 0x60, 0, 0x52, 0x60, 0x20, 0x60, 0, 0xf3];
/// The path of every fake endpoint: a key, which no log line may show.
const KEY_PATH: &str = "/rpc/vk_secret_key_123456";

fn test_world() -> Arc<World> {
    Arc::new(world(&[
        (ALICE, Acct { balance: 1_000_000, nonce: 3, ..Default::default() }),
        (
            VIEW,
            Acct {
                code: VIEW_CODE.to_vec(),
                storage: vec![(U256::from(7), U256::from(1234))],
                ..Default::default()
            },
        ),
    ]))
}

/// How a fake endpoint answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Honest,
    /// Proofs claim a balance one wei above the real one.
    Liar,
    /// Every call is a JSON-RPC error.
    Errors,
    /// HTTP 500.
    Down,
    /// `eth_blockNumber` below the block asked about.
    Behind,
    /// An answer over the body cap.
    Huge,
    /// An honest answer padded past the body cap, sent without a length.
    Unsized,
    /// Proofs with more nodes than any honest proof.
    Padded,
    /// Proofs that leave out the slots asked for.
    NoSlots,
    /// `eth_getCode` answers other code.
    OtherCode,
    /// Never answers.
    Silent,
    /// Every result is `null`.
    Null,
}

/// A fake JSON-RPC endpoint over `world`, at [`KEY_PATH`]. Records each call and each path.
struct FakeRpc {
    url: Url,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    paths: Arc<Mutex<Vec<String>>>,
}

impl FakeRpc {
    async fn start(world: Arc<World>, mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}{KEY_PATH}", listener.local_addr().unwrap()).parse().unwrap();
        let (calls, paths) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
        let (c, ps) = (calls.clone(), paths.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let (world, c, ps) = (world.clone(), c.clone(), ps.clone());
                tokio::spawn(async move {
                    let Some((path, body)) = read_request(&mut sock).await else { return };
                    ps.lock().push(path);
                    if mode == Mode::Silent {
                        std::future::pending::<()>().await;
                    }
                    let (status, mut reply) = match mode {
                        Mode::Down => ("500 Internal Server Error", b"oops".to_vec()),
                        Mode::Huge => ("200 OK", vec![b' '; MAX_UPSTREAM_BODY + 1]),
                        _ => {
                            let batch: Vec<Value> = serde_json::from_slice(&body).unwrap();
                            let replies: Vec<Value> = batch
                                .iter()
                                .map(|req| {
                                    let method = req["method"].as_str().unwrap().to_owned();
                                    c.lock().push((method.clone(), req["params"].clone()));
                                    let id = req["id"].clone();
                                    match answer(&world, mode, &method, &req["params"]) {
                                        Some(result) => {
                                            json!({"jsonrpc": "2.0", "id": id, "result": result})
                                        }
                                        None => json!({"jsonrpc": "2.0", "id": id, "error": {
                                            "code": -32000,
                                            "message": format!("no {KEY_PATH}")
                                        }}),
                                    }
                                })
                                .collect();
                            ("200 OK", serde_json::to_vec(&replies).unwrap())
                        }
                    };
                    let length = if mode == Mode::Unsized {
                        reply.resize(MAX_UPSTREAM_BODY + 1, b' ');
                        String::new()
                    } else {
                        format!("content-length: {}\r\n", reply.len())
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n{length}\
                         connection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&reply).await;
                });
            }
        });
        Self { url, calls, paths }
    }

    fn methods(&self) -> Vec<String> {
        self.calls.lock().iter().map(|(m, _)| m.clone()).collect()
    }
}

/// The path and body of one HTTP request.
async fn read_request(sock: &mut tokio::net::TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let path = head.split_whitespace().nth(1)?.to_owned();
    let len: usize = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().to_owned())
        })?
        .parse()
        .ok()?;
    while buf.len() < head_end + len {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some((path, buf[head_end..head_end + len].to_vec()))
}

fn hex(b: &[u8]) -> String {
    format!("0x{}", alloy_primitives::hex::encode(b))
}

/// The answer an endpoint in `mode` gives, or `None` for an error.
fn answer(world: &World, mode: Mode, method: &str, params: &Value) -> Option<Value> {
    if mode == Mode::Errors {
        return None;
    }
    let get = |h: &B256| world.nodes.get(h).cloned();
    match method {
        "eth_blockNumber" => Some(json!(if mode == Mode::Behind { "0x3e7" } else { "0x3e8" })),
        _ if mode == Mode::Null && method != "eth_blockNumber" => Some(Value::Null),
        "eth_getProof" => {
            let address: Address = serde_json::from_value(params[0].clone()).unwrap();
            let slots: Vec<B256> = serde_json::from_value(params[1].clone()).unwrap();
            let walk = walk_path(world.root, &Nibbles::unpack(keccak256(address)), get).unwrap();
            let account = walk.value.map(|leaf| {
                <TrieAccount as alloy_rlp::Decodable>::decode(&mut leaf.as_slice()).unwrap()
            });
            let (nonce, mut balance, storage_root, code_hash) = account
                .map_or((0, U256::ZERO, EMPTY_ROOT_HASH, KECCAK_EMPTY), |a| {
                    (a.nonce, a.balance, a.storage_root, a.code_hash)
                });
            if mode == Mode::Liar {
                balance += U256::from(1);
            }
            let mut proof: Vec<String> = walk.nodes.iter().map(|(_, n)| hex(n)).collect();
            if mode == Mode::Padded {
                proof.extend((0..MAX_PROOF_NODES).map(|_| hex(&[0x80])));
            }
            let storage: Vec<Value> = slots
                .iter()
                .filter(|_| mode != Mode::NoSlots)
                .map(|s| {
                    let walk =
                        walk_path(storage_root, &Nibbles::unpack(keccak256(s)), get).unwrap();
                    let value = walk.value.map_or(U256::ZERO, |v| {
                        <U256 as alloy_rlp::Decodable>::decode(&mut v.as_slice()).unwrap()
                    });
                    let proof: Vec<String> = walk.nodes.iter().map(|(_, n)| hex(n)).collect();
                    json!({"key": s, "value": value, "proof": proof})
                })
                .collect();
            Some(json!({
                "address": address,
                "balance": balance,
                "codeHash": code_hash,
                "nonce": format!("{nonce:#x}"),
                "storageHash": storage_root,
                "accountProof": proof,
                "storageProof": storage,
            }))
        }
        "eth_getCode" => {
            let address: Address = serde_json::from_value(params[0].clone()).unwrap();
            if mode == Mode::OtherCode {
                return Some(json!("0x6001"));
            }
            Some(json!(if address == VIEW { hex(&VIEW_CODE) } else { "0x".to_owned() }))
        }
        _ => None,
    }
}

/// A chain whose head and only block, 1000, has `world`'s state root.
fn chain_at(world: &World) -> Arc<HeaderChain> {
    let header = Header { number: 1000, state_root: world.root, ..Default::default() };
    let chain = Arc::new(HeaderChain::new());
    chain.seed(HeldBlock {
        hash: header.hash_slow(),
        header,
        beacon_root: B256::ZERO,
        body: Arc::default(),
    });
    chain
}

struct Rig {
    world: Arc<World>,
    chain: Arc<HeaderChain>,
    store: Arc<dyn NodeStore>,
    fetcher: UpstreamFetcher,
    servers: Vec<FakeRpc>,
}

async fn rig(modes: &[Mode]) -> Rig {
    let world = test_world();
    let mut servers = Vec::new();
    for mode in modes {
        servers.push(FakeRpc::start(world.clone(), *mode).await);
    }
    let chain = chain_at(&world);
    let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 24));
    let upstreams = Upstreams::new(servers.iter().map(|s| s.url.clone()).collect());
    let fetcher = UpstreamFetcher::new(upstreams, chain.clone(), store.clone(), LiteMetrics::new());
    Rig { world, chain, store, fetcher, servers }
}

impl Rig {
    fn state(&self) -> PartialState {
        PartialState::new(self.store.clone(), self.world.root)
    }

    fn block_hash(&self) -> B256 {
        self.chain.head().unwrap().hash
    }
}

fn view_code_hash() -> B256 {
    keccak256(VIEW_CODE)
}

#[tokio::test]
async fn an_upstream_serves_accounts_slots_and_code_at_the_block_by_hash() {
    let r = rig(&[Mode::Honest]).await;
    let slot = B256::from(U256::from(7));
    let misses =
        [MissKey::Account(ALICE, None), MissKey::Slot(VIEW, slot), MissKey::Account(NOBODY, None)];
    assert!(matches!(r.state().account(&ALICE), Lookup::Miss(_)));
    r.fetcher.fetch(r.world.root, &misses).await.unwrap();
    let st = r.state();
    let Lookup::Hit(Some(alice)) = st.account(&ALICE) else { panic!("ALICE not held") };
    assert_eq!((alice.balance, alice.nonce), (U256::from(1_000_000), 3));
    assert_eq!(st.storage(&VIEW, U256::from(7)), Lookup::Hit(U256::from(1234)));
    assert_eq!(st.account(&NOBODY), Lookup::Hit(None));
    // One batch: the endpoint's head, then one proof per account with its slots, each at the
    // block named by hash. The slot key is the full 32 bytes.
    let at = json!({"blockHash": r.block_hash()});
    let calls = r.servers[0].calls.lock().clone();
    assert_eq!(
        calls,
        vec![
            ("eth_blockNumber".to_owned(), json!([])),
            ("eth_getProof".to_owned(), json!([ALICE, [], at])),
            ("eth_getProof".to_owned(), json!([VIEW, [slot], at])),
            ("eth_getProof".to_owned(), json!([NOBODY, [], at])),
        ]
    );
    assert_eq!(*r.servers[0].paths.lock(), vec![KEY_PATH.to_owned()]);
    // Code is fetched from an account that holds it.
    let code = [MissKey::Code(view_code_hash())];
    let owners: B256Map<Address> = std::iter::once((view_code_hash(), VIEW)).collect();
    r.fetcher.fetch_with_owners(r.world.root, &code, &owners).await.unwrap();
    assert_eq!(r.state().code(&view_code_hash()), Lookup::Hit(Bytes::from(VIEW_CODE.to_vec())));
    assert_eq!(r.servers[0].methods().last().unwrap(), "eth_getCode");
}

/// Runs on one thread inside the test recorder, so the counters the fetch bumps land in it.
#[test]
fn a_bad_proof_moves_to_the_next_upstream_and_rests_the_one_that_sent_it() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let prometheus = recorder.handle();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    metrics::with_local_recorder(&recorder, || {
        rt.block_on(async {
            let r = rig(&[Mode::Liar, Mode::Honest]).await;
            r.fetcher.fetch(r.world.root, &[MissKey::Account(ALICE, None)]).await.unwrap();
            let Lookup::Hit(Some(alice)) = r.state().account(&ALICE) else {
                panic!("ALICE not held")
            };
            assert_eq!(alice.balance, U256::from(1_000_000));
            assert_eq!(r.servers[0].methods(), ["eth_blockNumber", "eth_getProof"]);
            assert_eq!(r.servers[1].methods(), ["eth_blockNumber", "eth_getProof"]);
            // The liar rests: the next fetch asks the honest endpoint first, and is served
            // there.
            r.fetcher.fetch(r.world.root, &[MissKey::Account(VIEW, None)]).await.unwrap();
            assert_eq!(r.servers[0].methods().len(), 2, "the resting liar was asked");
            assert_eq!(r.servers[1].methods().len(), 4);
        })
    });
    let rendered = prometheus.render();
    assert!(
        rendered.lines().any(|l| l == "lite_proof_failures_total{source=\"upstream\"} 1"),
        "{rendered}"
    );
}

#[tokio::test]
async fn a_fetch_no_upstream_serves_is_unverifiable_after_a_bad_answer_and_no_source_otherwise() {
    let alice = [MissKey::Account(ALICE, None)];
    let slot = [MissKey::Slot(VIEW, B256::from(U256::from(7)))];
    for (mode, misses, want) in [
        (Mode::Liar, &alice[..], FetchError::Unverifiable),
        (Mode::Padded, &alice[..], FetchError::Unverifiable),
        (Mode::NoSlots, &slot[..], FetchError::Unverifiable),
        (Mode::Errors, &alice[..], FetchError::NoSource),
        (Mode::Down, &alice[..], FetchError::NoSource),
        (Mode::Behind, &alice[..], FetchError::NoSource),
        (Mode::Huge, &alice[..], FetchError::NoSource),
        (Mode::Unsized, &alice[..], FetchError::NoSource),
    ] {
        let r = rig(&[mode]).await;
        assert_eq!(r.fetcher.fetch(r.world.root, misses).await, Err(want), "{mode:?}");
        assert!(matches!(r.state().account(&ALICE), Lookup::Miss(_)), "{mode:?}");
        assert!(!r.servers[0].paths.lock().is_empty(), "{mode:?}: not asked");
    }
    // A root no held block has: no block to name, nothing asked.
    let r = rig(&[Mode::Honest]).await;
    let other = B256::repeat_byte(7);
    assert_eq!(r.fetcher.fetch(other, &alice).await, Err(FetchError::NoSource));
    assert!(r.servers[0].paths.lock().is_empty());
}

#[tokio::test]
async fn an_upstream_that_does_not_answer_is_cut_off_at_the_timeout() {
    let r = rig(&[Mode::Silent]).await;
    let start = std::time::Instant::now();
    let res = r.fetcher.fetch(r.world.root, &[MissKey::Account(ALICE, None)]).await;
    assert_eq!(res, Err(FetchError::NoSource));
    let took = start.elapsed();
    assert!(took >= UPSTREAM_TIMEOUT && took < UPSTREAM_TIMEOUT * 2, "{took:?}");
}

#[tokio::test]
async fn a_code_miss_is_fetched_from_an_account_that_holds_the_code() {
    let r = rig(&[Mode::Honest]).await;
    let code = [MissKey::Code(view_code_hash())];
    // No account is known for the hash: nothing to ask.
    assert_eq!(r.fetcher.fetch(r.world.root, &code).await, Err(FetchError::NoSource));
    assert!(r.servers[0].calls.lock().is_empty());
    // An account this source proved names its code hash.
    r.fetcher.fetch(r.world.root, &[MissKey::Account(VIEW, None)]).await.unwrap();
    r.fetcher.fetch(r.world.root, &code).await.unwrap();
    assert_eq!(r.state().code(&view_code_hash()), Lookup::Hit(Bytes::from(VIEW_CODE.to_vec())));
    let at = json!({"blockHash": r.block_hash()});
    assert_eq!(
        r.servers[0].calls.lock().last().unwrap(),
        &("eth_getCode".to_owned(), json!([VIEW, at]))
    );
}

#[tokio::test]
async fn other_code_from_the_account_asked_is_not_stored_and_rests_no_one() {
    let r = rig(&[Mode::OtherCode]).await;
    let code = [MissKey::Code(view_code_hash())];
    let owners: B256Map<Address> = std::iter::once((view_code_hash(), VIEW)).collect();
    for _ in 0..2 {
        let res = r.fetcher.fetch_with_owners(r.world.root, &code, &owners).await;
        assert_eq!(res, Err(FetchError::NoSource));
    }
    assert!(matches!(r.state().code(&view_code_hash()), Lookup::Miss(_)));
    // Asked both times: the account may hold other code at this block, which is no lie.
    assert_eq!(r.servers[0].paths.lock().len(), 2);
}

#[tokio::test]
async fn an_upstream_url_never_reaches_a_log_line_an_error_or_a_debug_form() {
    let logs = crate::testing::logs::capture(tracing::Level::DEBUG);
    let r = rig(&[Mode::Errors, Mode::Liar, Mode::Down]).await;
    let misses = [MissKey::Account(ALICE, None), MissKey::Code(view_code_hash())];
    let owners: B256Map<Address> = std::iter::once((view_code_hash(), VIEW)).collect();
    let err = r.fetcher.fetch_with_owners(r.world.root, &misses, &owners).await.unwrap_err();
    r.fetcher.upstreams().probe().await;
    // A closed port: a connect error, whose reqwest text holds the whole URL.
    let gone = Upstreams::new(vec![format!("http://127.0.0.1:1{KEY_PATH}").parse().unwrap()]);
    gone.probe().await;
    let text = logs.text();
    drop(logs);
    for shown in [text.clone(), err.to_string(), format!("{:?}", r.fetcher), format!("{gone:?}")] {
        assert!(!shown.contains("vk_secret"), "a key leaked: {shown}");
        assert!(!shown.contains("/rpc"), "a path leaked: {shown}");
    }
    assert!(text.contains("http://127.0.0.1"), "{text}");
    assert!(text.contains("upstream state source does not answer"), "{text}");
    assert!(text.contains("could not connect"), "{text}");
    assert!(text.contains("failed verification"), "{text}");
    // The key is sent: it is the endpoint's.
    assert!(r.servers.iter().all(|s| s.paths.lock().iter().all(|p| p == KEY_PATH)));
}

/// A resting endpoint is not asked while another is not resting; when every one rests, they
/// are all asked.
#[tokio::test]
async fn a_resting_endpoint_is_not_asked_while_another_is_awake() {
    let r = rig(&[Mode::Down, Mode::Honest]).await;
    let ups = r.fetcher.upstreams();
    for _ in 0..DOWN_AFTER {
        let calls = vec![Call::Proof { address: ALICE, slots: vec![] }];
        let (left, bad) =
            r.fetcher.ask(&ups.endpoints[0], r.world.root, (r.block_hash(), 1000), calls).await;
        assert_eq!((left.len(), bad), (1, false));
    }
    let asked = r.servers[0].paths.lock().len();
    let now = Instant::now();
    for _ in 0..4 {
        let order = ups.order(now);
        assert_eq!(order.len(), 1);
        assert!(std::ptr::eq(order[0], &raw const ups.endpoints[1]));
    }
    r.fetcher.fetch(r.world.root, &[MissKey::Account(ALICE, None)]).await.unwrap();
    assert_eq!(r.servers[0].paths.lock().len(), asked, "a resting endpoint was asked");
    // Every endpoint resting: all are asked.
    ups.endpoints[1].health.lock().resting_until = Some(now + DOWN_FOR);
    assert_eq!(ups.order(now).len(), 2);
    // After the rest it takes its turn again.
    let later = now + DOWN_FOR + Duration::from_secs(1);
    assert_eq!(ups.order(later).len(), 2);
}

/// A `null` result is no answer: it moves the call on and rests no one.
#[tokio::test]
async fn a_null_result_is_unavailable_not_a_lie() {
    let r = rig(&[Mode::Null]).await;
    for _ in 0..2 {
        let res = r.fetcher.fetch(r.world.root, &[MissKey::Account(ALICE, None)]).await;
        assert_eq!(res, Err(FetchError::NoSource));
    }
    assert_eq!(r.servers[0].paths.lock().len(), 2, "the endpoint was rested");
    let code = [MissKey::Code(view_code_hash())];
    let owners: B256Map<Address> = std::iter::once((view_code_hash(), VIEW)).collect();
    let res = r.fetcher.fetch_with_owners(r.world.root, &code, &owners).await;
    assert_eq!(res, Err(FetchError::NoSource));
}

/// An answer whose parsed form would take many times its size is refused before it is parsed.
#[test]
fn an_answer_of_many_small_values_is_refused_before_it_is_parsed() {
    let honest =
        serde_json::to_vec(&json!([{"jsonrpc": "2.0", "id": 0, "result": "0x3e8"}])).unwrap();
    assert_eq!(parse_replies(&honest).unwrap().len(), 1);
    // Under the body cap, and about 64 times it once parsed.
    let mut many = b"[".to_vec();
    many.extend(std::iter::repeat_n(&b"0,"[..], MAX_UPSTREAM_BODY / 4).flatten());
    many.extend_from_slice(b"0]");
    assert!(many.len() <= MAX_UPSTREAM_BODY);
    assert_eq!(parse_replies(&many), Err(SourceError::TooLarge));
    assert_eq!(parse_replies(b"[{"), Err(SourceError::Body));
}

/// The verification warning is logged once per rest, not once per fetch.
#[tokio::test]
async fn a_lying_upstream_is_warned_about_once_per_rest() {
    let logs = crate::testing::logs::capture(tracing::Level::WARN);
    let r = rig(&[Mode::Liar]).await;
    for _ in 0..3 {
        let res = r.fetcher.fetch(r.world.root, &[MissKey::Account(ALICE, None)]).await;
        assert_eq!(res, Err(FetchError::Unverifiable));
    }
    let text = logs.text();
    drop(logs);
    assert_eq!(text.matches("failed verification").count(), 1, "{text}");
    assert!(text.contains("while another upstream is not resting"), "{text}");
}

#[test]
fn calls_group_slots_by_account_in_chunks_and_skip_code_with_no_account() {
    let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 20));
    let f = UpstreamFetcher::new(
        Upstreams::new(Vec::new()),
        Arc::new(HeaderChain::new()),
        store,
        LiteMetrics::new(),
    );
    let slots: Vec<B256> =
        (0..SLOTS_PER_PROOF as u64 + 1).map(|i| B256::from(U256::from(i))).collect();
    let mut misses: Vec<MissKey> = slots.iter().map(|s| MissKey::Slot(VIEW, *s)).collect();
    misses.extend([
        MissKey::Account(ALICE, None),
        MissKey::Slot(VIEW, slots[0]),
        MissKey::Code(B256::repeat_byte(1)),
        MissKey::Code(B256::repeat_byte(2)),
        MissKey::Header(5),
    ]);
    let owners: B256Map<Address> = std::iter::once((B256::repeat_byte(1), ALICE)).collect();
    let (calls, unservable) = f.calls(&misses, &owners);
    let shape: Vec<String> = calls
        .iter()
        .map(|c| match c {
            Call::Proof { address, slots } => format!("{address:#x}/{}", slots.len()),
            Call::Code { hash, owner } => format!("code {hash:#x} at {owner:#x}"),
        })
        .collect();
    assert_eq!(
        shape,
        [
            format!("{VIEW:#x}/{SLOTS_PER_PROOF}"),
            format!("{VIEW:#x}/1"),
            format!("{ALICE:#x}/0"),
            format!("code {:#x} at {ALICE:#x}", B256::repeat_byte(1)),
        ]
    );
    assert_eq!(unservable, 1);
}

/// A fetcher that answers `answer` and counts its calls.
struct Fixed(Result<(), FetchError>, std::sync::atomic::AtomicUsize);

#[async_trait]
impl Fetcher for Fixed {
    async fn fetch(&self, _: B256, _: &[MissKey]) -> Result<(), FetchError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.clone()
    }
}

#[tokio::test]
async fn the_fallback_asks_the_upstreams_when_the_peers_do_not_serve_the_state() {
    let alice = [MissKey::Account(ALICE, None)];
    for (primary, peers, mode, want, primary_asked, upstream_asked) in [
        (Ok(()), 1, Mode::Honest, Ok(()), 1, false),
        (Err(FetchError::NoSource), 1, Mode::Honest, Ok(()), 1, true),
        (Err(FetchError::Unverifiable), 1, Mode::Honest, Ok(()), 1, true),
        // No state peer: the upstreams at once.
        (Ok(()), 0, Mode::Honest, Ok(()), 0, true),
        // Both fail: the worse of the two.
        (Err(FetchError::Unverifiable), 1, Mode::Down, Err(FetchError::Unverifiable), 1, true),
        (Err(FetchError::NoSource), 1, Mode::Liar, Err(FetchError::Unverifiable), 1, true),
        (Err(FetchError::NoSource), 1, Mode::Down, Err(FetchError::NoSource), 1, true),
    ] {
        let case = format!("{primary:?} {peers} {mode:?}");
        let r = rig(&[mode]).await;
        let p2p = Arc::new(Fixed(primary, Default::default()));
        let fallback = FallbackFetcher {
            primary: p2p.clone(),
            upstream: Arc::new(r.fetcher),
            state_peers: Arc::new(move || peers),
        };
        assert_eq!(fallback.fetch(r.world.root, &alice).await, want, "{case}");
        assert_eq!(p2p.1.load(Ordering::SeqCst), primary_asked, "{case}");
        assert_eq!(!r.servers[0].paths.lock().is_empty(), upstream_asked, "{case}");
    }
}

/// Records the code owners each fetch gets, and serves nothing.
#[derive(Default)]
struct RecordsOwners(Mutex<Vec<B256Map<Address>>>);

#[async_trait]
impl Fetcher for RecordsOwners {
    async fn fetch(&self, _: B256, _: &[MissKey]) -> Result<(), FetchError> {
        Err(FetchError::NoSource)
    }
    async fn fetch_with_owners(
        &self,
        _: B256,
        _: &[MissKey],
        owners: &B256Map<Address>,
    ) -> Result<(), FetchError> {
        self.0.lock().push(owners.clone());
        Err(FetchError::NoSource)
    }
}

/// A run that reads an account and misses its code hands the fetcher that account for the
/// hash, in both round drivers.
#[tokio::test]
async fn the_rounds_hand_the_fetcher_the_account_of_each_missing_code() {
    use crate::{
        exec::{run_rounds, run_rounds_blocking, RoundsError},
        metrics::RoundMetrics,
    };
    use evm2::evm::Database;
    let r = rig(&[Mode::Honest]).await;
    r.fetcher.fetch(r.world.root, &[MissKey::Account(VIEW, None)]).await.unwrap();
    let hashes: crate::state::BlockHashes = Arc::new(|_| None);
    let read = |db: &mut crate::state::MissingDb| {
        let code_hash = db.get_account(&VIEW).unwrap().unwrap().code_hash;
        db.code_bytes(&code_hash).len()
    };
    let want: B256Map<Address> = std::iter::once((view_code_hash(), VIEW)).collect();
    let rec = RecordsOwners::default();
    let res = run_rounds(
        &r.state(),
        &hashes,
        &rec,
        None,
        crate::config::OnMiss::Fetch,
        3,
        &RoundMetrics::default(),
        read,
    )
    .await;
    assert_eq!(res.unwrap_err(), RoundsError::Fetch(FetchError::NoSource));
    assert_eq!(*rec.0.lock(), vec![want.clone()]);
    let rec = RecordsOwners::default();
    let permits = Arc::new(Semaphore::new(1));
    let res = run_rounds_blocking(
        &r.state(),
        &hashes,
        &rec,
        None,
        crate::config::OnMiss::Fetch,
        3,
        &permits,
        &RoundMetrics::default(),
        read,
    )
    .await;
    assert_eq!(res.unwrap_err(), RoundsError::Fetch(FetchError::NoSource));
    assert_eq!(*rec.0.lock(), vec![want]);
}

/// Real replies of rpc.pulsechain.com (369) and rpc.v4.testnet.pulsechain.com (943), both
/// erigon/2.4.1, saved on 2026-12-06 under `testdata/erigon-{369,943}/`. The 369 block is the
/// finalized block checkpoint.pulsechain.com served the same day.
mod real {
    use super::*;
    use crate::payload::{parse_beacon_block, ForkSchedule, Profile};

    const BEACON_369: &str = include_str!("../../testdata/checkpoint-369/blocks_finalized.json");
    const BATCH_369: &str = include_str!("../../testdata/erigon-369/batch.json");
    const PROOF_369: &str = include_str!("../../testdata/erigon-369/proof.json");
    const CODE_369: &str = include_str!("../../testdata/erigon-369/code.json");
    const BLOCK_943: &str = include_str!("../../testdata/erigon-943/block.json");
    const HEAD_943: &str = include_str!("../../testdata/erigon-943/block_number.json");
    const PROOF_943: &str = include_str!("../../testdata/erigon-943/proof.json");
    const CODE_943: &str = include_str!("../../testdata/erigon-943/code.json");
    /// Erigon's errors: a proof more than 100000 blocks back, an unknown block hash, an unknown
    /// method and a bad argument.
    const ERRORS: [&str; 5] = [
        include_str!("../../testdata/erigon-369/error_proof_too_old.json"),
        include_str!("../../testdata/erigon-943/error_proof_too_old.json"),
        include_str!("../../testdata/erigon-369/error_block_not_found.json"),
        include_str!("../../testdata/erigon-369/error_method.json"),
        include_str!("../../testdata/erigon-369/error_params.json"),
    ];
    /// WPLS on 369.
    const WPLS: Address = address!("A1077a294dDE1B09bB078844df40758a5D0f9a27");
    /// The deposit contract on 943.
    const DEPOSIT: Address = address!("3693693693693693693693693693693693693693");

    fn json(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    /// The `eth_blockNumber` reply of the saved 369 batch.
    fn head_369() -> String {
        json(BATCH_369)[0].to_string()
    }

    /// An endpoint that answers each call with the saved reply for its method, under the call's
    /// id. Records each call.
    async fn replay(
        replies: Vec<(&'static str, String)>,
    ) -> (Url, Arc<Mutex<Vec<(String, Value)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}{KEY_PATH}", listener.local_addr().unwrap()).parse().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let Some((_, body)) = read_request(&mut sock).await else { continue };
                let batch: Vec<Value> = serde_json::from_slice(&body).unwrap();
                let out: Vec<Value> = batch
                    .iter()
                    .map(|req| {
                        let method = req["method"].as_str().unwrap();
                        c.lock().push((method.to_owned(), req["params"].clone()));
                        let (_, saved) = replies.iter().find(|(m, _)| *m == method).unwrap();
                        let mut reply = json(saved);
                        reply["id"] = req["id"].clone();
                        reply
                    })
                    .collect();
                let out = serde_json::to_vec(&out).unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n",
                    out.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&out).await;
            }
        });
        (url, calls)
    }

    fn held_369() -> HeldBlock {
        let beacon_root = B256::repeat_byte(1);
        parse_beacon_block(&json(BEACON_369), beacon_root, &ForkSchedule::for_chain(369).unwrap())
            .unwrap()
            .block
    }

    fn held_943() -> HeldBlock {
        let block: alloy_rpc_types_eth::Block =
            serde_json::from_value(json(BLOCK_943)["result"].clone()).unwrap();
        let header = block.header.inner;
        // The header the reply holds hashes to the hash it names, and has the shape of the fork
        // 943 runs at its time: withdrawals, no blob gas.
        assert_eq!(header.hash_slow(), block.header.hash);
        assert_eq!(ForkSchedule::for_chain(943).unwrap().at(header.timestamp), Profile::Shanghai);
        assert!(header.withdrawals_root.is_some() && header.blob_gas_used.is_none());
        HeldBlock { hash: block.header.hash, header, beacon_root: B256::ZERO, body: Arc::default() }
    }

    struct Real {
        chain: Arc<HeaderChain>,
        store: Arc<dyn NodeStore>,
        fetcher: UpstreamFetcher,
        calls: Arc<Mutex<Vec<(String, Value)>>>,
    }

    async fn real(held: HeldBlock, replies: Vec<(&'static str, String)>) -> Real {
        let (url, calls) = replay(replies).await;
        let chain = Arc::new(HeaderChain::new());
        chain.seed(held);
        let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 24));
        let fetcher = UpstreamFetcher::new(
            Upstreams::new(vec![url]),
            chain.clone(),
            store.clone(),
            LiteMetrics::new(),
        );
        Real { chain, store, fetcher, calls }
    }

    /// Fetches `address` with `slots` and its code, and checks every value against the saved
    /// proof and code.
    async fn proof_and_code_verify(
        held: HeldBlock,
        head: String,
        proof: &str,
        code: &str,
        address: Address,
    ) {
        let root = held.header.state_root;
        let r = real(
            held,
            vec![
                ("eth_blockNumber", head),
                ("eth_getProof", proof.into()),
                ("eth_getCode", code.into()),
            ],
        )
        .await;
        let saved = json(proof)["result"].clone();
        let slots: Vec<B256> = saved["storageProof"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["key"].as_str().unwrap().parse().unwrap())
            .collect();
        let mut misses = vec![MissKey::Account(address, None)];
        misses.extend(slots.iter().map(|s| MissKey::Slot(address, *s)));
        r.fetcher.fetch(root, &misses).await.unwrap();

        let st = PartialState::new(r.store.clone(), root);
        let Lookup::Hit(Some(account)) = st.account(&address) else { panic!("account not held") };
        let quantity = |v: &Value| v.as_str().unwrap().parse::<U256>().unwrap();
        assert_eq!(account.balance, quantity(&saved["balance"]));
        assert_eq!(U256::from(account.nonce), quantity(&saved["nonce"]));
        assert_eq!(account.code_hash, saved["codeHash"].as_str().unwrap().parse::<B256>().unwrap());
        for s in saved["storageProof"].as_array().unwrap() {
            let slot = quantity(&s["key"]);
            assert_eq!(st.storage(&address, slot), Lookup::Hit(quantity(&s["value"])));
        }

        let owners: B256Map<Address> = std::iter::once((account.code_hash, address)).collect();
        r.fetcher
            .fetch_with_owners(root, &[MissKey::Code(account.code_hash)], &owners)
            .await
            .unwrap();
        let bytes: Bytes = serde_json::from_value(json(code)["result"].clone()).unwrap();
        assert!(bytes.len() > 1000);
        assert_eq!(st.code(&account.code_hash), Lookup::Hit(bytes));

        let at = json!({"blockHash": r.chain.head().unwrap().hash});
        let calls = r.calls.lock().clone();
        assert_eq!(calls[1], ("eth_getProof".to_owned(), json!([address, slots, at])));
        assert_eq!(calls.last().unwrap(), &("eth_getCode".to_owned(), json!([address, at])));
    }

    #[tokio::test]
    async fn a_real_369_proof_and_code_verify_against_the_beacon_blocks_state_root() {
        proof_and_code_verify(held_369(), head_369(), PROOF_369, CODE_369, WPLS).await;
        // WPLS's name and decimals: "Wrapped Pulse" and 18.
        let saved = json(PROOF_369)["result"]["storageProof"].clone();
        assert!(saved[0]["value"].as_str().unwrap().starts_with("0x577261707065642050756c7365"));
        assert_eq!(saved[1]["value"], "0x12");
    }

    #[tokio::test]
    async fn a_real_943_proof_and_code_verify_against_its_header() {
        proof_and_code_verify(held_943(), HEAD_943.to_owned(), PROOF_943, CODE_943, DEPOSIT).await;
    }

    #[tokio::test]
    async fn a_real_proof_checked_against_another_root_is_a_lie() {
        // The 943 proof against the 369 root.
        let held = held_369();
        let root = held.header.state_root;
        let r =
            real(held, vec![("eth_blockNumber", head_369()), ("eth_getProof", PROOF_943.into())])
                .await;
        let err = r.fetcher.fetch(root, &[MissKey::Account(DEPOSIT, None)]).await.unwrap_err();
        assert_eq!(err, FetchError::Unverifiable);
    }

    /// Each real error reply is no answer, not a lie: the fetch finds no source and the endpoint
    /// is not rested.
    #[tokio::test]
    async fn real_erigon_errors_are_unavailable_not_lies() {
        for error in ERRORS {
            let held = held_369();
            let root = held.header.state_root;
            let r = real(
                held,
                vec![
                    ("eth_blockNumber", head_369()),
                    ("eth_getProof", error.into()),
                    ("eth_getCode", error.into()),
                ],
            )
            .await;
            let owners: B256Map<Address> = std::iter::once((B256::ZERO, WPLS)).collect();
            let misses = [MissKey::Account(WPLS, None), MissKey::Code(B256::ZERO)];
            let err = r.fetcher.fetch_with_owners(root, &misses, &owners).await.unwrap_err();
            assert_eq!(err, FetchError::NoSource, "{error}");
            assert!(!r.fetcher.upstreams().endpoints[0].resting(Instant::now()), "{error}");
        }
    }

    /// The saved batch: replies in order, each by id, each proof verifying against the block.
    #[test]
    fn the_real_369_batch_reads_by_id() {
        let replies = parse_replies(BATCH_369.as_bytes()).unwrap();
        assert_eq!(replies.len(), 3);
        assert_eq!(quantity(&replies[0]["result"]), Some(0x1aedc92));
        let held = held_369();
        let proof: EIP1186AccountProofResponse =
            serde_json::from_value(replies[1]["result"].clone()).unwrap();
        let (address, balance) = (proof.address, proof.balance);
        let (account, _) =
            verify_account(held.header.state_root, address, &AccountProof::from(proof)).unwrap();
        // 0x…0369 holds sacrificed PLS and no code.
        let account = account.unwrap();
        assert_eq!((account.balance, account.code_hash), (balance, KECCAK_EMPTY));
        assert!(balance > U256::ZERO);
        let code: Bytes = serde_json::from_value(replies[2]["result"].clone()).unwrap();
        let code_369: Bytes = serde_json::from_value(json(CODE_369)["result"].clone()).unwrap();
        assert_eq!(code, code_369);
    }
}

/// Whatever an upstream or beacon sends back, a secret of its URL never reaches a log line, an
/// error, a debug form or a host label: not whole, not in pieces, not percent-encoded and not
/// JSON-escaped.
mod redaction {
    use super::*;
    use crate::beacon::BeaconClient;
    use proptest::prelude::*;

    /// Where the URL holds the secret.
    #[derive(Debug, Clone, Copy)]
    enum Place {
        User,
        Password,
        Path,
        Query,
    }

    /// How a reply carries the secret back.
    #[derive(Debug, Clone, Copy)]
    enum Echo {
        Whole,
        Pieces,
        Percent,
        JsonEscaped,
    }

    /// What the endpoint answers.
    #[derive(Debug, Clone, Copy)]
    enum Reply {
        /// A JSON-RPC error per call, the secret in its code, message and data.
        Error,
        /// Each result is the secret.
        Result,
        /// HTTP 500, the secret in the body.
        Status,
        /// Text that is not JSON.
        Garbage,
    }

    /// The URL with `secret` at `place`.
    fn url(addr: std::net::SocketAddr, place: Place, secret: &str) -> Url {
        let text = match place {
            Place::User => format!("http://{secret}@{addr}/rpc"),
            Place::Password => format!("http://user:{secret}@{addr}/rpc"),
            Place::Path => format!("http://{addr}/rpc/{secret}"),
            Place::Query => format!("http://{addr}/rpc?key={secret}"),
        };
        text.parse().unwrap()
    }

    /// JSON text of strings that carry `secret` as `echo` says.
    fn echoed(secret: &str, echo: Echo) -> Vec<String> {
        let half = secret.len() / 2;
        match echo {
            Echo::Whole => vec![format!("\"{secret}\"")],
            Echo::Pieces => {
                vec![format!("\"{}\"", &secret[..half]), format!("\"{}\"", &secret[half..])]
            }
            Echo::Percent => {
                vec![format!(
                    "\"{}\"",
                    secret.bytes().map(|b| format!("%{b:02X}")).collect::<String>()
                )]
            }
            Echo::JsonEscaped => {
                vec![format!(
                    "\"{}\"",
                    secret.chars().map(|c| format!("\\u{:04x}", c as u32)).collect::<String>()
                )]
            }
        }
    }

    /// `text` with percent and `\u` escapes decoded, so an escaped secret reads as itself.
    fn decoded(text: &str) -> String {
        let mut out = String::new();
        let b = text.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let hex = |s: &[u8]| {
                std::str::from_utf8(s).ok().and_then(|s| u32::from_str_radix(s, 16).ok())
            };
            if b[i] == b'%' &&
                i + 3 <= b.len() &&
                let Some(c) = hex(&b[i + 1..i + 3])
            {
                out.push(char::from_u32(c).unwrap_or('?'));
                i += 3;
            } else if b[i..].starts_with(b"\\u") &&
                i + 6 <= b.len() &&
                let Some(c) = hex(&b[i + 2..i + 6])
            {
                out.push(char::from_u32(c).unwrap_or('?'));
                i += 6;
            } else {
                out.push(b[i] as char);
                i += 1;
            }
        }
        out
    }

    /// Fails when `shown` holds any 8 characters of `secret` in a row, as they are or escaped.
    fn assert_hidden(shown: &str, secret: &str) {
        // A debug form doubles each backslash: undo that before decoding.
        let mut plain = shown.to_owned();
        while plain.contains("\\\\") {
            plain = plain.replace("\\\\", "\\");
        }
        let plain = decoded(&decoded(&plain));
        for w in secret.as_bytes().windows(8) {
            let w = std::str::from_utf8(w).unwrap();
            if let Some(line) = plain.lines().find(|l| l.contains(w)) {
                panic!("{w} of the secret leaked: {line}");
            }
        }
    }

    /// An endpoint that answers every request with `reply`, carrying the echo.
    async fn echoing(reply: Reply, echo: Vec<String>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let echo = echo.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1 << 16];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let body_start = req.find("\r\n\r\n").map_or(req.len(), |i| i + 4);
                    let ids = serde_json::from_str::<Vec<Value>>(&req[body_start..])
                        .map(|b| b.len())
                        .unwrap_or(1);
                    let first = &echo[0];
                    let all = echo.join(",");
                    let (status, body) = match reply {
                        Reply::Error => {
                            let replies: Vec<String> = (0..ids)
                                .map(|id| {
                                    format!(
                                        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\
                                         \"error\":{{\"code\":{first},\
                                         \"message\":{first},\"data\":[{all}]}}}}"
                                    )
                                })
                                .collect();
                            ("200 OK", format!("[{}]", replies.join(",")))
                        }
                        Reply::Result => {
                            let replies: Vec<String> = (0..ids)
                                .map(|id| {
                                    format!(
                                        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{first},\
                                         \"x\":[{all}]}}"
                                    )
                                })
                                .collect();
                            ("200 OK", format!("[{}]", replies.join(",")))
                        }
                        Reply::Status => ("500 Internal Server Error", format!("[{all}]")),
                        Reply::Garbage => ("200 OK", format!("not json {all}")),
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body.as_bytes()).await;
                });
            }
        });
        addr
    }

    fn place() -> impl Strategy<Value = Place> {
        prop_oneof![Just(Place::User), Just(Place::Password), Just(Place::Path), Just(Place::Query)]
    }

    fn echo() -> impl Strategy<Value = Echo> {
        prop_oneof![
            Just(Echo::Whole),
            Just(Echo::Pieces),
            Just(Echo::Percent),
            Just(Echo::JsonEscaped)
        ]
    }

    fn reply() -> impl Strategy<Value = Reply> {
        prop_oneof![
            Just(Reply::Error),
            Just(Reply::Result),
            Just(Reply::Status),
            Just(Reply::Garbage)
        ]
    }

    /// Capitals past `F`: logs hold hex and lower-case names, so no window of the secret is in
    /// one by chance.
    const SECRET: &str = "[G-Z]{24}";

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn a_url_secret_never_reaches_a_log_line_an_error_or_a_debug_form(
            secret in SECRET, place in place(), echo in echo(), reply in reply(),
        ) {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                let logs = crate::testing::logs::capture(tracing::Level::DEBUG);
                let addr = echoing(reply, echoed(&secret, echo)).await;
                let url = url(addr, place, &secret);

                // The upstream client: a probe, an account fetch and a code fetch.
                let world = test_world();
                let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 20));
                let fetcher = UpstreamFetcher::new(
                    Upstreams::new(vec![url.clone()]),
                    chain_at(&world),
                    store,
                    LiteMetrics::new(),
                );
                fetcher.upstreams().probe().await;
                let owners: B256Map<Address> = std::iter::once((view_code_hash(), VIEW)).collect();
                let misses = [MissKey::Account(ALICE, None), MissKey::Code(view_code_hash())];
                let fetched = fetcher.fetch_with_owners(world.root, &misses, &owners).await;

                // The beacon client: every call, against the same endpoint.
                let beacon = BeaconClient::new(url.clone());
                let mut shown = vec![
                    format!("{fetched:?}"),
                    format!("{fetcher:?}"),
                    format!("{beacon:?}"),
                    beacon.host().to_owned(),
                    crate::beacon::host_label(&url),
                ];
                if let Err(e) = fetched {
                    shown.push(e.to_string());
                }
                let results = [
                    beacon.head_root().await.map(|_| ()),
                    beacon.finalized_root().await.map(|_| ()),
                    beacon.block("finalized").await.map(|_| ()),
                    beacon.block_root("finalized").await.map(|_| ()),
                    beacon.genesis().await.map(|_| ()),
                    beacon.fork_schedule().await.map(|_| ()),
                    beacon.events(Duration::from_secs(2)).await.map(|_| ()),
                ];
                for r in results {
                    shown.push(format!("{r:?}"));
                    if let Err(e) = r {
                        shown.push(e.to_string());
                    }
                }
                shown.push(logs.text());
                drop(logs);
                for s in &shown {
                    assert_hidden(s, &secret);
                }
            });
        }

        /// A host label names the scheme and the last two labels of a domain only, wherever in
        /// the URL the secret is: in the userinfo, a subdomain, the port's place, the path, the
        /// query or the fragment.
        #[test]
        fn a_host_label_holds_no_part_of_a_url_secret(
            secret in SECRET,
            domain in "[a-z][a-z0-9-]{0,10}\\.[a-z]{2,6}",
            at in 0..6usize,
            scheme in prop_oneof![Just("http"), Just("https"), Just("ws")],
        ) {
            let text = match at {
                0 => format!("{scheme}://{secret}@{domain}/"),
                1 => format!("{scheme}://u:{secret}@{domain}/"),
                2 => format!("{scheme}://{secret}.eu.{domain}/"),
                3 => format!("{scheme}://{domain}/v1/{secret}/369"),
                4 => format!("{scheme}://{domain}/?apikey={secret}&x=1"),
                _ => format!("{scheme}://{domain}/#{secret}"),
            };
            let url: Url = text.parse().unwrap();
            let label = crate::beacon::host_label(&url);
            let want = if at == 2 {
                format!("{scheme}://*.{domain}")
            } else {
                format!("{scheme}://{domain}")
            };
            prop_assert_eq!(&label, &want);
            // A domain is lower-cased: compare without case.
            assert_hidden(&label.to_uppercase(), &secret);
        }
    }

    /// The check fails on a log line that shows the secret in any of the echo forms.
    #[test]
    fn the_check_sees_every_echo_form() {
        let secret = "GHIJKLMNOPQRSTUVWXYZGHIJ";
        for echo in [Echo::Whole, Echo::Pieces, Echo::Percent, Echo::JsonEscaped] {
            for text in echoed(secret, echo) {
                let shown = format!("code=Some(String({text:?}))");
                assert!(
                    std::panic::catch_unwind(|| assert_hidden(&shown, secret)).is_err(),
                    "{echo:?} not seen in {shown}"
                );
            }
        }
    }
}

/// The batch and retry logic under random per-call and per-endpoint failures, against a model.
mod invariants {
    use super::*;
    use proptest::prelude::*;

    /// How one endpoint answers as a whole.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Whole {
        /// Each call as its per-call mode says.
        PerCall,
        /// HTTP 500 to every batch.
        Down,
        /// `eth_blockNumber` below the block.
        Behind,
        /// A body that is not JSON.
        Garbage,
    }

    /// How one endpoint answers one account.
    const PER_CALL: [Mode; 4] = [Mode::Honest, Mode::Liar, Mode::Errors, Mode::Null];

    #[derive(Debug, Clone)]
    struct Script {
        whole: Whole,
        /// The mode of each account, by index.
        per_call: Vec<Mode>,
    }

    fn account(i: usize) -> Address {
        let mut a = [0u8; 20];
        a[0] = 0xaa;
        a[19] = u8::try_from(i).unwrap();
        Address::from(a)
    }

    fn index(a: &Address) -> usize {
        usize::from(a.0[19])
    }

    /// The reply of an endpoint that answers as `script` says to `req`.
    fn scripted_reply(world: &World, script: &Script, req: &Value) -> Value {
        let method = req["method"].as_str().unwrap();
        let mode = if method != "eth_blockNumber" {
            let a: Address = serde_json::from_value(req["params"][0].clone()).unwrap();
            script.per_call[index(&a)]
        } else if script.whole == Whole::Behind {
            Mode::Behind
        } else {
            Mode::Honest
        };
        match answer(world, mode, method, &req["params"]) {
            Some(result) => json!({"jsonrpc": "2.0", "id": req["id"], "result": result}),
            None => json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000}}),
        }
    }

    /// An endpoint that answers as `script` says. Records every call of every batch it gets.
    async fn scripted(
        world: Arc<World>,
        script: Script,
    ) -> (Url, Arc<Mutex<Vec<(String, Value)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}{KEY_PATH}", listener.local_addr().unwrap()).parse().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let Some((_, body)) = read_request(&mut sock).await else { continue };
                let batch: Vec<Value> = serde_json::from_slice(&body).unwrap();
                for req in &batch {
                    c.lock()
                        .push((req["method"].as_str().unwrap().to_owned(), req["params"].clone()));
                }
                let (status, reply) = match script.whole {
                    Whole::Down => ("500 Internal Server Error", b"down".to_vec()),
                    Whole::Garbage => ("200 OK", b"{not json".to_vec()),
                    Whole::PerCall | Whole::Behind => {
                        let replies: Vec<Value> =
                            batch.iter().map(|req| scripted_reply(&world, &script, req)).collect();
                        ("200 OK", serde_json::to_vec(&replies).unwrap())
                    }
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                         connection: close\r\n\r\n",
                    reply.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&reply).await;
            }
        });
        (url, calls)
    }

    /// What the fetch should do: the accounts each endpoint is asked for, in order, the accounts
    /// served, and whether an answer failed verification.
    fn model(scripts: &[Script], accounts: usize) -> (Vec<Vec<usize>>, Vec<usize>, bool) {
        let mut left: Vec<usize> = (0..accounts).collect();
        let (mut asked, mut served, mut bad) = (Vec::new(), Vec::new(), false);
        for s in scripts {
            let mut mine = Vec::new();
            if left.is_empty() {
                asked.push(mine);
                continue;
            }
            let mut next = Vec::new();
            let mut chunks = left.chunks(BATCH_CALLS);
            while let Some(chunk) = chunks.next() {
                mine.extend_from_slice(chunk);
                if s.whole != Whole::PerCall {
                    next.extend_from_slice(chunk);
                    continue;
                }
                let mut lied = None;
                for (i, a) in chunk.iter().enumerate() {
                    match s.per_call[*a] {
                        Mode::Honest => served.push(*a),
                        Mode::Liar => {
                            lied = Some(i);
                            break;
                        }
                        _ => next.push(*a),
                    }
                }
                if let Some(i) = lied {
                    bad = true;
                    next.extend_from_slice(&chunk[i..]);
                    next.extend(chunks.by_ref().flatten());
                    break;
                }
            }
            asked.push(mine);
            left = next;
        }
        (asked, served, bad)
    }

    fn script(accounts: usize) -> impl Strategy<Value = Script> {
        (
            prop_oneof![
                6 => Just(Whole::PerCall),
                1 => Just(Whole::Down),
                1 => Just(Whole::Behind),
                1 => Just(Whole::Garbage),
            ],
            proptest::collection::vec(0..PER_CALL.len(), accounts),
        )
            .prop_map(|(whole, modes)| Script {
                whole,
                per_call: modes.into_iter().map(|m| PER_CALL[m]).collect(),
            })
    }

    fn case() -> impl Strategy<Value = (usize, Vec<Script>)> {
        (1..45usize).prop_flat_map(|n| (Just(n), proptest::collection::vec(script(n), 1..5)))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Every account is served or the fetch fails, no endpoint is asked for an account twice,
        /// an endpoint that sent a bad answer is asked nothing more and what it had left goes to
        /// the next one, and the fetch ends.
        #[test]
        fn the_retry_logic_follows_the_model((accounts, scripts) in case()) {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                let world = test_world();
                let mut urls = Vec::new();
                let mut recorded = Vec::new();
                for s in &scripts {
                    let (url, calls) = scripted(world.clone(), s.clone()).await;
                    urls.push(url);
                    recorded.push(calls);
                }
                let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 24));
                let ups = Upstreams::new(urls);
                let fetcher =
                    UpstreamFetcher::new(ups, chain_at(&world), store.clone(), LiteMetrics::new());
                let misses: Vec<MissKey> =
                    (0..accounts).map(|i| MissKey::Account(account(i), None)).collect();
                let started = std::time::Instant::now();
                let fetch = fetcher.fetch(world.root, &misses);
                let got = tokio::time::timeout(Duration::from_secs(30), fetch)
                    .await
                    .expect("the fetch ends");
                assert!(started.elapsed() < Duration::from_secs(30));

                let (want_asked, want_served, want_bad) = model(&scripts, accounts);
                for (e, calls) in recorded.iter().enumerate() {
                    let asked: Vec<usize> = calls
                        .lock()
                        .iter()
                        .filter(|(m, _)| m == "eth_getProof")
                        .map(|(_, p)| index(&serde_json::from_value(p[0].clone()).unwrap()))
                        .collect();
                    let mut unique = asked.clone();
                    unique.sort_unstable();
                    unique.dedup();
                    assert_eq!(
                        unique.len(),
                        asked.len(),
                        "endpoint {e} was asked for an account twice: {asked:?}"
                    );
                    assert_eq!(asked, want_asked[e], "endpoint {e}");
                }
                let st = PartialState::new(store, world.root);
                let held: Vec<usize> = (0..accounts)
                    .filter(|i| matches!(st.account(&account(*i)), Lookup::Hit(_)))
                    .collect();
                // Each served account is held. Others may be too: their path shares the nodes of
                // a served one.
                assert!(want_served.iter().all(|a| held.contains(a)), "{held:?} {want_served:?}");
                let want = match (want_served.len() == accounts, want_bad) {
                    (true, _) => Ok(()),
                    (false, true) => Err(FetchError::Unverifiable),
                    (false, false) => Err(FetchError::NoSource),
                };
                assert_eq!(got, want);
            });
        }
    }

    /// The model is not the code: a model that keeps asking a lying endpoint disagrees with it.
    #[test]
    fn the_model_tells_a_lie_from_an_error() {
        let s = |m: Mode| Script { whole: Whole::PerCall, per_call: vec![m; 3] };
        assert_eq!(
            model(&[s(Mode::Liar), s(Mode::Honest)], 3),
            (vec![vec![0, 1, 2], vec![0, 1, 2]], vec![0, 1, 2], true)
        );
        assert_eq!(
            model(&[s(Mode::Errors), s(Mode::Errors)], 3),
            (vec![vec![0, 1, 2], vec![0, 1, 2]], vec![], false)
        );
    }
}


/// A mainnet block after Osaka (and BPO2), recorded from a public endpoint by
/// `scripts/record-call-fixture.py`: the block, two `eth_call`s with their results, and the
/// proofs and code of every account and slot the calls touch.
const MAINNET_CALLS: &str = include_str!("../../testdata/mainnet_calls.json");

/// An endpoint that replays the recorded proofs and code at [`KEY_PATH`]. A proof of a slot that
/// was not recorded is an error, so a call that reads more than mainnet's does fails.
async fn replay(fixture: Arc<Value>) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}{KEY_PATH}", listener.local_addr().unwrap()).parse().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let fixture = fixture.clone();
            tokio::spawn(async move {
                let Some((_, body)) = read_request(&mut sock).await else { return };
                let batch: Vec<Value> = serde_json::from_slice(&body).unwrap();
                let replies: Vec<Value> = batch
                    .iter()
                    .map(|req| {
                        let p = &req["params"];
                        let address = || p[0].as_str().unwrap().to_ascii_lowercase();
                        let result = match req["method"].as_str().unwrap() {
                            "eth_blockNumber" => Some(fixture["block"]["number"].clone()),
                            "eth_getCode" => fixture["codes"].get(address()).cloned(),
                            "eth_getProof" => fixture["proofs"].get(address()).and_then(|proof| {
                                let mut proof = proof.clone();
                                let asked: Vec<B256> =
                                    serde_json::from_value(p[1].clone()).unwrap();
                                let held = proof["storageProof"].as_array().unwrap().clone();
                                let key = |s: &Value| s["key"].as_str()?.parse::<B256>().ok();
                                let slots: Option<Vec<Value>> = asked
                                    .iter()
                                    .map(|k| held.iter().find(|s| key(s) == Some(*k)).cloned())
                                    .collect();
                                proof["storageProof"] = Value::Array(slots?);
                                Some(proof)
                            }),
                            _ => None,
                        };
                        let Some(result) = result else {
                            // The recorder script re-records a fixture from these lines.
                            eprintln!("NOT RECORDED {req}");
                            let error = json!({"code": -32000, "message": "not recorded"});
                            return json!({"jsonrpc": "2.0", "id": req["id"], "error": error});
                        };
                        json!({"jsonrpc": "2.0", "id": req["id"], "result": result})
                    })
                    .collect();
                let reply = serde_json::to_vec(&replies).unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n",
                    reply.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&reply).await;
            });
        }
    });
    url
}

/// Two mainnet calls after Osaka run through the chain-1 EVM on state that the upstream fetcher
/// proves against the block's state root, and answer what mainnet answered: a USDC balance (a
/// proxy that delegatecalls its implementation) and Chainlink's ETH/USD round (a proxy over an
/// aggregator).
#[tokio::test]
async fn mainnet_calls_after_osaka_run_on_proved_state() {
    let fixture: Arc<Value> = Arc::new(serde_json::from_str(MAINNET_CALLS).unwrap());
    let (ctx, header) = mainnet_ctx(fixture.clone()).await;
    for call in fixture["calls"].as_array().unwrap() {
        let want: Bytes = serde_json::from_value(call["result"].clone()).unwrap();
        let got = crate::call::eth_call(&ctx, mainnet_call(call), &header).await.unwrap();
        assert_eq!(got, crate::call::CallOutcome::Success(want), "{}", call["to"]);
    }
}

/// On chain 1 an upstream that lies is refused like one on 369: a changed storage value or
/// account balance no longer proves against the block's state root, so the call fails and
/// returns nothing the upstream made up.
#[tokio::test]
async fn a_mainnet_upstream_that_lies_in_a_proof_is_refused() {
    let honest: Value = serde_json::from_str(MAINNET_CALLS).unwrap();
    let call = &honest["calls"][0];
    // The proof of the called contract, whose storage the call reads.
    let to = call["to"].as_str().unwrap().to_ascii_lowercase();
    let lie = |edit: &dyn Fn(&mut Value)| {
        let mut fixture = honest.clone();
        let proof = &mut fixture["proofs"][&to];
        assert!(proof["storageProof"].as_array().is_some_and(|s| !s.is_empty()));
        edit(proof);
        Arc::new(fixture)
    };
    let slot_lie = lie(&|p| p["storageProof"][0]["value"] = json!("0x1234"));
    let balance_lie = lie(&|p| p["balance"] = json!("0xde0b6b3a7640000"));
    for fixture in [slot_lie, balance_lie] {
        let (ctx, header) = mainnet_ctx(fixture).await;
        let got = crate::call::eth_call(&ctx, mainnet_call(call), &header).await;
        assert!(got.is_err(), "a lie was answered: {got:?}");
    }
}

/// The `eth_call` request of a recorded mainnet call.
fn mainnet_call(call: &Value) -> alloy_rpc_types_eth::TransactionRequest {
    serde_json::from_value(json!({"from": call["from"], "to": call["to"], "input": call["data"]}))
        .unwrap()
}

/// A chain-1 call context whose one upstream replays `fixture`, and the fixture's block header.
async fn mainnet_ctx(fixture: Arc<Value>) -> (crate::call::ExecCtx, alloy_consensus::Header) {
    use reth_chainspec::EthereumHardforks;
    let rpc: alloy_rpc_types_eth::Header =
        serde_json::from_value(fixture["block"].clone()).unwrap();
    let header = rpc.inner;
    // The header the node holds is the one mainnet hashed.
    assert_eq!(header.hash_slow(), rpc.hash);
    let spec = crate::config::chain_spec(1).unwrap();
    assert!(spec.is_osaka_active_at_timestamp(header.timestamp));
    let chain = Arc::new(HeaderChain::new());
    chain.seed(HeldBlock {
        hash: rpc.hash,
        header: header.clone(),
        beacon_root: B256::ZERO,
        body: Arc::default(),
    });
    let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 26));
    let upstreams = Upstreams::new(vec![replay(fixture).await]);
    let fetcher = UpstreamFetcher::new(upstreams, chain, store.clone(), LiteMetrics::new());
    let ctx = crate::call::ExecCtx::new(
        1,
        store,
        Arc::new(|_| None),
        Arc::new(fetcher),
        crate::config::OnMiss::Fetch,
        40,
    )
    .unwrap();
    (ctx, header)
}
