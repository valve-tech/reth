//! The miss-and-retry round driver.
//!
//! A closure runs against a [`MissingDb`]. A run with misses is thrown away; the misses are
//! fetched through the verifier and the closure runs again. A result is accepted only from a run
//! with no misses, so an answer never depends on a default that stood in for missing state.

use crate::{
    config::OnMiss,
    metrics::RoundMetrics,
    state::{BlockHashes, Lookup, MissKey, MissingDb, PartialState},
};
use alloy_primitives::{map::B256Map, Address, B256};
use async_trait::async_trait;
use futures::{future::WeakShared, FutureExt};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Why fetching state failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// No peer could serve it (all failed or none connected).
    #[error("no source could serve the request")]
    NoSource,
    /// Every attempt returned data that failed verification.
    #[error("every source returned data that failed verification")]
    Unverifiable,
}

/// Fills the store, through the verifier, with what a round missed.
#[async_trait]
pub trait Fetcher: Send + Sync {
    /// Fetches and verifies `misses` at state root `root`.
    async fn fetch(&self, root: B256, misses: &[MissKey]) -> Result<(), FetchError>;

    /// [`Self::fetch`], with an account for each code hash where the run read one. A source that
    /// serves code by account, not by hash, needs it; the default ignores it.
    async fn fetch_with_owners(
        &self,
        root: B256,
        misses: &[MissKey],
        _owners: &B256Map<Address>,
    ) -> Result<(), FetchError> {
        self.fetch(root, misses).await
    }
}

/// Joins identical fetches that are in flight at once: the same root, misses and owners go to the
/// inner fetcher once, and each caller gets its answer. Nothing is cached: a fetch that starts
/// after the first one ended goes out again.
pub struct JoinedFetch {
    inner: Arc<dyn Fetcher>,
    flights: parking_lot::Mutex<FlightMap>,
}

/// One state fetch: its root, misses, and owners (sorted, so equal maps give equal keys).
type FlightKey = (B256, Arc<[MissKey]>, Arc<[(B256, Address)]>);
type FetchFuture = futures::future::BoxFuture<'static, Result<(), FetchError>>;
/// The fetches in flight. Held weakly: a fetch every caller has left is dropped with them.
type FlightMap = std::collections::HashMap<FlightKey, WeakShared<FetchFuture>>;

/// Removes a fetch from the map once its last caller has left it.
struct Leave<'a> {
    flights: &'a parking_lot::Mutex<FlightMap>,
    key: FlightKey,
}

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        let mut flights = self.flights.lock();
        if flights.get(&self.key).is_some_and(|flight| flight.upgrade().is_none()) {
            flights.remove(&self.key);
        }
    }
}

impl JoinedFetch {
    /// Joins the fetches of `inner`.
    pub fn new(inner: Arc<dyn Fetcher>) -> Self {
        Self { inner, flights: parking_lot::Mutex::new(FlightMap::default()) }
    }
}

impl std::fmt::Debug for JoinedFetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinedFetch").finish_non_exhaustive()
    }
}

#[async_trait]
impl Fetcher for JoinedFetch {
    async fn fetch(&self, root: B256, misses: &[MissKey]) -> Result<(), FetchError> {
        self.fetch_with_owners(root, misses, &B256Map::default()).await
    }

    async fn fetch_with_owners(
        &self,
        root: B256,
        misses: &[MissKey],
        owners: &B256Map<Address>,
    ) -> Result<(), FetchError> {
        let mut owner_list: Vec<(B256, Address)> = owners.iter().map(|(h, a)| (*h, *a)).collect();
        owner_list.sort_unstable();
        // Dropped after this caller's share of the fetch.
        let leave = Leave { flights: &self.flights, key: (root, misses.into(), owner_list.into()) };
        let flight = {
            let mut flights = self.flights.lock();
            let running = flights.get(&leave.key).and_then(WeakShared::upgrade);
            running.unwrap_or_else(|| {
                let (inner, misses, owners) =
                    (self.inner.clone(), leave.key.1.clone(), owners.clone());
                let started = async move { inner.fetch_with_owners(root, &misses, &owners).await }
                    .boxed()
                    .shared();
                if let Some(weak) = started.downgrade() {
                    flights.insert(leave.key.clone(), weak);
                }
                started
            })
        };
        flight.await
    }
}

/// Receives misses to fetch in the background (`error-and-warm`).
pub trait WarmSink: Send + Sync {
    /// Queues `misses` at `root`. Must not block.
    fn warm(&self, root: B256, misses: Vec<MissKey>);
}

/// A round that misses more keys than this is large, see [`BatchShare::large_rounds`].
const LARGE_ROUND: usize = 256;

/// What the items of one batch may use together, so that a batch, whose items run at once, takes
/// no more from other clients than a few requests do.
#[derive(Debug)]
pub struct BatchShare {
    /// EVM runs: fewer than [`MAX_CONCURRENT_EXECUTIONS`](crate::call::MAX_CONCURRENT_EXECUTIONS).
    executions: Arc<Semaphore>,
    /// Requests with a round of more than [`LARGE_ROUND`] misses. The misses are held, uncharged,
    /// until the fetch ends.
    large_rounds: Arc<Semaphore>,
    /// Blocking renders.
    pub renders: Arc<Semaphore>,
    /// Reads of one block's receipts. What such a read holds is uncharged until it is rendered.
    pub receipt_reads: Arc<Semaphore>,
    /// The stored receipt sets the batch's wide reads may take: one budget for the whole batch.
    pub(crate) disk: Arc<crate::rpc::DiskBudget>,
}

impl BatchShare {
    /// A share with `receipt_reads` places for reads of receipts.
    pub fn new(receipt_reads: usize) -> Arc<Self> {
        let places = |n| Arc::new(Semaphore::new(n));
        Arc::new(Self {
            executions: places(2),
            large_rounds: places(1),
            renders: places(1),
            receipt_reads: places(receipt_reads),
            disk: Arc::new(crate::rpc::DiskBudget::new(crate::rpc::MAX_LOG_DISK_BYTES)),
        })
    }

    /// The share of the batch this task answers an item of, if it does.
    pub fn current() -> Option<Arc<Self>> {
        BATCH_SHARE.try_with(Arc::clone).ok()
    }
}

tokio::task_local! {
    /// Set while a batch item is answered.
    pub static BATCH_SHARE: Arc<BatchShare>;
}

/// A place in `share`, if there is one. It is held until the result is dropped.
pub async fn batch_place(
    share: Option<&Arc<BatchShare>>,
    of: impl FnOnce(&BatchShare) -> &Arc<Semaphore>,
) -> Option<OwnedSemaphorePermit> {
    // The semaphores are never closed.
    of(share?).clone().acquire_owned().await.ok()
}

/// Why the rounds did not produce a result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoundsError {
    /// `error` or `error-and-warm`: the first run needed this many pieces. Nothing was fetched
    /// inline.
    #[error("{0} pieces of state are not verified locally")]
    Missing(u64),
    /// Fetching failed.
    #[error("fetch failed: {0}")]
    Fetch(#[from] FetchError),
    /// A run with complete state read the hash of a block outside the held header chain.
    #[error("the hash of block {0} is outside the held header chain")]
    BlockHashUnavailable(u64),
    /// A run missed exactly what the run before it missed, so the fetch made nothing readable.
    #[error("round {0} missed the same state after it was fetched")]
    NoProgress(u32),
    /// The closure still had misses after `max_rounds` runs.
    #[error("state kept changing the set of misses after {0} rounds")]
    TooManyRounds(u32),
    /// The blocking run did not finish (it panicked or the runtime is shutting down).
    #[error("execution aborted")]
    Aborted,
}

/// A result and how many runs it took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rounds<T> {
    /// The result of the run that had no misses.
    pub value: T,
    /// How many runs it took (1 when state was complete).
    pub rounds: u32,
}

/// Runs `f` until it completes with no misses. `metrics` records the runs, the keys fetched, and
/// a request that reaches `max_rounds`.
#[expect(clippy::too_many_arguments)]
pub async fn run_rounds<T>(
    state: &PartialState,
    hashes: &BlockHashes,
    fetcher: &dyn Fetcher,
    warm: Option<&dyn WarmSink>,
    mode: OnMiss,
    max_rounds: u32,
    metrics: &RoundMetrics,
    mut f: impl FnMut(&mut MissingDb) -> T,
) -> Result<Rounds<T>, RoundsError> {
    let mut runs = Runs { metrics, runs: 0 };
    let mut stuck = Stuck::default();
    for round in 1..=max_rounds {
        let mut db = MissingDb::new(state.clone(), hashes.clone());
        let value = f(&mut db);
        runs.runs = round;
        let misses = db.take_misses();
        if misses.is_empty() {
            return Ok(Rounds { value, rounds: round });
        }
        let owners = db.take_code_owners();
        let got =
            handle_misses(state, fetcher, warm, mode, misses, &owners, round, &mut stuck).await?;
        metrics.fetched(state_keys(&got));
    }
    metrics.exhausted();
    Err(RoundsError::TooManyRounds(max_rounds))
}

/// Records the runs of one request when the request ends: with a result, with an error, or
/// dropped by its caller at a deadline.
struct Runs<'a> {
    metrics: &'a RoundMetrics,
    runs: u32,
}

impl Drop for Runs<'_> {
    fn drop(&mut self) {
        self.metrics.runs(self.runs);
    }
}

/// The keys among `keys` that name state. No fetch serves a block hash.
fn state_keys(keys: &[MissKey]) -> usize {
    keys.iter().filter(|k| !matches!(k, MissKey::Header(_))).count()
}

/// Like [`run_rounds`], for heavy closures (EVM runs): each run goes to a blocking thread, at most
/// as many at once as `permits` allows, so the async workers keep answering other requests.
///
/// A run reads the code of nearly every account it loads, so a round also fetches the code of the
/// accounts it fetched, and a nested contract costs one round instead of two.
#[expect(clippy::too_many_arguments)]
pub async fn run_rounds_blocking<T, F>(
    state: &PartialState,
    hashes: &BlockHashes,
    fetcher: &dyn Fetcher,
    warm: Option<&dyn WarmSink>,
    mode: OnMiss,
    max_rounds: u32,
    permits: &std::sync::Arc<tokio::sync::Semaphore>,
    metrics: &RoundMetrics,
    f: F,
) -> Result<Rounds<T>, RoundsError>
where
    T: Send + 'static,
    F: FnMut(&mut MissingDb) -> T + Send + 'static,
{
    let mut f = f;
    let mut runs = Runs { metrics, runs: 0 };
    let mut stuck = Stuck::default();
    let share = BatchShare::current();
    let mut large_round = None;
    for round in 1..=max_rounds {
        let (value, misses, owners) = loop {
            // Dropped with this future, so the closure can see that no one waits for it.
            let caller = Arc::new(());
            let mut db =
                MissingDb::new(state.clone(), hashes.clone()).watching(Arc::downgrade(&caller));
            let place = batch_place(share.as_ref(), |share| &share.executions).await;
            // The permits move into the blocking task: a caller that gives up (a request timeout)
            // does not free the slot while the run is still going.
            let permit = permits.clone().acquire_owned().await.map_err(|_| RoundsError::Aborted)?;
            let (back, value, misses, owners) = tokio::task::spawn_blocking(move || {
                let value = f(&mut db);
                drop((permit, place));
                (f, value, db.take_misses(), db.take_code_owners())
            })
            .await
            .map_err(|_| RoundsError::Aborted)?;
            drop(caller);
            f = back;
            let Some(share) = &share else { break (value, misses, owners) };
            if misses.len() <= LARGE_ROUND || large_round.is_some() {
                break (value, misses, owners);
            }
            large_round = share.large_rounds.clone().try_acquire_owned().ok();
            if large_round.is_some() {
                break (value, misses, owners);
            }
            // Many items that wait with large misses would hold them all: run again in turn.
            drop((value, misses, owners));
            large_round = batch_place(Some(share), |share| &share.large_rounds).await;
        };
        runs.runs = round;
        if misses.is_empty() {
            return Ok(Rounds { value, rounds: round });
        }
        // The output of a run over missing state is void: not held while the fetch runs.
        drop(value);
        let got =
            handle_misses(state, fetcher, warm, mode, misses, &owners, round, &mut stuck).await?;
        metrics.fetched(state_keys(&got));
        let (codes, owners) = unheld_code(state, &got);
        // Best effort: a run that needs the code misses it, and that fetch reports its error.
        if !codes.is_empty() {
            match fetcher.fetch_with_owners(state.root(), &codes, &owners).await {
                Ok(()) => metrics.fetched(codes.len()),
                Err(e) => tracing::debug!(%e, codes = codes.len(), "code prefetch failed"),
            }
        }
    }
    metrics.exhausted();
    Err(RoundsError::TooManyRounds(max_rounds))
}

/// The code misses of the accounts among `fetched` that now resolve, each once, and the
/// account of each.
fn unheld_code(state: &PartialState, fetched: &[MissKey]) -> (Vec<MissKey>, B256Map<Address>) {
    let (mut codes, mut owners) = (Vec::new(), B256Map::default());
    for key in fetched {
        if let MissKey::Account(address, _) = key &&
            let Lookup::Hit(Some(account)) = state.account(address) &&
            let Lookup::Miss(code) = state.code(&account.code_hash) &&
            !codes.contains(&code)
        {
            codes.push(code);
            owners.insert(account.code_hash, *address);
        }
    }
    (codes, owners)
}

/// Fetches in a row that leave the same misses unreadable before the rounds end. One is not
/// enough: the shared cache may evict the fetched nodes before the check reads them.
const STUCK_FETCHES: u32 = 2;

/// The misses of the last fetch if any of them still missed right after it, and how many fetches
/// in a row left those same misses so.
#[derive(Debug, Default)]
struct Stuck {
    misses: Vec<MissKey>,
    fetches: u32,
}

/// Fetches `misses` in `fetch` mode and returns them, and records in `stuck` whether the fetch
/// left any of them unreadable.
#[expect(clippy::too_many_arguments)]
async fn handle_misses(
    state: &PartialState,
    fetcher: &dyn Fetcher,
    warm: Option<&dyn WarmSink>,
    mode: OnMiss,
    misses: Vec<MissKey>,
    owners: &B256Map<Address>,
    round: u32,
    stuck: &mut Stuck,
) -> Result<Vec<MissKey>, RoundsError> {
    // No fetch extends the header chain, so a hash miss in a run with complete state is final.
    // With state misses too, a default may have named the block, so those are fetched first.
    if let Some(MissKey::Header(n)) = misses.first() &&
        misses.iter().all(|k| matches!(k, MissKey::Header(_)))
    {
        return Err(RoundsError::BlockHashUnavailable(*n));
    }
    // The same misses after fetches that each left one of them unreadable mean the fetches
    // stored nothing they can use (an unserved or malformed node), and another run is waste.
    if stuck.fetches >= STUCK_FETCHES && misses == stuck.misses {
        return Err(RoundsError::NoProgress(round));
    }
    match mode {
        OnMiss::Error => Err(RoundsError::Missing(misses.len() as u64)),
        OnMiss::ErrorAndWarm => {
            let n = misses.len() as u64;
            if let Some(w) = warm {
                w.warm(state.root(), misses);
            }
            Err(RoundsError::Missing(n))
        }
        OnMiss::Fetch => {
            fetcher.fetch_with_owners(state.root(), &misses, owners).await?;
            // When every miss resolved, the same misses next round mean the shared cache dropped
            // the nodes in between, and fetching them again helps.
            if !misses.iter().any(|k| still_missing(state, k)) {
                *stuck = Stuck::default();
            } else if misses == stuck.misses {
                stuck.fetches += 1;
            } else {
                *stuck = Stuck { misses: misses.clone(), fetches: 1 };
            }
            Ok(misses)
        }
    }
}

/// Whether reading `key` again gives the same miss.
fn still_missing(state: &PartialState, key: &MissKey) -> bool {
    match key {
        MissKey::Account(address, _) => {
            matches!(state.account(address), Lookup::Miss(k) if k == *key)
        }
        MissKey::Slot(address, slot) => {
            matches!(state.storage(address, (*slot).into()), Lookup::Miss(k) if k == *key)
        }
        MissKey::Code(hash) => matches!(state.code(hash), Lookup::Miss(_)),
        // No fetch serves a block hash, so it says nothing about what the fetch stored.
        MissKey::Header(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        state::{Lookup, PartialState},
        store::{NodeStore, Store},
        verify::{
            fixtures::{account_leaf, build},
            slot_rlp, walk_path,
        },
    };
    use alloy_consensus::{
        constants::{EMPTY_ROOT_HASH, KECCAK_EMPTY},
        TrieAccount,
    };
    use alloy_primitives::{keccak256, Address, Bytes, U256};
    use alloy_trie::Nibbles;
    use evm2::evm::Database;
    use std::{
        collections::HashMap,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    const PROXY: Address = Address::repeat_byte(0x11);
    const IMPL: Address = Address::repeat_byte(0x22);

    /// proxy slot 0 holds the impl address; impl's mapping slot `MAP` holds 4242.
    const MAP: u64 = 7;

    struct World {
        root: B256,
        nodes: HashMap<B256, Bytes>,
    }

    fn world() -> World {
        let proxy_slots =
            vec![(keccak256(B256::ZERO), alloy_rlp::encode(U256::from_be_slice(IMPL.as_slice())))];
        let pst = build(proxy_slots, &[]);
        let impl_slots = vec![
            (keccak256(B256::from(U256::from(MAP))), slot_rlp(U256::from(4242)).to_vec()),
            (keccak256(B256::from(U256::from(8))), slot_rlp(U256::from(1)).to_vec()),
        ];
        let ist = build(impl_slots, &[]);
        let mk = |root| TrieAccount {
            nonce: 1,
            balance: U256::from(5),
            storage_root: root,
            code_hash: KECCAK_EMPTY,
        };
        let mut leaves = vec![
            (keccak256(PROXY), account_leaf(&mk(pst.root))),
            (keccak256(IMPL), account_leaf(&mk(ist.root))),
        ];
        for i in 0u8..6 {
            leaves.push((
                keccak256(Address::repeat_byte(0x40 + i)),
                account_leaf(&mk(EMPTY_ROOT_HASH)),
            ));
        }
        let t = build(leaves, &[]);
        let mut nodes = t.all_nodes;
        nodes.extend(pst.all_nodes);
        nodes.extend(ist.all_nodes);
        World { root: t.root, nodes }
    }

    /// An honest full node: serves the nodes on the path of each miss, and counts calls.
    struct Honest {
        world: HashMap<B256, Bytes>,
        store: Arc<dyn NodeStore>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl Fetcher for Honest {
        async fn fetch(&self, root: B256, misses: &[MissKey]) -> Result<(), FetchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let get = |h: &B256| self.world.get(h).cloned();
            for m in misses {
                let nodes = match m {
                    MissKey::Account(a, _) => {
                        walk_path(root, &Nibbles::unpack(keccak256(a)), get).unwrap().nodes
                    }
                    MissKey::Slot(a, slot) => {
                        let st = PartialState::new(self.store.clone(), root);
                        let Lookup::Hit(Some(acct)) = st.account(a) else { continue };
                        walk_path(acct.storage_root, &Nibbles::unpack(keccak256(slot)), get)
                            .unwrap()
                            .nodes
                    }
                    MissKey::Code(_) | MissKey::Header(_) => continue,
                };
                for (h, n) in nodes {
                    self.store.put(h, n);
                }
            }
            Ok(())
        }
    }

    fn setup() -> (PartialState, Honest, BlockHashes) {
        let w = world();
        let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 22));
        let st = PartialState::new(store.clone(), w.root);
        let honest = Honest { world: w.nodes, store, calls: AtomicUsize::new(0) };
        (st, honest, Arc::new(|_| None))
    }

    /// proxy -> impl -> mapping slot.
    fn read_through_proxy(db: &mut MissingDb) -> U256 {
        let _ = db.get_account(&PROXY).unwrap();
        let word = db.get_storage(&PROXY, &U256::ZERO).unwrap();
        let target = Address::from_word(B256::from(word));
        let _ = db.get_account(&target).unwrap();
        db.get_storage(&target, &U256::from(MAP)).unwrap()
    }

    #[tokio::test]
    async fn proxy_impl_mapping_converges_and_never_returns_a_partial_result() {
        let (st, honest, hashes) = setup();
        let seen = Mutex::new(Vec::new());
        let out = run_rounds(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            40,
            &RoundMetrics::default(),
            |db| {
                let v = read_through_proxy(db);
                seen.lock().unwrap().push(v);
                v
            },
        )
        .await
        .unwrap();
        assert_eq!(out.value, U256::from(4242));
        // Each dependent read costs a round: proxy leaf, proxy slot, impl leaf, impl slot, then
        // the run with complete state.
        assert_eq!(out.rounds, 5);
        assert_eq!(honest.calls.load(Ordering::SeqCst), 4);
        // Earlier rounds saw defaults (zero), the accepted one did not.
        let seen = seen.into_inner().unwrap();
        assert_eq!(seen.len(), 5);
        assert!(seen[..4].iter().all(|v| v.is_zero()));
    }

    #[tokio::test]
    async fn error_mode_counts_misses_and_fetches_nothing() {
        let (st, honest, hashes) = setup();
        let err = run_rounds(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Error,
            40,
            &RoundMetrics::default(),
            read_through_proxy,
        )
        .await
        .unwrap_err();
        // Account(proxy) is the only distinct miss of the first run: the storage read dedups to
        // it, and impl resolves to the zero address, whose account is a second miss.
        assert_eq!(err, RoundsError::Missing(2));
        assert_eq!(honest.calls.load(Ordering::SeqCst), 0);
    }

    struct Queue(Mutex<Vec<(B256, Vec<MissKey>)>>);
    impl WarmSink for Queue {
        fn warm(&self, root: B256, misses: Vec<MissKey>) {
            self.0.lock().unwrap().push((root, misses));
        }
    }

    #[tokio::test]
    async fn error_and_warm_queues_then_the_second_call_hits() {
        let (st, honest, hashes) = setup();
        let q = Queue(Mutex::default());
        let err = run_rounds(
            &st,
            &hashes,
            &honest,
            Some(&q),
            OnMiss::ErrorAndWarm,
            40,
            &RoundMetrics::default(),
            read_through_proxy,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RoundsError::Missing(_)));
        assert_eq!(honest.calls.load(Ordering::SeqCst), 0);
        // The warm worker (here: the test) fetches what was queued, until nothing is left.
        for _ in 0..6 {
            let batch: Vec<_> = std::mem::take(&mut *q.0.lock().unwrap());
            if batch.is_empty() {
                break;
            }
            for (root, misses) in batch {
                honest.fetch(root, &misses).await.unwrap();
            }
            let _ = run_rounds(
                &st,
                &hashes,
                &honest,
                Some(&q),
                OnMiss::ErrorAndWarm,
                40,
                &RoundMetrics::default(),
                read_through_proxy,
            )
            .await;
        }
        let out = run_rounds(
            &st,
            &hashes,
            &honest,
            Some(&q),
            OnMiss::ErrorAndWarm,
            40,
            &RoundMetrics::default(),
            read_through_proxy,
        )
        .await
        .unwrap();
        assert_eq!((out.value, out.rounds), (U256::from(4242), 1));
    }

    /// Contracts 1 to `n` in a chain: the code of each names the next, and `n` names an absent
    /// `ABSENT`.
    fn contract_chain(n: u8) -> (PartialState, crate::testing::Honest) {
        let accts: Vec<_> = (1u8..=n)
            .map(|i| {
                let next = if i == n { ABSENT } else { i + 1 };
                (
                    Address::repeat_byte(i),
                    crate::testing::Acct { code: vec![next], ..Default::default() },
                )
            })
            .collect();
        let w = Arc::new(crate::testing::world(&accts));
        let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 22));
        let st = PartialState::new(store.clone(), w.root);
        (st, crate::testing::Honest::new(w, store))
    }

    const ABSENT: u8 = 0x99;

    /// Follows a [`contract_chain`] from contract 1 and returns the addresses it named.
    fn walk_chain(db: &mut MissingDb) -> Vec<u8> {
        let mut seen = Vec::new();
        let mut at = Address::repeat_byte(1);
        while let Ok(Some(acct)) = db.get_account(&at) {
            let Ok(code) = db.get_code_by_hash(&acct.code_hash);
            let Some(next) = code.original_bytes().first().copied() else { break };
            seen.push(next);
            at = Address::repeat_byte(next);
        }
        seen
    }

    #[tokio::test]
    async fn the_code_of_a_fetched_account_comes_in_the_same_round() {
        let (st, honest) = contract_chain(5);
        let hashes: BlockHashes = Arc::new(|_| None);
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let out = run_rounds_blocking(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            40,
            &permits,
            &RoundMetrics::default(),
            walk_chain,
        )
        .await
        .unwrap();
        assert_eq!(out.value, vec![2, 3, 4, 5, ABSENT]);
        // One round per contract, then the complete run. The nodes already held prove the last
        // name absent.
        assert_eq!(out.rounds, 6);
        // Each contract round fetches its account, then its code.
        assert_eq!(honest.calls.load(Ordering::SeqCst), 10);
    }

    /// Serves accounts and slots honestly, and fails every code fetch.
    struct NoCode(crate::testing::Honest);

    #[async_trait]
    impl Fetcher for NoCode {
        async fn fetch(&self, root: B256, misses: &[MissKey]) -> Result<(), FetchError> {
            if misses.iter().any(|k| matches!(k, MissKey::Code(_))) {
                return Err(FetchError::NoSource);
            }
            self.0.fetch(root, misses).await
        }
    }

    #[tokio::test]
    async fn a_failed_code_prefetch_does_not_fail_a_run_that_never_reads_the_code() {
        let (st, honest) = contract_chain(1);
        let hashes: BlockHashes = Arc::new(|_| None);
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        // Reads the balance of a contract, as `address(token).balance`, and never its code.
        let out = run_rounds_blocking(
            &st,
            &hashes,
            &NoCode(honest),
            None,
            OnMiss::Fetch,
            40,
            &permits,
            &RoundMetrics::default(),
            |db: &mut MissingDb| db.get_account(&Address::repeat_byte(1)).unwrap().is_some(),
        )
        .await
        .unwrap();
        assert_eq!((out.value, out.rounds), (true, 2));
    }

    /// An honest fetcher whose first fetch the shared cache loses before the driver checks it.
    struct LostAtOnce {
        honest: Honest,
        store: Arc<Forgetful>,
    }

    #[async_trait]
    impl Fetcher for LostAtOnce {
        async fn fetch(&self, root: B256, misses: &[MissKey]) -> Result<(), FetchError> {
            let first = self.honest.calls.load(Ordering::SeqCst) == 0;
            self.honest.fetch(root, misses).await?;
            if first {
                self.store.forget();
            }
            Ok(())
        }
    }

    /// A memory store that other requests can empty at once.
    #[derive(Default)]
    struct Forgetful(Mutex<HashMap<B256, Bytes>>);

    impl Forgetful {
        fn forget(&self) {
            self.0.lock().unwrap().clear();
        }
    }

    impl NodeStore for Forgetful {
        fn get(&self, hash: &B256) -> Option<Bytes> {
            self.0.lock().unwrap().get(hash).cloned()
        }
        fn put(&self, hash: B256, node: Bytes) {
            self.0.lock().unwrap().insert(hash, node);
        }
        fn code(&self, hash: &B256) -> Option<Bytes> {
            self.get(hash)
        }
        fn put_code(&self, hash: B256, code: Bytes) {
            self.put(hash, code);
        }
        fn bytes(&self) -> u64 {
            0
        }
    }

    #[tokio::test]
    async fn a_fetch_the_cache_lost_before_it_was_checked_is_fetched_again() {
        let w = world();
        let store = Arc::new(Forgetful::default());
        let st = PartialState::new(store.clone(), w.root);
        let honest = Honest { world: w.nodes, store: store.clone(), calls: AtomicUsize::new(0) };
        let fetcher = LostAtOnce { honest, store };
        let hashes: BlockHashes = Arc::new(|_| None);
        let out = run_rounds(
            &st,
            &hashes,
            &fetcher,
            None,
            OnMiss::Fetch,
            40,
            &RoundMetrics::default(),
            read_through_proxy,
        )
        .await
        .unwrap();
        // The lost fetch costs one more fetch and run than `proxy_impl_mapping_converges`.
        assert_eq!((out.value, out.rounds), (U256::from(4242), 6));
        assert_eq!(fetcher.honest.calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn too_many_rounds() {
        let (st, honest, hashes) = setup();
        let runs = AtomicUsize::new(0);
        let err = run_rounds(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            2,
            &RoundMetrics::default(),
            |db| {
                runs.fetch_add(1, Ordering::SeqCst);
                read_through_proxy(db)
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, RoundsError::TooManyRounds(2));
        assert_eq!(runs.into_inner(), 2);
    }

    #[tokio::test]
    async fn a_chain_longer_than_the_round_limit_goes_on_from_the_held_nodes() {
        // One round per contract, so 45 contracts need more than the default 40 rounds.
        let (st, honest) = contract_chain(45);
        let hashes: BlockHashes = Arc::new(|_| None);
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = |runs: Arc<AtomicUsize>| {
            move |db: &mut MissingDb| {
                runs.fetch_add(1, Ordering::SeqCst);
                walk_chain(db)
            }
        };
        let max = crate::config::LiteConfig::default().max_rounds;
        let first = run_rounds_blocking(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            max,
            &permits,
            &RoundMetrics::default(),
            counted(runs.clone()),
        )
        .await;
        assert_eq!(first.unwrap_err(), RoundsError::TooManyRounds(max));
        assert_eq!(runs.swap(0, Ordering::SeqCst), max as usize);
        // Every round stored what it fetched, so the next call starts at contract 41.
        let out = run_rounds_blocking(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            max,
            &permits,
            &RoundMetrics::default(),
            counted(runs.clone()),
        )
        .await
        .unwrap();
        assert_eq!(out.value, (2..=45).chain([ABSENT]).collect::<Vec<u8>>());
        assert_eq!(out.rounds, 6);
        assert_eq!(runs.load(Ordering::SeqCst), 6);
    }

    #[tokio::test]
    async fn an_unheld_block_hash_ends_the_rounds_at_once_in_every_mode() {
        let (st, honest, hashes) = setup();
        let q = Queue(Mutex::default());
        for mode in [OnMiss::Fetch, OnMiss::Error, OnMiss::ErrorAndWarm] {
            let runs = AtomicUsize::new(0);
            let err = run_rounds(
                &st,
                &hashes,
                &honest,
                Some(&q),
                mode,
                40,
                &RoundMetrics::default(),
                |db| {
                    runs.fetch_add(1, Ordering::SeqCst);
                    db.get_block_hash(&U256::from(100)).unwrap()
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err, RoundsError::BlockHashUnavailable(100), "{mode:?}");
            assert_eq!(runs.load(Ordering::SeqCst), 1, "{mode:?}");
        }
        assert_eq!(honest.calls.load(Ordering::SeqCst), 0);
        assert!(q.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn state_misses_are_fetched_before_an_unheld_block_hash_ends_the_rounds() {
        // The block number comes from storage, so the default of a missed slot names the wrong
        // block: the state must be complete before the hash miss is final.
        let (st, honest, hashes) = setup();
        let err = run_rounds(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            40,
            &RoundMetrics::default(),
            |db| {
                let n = read_through_proxy(db);
                db.get_block_hash(&n).unwrap()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, RoundsError::BlockHashUnavailable(4242));
        assert_eq!(honest.calls.load(Ordering::SeqCst), 4);
    }

    /// Reports success and stores nothing, like a fetcher whose peers serve no usable node.
    struct Idle(AtomicUsize);

    #[async_trait]
    impl Fetcher for Idle {
        async fn fetch(&self, _: B256, _: &[MissKey]) -> Result<(), FetchError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_fetch_that_stores_nothing_ends_the_rounds_after_the_third_run() {
        let (st, _, hashes) = setup();
        let idle = Idle(AtomicUsize::new(0));
        let runs = AtomicUsize::new(0);
        let err = run_rounds(
            &st,
            &hashes,
            &idle,
            None,
            OnMiss::Fetch,
            40,
            &RoundMetrics::default(),
            |db| {
                runs.fetch_add(1, Ordering::SeqCst);
                read_through_proxy(db)
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, RoundsError::NoProgress(3));
        assert_eq!((runs.into_inner(), idle.0.into_inner()), (3, 2));
    }

    #[tokio::test]
    async fn a_blocking_run_whose_fetch_stores_nothing_ends_after_the_third_run() {
        let (st, _, hashes) = setup();
        let idle = Idle(AtomicUsize::new(0));
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let err = run_rounds_blocking(
            &st,
            &hashes,
            &idle,
            None,
            OnMiss::Fetch,
            40,
            &permits,
            &RoundMetrics::default(),
            read_through_proxy,
        )
        .await
        .unwrap_err();
        assert_eq!(err, RoundsError::NoProgress(3));
        assert_eq!(idle.0.into_inner(), 2);
    }

    #[tokio::test]
    async fn a_fetch_the_cache_lost_before_the_next_run_is_fetched_again() {
        let w = world();
        let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 14));
        let st = PartialState::new(store.clone(), w.root);
        let honest = Honest { world: w.nodes, store: store.clone(), calls: AtomicUsize::new(0) };
        let hashes: BlockHashes = Arc::new(|_| None);
        let runs = AtomicUsize::new(0);
        let out = run_rounds(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            40,
            &RoundMetrics::default(),
            |db| {
                // Before the second run, other requests push the first fetch out of the cache.
                if runs.fetch_add(1, Ordering::SeqCst) == 1 {
                    for i in 0u64..64 {
                        store.put(keccak256(i.to_be_bytes()), Bytes::from(vec![0; 1024]));
                    }
                }
                read_through_proxy(db)
            },
        )
        .await
        .unwrap();
        // The lost fetch costs one more fetch and run than `proxy_impl_mapping_converges`.
        assert_eq!((out.value, out.rounds), (U256::from(4242), 6));
        assert_eq!(honest.calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn a_failing_fetch_is_reported() {
        struct Down;
        #[async_trait]
        impl Fetcher for Down {
            async fn fetch(&self, _: B256, _: &[MissKey]) -> Result<(), FetchError> {
                Err(FetchError::NoSource)
            }
        }
        let (st, _, hashes) = setup();
        let err = run_rounds(
            &st,
            &hashes,
            &Down,
            None,
            OnMiss::Fetch,
            5,
            &RoundMetrics::default(),
            read_through_proxy,
        )
        .await
        .unwrap_err();
        assert_eq!(err, RoundsError::Fetch(FetchError::NoSource));
    }

    #[tokio::test]
    async fn a_run_that_completes_with_a_real_zero_is_a_result() {
        // A slot that is genuinely zero in complete state is an answer, not a miss.
        let (st, honest, hashes) = setup();
        let out = run_rounds(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            40,
            &RoundMetrics::default(),
            |db| {
                let _ = db.get_account(&IMPL).unwrap();
                db.get_storage(&IMPL, &U256::from(999)).unwrap()
            },
        )
        .await
        .unwrap();
        assert_eq!(out.value, U256::ZERO);
        assert!(out.rounds >= 2);
    }

    #[tokio::test]
    async fn a_panicking_blocking_run_is_aborted_and_frees_its_permit() {
        let (st, honest, hashes) = setup();
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let err = run_rounds_blocking(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            40,
            &permits,
            &RoundMetrics::default(),
            |_: &mut MissingDb| -> U256 { panic!("the run panics") },
        )
        .await
        .unwrap_err();
        assert_eq!(err, RoundsError::Aborted);
        assert_eq!(permits.available_permits(), 1);
        assert_eq!(honest.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_closed_semaphore_aborts_before_any_run() {
        let (st, honest, hashes) = setup();
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        permits.close();
        let runs = Arc::new(AtomicUsize::new(0));
        let counter = runs.clone();
        let err = run_rounds_blocking(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            40,
            &permits,
            &RoundMetrics::default(),
            move |db| {
                counter.fetch_add(1, Ordering::SeqCst);
                read_through_proxy(db)
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, RoundsError::Aborted);
        assert_eq!(runs.load(Ordering::SeqCst), 0);
    }

    /// The `eth_call` round series, recorded by a Prometheus recorder of its own, and that
    /// recorder's handle.
    fn round_series() -> (RoundMetrics, metrics_exporter_prometheus::PrometheusHandle) {
        let recorder = crate::metrics::prometheus_builder().build_recorder();
        let handle = recorder.handle();
        let m = metrics::with_local_recorder(&recorder, crate::metrics::LiteMetrics::new);
        (m.rounds("eth_call"), handle)
    }

    /// Asserts that `out` has each of `lines`.
    fn assert_lines(out: &str, lines: &[&str]) {
        for line in lines {
            assert!(out.lines().any(|l| l == *line), "missing `{line}` in:\n{out}");
        }
    }

    #[tokio::test]
    async fn round_metrics_record_the_runs_and_the_keys_each_round_fetched() {
        let (st, honest, hashes) = setup();
        let (rounds, handle) = round_series();
        let out =
            run_rounds(&st, &hashes, &honest, None, OnMiss::Fetch, 40, &rounds, read_through_proxy)
                .await
                .unwrap();
        assert_eq!(out.rounds, 5);
        // A second request finds every key held: one run, nothing fetched.
        let again =
            run_rounds(&st, &hashes, &honest, None, OnMiss::Fetch, 40, &rounds, read_through_proxy)
                .await
                .unwrap();
        assert_eq!(again.rounds, 1);
        let out = handle.render();
        assert_lines(
            &out,
            &[
                // The first run misses the proxy and the zero address its missing slot named.
                // The next three miss one key each: the proxy slot, the impl, the impl slot.
                "lite_rounds_fetched_keys_total{method=\"eth_call\"} 5",
                "lite_rounds_exhausted_total{method=\"eth_call\"} 0",
                "lite_rounds_bucket{method=\"eth_call\",le=\"1\"} 1",
                "lite_rounds_bucket{method=\"eth_call\",le=\"4\"} 1",
                "lite_rounds_bucket{method=\"eth_call\",le=\"5\"} 2",
                "lite_rounds_bucket{method=\"eth_call\",le=\"+Inf\"} 2",
                "lite_rounds_sum{method=\"eth_call\"} 6",
                "lite_rounds_count{method=\"eth_call\"} 2",
            ],
        );
    }

    #[tokio::test]
    async fn round_metrics_count_the_code_an_evm_round_fetched_with_its_account() {
        let (st, honest) = contract_chain(5);
        let hashes: BlockHashes = Arc::new(|_| None);
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let (rounds, handle) = round_series();
        let out = run_rounds_blocking(
            &st,
            &hashes,
            &honest,
            None,
            OnMiss::Fetch,
            40,
            &permits,
            &rounds,
            walk_chain,
        )
        .await
        .unwrap();
        assert_eq!(out.rounds, 6);
        // Each of the five contract rounds fetches the contract's account, then its code.
        assert_lines(
            &handle.render(),
            &[
                "lite_rounds_fetched_keys_total{method=\"eth_call\"} 10",
                "lite_rounds_bucket{method=\"eth_call\",le=\"5\"} 0",
                "lite_rounds_bucket{method=\"eth_call\",le=\"6\"} 1",
                "lite_rounds_count{method=\"eth_call\"} 1",
            ],
        );
    }

    #[tokio::test]
    async fn round_metrics_count_a_request_that_reached_the_round_limit() {
        let (st, honest, hashes) = setup();
        let (rounds, handle) = round_series();
        let err =
            run_rounds(&st, &hashes, &honest, None, OnMiss::Fetch, 2, &rounds, read_through_proxy)
                .await
                .unwrap_err();
        assert_eq!(err, RoundsError::TooManyRounds(2));
        // In error mode the first run's misses end the request: one run, nothing fetched.
        let err =
            run_rounds(&st, &hashes, &honest, None, OnMiss::Error, 40, &rounds, read_through_proxy)
                .await
                .unwrap_err();
        assert!(matches!(err, RoundsError::Missing(_)), "{err:?}");
        assert_lines(
            &handle.render(),
            &[
                "lite_rounds_exhausted_total{method=\"eth_call\"} 1",
                // Two keys in the first round and the proxy slot in the second.
                "lite_rounds_fetched_keys_total{method=\"eth_call\"} 3",
                "lite_rounds_bucket{method=\"eth_call\",le=\"1\"} 1",
                "lite_rounds_bucket{method=\"eth_call\",le=\"2\"} 2",
                "lite_rounds_count{method=\"eth_call\"} 2",
            ],
        );
    }

    /// A fetcher that never answers.
    struct Hung;

    #[async_trait]
    impl Fetcher for Hung {
        async fn fetch(&self, _: B256, _: &[MissKey]) -> Result<(), FetchError> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn round_metrics_record_a_request_its_caller_dropped() {
        let (st, _, hashes) = setup();
        let (rounds, handle) = round_series();
        let read =
            run_rounds(&st, &hashes, &Hung, None, OnMiss::Fetch, 40, &rounds, read_through_proxy);
        // A request deadline drops the request while its first fetch waits.
        let timed_out = tokio::time::timeout(std::time::Duration::from_millis(50), read).await;
        assert!(timed_out.is_err());
        assert_lines(
            &handle.render(),
            &[
                "lite_rounds_bucket{method=\"eth_call\",le=\"1\"} 1",
                "lite_rounds_count{method=\"eth_call\"} 1",
                "lite_rounds_fetched_keys_total{method=\"eth_call\"} 0",
            ],
        );
    }
}

#[cfg(test)]
mod props {
    use super::*;
    use crate::{
        state::PartialState,
        store::{NodeStore, Store},
        testing::{world, Acct, World},
        verify::walk_path,
    };
    use alloy_consensus::{constants::KECCAK_EMPTY, TrieAccount};
    use alloy_primitives::{keccak256, Address, Bytes, U256};
    use alloy_rlp::Decodable;
    use alloy_trie::Nibbles;
    use evm2::evm::Database;
    use proptest::prelude::*;
    use std::{
        collections::HashMap,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    const ACCOUNTS: u8 = 6;

    /// An honest source that loses every `drop_every`-th node it would store.
    struct Lossy {
        world: Arc<World>,
        store: Arc<dyn NodeStore>,
        drop_every: Option<usize>,
        sent: AtomicUsize,
    }

    #[async_trait]
    impl Fetcher for Lossy {
        async fn fetch(&self, root: B256, misses: &[MissKey]) -> Result<(), FetchError> {
            let get = |h: &B256| self.world.nodes.get(h).cloned();
            for m in misses {
                let nodes = match m {
                    MissKey::Account(a, _) => {
                        walk_path(root, &Nibbles::unpack(keccak256(a)), get).unwrap().nodes
                    }
                    MissKey::Slot(a, slot) => {
                        let leaf = walk_path(root, &Nibbles::unpack(keccak256(a)), get)
                            .unwrap()
                            .value
                            .unwrap();
                        let acct = TrieAccount::decode(&mut leaf.as_slice()).unwrap();
                        walk_path(acct.storage_root, &Nibbles::unpack(keccak256(slot)), get)
                            .unwrap()
                            .nodes
                    }
                    MissKey::Code(h) => vec![(*h, self.world.codes[h].clone())],
                    MissKey::Header(_) => continue,
                };
                for (h, n) in nodes {
                    let i = self.sent.fetch_add(1, Ordering::SeqCst);
                    if self.drop_every.is_none_or(|d| i % d != d - 1) {
                        self.store.put(h, n);
                    }
                }
            }
            Ok(())
        }
    }

    /// Reads where each address depends on the slot read before it, as through a proxy.
    fn chained_reads(plan: &[(u8, u8)], db: &mut MissingDb) -> Vec<String> {
        let mut next = 0u8;
        let mut out = Vec::new();
        for (a, s) in plan {
            let addr = Address::repeat_byte(1 + (a ^ next) % (ACCOUNTS + 2));
            let Ok(acct) = db.get_account(&addr);
            let code_hash = acct.as_ref().map_or(KECCAK_EMPTY, |a| a.code_hash);
            let Ok(code) = db.get_code_by_hash(&code_hash);
            let Ok(value) = db.get_storage(&addr, &U256::from(*s));
            let Ok(hash) = db.get_block_hash(&U256::from(value.byte(0) % 4));
            next = value.byte(0);
            out.push(format!("{acct:?} {:?} {value} {hash}", code.original_bytes()));
        }
        out
    }

    /// A store that other work can empty at once, as a burst of requests empties the cache.
    /// Nodes and code share one map, as in [`Store`].
    #[derive(Default)]
    struct Forgetful(Mutex<HashMap<B256, Bytes>>);

    impl Forgetful {
        fn forget(&self) {
            self.0.lock().unwrap().clear();
        }
    }

    impl NodeStore for Forgetful {
        fn get(&self, hash: &B256) -> Option<Bytes> {
            self.0.lock().unwrap().get(hash).cloned()
        }
        fn put(&self, hash: B256, node: Bytes) {
            self.0.lock().unwrap().insert(hash, node);
        }
        fn code(&self, hash: &B256) -> Option<Bytes> {
            self.get(hash)
        }
        fn put_code(&self, hash: B256, code: Bytes) {
            self.put(hash, code);
        }
        fn bytes(&self) -> u64 {
            0
        }
    }

    /// Balance, code and slots of one account.
    type AcctParts = (u64, Vec<u8>, Vec<(u8, u8)>);

    /// The accounts of a generated world, at addresses 1 to `parts.len()`.
    fn entries(parts: Vec<AcctParts>) -> Vec<(Address, Acct)> {
        parts
            .into_iter()
            .enumerate()
            .map(|(i, (balance, code, slots))| {
                let storage = slots
                    .into_iter()
                    .map(|(k, v)| (U256::from(k), U256::from(v)))
                    .collect::<std::collections::BTreeMap<_, _>>()
                    .into_iter()
                    .collect();
                let a = Acct { balance, nonce: 0, code, storage };
                (Address::repeat_byte(i as u8 + 1), a)
            })
            .collect()
    }

    fn acct_parts() -> impl Strategy<Value = AcctParts> {
        (
            any::<u64>(),
            prop_oneof![Just(Vec::new()), prop::collection::vec(any::<u8>(), 1..20)],
            prop::collection::vec((0u8..4, 1u8..), 0..4),
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// With a source that loses nodes and a cache that evicts, both drivers return the value
        /// complete state gives, or an error; never the value of a run that missed.
        #[test]
        fn the_drivers_return_the_complete_state_value_or_an_error(
            accts in prop::collection::vec(acct_parts(), ACCOUNTS as usize),
            plan in prop::collection::vec((any::<u8>(), 0u8..4), 1..6),
            drop_every in prop_oneof![Just(None), (2usize..5).prop_map(Some)],
            cap in prop_oneof![Just(600u64), Just(1 << 22)],
            max_rounds in 1u32..12,
        ) {
            let w = Arc::new(world(&entries(accts)));
            let hashes: BlockHashes = Arc::new(|n| (n < 2).then(|| keccak256(n.to_be_bytes())));

            let full: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 24));
            for (h, n) in w.nodes.iter().chain(w.codes.iter()) {
                full.put(*h, n.clone());
            }
            let mut complete = MissingDb::new(PartialState::new(full, w.root), hashes.clone());
            let want = chained_reads(&plan, &mut complete);
            let complete_misses = complete.take_misses();
            prop_assert!(
                complete_misses.iter().all(|k| matches!(k, MissKey::Header(_))),
                "{:?}",
                complete_misses
            );

            let plan_len = plan.len();
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            for blocking in [false, true] {
                let store: Arc<dyn NodeStore> = Arc::new(Store::in_memory(cap));
                let st = PartialState::new(store.clone(), w.root);
                let lossy =
                    Lossy { world: w.clone(), store, drop_every, sent: AtomicUsize::new(0) };
                let permits = Arc::new(tokio::sync::Semaphore::new(1));
                let plan = plan.clone();
                let got = rt.block_on(async {
                    if blocking {
                        run_rounds_blocking(
                            &st, &hashes, &lossy, None, OnMiss::Fetch, max_rounds, &permits, &RoundMetrics::default(),
                            move |db| chained_reads(&plan, db),
                        )
                        .await
                    } else {
                        run_rounds(&st, &hashes, &lossy, None, OnMiss::Fetch, max_rounds, &RoundMetrics::default(), |db| {
                            chained_reads(&plan, db)
                        })
                        .await
                    }
                });
                // Each step costs at most an account round and a slot and code round.
                let enough = u32::try_from(2 * plan_len + 1).unwrap();
                if drop_every.is_none() && cap > 600 && max_rounds >= enough &&
                    complete_misses.is_empty()
                {
                    prop_assert!(got.is_ok(), "{:?}", got);
                }
                match got {
                    Ok(r) => {
                        prop_assert!(complete_misses.is_empty());
                        prop_assert_eq!(&r.value, &want);
                    }
                    Err(RoundsError::BlockHashUnavailable(_)) => {
                        prop_assert!(!complete_misses.is_empty());
                    }
                    Err(RoundsError::NoProgress(_) | RoundsError::TooManyRounds(_)) => {}
                    Err(e) => prop_assert!(false, "unexpected {:?}", e),
                }
            }
        }

        /// An honest source whose fetches the cache loses before the next run never ends the
        /// rounds with `NoProgress`: the driver fetches again, and any result is the value
        /// complete state gives.
        #[test]
        fn a_fetch_lost_between_rounds_is_fetched_again(
            accts in prop::collection::vec(acct_parts(), ACCOUNTS as usize),
            plan in prop::collection::vec((any::<u8>(), 0u8..4), 1..6),
            forget in prop::collection::vec(any::<bool>(), 12),
        ) {
            let w = Arc::new(world(&entries(accts)));
            let hashes: BlockHashes = Arc::new(|n| (n < 2).then(|| keccak256(n.to_be_bytes())));
            let full: Arc<dyn NodeStore> = Arc::new(Store::in_memory(1 << 24));
            for (h, n) in w.nodes.iter().chain(w.codes.iter()) {
                full.put(*h, n.clone());
            }
            let mut complete = MissingDb::new(PartialState::new(full, w.root), hashes.clone());
            let want = chained_reads(&plan, &mut complete);
            let complete_misses = complete.take_misses();

            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            for blocking in [false, true] {
                let store = Arc::new(Forgetful::default());
                let st = PartialState::new(store.clone(), w.root);
                let honest =
                    Lossy { world: w.clone(), store: store.clone(), drop_every: None, sent: AtomicUsize::new(0) };
                let permits = Arc::new(tokio::sync::Semaphore::new(1));
                let runs = AtomicUsize::new(0);
                let (plan, forget) = (plan.clone(), forget.clone());
                // Before some runs, other work empties the cache.
                let run = move |db: &mut MissingDb| {
                    if forget.get(runs.fetch_add(1, Ordering::SeqCst)).copied().unwrap_or(false) {
                        store.forget();
                    }
                    chained_reads(&plan, db)
                };
                let got = rt.block_on(async {
                    if blocking {
                        run_rounds_blocking(&st, &hashes, &honest, None, OnMiss::Fetch, 40, &permits, &RoundMetrics::default(), run)
                            .await
                    } else {
                        run_rounds(&st, &hashes, &honest, None, OnMiss::Fetch, 40, &RoundMetrics::default(), run).await
                    }
                });
                match got {
                    Ok(r) => {
                        prop_assert!(complete_misses.is_empty());
                        prop_assert_eq!(&r.value, &want);
                    }
                    Err(RoundsError::BlockHashUnavailable(_)) => {
                        prop_assert!(!complete_misses.is_empty());
                    }
                    Err(e) => prop_assert!(false, "unexpected {:?} (blocking: {})", e, blocking),
                }
            }
        }
    }
}

#[cfg(test)]
mod joined_fetch_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    /// Counts the fetches it gets; each takes 50 ms.
    struct CountingFetcher(AtomicUsize);

    #[async_trait]
    impl Fetcher for CountingFetcher {
        async fn fetch(&self, _: B256, _: &[MissKey]) -> Result<(), FetchError> {
            self.0.fetch_add(1, SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn identical_fetches_in_flight_share_one_and_a_later_one_goes_out_again() {
        let inner = Arc::new(CountingFetcher(AtomicUsize::new(0)));
        let joined = JoinedFetch::new(inner.clone());
        let root = B256::repeat_byte(1);
        let (a, b) = tokio::join!(joined.fetch(root, &[]), joined.fetch(root, &[]));
        assert_eq!((a, b), (Ok(()), Ok(())));
        assert_eq!(inner.0.load(SeqCst), 1, "identical fetches in flight went out twice");
        joined.fetch(root, &[]).await.unwrap();
        assert_eq!(inner.0.load(SeqCst), 2, "a fetch after the first ended was joined to it");
    }

    #[tokio::test(start_paused = true)]
    async fn a_fetch_its_callers_left_is_forgotten_and_not_joined() {
        let inner = Arc::new(CountingFetcher(AtomicUsize::new(0)));
        let joined = JoinedFetch::new(inner.clone());
        let root = B256::repeat_byte(1);
        let soon = std::time::Duration::from_millis(10);
        assert!(tokio::time::timeout(soon, joined.fetch(root, &[])).await.is_err());
        assert!(joined.flights.lock().is_empty(), "an abandoned fetch keeps its entry");
        joined.fetch(root, &[]).await.unwrap();
        assert_eq!(inner.0.load(SeqCst), 2, "a fetch joined one that nobody drives");
        assert!(joined.flights.lock().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_that_leaves_does_not_stop_the_others() {
        let inner = Arc::new(CountingFetcher(AtomicUsize::new(0)));
        let joined = JoinedFetch::new(inner.clone());
        let root = B256::repeat_byte(1);
        let soon = std::time::Duration::from_millis(10);
        let (left, stayed) = tokio::join!(
            tokio::time::timeout(soon, joined.fetch(root, &[])),
            joined.fetch(root, &[])
        );
        assert!(left.is_err());
        assert_eq!(stayed, Ok(()));
        assert_eq!(inner.0.load(SeqCst), 1);
    }
}
