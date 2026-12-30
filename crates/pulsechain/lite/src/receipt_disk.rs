//! The receipt sets of the newest blocks, kept on disk so a read needs no peer.
//!
//! A set is stored under its block hash, with its block number as the index that evicts the
//! lowest number first. A set is stored only when it hashes to its header's receipts root, and
//! a read checks the root again, so the bytes on disk are never trusted on their own.

use crate::{chain::HEADERS_WINDOW, net::client::WireReceipt, store::is_damaged};
use alloy_consensus::{proofs::calculate_receipt_root, Header};
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::{Bytes, B256};
use parking_lot::Mutex;
use reth_libmdbx::{
    DatabaseFlags, Environment, Geometry, Mode, ObjectLength, SyncMode, WriteFlags,
};
use std::{
    fs,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
};

/// The most sets the store keeps: the header window, the blocks a read can start from. A set of
/// an older block could never be read, so it is not kept.
pub const WINDOW_SETS: usize = HEADERS_WINDOW as usize;

/// Why a set was not stored, or the store did not open.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptDiskError {
    /// The receipts do not hash to the header's receipts root.
    #[error("receipts do not match the header's receipts root")]
    RootMismatch,
    /// The encoded set is larger than the whole slice.
    #[error("receipt set of {len} bytes is larger than the {limit}-byte slice")]
    TooLarge {
        /// The encoded set's length in bytes.
        len: u64,
        /// The slice's size in bytes.
        limit: u64,
    },
    /// The store has no room for a set of `len` bytes without evicting one, and the write was
    /// refused.
    #[error("receipt store is full")]
    Full {
        /// The refused set's encoded length.
        len: u64,
    },
    /// The database failed.
    #[error("receipt store: {0}")]
    Db(reth_libmdbx::Error),
    /// The store's directory could not be made or removed.
    #[error("receipt store directory: {0}")]
    Io(std::io::ErrorKind),
}

/// Whether a write may evict the oldest sets to make room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Room {
    Evict,
    Refuse,
}

/// The on-disk receipt store: one database under the datadir, with two tables. `sets` maps a
/// block hash to the set's encoding; `index` maps a block number and hash, big-endian, to the
/// set's length, so eviction walks it lowest number first.
///
/// The database map is the slice, so the file cannot pass it. The sets held stay within half the
/// slice: MDBX keeps freed pages until a steady sync lets it reuse them, and the other half is that
/// room. A put that finds the map full is refused and changes nothing.
#[derive(Debug)]
pub struct ReceiptDisk {
    env: Environment,
    dir: std::path::PathBuf,
    slice: u64,
    window: usize,
    /// Sets and bytes held. Held for each write, so a put reads and changes both together.
    held: Mutex<Held>,
    /// Calls to [`Self::get`], which read the database.
    reads: AtomicU64,
    /// Calls to [`Self::get`] running now, and the most that ran at once.
    in_flight: AtomicU64,
    peak_in_flight: AtomicU64,
    /// Pages written when the last steady sync ran.
    synced_pages: AtomicU64,
}

/// What the store holds: sets, and the bytes of their encodings.
#[derive(Debug, Default, Clone, Copy)]
struct Held {
    sets: usize,
    bytes: u64,
    /// The longest encoded set held, or the longest stored since the store opened: the room a
    /// fill needs for its next set is at least this, since the next set's size is not known yet.
    largest: u64,
}

const INDEX: &str = "index";
const MIN_MAP: u64 = 4 << 20;
/// The live sets may fill this share of the slice (see [`ReceiptDisk`]).
const LIVE_SHARE: u64 = 2;
/// A steady sync once this share of the slice is written since the last one.
const SYNC_SHARE: u64 = 8;
const GROWTH_STEP: usize = 1 << 20;

const fn db_err(e: reth_libmdbx::Error) -> ReceiptDiskError {
    ReceiptDiskError::Db(e)
}

/// The index key of a set: its block number, then its hash.
fn index_key(number: u64, hash: &B256) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..8].copy_from_slice(&number.to_be_bytes());
    key[8..].copy_from_slice(hash.as_slice());
    key
}

fn be_u64(bytes: &[u8]) -> u64 {
    bytes.try_into().map(u64::from_be_bytes).unwrap_or(0)
}

/// The encoding of a set: an RLP list of each receipt's EIP-2718 bytes.
fn encode_set(receipts: &[WireReceipt]) -> Vec<u8> {
    let items: Vec<Bytes> = receipts.iter().map(|r| Bytes::from(r.encoded_2718())).collect();
    alloy_rlp::encode(&items)
}

fn decode_set(bytes: &[u8]) -> Option<Vec<WireReceipt>> {
    let items: Vec<Bytes> = alloy_rlp::decode_exact(bytes).ok()?;
    items.iter().map(|b| WireReceipt::decode_2718_exact(b).ok()).collect()
}

/// Opens the database under `dir` and counts the sets it holds.
fn load(dir: &Path, slice: u64) -> Result<(Environment, Held), reth_libmdbx::Error> {
    let mut builder = Environment::builder();
    builder.set_max_dbs(2);
    builder.set_geometry(Geometry {
        size: Some(0..slice.max(MIN_MAP) as usize),
        growth_step: Some(GROWTH_STEP as isize),
        shrink_threshold: Some(0),
        page_size: None,
    });
    builder.set_flags(Mode::ReadWrite { sync_mode: SyncMode::SafeNoSync }.into());
    let env = builder.open(dir)?;
    {
        let txn = env.begin_rw_txn()?;
        txn.create_db(Some(INDEX), DatabaseFlags::empty())?;
        txn.create_db(None, DatabaseFlags::empty())?;
        txn.commit()?;
    }
    let held = {
        let txn = env.begin_ro_txn()?;
        let index = txn.open_db(Some(INDEX))?;
        let mut cursor = txn.cursor(index.dbi())?;
        let mut held = Held::default();
        for item in cursor.iter::<Vec<u8>, Vec<u8>>() {
            let (_, len) = item?;
            held.sets += 1;
            held.bytes += be_u64(&len);
            held.largest = held.largest.max(be_u64(&len));
        }
        held
    };
    Ok((env, held))
}

/// Pages MDBX has written in `env` (0 when it cannot say).
fn written_pages(env: &Environment) -> u64 {
    env.info().map_or(0, |i| i.page_ops().newly + i.page_ops().cow)
}

/// Deletes `dir` and makes it again, empty.
fn recreate(dir: &Path) -> Result<(), ReceiptDiskError> {
    match fs::remove_dir_all(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(ReceiptDiskError::Io(e.kind())),
    }
    fs::create_dir_all(dir).map_err(|e| ReceiptDiskError::Io(e.kind()))
}

impl ReceiptDisk {
    /// Opens the store under `dir` with `slice` bytes and the [`WINDOW_SETS`] window.
    pub fn open(dir: &Path, slice: u64) -> Result<Self, ReceiptDiskError> {
        Self::open_bounded(dir, slice, WINDOW_SETS)
    }

    /// Opens the store with `slice` bytes and at most `window` sets. A database MDBX finds
    /// damaged is deleted and started empty: every set is checked on read, and a missing one
    /// is fetched again, so nothing is lost that a peer cannot serve.
    pub fn open_bounded(dir: &Path, slice: u64, window: usize) -> Result<Self, ReceiptDiskError> {
        fs::create_dir_all(dir).map_err(|e| ReceiptDiskError::Io(e.kind()))?;
        let (env, held) = match load(dir, slice) {
            Ok(opened) => opened,
            Err(e) if is_damaged(e) => {
                tracing::warn!(%e, path = %dir.display(), "the receipt database is damaged; starting it empty");
                recreate(dir)?;
                load(dir, slice).map_err(db_err)?
            }
            Err(e) => return Err(db_err(e)),
        };
        let synced = written_pages(&env);
        Ok(Self {
            env,
            dir: dir.to_path_buf(),
            slice,
            window,
            held: Mutex::new(held),
            reads: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            peak_in_flight: AtomicU64::new(0),
            synced_pages: AtomicU64::new(synced),
        })
    }

    /// Stores `receipts` under `hash`, evicting the lowest block numbers until the sets fit the
    /// window and the slice. The set must hash to `header`'s receipts root, or nothing is stored.
    pub fn put(
        &self,
        header: &Header,
        hash: B256,
        receipts: &[WireReceipt],
    ) -> Result<(), ReceiptDiskError> {
        self.put_with(header, hash, receipts, Room::Evict)
    }

    /// Stores `receipts` under `hash` only if they fit without evicting any set: a fill that walks
    /// down from the newest block must not push out the newer sets it has stored. Otherwise
    /// [`ReceiptDiskError::Full`], and nothing changes.
    pub fn put_if_room(
        &self,
        header: &Header,
        hash: B256,
        receipts: &[WireReceipt],
    ) -> Result<(), ReceiptDiskError> {
        self.put_with(header, hash, receipts, Room::Refuse)
    }

    /// Whether one more set fits the window and the live share, if it is the size of the last set
    /// held. A fill asks this before it fetches, so it does not fetch a set it cannot keep.
    pub fn has_room(&self) -> bool {
        let largest = self.held.lock().largest;
        self.room_for(largest)
    }

    /// Whether a set of `len` encoded bytes fits the window and the live share now. A set over the
    /// live share never fits while the slice is the same.
    pub fn room_for(&self, len: u64) -> bool {
        let held = self.held.lock();
        held.sets < self.window && held.bytes + len <= self.slice / LIVE_SHARE
    }

    /// [`Self::put`] or [`Self::put_if_room`], by `room`.
    pub(crate) fn put_with(
        &self,
        header: &Header,
        hash: B256,
        receipts: &[WireReceipt],
        room: Room,
    ) -> Result<(), ReceiptDiskError> {
        if calculate_receipt_root(receipts) != header.receipts_root {
            return Err(ReceiptDiskError::RootMismatch);
        }
        let value = encode_set(receipts);
        let len = value.len() as u64;
        let live = self.slice / LIVE_SHARE;
        if len > live {
            return Err(ReceiptDiskError::TooLarge { len, limit: live });
        }
        let mut held = self.held.lock();
        if self.contains(&hash) {
            return Ok(());
        }
        if room == Room::Refuse && (held.sets + 1 > self.window || held.bytes + len > live) {
            return Err(ReceiptDiskError::Full { len });
        }
        let txn = self.env.begin_rw_txn().map_err(db_err)?;
        let index = txn.open_db(Some(INDEX)).map_err(db_err)?;
        let sets = txn.open_db(None).map_err(db_err)?;
        let (mut count, mut bytes) = (held.sets + 1, held.bytes + len);
        let mut evict = Vec::new();
        {
            let mut cursor = txn.cursor(index.dbi()).map_err(db_err)?;
            let mut item = cursor.first::<Vec<u8>, Vec<u8>>().map_err(db_err)?;
            while count > self.window || bytes > live {
                let Some((key, len)) = item else { break };
                count -= 1;
                bytes -= be_u64(&len);
                evict.push(key);
                item = cursor.next::<Vec<u8>, Vec<u8>>().map_err(db_err)?;
            }
        }
        for key in &evict {
            txn.del(index.dbi(), key, None).map_err(db_err)?;
            txn.del(sets.dbi(), &key[8..], None).map_err(db_err)?;
        }
        let key = index_key(header.number, &hash);
        txn.put(sets.dbi(), hash.as_slice(), &value, WriteFlags::empty()).map_err(db_err)?;
        txn.put(index.dbi(), key, len.to_be_bytes(), WriteFlags::empty()).map_err(db_err)?;
        txn.commit().map_err(db_err)?;
        let largest = held.largest.max(len);
        *held = Held { sets: count, bytes, largest };
        self.sync_if_due();
        Ok(())
    }

    /// The stored set of `hash`, if it is held and still hashes to `header`'s receipts root. A
    /// stored set that fails the check is deleted and read as absent.
    pub fn get(&self, header: &Header, hash: &B256) -> Option<Arc<Vec<WireReceipt>>> {
        self.reads.fetch_add(1, Relaxed);
        let now = self.in_flight.fetch_add(1, Relaxed) + 1;
        self.peak_in_flight.fetch_max(now, Relaxed);
        let set = self.read_checked(header, hash);
        self.in_flight.fetch_sub(1, Relaxed);
        set
    }

    /// The most calls to [`Self::get`] that ran at the same time.
    pub fn peak_reads(&self) -> u64 {
        self.peak_in_flight.load(Relaxed)
    }

    /// The size of the database file on disk: the map's pages in use plus the free ones.
    pub fn file_bytes(&self) -> u64 {
        std::fs::metadata(self.dir.join("mdbx.dat")).map_or(0, |m| m.len())
    }

    fn read_checked(&self, header: &Header, hash: &B256) -> Option<Arc<Vec<WireReceipt>>> {
        let value = self.value(hash)?;
        if let Some(set) =
            decode_set(&value).filter(|set| calculate_receipt_root(set) == header.receipts_root)
        {
            return Some(Arc::new(set));
        }
        tracing::warn!("a stored receipt set does not match its header; dropping it");
        self.remove(header.number, hash, value.len() as u64);
        None
    }

    fn value(&self, hash: &B256) -> Option<Vec<u8>> {
        let txn = self.env.begin_ro_txn().ok()?;
        let sets = txn.open_db(None).ok()?;
        txn.get::<Vec<u8>>(sets.dbi(), hash.as_slice()).ok()?
    }

    /// A steady sync once enough pages were written since the last one: MDBX reuses a retired
    /// page only after a sync, so without one the file grows with every commit. Called under the
    /// write lock, so no write runs during the sync.
    fn sync_if_due(&self) {
        let written = written_pages(&self.env);
        let page_size = self.env.stat().map_or(0, |s| u64::from(s.page_size()));
        let since = written.saturating_sub(self.synced_pages.load(Relaxed));
        if since.saturating_mul(page_size) < self.slice / SYNC_SHARE {
            return;
        }
        if self.env.sync(true).is_ok() {
            self.synced_pages.store(written, Relaxed);
        }
    }

    /// Deletes one set and its index entry, of `len` bytes.
    fn remove(&self, number: u64, hash: &B256, len: u64) {
        let mut held = self.held.lock();
        let Ok(txn) = self.env.begin_rw_txn() else { return };
        let (Ok(index), Ok(sets)) = (txn.open_db(Some(INDEX)), txn.open_db(None)) else { return };
        let _ = txn.del(index.dbi(), index_key(number, hash), None);
        let _ = txn.del(sets.dbi(), hash.as_slice(), None);
        if txn.commit().is_ok() {
            held.sets = held.sets.saturating_sub(1);
            held.bytes = held.bytes.saturating_sub(len);
        }
    }

    /// Whether a set is stored under `hash`.
    pub fn contains(&self, hash: &B256) -> bool {
        self.stored_len(hash).is_some()
    }

    /// The encoded length of the set under `hash`, read without reading the set.
    pub fn stored_len(&self, hash: &B256) -> Option<u64> {
        let txn = self.env.begin_ro_txn().ok()?;
        let sets = txn.open_db(None).ok()?;
        match txn.get::<ObjectLength>(sets.dbi(), hash.as_slice()) {
            Ok(Some(ObjectLength(len))) => Some(len as u64),
            _ => None,
        }
    }

    /// How many calls to [`Self::get`] there have been: each one reads the database.
    pub fn reads(&self) -> u64 {
        self.reads.load(Relaxed)
    }

    /// How many sets are stored.
    pub fn sets(&self) -> usize {
        self.held.lock().sets
    }

    /// The encoded bytes the stored sets take, counted against the slice.
    pub fn bytes(&self) -> u64 {
        self.held.lock().bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{
        proofs::calculate_receipt_root, EthereumReceipt, ReceiptWithBloom, TxType,
    };
    use alloy_primitives::Bloom;

    fn receipt(cumulative: u64) -> WireReceipt {
        ReceiptWithBloom {
            receipt: EthereumReceipt {
                tx_type: TxType::Legacy,
                success: true,
                cumulative_gas_used: cumulative,
                logs: vec![],
            },
            logs_bloom: Bloom::ZERO,
        }
    }

    /// Two receipts; every set is the same size, so the slice arithmetic is exact.
    fn set() -> Vec<WireReceipt> {
        vec![receipt(21_000), receipt(42_000)]
    }

    fn header(number: u64, receipts: &[WireReceipt]) -> Header {
        Header { number, receipts_root: calculate_receipt_root(receipts), ..Default::default() }
    }

    fn key(n: u64) -> B256 {
        B256::repeat_byte(n as u8)
    }

    fn put_set(s: &ReceiptDisk, n: u64) {
        s.put(&header(n, &set()), key(n), &set()).unwrap();
    }

    #[test]
    fn a_damaged_database_is_replaced_and_opens_empty() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("mdbx.dat"), vec![0xa5u8; 1 << 16]).unwrap();
        let s = ReceiptDisk::open(dir.path(), 1 << 30).expect("opens after replacing the file");
        assert_eq!((s.sets(), s.bytes()), (0, 0));
    }

    #[test]
    fn a_set_that_fails_its_receipts_root_is_not_stored() {
        let dir = tempfile::tempdir().unwrap();
        let s = ReceiptDisk::open(dir.path(), 1 << 30).unwrap();
        let other = vec![receipt(1), receipt(2)];
        let err = s.put(&header(7, &other), key(7), &set()).unwrap_err();
        assert_eq!(err, ReceiptDiskError::RootMismatch);
        assert!(!s.contains(&key(7)));
        assert_eq!((s.sets(), s.bytes()), (0, 0));
    }

    #[test]
    fn a_stored_set_reads_back_identical_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let s = ReceiptDisk::open(dir.path(), 1 << 30).unwrap();
        put_set(&s, 9);
        let bytes = s.bytes();
        drop(s);
        let reopened = ReceiptDisk::open(dir.path(), 1 << 30).unwrap();
        assert_eq!(reopened.get(&header(9, &set()), &key(9)), Some(Arc::new(set())));
        assert_eq!((reopened.sets(), reopened.bytes()), (1, bytes));
    }

    #[test]
    fn eviction_drops_the_lowest_block_numbers_to_stay_in_the_slice() {
        let dir = tempfile::tempdir().unwrap();
        let one = {
            let probe = ReceiptDisk::open(&dir.path().join("probe"), 1 << 30).unwrap();
            put_set(&probe, 1);
            probe.bytes()
        };
        // Half the slice is the live share, so this keeps three sets.
        let slice = 6 * one + 2;
        let s = ReceiptDisk::open_bounded(&dir.path().join("store"), slice, WINDOW_SETS).unwrap();
        for n in 1..=5 {
            put_set(&s, n);
        }
        assert!(s.bytes() <= slice / 2, "{} bytes past half a {slice}-byte slice", s.bytes());
        assert_eq!(s.sets(), 3);
        assert!(!s.contains(&key(1)) && !s.contains(&key(2)), "the lowest numbers go first");
        assert!(s.contains(&key(3)) && s.contains(&key(4)) && s.contains(&key(5)));
    }

    #[test]
    fn eviction_keeps_the_set_count_within_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let s = ReceiptDisk::open_bounded(dir.path(), 1 << 30, 2).unwrap();
        for n in 1..=3 {
            put_set(&s, n);
        }
        assert_eq!(s.sets(), 2);
        assert!(!s.contains(&key(1)) && s.contains(&key(2)) && s.contains(&key(3)));
    }

    #[test]
    fn a_set_larger_than_the_slice_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let s = ReceiptDisk::open(dir.path(), 16).unwrap();
        let err = s.put(&header(4, &set()), key(4), &set()).unwrap_err();
        assert!(matches!(err, ReceiptDiskError::TooLarge { limit: 8, .. }), "{err:?}");
        assert_eq!(s.sets(), 0);
    }

    /// A receipt with one log of 200 bytes, so a set of n of them is about 260 n bytes encoded.
    fn heavy_receipt(cumulative: u64) -> WireReceipt {
        ReceiptWithBloom {
            receipt: EthereumReceipt {
                tx_type: TxType::Legacy,
                success: true,
                cumulative_gas_used: cumulative,
                logs: vec![alloy_primitives::Log::new_unchecked(
                    alloy_primitives::Address::repeat_byte(3),
                    vec![B256::repeat_byte(1)],
                    Bytes::from(vec![7u8; 200]),
                )],
            },
            logs_bloom: Bloom::ZERO,
        }
    }

    #[test]
    fn the_file_stays_within_its_slice_under_churn() {
        let dir = tempfile::tempdir().unwrap();
        let slice = 4u64 << 20;
        let s = ReceiptDisk::open(dir.path(), slice).unwrap();
        // About 2.5 times the slice goes through the store, so the file must reuse pages. One set
        // serves every put, so its root is computed once; each put still verifies it, which in a
        // debug build on the CI runner is most of the test's time.
        let set: Vec<WireReceipt> =
            (0..1_000u64).map(|i| heavy_receipt(21_000 * (i + 1))).collect();
        let root = calculate_receipt_root(&set);
        for n in 1..=40u64 {
            let header = Header { number: n, receipts_root: root, ..Default::default() };
            s.put(&header, key(n), &set).unwrap();
        }
        assert!(s.bytes() <= slice / 2, "live bytes {} past half the slice", s.bytes());
        assert!(
            s.file_bytes() <= slice,
            "the file is {} bytes, past the {slice}-byte slice",
            s.file_bytes()
        );
    }

    #[test]
    fn put_if_room_refuses_instead_of_evicting() {
        let dir = tempfile::tempdir().unwrap();
        let s = ReceiptDisk::open_bounded(dir.path(), 1 << 30, 2).unwrap();
        put_set(&s, 5);
        put_set(&s, 6);
        let set = set();
        let err = s.put_if_room(&header(4, &set), key(4), &set).unwrap_err();
        assert!(matches!(err, ReceiptDiskError::Full { .. }), "{err:?}");
        assert!(
            s.contains(&key(5)) && s.contains(&key(6)),
            "an older set was evicted to make room"
        );
        assert_eq!(s.sets(), 2);
        assert!(!s.has_room());
    }

    #[test]
    fn has_room_counts_the_largest_set_it_holds() {
        let dir = tempfile::tempdir().unwrap();
        let s = ReceiptDisk::open(dir.path(), 1 << 30).unwrap();
        put_set(&s, 1);
        let one = s.bytes();
        drop(s);
        // A live share just under two sets: one set is held, and a second would not fit.
        let live = 2 * one - 1;
        let s = ReceiptDisk::open(dir.path(), 2 * live).unwrap();
        assert!(s.bytes() < live && s.bytes() + one > live);
        assert!(
            !s.has_room(),
            "has_room said yes with {} of {live} bytes held and {one}-byte sets",
            s.bytes()
        );
    }
}
