//! The receipt store's writer: new verified heads first, then the held blocks the store lacks,
//! newest first.
//!
//! Every [`POLL`] the loop looks at the current head. When it has transactions and its set is not
//! stored, the loop fetches that set first, from a peer. Otherwise it fills: it takes the newest
//! held block with transactions whose set is not stored and not refused, and fetches that. One
//! fetch runs at a time, and before each one the loop waits while a client receipt fetch runs, for
//! at most [`CLIENT_WAIT`]. A head that comes and goes between polls is skipped, so a slow peer
//! leaves gaps in the store.
//!
//! A fill set never evicts a stored one. A block whose set cannot be stored, or that no peer
//! gave, is remembered (see [`Refusal`]) and skipped, so it does not hold back the older blocks. A
//! scan that finds nothing to fill is not repeated until the store, the head, or a retry changes.

use super::*;
use crate::receipt_disk::{ReceiptDiskError, Room};
use std::collections::VecDeque;

/// How often the loop looks at the head and at the client receipt fetches.
const POLL: Duration = Duration::from_millis(100);
/// The longest the loop waits for client receipt fetches to end before it fetches anyway.
pub(crate) const CLIENT_WAIT: Duration = Duration::from_secs(2);
/// The first wait after a fetch that gave no set. It doubles at each failure, up to
/// [`FETCH_RETRY_MAX`].
const FETCH_RETRY_FIRST: Duration = Duration::from_secs(5);
const FETCH_RETRY_MAX: Duration = Duration::from_secs(300);
/// Refused blocks remembered at once: one per held block, so a refusal is never dropped while its
/// block can still be a candidate. Past it the oldest memory is dropped.
const MAX_REFUSED: usize = crate::receipt_disk::WINDOW_SETS;

/// The store's bytes, sets and head when a scan last found nothing to fill.
type FillState = (Option<B256>, u64, usize);

/// Why a held block's set is not in the store, and when the loop may try it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// The set needs `len` bytes of room. It is tried again only when the store has that room; a
    /// set over the live share never has it while the slice is the same.
    Size { len: u64 },
    /// The fetch gave no set. It is tried again once `retry_at` has passed; the wait doubles at
    /// each failure.
    Fetch { wait: Duration, retry_at: Instant },
}

/// The blocks the fill has refused, oldest first, at most [`MAX_REFUSED`].
#[derive(Default)]
struct Refused {
    entries: VecDeque<(B256, Refusal)>,
}

impl Refused {
    fn get(&self, hash: &B256) -> Option<Refusal> {
        self.entries.iter().find(|(h, _)| h == hash).map(|(_, r)| *r)
    }

    fn set(&mut self, hash: B256, refusal: Refusal) {
        self.entries.retain(|(h, _)| *h != hash);
        if self.entries.len() == MAX_REFUSED {
            self.entries.pop_front();
        }
        self.entries.push_back((hash, refusal));
    }

    fn clear(&mut self, hash: &B256) {
        self.entries.retain(|(h, _)| h != hash);
    }

    /// The earliest moment a fetch refusal is due again, if any is pending.
    fn earliest_retry(&self) -> Option<Instant> {
        self.entries
            .iter()
            .filter_map(|(_, r)| match r {
                Refusal::Fetch { retry_at, .. } => Some(*retry_at),
                Refusal::Size { .. } => None,
            })
            .min()
    }

    /// Records a block whose fetch gave no set: its wait doubles from the last one.
    fn fetch_failed(&mut self, hash: B256) {
        let wait = match self.get(&hash) {
            Some(Refusal::Fetch { wait, .. }) => (wait * 2).min(FETCH_RETRY_MAX),
            _ => FETCH_RETRY_FIRST,
        };
        self.set(hash, Refusal::Fetch { wait, retry_at: Instant::now() + wait });
    }
}

/// What one fetch into the store came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stored {
    Yes,
    /// The set was not stored and the store did not evict for it.
    Refused(Refusal),
    /// The peer gave no set, or the set did not check.
    Failed,
}

impl Api {
    /// Fills the receipt store: the new verified heads first, then the held blocks it lacks. A set
    /// is stored only when it hashes to the header's receipts root. A peer that sends a bad set
    /// gets the same treatment as on the client path.
    pub(crate) async fn prefetch_loop(self: Arc<Self>) {
        let Some(disk) = self.receipt_disk.clone() else { return };
        self.set_receipt_gauges(&disk);
        let mut last = None;
        let mut refused = Refused::default();
        // The state at the last scan that found nothing, and the earliest retry it was waiting for.
        let mut idle: Option<(FillState, Option<Instant>)> = None;
        loop {
            tokio::time::sleep(POLL).await;
            let head = self.chain.head();
            if let Some(head) = head.clone().filter(|h| last != Some(h.hash)) {
                last = Some(head.hash);
                if !head.body.transactions.is_empty() && !disk.contains(&head.hash) {
                    let outcome = self.store_block(&disk, &head, Room::Evict).await;
                    self.record(&mut refused, head.hash, outcome);
                    continue;
                }
            }
            // Nothing to fill is looked for again only when the store, the head, or a retry
            // changes.
            let state: FillState = (head.map(|h| h.hash), disk.bytes(), disk.sets());
            if let Some((seen, due)) = idle &&
                seen == state &&
                due.is_none_or(|t| Instant::now() < t)
            {
                continue;
            }
            self.metrics.receipt_fill_scans.increment(1);
            match self.next_fill_block(&disk, &refused) {
                None => idle = Some((state, refused.earliest_retry())),
                Some(block) => {
                    idle = None;
                    let outcome = self.store_block(&disk, &block, Room::Refuse).await;
                    self.record(&mut refused, block.hash, outcome);
                }
            }
            self.metrics.receipt_fill_refused.set(refused.entries.len() as f64);
        }
    }

    /// The newest held block with transactions whose set is not stored, and that is not refused
    /// for now, if the store has room for one more set.
    fn next_fill_block(&self, disk: &ReceiptDisk, refused: &Refused) -> Option<HeldBlock> {
        if !disk.has_room() {
            return None;
        }
        let head = self.chain.head()?;
        let lowest = self.chain.lowest()?;
        let now = Instant::now();
        (lowest..=head.header.number).rev().filter_map(|number| self.chain.by_number(number)).find(
            |b| {
                if b.body.transactions.is_empty() || disk.contains(&b.hash) {
                    return false;
                }
                match refused.get(&b.hash) {
                    None => true,
                    Some(Refusal::Size { len }) => disk.room_for(len),
                    Some(Refusal::Fetch { retry_at, .. }) => now >= retry_at,
                }
            },
        )
    }

    /// Remembers what a fetch came to: a refused block is skipped until its refusal clears, and a
    /// stored one is forgotten.
    fn record(&self, refused: &mut Refused, hash: B256, outcome: Stored) {
        match outcome {
            Stored::Yes => refused.clear(&hash),
            Stored::Refused(refusal) => refused.set(hash, refusal),
            Stored::Failed => refused.fetch_failed(hash),
        }
    }

    /// Fetches `block`'s set from a peer and stores it under `room`.
    async fn store_block(&self, disk: &Arc<ReceiptDisk>, block: &HeldBlock, room: Room) -> Stored {
        self.wait_for_client_fetches().await;
        let fetch = self.receipt_source.receipts(&block.header);
        let set = match tokio::time::timeout(RECEIPT_FETCH_TIMEOUT, fetch).await {
            Ok(Ok(set)) => set,
            Ok(Err(e)) => {
                self.refuse_receipt_prefetch(&e.to_string());
                return Stored::Failed;
            }
            Err(_) => {
                self.refuse_receipt_prefetch("timed out");
                return Stored::Failed;
            }
        };
        let (writer, header, hash) = (disk.clone(), block.header.clone(), block.hash);
        match tokio::task::spawn_blocking(move || writer.put_with(&header, hash, &set, room)).await
        {
            Ok(Ok(())) => {
                self.set_receipt_gauges(disk);
                if room == Room::Refuse {
                    self.metrics.receipt_fill_stored.increment(1);
                    self.metrics.receipt_fill_full.set(0.0);
                }
                Stored::Yes
            }
            Ok(Err(ReceiptDiskError::Full { len })) => {
                self.metrics.receipt_fill_full.set(1.0);
                Stored::Refused(Refusal::Size { len })
            }
            Ok(Err(ReceiptDiskError::TooLarge { len, .. })) => {
                self.refuse_receipt_prefetch("set larger than the store's live share");
                Stored::Refused(Refusal::Size { len })
            }
            Ok(Err(e)) => {
                self.refuse_receipt_prefetch(&e.to_string());
                Stored::Failed
            }
            Err(e) => {
                self.refuse_receipt_prefetch(&e.to_string());
                Stored::Failed
            }
        }
    }

    /// Waits while a client receipt fetch runs, for at most [`CLIENT_WAIT`].
    async fn wait_for_client_fetches(&self) {
        let started = std::time::Instant::now();
        while !self.receipt_fetches.lock().is_empty() && started.elapsed() < CLIENT_WAIT {
            tokio::time::sleep(POLL).await;
        }
    }

    fn set_receipt_gauges(&self, disk: &ReceiptDisk) {
        self.metrics.receipt_sets.set(disk.sets() as f64);
        self.metrics.receipt_bytes.set(disk.bytes() as f64);
        self.metrics.receipt_file_bytes.set(disk.file_bytes() as f64);
    }

    fn refuse_receipt_prefetch(&self, reason: &str) {
        tracing::debug!(reason, "receipt store fetch got no set");
        self.metrics.receipt_prefetch_failures.increment(1);
    }
}

#[cfg(test)]
mod refused_tests {
    use super::*;

    /// Every held block can be refused at once and none is forgotten, so a refused block is never
    /// fetched again before its retry while it stays a candidate.
    #[test]
    fn a_full_window_of_refusals_is_remembered() {
        let mut refused = Refused::default();
        let hashes: Vec<B256> = (0..crate::receipt_disk::WINDOW_SETS as u64)
            .map(|i| B256::from(U256::from(i)))
            .collect();
        for hash in &hashes {
            refused.set(*hash, Refusal::Size { len: 1 });
        }
        assert!(hashes.iter().all(|hash| refused.get(hash).is_some()));
    }
}
