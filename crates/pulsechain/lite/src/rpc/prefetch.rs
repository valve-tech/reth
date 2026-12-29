//! The receipt store's writer: new verified heads first, then the held blocks the store lacks,
//! newest first.
//!
//! Every [`POLL`] the loop looks at the current head. When it has transactions and its set is not
//! stored, the loop fetches that set first, from a peer. Otherwise it fills: it takes the newest
//! held block with transactions whose set is not stored, and fetches that. One fetch runs at a
//! time, and before each one the loop waits while a client receipt fetch runs, for at most
//! [`CLIENT_WAIT`]. A head that comes and goes between polls is skipped, so a slow peer leaves
//! gaps in the store.
//!
//! A head's set may evict the oldest stored set to make room. A fill set never does: when the
//! store is full, the fill stops, so it cannot push out the newer sets it already stored.

use super::*;
use crate::receipt_disk::{ReceiptDiskError, Room};

/// How often the loop looks at the head and at the client receipt fetches.
const POLL: Duration = Duration::from_millis(100);
/// The longest the loop waits for client receipt fetches to end before it fetches anyway.
pub(crate) const CLIENT_WAIT: Duration = Duration::from_secs(2);
/// How long the fill waits after a failed fetch before it tries again, so a peer that refuses is
/// not asked in a tight loop.
const FILL_RETRY: Duration = Duration::from_secs(5);

/// The store's bytes, sets and head when the fill last had a set refused.
type FillState = (u64, usize, Option<B256>);

/// What one fetch into the store came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stored {
    Yes,
    /// The store has no room for a fill set, and the set was not evicted for it.
    Full,
    /// No set was stored: the peer gave none, or the set did not check.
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
        let mut fill_paused_until: Option<std::time::Instant> = None;
        let mut fill_refused: Option<FillState> = None;
        loop {
            tokio::time::sleep(POLL).await;
            if let Some(head) = self.chain.head() {
                if last != Some(head.hash) {
                    last = Some(head.hash);
                    if !head.body.transactions.is_empty() && !disk.contains(&head.hash) {
                        self.store_block(&disk, &head, Room::Evict).await;
                        continue;
                    }
                }
            }
            if fill_paused_until.is_some_and(|until| std::time::Instant::now() < until) {
                continue;
            }
            // A set the store refused stays refused until the store or the head changes.
            let state: FillState = (disk.bytes(), disk.sets(), self.chain.head().map(|h| h.hash));
            if fill_refused == Some(state) {
                continue;
            }
            let Some(block) = self.next_fill_block(&disk) else { continue };
            match self.store_block(&disk, &block, Room::Refuse).await {
                Stored::Failed => fill_paused_until = Some(std::time::Instant::now() + FILL_RETRY),
                Stored::Full => fill_refused = Some(state),
                Stored::Yes => {}
            }
        }
    }

    /// The newest held block with transactions whose set is not stored, if the store has room for
    /// one more set.
    fn next_fill_block(&self, disk: &ReceiptDisk) -> Option<HeldBlock> {
        if !disk.has_room() {
            return None;
        }
        let head = self.chain.head()?;
        let lowest = self.chain.lowest()?;
        (lowest..=head.header.number)
            .rev()
            .filter_map(|number| self.chain.by_number(number))
            .find(|b| !b.body.transactions.is_empty() && !disk.contains(&b.hash))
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
            Ok(Err(ReceiptDiskError::Full)) => {
                self.metrics.receipt_fill_full.set(1.0);
                Stored::Full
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
