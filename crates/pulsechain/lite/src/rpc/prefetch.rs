//! Prefetch of the receipts of new verified heads into the on-disk store.
//!
//! Every [`POLL`] the loop looks at the current head. When it has transactions and its set is not
//! stored, the loop asks a peer for it, one fetch at a time; it does not look back for an earlier
//! head. Before each fetch it waits while a client receipt fetch runs, for at most
//! [`CLIENT_WAIT`], then fetches anyway, so a long client fetch cannot stop the store from
//! filling. A head that comes and goes between polls, during that wait, or during a fetch is
//! skipped, so a slow peer leaves gaps in the store.

use super::*;

/// How often the prefetch looks at the head and at the client receipt fetches.
const POLL: Duration = Duration::from_millis(100);
/// The longest the prefetch waits for client receipt fetches to end before it fetches anyway.
pub(crate) const CLIENT_WAIT: Duration = Duration::from_secs(2);

impl Api {
    /// Fetches the receipts of new verified heads into the on-disk store. A set is stored only
    /// when it hashes to the header's receipts root. A peer that sends a bad set gets the same
    /// treatment as on the client path.
    pub(crate) async fn prefetch_loop(self: Arc<Self>) {
        let Some(disk) = self.receipt_disk.clone() else { return };
        self.set_receipt_gauges(&disk);
        let mut last = None;
        loop {
            tokio::time::sleep(POLL).await;
            let Some(head) = self.chain.head() else { continue };
            if last == Some(head.hash) {
                continue;
            }
            last = Some(head.hash);
            if head.body.transactions.is_empty() || disk.contains(&head.hash) {
                continue;
            }
            self.wait_for_client_fetches().await;
            let fetch = self.receipt_source.receipts(&head.header);
            let set = match tokio::time::timeout(RECEIPT_FETCH_TIMEOUT, fetch).await {
                Ok(Ok(set)) => set,
                Ok(Err(e)) => {
                    self.refuse_receipt_prefetch(&e.to_string());
                    continue;
                }
                Err(_) => {
                    self.refuse_receipt_prefetch("timed out");
                    continue;
                }
            };
            let (writer, header, hash) = (disk.clone(), head.header.clone(), head.hash);
            match tokio::task::spawn_blocking(move || writer.put(&header, hash, &set)).await {
                Ok(Ok(())) => self.set_receipt_gauges(&disk),
                Ok(Err(e)) => self.refuse_receipt_prefetch(&e.to_string()),
                Err(e) => self.refuse_receipt_prefetch(&e.to_string()),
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
        tracing::debug!(reason, "receipt prefetch got no set");
        self.metrics.receipt_prefetch_failures.increment(1);
    }
}
