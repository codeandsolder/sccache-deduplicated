//! Terminal receipts and active reservations have independent resource limits.
use super::{
    ContentId, HashMap, Instant, JobId, NativeJobPhase, NativeJobProgress, Reservation, Terminal,
};
use sccache::dist::{NativeQueueSnapshot, ServerOutgoing};
use std::{collections::VecDeque, sync::Arc, time::Duration};

// A receipt reserves metadata even after acknowledgement, preventing a delayed
// assignment replay from starting another compiler. Failed outputs remain in
// the existing managed capture store, not in an additional in-memory buffer.
const METADATA_CHARGE: u64 = 512;
const MAX_ENTRIES: usize = NativeQueueSnapshot::MAX_CAPACITY as usize;

pub(super) struct Receipt {
    pub declaration: ContentId,
    pub completed_at: Instant,
    pub result: Option<Arc<Terminal>>,
    pub reporter: Option<Arc<dyn ServerOutgoing>>,
    pub next_report: Option<Instant>,
    pub retry_delay: Duration,
    charge: u64,
}

pub(super) struct Reservations {
    pub active: HashMap<JobId, Reservation>,
    pub receipts: HashMap<JobId, Receipt>,
    expiry_order: VecDeque<(Instant, JobId)>,
    bytes: u64,
    budget: u64,
    max_charge: u64,
}

impl Reservations {
    pub fn new(capacity: usize, max_result_bytes: u64) -> Self {
        let max_charge = max_result_bytes
            .max(16 * 1024)
            .saturating_add(METADATA_CHARGE);
        Self {
            active: HashMap::new(),
            receipts: HashMap::new(),
            expiry_order: VecDeque::new(),
            bytes: 0,
            // Guarantee space for every admitted job's maximum diagnostics,
            // plus independent headroom for lost result acknowledgements.
            budget: max_charge
                .saturating_mul(u64::try_from(capacity.saturating_add(16)).unwrap_or(u64::MAX)),
            max_charge,
        }
    }

    pub fn reap(&mut self, now: Instant, retention: Duration) {
        while self
            .expiry_order
            .front()
            .is_some_and(|(completed, _)| now.saturating_duration_since(*completed) >= retention)
        {
            let Some((_, id)) = self.expiry_order.pop_front() else {
                break;
            };
            if let Some(entry) = self.receipts.remove(&id) {
                self.bytes = self.bytes.saturating_sub(entry.charge);
            }
        }
    }

    pub fn receipt_credits(&self) -> usize {
        let count =
            MAX_ENTRIES.saturating_sub(self.active.len().saturating_add(self.receipts.len()));
        let bytes = self.budget.saturating_sub(self.bytes) / self.max_charge;
        count.min(
            usize::try_from(bytes)
                .unwrap_or(usize::MAX)
                .saturating_sub(self.active.len()),
        )
    }

    pub fn can_admit(&self, capacity: usize) -> bool {
        self.active.len() < capacity && self.receipt_credits() != 0
    }

    pub fn complete(
        &mut self,
        id: JobId,
        result: Terminal,
        reporter: Arc<dyn ServerOutgoing>,
    ) -> Option<Reservation> {
        let entry = self.active.remove(&id)?;
        let charge = result.charge().saturating_add(METADATA_CHARGE);
        debug_assert!(charge <= self.max_charge);
        self.bytes = self.bytes.saturating_add(charge);
        let now = Instant::now();
        self.expiry_order.push_back((now, id));
        self.receipts.insert(
            id,
            Receipt {
                declaration: entry.declaration,
                completed_at: now,
                result: Some(Arc::new(result)),
                reporter: Some(reporter),
                next_report: Some(now),
                retry_delay: Duration::from_millis(100),
                charge,
            },
        );
        Some(entry)
    }

    pub fn acknowledge(&mut self, id: JobId) -> Option<Arc<Terminal>> {
        if let Some(entry) = self.receipts.get_mut(&id) {
            self.bytes = self
                .bytes
                .saturating_sub(entry.charge.saturating_sub(METADATA_CHARGE));
            entry.charge = METADATA_CHARGE;
            return entry.result.take();
        }
        None
    }

    pub fn progress(&self, now: Instant) -> impl Iterator<Item = (JobId, NativeJobProgress)> + '_ {
        self.active
            .iter()
            .map(move |(&id, entry)| (id, entry.progress(now)))
            // Only receipts still awaiting scheduler reconciliation need to
            // appear in the worker's scheduling telemetry.
            .chain(
                self.receipts
                    .iter()
                    .filter(|(_, entry)| entry.reporter.is_some())
                    .map(move |(&id, entry)| {
                        (
                            id,
                            NativeJobProgress {
                                phase: NativeJobPhase::Terminal,
                                phase_nanoseconds: u64::try_from(
                                    now.saturating_duration_since(entry.completed_at).as_nanos(),
                                )
                                .unwrap_or(u64::MAX),
                                remaining_input_bytes: 0,
                                remaining_input_blobs: 0,
                            },
                        )
                    }),
            )
    }
}
