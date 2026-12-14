//! Terminal receipts and active reservations have independent resource limits.
use super::receipt_watch::{Change, Event};
use super::{
    ContentId, HashMap, Instant, JobId, NativeJobPhase, NativeJobProgress, Reservation, Terminal,
};
use sccache::{
    build_runtime::wire::{ReceiptClaim, Ticket},
    dist::{NativeQueueSnapshot, ServerOutgoing},
};
use std::{collections::HashSet, sync::Arc, time::Duration};

// A receipt reserves metadata even after acknowledgement, preventing a delayed
// assignment replay from starting another compiler. Failed outputs remain in
// the existing managed capture store, not in an additional in-memory buffer.
const METADATA_CHARGE: u64 = 512;
const MAX_ENTRIES: usize = NativeQueueSnapshot::MAX_CAPACITY as usize;

pub(super) struct Receipt {
    pub scheduler_incarnation: u64,
    pub declaration: ContentId,
    pub ticket: Ticket,
    pub owner: Arc<dyn ServerOutgoing>,
    pub owner_released: bool,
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
    bytes: u64,
    budget: u64,
    max_charge: u64,
    receipt_changes: tokio::sync::mpsc::UnboundedSender<Event>,
}

impl Reservations {
    pub fn new(
        capacity: usize,
        max_result_bytes: u64,
        receipt_changes: tokio::sync::mpsc::UnboundedSender<Event>,
    ) -> Self {
        let max_charge = max_result_bytes
            .max(16 * 1024)
            .saturating_add(METADATA_CHARGE);
        Self {
            active: HashMap::new(),
            receipts: HashMap::new(),
            bytes: 0,
            // Guarantee space for every admitted job's maximum diagnostics,
            // plus independent headroom for lost result acknowledgements.
            budget: max_charge
                .saturating_mul(u64::try_from(capacity.saturating_add(16)).unwrap_or(u64::MAX)),
            max_charge,
            receipt_changes,
        }
    }

    fn remove_reconciled(&mut self, id: JobId) {
        if self
            .receipts
            .get(&id)
            .is_some_and(|entry| entry.owner_released && entry.reporter.is_none())
            && let Some(entry) = self.receipts.remove(&id)
        {
            self.bytes = self.bytes.saturating_sub(entry.charge);
        }
    }

    pub fn release(&mut self, claim: ReceiptClaim) -> Option<Arc<Terminal>> {
        let id = JobId(claim.job);
        let entry = self.receipts.get_mut(&id)?;
        if entry.ticket != claim.ticket {
            return None;
        }
        if !entry.owner_released {
            entry.owner_released = true;
            let _ = self.receipt_changes.send(Event {
                owner: Arc::clone(&entry.owner),
                change: Change::Remove(claim),
            });
        }
        let result = self.acknowledge(id);
        self.remove_reconciled(id);
        result
    }

    pub fn reconcile_reporter(&mut self, id: JobId) {
        if let Some(entry) = self.receipts.get_mut(&id) {
            entry.reporter = None;
        }
        self.remove_reconciled(id);
    }

    pub fn retire_incarnations(&mut self, current: u64, cutoff: Instant) -> usize {
        let before = self.receipts.len();
        self.receipts.retain(|id, entry| {
            if entry.scheduler_incarnation != current && entry.completed_at < cutoff {
                if !entry.owner_released {
                    let _ = self.receipt_changes.send(Event {
                        owner: Arc::clone(&entry.owner),
                        change: Change::Remove(ReceiptClaim {
                            job: id.0,
                            ticket: entry.ticket,
                        }),
                    });
                }
                self.bytes = self.bytes.saturating_sub(entry.charge);
                false
            } else {
                true
            }
        });
        before - self.receipts.len()
    }

    pub fn reconcile_reporters(&mut self, known: &HashSet<JobId>, cutoff: Instant) -> bool {
        let completed: Vec<_> = self
            .receipts
            .iter()
            .filter(|(id, entry)| {
                entry.reporter.is_some() && entry.completed_at < cutoff && !known.contains(id)
            })
            .map(|(&id, _)| id)
            .collect();
        for &id in &completed {
            self.reconcile_reporter(id);
        }
        !completed.is_empty()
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
        if entry.orphaned {
            return Some(entry);
        }
        let charge = result.charge().saturating_add(METADATA_CHARGE);
        debug_assert!(charge <= self.max_charge);
        self.bytes = self.bytes.saturating_add(charge);
        let now = Instant::now();
        let _ = self.receipt_changes.send(Event {
            owner: Arc::clone(&reporter),
            change: Change::Add(ReceiptClaim {
                job: id.0,
                ticket: entry.ticket,
            }),
        });
        self.receipts.insert(
            id,
            Receipt {
                scheduler_incarnation: entry.scheduler_incarnation,
                declaration: entry.declaration,
                ticket: entry.ticket,
                owner: Arc::clone(&reporter),
                owner_released: false,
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
