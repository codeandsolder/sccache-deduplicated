//! Terminal receipts and active reservations have independent resource limits.
use super::receipt_watch::{Change, Event};
use super::{
    ContentId, HashMap, Instant, JobId, NativeJobPhase, NativeJobProgress, Reservation, Terminal,
};
use sccache::{
    build_runtime::wire::{ReceiptClaim, Ticket},
    dist::{NativeQueueSnapshot, ServerOutgoing},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
    time::Duration,
};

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
    pending: HashSet<JobId>,
    dirty: Option<HashSet<JobId>>,
    due: BTreeSet<(Instant, JobId)>,
    incarnations: HashMap<u64, HashSet<JobId>>,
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
            pending: HashSet::new(),
            dirty: Some(HashSet::new()),
            due: BTreeSet::new(),
            incarnations: HashMap::new(),
            bytes: 0,
            // Guarantee space for every admitted job's maximum diagnostics,
            // plus independent headroom for lost result acknowledgements.
            budget: max_charge
                .saturating_mul(u64::try_from(capacity.saturating_add(16)).unwrap_or(u64::MAX)),
            max_charge,
            receipt_changes,
        }
    }

    pub fn mark_changed(&mut self, id: JobId) {
        if let Some(dirty) = &mut self.dirty {
            dirty.insert(id);
            if dirty.len() > MAX_ENTRIES {
                // A disconnected publisher can fall arbitrarily far behind.
                // Recover with a new full baseline rather than grow a journal.
                self.dirty = None;
            }
        }
    }

    pub fn reset_report(&mut self) {
        self.dirty = Some(HashSet::new());
    }

    pub fn take_delta(
        &mut self,
        now: Instant,
        header: NativeQueueSnapshot,
    ) -> Option<sccache::dist::NativeQueueDelta> {
        let dirty = self.dirty.as_mut()?;
        let ids = std::mem::take(dirty);
        let mut changed = BTreeMap::new();
        let mut removed = BTreeSet::new();
        for id in ids {
            if let Some(entry) = self.active.get(&id) {
                changed.insert(id, entry.progress(now));
            } else if let Some(entry) = self
                .receipts
                .get(&id)
                .filter(|entry| entry.reporter.is_some())
            {
                changed.insert(id, terminal_progress(entry, now));
            } else {
                removed.insert(id);
            }
        }
        Some(sccache::dist::NativeQueueDelta {
            header,
            changed,
            removed,
        })
    }

    fn remove_reconciled(&mut self, id: JobId) {
        if self
            .receipts
            .get(&id)
            .is_some_and(|entry| entry.owner_released && entry.reporter.is_none())
            && let Some(entry) = self.receipts.remove(&id)
        {
            self.bytes = self.bytes.saturating_sub(entry.charge);
            self.unindex(id, &entry);
        }
    }

    fn unindex(&mut self, id: JobId, entry: &Receipt) {
        self.pending.remove(&id);
        if let Some(at) = entry.next_report {
            self.due.remove(&(at, id));
        }
        if let Some(group) = self.incarnations.get_mut(&entry.scheduler_incarnation) {
            group.remove(&id);
            if group.is_empty() {
                self.incarnations.remove(&entry.scheduler_incarnation);
            }
        }
    }

    pub fn due_reports(
        &mut self,
        now: Instant,
        slots: usize,
    ) -> (Vec<super::completion::Request>, Option<Instant>) {
        let mut ready = Vec::new();
        while ready.len() < slots {
            let Some(&(at, id)) = self.due.first() else {
                break;
            };
            if at > now {
                return (ready, Some(at));
            }
            self.due.pop_first();
            if let Some(receipt) = self.receipts.get_mut(&id)
                && let Some(reporter) = &receipt.reporter
            {
                receipt.next_report = None;
                ready.push((id, receipt.completed_at, Arc::clone(reporter)));
            }
        }
        (ready, None)
    }

    pub fn retry_report(&mut self, id: JobId, generation: Instant, now: Instant) {
        if let Some(receipt) = self.receipts.get_mut(&id)
            && receipt.completed_at == generation
            && receipt.reporter.is_some()
            && receipt.next_report.is_none()
        {
            let next = now + receipt.retry_delay;
            receipt.next_report = Some(next);
            receipt.retry_delay = (receipt.retry_delay * 2).min(Duration::from_secs(2));
            self.due.insert((next, id));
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
            let changed = self.pending.remove(&id);
            if let Some(at) = entry.next_report.take() {
                self.due.remove(&(at, id));
            }
            if changed {
                self.mark_changed(id);
            }
        }
        self.remove_reconciled(id);
    }

    pub fn retire_incarnations(&mut self, current: u64, cutoff: Instant) -> usize {
        let retired: Vec<_> = self
            .incarnations
            .iter()
            .filter(|(incarnation, _)| **incarnation != current)
            .flat_map(|(_, entries)| {
                entries.iter().copied().filter(|id| {
                    self.receipts
                        .get(id)
                        .is_some_and(|entry| entry.completed_at < cutoff)
                })
            })
            .collect();
        for &id in &retired {
            if let Some(entry) = self.receipts.remove(&id) {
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
                self.unindex(id, &entry);
                if entry.reporter.is_some() {
                    self.mark_changed(id);
                }
            }
        }
        retired.len()
    }

    pub fn reconcile_reporters(&mut self, known: &HashSet<JobId>, cutoff: Instant) -> bool {
        let completed: Vec<_> = self
            .pending
            .iter()
            .copied()
            .filter(|id| {
                !known.contains(id)
                    && self
                        .receipts
                        .get(id)
                        .is_some_and(|entry| entry.completed_at < cutoff)
            })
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
        self.mark_changed(id);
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
        self.pending.insert(id);
        self.due.insert((now, id));
        self.incarnations
            .entry(entry.scheduler_incarnation)
            .or_default()
            .insert(id);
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
                self.pending
                    .iter()
                    .filter_map(|id| self.receipts.get(id).map(|entry| (id, entry)))
                    .map(move |(&id, entry)| (id, terminal_progress(entry, now))),
            )
    }
}

fn terminal_progress(entry: &Receipt, now: Instant) -> NativeJobProgress {
    NativeJobProgress {
        phase: NativeJobPhase::Terminal,
        phase_nanoseconds: u64::try_from(
            now.saturating_duration_since(entry.completed_at).as_nanos(),
        )
        .unwrap_or(u64::MAX),
        remaining_input_bytes: 0,
        remaining_input_blobs: 0,
    }
}
