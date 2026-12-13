//! Bounded exact-ID witnesses for committed physical collection and subsequent
//! local admission. Observations never pin content or change eviction policy.
use anyhow::{Context, Result, ensure};
use redb::{ReadableDatabase, ReadableTable, Table, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};

use super::{
    ContentId, encoding,
    space::{DemandKind, ReclamationDemand, UsageRecord},
};

const WITNESSES: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("eviction_witness_v1");
const ORDER: TableDefinition<'static, u64, &[u8; 32]> =
    TableDefinition::new("eviction_witness_order_v1");
const TOTALS: TableDefinition<'static, u8, &[u8]> =
    TableDefinition::new("eviction_regret_totals_v1");
const MAX_WITNESSES: u64 = 65_536;
const WINDOW_MS: u64 = 24 * 60 * 60 * 1000;

/// Cumulative committed observations since this store's tracking began.
///
/// A missing witness is unknown history, not evidence of no regret.
/// Allocation denotes ledger charges, not filesystem free-space changes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionRegret {
    pub tracking_since_ms: u64,
    pub collected_blobs: u64,
    pub collected_allocated_bytes: u64,
    pub collected_demand_allocated_bytes: ReclamationDemand,
    pub collected_unknown_allocation: u64,
    pub recovered_collections: u64,
    pub admissions: u64,
    pub admissions_without_witness: u64,
    pub readmitted_blobs: u64,
    pub readmitted_logical_bytes: u64,
    pub readmitted_prior_allocated_bytes: u64,
    pub readmitted_input_blobs: u64,
    pub readmitted_input_logical_bytes: u64,
    pub readmitted_delivery_blobs: u64,
    pub readmitted_delivery_logical_bytes: u64,
    pub readmitted_observed_blobs: u64,
    pub readmitted_observed_logical_bytes: u64,
    pub readmitted_unknown_prior_allocation: u64,
    pub readmitted_successful_execution_blobs: u64,
    pub readmitted_successful_execution_logical_bytes: u64,
    pub expired_witnesses: u64,
    pub capacity_discarded_witnesses: u64,
    pub retained_witnesses: u64,
    /// Encoded witness keys and values, including the chronological index.
    /// Excludes redb page/free-list overhead.
    pub witness_payload_bytes: u64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Witness {
    sequence: u64,
    collected_at: u64,
    prior_allocated: Option<u64>,
    admitted_at: Option<u64>,
    logical: u64,
    input: bool,
    delivery: bool,
    successful: bool,
}

impl Witness {
    const fn covers(self, now: u64) -> bool {
        now >= self.collected_at && now - self.collected_at < WINDOW_MS
    }

    fn covers_observation(self, now: u64) -> bool {
        self.admitted_at.is_some_and(|admitted| now >= admitted) && self.covers(now)
    }
}

pub(super) fn initialize(write: &WriteTransaction, now: u64) -> Result<()> {
    write.open_table(WITNESSES)?;
    write.open_table(ORDER)?;
    let mut totals = write.open_table(TOTALS)?;
    if totals.get(0)?.is_none() {
        let initial = EvictionRegret {
            tracking_since_ms: now,
            ..EvictionRegret::default()
        };
        totals.insert(0, encoding().encode(&initial)?.as_slice())?;
    }
    Ok(())
}

pub(super) struct Journal<'txn> {
    witnesses: Table<'txn, &'static [u8; 32], &'static [u8]>,
    order: Table<'txn, u64, &'static [u8; 32]>,
    totals: Table<'txn, u8, &'static [u8]>,
    report: EvictionRegret,
    dirty: bool,
}

impl<'txn> Journal<'txn> {
    pub(super) fn open(write: &'txn WriteTransaction) -> Result<Self> {
        let totals = write.open_table(TOTALS)?;
        let report = encoding().decode(
            totals
                .get(0)?
                .context("missing eviction regret totals")?
                .value(),
        )?;
        Ok(Self {
            witnesses: write.open_table(WITNESSES)?,
            order: write.open_table(ORDER)?,
            totals,
            report,
            dirty: false,
        })
    }

    fn get(&self, id: ContentId) -> Result<Option<Witness>> {
        self.witnesses
            .get(&id.0)?
            .map(|value| encoding().decode(value.value()))
            .transpose()
            .map_err(Into::into)
    }

    fn put(&mut self, id: ContentId, witness: Witness) -> Result<()> {
        let bytes = encoding().encode(&witness)?;
        let previous = self
            .witnesses
            .insert(&id.0, bytes.as_slice())?
            .map(|value| value.value().len());
        let added = u64::try_from(bytes.len())?;
        if let Some(previous) = previous {
            self.report.witness_payload_bytes = self
                .report
                .witness_payload_bytes
                .checked_sub(u64::try_from(previous)?)
                .context("witness byte underflow")?
                .checked_add(added)
                .context("witness byte overflow")?;
        } else {
            // 32-byte ID + 8-byte sequence + 32-byte order value.
            self.report.witness_payload_bytes = self
                .report
                .witness_payload_bytes
                .checked_add(72 + added)
                .context("witness byte overflow")?;
            self.report.retained_witnesses += 1;
            ensure!(
                self.order.insert(witness.sequence, &id.0)?.is_none(),
                "duplicate witness sequence"
            );
        }
        self.dirty = true;
        Ok(())
    }

    fn remove(&mut self, id: ContentId, witness: Witness) -> Result<()> {
        let bytes = self
            .witnesses
            .remove(&id.0)?
            .context("missing eviction witness")?
            .value()
            .len();
        ensure!(
            self.order.remove(witness.sequence)?.is_some(),
            "missing eviction witness order"
        );
        self.report.witness_payload_bytes = self
            .report
            .witness_payload_bytes
            .checked_sub(72 + u64::try_from(bytes)?)
            .context("witness byte underflow")?;
        self.report.retained_witnesses = self
            .report
            .retained_witnesses
            .checked_sub(1)
            .context("witness count underflow")?;
        self.dirty = true;
        Ok(())
    }

    pub(super) fn prune(
        &mut self,
        now: u64,
        observations: impl FnMut(ContentId) -> Result<[Option<UsageRecord>; 2]>,
    ) -> Result<()> {
        self.prune_to(now, MAX_WITNESSES, observations)
    }

    fn prune_to(
        &mut self,
        now: u64,
        capacity: u64,
        mut observations: impl FnMut(ContentId) -> Result<[Option<UsageRecord>; 2]>,
    ) -> Result<()> {
        loop {
            let Some(id) = self
                .order
                .iter()?
                .next()
                .transpose()?
                .map(|(_, id)| ContentId(*id.value()))
            else {
                break;
            };
            let witness = self.get(id)?.context("missing ordered eviction witness")?;
            let expired = !witness.covers(now);
            if !expired && self.report.retained_witnesses <= capacity {
                break;
            }
            // Do not lose a known, in-window observation merely because it
            // has not reached the regular usage checkpoint yet.
            if witness.admitted_at.is_some() {
                self.observe_many(id, &observations(id)?)?;
            }
            self.remove(id, witness)?;
            if expired {
                self.report.expired_witnesses = self.report.expired_witnesses.saturating_add(1);
            } else {
                self.report.capacity_discarded_witnesses =
                    self.report.capacity_discarded_witnesses.saturating_add(1);
            }
        }
        Ok(())
    }

    pub(super) fn collect(
        &mut self,
        id: ContentId,
        allocated: Option<u64>,
        observations: &[Option<UsageRecord>; 2],
        generation: u64,
        now: u64,
        recovered: bool,
    ) -> Result<()> {
        // Preserve any not-yet-checkpointed reuse of a previous residency
        // before replacing its witness with the next collection.
        self.observe_many(id, observations)?;
        if let Some(old) = self.get(id)? {
            self.remove(id, old)?;
        }
        self.report.collected_blobs = self
            .report
            .collected_blobs
            .checked_add(1)
            .context("collection sequence overflow")?;
        if let Some(allocated) = allocated {
            self.report.collected_allocated_bytes = self
                .report
                .collected_allocated_bytes
                .saturating_add(allocated);
            self.report.collected_demand_allocated_bytes.record(
                allocated,
                observations,
                Some(generation),
            );
        } else {
            self.report.collected_unknown_allocation =
                self.report.collected_unknown_allocation.saturating_add(1);
        }
        if recovered {
            self.report.recovered_collections = self.report.recovered_collections.saturating_add(1);
        }
        self.put(
            id,
            Witness {
                sequence: self.report.collected_blobs,
                collected_at: now,
                prior_allocated: allocated,
                admitted_at: None,
                logical: 0,
                input: false,
                delivery: false,
                successful: false,
            },
        )?;
        Ok(())
    }

    /// Called only on a new indexed lifetime, never pending resurrection or repair.
    pub(super) fn admit(&mut self, id: ContentId, logical: u64, now: u64) -> Result<()> {
        self.report.admissions = self.report.admissions.saturating_add(1);
        self.dirty = true;
        if let Some(mut witness) = self.get(id)?
            && witness.covers(now)
            && witness.admitted_at.is_none()
        {
            witness.admitted_at = Some(now);
            witness.logical = logical;
            self.report.readmitted_blobs = self.report.readmitted_blobs.saturating_add(1);
            self.report.readmitted_logical_bytes =
                self.report.readmitted_logical_bytes.saturating_add(logical);
            self.report.readmitted_prior_allocated_bytes = self
                .report
                .readmitted_prior_allocated_bytes
                .saturating_add(witness.prior_allocated.unwrap_or(0));
            if witness.prior_allocated.is_none() {
                self.report.readmitted_unknown_prior_allocation = self
                    .report
                    .readmitted_unknown_prior_allocation
                    .saturating_add(1);
            }
            return self.put(id, witness);
        }
        self.report.admissions_without_witness =
            self.report.admissions_without_witness.saturating_add(1);
        Ok(())
    }

    pub(super) fn prune_capacity(
        &mut self,
        now: u64,
        observations: impl FnMut(ContentId) -> Result<[Option<UsageRecord>; 2]>,
    ) -> Result<()> {
        if self.report.retained_witnesses > MAX_WITNESSES {
            self.prune(now, observations)?;
        }
        Ok(())
    }

    fn observe_many(
        &mut self,
        id: ContentId,
        observations: &[Option<UsageRecord>; 2],
    ) -> Result<()> {
        for (kind, record) in DemandKind::ALL.into_iter().zip(observations) {
            if let Some(record) = record {
                self.observe(id, kind, *record)?;
            }
        }
        Ok(())
    }

    pub(super) fn observe(
        &mut self,
        id: ContentId,
        kind: DemandKind,
        record: UsageRecord,
    ) -> Result<()> {
        let Some(mut witness) = self.get(id)? else {
            return Ok(());
        };
        let mut changed = false;
        let previously_observed = witness.input || witness.delivery;
        if witness.covers_observation(record.last_used_ms)
            || record
                .first_observed_at_ms
                .is_some_and(|at| witness.covers_observation(at))
        {
            match kind {
                DemandKind::Input if !witness.input => {
                    witness.input = true;
                    self.report.readmitted_input_blobs =
                        self.report.readmitted_input_blobs.saturating_add(1);
                    self.report.readmitted_input_logical_bytes = self
                        .report
                        .readmitted_input_logical_bytes
                        .saturating_add(witness.logical);
                    changed = true;
                }
                DemandKind::Delivery if !witness.delivery => {
                    witness.delivery = true;
                    self.report.readmitted_delivery_blobs =
                        self.report.readmitted_delivery_blobs.saturating_add(1);
                    self.report.readmitted_delivery_logical_bytes = self
                        .report
                        .readmitted_delivery_logical_bytes
                        .saturating_add(witness.logical);
                    changed = true;
                }
                _ => {}
            }
        }
        if kind == DemandKind::Input
            && !witness.successful
            && record
                .successful_at_ms
                .is_some_and(|at| witness.covers_observation(at))
        {
            witness.successful = true;
            self.report.readmitted_successful_execution_blobs = self
                .report
                .readmitted_successful_execution_blobs
                .saturating_add(1);
            self.report.readmitted_successful_execution_logical_bytes = self
                .report
                .readmitted_successful_execution_logical_bytes
                .saturating_add(witness.logical);
            changed = true;
        }
        if !previously_observed && (witness.input || witness.delivery) {
            self.report.readmitted_observed_blobs =
                self.report.readmitted_observed_blobs.saturating_add(1);
            self.report.readmitted_observed_logical_bytes = self
                .report
                .readmitted_observed_logical_bytes
                .saturating_add(witness.logical);
        }
        if changed {
            self.put(id, witness)?;
        }
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<()> {
        if self.dirty {
            self.totals
                .insert(0, encoding().encode(&self.report)?.as_slice())?;
        }
        Ok(())
    }
}

// Recovery has durably removed pending files before retiring their ledger.
// Older indexes may lack per-inode charges: keep that uncertainty explicit.
pub(super) fn recover_pending(
    read: &redb::ReadTransaction,
    write: &WriteTransaction,
    allocations: &super::allocation::Ledger<'_>,
    generation: u64,
) -> Result<()> {
    let pending = read.open_table(super::PENDING_DELETIONS)?;
    let input = read.open_table(DemandKind::Input.table())?;
    let delivery = read.open_table(DemandKind::Delivery.table())?;
    let mut journal = Journal::open(write)?;
    let now = super::space::now_ms();
    for entry in pending.iter()? {
        let (id, _) = entry?;
        let id = ContentId(*id.value());
        let observations = [
            input
                .get(&id.0)?
                .map(|value| super::decode_demand(value.value()))
                .transpose()?,
            delivery
                .get(&id.0)?
                .map(|value| super::decode_demand(value.value()))
                .transpose()?,
        ];
        journal.collect(
            id,
            allocations.allocation_if_present(id)?,
            &observations,
            generation,
            now,
            true,
        )?;
        journal.prune_capacity(now, |_| Ok([None, None]))?;
    }
    journal.prune(now, |_| Ok([None, None]))?;
    journal.finish()
}

pub(super) fn snapshot(db: &redb::Database) -> Result<EvictionRegret> {
    let read = db.begin_read()?;
    let totals = read.open_table(TOTALS)?;
    Ok(encoding().decode(
        totals
            .get(0)?
            .context("missing eviction regret totals")?
            .value(),
    )?)
}

/// Avoid an idle write transaction unless the oldest retained witness expired.
pub(super) fn needs_expiry(db: &redb::Database, now: u64) -> Result<bool> {
    let read = db.begin_read()?;
    let order = read.open_table(ORDER)?;
    let Some((_, id)) = order.iter()?.next().transpose()? else {
        return Ok(false);
    };
    let witnesses = read.open_table(WITNESSES)?;
    let witness: Witness = encoding().decode(
        witnesses
            .get(id.value())?
            .context("missing ordered eviction witness")?
            .value(),
    )?;
    Ok(!witness.covers(now))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_witnesses_expire_and_capacity_loss_is_not_zero_regret() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let db = redb::Database::create(directory.path().join("regret.redb"))?;
        let write = db.begin_write()?;
        initialize(&write, 100)?;
        write.commit()?;
        let [first, second, third, unknown] =
            [b"a", b"b", b"c", b"d"].map(|bytes| ContentId::of(bytes));
        let write = db.begin_write()?;
        {
            let mut journal = Journal::open(&write)?;
            for (id, time) in [(first, 100), (second, 101), (third, 102)] {
                journal.collect(id, Some(4096), &[None, None], 1, time, false)?;
            }
            journal.prune_to(103, 2, |_| Ok([None, None]))?;
            journal.admit(first, 7, 103)?;
            journal.admit(unknown, 7, 103)?;
            journal.admit(second, 7, 103)?;
            journal.finish()?;
        }
        write.commit()?;
        let report = snapshot(&db)?;
        assert_eq!(report.tracking_since_ms, 100);
        assert_eq!(report.collected_blobs, 3);
        assert_eq!(report.retained_witnesses, 2);
        assert_eq!(report.capacity_discarded_witnesses, 1);
        assert_eq!(report.readmitted_blobs, 1);
        assert_eq!(report.readmitted_prior_allocated_bytes, 4096);
        assert_eq!(report.admissions_without_witness, 2);
        assert!(report.witness_payload_bytes > 0);
        let write = db.begin_write()?;
        {
            let mut journal = Journal::open(&write)?;
            journal.prune(103 + WINDOW_MS, |_| Ok([None, None]))?;
            journal.admit(third, 7, 103 + WINDOW_MS)?;
            journal.finish()?;
        }
        write.commit()?;
        let expired = snapshot(&db)?;
        assert_eq!(expired.expired_witnesses, 2);
        assert_eq!(expired.retained_witnesses, 0);
        assert_eq!(expired.witness_payload_bytes, 0);
        assert_eq!(expired.readmitted_blobs, 1);
        assert_eq!(expired.admissions_without_witness, 3);
        Ok(())
    }

    #[test]
    fn pruning_preserves_buffered_in_window_reuse() -> Result<()> {
        for expiry in [false, true] {
            let directory = tempfile::tempdir()?;
            let db = redb::Database::create(directory.path().join("regret.redb"))?;
            let id = ContentId::of(b"reused before pruning");
            let write = db.begin_write()?;
            initialize(&write, 100)?;
            {
                let mut journal = Journal::open(&write)?;
                journal.collect(id, Some(4096), &[None, None], 1, 100, false)?;
                journal.admit(id, 17, 101)?;
                journal.finish()?;
            }
            write.commit()?;

            // The first input and successful execution are in-window.
            // A later input touch after expiry must not hide that reuse.
            let mut input = UsageRecord::default();
            input.first_observed_at_ms = Some(102);
            input.successful_at_ms = Some(103);
            input.last_used_ms = if expiry { 100 + WINDOW_MS } else { 104 };
            let now = input.last_used_ms;
            let write = db.begin_write()?;
            {
                let mut journal = Journal::open(&write)?;
                journal.prune_to(now, if expiry { MAX_WITNESSES } else { 0 }, |candidate| {
                    ensure!(candidate == id, "unexpected pruning candidate");
                    Ok([Some(input), None])
                })?;
                journal.finish()?;
            }
            write.commit()?;
            let report = snapshot(&db)?;
            assert_eq!(report.retained_witnesses, 0);
            assert_eq!(report.witness_payload_bytes, 0);
            assert_eq!(report.readmitted_input_blobs, 1);
            assert_eq!(report.readmitted_successful_execution_blobs, 1);
            assert_eq!(report.readmitted_successful_execution_logical_bytes, 17);
            assert_eq!(report.readmitted_observed_blobs, 1);
            assert_eq!(report.expired_witnesses, u64::from(expiry));
            assert_eq!(report.capacity_discarded_witnesses, u64::from(!expiry));
        }
        Ok(())
    }

    #[test]
    fn aborted_lifecycle_transaction_cannot_leave_eviction_evidence() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let db = redb::Database::create(directory.path().join("regret.redb"))?;
        let write = db.begin_write()?;
        initialize(&write, 100)?;
        write.commit()?;
        let id = ContentId::of(b"not committed");
        let write = db.begin_write()?;
        {
            let mut journal = Journal::open(&write)?;
            journal.collect(id, Some(4096), &[None, None], 1, 100, false)?;
            journal.finish()?;
        }
        write.abort()?;
        let write = db.begin_write()?;
        {
            let mut journal = Journal::open(&write)?;
            journal.admit(id, 13, 101)?;
            journal.finish()?;
        }
        write.commit()?;
        let report = snapshot(&db)?;
        assert_eq!(report.collected_blobs, 0);
        assert_eq!(report.retained_witnesses, 0);
        assert_eq!(report.readmitted_blobs, 0);
        assert_eq!(report.admissions_without_witness, 1);
        Ok(())
    }
}
