//! Physical allocation ledger for immutable CAS inodes.
//! Content lengths remain independent, for integrity and transfer limits.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use redb::{ReadTransaction, ReadableTable, Table, TableDefinition, WriteTransaction};

use crate::ContentId;

const OBJECTS: TableDefinition<'static, &[u8; 32], u64> =
    TableDefinition::new("blob_allocations_v1");
const TOTALS: TableDefinition<'static, u8, u64> = TableDefinition::new("allocation_totals_v1");

#[derive(Clone, Copy)]
pub(super) enum Class {
    Live = 0,
    Pending = 1,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Totals {
    pub live: u64,
    pub pending: u64,
}

impl Totals {
    pub fn resident(self) -> Result<u64> {
        self.live
            .checked_add(self.pending)
            .context("CAS allocation overflow")
    }
}

/// POSIX `st_blocks` is expressed in 512-byte units regardless of filesystem
/// block size. Neither logical length nor compressed container length is an
/// allocation measurement.
pub(super) fn bytes(metadata: &fs::Metadata) -> Result<u64> {
    metadata
        .blocks()
        .checked_mul(512)
        .context("CAS allocation overflow")
}

/// Forecast one dense file without assuming compression or sparse extents.
/// statvfs gives the filesystem-reported allocation quantum. This is a
/// data-extent budget, not an upper bound on filesystem metadata, COW or
/// replication overhead. In particular ZFS reports its recordsize.
#[derive(Clone, Copy)]
pub(super) struct Forecast {
    quantum: u64,
}

impl Forecast {
    pub fn new(path: &Path) -> Result<Self> {
        let quantum = rustix::fs::statvfs(path)?.f_frsize;
        ensure!(quantum > 0, "invalid CAS allocation quantum");
        Ok(Self { quantum })
    }

    pub fn file(self, size: u64, encoding: crate::BlobEncoding) -> Result<u64> {
        let physical = crate::blob_codec::physical_bound(size, encoding)?;
        // Even a raw empty file consumes an inode. Charge one extent as a
        // conservative per-file minimum, independently of logical length.
        physical
            .div_ceil(self.quantum)
            .max(1)
            .checked_mul(self.quantum)
            .context("CAS allocation forecast overflow")
    }
}

/// The charge is immutable until an explicit, confirmed settlement updates
/// the staging ledger and this member together.
#[derive(Clone, Copy)]
pub(super) struct StageAllocation {
    bytes: u64,
    state: AllocationState,
}

#[derive(Clone, Copy)]
enum AllocationState {
    Settled,
    Unobserved,
    Pending(u64),
}

impl StageAllocation {
    pub const fn settled(bytes: u64) -> Self {
        Self {
            bytes,
            state: AllocationState::Settled,
        }
    }

    pub const fn bytes(self) -> u64 {
        self.bytes
    }
    pub const fn provisional(self) -> bool {
        !matches!(self.state, AllocationState::Settled)
    }

    pub const fn set_barrier(&mut self, target: u64) {
        self.state = AllocationState::Pending(target);
    }

    pub fn ready(&mut self, snapshot: TxgSnapshot) -> Result<bool> {
        match self.state {
            AllocationState::Settled => Ok(false),
            AllocationState::Pending(target) => Ok(snapshot.committed >= target),
            AllocationState::Unobserved => {
                self.set_barrier(snapshot.barrier()?);
                Ok(false)
            }
        }
    }
}

pub(super) fn is_pressure<T>(result: &Result<T>) -> bool {
    result.as_ref().is_err_and(|error| {
        error.is::<crate::StageSpaceExhausted>() || error.is::<crate::StageSpaceTooLarge>()
    })
}

/// ZFS can report only the dnode allocation while data writes are still in
/// an open transaction group, even after fsync (sync=disabled). Ordinary
/// stores retain their immediate measured allocation behavior.
pub(super) struct AllocationPolicy {
    forecast: Forecast,
    clock: Option<PathBuf>,
    // Serialize observations so a successful read cannot race a stale
    // failure updating the outage interval.
    clock_outage: Mutex<Option<Instant>>,
    clock_timeout: Duration,
}

/// A transiently interrupted observation is not a storage failure, and
/// does not provide any evidence of transaction-group completion.
pub(super) enum ClockObservation {
    Observed(TxgSnapshot),
    Interrupted(anyhow::Error),
}

impl AllocationPolicy {
    pub fn new(path: &Path) -> Result<Self> {
        let forecast = Forecast::new(path)?;
        #[cfg(target_os = "linux")]
        let clock = if rustix::fs::statfs(path)?.f_type == 0x2fc1_2fc1 {
            let mountinfo = fs::read("/proc/self/mountinfo")?;
            let clock = zfs_clock(path, &mountinfo)?;
            Some(clock)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let clock = None;
        let policy = Self {
            forecast,
            clock,
            clock_outage: Mutex::default(),
            clock_timeout: sccache_timing::timeouts().zfs_settlement(),
        };
        if policy.deferred() {
            policy.wait_for_snapshot(Instant::now() + policy.clock_timeout)?;
        }
        Ok(policy)
    }

    pub fn forecast(&self, size: u64, encoding: crate::BlobEncoding) -> Result<u64> {
        self.forecast.file(size, encoding)
    }

    // Charge the actual encoded extent, not the pre-encoding logical bound.
    // The metadata allowance is deliberately conservative; the final ledger
    // uses st_blocks after a confirmed transaction group commit.
    pub fn charge(&self, metadata: &fs::Metadata) -> Result<u64> {
        let measured = bytes(metadata)?;
        if self.clock.is_none() {
            return Ok(measured);
        }
        let provisional = self
            .forecast
            .file(metadata.len(), crate::BlobEncoding::Raw)?
            .checked_add(measured.min(self.forecast.quantum))
            .context("provisional CAS allocation overflow")?;
        Ok(measured.max(provisional))
    }

    pub fn stage(&self, metadata: &fs::Metadata) -> Result<StageAllocation> {
        let bytes = self.charge(metadata)?;
        Ok(if self.deferred() {
            StageAllocation {
                bytes,
                state: AllocationState::Unobserved,
            }
        } else {
            StageAllocation::settled(bytes)
        })
    }

    pub fn snapshot(&self) -> Result<ClockObservation> {
        let clock = self
            .clock
            .as_deref()
            .context("missing ZFS allocation clock")?;
        let mut outage = self
            .clock_outage
            .lock()
            .map_err(|_| anyhow::anyhow!("ZFS allocation clock lock poisoned"))?;
        match TxgSnapshot::read(clock) {
            Ok(snapshot) => {
                let recovered = outage.take();
                drop(outage);
                if let Some(since) = recovered {
                    log::debug!(
                        "ZFS allocation clock {} recovered after {:?}",
                        clock.display(),
                        since.elapsed()
                    );
                }
                Ok(ClockObservation::Observed(snapshot))
            }
            Err(error)
                if error.downcast_ref::<io::Error>().is_some_and(|io| {
                    io.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error())
                }) =>
            {
                // OpenZFS procfs_list_seq_start returns EIO when the
                // rolling history removed the previous read's cursor.
                // Discard the partial observation; the next read opens a
                // new descriptor. Never advance or reuse a TXG barrier.
                let now = Instant::now();
                let since = *outage.get_or_insert_with(|| {
                    log::debug!("ZFS allocation clock observation interrupted: {error:#}");
                    now
                });
                drop(outage);
                if now.duration_since(since) >= self.clock_timeout {
                    return Err(error.context("ZFS allocation clock remained unavailable"));
                }
                Ok(ClockObservation::Interrupted(error))
            }
            Err(error) => Err(error),
        }
    }

    fn wait_for_snapshot(&self, deadline: Instant) -> Result<TxgSnapshot> {
        loop {
            match self.snapshot()? {
                ClockObservation::Observed(snapshot) => return Ok(snapshot),
                ClockObservation::Interrupted(error) => {
                    if Instant::now() >= deadline {
                        return Err(error.context(
                            "ZFS allocation clock unavailable before settlement deadline",
                        ));
                    }
                    Self::pause(deadline);
                }
            }
        }
    }

    fn pause(deadline: Instant) {
        std::thread::sleep(
            Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
        );
    }

    pub const fn deferred(&self) -> bool {
        self.clock.is_some()
    }

    // At restart no local writes or publications can race recovery. Wait
    // once for pre-existing dirty inodes, never once per inode or publication.
    pub fn settle_recovery(&self) -> Result<()> {
        if self.deferred() {
            self.wait_for_completion()?;
        }
        Ok(())
    }

    pub fn wait_for_completion(&self) -> Result<TxgSnapshot> {
        let deadline = Instant::now() + self.clock_timeout;
        let target = self.wait_for_snapshot(deadline)?.barrier()?;
        loop {
            let snapshot = self.wait_for_snapshot(deadline)?;
            if snapshot.committed >= target {
                return Ok(snapshot);
            }
            ensure!(
                Instant::now() < deadline,
                "ZFS allocation settlement timed out waiting for transaction group {target}"
            );
            Self::pause(deadline);
        }
    }
}

#[cfg(target_os = "linux")]
fn zfs_clock(path: &Path, mountinfo: &[u8]) -> Result<PathBuf> {
    let mut selected = None;
    for line in mountinfo.split(|byte| *byte == b'\n') {
        let Some(split) = line.windows(3).position(|window| window == b" - ") else {
            continue;
        };
        let Some(point) = line[..split].split(|byte| *byte == b' ').nth(4) else {
            continue;
        };
        let point = super::mountinfo_path(point)?;
        if !path.starts_with(&point) {
            continue;
        }
        let mut fields = line[split + 3..].split(|byte| *byte == b' ');
        let kind = fields.next().unwrap_or_default();
        let source = fields.next().unwrap_or_default();
        let depth = point.components().count();
        if selected
            .as_ref()
            .is_none_or(|(previous, _)| depth >= *previous)
        {
            selected = Some((depth, (kind, source)));
        }
    }
    let (_, (kind, source)) = selected.context("missing CAS mountinfo entry")?;
    ensure!(kind == b"zfs", "CAS ZFS mountinfo mismatch");
    let source = super::mountinfo_path(source)?;
    let pool = source
        .components()
        .next()
        .context("missing ZFS pool name")?
        .as_os_str();
    Ok(Path::new("/proc/spl/kstat/zfs").join(pool).join("txgs"))
}

#[derive(Clone, Copy, Debug)]
pub(super) struct TxgSnapshot {
    latest: u64,
    pub(super) committed: u64,
}

impl TxgSnapshot {
    fn read(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("read ZFS allocation clock {}", path.display()))?;
        Self::parse(&text)
    }

    fn parse(text: &str) -> Result<Self> {
        let mut latest = 0;
        let mut committed = 0;
        let mut active = false;
        for line in text.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let Some(number) = fields.next() else {
                continue;
            };
            let number: u64 = number.parse()?;
            let _birth = fields.next().context("missing ZFS txg birth")?;
            let state = fields.next().context("missing ZFS txg state")?;
            ensure!(
                matches!(state, "B" | "O" | "Q" | "W" | "S" | "C"),
                "invalid ZFS txg state"
            );
            latest = latest.max(number);
            if state == "C" {
                committed = committed.max(number);
            } else {
                active = true;
            }
        }
        ensure!(
            active && latest != 0,
            "ZFS transaction history unavailable; enable zfs_txg_history on the host"
        );
        Ok(Self { latest, committed })
    }

    // txg_quiesce increments tx_open_txg before adding the history entry.
    // A write that returned before our observation can therefore belong to
    // the next generation even if the latest record still shows the old one.
    fn barrier(self) -> Result<u64> {
        self.latest
            .checked_add(1)
            .context("ZFS transaction group overflow")
    }
}

/// One outstanding observation per content identity. Publication and GC
/// update the queue under the same mutation exclusion as the index. The
/// in-memory queue is rebuilt by the startup completion barrier.
#[derive(Default)]
pub(super) struct Deferred {
    by_id: BTreeMap<ContentId, (u64, u64)>,
    charged: u128,
    batches: BTreeMap<u64, Batch>,
    sequence: u64,
}

#[derive(Default)]
struct Batch {
    target: Option<u64>,
    ids: BTreeSet<ContentId>,
}

impl Deferred {
    pub fn mark(&mut self, id: ContentId, charge: u64) {
        self.remove(id);
        self.by_id.insert(id, (self.sequence, charge));
        self.charged += u128::from(charge);
        self.batches
            .entry(self.sequence)
            .or_default()
            .ids
            .insert(id);
    }

    pub fn remove(&mut self, id: ContentId) {
        if let Some((sequence, charge)) = self.by_id.remove(&id) {
            self.charged -= u128::from(charge);
            let Some(batch) = self.batches.get_mut(&sequence) else {
                return;
            };
            batch.ids.remove(&id);
            if batch.ids.is_empty() {
                self.batches.remove(&sequence);
            }
        }
    }

    // One snapshot covers every write in the fresh batch. Only completed
    // measurements take the bounded stat/ledger budget; a large new closure
    // need not wait for thousands of assignments spread over many ticks.
    fn observe(&mut self, snapshot: TxgSnapshot, limit: usize) -> Result<Vec<ContentId>> {
        if let Some(batch) = self.batches.get_mut(&self.sequence) {
            let next = self
                .sequence
                .checked_add(1)
                .context("allocation batch sequence overflow")?;
            batch.target = Some(snapshot.barrier()?);
            self.sequence = next;
        }
        Ok(self
            .batches
            .values()
            .take_while(|batch| {
                batch
                    .target
                    .is_some_and(|target| target <= snapshot.committed)
            })
            .flat_map(|batch| batch.ids.iter().copied())
            .take(limit)
            .collect())
    }

    pub const fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

impl super::Inner {
    pub(super) fn has_unsettled(&self, ids: impl IntoIterator<Item = ContentId>) -> Result<bool> {
        if !self.allocation_policy.deferred() {
            return Ok(false);
        }
        let deferred = self
            .deferred_allocations
            .lock()
            .map_err(|_| anyhow::anyhow!("deferred allocation lock poisoned"))?;
        let unsettled = ids.into_iter().any(|id| deferred.by_id.contains_key(&id));
        drop(deferred);
        Ok(unsettled)
    }

    pub(super) fn mark_allocations(&self, ids: &[(ContentId, Option<u64>)]) {
        if self.allocation_policy.deferred() {
            let mut deferred = self
                .deferred_allocations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for &(id, provisional) in ids {
                if let Some(charge) = provisional {
                    deferred.mark(id, charge);
                } else {
                    deferred.remove(id);
                }
            }
        }
    }

    pub(super) fn remove_allocations(&self, ids: &[ContentId]) {
        if self.allocation_policy.deferred() {
            let mut deferred = self
                .deferred_allocations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for &id in ids {
                deferred.remove(id);
            }
        }
    }
}

impl super::NativeStore {
    pub(super) fn confirmed_resident(&self, measured: u64) -> Result<u64> {
        if !self.inner.allocation_policy.deferred() {
            return Ok(measured);
        }
        let _mutation = match self.inner.mutations.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(0),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                anyhow::bail!("native mutation lock poisoned")
            }
        };
        let resident = self.resident_bytes()?;
        let deferred = self
            .inner
            .deferred_allocations
            .lock()
            .map_err(|_| anyhow::anyhow!("deferred allocation lock poisoned"))?;
        let confirmed = u128::from(resident).saturating_sub(deferred.charged);
        drop(deferred);
        Ok(u64::try_from(confirmed)?)
    }

    pub(super) fn reconcile_allocations(&self, limit: usize) -> Result<()> {
        if !self.inner.allocation_policy.deferred() {
            return Ok(());
        }
        // Do not observe a transaction group before obtaining mutation
        // exclusion: a later publication could otherwise inherit an old target.
        let _mutation = match self.inner.mutations.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(()),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                anyhow::bail!("native mutation lock poisoned")
            }
        };
        let mut deferred = self
            .inner
            .deferred_allocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if deferred.is_empty() {
            return Ok(());
        }
        let ClockObservation::Observed(snapshot) = self.inner.allocation_policy.snapshot()? else {
            // Keep every provisional charge and its existing barrier. A
            // subsequent maintenance pass will obtain a fresh observation.
            return Ok(());
        };
        let ready = deferred.observe(snapshot, limit)?;
        if ready.is_empty() {
            return Ok(());
        }
        let write = self.inner.db.begin_write()?;
        {
            let live = write.open_table(super::BLOBS)?;
            let pending = write.open_table(super::PENDING_DELETIONS)?;
            let layouts = write.open_table(super::BLOB_LAYOUTS)?;
            let mut ledger = Ledger::open(&write)?;
            for &id in &ready {
                let class = if live.get(&id.0)?.is_some() {
                    Some(Class::Live)
                } else if pending.get(&id.0)?.is_some() {
                    Some(Class::Pending)
                } else {
                    None
                };
                if let Some(class) = class {
                    let encoding = super::Inner::indexed_encoding(&layouts, id)?;
                    let actual = measure(&self.inner.physical_blob_path(id, encoding))?;
                    ledger.transition(id, Some(class), Some(class), Some(actual))?;
                }
            }
        }
        let mut changes = super::space::ReclamationChanges::default();
        for &id in &ready {
            changes.blob(id);
        }
        self.inner.reclamation_changes.commit(write, changes)?;
        for id in ready {
            deferred.remove(id);
        }
        drop(deferred);
        Ok(())
    }
}

pub(super) fn measure(path: &Path) -> Result<u64> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(metadata.is_file(), "invalid CAS blob inode");
            bytes(&metadata)
        }
        // A missing indexed file is repaired by normal content publication.
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn totals(read: &ReadTransaction) -> Result<Totals> {
    let table = read.open_table(TOTALS)?;
    Ok(Totals {
        live: table
            .get(Class::Live as u8)?
            .context("missing live allocation")?
            .value(),
        pending: table
            .get(Class::Pending as u8)?
            .context("missing pending allocation")?
            .value(),
    })
}

pub(super) struct Ledger<'txn> {
    objects: Table<'txn, &'static [u8; 32], u64>,
    totals: Table<'txn, u8, u64>,
}

impl<'txn> Ledger<'txn> {
    pub fn open(write: &'txn WriteTransaction) -> Result<Self> {
        Ok(Self {
            objects: write.open_table(OBJECTS)?,
            totals: write.open_table(TOTALS)?,
        })
    }

    // Exclusive startup recovery has measured the live inventory in digest
    // order and removed every unreferenced inode. Merge rather than rewrite
    // the whole ledger. Old indexes may lack charges; obsolete and changed
    // charges are repaired, and aggregate counters are derived just once.
    pub fn recover_live(&mut self, live: impl Iterator<Item = (ContentId, u64)>) -> Result<()> {
        let mut changes = Vec::new();
        let mut total = 0_u64;
        {
            let mut entries = self.objects.iter()?;
            let mut next = || -> Result<Option<(ContentId, u64)>> {
                Ok(entries
                    .next()
                    .transpose()?
                    .map(|(id, value)| (ContentId(*id.value()), value.value())))
            };
            let mut current = next()?;
            for (id, actual) in live {
                total = total
                    .checked_add(actual)
                    .context("CAS allocation overflow")?;
                while let Some((old, _)) = current
                    && old < id
                {
                    changes.push((old, None));
                    current = next()?;
                }
                if let Some((old, previous)) = current
                    && old == id
                {
                    if previous != actual {
                        changes.push((id, Some(actual)));
                    }
                    current = next()?;
                } else {
                    changes.push((id, Some(actual)));
                }
            }
            while let Some((old, _)) = current {
                changes.push((old, None));
                current = next()?;
            }
        }
        for (id, allocation) in changes {
            if let Some(allocation) = allocation {
                self.objects.insert(&id.0, allocation)?;
            } else {
                self.objects.remove(&id.0)?;
            }
        }
        for (class, allocation) in [(Class::Live, total), (Class::Pending, 0)] {
            if self.totals.get(class as u8)?.map(|value| value.value()) != Some(allocation) {
                self.totals.insert(class as u8, allocation)?;
            }
        }
        Ok(())
    }

    fn adjust(&mut self, class: Class, removed: u64, added: u64) -> Result<()> {
        let key = class as u8;
        let old = self
            .totals
            .get(key)?
            .context("missing CAS allocation counter")?
            .value();
        let new = old
            .checked_sub(removed)
            .and_then(|v| v.checked_add(added))
            .context("CAS allocation counter overflow or underflow")?;
        self.totals.insert(key, new)?;
        Ok(())
    }

    pub(super) fn allocation_if_present(&self, id: ContentId) -> Result<Option<u64>> {
        Ok(self.objects.get(&id.0)?.map(|value| value.value()))
    }

    pub fn allocation(&self, id: ContentId) -> Result<u64> {
        Ok(self
            .objects
            .get(&id.0)?
            .context("missing CAS inode allocation")?
            .value())
    }

    /// Move an indexed inode between live and pending, replace its measured
    /// allocation after repair, or forget it only after successful unlink.
    pub fn transition(
        &mut self,
        id: ContentId,
        from: Option<Class>,
        to: Option<Class>,
        measured: Option<u64>,
    ) -> Result<()> {
        let old = self.objects.get(&id.0)?.map(|entry| entry.value());
        ensure!(
            old.is_some() == from.is_some(),
            "inconsistent CAS allocation ledger"
        );
        if let Some(class) = from {
            self.adjust(class, old.context("missing CAS inode allocation")?, 0)?;
        }
        if let Some(class) = to {
            let allocation = measured.or(old).context("missing new CAS allocation")?;
            self.adjust(class, 0, allocation)?;
            self.objects.insert(&id.0, allocation)?;
        } else {
            self.objects.remove(&id.0)?;
        }
        Ok(())
    }
}

/// Read the same recorded allocation used by retention and admission. No
/// filesystem scan in the eviction ranking or dashboard fast paths.
pub(super) fn allocated(
    read: &ReadTransaction,
) -> Result<redb::ReadOnlyTable<&'static [u8; 32], u64>> {
    Ok(read.open_table(OBJECTS)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BlobEncoding;

    #[test]
    fn completion_barrier_accounts_for_history_publication_race() -> Result<()> {
        let snapshot = TxgSnapshot::parse("txg birth state\n41 1 C\n42 2 O\n")?;
        assert_eq!(snapshot.barrier()?, 43);
        assert_eq!(snapshot.committed, 41);
        assert!(TxgSnapshot::parse("txg birth state\n").is_err());
        assert!(TxgSnapshot::parse("txg birth state\n41 1 C\n").is_err());
        assert!(TxgSnapshot::parse("txg birth state\n42 1 X\n").is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn clock_uses_deepest_mount_and_correct_pool() -> Result<()> {
        let mounts = b"1 0 0:1 / / rw - zfs outer/root rw\n2 1 0:2 / /cache rw - zfs storage/cas rw\n3 2 0:3 / /cache/child rw - tmpfs tmpfs rw\n";
        assert_eq!(
            zfs_clock(Path::new("/cache/staging"), mounts)?,
            Path::new("/proc/spl/kstat/zfs/storage/txgs")
        );
        assert!(zfs_clock(Path::new("/cache/child/staging"), mounts).is_err());
        Ok(())
    }

    #[test]
    fn pending_batches_are_bounded_and_replacement_gets_new_barrier() -> Result<()> {
        let mut queue = Deferred::default();
        let ids = (0..20).map(|id| ContentId([id; 32])).collect::<Vec<_>>();
        for &id in &ids {
            queue.mark(id, 100);
        }
        assert_eq!(
            queue.observe(
                TxgSnapshot {
                    latest: 100,
                    committed: 99
                },
                3
            )?,
            Vec::<ContentId>::new()
        );
        queue.mark(ids[0], 200); // repaired inode; old batch may no longer measure it
        queue.remove(ids[1]); // evicted and unlinked
        let first = queue.observe(
            TxgSnapshot {
                latest: 102,
                committed: 101,
            },
            3,
        )?;
        let mut measured = std::collections::BTreeSet::new();
        assert_eq!(first.len(), 3);
        for id in first {
            assert!(ids[2..].contains(&id));
            assert!(measured.insert(id));
            queue.remove(id);
        }
        // Repeat a bounded observation at the same committed transaction.
        // Completed IDs cannot reappear, and the repaired inode is not ready.
        let next = queue.observe(
            TxgSnapshot {
                latest: 102,
                committed: 101,
            },
            3,
        )?;
        assert_eq!(next.len(), 3);
        for id in next {
            assert!(ids[2..].contains(&id));
            assert!(measured.insert(id));
            queue.remove(id);
        }
        let remaining = queue.observe(
            TxgSnapshot {
                latest: 103,
                committed: 102,
            },
            32,
        )?;
        for id in remaining {
            assert!(ids[2..].contains(&id));
            assert!(measured.insert(id));
            queue.remove(id);
        }
        assert_eq!(measured, ids[2..].iter().copied().collect());
        assert_eq!(queue.charged, 200);
        assert_eq!(
            queue.observe(
                TxgSnapshot {
                    latest: 103,
                    committed: 102
                },
                32
            )?,
            Vec::<ContentId>::new()
        );
        assert_eq!(
            queue.observe(
                TxgSnapshot {
                    latest: 104,
                    committed: 103
                },
                1
            )?,
            vec![ids[0]]
        );
        queue.remove(ids[0]);
        assert!(queue.is_empty());
        assert_eq!(queue.charged, 0);
        assert_eq!(
            queue.observe(
                TxgSnapshot {
                    latest: 105,
                    committed: 104
                },
                32
            )?,
            Vec::<ContentId>::new()
        );
        Ok(())
    }

    fn policy() -> crate::SpacePolicy {
        crate::SpacePolicy {
            min_available_bytes: 1,
            target_available_bytes: 1,
            max_resident_bytes: Some(128 * 1024 * 1024),
            target_resident_bytes: Some(128 * 1024 * 1024),
            max_evictions_per_pass: 8,
            gc_batch: 32,
        }
    }

    fn publish_payload(
        store: &super::super::NativeStore,
        bytes: &[u8],
    ) -> Result<(crate::ActionKey, ContentId)> {
        use crate::{ActionFingerprint, ActionMode, Artifact, ResultManifest};
        let staged = store.stage(bytes)?;
        let blob = staged.reference();
        let fingerprint = ActionFingerprint {
            schema: "allocation-reconciliation-test".into(),
            components: BTreeMap::from([("content".into(), blob.id)]),
        };
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        };
        let published = store.publish(&fingerprint, &manifest, vec![staged], ActionMode::Reuse)?;
        Ok((published.action, blob.id))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn provisional_ledger_reconciles_pending_and_live_without_stale_repairs() -> Result<()> {
        use super::super::NativeStore;
        let dir = tempfile::tempdir_in("/dev/shm")?;
        let root = dir.path().join("store");
        let mut store = NativeStore::open_managed(1, &root, &root, policy())?;
        let clock = dir.path().join("txgs");
        fs::write(&clock, "txg birth state\n99 1 C\n100 2 O\n")?;
        // Simulate delayed accounting over an ordinary filesystem so all
        // CI hosts can exercise the exact production ledger/queue logic.
        std::sync::Arc::get_mut(&mut store.inner)
            .context("unique store")?
            .allocation_policy
            .clock = Some(clock.clone());
        let (action, id) = publish_payload(&store, b"repair this content")?;
        let actual = measure(&store.inner.generated_blob_path(id))?;
        let initial = store.stats()?.allocated_bytes;
        assert!(initial > actual);
        store.reconcile_allocations(8)?;
        fs::remove_file(store.inner.generated_blob_path(id))?;
        assert_eq!(
            publish_payload(&store, b"repair this content")?,
            (action, id)
        );
        fs::write(&clock, "txg birth state\n101 1 C\n102 2 O\n")?;
        store.reconcile_allocations(8)?;
        assert_eq!(store.stats()?.allocated_bytes, initial);
        assert!(matches!(
            store.evict(action)?,
            crate::Eviction::Removed { .. }
        ));
        assert_eq!(store.stats()?.pending_gc_allocated_bytes, initial);
        fs::write(&clock, "txg birth state\n103 1 C\n104 2 O\n")?;
        store.reconcile_allocations(8)?;
        assert_eq!(store.stats()?.pending_gc_allocated_bytes, actual);
        assert_eq!(store.collect_garbage(8)?.blobs, 1);
        assert_eq!(store.stats()?.pending_gc_allocated_bytes, 0);
        let (_action, id) = publish_payload(&store, b"second object")?;
        store.reconcile_allocations(8)?;
        fs::write(&clock, "txg birth state\n105 1 C\n106 2 O\n")?;
        store.reconcile_allocations(8)?;
        assert_eq!(
            store.stats()?.allocated_bytes,
            measure(&store.inner.generated_blob_path(id))?
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn simulated_store(
        root: &Path,
        clock: &Path,
        policy: crate::SpacePolicy,
    ) -> Result<super::super::NativeStore> {
        let mut store = super::super::NativeStore::open_managed(1, root, root, policy)?;
        fs::write(clock, "txg birth state\n99 1 C\n100 2 O\n")?;
        std::sync::Arc::get_mut(&mut store.inner)
            .context("unique store")?
            .allocation_policy
            .clock = Some(clock.to_owned());
        Ok(store)
    }

    // Reading the unmapped address zero through this procfs file returns
    // real EIO. Switch the fixture's clock path, not the production reader.
    #[cfg(target_os = "linux")]
    fn interrupt_clock(clock: &Path) -> Result<()> {
        let replacement = clock.with_extension("fault");
        std::os::unix::fs::symlink("/proc/self/mem", &replacement)?;
        fs::rename(replacement, clock)?;
        let error = fs::read_to_string(clock).unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(rustix::io::Errno::IO.raw_os_error())
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn restore_clock(clock: &Path, snapshot: &str) -> Result<()> {
        use std::io::Write as _;
        let mut replacement =
            tempfile::NamedTempFile::new_in(clock.parent().context("clock directory")?)?;
        replacement.write_all(snapshot.as_bytes())?;
        replacement.persist(clock)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn interrupted_clock_retains_verified_transfer_until_fresh_barrier_commits() -> Result<()>
    {
        use crate::{BlobEncoding, BlobRef, NativeServiceBusy, transfer::Transfer};
        let dir = tempfile::tempdir_in("/dev/shm")?;
        let root = dir.path().join("store");
        let clock = dir.path().join("txgs");
        let mut limits = policy();
        limits.max_resident_bytes = Some(4096);
        limits.target_resident_bytes = Some(4096);
        let store = simulated_store(&root, &clock, limits)?;
        let payload = b"verified destination content";
        let blob = BlobRef {
            id: ContentId::of(payload),
            size: payload.len() as u64,
        };
        let mut transfer = Transfer::new(
            &store,
            store.reserve_blobs(&BTreeMap::from([(blob.id, blob.size)]))?,
        )?;
        transfer.start(blob, 1)?;
        let mut stage =
            store.prepare_physical_reserved(blob, BlobEncoding::Raw, transfer.budget())?;
        stage.read_from(payload.as_slice())?;
        transfer.attach(&store, stage.finish()?)?;

        interrupt_clock(&clock)?;
        assert!(
            transfer
                .admit(&store)
                .unwrap_err()
                .is::<NativeServiceBusy>()
        );
        assert!(transfer.complete());
        assert_eq!(store.stats()?.blobs, 0);
        let provisional = store.space_status()?.staged_bytes;
        assert_eq!(provisional, Some(8192));
        restore_clock(&clock, "txg birth state\n101 1 C\n102 2 O\n")?;
        // A pre-interruption observation cannot settle these writes.
        assert!(
            transfer
                .admit(&store)
                .unwrap_err()
                .is::<NativeServiceBusy>()
        );
        assert_eq!(store.space_status()?.staged_bytes, provisional);
        interrupt_clock(&clock)?;
        assert!(
            transfer
                .admit(&store)
                .unwrap_err()
                .is::<NativeServiceBusy>()
        );
        assert_eq!(store.space_status()?.staged_bytes, provisional);
        // Keep the already assigned target across another interrupted read.
        restore_clock(&clock, "txg birth state\n103 1 C\n104 2 O\n")?;
        transfer.admit(&store)?;
        let manifest = real_zfs_group_manifest(&[payload.as_slice()])?;
        let lease = transfer
            .publish_async(&store, crate::VerifiedOwnerManifest::new(manifest)?)
            .await?;
        let mut decoded = Vec::new();
        std::io::Read::read_to_end(&mut lease.open_blob(blob.id)?, &mut decoded)?;
        assert_eq!(decoded, payload);
        assert_eq!(
            store.stats()?.allocated_bytes,
            measure(&store.inner.generated_blob_path(blob.id))?
        );
        assert_eq!(store.space_status()?.staged_bytes, Some(0));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn persistent_clock_failure_keeps_resident_charges_and_recovers() -> Result<()> {
        let dir = tempfile::tempdir_in("/dev/shm")?;
        let clock = dir.path().join("txgs");
        let mut store = simulated_store(&dir.path().join("store"), &clock, policy())?;
        std::sync::Arc::get_mut(&mut store.inner)
            .context("unique store")?
            .allocation_policy
            .clock_timeout = Duration::from_millis(50);
        let (action, id) = publish_payload(&store, b"resident across clock failure")?;
        let initial = store.stats()?.allocated_bytes;
        let actual = measure(&store.inner.generated_blob_path(id))?;
        assert!(initial > actual);

        interrupt_clock(&clock)?;
        store.reconcile_allocations(8)?;
        assert_eq!(store.stats()?.allocated_bytes, initial);
        std::thread::sleep(Duration::from_millis(50));
        let error = store.reconcile_allocations(8).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(rustix::io::Errno::IO.raw_os_error())
        );
        assert_eq!(store.stats()?.allocated_bytes, initial);
        assert!(store.lookup(action)?.is_some());
        restore_clock(&clock, "txg birth state\n101 1 C\n102 2 O\n")?;
        store.reconcile_allocations(8)?;
        assert_eq!(store.stats()?.allocated_bytes, initial);
        fs::write(&clock, "txg birth state\n103 1 C\n104 2 O\n")?;
        store.reconcile_allocations(8)?;
        assert_eq!(store.stats()?.allocated_bytes, actual);
        // A successful fresh observation clears the previous outage.
        let _second = publish_payload(&store, b"new publication after recovery")?;
        interrupt_clock(&clock)?;
        store.reconcile_allocations(8)?;
        assert!(store.stats()?.allocated_bytes > actual);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_clock_recovers_standalone_physical_publication() -> Result<()> {
        use crate::{
            ActionFingerprint, ActionMode, Artifact, BlobDestinationError, BlobRef, ResultManifest,
        };
        let dir = tempfile::tempdir_in("/dev/shm")?;
        let clock = dir.path().join("txgs");
        let mut limits = policy();
        limits.max_resident_bytes = Some(4096);
        limits.target_resident_bytes = Some(4096);
        let mut store = simulated_store(&dir.path().join("store"), &clock, limits)?;
        let allocation_policy = &mut std::sync::Arc::get_mut(&mut store.inner)
            .context("unique store")?
            .allocation_policy;
        allocation_policy.clock_timeout = Duration::from_millis(100);
        let payload = b"standalone verified physical content";
        let blob = BlobRef {
            id: ContentId::of(payload),
            size: payload.len() as u64,
        };
        interrupt_clock(&clock)?;
        let Err(error) = store.stage_expected_physical(blob, BlobEncoding::Raw, payload.as_slice())
        else {
            anyhow::bail!("persistent clock failure admitted unconfirmed physical allocation");
        };
        assert!(error.is::<BlobDestinationError>(), "{error:#}");
        assert_eq!(
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(rustix::io::Errno::IO.raw_os_error())
        );
        assert_eq!(store.stats()?.blobs, 0);
        assert_eq!(store.space_status()?.staged_bytes, Some(0));
        assert_eq!(store.space_status()?.reserved_bytes, Some(0));

        // Retry on a new upload, then interrupt the first TXG observation.
        // The helper uses the internal outage marker only to synchronize
        // the fixture with the actual physical stager's blocking read.
        let allocation_policy = &mut std::sync::Arc::get_mut(&mut store.inner)
            .context("unique store after failed stage")?
            .allocation_policy;
        allocation_policy.clock_timeout = Duration::from_secs(10);
        restore_clock(&clock, "txg birth state\n99 1 C\n100 2 O\n")?;
        allocation_policy.wait_for_snapshot(Instant::now() + Duration::from_secs(10))?;
        interrupt_clock(&clock)?;
        let stage = std::thread::scope(|scope| -> Result<_> {
            let worker = scope.spawn(|| {
                store.stage_expected_physical(blob, BlobEncoding::Raw, payload.as_slice())
            });
            let deadline = Instant::now() + Duration::from_secs(10);
            while store
                .inner
                .allocation_policy
                .clock_outage
                .lock()
                .map_err(|_| anyhow::anyhow!("clock fixture lock poisoned"))?
                .is_none()
            {
                ensure!(
                    !worker.is_finished() && Instant::now() < deadline,
                    "physical stager did not wait for interrupted clock"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            // Publish advancing synthetic TXG observations atomically; the
            // sealed stage cannot settle until a post-fault target commits.
            let mut committed = 101;
            while !worker.is_finished() {
                restore_clock(
                    &clock,
                    &format!("txg birth state\n{committed} 1 C\n{} 2 O\n", committed + 1),
                )?;
                committed += 1;
                ensure!(
                    Instant::now() < deadline,
                    "physical stager failed to settle"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("physical stager panicked"))?
        })?;
        let actual = measure(&stage.path)?;
        assert_eq!(stage.allocated_bytes(), actual);
        assert_eq!(store.stats()?.blobs, 0);
        let fingerprint = ActionFingerprint {
            schema: "standalone-clock-recovery-test".into(),
            components: BTreeMap::from([("content".into(), blob.id)]),
        };
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        };
        let published = store.publish(&fingerprint, &manifest, vec![stage], ActionMode::Reuse)?;
        assert!(store.lookup(published.action)?.is_some());
        assert_eq!(store.stats()?.allocated_bytes, actual);
        assert_eq!(store.space_status()?.reserved_bytes, Some(0));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn oversized_provisional_transfer_retries_without_reupload_or_eviction() -> Result<()> {
        use crate::{BlobEncoding, BlobRef, NativeServiceBusy, transfer::Transfer};
        let dir = tempfile::tempdir_in("/dev/shm")?;
        let root = dir.path().join("store");
        let clock = dir.path().join("txgs");
        let mut limits = policy();
        limits.max_resident_bytes = Some(8192);
        limits.target_resident_bytes = Some(8192);
        let store = simulated_store(&root, &clock, limits)?;
        let payloads = [b"a".as_slice(), b"b".as_slice()];
        let candidates = payloads
            .iter()
            .map(|bytes| (ContentId::of(bytes), bytes.len() as u64))
            .collect();
        let mut transfer = Transfer::new(&store, store.reserve_blobs(&candidates)?)?;
        for bytes in payloads {
            let blob = BlobRef {
                id: ContentId::of(bytes),
                size: bytes.len() as u64,
            };
            transfer.start(blob, 2)?;
            let mut stage =
                store.prepare_physical_reserved(blob, BlobEncoding::Raw, transfer.budget())?;
            stage.read_from(bytes)?;
            transfer.attach(&store, stage.finish()?)?;
        }
        let status = store.space_status()?;
        assert_eq!(status.forecast_bytes, Some(0));
        assert_eq!(status.staged_bytes, Some(16384));
        assert!(
            transfer
                .admit(&store)
                .unwrap_err()
                .is::<NativeServiceBusy>()
        );
        assert_eq!(store.space_status()?.reserved_bytes, Some(0));
        assert!(transfer.complete());
        fs::write(&clock, "txg birth state\n101 1 C\n102 2 O\n")?;
        transfer.admit(&store)?;
        let status = store.space_status()?;
        assert_eq!(status.staged_bytes, Some(8192));
        assert_eq!(status.reserved_bytes, Some(8192));
        drop(transfer);
        assert_eq!(store.space_status()?.staged_bytes, Some(0));
        assert_eq!(store.space_status()?.reserved_bytes, Some(0));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn provisional_resident_excess_does_not_evict_until_confirmed() -> Result<()> {
        let dir = tempfile::tempdir_in("/dev/shm")?;
        let root = dir.path().join("store");
        let clock = dir.path().join("txgs");
        let mut limits = policy();
        limits.max_resident_bytes = Some(16384);
        limits.target_resident_bytes = Some(4096);
        let store = simulated_store(&root, &clock, limits)?;
        let (first, _) = publish_payload(&store, b"first")?;
        let before = store.maintain_space()?.context("maintenance report")?;
        assert_eq!(before.resident_bytes, 8192);
        assert_eq!(before.evicted_roots, 0);
        assert!(!before.target_satisfied);
        assert!(store.lookup(first)?.is_some());
        fs::write(&clock, "txg birth state\n101 1 C\n102 2 O\n")?;
        let after = store.maintain_space()?.context("maintenance report")?;
        assert_eq!(after.resident_bytes, 4096);
        assert_eq!(after.evicted_roots, 0);
        assert!(after.target_satisfied);
        let (_, _) = publish_payload(&store, b"second")?;
        assert_eq!(
            store
                .maintain_space()?
                .context("maintenance report")?
                .evicted_roots,
            0
        );
        fs::write(&clock, "txg birth state\n103 1 C\n104 2 O\n")?;
        let settled = store.maintain_space()?.context("maintenance report")?;
        assert_eq!(settled.evicted_roots, 1);
        assert_eq!(settled.resident_bytes, 4096);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unpublished_provisional_reservation_does_not_evict_resident_content() -> Result<()> {
        let dir = tempfile::tempdir_in("/dev/shm")?;
        let root = dir.path().join("store");
        let clock = dir.path().join("txgs");
        let mut limits = policy();
        limits.max_resident_bytes = Some(16384);
        limits.target_resident_bytes = Some(4096);
        let store = simulated_store(&root, &clock, limits)?;
        let (first, _) = publish_payload(&store, b"existing")?;
        store.maintain_space()?;
        fs::write(&clock, "txg birth state\n101 1 C\n102 2 O\n")?;
        store.maintain_space()?;
        let stage = store.stage(b"unpublished".as_slice())?;
        assert_eq!(store.space_status()?.reserved_bytes, Some(8192));
        let report = store.maintain_space()?.context("maintenance report")?;
        assert_eq!(report.evicted_roots, 0);
        assert!(store.lookup(first)?.is_some());
        drop(stage);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires actual writable Linux ZFS and natural transaction group completion"]
    fn real_zfs_standalone_pressure_settles_before_rejection() -> Result<()> {
        let current = std::env::current_dir()?;
        if !super::super::is_native_zfs(&current)? {
            eprintln!("Skipping actual ZFS qualification: working directory is not ZFS");
            return Ok(());
        }
        let dir = tempfile::tempdir_in(current)?;
        let root = dir.path().join("store");
        let mut limits = policy();
        limits.max_resident_bytes = Some(65536);
        limits.target_resident_bytes = Some(65536);
        let store = super::super::NativeStore::open_managed(1, &root, &root, limits)?;
        let started = std::time::Instant::now();
        let (action, id) = publish_payload(&store, b"small enough after settlement")?;
        let measured = measure(&store.inner.generated_blob_path(id))?;
        assert_eq!(store.stats()?.allocated_bytes, measured);
        assert!(store.lookup(action)?.is_some());
        assert!(!store.inner.has_unsettled([id])?);
        println!(
            "ZFS pressure settlement: confirmed={measured} elapsed={:?}",
            started.elapsed()
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires actual writable Linux ZFS and natural transaction group completion"]
    fn real_zfs_deferred_allocation_and_restart() -> Result<()> {
        use super::super::NativeStore;
        use std::time::{Duration, Instant};
        let current = std::env::current_dir()?;
        if !super::super::is_native_zfs(&current)? {
            eprintln!("Skipping actual ZFS qualification: working directory is not ZFS");
            return Ok(());
        }
        let dir = tempfile::tempdir_in(current)?;
        let root = dir.path().join("store");
        let store = NativeStore::open_managed(1, &root, &root, policy())?;
        let mut payload = vec![0; 1_048_600];
        blake3::Hasher::new().finalize_xof().fill(&mut payload);
        let (_action, id) = publish_payload(&store, &payload)?;
        let initial = store.stats()?.allocated_bytes;
        let immediate = measure(&store.inner.generated_blob_path(id))?;
        assert!(initial >= immediate && initial >= payload.len() as u64);
        let started = Instant::now();
        loop {
            store.reconcile_allocations(8)?;
            if store
                .inner
                .deferred_allocations
                .lock()
                .map_err(|_| anyhow::anyhow!("deferred lock poisoned"))?
                .is_empty()
            {
                break;
            }
            ensure!(
                started.elapsed() < Duration::from_secs(30),
                "natural ZFS completion missing"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let actual = measure(&store.inner.generated_blob_path(id))?;
        assert_eq!(store.stats()?.allocated_bytes, actual);
        assert!(actual >= payload.len() as u64);
        println!(
            "ZFS allocation: immediate={immediate} provisional={initial} settled={actual} elapsed={:?}",
            started.elapsed()
        );
        // Also restart before the second blob's natural completion. Recovery
        // performs one barrier before reconciling the allocation ledger.
        payload.push(1);
        let (_, second) = publish_payload(&store, &payload)?;
        drop(store);
        let recovered = NativeStore::open_managed(1, &root, &root, policy())?;
        let total = measure(&recovered.inner.generated_blob_path(id))?
            + measure(&recovered.inner.generated_blob_path(second))?;
        assert_eq!(recovered.stats()?.allocated_bytes, total);
        println!("ZFS recovered settled allocation: {total}");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn real_zfs_group_quota(directory: &Path, payloads: &[&[u8]]) -> Result<u64> {
        // Calibrate a small quota against the actual settled allocation on
        // this dataset, not an assumed recordsize or compression setting.
        let probe = super::super::NativeStore::open(&directory.join("probe"))?;
        let probes = payloads
            .iter()
            .map(|bytes| probe.stage(*bytes))
            .collect::<Result<Vec<_>>>()?;
        let provisional = probes
            .iter()
            .map(crate::StagedBlob::allocated_bytes)
            .sum::<u64>();
        probe.inner.allocation_policy.wait_for_completion()?;
        let settled = probes.iter().try_fold(0_u64, |sum, stage| {
            Ok::<_, anyhow::Error>(sum + measure(&stage.path)?)
        })?;
        ensure!(
            settled > 0 && provisional > settled,
            "fixture requires provisional excess: {provisional} versus {settled}"
        );
        let quota = settled + (provisional - settled) / 2;
        println!(
            "ZFS group calibration: provisional={provisional} settled={settled} quota={quota}"
        );
        Ok(quota)
    }

    #[cfg(target_os = "linux")]
    fn real_zfs_group_manifest(payloads: &[&[u8]]) -> Result<crate::TreeManifest> {
        use crate::{BlobRef, TreeEntry, TreeManifest, TreeMetadata, TreePath};
        let entries = payloads
            .iter()
            .enumerate()
            .map(|(index, bytes)| {
                Ok((
                    TreePath::new(format!("input-{index}").into_bytes())?,
                    TreeEntry::File {
                        blob: BlobRef {
                            id: ContentId::of(bytes),
                            size: bytes.len() as u64,
                        },
                        metadata: TreeMetadata::compiler_file(0o644),
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        Ok(TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries,
        })
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires actual writable Linux ZFS and natural transaction group completion"]
    async fn real_zfs_group_pressure_retries_without_reupload() -> Result<()> {
        use crate::{BlobRef, NativeServiceBusy, NativeStore, transfer::Transfer};
        use std::{
            io::Read as _,
            time::{Duration, Instant},
        };
        let current = std::env::current_dir()?;
        if !super::super::is_native_zfs(&current)? {
            eprintln!("Skipping actual ZFS qualification: working directory is not ZFS");
            return Ok(());
        }
        let directory = tempfile::tempdir_in(current)?;
        let payloads = [
            b"first verified input".as_slice(),
            b"second verified input".as_slice(),
        ];
        let quota = real_zfs_group_quota(directory.path(), &payloads)?;
        let root = directory.path().join("store");
        let mut limits = policy();
        limits.max_resident_bytes = Some(quota);
        limits.target_resident_bytes = Some(quota);
        let store = NativeStore::open_managed(1, &root, &root, limits)?;
        let manifest = real_zfs_group_manifest(&payloads)?;
        let mut transfer = Transfer::new(&store, store.reserve_blobs(&manifest.blobs()?)?)?;
        for bytes in payloads {
            let blob = BlobRef {
                id: ContentId::of(bytes),
                size: bytes.len() as u64,
            };
            transfer.start(blob, 2)?;
            let mut stage =
                store.prepare_physical_reserved(blob, BlobEncoding::Raw, transfer.budget())?;
            stage.read_from(bytes)?;
            transfer.attach(&store, stage.finish()?)?;
        }
        ensure!(
            transfer.complete(),
            "fixture did not retain the complete upload"
        );
        let before = store.space_status()?;
        assert!(before.staged_bytes.context("missing staged charge")? > quota);
        let started = Instant::now();
        assert!(
            transfer
                .admit(&store)
                .unwrap_err()
                .is::<NativeServiceBusy>()
        );
        assert_eq!(store.space_status()?.reserved_bytes, Some(0));
        assert_eq!(store.stats()?.blobs, 0);
        loop {
            match transfer.admit(&store) {
                Ok(()) => break,
                Err(error) if error.is::<NativeServiceBusy>() => {
                    ensure!(
                        started.elapsed() < Duration::from_secs(30),
                        "natural ZFS group settlement missing"
                    );
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => return Err(error),
            }
        }
        assert_eq!(transfer.missing(), [] as [BlobRef; 0]);
        let lease = transfer
            .publish_async(&store, crate::VerifiedOwnerManifest::new(manifest)?)
            .await?;
        let mut measured = 0;
        for bytes in payloads {
            let id = ContentId::of(bytes);
            let mut decoded = Vec::new();
            lease.open_blob(id)?.read_to_end(&mut decoded)?;
            assert_eq!(decoded, bytes);
            measured += measure(&store.inner.generated_blob_path(id))?;
        }
        assert_eq!(store.stats()?.allocated_bytes, measured);
        assert_eq!(store.space_status()?.reserved_bytes, Some(0));
        assert_eq!(store.space_status()?.staged_bytes, Some(0));
        println!(
            "ZFS group settlement: quota={quota} actual={measured} elapsed={:?}",
            started.elapsed()
        );
        Ok(())
    }

    #[test]
    fn forecast_rounds_each_inode_and_checks_overflow() -> Result<()> {
        for quantum in [512, 4096, 131_072] {
            let forecast = Forecast { quantum };
            for encoding in [BlobEncoding::Raw, BlobEncoding::ZstdChunks] {
                assert_eq!(forecast.file(0, encoding)?, quantum);
                for size in [1, quantum - 1, quantum, quantum + 1, 262_144, 262_145] {
                    let bytes = crate::blob_codec::physical_bound(size, encoding)?;
                    let charge = forecast.file(size, encoding)?;
                    assert!(charge >= bytes);
                    assert!(charge - bytes < quantum);
                    assert_eq!(charge % quantum, 0);
                }
            }
            assert!(forecast.file(u64::MAX, BlobEncoding::Raw).is_err());
        }
        Ok(())
    }
}
