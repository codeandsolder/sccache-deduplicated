//! Physical allocation ledger for immutable CAS inodes.
//! Content lengths remain independent, for integrity and transfer limits.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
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

/// ZFS can report only the dnode allocation while data writes are still in
/// an open transaction group, even after fsync (sync=disabled). Ordinary
/// stores retain their immediate measured allocation behavior.
pub(super) struct AllocationPolicy {
    forecast: Forecast,
    clock: Option<PathBuf>,
}

impl AllocationPolicy {
    pub fn new(path: &Path) -> Result<Self> {
        let forecast = Forecast::new(path)?;
        #[cfg(target_os = "linux")]
        let clock = if rustix::fs::statfs(path)?.f_type == 0x2fc1_2fc1 {
            let mountinfo = fs::read("/proc/self/mountinfo")?;
            let clock = zfs_clock(path, &mountinfo)?;
            TxgSnapshot::read(&clock)?;
            Some(clock)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let clock = None;
        Ok(Self { forecast, clock })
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

    pub fn snapshot(&self) -> Result<Option<TxgSnapshot>> {
        self.clock.as_deref().map(TxgSnapshot::read).transpose()
    }

    pub const fn deferred(&self) -> bool {
        self.clock.is_some()
    }

    // At restart no local writes or publications can race recovery. Wait
    // once for pre-existing dirty inodes, never once per inode or publication.
    pub fn settle_recovery(&self) -> Result<()> {
        let Some(clock) = self.clock.as_deref() else {
            return Ok(());
        };
        let target = TxgSnapshot::read(clock)?.barrier()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if TxgSnapshot::read(clock)?.committed >= target {
                return Ok(());
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "ZFS allocation recovery timed out waiting for transaction group {target}"
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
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
    committed: u64,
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
    by_id: BTreeMap<ContentId, u64>,
    batches: BTreeMap<u64, Batch>,
    sequence: u64,
}

#[derive(Default)]
struct Batch {
    target: Option<u64>,
    ids: BTreeSet<ContentId>,
}

impl Deferred {
    pub fn mark(&mut self, id: ContentId) {
        self.remove(id);
        self.by_id.insert(id, self.sequence);
        self.batches
            .entry(self.sequence)
            .or_default()
            .ids
            .insert(id);
    }

    pub fn remove(&mut self, id: ContentId) {
        if let Some(sequence) = self.by_id.remove(&id)
            && let Some(batch) = self.batches.get_mut(&sequence)
        {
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
    pub(super) fn allocation_charge(&self, metadata: &fs::Metadata) -> Result<u64> {
        self.allocation_policy.charge(metadata)
    }

    pub(super) fn mark_allocations(&self, ids: &[ContentId]) {
        if self.allocation_policy.deferred() {
            let mut deferred = self
                .deferred_allocations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for &id in ids {
                deferred.mark(id);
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
        let snapshot = self
            .inner
            .allocation_policy
            .snapshot()?
            .context("missing ZFS allocation clock")?;
        let ready = deferred.observe(snapshot, limit)?;
        if ready.is_empty() {
            return Ok(());
        }
        let write = self.inner.db.begin_write()?;
        {
            let live = write.open_table(super::BLOBS)?;
            let pending = write.open_table(super::PENDING_DELETIONS)?;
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
                    let actual = measure(&self.inner.blob_path(id))?;
                    ledger.transition(id, Some(class), Some(class), Some(actual))?;
                }
            }
        }
        write.commit()?;
        for id in ready {
            deferred.remove(id);
        }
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

    pub fn reset(&mut self) -> Result<()> {
        self.objects.retain(|_, _| false)?;
        self.totals.insert(Class::Live as u8, 0)?;
        self.totals.insert(Class::Pending as u8, 0)?;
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
            queue.mark(id);
        }
        assert!(
            queue
                .observe(
                    TxgSnapshot {
                        latest: 100,
                        committed: 99
                    },
                    3
                )?
                .is_empty()
        );
        queue.mark(ids[0]); // repaired inode; old batch may no longer measure it
        queue.remove(ids[1]); // evicted and unlinked
        let first = queue.observe(
            TxgSnapshot {
                latest: 102,
                committed: 101,
            },
            3,
        )?;
        assert_eq!(first, ids[2..5]);
        for id in first {
            queue.remove(id);
        }
        let remaining = queue.observe(
            TxgSnapshot {
                latest: 103,
                committed: 102,
            },
            32,
        )?;
        assert_eq!(remaining, ids[5..]);
        for id in remaining {
            queue.remove(id);
        }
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
        let actual = measure(&store.inner.blob_path(id))?;
        let initial = store.stats()?.allocated_bytes;
        assert!(initial > actual);
        store.reconcile_allocations(8)?;
        fs::remove_file(store.inner.blob_path(id))?;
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
            measure(&store.inner.blob_path(id))?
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
        ensure!(
            super::super::is_native_zfs(&current)?,
            "test must run on ZFS"
        );
        let dir = tempfile::tempdir_in(current)?;
        let root = dir.path().join("store");
        let store = NativeStore::open_managed(1, &root, &root, policy())?;
        let mut payload = vec![0; 1_048_600];
        blake3::Hasher::new().finalize_xof().fill(&mut payload);
        let (_action, id) = publish_payload(&store, &payload)?;
        let initial = store.stats()?.allocated_bytes;
        let immediate = measure(&store.inner.blob_path(id))?;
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
        let actual = measure(&store.inner.blob_path(id))?;
        assert_eq!(store.stats()?.allocated_bytes, actual);
        assert!(actual >= payload.len() as u64);
        println!(
            "ZFS allocation: immediate={immediate} provisional={initial} settled={actual} elapsed={:?}",
            started.elapsed()
        );
        // Also restart before the second blob's natural completion. Recovery
        // performs one barrier before rebuilding the entire allocation ledger.
        payload.push(1);
        let (_, second) = publish_payload(&store, &payload)?;
        drop(store);
        let recovered = NativeStore::open_managed(1, &root, &root, policy())?;
        let total =
            measure(&recovered.inner.blob_path(id))? + measure(&recovered.inner.blob_path(second))?;
        assert_eq!(recovered.stats()?.allocated_bytes, total);
        println!("ZFS recovered settled allocation: {total}");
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
