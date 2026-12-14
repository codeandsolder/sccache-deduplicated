//! Bounded shared verified decoded content spools. The cache owns one reference
//! per admitted blob; each data handle and in-flight retrieval pins that slot.
//! Eviction is permitted only when the cache is its sole owner.
use crate::{BlobRef, ContentId};
use anyhow::{Context, Result, ensure};
use rustix::fs as rfs;
use std::{
    collections::BTreeMap,
    os::unix::fs::MetadataExt,
    sync::{Arc, Mutex, OnceLock, Weak},
};
use std::{
    fs::File,
    io::Write,
    os::unix::{fs::PermissionsExt as _, io::AsRawFd as _},
    path::{Path, PathBuf},
    sync::MutexGuard,
};

#[derive(Clone, Copy)]
pub struct Limits {
    max_bytes: u64,
    max_files: usize,
    min_available: u64,
}

impl Limits {
    pub fn for_scratch(scratch: &Path) -> Result<Self> {
        use rustix::process::{Resource, getrlimit};
        let stat = rfs::statvfs(scratch)?;
        let available = stat
            .f_bavail
            .checked_mul(stat.f_frsize)
            .context("scratch size overflow")?;
        let soft = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
        Ok(Self {
            // Reserve room for the mutable build namespace and concurrent
            // output generation. A fresh mount has a fresh resource budget.
            max_bytes: available / 2,
            max_files: usize::try_from((soft / 4).min(4096))?,
            min_available: (available / 16).min(256 << 20),
        })
    }

    // Decoded execution files are transient scratch, not a second durable
    // CAS. Bound the scratch cache by the same configured resident ceiling
    // (when present) and the existing filesystem/descriptor limits.
    pub fn for_store(scratch: &Path, policy: Option<crate::SpacePolicy>) -> Result<Self> {
        let mut limits = Self::for_scratch(scratch)?;
        if let Some(policy) = policy {
            if let Some(ceiling) = policy.max_resident_bytes {
                limits.max_bytes = limits.max_bytes.min(ceiling);
            }
            limits.min_available = limits.min_available.max(policy.target_available_bytes);
        }
        Ok(limits)
    }

    #[cfg(test)]
    pub const fn testing(max_bytes: u64, max_files: usize) -> Self {
        Self {
            max_bytes,
            max_files,
            min_available: 0,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    mutex
        .lock()
        .map_err(|_| anyhow::anyhow!("decoded content cache lock poisoned"))
}

#[derive(Clone)]
pub struct ContentLane(Arc<tokio::sync::Semaphore>);

impl ContentLane {
    pub fn new(width: usize) -> Self {
        Self(Arc::new(tokio::sync::Semaphore::new(width)))
    }

    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = Arc::clone(&self.0).acquire_owned().await?;
        tokio::task::spawn_blocking(move || {
            let result = work();
            drop(permit);
            result
        })
        .await?
    }
}

type Key = (ContentId, u64);
type FetchFlight = tokio::sync::Mutex<()>;

pub struct Spool {
    pub blob: BlobRef,
    file: OnceLock<File>,
}
impl Spool {
    pub fn reader(&self) -> Result<&File> {
        self.file.get().context("uninitialized intermediate spool")
    }
}

struct Entry {
    slot: Arc<Spool>,
    charge: u64,
    access: u64,
    pending: bool,
}

#[derive(Default)]
struct State {
    entries: BTreeMap<Key, Entry>,
    order: BTreeMap<u64, Key>,
    sequence: u64,
    bytes: u64,
    pending_bytes: u64,
    pending_files: usize,
}

impl State {
    fn touch(&mut self, key: Key) -> Result<Option<Arc<Spool>>> {
        let Some(entry) = self.entries.get_mut(&key) else {
            return Ok(None);
        };
        let next = self
            .sequence
            .checked_add(1)
            .context("spool access sequence overflow")?;
        self.order.remove(&entry.access);
        entry.access = next;
        self.sequence = next;
        self.order.insert(next, key);
        Ok(Some(Arc::clone(&entry.slot)))
    }

    fn remove(&mut self, key: Key) {
        if let Some(entry) = self.entries.remove(&key) {
            self.order.remove(&entry.access);
            self.bytes -= entry.charge;
            if entry.pending {
                self.pending_bytes -= entry.charge;
                self.pending_files -= 1;
            }
        }
    }

    /// Reclaim oldest idle slots in one ordered pass. Charges are estimates
    /// of available space, so the caller re-observes filesystem availability
    /// before granting an admission that depends on physical reclamation.
    fn evict_for(&mut self, mut bytes: u64, mut files: u64) -> bool {
        let mut victims = Vec::new();
        for &key in self.order.values() {
            if bytes == 0 && files == 0 {
                break;
            }
            if let Some(entry) = self.entries.get(&key)
                && Arc::strong_count(&entry.slot) == 1
            {
                victims.push(key);
                bytes = bytes.saturating_sub(entry.charge);
                files = files.saturating_sub(1);
            }
        }
        let progress = !victims.is_empty();
        for key in victims {
            self.remove(key);
        }
        progress
    }
}

#[derive(Default)]
struct Flights {
    entries: BTreeMap<Key, Weak<FetchFlight>>,
    sweep_at: usize,
}

impl Flights {
    fn get(&mut self, key: Key) -> Arc<FetchFlight> {
        if let Some(flight) = self.entries.get(&key).and_then(Weak::upgrade) {
            return flight;
        }
        if self.entries.len() >= self.sweep_at {
            self.entries.retain(|_, flight| flight.strong_count() != 0);
            self.sweep_at = self.entries.len().saturating_mul(2).max(64);
        }
        let flight = Arc::new(FetchFlight::default());
        self.entries.insert(key, Arc::downgrade(&flight));
        flight
    }
}

pub struct Cache {
    scratch: PathBuf,
    limits: Limits,
    fragment: u64,
    state: Mutex<State>,
    flights: Mutex<Flights>,
    lane: ContentLane,
}

impl Cache {
    pub fn new(scratch: &Path, limits: Limits, lane: ContentLane) -> Result<Self> {
        let fragment = rfs::statvfs(scratch)?.f_frsize;
        ensure!(fragment > 0, "invalid spool filesystem fragment size");
        ensure!(limits.max_files > 0, "insufficient spool resources");
        Ok(Self {
            scratch: scratch.to_owned(),
            limits,
            fragment,
            state: Mutex::default(),
            flights: Mutex::default(),
            lane,
        })
    }

    fn charge(&self, bytes: u64) -> Result<u64> {
        // Charge uncompressed data rounded to allocation granularity plus
        // one fragment per inode, even for an empty file.
        bytes
            .div_ceil(self.fragment)
            .checked_add(1)
            .and_then(|blocks| blocks.checked_mul(self.fragment))
            .context("spool allocation charge overflow")
    }

    /// Pin only a completed spool. This never waits on the per-content
    /// fetch lock, allocates a new spool, or initiates a transfer.
    pub fn ready(&self, blob: BlobRef) -> Result<Option<Arc<Spool>>> {
        let mut state = lock(&self.state)?;
        Ok(state
            .touch((blob.id, blob.size))?
            .filter(|slot| slot.file.get().is_some()))
    }

    fn reserve(&self, blob: BlobRef, external: bool) -> Result<Arc<Spool>> {
        let key = (blob.id, blob.size);
        let mut state = lock(&self.state)?;
        if let Some(slot) = state.touch(key)? {
            return Ok(slot);
        }
        let charge = self.charge(blob.size)?;
        if charge > self.limits.max_bytes {
            return Err(rustix::io::Errno::NOSPC.into());
        }
        loop {
            let mut bytes =
                charge.saturating_sub(self.limits.max_bytes.saturating_sub(state.bytes));
            let descriptors =
                (state.entries.len() as u64 + 1).saturating_sub(self.limits.max_files as u64);
            let inodes = if external {
                0
            } else {
                let stat = rfs::statvfs(&self.scratch)?;
                let available = stat
                    .f_bavail
                    .checked_mul(stat.f_frsize)
                    .context("scratch size overflow")?;
                bytes = bytes.max(
                    charge.saturating_sub(
                        available
                            .saturating_sub(self.limits.min_available)
                            .saturating_sub(state.pending_bytes),
                    ),
                );
                if stat.f_files == 0 {
                    0
                } else {
                    (state.pending_files as u64 + 1).saturating_sub(stat.f_favail)
                }
            };
            let files = descriptors.max(inodes);
            if bytes == 0 && files == 0 {
                break;
            }
            if !state.evict_for(bytes, files) {
                return Err(if descriptors == 0 {
                    rustix::io::Errno::NOSPC
                } else {
                    rustix::io::Errno::MFILE
                }
                .into());
            }
        }
        let access = state
            .sequence
            .checked_add(1)
            .context("spool access sequence overflow")?;
        state.sequence = access;
        let slot = Arc::new(Spool {
            blob,
            file: OnceLock::new(),
        });
        state.bytes += charge;
        state.pending_bytes += charge;
        state.pending_files += 1;
        state.order.insert(access, key);
        state.entries.insert(
            key,
            Entry {
                slot: Arc::clone(&slot),
                charge,
                access,
                pending: true,
            },
        );
        drop(state);
        Ok(slot)
    }

    fn complete(&self, slot: &Arc<Spool>, file: File) -> Result<()> {
        let key = (slot.blob.id, slot.blob.size);
        let actual = file
            .metadata()?
            .blocks()
            .checked_mul(512)
            .and_then(|bytes| bytes.checked_add(self.fragment))
            .context("spool allocated size overflow")?;
        let mut state = lock(&self.state)?;
        let reserved = state
            .entries
            .get(&key)
            .context("missing spool reservation")?
            .charge;
        let charge = actual.max(reserved);
        let extra = charge - reserved;
        let deficit = extra.saturating_sub(self.limits.max_bytes.saturating_sub(state.bytes));
        if deficit != 0 {
            state.evict_for(deficit, 0);
            if extra > self.limits.max_bytes.saturating_sub(state.bytes) {
                return Err(rustix::io::Errno::NOSPC.into());
            }
        }
        slot.file
            .set(file)
            .map_err(|_| anyhow::anyhow!("duplicate spool completion"))?;
        let entry = state
            .entries
            .get_mut(&key)
            .context("missing spool reservation")?;
        entry.charge = charge;
        entry.pending = false;
        state.bytes += extra;
        state.pending_bytes -= reserved;
        state.pending_files -= 1;
        drop(state);
        Ok(())
    }

    fn flight(&self, blob: BlobRef) -> Result<Arc<FetchFlight>> {
        Ok(lock(&self.flights)?.get((blob.id, blob.size)))
    }

    /// Wait for the same content outside the blocking pool. Only the flight
    /// owner reserves storage and occupies a worker; unrelated blobs can
    /// make progress even with arbitrarily many aliases of a cold blob.
    #[cfg(test)]
    pub async fn open(
        self: &Arc<Self>,
        blob: BlobRef,
        fetch: impl FnOnce(&mut dyn Write) -> Result<()> + Send + 'static,
    ) -> Result<Arc<Spool>> {
        self.open_with(blob, || Ok(None), fetch).await
    }

    pub async fn open_with(
        self: &Arc<Self>,
        blob: BlobRef,
        direct: impl FnOnce() -> Result<Option<File>> + Send + 'static,
        fetch: impl FnOnce(&mut dyn Write) -> Result<()> + Send + 'static,
    ) -> Result<Arc<Spool>> {
        if let Some(pin) = self.ready(blob)? {
            return Ok(pin);
        }
        let flight = self.flight(blob)?.lock_owned().await;
        if let Some(pin) = self.ready(blob)? {
            return Ok(pin);
        }
        ensure!(
            self.charge(blob.size)? <= self.limits.max_bytes,
            rustix::io::Errno::NOSPC
        );
        let cache = Arc::clone(self);
        self.lane
            .run(move || {
                // Cancellation of the async waiter cannot release the flight
                // while its blocking retrieval is still writing or verifying.
                let result = match direct() {
                    Ok(Some(file)) => cache.adopt(blob, file),
                    Ok(None) => cache.fetch(blob, fetch),
                    Err(error) => Err(error),
                };
                drop(flight);
                result
            })
            .await
    }

    /// Synchronous local retrieval on a filesystem request thread. The same
    /// flight/reservation/cache machinery handles remote asynchronous reads.
    pub fn open_blocking(&self, blob: BlobRef, reader: &crate::BlobReader) -> Result<Arc<Spool>> {
        if let Some(pin) = self.ready(blob)? {
            return Ok(pin);
        }
        let flight = self.flight(blob)?;
        let _guard = flight.blocking_lock();
        if let Some(pin) = self.ready(blob)? {
            return Ok(pin);
        }
        self.fetch_file(blob, |file| reader.copy_verified_to(blob, file))
    }

    /// Reclaim idle decoded scratch before evicting durable CAS content.
    pub fn drop_idle(&self) -> Result<()> {
        lock(&self.state)?.evict_for(u64::MAX, u64::MAX);
        Ok(())
    }

    fn adopt(&self, blob: BlobRef, file: File) -> Result<Arc<Spool>> {
        use rustix::fs::{OFlags, fcntl_getfl};
        let metadata = file.metadata()?;
        let flags = fcntl_getfl(&file)?;
        ensure!(
            metadata.is_file()
                && metadata.len() == blob.size
                && flags & OFlags::ACCMODE == OFlags::RDONLY
                && !flags.contains(OFlags::PATH),
            "invalid verified spool descriptor"
        );
        let slot = self.reserve(blob, true)?;
        if let Err(error) = self.complete(&slot, file) {
            lock(&self.state)?.remove((blob.id, blob.size));
            return Err(error);
        }
        Ok(slot)
    }

    fn fetch(
        &self,
        blob: BlobRef,
        fetch: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<Arc<Spool>> {
        self.fetch_file(blob, |file| {
            let mut verifier = crate::blob_digest::DigestWriter::new(file, blob.size);
            fetch(&mut verifier)?;
            blob.verify(verifier.finish()?)
        })
    }

    // Only the two verified ingress paths above can publish a file.
    fn fetch_file(
        &self,
        blob: BlobRef,
        fetch_verified: impl FnOnce(&mut File) -> Result<()>,
    ) -> Result<Arc<Spool>> {
        let slot = self.reserve(blob, false)?;
        let result = (|| {
            let mut file = tempfile::tempfile_in(&self.scratch)?;
            fetch_verified(&mut file)?;
            // Keep only a read-only descriptor, including for kernel FUSE
            // passthrough. No writable handle survives publication.
            file.set_permissions(std::fs::Permissions::from_mode(0o400))?;
            let readonly = File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
            self.complete(&slot, readonly)
        })();
        if let Err(error) = result {
            // The async flight excludes other fetchers. No incomplete slot
            // can be pinned by a reader, so failure releases its reservation.
            lock(&self.state)?.remove((blob.id, blob.size));
            return Err(error);
        }
        Ok(slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    fn blob(bytes: &[u8]) -> BlobRef {
        BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        }
    }

    async fn open(cache: &Arc<Cache>, bytes: &[u8]) -> Result<Arc<Spool>> {
        let identity = blob(bytes);
        let bytes = bytes.to_vec();
        cache
            .open(identity, move |writer| Ok(writer.write_all(&bytes)?))
            .await
    }

    #[tokio::test]
    async fn verified_descriptor_is_the_backing_inode_and_outlives_sender() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let cache = Arc::new(Cache::new(
            scratch.path(),
            Limits::testing(1 << 24, 2),
            ContentLane::new(1),
        )?);
        let source = tempfile::NamedTempFile::new()?;
        std::fs::write(source.path(), b"immutable")?;
        let file = File::open(source.path())?;
        let original = file.metadata()?;
        let slot = cache
            .open_with(
                blob(b"immutable"),
                move || Ok(Some(file)),
                |_| anyhow::bail!("unexpected duplicate copy"),
            )
            .await?;
        drop(source);
        let adopted = slot.reader()?.metadata()?;
        assert_eq!(
            (adopted.dev(), adopted.ino()),
            (original.dev(), original.ino())
        );
        let mut bytes = [0; 9];
        slot.reader()?.read_exact_at(&mut bytes, 0)?;
        assert_eq!(&bytes, b"immutable");
        assert!(
            cache
                .open_with(blob(b"bad"), || Ok(Some(tempfile::tempfile()?)), |_| Ok(()))
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn idle_spools_are_evicted_but_pinned_slots_are_not() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let cache = Arc::new(Cache::new(
            scratch.path(),
            Limits::testing(1 << 24, 2),
            ContentLane::new(2),
        )?);
        let a = open(&cache, b"one").await?;
        let b = open(&cache, b"two").await?;
        let alias = cache
            .open(blob(b"one"), |_| anyhow::bail!("unexpected second fetch"))
            .await?;
        let mut data = [0; 3];
        alias.reader()?.read_exact_at(&mut data, 0)?;
        assert_eq!(&data, b"one");
        assert!(open(&cache, b"three").await.is_err());
        drop(b);
        let c = open(&cache, b"three").await?;
        assert!(open(&cache, b"two").await.is_err());
        let mut data = [0; 3];
        a.reader()?.read_exact_at(&mut data, 0)?;
        assert_eq!(&data, b"one");
        drop((a, alias, c));
        let b = open(&cache, b"two").await?;
        let mut bytes = [0; 3];
        b.reader()?.read_exact_at(&mut bytes, 0)?;
        assert_eq!(&bytes, b"two");
        let d = open(&cache, b"four").await?;
        assert!(
            cache
                .open(blob(b"five"), |_| panic!(
                    "provider must not run with full pinned cache"
                ))
                .await
                .is_err()
        );
        drop((b, d));
        Ok(())
    }

    #[tokio::test]
    async fn large_spool_reclaims_oldest_idle_slots_and_preserves_pinned_content() -> Result<()> {
        let scratch = crate::store::immediate_allocation_tempdir()?;
        let fragment = rfs::statvfs(scratch.path())?.f_frsize;
        let cache = Arc::new(Cache::new(
            scratch.path(),
            Limits::testing(fragment * 10, 5),
            ContentLane::new(2),
        )?);
        let pinned = open(&cache, b"a").await?;
        for bytes in [b"b", b"c", b"d", b"e"] {
            open(&cache, bytes).await?;
        }
        // Keep b as the most recent idle entry; a remains pinned even
        // though it is the oldest entry.
        assert!(cache.ready(blob(b"b"))?.is_some());
        let bytes = vec![0x42; usize::try_from(fragment * 3)?];
        let large = open(&cache, &bytes).await?;
        assert!(cache.ready(blob(b"c"))?.is_none());
        assert!(cache.ready(blob(b"d"))?.is_none());
        for bytes in [b"a", b"b", b"e"] {
            assert!(cache.ready(blob(bytes))?.is_some());
        }
        cache.drop_idle()?;
        assert!(cache.ready(blob(b"b"))?.is_none());
        assert!(cache.ready(blob(b"e"))?.is_none());
        let mut actual = vec![0; bytes.len()];
        large.reader()?.read_exact_at(&mut actual, 0)?;
        assert_eq!(actual, bytes);
        let mut byte = [0];
        pinned.reader()?.read_exact_at(&mut byte, 0)?;
        assert_eq!(&byte, b"a");
        drop((pinned, large));
        cache.drop_idle()?;
        assert!(cache.ready(blob(b"a"))?.is_none());
        assert!(cache.ready(blob(&bytes))?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn oversize_and_failed_fetches_do_not_consume_cache_slots() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let fragment = rfs::statvfs(scratch.path())?.f_frsize;
        let cache = Arc::new(Cache::new(
            scratch.path(),
            Limits::testing(fragment * 2, 1),
            ContentLane::new(2),
        )?);
        let too_large = BlobRef {
            id: ContentId::of(b"oversized"),
            size: fragment + 1,
        };
        assert!(
            cache
                .open(too_large, |_| panic!(
                    "oversized blob must not reach provider"
                ))
                .await
                .is_err()
        );
        for index in 0..128u32 {
            let bytes = index.to_le_bytes();
            let error = cache
                .open(blob(&bytes), move |writer| {
                    writer.write_all(&bytes[..1])?;
                    anyhow::bail!("injected incomplete fetch")
                })
                .await
                .err()
                .context("incomplete fetch was accepted")?;
            assert!(
                error.to_string().contains("injected incomplete fetch"),
                "previous failure exhausted the cache: {error:#}"
            );
            // Retry the same identity: a partial response must not be cached,
            // and the entire reservation must be available again.
            let verified = open(&cache, &bytes).await?;
            let mut actual = [0; 4];
            verified.reader()?.read_exact_at(&mut actual, 0)?;
            assert_eq!(actual, bytes);
        }
        // Pending reservations represent promised physical space/inodes, not
        // merely cached entries. They must be released even on a large disk
        // where a small leak would not immediately reject a subsequent open.
        let state = lock(&cache.state)?;
        assert_eq!(state.pending_bytes, 0);
        assert_eq!(state.pending_files, 0);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_aliases_share_one_fetch_and_reservation() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let cache = Arc::new(Cache::new(
            scratch.path(),
            Limits::testing(1 << 24, 1),
            ContentLane::new(2),
        )?);
        let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let jobs = (0..16)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let fetches = Arc::clone(&fetches);
                tokio::spawn(async move {
                    cache
                        .open(blob(b"shared"), move |writer| {
                            fetches.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            writer.write_all(b"shared")?;
                            Ok(())
                        })
                        .await
                })
            })
            .collect::<Vec<_>>();
        let mut pins = Vec::new();
        for job in jobs {
            pins.push(job.await??);
        }
        for pin in &pins {
            let mut bytes = [0; 6];
            pin.reader()?.read_exact_at(&mut bytes, 0)?;
            assert_eq!(&bytes, b"shared");
        }
        assert!(open(&cache, b"unrelated").await.is_err());
        assert_eq!(fetches.load(std::sync::atomic::Ordering::Relaxed), 1);
        Ok(())
    }

    #[test]
    fn cancelled_alias_flight_leaves_unrelated_fetch_workers_available() -> Result<()> {
        use std::{
            future::{Future, poll_fn},
            task::Poll,
            time::Duration,
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(2)
            .enable_time()
            .build()?;
        runtime.block_on(async {
            let scratch = tempfile::tempdir()?;
            let cache = Arc::new(Cache::new(
                scratch.path(),
                Limits::testing(1 << 24, 2),
                ContentLane::new(2),
            )?);
            let (started, waiting) = tokio::sync::oneshot::channel();
            let (release, gate) = std::sync::mpsc::channel();
            let owner = Arc::clone(&cache);
            let leader = tokio::spawn(async move {
                owner
                    .open(blob(b"shared"), move |writer| {
                        started
                            .send(())
                            .map_err(|()| anyhow::anyhow!("leader startup"))?;
                        gate.recv()?;
                        writer.write_all(b"shared")?;
                        Ok(())
                    })
                    .await
            });
            tokio::time::timeout(Duration::from_secs(5), waiting).await??;
            // Cancellation must not release a flight while its blocking
            // provider is still active.
            leader.abort();
            let _ = leader.await;
            let mut aliases = (0..8)
                .map(|_| {
                    Box::pin(cache.open(blob(b"shared"), |_| anyhow::bail!("duplicate transfer")))
                })
                .collect::<Vec<_>>();
            // Establish outstanding alias requests before the unrelated
            // acquisition, rather than relying on thread scheduling order.
            for alias in &mut aliases {
                poll_fn(|cx| {
                    Poll::Ready(match alias.as_mut().poll(cx) {
                        Poll::Pending => Ok(()),
                        Poll::Ready(_) => Err(anyhow::anyhow!("alias completed before source")),
                    })
                })
                .await?;
            }
            let independent =
                tokio::time::timeout(Duration::from_secs(5), open(&cache, b"independent")).await;
            // Release before propagating a timeout, including on regression.
            release.send(())?;
            let independent = independent.context("alias waiters starved unrelated fetch")??;
            let mut actual = [0; 11];
            independent.reader()?.read_exact_at(&mut actual, 0)?;
            assert_eq!(&actual, b"independent");
            for alias in aliases {
                let pin = tokio::time::timeout(Duration::from_secs(5), alias).await??;
                let mut actual = [0; 6];
                pin.reader()?.read_exact_at(&mut actual, 0)?;
                assert_eq!(&actual, b"shared");
            }
            Ok(())
        })
    }

    #[tokio::test]
    async fn many_unique_reads_stay_inside_descriptor_budget() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let cache = Arc::new(Cache::new(
            scratch.path(),
            Limits::for_scratch(scratch.path())?,
            ContentLane::new(2),
        )?);
        for index in 0..384u32 {
            let bytes = index.to_le_bytes();
            let pin = open(&cache, &bytes).await?;
            let mut actual = [0; 4];
            pin.reader()?.read_exact_at(&mut actual, 0)?;
            assert_eq!(actual, bytes);
        }
        assert!(lock(&cache.state)?.entries.len() <= cache.limits.max_files);
        // Exercise failed transfers under the same real descriptor limit as
        // successful historical reads, not just the internal slot ledger.
        for index in 384..512u32 {
            let bytes = index.to_le_bytes();
            let error = cache
                .open(blob(&bytes), move |writer| {
                    writer.write_all(&bytes[..1])?;
                    anyhow::bail!("incomplete response")
                })
                .await
                .err()
                .context("partial response accepted")?;
            assert!(error.to_string().contains("incomplete response"));
        }
        let verified = open(&cache, b"recovered").await?;
        let mut data = [0; 9];
        verified.reader()?.read_exact_at(&mut data, 0)?;
        assert_eq!(&data, b"recovered");
        Ok(())
    }

    #[test]
    fn historical_spools_do_not_exhaust_low_descriptor_limit() -> Result<()> {
        use std::os::unix::process::CommandExt as _;
        let mut command = std::process::Command::new(std::env::current_exe()?);
        command.args([
            "--exact",
            "content_spool::tests::many_unique_reads_stay_inside_descriptor_budget",
        ]);
        // SAFETY: setrlimit only changes the pre-exec child's own descriptor limit.
        unsafe {
            command.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: 64,
                    rlim_max: 64,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = command.output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }
}
