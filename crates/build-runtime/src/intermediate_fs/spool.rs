//! Bounded build-local verified content spools. The cache owns one reference
//! per admitted blob; each data handle and in-flight retrieval pins that slot.
//! Eviction is permitted only when the cache is its sole owner.
use super::{BlobRef, ContentId, File, Path, PathBuf, Result, Write, lock, rfs};
use anyhow::{Context, ensure};
use std::{
    collections::BTreeMap,
    os::unix::fs::MetadataExt,
    sync::{Arc, Mutex, OnceLock},
};

#[derive(Clone, Copy)]
pub(super) struct Limits {
    max_bytes: u64,
    max_files: usize,
    min_available: u64,
}

impl Limits {
    pub(super) fn for_scratch(scratch: &Path) -> Result<Self> {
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

    #[cfg(test)]
    pub(super) const fn testing(max_bytes: u64, max_files: usize) -> Self {
        Self {
            max_bytes,
            max_files,
            min_available: 0,
        }
    }
}

type Key = (ContentId, u64);

pub(super) struct Spool {
    pub(super) blob: BlobRef,
    file: OnceLock<File>,
    fetch: Mutex<()>,
}
impl Spool {
    pub(super) fn reader(&self) -> Result<&File> {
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

    fn evict_one(&mut self) -> bool {
        // The global state lock excludes new acquisitions. A reference count
        // of one therefore proves there is no data handle, reader or fetcher.
        let victim = self
            .order
            .values()
            .find(|key| {
                self.entries
                    .get(key)
                    .is_some_and(|entry| Arc::strong_count(&entry.slot) == 1)
            })
            .copied();
        victim.is_some_and(|key| {
            self.remove(key);
            true
        })
    }
}

pub(super) struct Cache {
    scratch: PathBuf,
    limits: Limits,
    fragment: u64,
    state: Mutex<State>,
}

impl Cache {
    pub(super) fn new(scratch: &Path, limits: Limits) -> Result<Self> {
        let fragment = rfs::statvfs(scratch)?.f_frsize;
        ensure!(fragment > 0, "invalid spool filesystem fragment size");
        ensure!(
            limits.max_files > 0 && limits.max_bytes >= fragment,
            "insufficient spool resources"
        );
        Ok(Self {
            scratch: scratch.to_owned(),
            limits,
            fragment,
            state: Mutex::default(),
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
    pub(super) fn ready(&self, blob: BlobRef) -> Result<Option<Arc<Spool>>> {
        let mut state = lock(&self.state)?;
        Ok(state
            .touch((blob.id, blob.size))?
            .filter(|slot| slot.file.get().is_some()))
    }

    fn reserve(&self, blob: BlobRef) -> Result<Arc<Spool>> {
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
            let stat = rfs::statvfs(&self.scratch)?;
            let available = stat
                .f_bavail
                .checked_mul(stat.f_frsize)
                .context("scratch size overflow")?;
            let space = charge <= self.limits.max_bytes.saturating_sub(state.bytes)
                && charge
                    <= available
                        .saturating_sub(self.limits.min_available)
                        .saturating_sub(state.pending_bytes)
                && (stat.f_files == 0 || stat.f_favail > state.pending_files as u64);
            let descriptor = state.entries.len() < self.limits.max_files;
            if space && descriptor {
                break;
            }
            if !state.evict_one() {
                return Err(if descriptor {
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
            fetch: Mutex::new(()),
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
        while extra > self.limits.max_bytes.saturating_sub(state.bytes) {
            if !state.evict_one() {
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

    pub(super) fn open(
        &self,
        blob: BlobRef,
        fetch: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<Arc<Spool>> {
        let slot = self.reserve(blob)?;
        let guard = lock(&slot.fetch)?;
        if slot.file.get().is_none() {
            let result = (|| {
                let mut file = tempfile::tempfile_in(&self.scratch)?;
                let mut verifier = crate::blob_digest::DigestWriter::new(&mut file, blob.size);
                fetch(&mut verifier)?;
                blob.verify(verifier.finish()?)?;
                self.complete(&slot, file)
            })();
            if let Err(error) = result {
                let mut state = lock(&self.state)?;
                // Other waiters retain the same reservation and may retry.
                // Otherwise discard the failed key and all of its charges.
                if Arc::strong_count(&slot) == 2 {
                    state.remove((blob.id, blob.size));
                }
                drop(state);
                return Err(error);
            }
        }
        drop(guard);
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

    fn open(cache: &Cache, bytes: &[u8]) -> Result<Arc<Spool>> {
        cache.open(blob(bytes), |writer| Ok(writer.write_all(bytes)?))
    }

    #[test]
    fn idle_spools_are_evicted_but_pinned_slots_are_not() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let cache = Cache::new(scratch.path(), Limits::testing(1 << 24, 2))?;
        let a = open(&cache, b"one")?;
        let b = open(&cache, b"two")?;
        let alias = cache.open(blob(b"one"), |_| anyhow::bail!("unexpected second fetch"))?;
        let mut data = [0; 3];
        alias.reader()?.read_exact_at(&mut data, 0)?;
        assert_eq!(&data, b"one");
        assert!(open(&cache, b"three").is_err());
        drop(b);
        let c = open(&cache, b"three")?;
        assert!(open(&cache, b"two").is_err());
        let mut data = [0; 3];
        a.reader()?.read_exact_at(&mut data, 0)?;
        assert_eq!(&data, b"one");
        drop((a, alias, c));
        let b = open(&cache, b"two")?;
        let mut bytes = [0; 3];
        b.reader()?.read_exact_at(&mut bytes, 0)?;
        assert_eq!(&bytes, b"two");
        let d = open(&cache, b"four")?;
        assert!(
            cache
                .open(blob(b"five"), |_| panic!(
                    "provider must not run with full pinned cache"
                ))
                .is_err()
        );
        drop((b, d));
        Ok(())
    }

    #[test]
    fn oversize_and_failed_fetches_do_not_consume_cache_slots() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let fragment = rfs::statvfs(scratch.path())?.f_frsize;
        let cache = Cache::new(scratch.path(), Limits::testing(fragment * 2, 1))?;
        let too_large = BlobRef {
            id: ContentId::of(b"oversized"),
            size: fragment + 1,
        };
        assert!(
            cache
                .open(too_large, |_| panic!(
                    "oversized blob must not reach provider"
                ))
                .is_err()
        );
        for index in 0..128u32 {
            let bytes = index.to_le_bytes();
            let error = cache
                .open(blob(&bytes), |writer| {
                    writer.write_all(&bytes[..1])?;
                    anyhow::bail!("injected incomplete fetch")
                })
                .err()
                .context("incomplete fetch was accepted")?;
            assert!(
                error.to_string().contains("injected incomplete fetch"),
                "previous failure exhausted the cache: {error:#}"
            );
            // Retry the same identity: a partial response must not be cached,
            // and the entire reservation must be available again.
            let verified = open(&cache, &bytes)?;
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

    #[test]
    fn concurrent_aliases_share_one_fetch_and_reservation() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let cache = Cache::new(scratch.path(), Limits::testing(1 << 24, 1))?;
        let fetches = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| -> Result<()> {
            let jobs = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        cache.open(blob(b"shared"), |writer| {
                            fetches.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            writer.write_all(b"shared")?;
                            Ok(())
                        })
                    })
                })
                .collect::<Vec<_>>();
            let pins = jobs
                .into_iter()
                .map(|job| {
                    job.join()
                        .map_err(|_| anyhow::anyhow!("spool test reader panicked"))?
                })
                .collect::<Result<Vec<_>>>()?;
            for pin in &pins {
                let mut bytes = [0; 6];
                pin.reader()?.read_exact_at(&mut bytes, 0)?;
                assert_eq!(&bytes, b"shared");
            }
            assert!(open(&cache, b"unrelated").is_err());
            Ok(())
        })?;
        assert_eq!(fetches.load(std::sync::atomic::Ordering::Relaxed), 1);
        Ok(())
    }

    #[test]
    fn many_unique_reads_stay_inside_descriptor_budget() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let cache = Cache::new(scratch.path(), Limits::for_scratch(scratch.path())?)?;
        for index in 0..384u32 {
            let bytes = index.to_le_bytes();
            let pin = open(&cache, &bytes)?;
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
                .open(blob(&bytes), |writer| {
                    writer.write_all(&bytes[..1])?;
                    anyhow::bail!("incomplete response")
                })
                .err()
                .context("partial response accepted")?;
            assert!(error.to_string().contains("incomplete response"));
        }
        let verified = open(&cache, b"recovered")?;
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
            "intermediate_fs::spool::tests::many_unique_reads_stay_inside_descriptor_budget",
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
