//! Kernel read leases for fresh, locally owned CAS inodes.
//!
//! The lease is the change identity: a conflicting open breaks it before
//! the kernel permits writes. No source-file leases and no maturity timer.
//! A single bounded broker owns descriptors and promptly releases breaks.
use std::{
    fs::File,
    num::NonZeroUsize,
    os::fd::AsRawFd,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
};

use crate::{BlobEncoding, BlobRef, ContentId, FileVersion};
use lru::LruCache;

type Key = (u64, ContentId);
type Inode = (i128, i128);

static BROKER: OnceLock<Option<Broker>> = OnceLock::new();
static NEXT_STORE: AtomicU64 = AtomicU64::new(1);

pub(super) struct Lease {
    file: File,
    inode: Inode,
    blob: BlobRef,
    encoding: BlobEncoding,
    held: AtomicBool,
    verified: AtomicBool,
}

impl Lease {
    pub(super) fn current(&self) -> bool {
        self.held.load(Ordering::Acquire)
            // SAFETY: F_GETLEASE takes no variadic argument; the fd is live.
            && unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETLEASE) } == libc::F_RDLCK
    }

    fn release(&self) {
        if self.held.swap(false, Ordering::AcqRel) {
            // SAFETY: F_SETLEASE takes an integer lease type and a live fd.
            unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_SETLEASE, libc::F_UNLCK) };
        }
    }

    fn matches(&self, inode: Inode, blob: BlobRef, encoding: BlobEncoding) -> bool {
        self.inode == inode && self.blob == blob && self.encoding == encoding
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.release();
    }
}

struct State {
    leases: LruCache<Key, Arc<Lease>>,
    running: bool,
}

impl State {
    fn remove(&mut self, key: &Key) {
        if let Some(lease) = self.leases.pop(key) {
            lease.release();
        }
    }

    fn release_matching(&mut self, predicate: impl Fn(&Key, &Lease) -> bool) {
        let keys = self
            .leases
            .iter()
            .filter_map(|(key, lease)| predicate(key, lease).then_some(*key))
            .collect::<Vec<_>>();
        for key in keys {
            self.remove(&key);
        }
    }
}

struct Broker {
    state: Arc<Mutex<State>>,
    tid: libc::pid_t,
}

impl Broker {
    fn start() -> Option<Self> {
        // Leave the overwhelming majority of descriptors for active I/O.
        let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile)
            .current
            .unwrap_or(u64::MAX);
        let capacity = NonZeroUsize::new(usize::try_from((limit / 8).min(4096)).ok()?)?;
        let state = Arc::new(Mutex::new(State {
            leases: LruCache::new(capacity),
            running: true,
        }));
        let worker = Arc::clone(&state);
        let (ready, receive) = mpsc::sync_channel(0);
        std::thread::Builder::new()
            .name("cas-lease-break".into())
            .spawn(move || {
                let Some(signals) = block_break_signal() else {
                    return;
                };
                // SAFETY: gettid has no arguments or preconditions.
                let tid = unsafe { libc::gettid() };
                if ready.send(tid).is_err() {
                    return;
                }
                loop {
                    let mut signal = 0;
                    // SAFETY: the initialized signal set is blocked on this
                    // thread, and signal points to writable integer storage.
                    let result = unsafe { libc::sigwait(&raw const signals, &raw mut signal) };
                    let mut state = worker
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if result != 0 {
                        state.running = false;
                        state.release_matching(|_, _| true);
                        return;
                    }
                    // Ordinary SIGIO can coalesce. Inspect every lease on a
                    // break, not only the descriptor that triggered it.
                    state.release_matching(|_, lease| !lease.current());
                }
            })
            .ok()?;
        Some(Self {
            state,
            tid: receive.recv().ok()?,
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn block_break_signal() -> Option<libc::sigset_t> {
    let mut signals = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: sigemptyset initializes the signal set; the later operations
    // use that initialized storage on the dedicated lease-break thread.
    unsafe {
        if libc::sigemptyset(signals.as_mut_ptr()) != 0
            || libc::sigaddset(signals.as_mut_ptr(), libc::SIGIO) != 0
            || libc::pthread_sigmask(libc::SIG_BLOCK, signals.as_ptr(), std::ptr::null_mut()) != 0
        {
            return None;
        }
        Some(signals.assume_init())
    }
}

fn set_read_lease(file: &File, tid: libc::pid_t) -> bool {
    // Linux UAPI f_owner_ex, F_SETOWN_EX and F_OWNER_TID are the same
    // across architectures. Target only the dedicated blocked-signal
    // thread, never the default process-wide SIGIO disposition.
    #[repr(C)]
    struct Owner {
        kind: libc::c_int,
        pid: libc::pid_t,
    }
    const F_SETOWN_EX: libc::c_int = 15;
    const F_OWNER_TID: libc::c_int = 0;
    let owner = Owner {
        kind: F_OWNER_TID,
        pid: tid,
    };
    // SAFETY: the owner pointer remains valid during fcntl, and the second
    // call takes the integer F_RDLCK on the same live read-only descriptor.
    unsafe {
        libc::fcntl(file.as_raw_fd(), F_SETOWN_EX, &raw const owner) == 0
            && libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK) == 0
    }
}

fn local_lease_filesystem(file: &File) -> bool {
    // Network and userspace filesystems may mutate behind Linux's lease
    // enforcement. Limit this optimization to locally enforced filesystems;
    // F_SETLEASE itself is the capability check on each opened inode.
    rustix::fs::fstatfs(file).is_ok_and(|stat| {
        matches!(
            stat.f_type,
            libc::EXT4_SUPER_MAGIC
                | libc::XFS_SUPER_MAGIC
                | libc::BTRFS_SUPER_MAGIC
                | libc::TMPFS_MAGIC
                | 0x2fc1_2fc1
        )
    })
}

pub(super) struct StoreLeases(u64);

impl Default for StoreLeases {
    fn default() -> Self {
        Self(NEXT_STORE.fetch_add(1, Ordering::Relaxed))
    }
}

impl StoreLeases {
    pub(super) fn hit(
        &self,
        blob: BlobRef,
        encoding: BlobEncoding,
        version: FileVersion,
    ) -> Option<Arc<Lease>> {
        let broker = BROKER.get().and_then(Option::as_ref)?;
        let mut state = broker.state();
        let key = (self.0, blob.id);
        let lease = state.leases.get(&key)?;
        if !lease.current() || !lease.matches(version.inode_identity(), blob, encoding) {
            state.remove(&key);
            return None;
        }
        lease
            .verified
            .load(Ordering::Acquire)
            .then(|| Arc::clone(lease))
    }

    // Register before any content verification. Even a pending lease must
    // be released immediately if a writer attempts to open its inode.
    pub(super) fn protect(
        &self,
        file: &File,
        blob: BlobRef,
        encoding: BlobEncoding,
        version: FileVersion,
    ) -> Option<PendingLease> {
        if !local_lease_filesystem(&file) {
            return None;
        }
        let broker = BROKER.get_or_init(Broker::start).as_ref()?;
        let mut state = broker.state();
        let key = (self.0, blob.id);
        if !state.running
            || state.leases.peek(&key).is_some_and(|lease| {
                lease.current() && lease.matches(version.inode_identity(), blob, encoding)
            })
        {
            return None;
        }
        state.remove(&key);
        use std::os::unix::fs::MetadataExt as _;
        if file.metadata().ok()?.nlink() == 0 || !set_read_lease(&file, broker.tid) {
            return None;
        }
        let lease = Arc::new(Lease {
            file,
            inode: version.inode_identity(),
            blob,
            encoding,
            held: AtomicBool::new(true),
            verified: AtomicBool::new(false),
        });
        if let Some((_, evicted)) = state.leases.push(key, Arc::clone(&lease)) {
            evicted.release();
        }
        Some(PendingLease {
            key,
            lease,
            committed: false,
        })
    }

    pub(super) fn forget(&self, id: ContentId) {
        if let Some(broker) = BROKER.get().and_then(Option::as_ref) {
            broker.state().remove(&(self.0, id));
        }
    }
}

impl Drop for StoreLeases {
    fn drop(&mut self) {
        if let Some(broker) = BROKER.get().and_then(Option::as_ref) {
            broker.state().release_matching(|key, _| key.0 == self.0);
        }
    }
}

pub(super) struct PendingLease {
    key: Key,
    lease: Arc<Lease>,
    committed: bool,
}

impl PendingLease {
    pub(super) fn commit(mut self) {
        if self.lease.current() {
            self.lease.verified.store(true, Ordering::Release);
            self.committed = true;
        }
    }
}

impl Drop for PendingLease {
    fn drop(&mut self) {
        if !self.committed
            && let Some(broker) = BROKER.get().and_then(Option::as_ref)
        {
            let mut state = broker.state();
            if state
                .leases
                .peek(&self.key)
                .is_some_and(|lease| Arc::ptr_eq(lease, &self.lease))
            {
                state.remove(&self.key);
            }
        }
    }
}
