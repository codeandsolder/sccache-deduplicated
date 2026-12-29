//! Writable, private Cargo build-directory mount.
//!
//! The backing namespace has ordinary Unix inode semantics; immutable content is a separate lease, not
//! a sparse file that can accidentally be read as zeroes.
use crate::{BlobRef, ContentId, fuse_session::FuseSession, wire::Ticket};
use anyhow::{Context, Result, ensure};
use fuser::{Config, Errno, FileAttr, FileHandle, FileType, Generation, INodeNo, MountOption};
use rustix::fs::{self as rfs, AtFlags, Mode, OFlags};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};

mod operations;
mod registry;
use crate::content_spool::{self as spool, ContentLane, Spool};
pub use registry::{RegistryMount, RegistryPublisher};

const TTL: Duration = Duration::ZERO;
const INTERNAL: &str = "user.sccache.internal-reference";
/// The synthetic session attribute on directories of a Cargo mount.
pub const SESSION_XATTR: &str = "user.sccache.session";
/// A retained package declaration on the immutable registry archive root only.
const PACKAGE_XATTR: &str = "user.sccache.registry-package-v1";
/// Publication writes the content reference; reading returns the mount-issued attachment.
pub const REFERENCE_XATTR: &str = "user.sccache.reference";

/// Exact session and content identity, independently of inode metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IntermediateReference {
    pub session: Ticket,
    pub blob: BlobRef,
}
impl IntermediateReference {
    #[must_use = "the encoded bytes identify the retained content"]
    pub fn encode(self) -> [u8; 72] {
        let mut bytes = [0; 72];
        bytes[..32].copy_from_slice(&self.session.0);
        bytes[32..64].copy_from_slice(&self.blob.id.0);
        bytes[64..].copy_from_slice(&self.blob.size.to_le_bytes());
        bytes
    }
    /// Decode the complete, fixed-size reference; reject truncated attributes.
    /// # Errors
    /// Invalid attribute length.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == 72, "invalid intermediate reference length");
        Ok(Self {
            session: Ticket(bytes[..32].try_into()?),
            blob: BlobRef {
                id: ContentId(bytes[32..64].try_into()?),
                size: u64::from_le_bytes(bytes[64..].try_into()?),
            },
        })
    }
}

/// A particular immutable attachment, not merely its content. A truncate
/// followed by republication of the same blob must not preserve a query witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReferenceObservation {
    pub reference: IntermediateReference,
    generation: [u8; 16],
}

impl ReferenceObservation {
    pub(crate) const fn generation(self) -> [u8; 16] {
        self.generation
    }

    fn new(reference: IntermediateReference) -> Self {
        Self {
            reference,
            generation: rand::random(),
        }
    }

    fn encode(self) -> [u8; 88] {
        let mut bytes = [0; 88];
        bytes[..72].copy_from_slice(&self.reference.encode());
        bytes[72..].copy_from_slice(&self.generation);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == 88, "invalid reference observation length");
        Ok(Self {
            reference: IntermediateReference::decode(&bytes[..72])?,
            generation: bytes[72..].try_into()?,
        })
    }
}

/// The caller supplies an authenticated authorization and a verified content
/// reader. The mount owns no remote credentials.
pub trait IntermediateContent: Send + Sync + 'static {
    /// Verify that the session is authorized to access this exact content.
    /// # Errors
    /// Returns an error if the reference is not authorized.
    fn authorize(&self, reference: IntermediateReference) -> Result<()>;
    /// Return an already verified immutable read-only descriptor, if the
    /// provider can transfer ownership without copying.
    /// # Errors
    /// Returns an error if authorization or retrieval fails.
    fn open_verified(&self, _reference: IntermediateReference) -> Result<Option<File>> {
        Ok(None)
    }
    /// Retrieve content into the caller-owned staging file.
    /// # Errors
    /// Returns an error if the content cannot be retrieved.
    fn fetch(&self, reference: IntermediateReference, destination: &mut dyn Write) -> Result<()>;
}

fn fs_error(error: &anyhow::Error) -> Errno {
    log::debug!("intermediate filesystem: {error:#}");
    for cause in error.chain() {
        if let Some(error) = cause.downcast_ref::<io::Error>() {
            return Errno::from_i32(error.raw_os_error().unwrap_or(libc::EIO));
        }
        if let Some(error) = cause.downcast_ref::<rustix::io::Errno>() {
            return Errno::from_i32(error.raw_os_error());
        }
    }
    Errno::EIO
}
fn missing() -> anyhow::Error {
    io::Error::from_raw_os_error(libc::ENOENT).into()
}
fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    mutex
        .lock()
        .map_err(|_| anyhow::anyhow!("intermediate filesystem lock poisoned"))
}

struct Node {
    fd: File,
    // These describe the pinned descriptor, not mutable pathname metadata.
    path: PathBuf,
    kind: fs::FileType,
    mutation: Mutex<()>,
}
impl Node {
    fn new(fd: File, kind: fs::FileType) -> Self {
        Self {
            path: crate::source::descriptor_path(&fd),
            fd,
            kind,
            mutation: Mutex::new(()),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
    fn open(&self, flags: OFlags) -> Result<File> {
        Ok(rfs::open(self.path(), flags | OFlags::CLOEXEC, Mode::empty())?.into())
    }
    fn reference_observation(&self) -> Result<Option<ReferenceObservation>> {
        if !self.kind.is_file() {
            return Ok(None);
        }
        let mut bytes = [0; 88];
        match rfs::getxattr(self.path(), INTERNAL, &mut bytes[..]) {
            Ok(n) => Ok(Some(ReferenceObservation::decode(&bytes[..n])?)),
            Err(rustix::io::Errno::NODATA) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    fn reference(&self) -> Result<Option<IntermediateReference>> {
        Ok(self
            .reference_observation()?
            .map(|observed| observed.reference))
    }

    fn attr(&self, ino: INodeNo) -> Result<FileAttr> {
        Self::observed_attr(ino, &self.fd.metadata()?)
    }

    fn observed_attr(ino: INodeNo, metadata: &fs::Metadata) -> Result<FileAttr> {
        Ok(FileAttr {
            ino,
            size: metadata.len(),
            blocks: metadata.blocks(),
            atime: metadata.accessed()?,
            mtime: metadata.modified()?,
            ctime: unix_time(metadata.ctime(), metadata.ctime_nsec())?,
            crtime: metadata.created().unwrap_or(SystemTime::UNIX_EPOCH),
            kind: FileType::from_std(metadata.file_type()).context("unsupported inode type")?,
            perm: (metadata.mode() & 0o7777) as u16,
            nlink: u32::try_from(metadata.nlink())?,
            uid: metadata.uid(),
            gid: metadata.gid(),
            rdev: u32::try_from(metadata.rdev())?,
            flags: 0,
            blksize: u32::try_from(metadata.blksize())?,
        })
    }
}
fn unix_time(seconds: i64, nanos: i64) -> Result<SystemTime> {
    let base = if seconds < 0 {
        SystemTime::UNIX_EPOCH.checked_sub(Duration::from_secs(seconds.unsigned_abs()))
    } else {
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds.unsigned_abs()))
    };
    let nanos = u64::try_from(nanos)?;
    base.and_then(|t| t.checked_add(Duration::from_nanos(nanos)))
        .context("inode time overflow")
}
struct Entry {
    node: Arc<Node>,
    lookups: u64,
    opens: usize,
    writers: usize,
}
enum Handle {
    File {
        ino: INodeNo,
        file: Arc<File>,
        spool: Option<Arc<Spool>>,
        writable: bool,
    },
    Directory {
        ino: INodeNo,
        entries: Arc<Vec<(INodeNo, FileType, OsString)>>,
    },
}
struct Namespace {
    root_inode: u64,
    nodes: BTreeMap<INodeNo, Entry>,
    handles: BTreeMap<FileHandle, Handle>,
    next: u64,
}
impl Namespace {
    fn inode(&self, metadata: &fs::Metadata) -> Result<INodeNo> {
        Self::inode_number(self.root_inode, metadata.ino())
    }
    fn inode_number(root_inode: u64, inode: u64) -> Result<INodeNo> {
        if inode == root_inode {
            Ok(INodeNo::ROOT)
        } else {
            Ok(INodeNo(inode.checked_add(2).context("inode overflow")?))
        }
    }
    fn register(&mut self, fd: File, metadata: &fs::Metadata) -> Result<(INodeNo, Arc<Node>)> {
        let ino = self.inode(metadata)?;
        let entry = self.nodes.entry(ino).or_insert_with(|| Entry {
            node: Arc::new(Node::new(fd, metadata.file_type())),
            lookups: 0,
            opens: 0,
            writers: 0,
        });
        entry.lookups = entry
            .lookups
            .checked_add(1)
            .context("lookup count overflow")?;
        Ok((ino, Arc::clone(&entry.node)))
    }
    fn forget(&mut self, ino: INodeNo, count: u64) {
        if let Some(entry) = self.nodes.get_mut(&ino) {
            entry.lookups = entry.lookups.saturating_sub(count);
        }
        self.prune(ino);
    }
    fn prune(&mut self, ino: INodeNo) {
        if ino != INodeNo::ROOT
            && self
                .nodes
                .get(&ino)
                .is_some_and(|e| e.lookups == 0 && e.opens == 0)
        {
            self.nodes.remove(&ino);
        }
    }
    fn handle(&mut self, ino: INodeNo, handle: Handle) -> Result<FileHandle> {
        let id = FileHandle(self.next);
        let next = self.next.checked_add(1).context("handle overflow")?;
        let entry = self.nodes.get_mut(&ino).context("unknown inode")?;
        entry.opens = entry.opens.checked_add(1).context("open count overflow")?;
        if matches!(&handle, Handle::File { writable: true, .. }) {
            entry.writers += 1;
        }
        self.next = next;
        self.handles.insert(id, handle);
        Ok(id)
    }
    fn directory_handle(
        &mut self,
        ino: INodeNo,
        node: Arc<Node>,
        entries: Vec<(INodeNo, FileType, OsString)>,
    ) -> Result<FileHandle> {
        self.handle_with_node(
            ino,
            node,
            Handle::Directory {
                ino,
                entries: Arc::new(entries),
            },
        )
    }

    fn handle_with_node(
        &mut self,
        ino: INodeNo,
        node: Arc<Node>,
        handle: Handle,
    ) -> Result<FileHandle> {
        // A pinned descriptor keeps the backing inode alive even if its
        // final lookup is forgotten while opening or enumerating.
        self.nodes.entry(ino).or_insert(Entry {
            node,
            lookups: 0,
            opens: 0,
            writers: 0,
        });
        let result = self.handle(ino, handle);
        if result.is_err() {
            self.prune(ino);
        }
        result
    }
    fn release(&mut self, handle: FileHandle) {
        if let Some(handle) = self.handles.remove(&handle) {
            let (ino, writable) = match handle {
                Handle::File { ino, writable, .. } => (ino, writable),
                Handle::Directory { ino, .. } => (ino, false),
            };
            if let Some(entry) = self.nodes.get_mut(&ino) {
                entry.opens -= 1;
                entry.writers -= usize::from(writable);
            }
            self.prune(ino);
        }
    }
}
// Keep kernel dispatch, cold transfer, publication authorization, and
// local completion independent. Admission precedes the blocking queue.
const CONTENT_WORKERS: usize = 4;
const AUTHORIZATION_WORKERS: usize = 1;
const LOCAL_COMPLETION_WORKERS: usize = 1;

struct IntermediateFs {
    content_runtime: tokio::runtime::Runtime,
    authorization_lane: ContentLane,
    state: Arc<IntermediateState>,
}

impl std::ops::Deref for IntermediateFs {
    type Target = IntermediateState;

    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

fn copy_private_file(source: &File, destination: &File, size: u64) -> Result<()> {
    use rustix::io::Errno;
    let mut offset = 0;
    while offset < size {
        let mut input = offset;
        let mut output = offset;
        let count = usize::try_from((size - offset).min(1 << 30))?;
        match rfs::copy_file_range(
            source,
            Some(&mut input),
            destination,
            Some(&mut output),
            count,
        ) {
            Ok(0) => anyhow::bail!("truncated intermediate spool"),
            Ok(n) => offset += n as u64,
            Err(Errno::INTR) => {}
            Err(Errno::XDEV | Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL) => break,
            Err(error) => return Err(error.into()),
        }
    }
    if offset < size {
        let mut buffer = vec![0; usize::try_from((size - offset).min(128 * 1024))?];
        while offset < size {
            let count = usize::try_from((size - offset).min(buffer.len() as u64))?;
            source.read_exact_at(&mut buffer[..count], offset)?;
            destination.write_all_at(&buffer[..count], offset)?;
            offset += count as u64;
        }
    }
    Ok(())
}

impl IntermediateFs {
    fn inode_work<T: Send + 'static>(
        &self,
        ino: INodeNo,
        needs_bytes: bool,
        work: impl FnOnce(&IntermediateState, &Arc<Node>, Option<Arc<Spool>>) -> Result<T>
        + Send
        + 'static,
        reply: impl FnOnce(Result<T>) + Send + 'static,
    ) {
        self.inode_work_with(
            ino,
            needs_bytes,
            work,
            |work, state, node, pin| work(state, node, pin),
            |work| work,
            reply,
        );
    }

    fn inode_work_with<T: Send + 'static, W, F>(
        &self,
        ino: INodeNo,
        needs_bytes: bool,
        payload: W,
        work: impl FnOnce(W, &IntermediateState, &Arc<Node>, Option<Arc<Spool>>) -> Result<T>,
        defer: impl FnOnce(W) -> F,
        reply: impl FnOnce(Result<T>) + Send + 'static,
    ) where
        F: FnOnce(&IntermediateState, &Arc<Node>, Option<Arc<Spool>>) -> Result<T> + Send + 'static,
    {
        let node = match self.node(ino) {
            Ok(node) => node,
            Err(error) => {
                reply(Err(error));
                return;
            }
        };
        let guard = match lock(&node.mutation) {
            Ok(guard) => guard,
            Err(error) => {
                reply(Err(error));
                return;
            }
        };
        match self.local_content(&node, needs_bytes) {
            Ok(LocalContent::Ready(pin)) => {
                let result = work(payload, &self.state, &node, pin);
                drop(guard);
                reply(result);
            }
            Ok(LocalContent::Missing(reference)) => {
                drop(guard);
                let state = Arc::clone(&self.state);
                let work = defer(payload);
                // Async coordination parks aliases without consuming a
                // blocking worker; only actual spool acquisition uses one.
                drop(self.content_runtime.spawn(async move {
                    reply(state.after_fetch(node, reference, work).await);
                }));
            }
            Err(error) => {
                drop(guard);
                reply(Err(error));
            }
        }
    }

    fn attach_reference(
        &self,
        node: Arc<Node>,
        reference: IntermediateReference,
        reply: impl FnOnce(Result<()>) + Send + 'static,
    ) {
        let state = Arc::clone(&self.state);
        let lane = self.authorization_lane.clone();
        // Authorizing an already produced artifact is control work, not
        // another cold data acquisition. Keep it independent of the fetch
        // queue and report even a failed blocking task to the kernel.
        drop(self.content_runtime.spawn(async move {
            let result = lane.run(move || state.attach(&node, reference)).await;
            reply(result);
        }));
    }
}

enum InodeProgress<T, F> {
    Complete(T),
    Fetch(IntermediateReference, F),
}

enum LocalContent {
    Ready(Option<Arc<Spool>>),
    Missing(IntermediateReference),
}

struct IntermediateState {
    session: Ticket,
    content: Arc<dyn IntermediateContent>,
    namespace: Mutex<Namespace>,
    // No global lock is held during a network read. One verified file per
    // content identity is shared by all aliases in this mount.
    spools: Arc<spool::Cache>,
    publication_slots: tokio::sync::Semaphore,
    scratch: PathBuf,
}
impl IntermediateState {
    fn node(&self, ino: INodeNo) -> Result<Arc<Node>> {
        lock(&self.namespace)?
            .nodes
            .get(&ino)
            .map(|e| Arc::clone(&e.node))
            .ok_or_else(missing)
    }
    fn child(&self, parent: INodeNo, name: &OsStr) -> Result<(INodeNo, Arc<Node>, fs::Metadata)> {
        let parent = self.node(parent)?;
        let file: File = rfs::openat(
            &parent.fd,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        let metadata = file.metadata()?;
        let (ino, node) = lock(&self.namespace)?.register(file, &metadata)?;
        Ok((ino, node, metadata))
    }
    fn file(&self, fh: FileHandle) -> Result<Arc<File>> {
        match lock(&self.namespace)?.handles.get(&fh) {
            Some(Handle::File { file, .. }) => Ok(Arc::clone(file)),
            _ => Err(io::Error::from_raw_os_error(libc::EBADF).into()),
        }
    }
    async fn spool(&self, reference: IntermediateReference) -> Result<Arc<Spool>> {
        ensure!(
            reference.session == self.session,
            "foreign intermediate reference"
        );
        let content = Arc::clone(&self.content);
        let direct = Arc::clone(&content);
        self.spools
            .open_with(
                reference.blob,
                move || direct.open_verified(reference),
                move |writer| content.fetch(reference, writer),
            )
            .await
    }

    // The caller holds the inode mutation lock while selecting the exact
    // reference and running the operation. Only cold content leaves the
    // dispatch lane, and that retrieval never holds the mutation lock.
    fn local_content(&self, node: &Node, needs_bytes: bool) -> Result<LocalContent> {
        if needs_bytes && let Some(reference) = node.reference()? {
            ensure!(
                reference.session == self.session,
                "foreign intermediate reference"
            );
            return Ok(self.spools.ready(reference.blob)?.map_or_else(
                || LocalContent::Missing(reference),
                |pin| LocalContent::Ready(Some(pin)),
            ));
        }
        Ok(LocalContent::Ready(None))
    }

    async fn after_fetch<T, F>(
        self: Arc<Self>,
        node: Arc<Node>,
        mut reference: IntermediateReference,
        mut work: F,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Self, &Arc<Node>, Option<Arc<Spool>>) -> Result<T> + Send + 'static,
    {
        loop {
            let fetched = self.spool(reference).await;
            let state = Arc::clone(&self);
            let inode = Arc::clone(&node);
            // Mutations and local I/O still run on a blocking worker, but
            // aliases never park there while a transfer is in progress.
            let next = tokio::task::spawn_blocking(move || {
                let guard = lock(&inode.mutation)?;
                let progress = match state.local_content(&inode, true)? {
                    LocalContent::Ready(pin) => InodeProgress::Complete(work(&state, &inode, pin)?),
                    LocalContent::Missing(current) if current == reference => {
                        // A successful acquisition pins the completed spool;
                        // therefore a still-missing identical reference must
                        // be the failed transfer, not an eviction race.
                        fetched?;
                        anyhow::bail!("completed intermediate spool unavailable")
                    }
                    LocalContent::Missing(current) => InodeProgress::Fetch(current, work),
                };
                drop(guard);
                Ok::<_, anyhow::Error>(progress)
            })
            .await??;
            match next {
                InodeProgress::Complete(value) => return Ok(value),
                InodeProgress::Fetch(current, pending) => {
                    reference = current;
                    work = pending;
                }
            }
        }
    }

    fn pin_spool(&self, ino: INodeNo, fh: FileHandle, pin: &Arc<Spool>) -> Result<()> {
        match lock(&self.namespace)?.handles.get_mut(&fh) {
            Some(Handle::File {
                ino: owner, spool, ..
            }) if *owner == ino => {
                *spool = Some(Arc::clone(pin));
            }
            _ => return Err(rustix::io::Errno::BADF.into()),
        }
        Ok(())
    }
    // Caller holds the inode mutation lock. A write-open detaches before
    // returning to the kernel, so pending mmap writes cannot advertise a
    // stale immutable reference.
    fn detach(node: &Node, discard: bool, pin: Option<&Spool>) -> Result<()> {
        let Some(reference) = node.reference()? else {
            return Ok(());
        };
        let destination = node.open(OFlags::WRONLY)?;
        if discard {
            destination.set_len(0)?;
        } else {
            let source = pin
                .filter(|pin| pin.blob == reference.blob)
                .context("missing verified detach content")?;
            let previous = node.fd.metadata()?;
            let source = source.reader()?;
            destination.set_len(0)?;
            if !crate::try_reflink(source, &destination)? {
                destination.set_len(0)?;
                copy_private_file(source, &destination, reference.blob.size)?;
            }
            ensure!(
                destination.metadata()?.len() == reference.blob.size,
                "intermediate detach length mismatch"
            );
            destination.set_times(
                fs::FileTimes::new()
                    .set_accessed(previous.accessed()?)
                    .set_modified(previous.modified()?),
            )?;
        }
        // If copying fails, the reference remains authoritative even if its
        // private backing inode was partially filled.
        rfs::removexattr(node.path(), INTERNAL)?;
        Ok(())
    }
    fn open_file(
        &self,
        ino: INodeNo,
        node: &Arc<Node>,
        flags: i32,
        mut spool: Option<Arc<Spool>>,
    ) -> Result<FileHandle> {
        if flags & (libc::O_ACCMODE | libc::O_TRUNC) != libc::O_RDONLY {
            Self::detach(node, flags & libc::O_TRUNC != 0, spool.as_deref())?;
            spool = None;
        }
        // The FUSE kernel owns the logical file offset. Do not pass append
        // through to pwrite, which ignores its offset on Linux O_APPEND FDs.
        let flags = flags & !(libc::O_CREAT | libc::O_EXCL | libc::O_APPEND | libc::O_NOFOLLOW);
        let file = Arc::new(node.open(OFlags::from_bits_truncate(flags.cast_unsigned()))?);
        // FUSE read errors during mmap page faults become SIGBUS. The caller
        // pins verified content before reporting a successful data open.
        lock(&self.namespace)?.handle_with_node(
            ino,
            Arc::clone(node),
            Handle::File {
                ino,
                file,
                spool,
                writable: flags & libc::O_ACCMODE != libc::O_RDONLY,
            },
        )
    }
    fn attach(&self, node: &Node, reference: IntermediateReference) -> Result<()> {
        ensure!(
            reference.session == self.session,
            "foreign intermediate session"
        );
        self.content.authorize(reference)?;
        let _guard = lock(&node.mutation)?;
        let metadata = node.fd.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.len() == 0
                && metadata.nlink() == 1
                && node.reference()?.is_none(),
            "reference publication requires a fresh empty file"
        );
        // A producer attachment is immutable only if no pre-existing
        // writable handle (including a surviving shared mmap) can change it.
        // Lock order matches open_file: inode mutation, then namespace.
        let namespace = lock(&self.namespace)?;
        let ino = namespace.inode(&metadata)?;
        ensure!(
            namespace
                .nodes
                .get(&ino)
                .is_none_or(|entry| entry.writers == 0),
            "cannot publish through an inode with a writable handle"
        );
        drop(namespace);
        let destination = node.open(OFlags::WRONLY)?;
        // Marker first. A failed length update cannot expose zero-filled
        // bytes, and the staging inode is never published on failure.
        rfs::setxattr(
            node.path(),
            INTERNAL,
            &ReferenceObservation::new(reference).encode(),
            rfs::XattrFlags::CREATE,
        )?;
        if let Err(error) = destination.set_len(reference.blob.size) {
            let _ = rfs::removexattr(node.path(), INTERNAL);
            return Err(error.into());
        }
        Ok(())
    }
}

/// Timings for a verified intermediate copied into an independent stage.
#[derive(Debug)]
pub struct PublicationCopy {
    pub queue: Duration,
    pub open: Duration,
    pub copy: Duration,
    pub cloned: bool,
}

/// Publish from the same verified spool used by the build's FUSE mount.
/// The caller keeps the mount and its retention lease alive.
pub struct PublicationCopier {
    state: Arc<IntermediateState>,
    runtime: tokio::runtime::Handle,
    device: u64,
}

impl PublicationCopier {
    /// Copy an exact, pinned attachment into an independent private file.
    /// Return None for ordinary files or other mounts without opening their
    /// data; the caller retains its usual bounded copy path.
    ///
    /// # Errors
    /// Attachment mutation, failed authorization or destination I/O.
    pub fn copy_retained(
        &self,
        input: &crate::PinnedInput,
        destination: &File,
    ) -> Result<Option<PublicationCopy>> {
        if input.file().metadata()?.dev() != self.device {
            return Ok(None);
        }
        let Some(observation) = intermediate_observation(input)? else {
            return Ok(None);
        };
        ensure!(
            observation.reference.session == self.state.session,
            "foreign publication attachment"
        );
        // Match the mount's existing content parallelism instead of allowing
        // every ready graph node to issue bulk disk copies simultaneously.
        // This lane does not hold a FUSE metadata or content worker.
        let waiting = Instant::now();
        let _slot = self
            .runtime
            .block_on(self.state.publication_slots.acquire())?;
        let queue = waiting.elapsed();
        let start = Instant::now();
        // Use the mount's existing singleflight, resource budget and verified
        // spool. A second daemon request could redownload already-open bytes.
        let pin = self
            .runtime
            .block_on(self.state.spool(observation.reference))?;
        let source = pin.reader()?;
        let source_metadata = source.metadata()?;
        let destination_metadata = destination.metadata()?;
        ensure!(
            destination_metadata.is_file()
                && (source_metadata.dev(), source_metadata.ino())
                    != (destination_metadata.dev(), destination_metadata.ino()),
            "publication destination must be an independent regular inode"
        );
        let open = start.elapsed();
        let size = observation.reference.blob.size;
        let copy_start = Instant::now();
        destination.set_len(0)?;
        let cloned = crate::try_reflink(source, destination)?;
        if !cloned {
            destination.set_len(0)?;
            copy_private_file(source, destination, size)?;
        }
        let copy = copy_start.elapsed();
        ensure!(
            destination.metadata()?.len() == size,
            "intermediate publication length mismatch"
        );
        // Even a republished same-content inode has a new attachment generation.
        ensure!(
            intermediate_observation(input)? == Some(observation),
            "intermediate attachment changed during publication"
        );
        input.verify()?;
        Ok(Some(PublicationCopy {
            queue,
            open,
            copy,
            cloned,
        }))
    }
}

/// Owns the background filesystem and unmounts it on drop.
pub struct IntermediateMount {
    _session: FuseSession,
    state: Arc<IntermediateState>,
    runtime: tokio::runtime::Handle,
}

impl IntermediateMount {
    /// Share the mounted namespace's verified spool for final publication.
    ///
    /// # Errors
    /// The caller's mount no longer identifies this session.
    pub fn publication_copier(&self, mount: &Path) -> Result<PublicationCopier> {
        let root = File::open(mount)?;
        ensure!(is_fuse(&root)?, "publication mount is not FUSE");
        let mut token = [0; 32];
        ensure!(
            rfs::fgetxattr(&root, SESSION_XATTR, &mut token[..])? == token.len()
                && Ticket(token) == self.state.session,
            "publication mount belongs to another session"
        );
        Ok(PublicationCopier {
            state: Arc::clone(&self.state),
            runtime: self.runtime.clone(),
            device: root.metadata()?.dev(),
        })
    }

    /// Mount immutable package sources sharing this build's content lease and cache.
    /// The registry mount must be dropped before this intermediate mount.
    /// # Errors
    /// Returns an error if the registry directory cannot be mounted.
    pub fn mount_registry(&self, root: &Path) -> Result<RegistryMount> {
        registry::mount(root, Arc::clone(&self.state), self.runtime.clone())
    }
}

/// Mount a build-scoped intermediate filesystem over a private empty directory.
/// The returned session must outlive Cargo and its child processes.
/// # Errors
/// Returns an error when the backing directory or FUSE mount cannot be opened.
pub fn mount_intermediates(
    mount: &Path,
    backing: &Path,
    scratch: &Path,
    session: Ticket,
    content: Arc<dyn IntermediateContent>,
) -> Result<IntermediateMount> {
    mount_with_limits(
        mount,
        backing,
        scratch,
        session,
        content,
        spool::Limits::for_scratch(scratch)?,
    )
}

fn mount_with_limits(
    mount: &Path,
    backing: &Path,
    scratch: &Path,
    session: Ticket,
    content: Arc<dyn IntermediateContent>,
    limits: spool::Limits,
) -> Result<IntermediateMount> {
    let fd: File = rfs::open(
        backing,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into();
    let metadata = fd.metadata()?;
    let root_inode = metadata.ino();
    let state = Arc::new(IntermediateState {
        session,
        content,
        scratch: scratch.to_owned(),
        publication_slots: tokio::sync::Semaphore::new(CONTENT_WORKERS),
        spools: Arc::new(spool::Cache::new(
            scratch,
            limits,
            ContentLane::new(CONTENT_WORKERS),
        )?),
        namespace: Mutex::new(Namespace {
            root_inode,
            nodes: BTreeMap::from([(
                INodeNo::ROOT,
                Entry {
                    node: Arc::new(Node::new(fd, metadata.file_type())),
                    lookups: 1,
                    opens: 0,
                    writers: 0,
                },
            )]),
            handles: BTreeMap::new(),
            next: 1,
        }),
    });
    let fs = IntermediateFs {
        content_runtime: tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(
                CONTENT_WORKERS + AUTHORIZATION_WORKERS + LOCAL_COMPLETION_WORKERS,
            )
            .thread_name("sccache-fuse-content")
            .build()
            .context("create intermediate content worker pool")?,
        authorization_lane: ContentLane::new(AUTHORIZATION_WORKERS),
        state: Arc::clone(&state),
    };
    let runtime = fs.content_runtime.handle().clone();
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName("sccache-intermediates".into()),
        MountOption::DefaultPermissions,
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::Exec,
        MountOption::NoAtime,
    ];
    config.n_threads = Some(4);
    let session = FuseSession::mount(fs, mount, &config)
        .with_context(|| format!("mount intermediate filesystem at {}", mount.display()))?;
    Ok(IntermediateMount {
        _session: session,
        state,
        runtime,
    })
}

/// Identify a FUSE inode without reopening its pathname or reading its data.
///
/// A FUSE mount can restrict operations on an already-open descriptor to
/// the mounting credentials, so callers must not assume `SCM_RIGHTS` makes
/// those operations available to a differently credentialed receiver.
/// # Errors
/// Returns an error if filesystem metadata cannot be obtained.
pub fn is_fuse(file: &File) -> Result<bool> {
    Ok(rfs::fstatfs(file)?.f_type == libc::FUSE_SUPER_MAGIC)
}

/// Read the filesystem-provided session token without reading file data.
/// # Errors
/// Returns an error on malformed attributes or failed filesystem access.
pub fn intermediate_session(directory: &Path) -> Result<Option<Ticket>> {
    let file = File::open(directory)?;
    if !is_fuse(&file)? {
        return Ok(None);
    }
    let mut bytes = [0; 32];
    match rfs::fgetxattr(&file, SESSION_XATTR, &mut bytes[..]) {
        Ok(32) => Ok(Some(Ticket(bytes))),
        Ok(_) => anyhow::bail!("malformed intermediate session token"),
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP | rustix::io::Errno::NOSYS) => {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// Read an immutable package candidate without downloading or walking its tree.
/// Callers must authenticate the receipt with the lease owner before use.
/// # Errors
/// Returns an error on malformed attributes or failed filesystem access.
pub fn registry_source(directory: &Path) -> Result<Option<crate::RegistrySourceRef>> {
    let file = File::open(directory)?;
    if !is_fuse(&file)? {
        return Ok(None);
    }
    let mut bytes = [0; 256];
    match rfs::fgetxattr(&file, PACKAGE_XATTR, &mut bytes[..]) {
        Ok(n) => Ok(Some(sccache_binary_codec::encoding().decode(&bytes[..n])?)),
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP | rustix::io::Errno::NOSYS) => {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// Obtain the exact reference from an already-open inode. The caller still
/// authenticates the token with its daemon before using the content identity.
/// # Errors
/// Returns an error on malformed attributes or failed filesystem access.
pub fn intermediate_reference(input: &crate::PinnedInput) -> Result<Option<IntermediateReference>> {
    Ok(intermediate_observation(input)?.map(|observed| observed.reference))
}

/// Check whether the filesystem advertises a retained reference, without
/// opening data. An advertised reference still requires pinned observation.
pub(crate) fn reference_candidate(path: &Path, follow_symlinks: bool) -> Result<bool> {
    let candidate = if follow_symlinks {
        rfs::getxattr_query(path, REFERENCE_XATTR)
    } else {
        rfs::lgetxattr_query(path, REFERENCE_XATTR)
    };
    match candidate {
        Ok(_) => Ok(true),
        Err(
            rustix::io::Errno::NODATA
            | rustix::io::Errno::NOTSUP
            | rustix::io::Errno::NOSYS
            | rustix::io::Errno::ACCESS
            | rustix::io::Errno::PERM,
        ) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Inspect a selected pathname without opening ordinary file data. Only a
/// candidate reference needs a pinned descriptor and filesystem-type check.
/// # Errors
/// Invalid or inaccessible reference metadata.
pub fn intermediate_path_observation(
    path: &Path,
    follow_symlinks: bool,
) -> Result<Option<(crate::FileVersion, ReferenceObservation)>> {
    if !reference_candidate(path, follow_symlinks)? {
        return Ok(None);
    }
    let input = crate::PinnedInput::open(path, follow_symlinks)?;
    let version = crate::FileVersion::from(&input.file().metadata()?);
    Ok(intermediate_observation(&input)?.map(|reference| (version, reference)))
}

/// Read the mount-issued attachment identity without fetching the data.
/// The caller must still authenticate the retained reference.
/// # Errors
/// Invalid or inaccessible reference metadata.
pub fn intermediate_observation(
    input: &crate::PinnedInput,
) -> Result<Option<ReferenceObservation>> {
    if !is_fuse(input.file())? {
        return Ok(None);
    }
    let mut bytes = [0; 88];
    // fgetxattr rejects O_PATH; its procfd magic link resolves the
    // same pinned inode without opening the data.
    let path = crate::source::descriptor_path(input.file());
    match rfs::getxattr(&path, REFERENCE_XATTR, &mut bytes[..]) {
        Ok(n) => {
            // Access through the same pinned procfd, without opening data.
            // rustix::accessat does not accept AT_EMPTY_PATH.
            rfs::accessat(rfs::CWD, &path, rfs::Access::READ_OK, AtFlags::EACCESS)
                .context("check read access to retained intermediate descriptor")?;
            let observation = ReferenceObservation::decode(&bytes[..n])?;
            ensure!(
                observation.reference.blob.size == input.size()?,
                "intermediate inode length changed"
            );
            input.verify()?;
            Ok(Some(observation))
        }
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP | rustix::io::Errno::NOSYS) => {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// Create a retained reference without acquiring a writable data descriptor.
/// # Errors
/// Returns an error if exclusive creation or reference attachment fails.
pub fn create_intermediate(path: &Path, reference: IntermediateReference) -> Result<()> {
    let file = File::from(rfs::open(
        path,
        OFlags::RDONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    attach_intermediate(&file, reference)
}

/// Install a reference on a fresh read-only staging descriptor. The FUSE server authenticates
/// it and supplies its exact size without downloading content.
/// # Errors
/// Returns an error for unknown leases, existing data or non-intermediate files.
pub fn attach_intermediate(file: &File, reference: IntermediateReference) -> Result<()> {
    ensure!(is_fuse(file)?, "intermediate output is not on a FUSE mount");
    ensure!(
        rfs::fcntl_getfl(file)? & OFlags::ACCMODE == OFlags::RDONLY,
        "retained publication must not acquire a writable data descriptor"
    );
    rfs::fsetxattr(
        file,
        REFERENCE_XATTR,
        &reference.encode(),
        rfs::XattrFlags::CREATE,
    )?;
    ensure!(
        file.metadata()?.len() == reference.blob.size,
        "intermediate publication length mismatch"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
