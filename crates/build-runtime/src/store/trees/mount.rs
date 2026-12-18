//! Read-only virtual trees over shared immutable ordinary backing files.
use std::{
    collections::{BTreeMap, HashMap},
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt as _, MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, Weak},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, ensure};
use fuser::{
    BackingId, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, InitFlags, IoctlFlags, LockOwner, MountOption, OpenFlags, ReplyAttr, ReplyData,
    ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyIoctl, ReplyOpen, ReplyStatx,
    Request, StatxMask,
};
use rustix::fs::{AtFlags, CWD, Timestamps, utimensat};
use rustix::time::Timespec;
use tempfile::TempDir;

use super::{TreeLease, materialize::OverlayFiles};
use crate::{BlobReader, BlobRef, TreeEntry, TreeManifest, TreeMetadata, TreePath, TreeTimestamp};
use crate::{
    MaterializationStats, MaterializedTree,
    logical_metadata::{LOGICAL_BLOCK_SIZE, LogicalAllocation},
};

const TTL: Duration = Duration::from_secs(3600);

enum Kind {
    Directory(OnceLock<Directory>),
    File(BlobRef),
    Symlink(Vec<u8>),
}

struct Directory {
    children: Vec<OsString>,
    subdirectories: usize,
}

struct Node {
    path: Vec<u8>,
    kind: Kind,
    metadata: TreeMetadata,
    parent: INodeNo,
    opened: Mutex<Weak<OpenedBacking>>,
}

impl Node {
    fn directory<'a>(&'a self, manifest: &TreeManifest) -> Option<&'a Directory> {
        let Kind::Directory(directory) = &self.kind else {
            return None;
        };
        Some(directory.get_or_init(|| {
            let mut children = Vec::new();
            let mut subdirectories = 0;
            for (path, entry) in manifest.direct_children(&self.path) {
                let (_, name) = path.parent_and_name();
                children.push(OsStr::from_bytes(name).to_owned());
                subdirectories += usize::from(matches!(entry, TreeEntry::Directory(_)));
            }
            Directory {
                children,
                subdirectories,
            }
        }))
    }

    const fn file_type(&self) -> FileType {
        match self.kind {
            Kind::Directory(_) => FileType::Directory,
            Kind::File(_) => FileType::RegularFile,
            Kind::Symlink(_) => FileType::Symlink,
        }
    }

    fn child_path(&self, name: &OsStr) -> Vec<u8> {
        let name = name.as_bytes();
        if self.path.is_empty() {
            name.to_vec()
        } else {
            [&self.path[..], b"/", name].concat()
        }
    }
}

// FUSE page-cache reads must deliver the entire requested logical range
// except at true EOF. A short Read after a later frame fails must not be
// interpreted by the kernel as zero-filled data.
fn read_file_range(reader: &mut BlobReader, offset: u64, size: u32) -> io::Result<Vec<u8>> {
    let count = usize::try_from(reader.len().saturating_sub(offset).min(u64::from(size)))
        .map_err(io::Error::other)?;
    let mut out = Vec::new();
    out.try_reserve_exact(count).map_err(io::Error::other)?;
    out.resize(count, 0);
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(&mut out)?;
    Ok(out)
}

enum FileBacking {
    Raw(File),
    Decoded(Arc<crate::content_spool::Spool>),
    // Demand-decoded large or resource-constrained content.
    Framed(Mutex<BlobReader>),
}

impl FileBacking {
    fn open(lease: &TreeLease, blob: BlobRef) -> Result<Self> {
        const EAGER_DECODE_LIMIT: u64 = 64 * 1024 * 1024;
        // A completed spool owns admitted immutable bytes independently
        // of the physical representation in the durable store.
        let cache = &lease.state.data.inner.decoded_spools;
        if let Some(spool) = cache.ready(blob)? {
            return Ok(Self::Decoded(spool));
        }
        let reader = lease.open_decoded(blob.id)?;
        if !reader.is_encoded() {
            return Ok(Self::Raw(reader.into_file()));
        }
        // Large archives/debug objects are often opened to read only an
        // index or header. Avoid decoding the entire file just to open it.
        if blob.size > EAGER_DECODE_LIMIT {
            return Ok(Self::Framed(Mutex::new(reader)));
        }
        match cache.open_blocking(blob, &reader) {
            Ok(spool) => Ok(Self::Decoded(spool)),
            Err(error)
                if error
                    .downcast_ref::<rustix::io::Errno>()
                    .is_some_and(|err| {
                        matches!(*err, rustix::io::Errno::NOSPC | rustix::io::Errno::MFILE)
                    }) =>
            {
                Ok(Self::Framed(Mutex::new(reader)))
            }
            Err(error) => Err(error),
        }
    }

    fn file(&self) -> Result<Option<&File>> {
        match self {
            Self::Raw(file) => Ok(Some(file)),
            Self::Decoded(spool) => Ok(Some(spool.reader()?)),
            Self::Framed(_) => Ok(None),
        }
    }

    fn read(&self, len: u64, offset: u64, size: u32) -> Result<Vec<u8>> {
        if let Self::Framed(reader) = self {
            let mut reader = reader
                .lock()
                .map_err(|_| anyhow::anyhow!("CAS reader poisoned"))?;
            return Ok(read_file_range(&mut reader, offset, size)?);
        }
        let file = self.file()?.context("missing ordinary CAS backing")?;
        let count = usize::try_from(len.saturating_sub(offset).min(u64::from(size)))?;
        let mut bytes = vec![0; count];
        if count != 0 {
            file.read_exact_at(&mut bytes, offset)?;
        }
        Ok(bytes)
    }
}

struct OpenedBacking {
    // Drop the kernel registration before releasing its pinned backing file.
    passthrough: Option<BackingId>,
    data: FileBacking,
    size: u64,
}

struct OpenHandles {
    next: u64,
    readers: BTreeMap<FileHandle, Arc<OpenedBacking>>,
}

struct VirtualFs {
    lease: Arc<TreeLease>,
    nodes: Mutex<HashMap<INodeNo, Arc<Node>>>,
    handles: Mutex<OpenHandles>,
    uid: u32,
    gid: u32,
    passthrough: bool,
}

/// Inodes are logical names in this immutable filesystem, not ordinals
/// in a particular admitted tree. Hardlink members use the canonical
/// target's number. Unrelated closure expansion cannot renumber them.
fn inode_for_path(path: &[u8]) -> INodeNo {
    if path.is_empty() {
        return INodeNo::ROOT;
    }
    let mut digest = blake3::Hasher::new_derive_key("sccache native tree inode v1");
    digest.update(path);
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&digest.finalize().as_bytes()[..8]);
    // FUSE reserves zero and one (the latter identifies the root).
    INodeNo(u64::from_le_bytes(bytes).max(2))
}

impl VirtualFs {
    fn new(lease: Arc<TreeLease>, check: &mut crate::Checkpoint<'_>) -> Result<Self> {
        check()?;
        // The leased manifest is the ordered namespace index. Only the
        // root is needed until the first actual filesystem lookup.
        let filesystem = Self {
            lease,
            nodes: Mutex::new(HashMap::new()),
            handles: Mutex::new(OpenHandles {
                next: 1,
                readers: BTreeMap::new(),
            }),
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
            passthrough: false,
        };
        filesystem.register(b"")?;
        Ok(filesystem)
    }

    fn register(&self, requested: &[u8]) -> Result<(INodeNo, Arc<Node>)> {
        let tree = self.lease.manifest();
        let mut path = requested;
        let mut entry = if path.is_empty() {
            None
        } else {
            Some(tree.entries.get(path).context("missing virtual path")?)
        };
        if let Some(TreeEntry::Hardlink(target)) = entry {
            path = target.as_bytes();
            entry = Some(
                tree.entries
                    .get(target)
                    .context("missing hardlink target")?,
            );
        }
        let ino = inode_for_path(path);
        let mut nodes = self
            .nodes
            .lock()
            .map_err(|_| anyhow::anyhow!("virtual inode table poisoned"))?;
        if let Some(node) = nodes.get(&ino) {
            ensure!(node.path == path, "virtual inode identity collision");
            return Ok((ino, Arc::clone(node)));
        }
        let (kind, metadata) = match entry {
            None => (Kind::Directory(OnceLock::new()), tree.root),
            Some(TreeEntry::Directory(metadata)) => (Kind::Directory(OnceLock::new()), *metadata),
            Some(TreeEntry::File { blob, metadata }) => (Kind::File(*blob), *metadata),
            Some(TreeEntry::Symlink { target, modified }) => (
                Kind::Symlink(target.clone()),
                TreeMetadata {
                    mode: 0o777,
                    modified: *modified,
                },
            ),
            Some(TreeEntry::Hardlink(_)) => anyhow::bail!("indirect virtual hardlink"),
        };
        let parent = path
            .iter()
            .rposition(|byte| *byte == b'/')
            .map_or(&b""[..], |index| &path[..index]);
        let node = Arc::new(Node {
            path: path.to_vec(),
            kind,
            metadata,
            parent: inode_for_path(parent),
            opened: Mutex::default(),
        });
        nodes.insert(ino, Arc::clone(&node));
        drop(nodes);
        Ok((ino, node))
    }

    fn opened_backing(
        &self,
        node: &Node,
        blob: BlobRef,
        reply: &ReplyOpen,
    ) -> Result<Arc<OpenedBacking>> {
        // A live backing owns the admitted immutable content and the
        // kernel registration. Reopening its pathname would prove nothing
        // about the descriptor actually serving this inode.
        let mut opened = node
            .opened
            .lock()
            .map_err(|_| anyhow::anyhow!("CAS inode open lock poisoned"))?;
        if let Some(backing) = opened.upgrade() {
            return Ok(backing);
        }
        let data = FileBacking::open(&self.lease, blob)?;
        let passthrough = if self.passthrough {
            if let Some(file) = data.file()? {
                match reply.open_backing(file) {
                    Ok(id) => Some(id),
                    Err(error)
                        if matches!(
                            error.raw_os_error(),
                            Some(libc::EPERM | libc::ENOTTY | libc::EOPNOTSUPP | libc::EINVAL)
                        ) =>
                    {
                        // Unsupported backing filesystem or kernel/mount
                        // policy; retain ordinary buffered FUSE access.
                        log::debug!("CAS backing registration unavailable: {error}");
                        None
                    }
                    Err(error) => return Err(error.into()),
                }
            } else {
                None
            }
        } else {
            None
        };
        let backing = Arc::new(OpenedBacking {
            passthrough,
            data,
            size: blob.size,
        });
        *opened = Arc::downgrade(&backing);
        drop(opened);
        Ok(backing)
    }

    fn node(&self, ino: INodeNo) -> Option<Arc<Node>> {
        self.nodes.lock().ok()?.get(&ino).cloned()
    }

    fn link_count(&self, node: &Node) -> Result<u32> {
        if let Some(directory) = node.directory(self.lease.manifest()) {
            return u32::try_from(directory.subdirectories)?
                .checked_add(2)
                .context("directory link count overflow");
        }
        let aliases = self
            .lease
            .hardlinks()
            .get(node.path.as_slice())
            .map_or(0, Vec::len);
        u32::try_from(aliases)?
            .checked_add(1)
            .context("file link count overflow")
    }

    fn attr(&self, ino: INodeNo) -> Result<FileAttr> {
        let node = self.node(ino).context("missing virtual inode")?;
        self.node_attr(ino, &node)
    }

    fn node_attr(&self, ino: INodeNo, node: &Node) -> Result<FileAttr> {
        let (kind, allocation) = match &node.kind {
            Kind::Directory(_) => (FileType::Directory, LogicalAllocation::directory()),
            Kind::File(blob) => (FileType::RegularFile, LogicalAllocation::file(blob.size)),
            Kind::Symlink(target) => (
                FileType::Symlink,
                LogicalAllocation::file(target.len() as u64),
            ),
        };
        let time = timestamp(node.metadata.modified)?;
        Ok(FileAttr {
            ino,
            size: allocation.size,
            blocks: allocation.blocks,
            atime: time,
            mtime: time,
            ctime: time,
            crtime: time,
            kind,
            perm: u16::try_from(node.metadata.mode & 0o777)?,
            nlink: self.link_count(node)?,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            flags: 0,
            blksize: LOGICAL_BLOCK_SIZE,
        })
    }
}

fn timestamp(ts: TreeTimestamp) -> Result<SystemTime> {
    let sec = Duration::from_secs(ts.seconds.unsigned_abs());
    let nanos = Duration::from_nanos(u64::from(ts.nanoseconds));
    let t = if ts.seconds < 0 {
        SystemTime::UNIX_EPOCH
            .checked_sub(sec)
            .and_then(|time| time.checked_add(nanos))
    } else {
        SystemTime::UNIX_EPOCH
            .checked_add(sec)
            .and_then(|time| time.checked_add(nanos))
    };
    t.context("FUSE timestamp overflow")
}

impl Filesystem for VirtualFs {
    fn init(&mut self, _: &Request, config: &mut fuser::KernelConfig) -> io::Result<()> {
        // Read-only immutable files are ideal for kernel passthrough. The
        // ioctl requires CAP_SYS_ADMIN; do not broaden service privileges.
        let privileged = rustix::thread::capabilities(None).is_ok_and(|caps| {
            caps.effective
                .contains(rustix::thread::CapabilitySet::SYS_ADMIN)
        });
        if privileged && config.capabilities().contains(InitFlags::FUSE_PASSTHROUGH) {
            config
                .set_max_stack_depth(2)
                .map_err(|_| io::Error::other("FUSE backing stack depth unsupported"))?;
            self.passthrough = config.add_capabilities(InitFlags::FUSE_PASSTHROUGH).is_ok();
        }
        if config
            .capabilities()
            .contains(InitFlags::FUSE_DO_READDIRPLUS)
        {
            let mut flags = InitFlags::FUSE_DO_READDIRPLUS;
            if config
                .capabilities()
                .contains(InitFlags::FUSE_READDIRPLUS_AUTO)
            {
                flags |= InitFlags::FUSE_READDIRPLUS_AUTO;
            }
            config
                .add_capabilities(flags)
                .map_err(|_| io::Error::other("FUSE directory attributes unsupported"))?;
        }
        Ok(())
    }

    fn ioctl(
        &self,
        _: &Request,
        _: INodeNo,
        _: FileHandle,
        _: IoctlFlags,
        _: u32,
        _: &[u8],
        _: u32,
        reply: ReplyIoctl,
    ) {
        // CAS files have no device or filesystem-specific ioctl interface.
        // Report unsupported requests as ordinary file descriptors do.
        reply.error(Errno::ENOTTY);
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(node) = self.node(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if !matches!(node.kind, Kind::Directory(_)) {
            reply.error(Errno::ENOTDIR);
            return;
        }
        if name.is_empty() || name.as_bytes().contains(&b'/') {
            reply.error(Errno::ENOENT);
            return;
        }
        let path = node.child_path(name);
        if !self.lease.manifest().entries.contains_key(path.as_slice()) {
            // FUSE node zero is a negative dentry. Its attributes are
            // ignored by the kernel; absence is immutable for this view.
            match self.node_attr(INodeNo(0), &node) {
                Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
                Err(_) => reply.error(Errno::EIO),
            }
            return;
        }
        match self
            .register(&path)
            .and_then(|(ino, node)| self.node_attr(ino, &node))
        {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        crate::fuse_session::reply_attr(reply, TTL, self.attr(ino).map_err(|_| Errno::ENOENT));
    }

    fn statx(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: Option<FileHandle>,
        _flags: u32,
        _mask: StatxMask,
        reply: ReplyStatx,
    ) {
        crate::fuse_session::reply_statx(reply, TTL, self.attr(ino).map_err(|_| Errno::ENOENT));
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        let node = self.node(ino);
        match node.as_deref().map(|node| &node.kind) {
            Some(Kind::Symlink(target)) => reply.data(target),
            _ => reply.error(Errno::EINVAL),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        reply: ReplyDirectory,
    ) {
        let Some(node) = self.node(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let Some(directory) = node.directory(self.lease.manifest()) else {
            reply.error(Errno::ENOTDIR);
            return;
        };
        crate::fuse_session::reply_directory(
            reply,
            offset,
            directory.children.len().saturating_add(2),
            |index| match index {
                0 => Ok((ino, FileType::Directory, OsStr::new("."))),
                1 => Ok((node.parent, FileType::Directory, OsStr::new(".."))),
                _ => {
                    let name = &directory.children[index - 2];
                    let (child, entry) = self
                        .register(&node.child_path(name))
                        .map_err(|_| Errno::EIO)?;
                    Ok((child, entry.file_type(), name.as_os_str()))
                }
            },
        );
    }

    fn readdirplus(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let Some(node) = self.node(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let Some(directory) = node.directory(self.lease.manifest()) else {
            reply.error(Errno::ENOTDIR);
            return;
        };
        let Ok(start) = usize::try_from(offset) else {
            reply.error(Errno::EOVERFLOW);
            return;
        };
        for index in start..directory.children.len().saturating_add(2) {
            let entry = match index {
                0 => self.attr(ino).map(|attr| (OsStr::new("."), attr)),
                1 => self.attr(node.parent).map(|attr| (OsStr::new(".."), attr)),
                _ => {
                    let name = &directory.children[index - 2];
                    self.register(&node.child_path(name))
                        .and_then(|(child, entry)| {
                            self.node_attr(child, &entry)
                                .map(|attr| (name.as_os_str(), attr))
                        })
                }
            };
            let Ok((name, attr)) = entry else {
                reply.error(Errno::EIO);
                return;
            };
            if reply.add(
                attr.ino,
                (index + 1) as u64,
                name,
                &TTL,
                &attr,
                Generation(0),
            ) {
                break;
            }
        }
        reply.ok();
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        if flags.0 & (libc::O_ACCMODE | libc::O_TRUNC) != libc::O_RDONLY || kill_suid_gid {
            reply.error(Errno::EROFS);
            return;
        }
        let Some(node) = self.node(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let Kind::File(blob) = &node.kind else {
            reply.error(Errno::EISDIR);
            return;
        };
        let backing = match self.opened_backing(&node, *blob, &reply) {
            Ok(backing) => backing,
            Err(error) => {
                log::error!("failed to open virtual CAS file: {error:#}");
                reply.error(Errno::EIO);
                return;
            }
        };
        let Ok(mut handles) = self.handles.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let handle = FileHandle(handles.next);
        let Some(next) = handles.next.checked_add(1) else {
            reply.error(Errno::EMFILE);
            return;
        };
        handles.next = next;
        handles.readers.insert(handle, Arc::clone(&backing));
        drop(handles);
        if let Some(id) = &backing.passthrough {
            // Passthrough uses the backing inode's page cache, not FUSE's.
            reply.opened_passthrough(handle, FopenFlags::empty(), id);
        } else {
            reply.opened(handle, FopenFlags::FOPEN_KEEP_CACHE);
        }
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let backing = if let Ok(handles) = self.handles.lock() {
            handles.readers.get(&fh).cloned()
        } else {
            reply.error(Errno::EIO);
            return;
        };
        let Some(backing) = backing else {
            reply.error(Errno::EBADF);
            return;
        };
        match backing.data.read(backing.size, offset, size) {
            Ok(out) => reply.data(&out),
            Err(error) => {
                log::error!("virtual CAS read failed: {error:#}");
                reply.error(Errno::EIO);
            }
        }
    }

    fn flush(&self, _: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        // Read-only handles have no pending writes or per-open flush state.
        reply.ok();
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let Ok(mut handles) = self.handles.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let backing = handles.readers.remove(&fh);
        drop(handles);
        drop(backing);
        reply.ok();
    }
}

/// A pinned immutable tree exposed through a cached read-only FUSE mount.
pub struct ReadOnlyView {
    _session: crate::fuse_session::FuseSession,
    lease: Arc<TreeLease>,
    _directory: TempDir,
    mountpoint: PathBuf,
}

impl ReadOnlyView {
    pub(crate) fn mount_fuse(
        lease: Arc<TreeLease>,
        parent: &Path,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<Self> {
        let filesystem = VirtualFs::new(Arc::clone(&lease), check)?;
        check()?;
        let directory = tempfile::Builder::new()
            .prefix("build-fuse-")
            .tempdir_in(parent)?;
        let mountpoint = directory.path().join("root");
        fs::create_dir(&mountpoint)?;
        let mut config = Config::default();
        config.n_threads = Some(std::thread::available_parallelism().map_or(2, |n| n.get().min(4)));
        config.mount_options = vec![
            MountOption::RO,
            MountOption::DefaultPermissions,
            MountOption::FSName("sccache-native-cas".into()),
        ];
        let session = crate::fuse_session::FuseSession::mount(filesystem, &mountpoint, &config)?;
        Ok(Self {
            _session: session,
            lease,
            _directory: directory,
            mountpoint,
        })
    }

    pub(crate) fn manifest(&self) -> &TreeManifest {
        self.lease.manifest()
    }

    pub(crate) const fn lease(&self) -> &Arc<TreeLease> {
        &self.lease
    }

    fn root(&self) -> &Path {
        &self.mountpoint
    }
}

/// One immutable view per tree identity, with private scratch for each action.
pub struct MountedTree {
    view: Arc<ReadOnlyView>,
    private_tree: Option<MaterializedTree>,
    scratch_parent: PathBuf,
    directory: Option<TempDir>,
    writable: BTreeMap<PathBuf, PathBuf>,
    scratch_directories: Vec<PathBuf>,
    overlays: Option<OverlayFiles>,
}

impl MountedTree {
    pub(crate) fn from_view(view: Arc<ReadOnlyView>, parent: &Path) -> Self {
        Self {
            view,
            private_tree: None,
            scratch_parent: parent.to_owned(),
            directory: None,
            writable: BTreeMap::new(),
            scratch_directories: Vec::new(),
            overlays: None,
        }
    }

    fn mutable_directory(&mut self) -> Result<&Path> {
        if self.directory.is_none() {
            self.directory = Some(
                tempfile::Builder::new()
                    .prefix("build-mutable-")
                    .tempdir_in(&self.scratch_parent)?,
            );
        }
        Ok(self
            .directory
            .as_ref()
            .context("missing private scratch directory")?
            .path())
    }

    #[must_use = "the sandbox must bind the root of the pinned immutable view"]
    pub fn root(&self) -> &Path {
        self.private_tree
            .as_ref()
            .map_or_else(|| self.view.root(), MaterializedTree::root)
    }

    /// Cross-binding hardlink groups require one physical view, including
    /// its read-only regions. Their directory records are not the canonical
    /// stream supplied by the immutable CAS filesystem.
    #[cfg(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) const fn has_physical_root(&self) -> bool {
        self.private_tree.is_some()
    }

    pub(crate) fn manifest(&self) -> &TreeManifest {
        self.overlays
            .as_ref()
            .map_or_else(|| self.view.manifest(), OverlayFiles::manifest)
    }

    pub(crate) fn attach_overlays(&mut self, overlays: OverlayFiles) {
        self.overlays = Some(overlays);
    }

    pub(crate) fn overlay_bindings(&self) -> impl Iterator<Item = (&TreePath, &Path)> {
        self.overlays
            .iter()
            .filter(|_| self.private_tree.is_none())
            .flat_map(|overlay| {
                overlay
                    .replacements
                    .iter()
                    .map(|(path, file)| (path, file.as_path()))
            })
    }

    /// Exact target lease, including private overlay replacements.
    pub(crate) fn target_lease(&self) -> Arc<TreeLease> {
        Arc::clone(
            self.overlays
                .as_ref()
                .map_or_else(|| self.view.lease(), OverlayFiles::lease),
        )
    }

    pub(crate) fn overlay_stats(&self) -> Option<MaterializationStats> {
        self.overlays
            .as_ref()
            .filter(|_| self.private_tree.is_none())
            .map(|overlay| overlay.stats)
    }

    fn crosses_hardlink_boundary(&self, regions: &[PathBuf]) -> bool {
        let region_for = |bytes: &[u8]| {
            let path = Path::new(OsStr::from_bytes(bytes));
            regions
                .iter()
                .position(|region| region.as_os_str().is_empty() || path.starts_with(region))
        };
        self.target_lease()
            .hardlinks()
            .iter()
            .any(|(target, aliases)| {
                let target = region_for(target.as_bytes());
                aliases
                    .iter()
                    .any(|path| region_for(path.as_bytes()) != target)
            })
    }

    /// Build a private output-directory view. Hardlinks crossing output
    /// bindings require a single private materialized tree to preserve inode
    /// identity and write propagation. Use the exact target lease, not an
    /// earlier cached base with different files.
    ///
    /// # Errors
    /// Returns an error for invalid directories, clone failure or I/O failure.
    pub fn mark_writable(
        &mut self,
        relative: &Path,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<()> {
        check()?;
        if self.writable.contains_key(relative) {
            return Ok(());
        }
        let source = self.root().join(relative);
        ensure!(source.is_dir(), "writable mount source is not a directory");

        let regions = self
            .writable
            .keys()
            .cloned()
            .chain(std::iter::once(relative.to_owned()))
            .collect::<Vec<_>>();
        if self.private_tree.is_none() && self.crosses_hardlink_boundary(&regions) {
            let lease = Arc::clone(
                self.overlays
                    .as_ref()
                    .map_or_else(|| self.view.lease(), OverlayFiles::lease),
            );
            let parent = self.mutable_directory()?.to_owned();
            let mut private = lease.materialize(&parent, check)?;
            for existing in self.writable.keys() {
                private.mark_writable(existing);
            }
            private.mark_writable(relative);
            for (existing, value) in &mut self.writable {
                *value = private.root().join(existing);
            }
            self.writable
                .insert(relative.to_owned(), private.root().join(relative));
            self.private_tree = Some(private);
            return Ok(());
        }

        if let Some(private) = self.private_tree.as_mut() {
            private.mark_writable(relative);
            self.writable
                .insert(relative.to_owned(), private.root().join(relative));
            return Ok(());
        }

        let index = self.writable.len();
        let scratch = self.mutable_directory()?.join(format!("mutable-{index}"));
        // Track partial scratch trees too, so failures cannot leave mode-000
        // directories behind after cleanup.
        self.scratch_directories.push(scratch.clone());
        let mut links = BTreeMap::new();
        copy_directory(&source, &scratch, &mut links, check)?;
        self.writable.insert(relative.to_owned(), scratch);
        Ok(())
    }

    /// Resolve a previously prepared writable mount source.
    ///
    /// # Errors
    /// Returns an error when the writable mount was not declared.
    pub fn writable_path(&self, relative: &Path) -> Result<&Path> {
        self.writable
            .get(relative)
            .map(PathBuf::as_path)
            .context("writable directory not prepared")
    }
}

impl Drop for MountedTree {
    fn drop(&mut self) {
        // Make the private scratch tree traversable before TempDir recursively
        // removes it. Original manifest directories may be mode 000 or 0555.
        for path in &self.scratch_directories {
            crate::tree_fs::restore_mutable_directories(path);
        }
    }
}

fn copy_directory(
    src: &Path,
    dst: &Path,
    links: &mut BTreeMap<(u64, u64), PathBuf>,
    check: &mut crate::Checkpoint<'_>,
) -> Result<()> {
    check()?;
    fs::create_dir(dst)?;
    let src_meta = fs::symlink_metadata(src)?;
    for entry in fs::read_dir(src)? {
        check()?;
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.is_dir() {
            copy_directory(&src_path, &dst_path, links, check)?;
            continue;
        }
        let identity = (meta.dev(), meta.ino());
        if let Some(previous) = links.get(&identity) {
            fs::hard_link(previous, &dst_path)?;
            continue;
        }
        if meta.is_symlink() {
            symlink(fs::read_link(&src_path)?, &dst_path)?;
            copy_time(&dst_path, &meta)?;
        } else if meta.is_file() {
            // A verified, zero-length regular input has no bytes to copy.
            // In particular, directory-membership inodes may be mode 000.
            let mut target = File::create(&dst_path)?;
            if meta.len() != 0 {
                let source = File::open(&src_path)?;
                io::copy(
                    &mut crate::checkpoint::CheckedReader::new(source, check),
                    &mut target,
                )?;
            }
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(meta.mode() & 0o777))?;
            copy_time(&dst_path, &meta)?;
        } else {
            anyhow::bail!("unsupported entry in writable overlay");
        }
        links.insert(identity, dst_path);
    }
    fs::set_permissions(dst, fs::Permissions::from_mode(src_meta.mode() & 0o777))?;
    copy_time(dst, &src_meta)?;
    Ok(())
}

fn copy_time(path: &Path, meta: &fs::Metadata) -> Result<()> {
    let time = Timespec {
        tv_sec: meta.mtime(),
        tv_nsec: meta.mtime_nsec(),
    };
    utimensat(
        CWD,
        path,
        &Timestamps {
            last_access: time,
            last_modification: time,
        },
        AtFlags::SYMLINK_NOFOLLOW,
    )?;
    Ok(())
}

/// A live, explicitly provisioned installation generation. Keep the root
/// descriptor and the exact constituent CAS leases for the entire mount lifetime.
pub struct InstallationMount {
    _session: crate::fuse_session::FuseSession,
    root: File,
    lease: Arc<TreeLease>,
}

impl InstallationMount {
    /// Mount a verified tree at an existing dedicated empty directory.
    /// The administrator is responsible for controlling the mountpoint ancestors.
    /// Public mounts expose the normalized installation to authenticated callers;
    /// owner-only mounts require no system-wide FUSE access configuration.
    ///
    /// # Errors
    /// Invalid mountpoint, unavailable FUSE or CAS content.
    pub fn new(lease: TreeLease, root: &Path, public: bool) -> Result<Self> {
        ensure!(
            root.is_absolute() && root.canonicalize()? == root,
            "installation mountpoint must be a canonical absolute path"
        );
        ensure!(
            fs::read_dir(root)?.next().is_none(),
            "installation mountpoint is not empty"
        );
        let lease = Arc::new(lease);
        let filesystem = VirtualFs::new(Arc::clone(&lease), &mut || Ok(()))?;
        let mut config = Config::default();
        config.n_threads = Some(std::thread::available_parallelism().map_or(2, |n| n.get().min(4)));
        if public {
            config.acl = fuser::SessionACL::All;
        }
        config.mount_options = vec![
            MountOption::RO,
            MountOption::DefaultPermissions,
            MountOption::NoDev,
            MountOption::NoSuid,
            MountOption::FSName("sccache-installation".into()),
        ];
        let session = crate::fuse_session::FuseSession::mount(filesystem, root, &config)?;
        let root = File::open(root)?;
        Ok(Self {
            _session: session,
            root,
            lease,
        })
    }

    /// The live filesystem root, never a pathname supplied by an executor.
    #[must_use = "the root descriptor identifies the live installation"]
    pub const fn root(&self) -> &File {
        &self.root
    }

    /// Exact immutable content retained by the mounted generation.
    #[must_use = "the lease supplies the verified installation content"]
    pub fn lease(&self) -> &TreeLease {
        &self.lease
    }
}

impl TreeLease {
    /// Mount a read-only virtual tree directly over the immutable CAS.
    /// The FUSE filesystem owns this lease, preventing eviction while mounted.
    ///
    /// # Errors
    /// Returns an error when the mount, manifest or filesystem is unavailable.
    pub fn mount_readonly(self, parent: &Path) -> Result<MountedTree> {
        Ok(MountedTree::from_view(
            Arc::new(ReadOnlyView::mount_fuse(
                Arc::new(self),
                parent,
                &mut || Ok(()),
            )?),
            parent,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::overlay::compatible_regular_file_overlays;
    use super::*;
    use crate::{Eviction, NativeStore};

    #[test]
    fn composed_filesystem_resolves_unvisited_aliases_and_directory_attributes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let metadata = TreeMetadata::COMPILER_DIRECTORY;
        let path = |bytes: &[u8]| TreePath::new(bytes.to_vec());
        let staged = store.stage(&b"tool"[..])?;
        let original = path(b"usr/lib/tool")?;
        let base = store.publish_tree_pinned(
            &TreeManifest {
                root: metadata,
                entries: BTreeMap::from([
                    (path(b"usr")?, TreeEntry::Directory(metadata)),
                    (path(b"usr/lib")?, TreeEntry::Directory(metadata)),
                    (path(b"usr/libexec")?, TreeEntry::Directory(metadata)),
                    (
                        original.clone(),
                        TreeEntry::File {
                            blob: staged.reference(),
                            metadata,
                        },
                    ),
                    (
                        path(b"usr/libexec/alias")?,
                        TreeEntry::Hardlink(original.clone()),
                    ),
                ]),
            },
            vec![staged],
        )?;
        let dynamic = store.publish_tree_pinned(
            &TreeManifest {
                root: metadata,
                entries: BTreeMap::from([
                    (path(b"project")?, TreeEntry::Directory(metadata)),
                    (
                        path(b"project/tool")?,
                        TreeEntry::Symlink {
                            target: b"/usr/lib/tool".to_vec(),
                            modified: metadata.modified,
                        },
                    ),
                    (
                        path(b"project/other-tool")?,
                        TreeEntry::Hardlink(path(b"project/tool")?),
                    ),
                ]),
            },
            Vec::new(),
        )?;
        let recipe = crate::TreeRecipe::union(metadata, [base.id(), dynamic.id()]);
        let leases = BTreeMap::from([
            (base.id(), Arc::new(base)),
            (dynamic.id(), Arc::new(dynamic)),
        ]);
        let lease = Arc::new(store.compose_leased_recipe(&recipe, &leases)?);
        let fs = VirtualFs::new(lease, &mut || Ok(()))?;
        let root = fs.attr(INodeNo::ROOT)?;
        assert_eq!(root.nlink, 4);
        let (usr, node) = fs.register(b"usr")?;
        assert_eq!(fs.attr(usr)?.nlink, 4);
        assert_eq!(
            node.directory(fs.lease.manifest())
                .context("usr directory")?
                .children,
            [OsString::from("lib"), OsString::from("libexec")]
        );
        let (alias, _) = fs.register(b"usr/libexec/alias")?;
        assert_eq!(fs.attr(alias)?.nlink, 2);
        assert_eq!(alias, fs.register(original.as_bytes())?.0);
        let (symlink, node) = fs.register(b"project/other-tool")?;
        assert_eq!(symlink, fs.register(b"project/tool")?.0);
        assert_eq!(fs.attr(symlink)?.nlink, 2);
        assert!(matches!(&node.kind, Kind::Symlink(target) if target == b"/usr/lib/tool"));
        assert!(fs.register(b"usr/lib/missing").is_err());
        Ok(())
    }

    #[test]
    fn large_directory_pages_preserve_sorted_byte_names_and_hardlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let staged = store.stage(&b"content"[..])?;
        let metadata = TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        };
        let original = TreePath::new(b"original".to_vec())?;
        let mut entries = BTreeMap::from([(
            original.clone(),
            TreeEntry::File {
                blob: staged.reference(),
                metadata,
            },
        )]);
        let mut names = vec![OsString::from("original")];
        for index in (0..2048).rev() {
            let name = format!("entry-{index:04}-long-filename-for-pagination");
            entries.insert(
                TreePath::new(name.as_bytes().to_vec())?,
                TreeEntry::Hardlink(original.clone()),
            );
            names.push(name.into());
        }
        // Construct this directly: a CAS backing filesystem may enforce UTF-8
        // filenames even though the virtual namespace accepts arbitrary bytes.
        entries.insert(
            TreePath::new(b"entry-\xff".to_vec())?,
            TreeEntry::Symlink {
                target: b"original".to_vec(),
                modified: metadata.modified,
            },
        );
        names.push(OsStr::from_bytes(b"entry-\xff").to_owned());
        names.sort_unstable();
        let lease = store.publish_tree_pinned(
            &TreeManifest {
                root: metadata,
                entries,
            },
            vec![staged],
        )?;
        let mounted = lease.mount_readonly(temp.path())?;
        let actual = fs::read_dir(mounted.root())?
            .map(|entry| Ok(entry?.file_name()))
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(actual, names);
        assert_eq!(
            fs::metadata(mounted.root().join("original"))?.ino(),
            fs::metadata(
                mounted
                    .root()
                    .join("entry-2047-long-filename-for-pagination")
            )?
            .ino()
        );
        assert_eq!(
            fs::read(mounted.root().join(OsStr::from_bytes(b"entry-\xff")))?,
            b"content"
        );
        Ok(())
    }

    #[test]
    #[ignore = "manual comparison of continuation-page traversal costs"]
    fn benchmark_directory_page_traversal() {
        use std::{hint::black_box, time::Instant};
        let ordered = (0..65_536u64)
            .map(|index| (format!("entry-{index:05}"), INodeNo(index + 2)))
            .collect::<BTreeMap<_, _>>();
        let indexed = ordered.iter().collect::<Vec<_>>();
        let start = Instant::now();
        let mut old_count = 0;
        for offset in (0..ordered.len()).step_by(64) {
            for entry in ordered.iter().skip(black_box(offset)).take(64) {
                black_box(entry);
                old_count += 1;
            }
        }
        let old = start.elapsed();
        let start = Instant::now();
        let mut new_count = 0;
        for offset in (0..indexed.len()).step_by(64) {
            for entry in indexed.iter().skip(black_box(offset)).take(64) {
                black_box(entry);
                new_count += 1;
            }
        }
        let new = start.elapsed();
        assert_eq!(old_count, new_count);
        println!("65,536 entries, 64/page: tree {old:?}, indexed {new:?}");
    }

    #[test]
    fn virtual_read_range_rejects_late_frame_failure_and_clamps_only_at_eof() -> Result<()> {
        use std::io::Write as _;
        let (mut reader, input) = crate::blob_codec::corrupt_second_frame_fixture()?;
        let first = read_file_range(&mut reader, 0, 64)?;
        assert_eq!(first, input[..64]);
        assert!(read_file_range(&mut reader, 0, u32::try_from(input.len())?).is_err());
        assert_eq!(read_file_range(&mut reader, 0, 64)?, first);
        let mut file = tempfile::tempfile()?;
        file.write_all(b"abcdefgh")?;
        let mut reader = BlobReader::open(file.try_clone()?, crate::BlobEncoding::Raw)?;
        assert_eq!(read_file_range(&mut reader, 6, 8)?, b"gh");
        assert_eq!(read_file_range(&mut reader, 9, 8)?, [] as [u8; 0]);
        file.set_len(4)?;
        assert!(read_file_range(&mut reader, 0, 8).is_err());
        Ok(())
    }

    #[test]
    fn file_overlay_compatibility_checks_complete_namespace_topology() -> Result<()> {
        use crate::{BlobRef, ContentId};

        let meta = TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        };
        let path = |bytes: &[u8]| TreePath::new(bytes.to_vec());
        let file = |bytes: &[u8], metadata| TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(bytes),
                size: u64::try_from(bytes.len()).expect("test size"),
            },
            metadata,
        };
        let original = TreeManifest {
            root: meta,
            entries: BTreeMap::from([
                (path(b"bin")?, TreeEntry::Directory(meta)),
                (path(b"bin/tool")?, file(b"tool", meta)),
                (
                    path(b"bin/tool-hardlink")?,
                    TreeEntry::Hardlink(path(b"bin/tool")?),
                ),
                (path(b"src")?, TreeEntry::Directory(meta)),
                (path(b"src/header")?, file(b"header", meta)),
                (
                    path(b"src/link")?,
                    TreeEntry::Symlink {
                        target: b"../bin/tool".to_vec(),
                        modified: meta.modified,
                    },
                ),
                (path(b"src/variable")?, file(b"original", meta)),
            ]),
        };
        original.validate()?;
        let mut changed = original.clone();
        changed
            .entries
            .insert(path(b"src/variable")?, file(b"changed", meta));
        assert_eq!(
            compatible_regular_file_overlays(&original, &changed, &[]),
            Some(vec![path(b"src/variable")?])
        );
        // Changing only a regular-file mode or mtime is also safe: its
        // private overlay inode receives those exact target attributes.
        let mut mode_changed = meta;
        mode_changed.mode = 0o700;
        changed
            .entries
            .insert(path(b"src/variable")?, file(b"changed", mode_changed));
        assert_eq!(
            compatible_regular_file_overlays(&original, &changed, &[]),
            Some(vec![path(b"src/variable")?])
        );
        assert!(
            compatible_regular_file_overlays(&original, &changed, &[PathBuf::from("src")])
                .is_none()
        );
        assert!(
            compatible_regular_file_overlays(&original, &changed, &[PathBuf::from("bin")])
                .is_some()
        );

        let mut directory = changed.clone();
        directory
            .entries
            .insert(path(b"src")?, TreeEntry::Directory(mode_changed));
        assert!(compatible_regular_file_overlays(&original, &directory, &[]).is_none());

        let mut symlink = changed.clone();
        symlink.entries.insert(
            path(b"src/link")?,
            TreeEntry::Symlink {
                target: b"../bin/other".to_vec(),
                modified: meta.modified,
            },
        );
        assert!(compatible_regular_file_overlays(&original, &symlink, &[]).is_none());

        let mut removed = changed.clone();
        removed.entries.remove(&path(b"src/header")?);
        assert!(compatible_regular_file_overlays(&original, &removed, &[]).is_none());

        Ok(())
    }

    #[test]
    fn changed_hardlink_targets_require_the_original_inode_group() -> Result<()> {
        use crate::{BlobRef, ContentId};

        let meta = TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        };
        let path = |bytes: &[u8]| TreePath::new(bytes.to_vec());
        let file = |bytes: &[u8]| TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(bytes),
                size: bytes.len() as u64,
            },
            metadata: meta,
        };
        let original = TreeManifest {
            root: meta,
            entries: BTreeMap::from([
                (path(b"bin")?, TreeEntry::Directory(meta)),
                (path(b"bin/tool")?, file(b"tool")),
                (path(b"bin/alias")?, TreeEntry::Hardlink(path(b"bin/tool")?)),
            ]),
        };
        original.validate()?;
        let mut changed = original.clone();
        changed
            .entries
            .insert(path(b"bin/tool")?, file(b"new tool"));
        changed.validate()?;
        assert!(
            compatible_regular_file_overlays(&original, &changed, &[]).is_none(),
            "changing the referent of an unchanged hardlink must not split the inode group"
        );
        Ok(())
    }

    // Capture the changing physical source and inode groups normally. The
    // large stable subtree is fixture data: publish its distinct file entries
    // with one shared content blob, rather than compressing and syncing the
    // same bytes for every header on every capture.
    fn capture_with_stable_headers(
        store: &NativeStore,
        input: &Path,
        directory: &str,
        count: usize,
    ) -> Result<TreeLease> {
        let captured = store.capture_tree(input)?;
        let mut manifest = captured.manifest().clone();
        let header = store.stage(&b"unchanged header"[..])?;
        for index in 0..count {
            let path = TreePath::new(format!("{directory}/header-{index:03}").into_bytes())?;
            assert!(
                manifest
                    .entries
                    .insert(
                        path,
                        TreeEntry::File {
                            blob: header.reference(),
                            metadata: TreeMetadata::compiler_file(0o644),
                        }
                    )
                    .is_none()
            );
        }
        store.publish_tree_pinned(&manifest, vec![header])
    }

    fn verify_stable_headers(root: &Path, directory: &str, count: usize) -> Result<()> {
        let directory = root.join(directory);
        let first = directory.join("header-000");
        let last_index = count
            .checked_sub(1)
            .context("empty stable header fixture")?;
        let last = directory.join(format!("header-{last_index:03}"));
        assert_eq!(fs::read(&first)?, b"unchanged header");
        assert_eq!(fs::read(&last)?, b"unchanged header");
        // Sharing content is not the same as declaring an inode hardlink.
        assert_ne!(fs::metadata(first)?.ino(), fs::metadata(last)?.ino());
        Ok(())
    }

    #[test]
    fn distinct_regular_file_versions_reuse_pinned_tree_and_isolate_writable_outputs() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir_all(input.join("src"))?;
        fs::create_dir_all(input.join("out"))?;
        fs::create_dir_all(input.join("bin"))?;
        fs::write(input.join("src/variable"), b"first version")?;
        fs::write(input.join("bin/tool"), b"immutable tool")?;
        fs::hard_link(input.join("bin/tool"), input.join("bin/alias"))?;
        symlink("../bin/tool", input.join("src/link"))?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let first = capture_with_stable_headers(&store, &input, "src", 96)?;
        let first_id = first.id();
        let first_view =
            store.mount_tree_protected(usize::MAX, first, temp.path(), &[], &mut || Ok(()))?;
        let cached_root = first_view.root().to_owned();
        fs::write(input.join("src/variable"), b"second version")?;
        fs::set_permissions(
            input.join("src/variable"),
            fs::Permissions::from_mode(0o600),
        )?;
        let source_metadata = fs::metadata(input.join("src/variable"))?;
        let next = capture_with_stable_headers(&store, &input, "src", 96)?;
        assert_ne!(next.id(), first_id);
        let target_id = next.id();
        let mut next_view = store.mount_tree_protected(
            usize::MAX,
            next,
            temp.path(),
            &[PathBuf::from("out")],
            &mut || Ok(()),
        )?;
        assert_eq!(next_view.root(), cached_root);
        verify_stable_headers(&cached_root, "src", 96)?;
        let replaced = next_view.overlay_bindings().collect::<Vec<_>>();
        assert_eq!(replaced.len(), 1);
        assert_eq!(replaced[0].0, &TreePath::new(b"src/variable".to_vec())?);
        assert_eq!(fs::read(replaced[0].1)?, b"second version");
        let bound_metadata = fs::metadata(replaced[0].1)?;
        assert_eq!(
            bound_metadata.mode() & 0o777,
            source_metadata.mode() & 0o777
        );
        assert_eq!(bound_metadata.mtime(), source_metadata.mtime());
        assert_eq!(bound_metadata.mtime_nsec(), source_metadata.mtime_nsec());
        assert_eq!(
            fs::read(cached_root.join("src/variable"))?,
            b"first version"
        );
        assert_eq!(store.evict_tree(first_id)?, Eviction::Pinned);
        assert_eq!(store.evict_tree(target_id)?, Eviction::Pinned);
        next_view.mark_writable(Path::new("out"), &mut || Ok(()))?;
        fs::write(
            next_view.writable_path(Path::new("out"))?.join("result"),
            b"private output",
        )?;
        assert!(!cached_root.join("out/result").exists());
        let target_lease = store.lookup_tree(target_id)?.context("missing target")?;
        let fallback = store.mount_tree_protected(
            usize::MAX,
            target_lease,
            temp.path(),
            &[PathBuf::from("src")],
            &mut || Ok(()),
        )?;
        assert_eq!(fallback.overlay_bindings().count(), 0);
        assert_ne!(fallback.root(), cached_root);
        drop(fallback);
        drop(next_view);
        drop(first_view);
        assert!(matches!(
            store.evict_tree(first_id)?,
            Eviction::Removed { .. }
        ));
        Ok(())
    }

    #[test]
    fn unrelated_tree_expansion_preserves_inode_identity_and_directory_records() -> Result<()> {
        use std::os::unix::fs::DirEntryExt as _;
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("input");
        fs::create_dir_all(source.join("z-dir"))?;
        fs::write(source.join("z-dir/original"), b"source")?;
        fs::hard_link(source.join("z-dir/original"), source.join("z-dir/alias"))?;
        fs::write(source.join("z-dir/independent"), b"source")?;
        symlink("original", source.join("z-dir/symlink"))?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let before = store.capture_tree(&source)?.mount_readonly(temp.path())?;
        // Insert unrelated objects whose names sort before all of the
        // original entries, and modify the content of the original inode.
        fs::create_dir(source.join("a-directory"))?;
        fs::write(source.join("a-directory/member"), b"unrelated")?;
        fs::write(source.join("z-dir/original"), b"changed")?;
        let after = store.capture_tree(&source)?.mount_readonly(temp.path())?;
        let identities = |view: &MountedTree| -> Result<_> {
            let directory = view.root().join("z-dir");
            let mut numbers = BTreeMap::new();
            for entry in fs::read_dir(&directory)? {
                let entry = entry?;
                let metadata = fs::symlink_metadata(entry.path())?;
                assert_eq!(entry.ino(), metadata.ino());
                let statx = rustix::fs::statx(
                    CWD,
                    entry.path(),
                    AtFlags::SYMLINK_NOFOLLOW,
                    rustix::fs::StatxFlags::BASIC_STATS,
                )?;
                assert_eq!(statx.stx_ino, metadata.ino());
                numbers.insert(entry.file_name(), metadata.ino());
            }
            assert_eq!(
                numbers[OsStr::new("alias")],
                numbers[OsStr::new("original")]
            );
            assert_ne!(
                numbers[OsStr::new("independent")],
                numbers[OsStr::new("original")]
            );
            assert_ne!(
                numbers[OsStr::new("symlink")],
                numbers[OsStr::new("original")]
            );
            Ok((fs::metadata(directory)?.ino(), numbers))
        };
        assert_eq!(identities(&before)?, identities(&after)?);
        assert_eq!(fs::read(before.root().join("z-dir/original"))?, b"source");
        assert_eq!(fs::read(after.root().join("z-dir/original"))?, b"changed");
        Ok(())
    }

    #[test]
    fn retiring_idle_view_releases_cas_lease_with_external_mount_reference() -> Result<()> {
        verify_retirement_with_external_reference(|root| File::open(root).map_err(Into::into))
    }

    #[test]
    #[ignore = "requires real FUSE and unprivileged mount namespaces"]
    fn retiring_idle_view_releases_cas_lease_with_foreign_mount_namespace() -> Result<()> {
        use std::{
            io::BufRead as _,
            process::{Child, Command, Stdio},
        };
        struct Namespace(Child);
        impl Drop for Namespace {
            fn drop(&mut self) {
                // The namespace retains the mount, not an open FUSE file.
                // EOF terminates the child even if the eviction fails.
                drop(self.0.stdin.take());
                let _ = self.0.wait();
            }
        }
        verify_retirement_with_external_reference(|root| {
            let mut namespace = Namespace(Command::new("unshare")
                .args(["--user", "--map-root-user", "--mount", "--propagation", "private", "--", "/bin/sh", "-c", "[ \"$(cat \"$1/payload\")\" = immutable ] || exit 1; printf 'ready\\n'; read -r stop || :", "sh"])
                .arg(root)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?);
            let mut ready = String::new();
            std::io::BufReader::new(
                namespace
                    .0
                    .stdout
                    .take()
                    .context("missing namespace stdout")?,
            )
            .read_line(&mut ready)?;
            ensure!(
                ready == "ready\n",
                "foreign mount namespace failed to access retained view"
            );
            Ok(namespace)
        })
    }

    fn verify_retirement_with_external_reference<T>(
        retain: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir(&input)?;
        fs::write(input.join("payload"), b"immutable")?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let lease = store.capture_tree(&input)?;
        let id = lease.id();
        let mounted = store.mount_tree_protected(0, lease, temp.path(), &[], &mut || Ok(()))?;
        let root = mounted.root().to_owned();
        assert_eq!(fs::read(root.join("payload"))?, b"immutable");
        let retained = retain(&root)?;
        drop(mounted);
        let (done, completion) = std::sync::mpsc::channel();
        let evictor = store;
        let worker = std::thread::spawn(move || {
            let _ = done.send(evictor.evict_tree(id));
        });
        let result = completion.recv_timeout(Duration::from_secs(3));
        // Release the reference before joining even on regression, so the
        // test itself cannot deadlock when run against the old implementation.
        drop(retained);
        worker.join().expect("eviction worker panicked");
        assert!(matches!(result??, Eviction::Removed { .. }));
        assert!(!root.exists());
        Ok(())
    }

    #[test]
    fn completed_decoded_backing_is_independent_of_source_path() -> Result<()> {
        let temp = crate::store::immediate_allocation_tempdir()?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let bytes = b"shared immutable backing".repeat(4096);
        let stage = store.stage(bytes.as_slice())?;
        let blob = stage.reference();
        let tree =
            store.publish_tree_pinned(&NativeStore::blob_retention_manifest(blob)?, vec![stage])?;
        let first = FileBacking::open(&tree, blob)?;
        let source = store.inner.encoded_blob_path(blob.id);
        let moved = temp.path().join("moved-source");
        // The already admitted decoded bytes remain available to a second
        // execution view, even when the source name is unavailable.
        fs::rename(&source, &moved)?;
        let reopened = FileBacking::open(&tree, blob);
        fs::rename(&moved, &source)?;
        let reopened = reopened?;
        assert_eq!(
            reopened.read(blob.size, 0, u32::try_from(blob.size)?)?,
            bytes
        );
        let first_inode = first
            .file()?
            .context("missing first backing")?
            .metadata()?
            .ino();
        let second_inode = reopened
            .file()?
            .context("missing reopened backing")?
            .metadata()?
            .ino();
        assert_eq!(first_inode, second_inode);
        Ok(())
    }

    #[test]
    fn large_encoded_sparse_reads_do_not_materialize_full_file() -> Result<()> {
        let temp = crate::store::immediate_allocation_tempdir()?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        if store.physical_encoding() != crate::BlobEncoding::ZstdChunks {
            return Ok(());
        }
        let size = 64 * 1024 * 1024 + 1;
        let staged = store.stage(std::io::repeat(0x5a).take(size))?;
        let blob = staged.reference();
        let lease = store
            .publish_tree_pinned(&NativeStore::blob_retention_manifest(blob)?, vec![staged])?;
        let backing = FileBacking::open(&lease, blob)?;
        assert_eq!(backing.read(size, size - 3, 32)?, vec![0x5a; 3]);
        assert!(store.inner.decoded_spools.ready(blob)?.is_none());
        Ok(())
    }

    #[test]
    fn separate_immutable_views_share_decoded_backing_and_exact_file_bytes() -> Result<()> {
        let temp = crate::store::immediate_allocation_tempdir()?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let bytes = b"shared compiler bytes".repeat(32_768);
        let stage = store.stage(bytes.as_slice())?;
        let blob = stage.reference();
        let first =
            store.publish_tree_pinned(&NativeStore::blob_retention_manifest(blob)?, vec![stage])?;
        let mut other = NativeStore::blob_retention_manifest(blob)?;
        let entry = other
            .entries
            .remove(b"blob".as_slice())
            .context("retention file")?;
        other
            .entries
            .insert(TreePath::new(b"alias".to_vec())?, entry);
        let second = store.publish_tree_pinned(&other, Vec::new())?;
        let first = first.mount_readonly(temp.path())?;
        let second = second.mount_readonly(temp.path())?;
        assert_eq!(fs::read(first.root().join("blob"))?, bytes);
        let backing = store
            .inner
            .decoded_spools
            .ready(blob)?
            .context("missing decoded file")?;
        let metadata = backing.reader()?.metadata()?;
        assert_eq!(fs::read(second.root().join("alias"))?, bytes);
        let reused = store
            .inner
            .decoded_spools
            .ready(blob)?
            .context("lost decoded file")?;
        assert_eq!(reused.reader()?.metadata()?.ino(), metadata.ino());
        assert_eq!(reused.reader()?.metadata()?.dev(), metadata.dev());
        assert_eq!(fs::read(first.root().join("blob"))?, bytes);
        assert!(fs::metadata(first.root().join("absent")).is_err());
        assert!(fs::metadata(first.root().join("absent")).is_err());
        Ok(())
    }

    #[test]
    fn mounted_tree_exposes_decoded_data_hardlinks_symlinks_and_writable_scratch() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir_all(input.join("bin"))?;
        fs::create_dir_all(input.join("out"))?;
        let bytes = b"content-addressed-virtual-file
"
        .repeat(20_000);
        fs::write(input.join("bin/compiler"), &bytes)?;
        fs::set_permissions(
            input.join("bin/compiler"),
            fs::Permissions::from_mode(0o755),
        )?;
        fs::hard_link(input.join("bin/compiler"), input.join("bin/alias"))?;
        symlink("compiler", input.join("bin/link"))?;
        fs::hard_link(input.join("bin/link"), input.join("bin/link-alias"))?;
        fs::write(input.join("out/original"), b"untouched")?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let lease = store.capture_tree(&input)?;
        let mut mounted = lease.mount_readonly(temp.path())?;
        let root = mounted.root().to_owned();
        assert_eq!(fs::read(root.join("bin/compiler"))?, bytes);
        assert_eq!(fs::read(root.join("bin/link"))?, bytes);
        assert_eq!(
            fs::metadata(root.join("bin/alias"))?.ino(),
            fs::metadata(root.join("bin/compiler"))?.ino()
        );
        let metadata = rustix::fs::statx(
            CWD,
            root.join("bin/compiler").as_path(),
            AtFlags::empty(),
            rustix::fs::StatxFlags::BASIC_STATS,
        )?;
        assert_eq!(metadata.stx_size, bytes.len() as u64);
        assert_eq!(
            metadata.stx_ino,
            fs::metadata(root.join("bin/alias"))?.ino()
        );
        assert_eq!(metadata.stx_nlink, 2);
        assert_eq!(fs::read_link(root.join("bin/link"))?, Path::new("compiler"));
        assert_eq!(
            fs::read_link(root.join("bin/link-alias"))?,
            Path::new("compiler")
        );
        assert_eq!(
            fs::symlink_metadata(root.join("bin/link"))?.ino(),
            fs::symlink_metadata(root.join("bin/link-alias"))?.ino()
        );
        assert_eq!(
            fs::symlink_metadata(root.join("bin/link-alias"))?.nlink(),
            2
        );
        assert_eq!(
            fs::metadata(root.join("bin/compiler"))?.mode() & 0o777,
            0o755
        );
        assert!(fs::write(root.join("bin/compiler"), b"bad").is_err());
        mounted.mark_writable(Path::new("out"), &mut || Ok(()))?;
        let writable = mounted.writable_path(Path::new("out"))?.to_owned();
        assert_eq!(fs::read(writable.join("original"))?, b"untouched");
        fs::write(writable.join("new"), b"build-output")?;
        assert_eq!(fs::read(writable.join("new"))?, b"build-output");
        assert!(!root.join("out/new").exists());
        assert_eq!(fs::read(root.join("out/original"))?, b"untouched");
        drop(mounted);
        assert!(!root.exists());
        Ok(())
    }

    #[test]
    fn writable_copy_preserves_unreadable_empty_directory_members() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("src");
        let target = temp.path().join("dst");
        fs::create_dir(&source)?;
        let member = source.join("members-only");
        fs::write(&member, [])?;
        fs::set_permissions(&member, fs::Permissions::from_mode(0o000))?;
        copy_directory(&source, &target, &mut BTreeMap::new(), &mut || Ok(()))?;
        let metadata = fs::symlink_metadata(target.join("members-only"))?;
        assert!(metadata.is_file());
        assert_eq!(metadata.len(), 0);
        assert_eq!(metadata.mode() & 0o777, 0);
        Ok(())
    }

    #[test]
    fn writable_tree_preserves_symlink_inode_groups() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir_all(input.join("src/nested"))?;
        let source = input.join("src");
        symlink("target", source.join("alias"))?;
        fs::hard_link(source.join("alias"), source.join("nested/alias"))?;
        symlink("target", source.join("independent"))?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let lease = store.capture_tree(&input)?;
        let mut mounted = lease.mount_readonly(temp.path())?;
        mounted.mark_writable(Path::new("src"), &mut || Ok(()))?;
        let scratch = mounted.writable_path(Path::new("src"))?;
        let first = fs::symlink_metadata(scratch.join("alias"))?;
        let second = fs::symlink_metadata(scratch.join("nested/alias"))?;
        let independent = fs::symlink_metadata(scratch.join("independent"))?;
        assert_eq!(first.ino(), second.ino());
        assert_eq!(first.nlink(), 2);
        assert_ne!(first.ino(), independent.ino());
        fs::remove_file(scratch.join("nested/alias"))?;
        assert_eq!(fs::symlink_metadata(scratch.join("alias"))?.nlink(), 1);
        assert_eq!(fs::symlink_metadata(source.join("alias"))?.nlink(), 2);
        Ok(())
    }

    #[test]
    fn concurrent_source_versions_bind_independent_immutable_files() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let input = temporary.path().join("input");
        fs::create_dir_all(input.join("src"))?;
        fs::write(input.join("src/source"), b"original")?;
        let store = NativeStore::open(&temporary.path().join("store"))?;
        let original = capture_with_stable_headers(&store, &input, "src", 64)?;
        let mut manifest = original.manifest().clone();
        let base_view =
            store.mount_tree_protected(usize::MAX, original, temporary.path(), &[], &mut || {
                Ok(())
            })?;
        let shared_root = base_view.root().to_owned();
        let name = TreePath::new(b"src/source".to_vec())?;
        let mut variants = Vec::new();
        for index in 0..8 {
            let bytes = format!("independent version {index}").into_bytes();
            let staged = store.stage(bytes.as_slice())?;
            let metadata = match manifest.entries.get(&name) {
                Some(TreeEntry::File { metadata, .. }) => *metadata,
                _ => anyhow::bail!("missing source file"),
            };
            manifest.entries.insert(
                name.clone(),
                TreeEntry::File {
                    blob: staged.reference(),
                    metadata,
                },
            );
            let id = store.publish_tree(&manifest, vec![staged])?;
            variants.push((id, bytes));
        }
        let scratch = temporary.path();
        std::thread::scope(|scope| -> Result<()> {
            let handles = variants
                .iter()
                .map(|(id, bytes)| {
                    let store = &store;
                    let shared_root = &shared_root;
                    scope.spawn(move || -> Result<()> {
                        let lease = store.lookup_tree(*id)?.context("variant missing")?;
                        let mounted = store.mount_tree_protected(
                            usize::MAX,
                            lease,
                            scratch,
                            &[],
                            &mut || Ok(()),
                        )?;
                        assert_eq!(mounted.root(), shared_root);
                        let changed = mounted.overlay_bindings().collect::<Vec<_>>();
                        assert_eq!(changed.len(), 1);
                        assert_eq!(fs::read(changed[0].1)?, *bytes);
                        assert_eq!(fs::read(shared_root.join("src/source"))?, b"original");
                        Ok(())
                    })
                })
                .collect::<Vec<_>>();
            for handle in handles {
                handle.join().expect("overlay thread panicked")?;
            }
            Ok(())
        })?;
        verify_stable_headers(&shared_root, "src", 64)?;
        drop(base_view);
        Ok(())
    }

    /// Exercise compressed views on both ordinary and ZFS backing filesystems.
    #[test]
    fn changing_directory_members_reuses_unaffected_tree_and_preserves_inodes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        verify_directory_view(temp.path())?;
        let current = std::env::current_dir()?;
        if crate::store::is_native_zfs(&current)? {
            let zfs = tempfile::tempdir_in(current)?;
            verify_directory_view(zfs.path())?;
        }
        Ok(())
    }

    fn verify_directory_view(parent: &Path) -> Result<()> {
        let input = parent.join("input");
        let work = input.join("src/work");
        fs::create_dir_all(&work)?;
        fs::create_dir_all(input.join("out"))?;
        fs::create_dir_all(input.join("stable"))?;
        fs::write(work.join("source"), b"first")?;
        fs::hard_link(work.join("source"), work.join("alias"))?;
        fs::write(work.join("removed"), b"old")?;
        symlink("source", work.join("sym"))?;
        let store = NativeStore::open(&parent.join("store"))?;
        let original = capture_with_stable_headers(&store, &input, "stable", 96)?;
        let old_id = original.id();
        let base = store.mount_tree_protected(usize::MAX, original, parent, &[], &mut || Ok(()))?;
        let base_root = base.root().to_owned();

        fs::write(work.join("source"), b"second")?;
        fs::remove_file(work.join("removed"))?;
        fs::write(work.join("added"), b"new")?;
        fs::remove_file(work.join("sym"))?;
        symlink("added", work.join("sym"))?;
        let newer = capture_with_stable_headers(&store, &input, "stable", 96)?;
        let newer_id = newer.id();
        assert_ne!(old_id, newer_id);
        let mut view = store.mount_tree_protected(
            usize::MAX,
            newer,
            parent,
            &[PathBuf::from("out")],
            &mut || Ok(()),
        )?;
        assert_eq!(view.root(), base_root);
        verify_stable_headers(&base_root, "stable", 96)?;
        let bindings = view.overlay_bindings().collect::<Vec<_>>();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].0, &TreePath::new(b"src/work".to_vec())?);
        let replacement = bindings[0].1;
        assert!(replacement.is_dir());
        assert_eq!(fs::read(replacement.join("source"))?, b"second");
        assert_eq!(fs::read(replacement.join("alias"))?, b"second");
        assert_eq!(fs::read_link(replacement.join("sym"))?, Path::new("added"));
        assert_eq!(fs::read(replacement.join("added"))?, b"new");
        assert!(!replacement.join("removed").exists());
        assert_eq!(
            fs::metadata(replacement.join("source"))?.ino(),
            fs::metadata(replacement.join("alias"))?.ino()
        );
        assert_eq!(fs::metadata(replacement.join("source"))?.nlink(), 2);
        assert_eq!(fs::read(base_root.join("src/work/source"))?, b"first");
        assert!(base_root.join("src/work/removed").exists());
        assert!(!base_root.join("src/work/added").exists());
        assert_eq!(store.evict_tree(old_id)?, Eviction::Pinned);
        assert_eq!(store.evict_tree(newer_id)?, Eviction::Pinned);
        let stats = view
            .overlay_stats()
            .context("missing materialization counters")?;
        assert_eq!(stats.cloned_files, 0);
        assert_eq!(stats.copied_files, 2);
        view.mark_writable(Path::new("out"), &mut || Ok(()))?;
        fs::write(
            view.writable_path(Path::new("out"))?.join("private"),
            b"private",
        )?;
        assert!(!base_root.join("out/private").exists());
        drop(view);
        drop(base);
        assert!(matches!(
            store.evict_tree(old_id)?,
            Eviction::Removed { .. }
        ));
        Ok(())
    }

    #[test]
    fn concurrent_directory_topology_variants_keep_private_inode_groups() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        let work = input.join("src/work");
        fs::create_dir_all(&work)?;
        fs::create_dir_all(input.join("headers"))?;
        fs::write(work.join("source"), b"unchanged")?;
        fs::hard_link(work.join("source"), work.join("alias"))?;
        fs::write(work.join("removed"), b"obsolete")?;
        symlink("source", work.join("selected"))?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let base = capture_with_stable_headers(&store, &input, "headers", 64)?;
        let source = base.manifest().clone();
        let cached =
            store.mount_tree_protected(usize::MAX, base, temp.path(), &[], &mut || Ok(()))?;
        let cached_root = cached.root().to_owned();
        let mut variants = Vec::new();
        let source_name = TreePath::new(b"src/work/source".to_vec())?;
        let referent = match source.entries.get(&source_name) {
            Some(TreeEntry::File { .. }) => &source_name,
            Some(TreeEntry::Hardlink(target)) => target,
            _ => anyhow::bail!("captured source must be a regular file or hardlink"),
        };
        let metadata = match source.entries.get(referent) {
            Some(TreeEntry::File { metadata, .. }) => *metadata,
            _ => anyhow::bail!("captured hardlink referent missing"),
        };
        for index in 0..8 {
            let mut manifest = source.clone();
            let content = format!("generated variant {index}").into_bytes();
            let blob = store.stage(content.as_slice())?;
            let name = format!("variant-{index}");
            manifest
                .entries
                .remove(&TreePath::new(b"src/work/removed".to_vec())?);
            manifest.entries.insert(
                TreePath::new(format!("src/work/{name}").into_bytes())?,
                TreeEntry::File {
                    blob: blob.reference(),
                    metadata,
                },
            );
            manifest.entries.insert(
                TreePath::new(b"src/work/selected".to_vec())?,
                TreeEntry::Symlink {
                    target: name.as_bytes().to_vec(),
                    modified: TreeTimestamp {
                        seconds: 123,
                        nanoseconds: 0,
                    },
                },
            );
            let id = store.publish_tree(&manifest, vec![blob])?;
            variants.push((id, name, content));
        }
        let scratch = temp.path();
        std::thread::scope(|scope| -> Result<()> {
            let handles = variants
                .iter()
                .map(|(id, name, content)| {
                    let store = &store;
                    let cached_root = &cached_root;
                    scope.spawn(move || -> Result<()> {
                        let target = store.lookup_tree(*id)?.context("missing variant")?;
                        let view = store.mount_tree_protected(
                            usize::MAX,
                            target,
                            scratch,
                            &[],
                            &mut || Ok(()),
                        )?;
                        assert_eq!(view.root(), cached_root);
                        let bindings = view.overlay_bindings().collect::<Vec<_>>();
                        assert_eq!(bindings.len(), 1);
                        let dir = bindings[0].1;
                        assert_eq!(fs::read(dir.join(name))?, *content);
                        assert_eq!(fs::read_link(dir.join("selected"))?, Path::new(name));
                        assert!(!dir.join("removed").exists());
                        assert_eq!(
                            fs::metadata(dir.join("source"))?.ino(),
                            fs::metadata(dir.join("alias"))?.ino()
                        );
                        assert_eq!(fs::metadata(dir.join("source"))?.nlink(), 2);
                        assert!(matches!(store.evict_tree(*id)?, Eviction::Pinned));
                        Ok(())
                    })
                })
                .collect::<Vec<_>>();
            for task in handles {
                task.join().expect("directory overlay thread panicked")?;
            }
            Ok(())
        })?;
        assert_eq!(
            fs::read_link(cached_root.join("src/work/selected"))?,
            Path::new("source")
        );
        verify_stable_headers(&cached_root, "headers", 64)?;
        drop(cached);
        Ok(())
    }

    #[test]
    fn cached_compressed_view_copies_only_writable_subtree_and_isolates_builds() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir_all(input.join("out"))?;
        fs::create_dir_all(input.join("bin"))?;
        fs::write(input.join("bin/tool"), b"immutable compiler binary")?;
        fs::write(input.join("out/source"), b"unmodified")?;
        let member = input.join("out/member");
        fs::write(&member, b"")?;
        fs::set_permissions(
            &member,
            fs::Permissions::from_mode(TreeMetadata::MEMBERSHIP_FILE.mode),
        )?;
        fs::hard_link(input.join("out/source"), input.join("out/alias"))?;
        symlink("../bin/tool", input.join("out/tool-link"))?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let lease = store.capture_tree(&input)?;
        let id = lease.id();
        let scratch_one = temp.path().join("action-one");
        let scratch_two = temp.path().join("action-two");
        fs::create_dir(&scratch_one)?;
        fs::create_dir(&scratch_two)?;
        let mut first =
            store.mount_tree_protected(usize::MAX, lease, &scratch_one, &[], &mut || Ok(()))?;
        let root = first.root().to_owned();
        let cached_tool_inode = fs::metadata(root.join("bin/tool"))?.ino();
        let lease = store.lookup_tree(id)?.context("missing compressed tree")?;
        let mut second =
            store.mount_tree_protected(usize::MAX, lease, &scratch_two, &[], &mut || Ok(()))?;
        assert_eq!(root, second.root(), "immutable FUSE tree should be shared");
        assert_eq!(
            fs::metadata(second.root().join("bin/tool"))?.ino(),
            cached_tool_inode
        );

        first.mark_writable(Path::new("out"), &mut || Ok(()))?;
        second.mark_writable(Path::new("out"), &mut || Ok(()))?;
        assert!(first.private_tree.is_none());
        assert!(second.private_tree.is_none());
        let first_out = first.writable_path(Path::new("out"))?.to_owned();
        let second_out = second.writable_path(Path::new("out"))?.to_owned();
        assert_ne!(first_out, second_out);
        assert_eq!(fs::read(first_out.join("member"))?, b"");
        assert_eq!(
            fs::metadata(first_out.join("member"))?.mode() & 0o777,
            TreeMetadata::MEMBERSHIP_FILE.mode
        );
        assert_ne!(
            fs::metadata(root.join("out/source"))?.ino(),
            fs::metadata(first_out.join("source"))?.ino()
        );
        assert_eq!(
            fs::metadata(first_out.join("source"))?.ino(),
            fs::metadata(first_out.join("alias"))?.ino()
        );
        assert_eq!(
            fs::read_link(first_out.join("tool-link"))?,
            Path::new("../bin/tool")
        );
        fs::write(first_out.join("source"), b"first action")?;
        fs::write(second_out.join("source"), b"second action")?;
        assert_eq!(fs::read(root.join("out/source"))?, b"unmodified");
        assert_eq!(fs::read(first_out.join("alias"))?, b"first action");
        assert_eq!(fs::read(second_out.join("source"))?, b"second action");
        assert_eq!(
            fs::read(root.join("bin/tool"))?,
            b"immutable compiler binary"
        );
        drop(first);
        drop(second);
        assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        assert!(!root.exists(), "eviction drops the cached FUSE tree");
        Ok(())
    }

    #[test]
    fn hardlinks_crossing_output_mounts_keep_one_private_tree_inode_group() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir_all(input.join("out"))?;
        fs::create_dir_all(input.join("lib"))?;
        fs::write(input.join("lib/shared"), b"before")?;
        fs::hard_link(input.join("lib/shared"), input.join("out/alias"))?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let lease = store.capture_tree(&input)?;
        let mut mounted =
            store.mount_tree_protected(usize::MAX, lease, temp.path(), &[], &mut || Ok(()))?;
        let immutable_root = mounted.root().to_owned();
        mounted.mark_writable(Path::new("out"), &mut || Ok(()))?;
        assert!(
            mounted.private_tree.is_some(),
            "cross-mount hardlinks need one private materialized tree"
        );
        let private_root = mounted.root().to_owned();
        assert_ne!(private_root, immutable_root);
        let output = mounted.writable_path(Path::new("out"))?.to_owned();
        assert_eq!(
            fs::metadata(private_root.join("lib/shared"))?.ino(),
            fs::metadata(output.join("alias"))?.ino()
        );
        fs::write(output.join("alias"), b"modified")?;
        assert_eq!(fs::read(private_root.join("lib/shared"))?, b"modified");
        assert_eq!(fs::read(immutable_root.join("lib/shared"))?, b"before");
        drop(mounted);
        assert!(!private_root.exists());
        Ok(())
    }

    #[test]
    fn private_cross_boundary_hardlinks_materialize_the_target_not_the_cached_base() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        for name in ["out", "lib", "src"] {
            fs::create_dir_all(input.join(name))?;
        }
        fs::write(input.join("lib/shared"), b"original")?;
        fs::hard_link(input.join("lib/shared"), input.join("out/alias"))?;
        fs::write(input.join("src/source"), b"first")?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let lease = store.capture_tree(&input)?;
        let base =
            store.mount_tree_protected(usize::MAX, lease, temp.path(), &[], &mut || Ok(()))?;
        let root = base.root().to_owned();

        // Preserve the directory metadata so only one immutable regular file
        // changes and the target can reuse the original FUSE mount.
        fs::write(input.join("src/source"), b"second")?;
        let lease = store.capture_tree(&input)?;
        let mut target = store.mount_tree_protected(
            usize::MAX,
            lease,
            temp.path(),
            &[PathBuf::from("out")],
            &mut || Ok(()),
        )?;
        assert_eq!(target.root(), root);
        assert_eq!(target.overlay_bindings().count(), 1);
        target.mark_writable(Path::new("out"), &mut || Ok(()))?;
        assert!(target.private_tree.is_some());
        assert_ne!(target.root(), root);
        assert_eq!(target.overlay_bindings().count(), 0);
        assert_eq!(fs::read(target.root().join("src/source"))?, b"second");
        let writable = target.writable_path(Path::new("out"))?;
        fs::write(writable.join("alias"), b"private")?;
        assert_eq!(fs::read(target.root().join("lib/shared"))?, b"private");
        assert_eq!(
            fs::metadata(writable.join("alias"))?.ino(),
            fs::metadata(target.root().join("lib/shared"))?.ino()
        );
        assert_eq!(fs::read(root.join("lib/shared"))?, b"original");
        assert_eq!(fs::read(root.join("src/source"))?, b"first");
        Ok(())
    }

    #[test]
    fn cached_readonly_mount_keeps_inode_and_releases_pins_on_eviction() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir_all(&input)?;
        fs::write(input.join("artifact"), b"generated compiler output")?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let first_lease = store.capture_tree(&input)?;
        let id = first_lease.id();

        let scratch_one = temp.path().join("build-one");
        let scratch_two = temp.path().join("build-two");
        fs::create_dir(&scratch_one)?;
        fs::create_dir(&scratch_two)?;
        let first =
            store
                .mount_tree_protected(usize::MAX, first_lease, &scratch_one, &[], &mut || Ok(()))?;
        let root = first.root().to_owned();
        let ino = fs::metadata(root.join("artifact"))?.ino();
        let descriptor = File::open(root.join("artifact"))?;
        for _ in 0..2 {
            assert_eq!(
                rustix::termios::tcgetattr(&descriptor).unwrap_err(),
                rustix::io::Errno::NOTTY
            );
        }
        drop(descriptor);
        assert_eq!(
            fs::read(root.join("artifact"))?,
            b"generated compiler output"
        );
        let second_lease = store.lookup_tree(id)?.context("tree not indexed")?;
        let second =
            store.mount_tree_protected(usize::MAX, second_lease, &scratch_two, &[], &mut || {
                Ok(())
            })?;
        assert_eq!(root, second.root());
        assert_eq!(fs::metadata(second.root().join("artifact"))?.ino(), ino);
        assert_eq!(store.evict_tree(id)?, Eviction::Pinned);

        drop(first);
        drop(second);
        assert!(root.exists(), "cache should retain the warm read-only view");
        assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        assert!(!root.exists(), "eviction must unmount the inactive view");
        Ok(())
    }
}
