//! Read-only projection of already verified registry archive manifests.
//!
//! Registry source inodes are virtual: unlike writable intermediate outputs,
//! they have no backing path to detach, replace or mutate. Publication inserts
//! one complete package atomically. Data opens share the intermediate mount's
//! bounded verified spool cache, including in-flight acquisition.
use super::{
    Arc, BTreeMap, Config, Duration, Errno, FileAttr, FileExt, FileHandle, FileType, FuseSession,
    Generation, INodeNo, IntermediateReference, IntermediateState, MountOption, Mutex, OsStr,
    OsString, Path, PathBuf, REFERENCE_XATTR, ReferenceObservation, Result, SESSION_XATTR, Spool,
    SystemTime, ensure, fs_error, lock, missing, unix_time,
};
use crate::{BlobRef, RegistryProjection, TreeEntry, TreeMetadata};
use anyhow::Context;
use fuser::{
    Filesystem, FopenFlags, LockOwner, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatx, ReplyXattr, Request, StatxMask,
};
use std::os::unix::ffi::OsStrExt;

// Package nodes cannot change after publication. Only the root's membership
// changes while resolution is importing other packages.
const IMMUTABLE_TTL: Duration = Duration::from_secs(3600);

struct Entry {
    parent: INodeNo,
    metadata: TreeMetadata,
    data: EntryData,
}

enum EntryData {
    Directory(BTreeMap<OsString, INodeNo>),
    File(ReferenceObservation),
}

impl Entry {
    const fn directory(parent: INodeNo, metadata: TreeMetadata) -> Self {
        Self {
            parent,
            metadata,
            data: EntryData::Directory(BTreeMap::new()),
        }
    }

    const fn kind(&self) -> FileType {
        match self.data {
            EntryData::Directory(_) => FileType::Directory,
            EntryData::File(_) => FileType::RegularFile,
        }
    }

    fn children(&self) -> Result<&BTreeMap<OsString, INodeNo>> {
        match &self.data {
            EntryData::Directory(children) => Ok(children),
            EntryData::File(_) => Err(rustix::io::Errno::NOTDIR.into()),
        }
    }

    fn children_mut(&mut self) -> Result<&mut BTreeMap<OsString, INodeNo>> {
        match &mut self.data {
            EntryData::Directory(children) => Ok(children),
            EntryData::File(_) => Err(rustix::io::Errno::NOTDIR.into()),
        }
    }
}

type DirectoryEntries = Arc<Vec<(INodeNo, FileType, OsString)>>;

enum Handle {
    File(INodeNo, Arc<Spool>),
    Directory(INodeNo, DirectoryEntries),
}

struct Namespace {
    nodes: BTreeMap<INodeNo, Entry>,
    package_roots: BTreeMap<INodeNo, crate::RegistrySourceRef>,
    handles: BTreeMap<FileHandle, Handle>,
    next_inode: u64,
    next_handle: u64,
    uid: u32,
    gid: u32,
}

impl Namespace {
    fn new() -> Self {
        Self {
            nodes: BTreeMap::from([(
                INodeNo::ROOT,
                Entry::directory(INodeNo::ROOT, TreeMetadata::COMPILER_DIRECTORY),
            )]),
            handles: BTreeMap::new(),
            package_roots: BTreeMap::new(),
            next_inode: 2,
            next_handle: 1,
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        }
    }

    fn node(&self, ino: INodeNo) -> Result<&Entry> {
        self.nodes.get(&ino).ok_or_else(missing)
    }

    fn attr(&self, ino: INodeNo) -> Result<FileAttr> {
        let entry = self.node(ino)?;
        let time = unix_time(
            entry.metadata.modified.seconds,
            i64::from(entry.metadata.modified.nanoseconds),
        )?;
        let (size, links) = match &entry.data {
            EntryData::File(observation) => (observation.reference.blob.size, 1),
            EntryData::Directory(children) => (
                0,
                2 + u32::try_from(
                    children
                        .values()
                        .filter(|&&child| {
                            self.nodes
                                .get(&child)
                                .is_some_and(|node| node.kind() == FileType::Directory)
                        })
                        .count(),
                )?,
            ),
        };
        Ok(FileAttr {
            ino,
            size,
            blocks: 0,
            atime: time,
            mtime: time,
            ctime: time,
            crtime: SystemTime::UNIX_EPOCH,
            kind: entry.kind(),
            perm: u16::try_from(entry.metadata.mode)?,
            nlink: links,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }

    fn publish(&mut self, name: &OsStr, projection: &RegistryProjection) -> Result<()> {
        ensure!(
            !self.node(INodeNo::ROOT)?.children()?.contains_key(name),
            "registry package already published"
        );
        // Construct the complete package before altering the visible namespace.
        let mut next = self.next_inode;
        let mut allocate = || -> Result<INodeNo> {
            let ino = INodeNo(next);
            next = next.checked_add(1).context("registry inode overflow")?;
            Ok(ino)
        };
        let wrapper = allocate()?;
        let mut nodes = BTreeMap::from([(
            wrapper,
            Entry::directory(INodeNo::ROOT, projection.manifest().root),
        )]);
        let mut paths = BTreeMap::<&[u8], INodeNo>::from([(&b""[..], wrapper)]);
        for (path, entry) in &projection.manifest().entries {
            let (parent, name) = path.parent_and_name();
            let parent = *paths
                .get(parent)
                .context("registry entry lacks its parent")?;
            let ino = allocate()?;
            let node = match entry {
                TreeEntry::Directory(metadata) => Entry::directory(parent, *metadata),
                TreeEntry::File { blob, metadata } => Entry {
                    parent,
                    metadata: *metadata,
                    data: EntryData::File(ReferenceObservation::new(IntermediateReference {
                        session: projection.session(),
                        blob: *blob,
                    })),
                },
                _ => anyhow::bail!("unsupported registry entry"),
            };
            nodes
                .get_mut(&parent)
                .context("registry parent missing")?
                .children_mut()?
                .insert(OsStr::from_bytes(name).to_owned(), ino);
            paths.insert(path.as_bytes(), ino);
            nodes.insert(ino, node);
        }
        // Only the archive root, not its publication wrapper or an arbitrary
        // directory underneath it, represents a complete package declaration.
        let stem = projection
            .root()
            .file_name()
            .context("missing registry stem")?;
        let root = *paths.get(stem.as_bytes()).context("missing archive root")?;
        self.package_roots.insert(
            root,
            crate::RegistrySourceRef {
                session: projection.session(),
                receipt: projection.receipt(),
            },
        );
        self.nodes.append(&mut nodes);
        self.nodes
            .get_mut(&INodeNo::ROOT)
            .context("registry root missing")?
            .children_mut()?
            .insert(name.to_owned(), wrapper);
        self.next_inode = next;
        Ok(())
    }

    fn handle(&mut self, handle: Handle) -> Result<FileHandle> {
        let id = FileHandle(self.next_handle);
        self.next_handle = self
            .next_handle
            .checked_add(1)
            .context("registry handle overflow")?;
        self.handles.insert(id, handle);
        Ok(id)
    }

    fn directory(&self, ino: INodeNo) -> Result<DirectoryEntries> {
        let node = self.node(ino)?;
        let mut entries = vec![
            (ino, FileType::Directory, ".".into()),
            (node.parent, FileType::Directory, "..".into()),
        ];
        for (name, &child) in node.children()? {
            entries.push((child, self.node(child)?.kind(), name.clone()));
        }
        Ok(Arc::new(entries))
    }
}

/// The mount owner alone publishes registry manifests. Filesystem clients
/// cannot create, detach, or rename the inodes through the read-only mount.
#[derive(Clone)]
pub struct RegistryPublisher {
    root: PathBuf,
    namespace: Arc<Mutex<Namespace>>,
    state: Arc<IntermediateState>,
}

impl RegistryPublisher {
    /// Absolute namespace root, outside the mutable intermediate mount.
    #[must_use = "retains the registry projection"]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Publish an authorized immutable archive snapshot at its exact root.
    /// # Errors
    /// Invalid mount location, foreign lease, authorization failure, or a
    /// duplicate projection. Failed publication exposes no partial package.
    pub fn publish(&self, projection: &RegistryProjection) -> Result<()> {
        ensure!(
            projection.session() == self.state.session,
            "registry projection belongs to another lease"
        );
        let relative = projection.root().strip_prefix(&self.root)?;
        let mut parts = relative.components();
        let (Some(std::path::Component::Normal(name)), Some(std::path::Component::Normal(_)), None) =
            (parts.next(), parts.next(), parts.next())
        else {
            anyhow::bail!("registry projection must have package and archive root components");
        };
        for (&id, &size) in projection.verified().blobs() {
            self.state.content.authorize(IntermediateReference {
                session: self.state.session,
                blob: BlobRef { id, size },
            })?;
        }
        lock(&self.namespace)?.publish(name, projection)
    }
}

pub struct RegistryMount {
    _session: FuseSession,
    publisher: RegistryPublisher,
}

impl RegistryMount {
    #[must_use = "retains the registry projection"]
    pub fn publisher(&self) -> RegistryPublisher {
        self.publisher.clone()
    }
}

struct RegistryFs {
    namespace: Arc<Mutex<Namespace>>,
    state: Arc<IntermediateState>,
    runtime: tokio::runtime::Handle,
}

impl Filesystem for RegistryFs {
    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let result = (|| {
            let namespace = lock(&self.namespace)?;
            let ino = *namespace
                .node(parent)?
                .children()?
                .get(name)
                .ok_or_else(missing)?;
            namespace.attr(ino)
        })();
        match result {
            Ok(attr) => reply.entry(&IMMUTABLE_TTL, &attr, Generation(0)),
            Err(error) => reply.error(fs_error(&error)),
        }
    }

    fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        let ttl = if ino == INodeNo::ROOT {
            Duration::ZERO
        } else {
            IMMUTABLE_TTL
        };
        match lock(&self.namespace).and_then(|namespace| namespace.attr(ino)) {
            Ok(attr) => reply.attr(&ttl, &attr),
            Err(error) => reply.error(fs_error(&error)),
        }
    }

    fn statx(
        &self,
        _: &Request,
        ino: INodeNo,
        _: Option<FileHandle>,
        _: u32,
        _: StatxMask,
        reply: ReplyStatx,
    ) {
        let ttl = if ino == INodeNo::ROOT {
            Duration::ZERO
        } else {
            IMMUTABLE_TTL
        };
        match lock(&self.namespace).and_then(|namespace| namespace.attr(ino)) {
            Ok(attr) => reply.statx(&ttl, &attr.into()),
            Err(error) => reply.error(fs_error(&error)),
        }
    }

    fn open(&self, _: &Request, ino: INodeNo, flags: OpenFlags, _: bool, reply: ReplyOpen) {
        if flags.0 & (libc::O_ACCMODE | libc::O_TRUNC) != libc::O_RDONLY {
            reply.error(Errno::EROFS);
            return;
        }
        let result = lock(&self.namespace).and_then(|namespace| match namespace.node(ino)?.data {
            EntryData::File(observation) => Ok(observation.reference.blob),
            EntryData::Directory(_) => Err(rustix::io::Errno::ISDIR.into()),
        });
        let blob = match result {
            Ok(blob) => blob,
            Err(error) => {
                reply.error(fs_error(&error));
                return;
            }
        };
        let namespace = Arc::clone(&self.namespace);
        let finish = move |result: Result<Arc<Spool>>| match result
            .and_then(|spool| lock(&namespace)?.handle(Handle::File(ino, spool)))
        {
            Ok(handle) => reply.opened(handle, FopenFlags::FOPEN_KEEP_CACHE),
            Err(error) => reply.error(fs_error(&error)),
        };
        match self.state.spools.ready(blob) {
            Ok(Some(spool)) => finish(Ok(spool)),
            Ok(None) => {
                let state = Arc::clone(&self.state);
                drop(self.runtime.spawn(async move {
                    finish(
                        state
                            .spool(IntermediateReference {
                                session: state.session,
                                blob,
                            })
                            .await,
                    );
                }));
            }
            Err(error) => finish(Err(error)),
        }
    }

    fn read(
        &self,
        _: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let result = (|| {
            let spool = match lock(&self.namespace)?.handles.get(&fh) {
                Some(Handle::File(owner, spool)) if *owner == ino => Arc::clone(spool),
                _ => return Err(rustix::io::Errno::BADF.into()),
            };
            let mut bytes = vec![0; size as usize];
            let read = spool.reader()?.read_at(&mut bytes, offset)?;
            bytes.truncate(read);
            Ok(bytes)
        })();
        match result {
            Ok(bytes) => reply.data(&bytes),
            Err(error) => reply.error(fs_error(&error)),
        }
    }

    fn release(
        &self,
        _: &Request,
        _: INodeNo,
        fh: FileHandle,
        _: OpenFlags,
        _: Option<LockOwner>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        match lock(&self.namespace) {
            Ok(mut namespace) => {
                namespace.handles.remove(&fh);
                reply.ok();
            }
            Err(error) => reply.error(fs_error(&error)),
        }
    }

    fn flush(&self, _: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        reply.ok();
    }

    fn opendir(&self, _: &Request, ino: INodeNo, _: OpenFlags, reply: ReplyOpen) {
        let result = (|| {
            let mut namespace = lock(&self.namespace)?;
            let entries = namespace.directory(ino)?;
            namespace.handle(Handle::Directory(ino, entries))
        })();
        match result {
            Ok(handle) => reply.opened(handle, FopenFlags::empty()),
            Err(error) => reply.error(fs_error(&error)),
        }
    }

    fn readdir(
        &self,
        _: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let result = lock(&self.namespace).and_then(|namespace| match namespace.handles.get(&fh) {
            Some(Handle::Directory(owner, entries)) if *owner == ino => Ok(Arc::clone(entries)),
            _ => Err(rustix::io::Errno::BADF.into()),
        });
        match result {
            Ok(entries) => {
                for (index, (ino, kind, name)) in entries
                    .iter()
                    .enumerate()
                    .skip(usize::try_from(offset).unwrap_or(usize::MAX))
                {
                    if reply.add(*ino, index as u64 + 1, *kind, name) {
                        break;
                    }
                }
                reply.ok();
            }
            Err(error) => reply.error(fs_error(&error)),
        }
    }

    fn releasedir(&self, _: &Request, _: INodeNo, fh: FileHandle, _: OpenFlags, reply: ReplyEmpty) {
        match lock(&self.namespace) {
            Ok(mut namespace) => {
                namespace.handles.remove(&fh);
                reply.ok();
            }
            Err(error) => reply.error(fs_error(&error)),
        }
    }

    fn getxattr(&self, _: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let result = lock(&self.namespace).and_then(|namespace| match &namespace.node(ino)?.data {
            EntryData::Directory(_) if name == super::PACKAGE_XATTR => {
                let package = namespace
                    .package_roots
                    .get(&ino)
                    .ok_or(rustix::io::Errno::NODATA)?;
                Ok(sccache_binary_codec::encoding().encode(package)?)
            }
            EntryData::Directory(_) if name == SESSION_XATTR => Ok(self.state.session.0.to_vec()),
            EntryData::File(observation) if name == REFERENCE_XATTR => {
                Ok(observation.encode().to_vec())
            }
            _ => Err(rustix::io::Errno::NODATA.into()),
        });
        super::operations::xattr_reply(reply, size, result);
    }
}

pub(super) fn mount(
    root: &Path,
    state: Arc<IntermediateState>,
    runtime: tokio::runtime::Handle,
) -> Result<RegistryMount> {
    let root = root.canonicalize()?;
    let namespace = Arc::new(Mutex::new(Namespace::new()));
    let publisher = RegistryPublisher {
        root: root.clone(),
        namespace: Arc::clone(&namespace),
        state: Arc::clone(&state),
    };
    let fs = RegistryFs {
        namespace,
        state,
        runtime,
    };
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName("sccache-registry".into()),
        MountOption::RO,
        MountOption::DefaultPermissions,
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::Exec,
        MountOption::NoAtime,
    ];
    config.n_threads = Some(4);
    let session = FuseSession::mount(fs, &root, &config)
        .with_context(|| format!("mount immutable registry at {}", root.display()))?;
    Ok(RegistryMount {
        _session: session,
        publisher,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ContentId, PackageCompression, PackageIdentity, PackageReceipt, PackageSource,
        RetainedPackage, TreeManifest, TreePath, wire::Ticket,
    };

    #[test]
    fn manifest_namespace_publishes_all_entries_without_backing_files() -> Result<()> {
        let identity = PackageIdentity {
            sha256: [17; 32],
            compression: PackageCompression::Gzip,
        };
        let blob = BlobRef {
            id: ContentId([9; 32]),
            size: 123,
        };
        let manifest = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([
                (
                    TreePath::new(b"crate-1.0.0".to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
                (
                    TreePath::new(b"crate-1.0.0/Cargo.toml".to_vec())?,
                    TreeEntry::File {
                        blob,
                        metadata: TreeMetadata::compiler_file(0o644),
                    },
                ),
                (
                    TreePath::new(b"crate-1.0.0/src".to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
                (
                    TreePath::new(b"crate-1.0.0/src/lib.rs".to_vec())?,
                    TreeEntry::File {
                        blob,
                        metadata: TreeMetadata::compiler_file(0o755),
                    },
                ),
            ]),
        };
        let package = RetainedPackage {
            receipt: PackageReceipt {
                source: PackageSource { identity, size: 12 },
                tree: manifest.id()?,
            },
            manifest,
        };
        let projection = RegistryProjection::new(
            PathBuf::from("/registry/first/crate-1.0.0"),
            Ticket([42; 32]),
            package,
            identity,
            "crate-1.0.0",
        )?;
        let mut ns = Namespace::new();
        assert_eq!(ns.directory(INodeNo::ROOT)?.len(), 2);
        ns.publish(OsStr::new("first"), &projection)?;
        let first = ns.node(INodeNo::ROOT)?.children()?[OsStr::new("first")];
        let package = ns.node(first)?.children()?[OsStr::new("crate-1.0.0")];
        let cargo = ns.node(package)?.children()?[OsStr::new("Cargo.toml")];
        let src = ns.node(package)?.children()?[OsStr::new("src")];
        let lib = ns.node(src)?.children()?[OsStr::new("lib.rs")];
        assert_eq!(ns.package_roots[&package].receipt, projection.receipt());
        assert_eq!(ns.package_roots[&package].session, projection.session());
        assert!(!ns.package_roots.contains_key(&first));
        assert!(!ns.package_roots.contains_key(&src));
        assert_eq!(ns.attr(cargo)?.size, blob.size);
        assert_eq!(ns.attr(cargo)?.perm, 0o644);
        assert_eq!(ns.attr(lib)?.perm, 0o755);
        assert_ne!(cargo, lib);
        assert!(
            matches!(ns.node(cargo)?.data, EntryData::File(actual) if actual.reference.blob == blob)
        );
        assert_eq!(ns.directory(package)?.len(), 4);
        assert_eq!(ns.node(src)?.parent, package);
        assert!(ns.publish(OsStr::new("first"), &projection).is_err());
        assert_eq!(ns.directory(INodeNo::ROOT)?.len(), 3);
        assert_eq!(ns.nodes.len(), 6);
        Ok(())
    }
}
