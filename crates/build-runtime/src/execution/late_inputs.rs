//! Extend a live compiler's immutable linker namespace while retaining the
//! original writable views. Late inputs in writable regions are privately
//! installed, checked and removed before output capture.
use super::{
    Arc, BTreeMap, BlobRef, BuildPath, CheckedReader, Checkpoint, Context, Errno, File, Mode,
    MountedTree, NativeStore, OFlags, OsStr, OsStrExt, Path, PathBuf, PreparedBuild, ResolveFlags,
    Result, SandboxInvocation, SandboxPlan, Stat, Timespec, TreeEntry, TreeLease, TreePath,
    backing, ensure, openat2, overlay_capacity, relative, sandbox_plan_with_views,
};
use rustix::fs::{
    AtFlags, Timestamps, fchmod, futimens, linkat, mkdirat, statat, symlinkat, unlinkat, utimensat,
};

const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

struct Installed {
    root: Arc<File>,
    relative: PathBuf,
    entry: TreeEntry,
    stat: Option<Stat>,
}

#[derive(Default)]
pub(super) struct LateInputs {
    installed: Vec<Installed>,
    root: Option<Arc<TreeLease>>,
    regions: BTreeMap<PathBuf, Arc<File>>,
}

fn parent(root: &File, relative: &Path) -> Result<(File, std::ffi::OsString)> {
    let name = relative
        .file_name()
        .context("missing late input name")?
        .to_owned();
    let directory = relative.parent().context("missing late input parent")?;
    let fd = if directory.as_os_str().is_empty() {
        root.try_clone()?
    } else {
        openat2(root, directory, DIRECTORY, Mode::empty(), RESOLVE)?.into()
    };
    Ok((fd, name))
}

fn times(timestamp: crate::TreeTimestamp) -> Timestamps {
    let time = Timespec {
        tv_sec: timestamp.seconds,
        tv_nsec: timestamp.nanoseconds.into(),
    };
    Timestamps {
        last_access: time,
        last_modification: time,
    }
}

fn install_file(
    lease: &TreeLease,
    blob: BlobRef,
    metadata: crate::TreeMetadata,
    dir: &File,
    name: &OsStr,
    check: &mut Checkpoint<'_>,
) -> Result<()> {
    let mut destination = File::from(openat2(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
        RESOLVE,
    )?);
    let decoded = lease.open_decoded(blob.id)?;
    let cloned =
        !decoded.is_encoded() && crate::try_reflink(decoded.physical_file(), &destination)?;
    if !cloned {
        destination.set_len(0)?;
        let size = std::io::copy(&mut CheckedReader::new(decoded, check), &mut destination)?;
        ensure!(size == blob.size, "late input length mismatch");
    }
    ensure!(
        destination.metadata()?.len() == blob.size,
        "late input clone length mismatch"
    );
    fchmod(&destination, Mode::from_bits_truncate(metadata.mode))?;
    futimens(&destination, &times(metadata.modified))?;
    Ok(())
}

impl PreparedBuild {
    fn writable_location(&self, path: &BuildPath) -> Result<Option<(PathBuf, PathBuf)>> {
        let Some(region) = self
            .writable
            .iter()
            .filter(|region| path.within(region.as_bytes()))
            .max_by_key(|region| region.as_bytes().len())
        else {
            return Ok(None);
        };
        let (point, view) = backing(&self.views, region)?;
        let source = view.writable_path(relative(region, point)?)?;
        Ok(Some((
            source.to_owned(),
            relative(path, region)?.to_owned(),
        )))
    }

    /// Re-evaluate the optional overlay budget for the actual linker argv.
    /// Keep the compiler's live writable mounts, and retain exact alternate
    /// immutable views until the continuation exits.
    pub(super) fn continuation_plan(
        &self,
        store: &NativeStore,
        scratch: &Path,
        invocation: &SandboxInvocation,
        extended_root: Option<Arc<TreeLease>>,
        check: &mut Checkpoint<'_>,
    ) -> Result<(SandboxPlan, BTreeMap<BuildPath, MountedTree>)> {
        let mut remaining = if super::exact_input_mounts(self.observed) {
            0
        } else {
            overlay_capacity(
                invocation,
                &self.views,
                &self.writable,
                self.incremental.is_some(),
            )
        };
        let root = BuildPath::new(b"/".to_vec())?;
        let mut overrides = BTreeMap::new();
        for (point, view) in &self.views {
            check()?;
            if *point == root && extended_root.is_some() {
                continue;
            }
            let count = view.overlay_bindings().count();
            if count > remaining {
                let exact =
                    store.mount_tree_protected(0, view.target_lease(), scratch, &[], check)?;
                overrides.insert(point.clone(), exact);
            } else {
                remaining -= count;
            }
        }
        if let Some(lease) = extended_root {
            let protected = self
                .writable
                .iter()
                .chain(self.views.keys().filter(|path| **path != root))
                .map(|path| super::host_path(&path.as_bytes()[1..]).to_owned())
                .chain([PathBuf::from("proc"), PathBuf::from("dev")])
                .collect::<Vec<_>>();
            let view = store.mount_tree_protected(remaining, lease, scratch, &protected, check)?;
            overrides.insert(root, view);
        }
        let mut plan = sandbox_plan_with_views(&self.views, &self.writable, &overrides, check)?;
        if let Some(workspace) = &self.incremental {
            plan.bind(
                workspace.tree.root(),
                super::SandboxPath::new(Path::new(crate::RUST_INCREMENTAL_DIRECTORY))?,
                super::MountAccess::Writable,
            )?;
        }
        Ok((plan, overrides))
    }
}

impl LateInputs {
    /// Validate an append-only extension of the last verified root. Replacing
    /// any existing input would invalidate the codegen already in progress.
    pub(super) fn extend(
        &mut self,
        build: &PreparedBuild,
        lease: Arc<TreeLease>,
        check: &mut Checkpoint<'_>,
    ) -> Result<()> {
        let previous_root = Arc::clone(self.root.as_ref().unwrap_or(&build.root));
        let previous = previous_root.manifest();
        let next = lease.manifest();
        ensure!(
            previous.root == next.root,
            "late input changes root metadata"
        );
        for (path, entry) in &previous.entries {
            check()?;
            ensure!(
                next.entries.get(path) == Some(entry),
                "late input replaces existing input {path:?}"
            );
        }
        self.verify(check)?;
        let location = |path: &TreePath| {
            let mut absolute = vec![b'/'];
            absolute.extend_from_slice(path.as_bytes());
            build.writable_location(&BuildPath::new(absolute)?)
        };
        for (path, entry) in &next.entries {
            if let TreeEntry::Hardlink(target) = entry {
                ensure!(
                    location(path)?.is_some() == location(target)?.is_some(),
                    "late root would split a hardlink across the immutable boundary"
                );
            }
        }
        let mut hardlinks = Vec::new();
        let first_new = self.installed.len();
        for (path, entry) in &next.entries {
            check()?;
            if previous.entries.contains_key(path) {
                continue;
            }
            let mut absolute = vec![b'/'];
            absolute.extend_from_slice(path.as_bytes());
            let absolute = BuildPath::new(absolute)?;
            // Explicit input mounts have their own immutable identity; an
            // extension of the root must not silently add masked inputs.
            let (point, _) = backing(&build.views, &absolute)?;
            ensure!(
                point.as_bytes() == b"/",
                "late input is masked by explicit mount"
            );
            let Some((source, relative)) = build.writable_location(&absolute)? else {
                continue;
            };
            let root = self.region(source)?;
            let (dir, name) = parent(&root, &relative)?;
            match entry {
                TreeEntry::Directory(_) => {
                    match mkdirat(&dir, &name, Mode::RWXU) {
                        Ok(()) => {}
                        Err(Errno::EXIST) => {
                            // rustc may already have created a parent for
                            // generated operands. Do not remove or alter it.
                            openat2(&dir, &name, DIRECTORY, Mode::empty(), RESOLVE)?;
                            continue;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                TreeEntry::File { blob, metadata } => {
                    install_file(&lease, *blob, *metadata, &dir, &name, check)?;
                }
                TreeEntry::Symlink { target, modified } => {
                    symlinkat(OsStr::from_bytes(target), &dir, &name)?;
                    utimensat(&dir, &name, &times(*modified), AtFlags::SYMLINK_NOFOLLOW)?;
                }
                TreeEntry::Hardlink(target) => {
                    hardlinks.push((root, relative, target.clone()));
                    continue;
                }
            }
            self.installed.push(Installed {
                root,
                relative,
                entry: entry.clone(),
                stat: None,
            });
        }
        // Hardlinks are installed after their targets, including forward
        // links. Both ends must live in the shared writable namespace.
        for (root, relative, target) in hardlinks {
            check()?;
            let mut absolute = vec![b'/'];
            absolute.extend_from_slice(target.as_bytes());
            let (source, relative_target) = build
                .writable_location(&BuildPath::new(absolute)?)?
                .context("late hardlink target crosses immutable mount boundary")?;
            let source = self.region(source)?;
            let (source_parent, source_name) = parent(&source, &relative_target)?;
            let (dir, name) = parent(&root, &relative)?;
            linkat(&source_parent, &source_name, &dir, &name, AtFlags::empty())?;
            self.installed.push(Installed {
                root,
                relative,
                entry: TreeEntry::Hardlink(target),
                stat: None,
            });
        }
        self.finish_installation(first_new, check)?;
        self.root = Some(lease);
        Ok(())
    }

    fn finish_installation(&mut self, first_new: usize, check: &mut Checkpoint<'_>) -> Result<()> {
        // Set directory metadata after children, and capture the final inode
        // versions after creating hardlinks (which changes ctime).
        for item in self.installed[first_new..].iter().rev() {
            if let TreeEntry::Directory(metadata) = &item.entry {
                let (dir, name) = parent(&item.root, &item.relative)?;
                let fd = openat2(&dir, &name, DIRECTORY, Mode::empty(), RESOLVE)?;
                fchmod(&fd, Mode::from_bits_truncate(metadata.mode))?;
                futimens(&fd, &times(metadata.modified))?;
            }
        }
        for item in &mut self.installed {
            check()?;
            let (dir, name) = parent(&item.root, &item.relative)?;
            let stat = statat(&dir, &name, AtFlags::SYMLINK_NOFOLLOW)?;
            item.stat = Some(stat);
        }
        Ok(())
    }

    fn region(&mut self, source: PathBuf) -> Result<Arc<File>> {
        match self.regions.entry(source) {
            std::collections::btree_map::Entry::Occupied(entry) => Ok(Arc::clone(entry.get())),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let directory = Arc::new(File::open(entry.key())?);
                entry.insert(Arc::clone(&directory));
                Ok(directory)
            }
        }
    }

    fn verify(&self, check: &mut Checkpoint<'_>) -> Result<()> {
        for item in &self.installed {
            check()?;
            let (dir, name) = parent(&item.root, &item.relative)?;
            let after = statat(&dir, &name, AtFlags::SYMLINK_NOFOLLOW)?;
            let before = item.stat.as_ref().context("late input not initialized")?;
            if matches!(item.entry, TreeEntry::Directory(_)) {
                ensure!(
                    after.st_dev == before.st_dev
                        && after.st_ino == before.st_ino
                        && after.st_mode == before.st_mode,
                    "late input directory changed"
                );
            } else {
                crate::source::unchanged(before, &after).context("linker modified late input")?;
            }
        }
        Ok(())
    }

    /// Remove only injected inputs, never compiler-generated files. Check
    /// inode versions before unlinking any hardlink, since unlink changes
    /// the inode's ctime and link count.
    pub(super) fn finish(self, check: &mut Checkpoint<'_>) -> Result<()> {
        self.verify(check)?;
        // Files (including hardlinks) before directories; retain a new
        // directory if the compiler legitimately generated children there.
        for item in self.installed.iter().rev() {
            check()?;
            let (dir, name) = parent(&item.root, &item.relative)?;
            let directory = matches!(item.entry, TreeEntry::Directory(_));
            match unlinkat(
                &dir,
                &name,
                if directory {
                    AtFlags::REMOVEDIR
                } else {
                    AtFlags::empty()
                },
            ) {
                Ok(()) => {}
                Err(Errno::NOTEMPTY) if directory => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}
