//! Metadata-only compiler queries use the same path inventory as execution.
use super::{MappedTree, Source, mapped_file_metadata};
use crate::{
    FileVersion,
    sandbox::{MountAccess, SandboxPath, SandboxPlan},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::Write as _,
    os::unix::{
        ffi::OsStrExt as _,
        fs::{OpenOptionsExt as _, symlink},
    },
    path::{Path, PathBuf},
};

/// Bubblewrap resolves bind sources inside its new user namespace. Host
/// capabilities and supplementary group access cannot be assumed there.
/// Check the canonical ancestor chain once per directory and copy inputs
/// whose original path is not accessible under the sandbox credentials.
struct ProbeAccess {
    uid: u32,
    gid: u32,
    groups: std::collections::BTreeSet<u32>,
    canonical: BTreeMap<PathBuf, PathBuf>,
    searchable: BTreeMap<PathBuf, bool>,
}

impl ProbeAccess {
    fn new() -> Result<Self> {
        Ok(Self {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
            groups: rustix::process::getgroups()?
                .into_iter()
                .map(rustix::process::Gid::as_raw)
                .collect(),
            canonical: BTreeMap::new(),
            searchable: BTreeMap::new(),
        })
    }

    fn permits(&self, path: &Path, stat: &rustix::fs::Stat, bits: u32) -> bool {
        if stat.st_uid == self.uid {
            return (stat.st_mode >> 6) & bits == bits;
        }
        // An extended ACL can select a named user/group instead of the
        // ordinary mode class. Do not infer access from its mask alone.
        if !rustix::fs::getxattr_query(path, "system.posix_acl_access").is_err_and(|error| {
            matches!(error, rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP)
        }) {
            return false;
        }
        let group = (stat.st_mode >> 3) & bits == bits;
        let other = stat.st_mode & bits == bits;
        if stat.st_gid == self.gid {
            group
        } else if self.groups.contains(&stat.st_gid) {
            // Supplementary group IDs need not survive the namespace map.
            group && other
        } else {
            other
        }
    }

    fn searchable(&mut self, directory: &Path) -> bool {
        if let Some(&known) = self.searchable.get(directory) {
            return known;
        }
        let accessible = directory
            .parent()
            .is_none_or(|parent| self.searchable(parent))
            && rustix::fs::stat(directory).is_ok_and(|stat| {
                rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::Directory
                    && self.permits(directory, &stat, 0o1)
            });
        self.searchable.insert(directory.to_owned(), accessible);
        accessible
    }

    fn bindable(
        &mut self,
        source: &Path,
        stat: &rustix::fs::Stat,
        normalized: crate::TreeMetadata,
    ) -> Result<bool> {
        let public = normalized.mode & 0o005;
        if !cfg!(all(
            feature = "normalized-discovery",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )) || stat.st_mode & public != public
            || !self.permits(source, stat, public)
        {
            return Ok(false);
        }
        let parent = source.parent().context("probe source has no parent")?;
        let canonical = if let Some(path) = self.canonical.get(parent) {
            path.clone()
        } else {
            let path = parent.canonicalize()?;
            self.canonical.insert(parent.to_owned(), path.clone());
            path
        };
        Ok(self.searchable(&canonical))
    }
}

#[derive(Clone, Copy)]
struct ProbeFilePlacement {
    version: FileVersion,
    metadata: crate::TreeMetadata,
    bind: bool,
}

/// Copy all aliases together if even one cannot be mounted. Mixing copied
/// and bound aliases would split one observed inode inside the probe.
fn probe_file_placements(
    tree: &MappedTree,
    access: &mut ProbeAccess,
) -> Result<BTreeMap<crate::TreePath, ProbeFilePlacement>> {
    let mut files = BTreeMap::new();
    let mut groups = BTreeMap::<_, ProbeFilePlacement>::new();
    for (destination, source) in &tree.entries {
        let Source::File { path, metadata } = source else {
            continue;
        };
        let stat = rustix::fs::lstat(path)
            .with_context(|| format!("inspect projected input {}", path.display()))?;
        ensure!(
            rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::RegularFile,
            "probe input is not a regular file: {}",
            path.display()
        );
        let version = FileVersion::from(&stat);
        let metadata = mapped_file_metadata(&stat, *metadata)?;
        let bind = access.bindable(path, &stat, metadata)?;
        let placement = ProbeFilePlacement {
            version,
            metadata,
            bind,
        };
        let group = groups.entry(version.inode_identity()).or_insert(placement);
        ensure!(
            group.version == version && group.metadata == metadata,
            "incompatible projected hardlink observation: {}",
            path.display()
        );
        group.bind &= bind;
        files.insert(destination.clone(), placement);
    }
    for placement in files.values_mut() {
        placement.bind = groups[&placement.version.inode_identity()].bind;
    }
    Ok(files)
}

#[derive(Default)]
struct RestrictedProbeInputs {
    copies: BTreeMap<(i128, i128), (FileVersion, PathBuf)>,
}

impl RestrictedProbeInputs {
    fn place(
        &mut self,
        source: &Path,
        local: &Path,
        placement: ProbeFilePlacement,
    ) -> Result<Option<crate::TreeMetadata>> {
        let ProbeFilePlacement {
            version,
            metadata: normalized,
            bind,
        } = placement;
        ensure!(
            FileVersion::from(&fs::symlink_metadata(source)?) == version,
            "probe input changed after placement planning"
        );
        if bind {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(local)?;
            return Ok(Some(normalized));
        }

        let input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(source)?;
        let metadata = input.metadata()?;
        ensure!(
            FileVersion::from(&metadata) == version,
            "restricted probe input changed before capture"
        );
        let identity = version.inode_identity();
        if let Some((previous_version, previous)) = self.copies.get(&identity) {
            ensure!(
                *previous_version == version,
                "restricted probe hardlink changed during capture"
            );
            fs::hard_link(previous, local)?;
        } else {
            let mut output = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(local)?;
            if !crate::source::try_reflink(&input, &output)? {
                output.set_len(0)?;
                ensure!(
                    std::io::copy(&mut &input, &mut output)? == metadata.len(),
                    "restricted probe input length changed"
                );
            }
            crate::tree_fs::apply_metadata(local, normalized)?;
            self.copies.insert(identity, (version, local.to_owned()));
        }
        ensure!(
            FileVersion::from(&input.metadata()?) == version
                && FileVersion::from(&fs::symlink_metadata(source)?) == version,
            "restricted probe input changed during capture"
        );
        Ok(None)
    }
}

/// Exact physical identity of a file in a projected compiler query.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DiscoveryFileIdentity {
    version: FileVersion,
    bind: bool,
    #[cfg(feature = "store")]
    retained: Option<crate::intermediate_fs::ReferenceObservation>,
}

impl MappedTree {
    /// Combine the exact inventories for a discovery-only sandbox. Unlike
    /// action tree composition, a probe requires identical local provenance
    /// at overlapping paths, not just identical content.
    ///
    /// # Errors
    /// Returns an error for incompatible metadata or conflicting paths.
    pub fn union_for_discovery(mut self, other: Self) -> Result<Self> {
        ensure!(
            self.directories == other.directories,
            "incompatible probe directory metadata"
        );
        for (path, entry) in other.entries {
            self.insert(path, entry)?;
        }
        Ok(self)
    }

    /// Physical file identities and bind/copy placement decisions exposed
    /// by the discovery namespace. The normalized tree ID alone does not
    /// identify either the physical metadata or mount geometry.
    ///
    /// # Errors
    /// A physical input is unavailable, not regular, or too recently mutated.
    pub fn discovery_versions(&self) -> Result<BTreeMap<crate::TreePath, DiscoveryFileIdentity>> {
        probe_file_placements(self, &mut ProbeAccess::new()?)?
            .into_iter()
            .map(|(path, placement)| {
                #[cfg(feature = "store")]
                let retained = match &self.entries[&path] {
                    Source::File { path: source, .. } => {
                        let retained =
                            crate::intermediate_fs::intermediate_path_observation(source, false)?;
                        ensure!(
                            FileVersion::from(&fs::symlink_metadata(source)?) == placement.version,
                            "projected input changed during identity capture"
                        );
                        retained
                    }
                    _ => unreachable!("only file placements are returned"),
                };
                #[cfg(feature = "store")]
                let immutable = retained.is_some();
                #[cfg(not(feature = "store"))]
                let immutable = false;
                ensure!(
                    immutable || placement.version.is_mature(),
                    "unsettled probe input {path:?}"
                );
                Ok((
                    path,
                    DiscoveryFileIdentity {
                        version: placement.version,
                        bind: placement.bind,
                        #[cfg(feature = "store")]
                        retained,
                    },
                ))
            })
            .collect()
    }

    /// Execute discovery using exactly this input placement.
    ///
    /// # Errors
    /// Sandbox construction, process execution or status verification fails.
    pub fn projected_discovery(
        self,
        invocation: &crate::sandbox::SandboxInvocation,
        control: &crate::QueryControl<'_>,
    ) -> Result<std::process::Output> {
        control.check()?;
        let scratch = tempfile::tempdir()?;
        let root = scratch.path().join("root");
        fs::create_dir(&root)?;
        self.discovery_sandbox(&root)?.discovery_output(
            Path::new("/usr/bin/bwrap"),
            invocation,
            control,
        )
    }

    /// Build a restricted probe namespace from the actual mapped tree.
    /// Public files are read-only bindings, so an installed toolchain is
    /// not recopied on every query. Callers must verify the input tree
    /// before and after the query when using it as a semantic certificate.
    ///
    /// # Errors
    /// Returns an error for conflicting entries, unavailable sources or
    /// failed sandbox construction.
    pub fn discovery_sandbox(self, root: &Path) -> Result<SandboxPlan> {
        self.discovery_sandbox_with_access(root, &mut ProbeAccess::new()?)
    }

    fn discovery_sandbox_with_access(
        mut self,
        root: &Path,
        access: &mut ProbeAccess,
    ) -> Result<SandboxPlan> {
        self.add_parents()?;
        let placements = probe_file_placements(&self, access)?;
        let mut plan = SandboxPlan::new(root, MountAccess::ReadOnly)?;
        let destination =
            |relative: &crate::TreePath| root.join(OsStr::from_bytes(relative.as_bytes()));
        for (path, entry) in &self.entries {
            if matches!(entry, Source::Directory(_)) {
                fs::create_dir_all(destination(path))?;
            }
        }
        for directory in ["tmp/home", "proc", "dev"] {
            fs::create_dir_all(root.join(directory))?;
        }
        plan.bind(
            &root.join("tmp"),
            SandboxPath::new(Path::new("/tmp"))?,
            MountAccess::Writable,
        )?;
        let mut restricted = RestrictedProbeInputs::default();
        for (path, entry) in &self.entries {
            let local = destination(path);
            match entry {
                Source::File { path: source, .. } => {
                    let placement = *placements.get(path).context("missing probe placement")?;
                    if let Some(metadata) = restricted.place(source, &local, placement)? {
                        let logical = Path::new("/").join(OsStr::from_bytes(path.as_bytes()));
                        plan.bind_probe_file(source, SandboxPath::new(&logical)?, metadata)?;
                    }
                }
                Source::Bytes { data, metadata } => {
                    let mut file = File::options().create_new(true).write(true).open(&local)?;
                    file.write_all(data)?;
                    crate::tree_fs::apply_metadata(&local, *metadata)?;
                }
                Source::Reference { .. } => {
                    anyhow::bail!("probe requires locally available inputs")
                }
                Source::Directory(_) | Source::Symlink { .. } => {}
            }
        }
        // Never follow caller-supplied links while creating the probe tree.
        for (path, entry) in &self.entries {
            if let Source::Symlink {
                target, modified, ..
            } = entry
            {
                let local = destination(path);
                symlink(OsStr::from_bytes(target), &local).context("install probe symlink")?;
                crate::tree_fs::set_timestamp(&local, *modified)?;
            }
        }
        for (path, entry) in self.entries.iter().rev() {
            if let Source::Directory(metadata) = entry {
                crate::tree_fs::set_timestamp(&destination(path), metadata.modified)?;
            }
        }
        crate::tree_fs::set_timestamp(root, self.directories.modified)?;
        Ok(plan)
    }
}

#[cfg(all(
    test,
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn discovery_preserves_inode_aliases_across_inaccessible_ancestors() -> Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let temp = tempfile::tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
    let private = root.join("private");
    let public = root.join("public");
    fs::create_dir(&private)?;
    fs::create_dir(&public)?;
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&public, fs::Permissions::from_mode(0o755))?;
    let source = private.join("header.h");
    let alias = public.join("alias.h");
    fs::write(&source, b"private ancestor, readable file")?;
    fs::set_permissions(&source, fs::Permissions::from_mode(0o644))?;
    fs::hard_link(&source, &alias)?;

    let mut mapping = MappedTree::new(crate::TreeMetadata {
        mode: 0o755,
        modified: crate::TreeTimestamp::COMPILER,
    });
    let metadata = super::MappedMetadata::Normalize(crate::TreeTimestamp::COMPILER);
    for (destination, source) in [
        (b"first.h".as_slice(), &source),
        (b"second.h".as_slice(), &alias),
    ] {
        mapping.add_file(
            crate::TreePath::new(destination.to_vec())?,
            source.clone(),
            metadata,
        )?;
    }
    let projected = root.join("projected");
    fs::create_dir(&projected)?;
    // Model a capability-bearing caller whose sandbox UID cannot search
    // this foreign private directory, independent of the test runner's UID.
    let mut access = ProbeAccess::new()?;
    access.uid = access.uid.wrapping_add(1);
    access.gid = access.gid.wrapping_add(1);
    access.groups.clear();
    let _plan = mapping.discovery_sandbox_with_access(&projected, &mut access)?;
    let first = projected.join("first.h");
    let second = projected.join("second.h");
    assert_eq!(fs::read(&first)?, b"private ancestor, readable file");
    assert_eq!(fs::read(&second)?, fs::read(&first)?);
    let first = fs::metadata(first)?;
    let second = fs::metadata(second)?;
    assert_eq!((first.dev(), first.ino()), (second.dev(), second.ino()));
    assert_eq!(first.mode() & 0o777, 0o644);
    assert_eq!(fs::metadata(&private)?.mode() & 0o777, 0o700);
    Ok(())
}
