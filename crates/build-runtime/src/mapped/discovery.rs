//! Metadata-only compiler queries use the same path inventory as execution.
use super::{MappedMetadata, MappedTree, Source, mapped_file_metadata};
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
        fs::{MetadataExt as _, OpenOptionsExt as _, symlink},
    },
    path::{Path, PathBuf},
};

/// Public inputs can be mounted read-only. Private inputs need independent
/// inodes with worker permissions because the probe runs in a user namespace.
#[derive(Default)]
struct RestrictedProbeInputs {
    copies: BTreeMap<(u64, u64), (FileVersion, PathBuf)>,
}

impl RestrictedProbeInputs {
    fn place(
        &mut self,
        source: &Path,
        local: &Path,
        policy: MappedMetadata,
    ) -> Result<Option<crate::TreeMetadata>> {
        let metadata = fs::symlink_metadata(source)?;
        ensure!(metadata.is_file(), "probe input is not a regular file");
        let stat = rustix::fs::statat(
            rustix::fs::CWD,
            source,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )?;
        let normalized = mapped_file_metadata(&stat, policy)?;
        let public = normalized.mode & 0o005;
        if cfg!(all(
            feature = "normalized-discovery",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )) && metadata.mode() & public == public
        {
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
        let version = FileVersion::from(&metadata);
        ensure!(
            FileVersion::from(&input.metadata()?) == version,
            "restricted probe input changed before capture"
        );
        let identity = (metadata.dev(), metadata.ino());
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

    /// Physical metadata exposed by discovery-only bind mounts. The
    /// normalized tree ID alone does not identify this metadata.
    ///
    /// # Errors
    /// A physical input is unavailable, not regular, or too recently mutated.
    pub fn discovery_versions(&self) -> Result<BTreeMap<crate::TreePath, FileVersion>> {
        let mut versions = BTreeMap::new();
        for (destination, source) in &self.entries {
            if let Source::File { path, .. } = source {
                let metadata = fs::symlink_metadata(path)
                    .with_context(|| format!("inspect projected input {}", path.display()))?;
                let version = FileVersion::from(&metadata);
                ensure!(
                    metadata.is_file() && version.is_mature(),
                    "unsettled probe input {}",
                    path.display()
                );
                versions.insert(destination.clone(), version);
            }
        }
        Ok(versions)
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
    pub fn discovery_sandbox(mut self, root: &Path) -> Result<SandboxPlan> {
        self.add_parents()?;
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
                Source::File {
                    path: source,
                    metadata,
                } => {
                    if let Some(metadata) = restricted.place(source, &local, *metadata)? {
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
