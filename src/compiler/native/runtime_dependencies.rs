//! Resolve missing worker paths in the original caller coordinates and
//! prepare only the inputs requested by actual execution.
use super::{CompilerPlan, NativePreparation};
use crate::{
    build_runtime::{
        BuildPath, ExecutionSpec, MappedMetadata, MappedTree, TreeMetadata, TreePath,
        runtime_receipt::{
            RuntimeReceipt,
            namespace::ManifestNamespace,
            overlay::PathKind,
            validation::{CallerEntry, CallerNamespace, Validation, reconcile},
        },
        wire::{DependencyDecision, RuntimeDependencies},
    },
    dist::PathLayout,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

/// Dedicated worker-owned temporary namespace. Unlike /tmp itself, this
/// location is deliberately empty at admission and has no caller counterpart.
pub(in crate::compiler) const TEMP_DIRECTORY: &str = "/tmp/sccache-runtime-temp";

pub(super) fn private_temp(command: &crate::build_runtime::CommandSpec) -> bool {
    command
        .environment
        .get(b"TMPDIR".as_slice())
        .is_some_and(|value| value == TEMP_DIRECTORY.as_bytes())
}

pub(super) fn declare_temp(
    layout: &mut MappedTree,
    scratch: &mut BTreeSet<BuildPath>,
    inputs: &[&crate::build_runtime::TreeManifest],
    outputs: &BTreeMap<String, crate::build_runtime::OutputSpec>,
) -> Result<()> {
    let temp = BuildPath::new(TEMP_DIRECTORY.as_bytes().to_vec())?;
    let relative = TreePath::new(temp.as_bytes()[1..].to_vec())?;
    // This is a new private namespace, not a mount hiding caller files.
    // Refuse collisions with any admitted input or output.
    ensure!(
        inputs.iter().all(|tree| {
            !tree.entries.keys().any(|entry| {
                entry == &relative
                    || entry
                        .as_bytes()
                        .strip_prefix(relative.as_bytes())
                        .is_some_and(|tail| tail.starts_with(b"/"))
            })
        }) && outputs
            .values()
            .all(|output| !output.path.within(TEMP_DIRECTORY.as_bytes())
                && !temp.within(output.path.as_bytes())),
        "reserved runtime temporary directory overlaps admitted inputs or outputs"
    );
    layout.add_directory(relative)?;
    scratch.insert(temp);
    Ok(())
}

pub(super) const fn policy(observe: bool) -> RuntimeDependencies {
    if observe {
        RuntimeDependencies::Observe { max_attempts: 16 }
    } else {
        RuntimeDependencies::Static
    }
}

fn host_path(path: &BuildPath) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(path.as_bytes()))
}

/// Kernel-generated objects are resources of the execution namespace, not
/// immutable caller files. In particular sysfs and cgroupfs report synthetic
/// sizes and expose the caller's machine rather than the worker's machine.
/// Classify the actual filesystem of the inode, not its spelling: bind
/// mounts and symlinks into arbitrary directories obey the same contract.
fn kernel_managed(path: &Path) -> Result<bool> {
    use rustix::fs::{Mode, OFlags, fstatfs, open};
    let descriptor = open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let filesystem = fstatfs(&descriptor)?.f_type;
    Ok(matches!(
        filesystem,
        libc::PROC_SUPER_MAGIC
            | libc::SYSFS_MAGIC
            | libc::CGROUP_SUPER_MAGIC
            | libc::CGROUP2_SUPER_MAGIC
            | libc::DEVPTS_SUPER_MAGIC
            | libc::DEBUGFS_MAGIC
            | libc::TRACEFS_MAGIC
            | libc::SECURITYFS_MAGIC
            | libc::SELINUX_MAGIC
            | libc::BPF_FS_MAGIC
            | libc::NSFS_MAGIC
    ))
}

/// All declared source and toolchain relocations participate. If two
/// physical roots claim the same logical name, neither is silently chosen.
struct Coordinates<'a>(&'a [PathLayout]);

impl Coordinates<'_> {
    fn candidates(&self, logical: &Path) -> Vec<PathBuf> {
        let mut candidates: Vec<_> = self
            .0
            .iter()
            .flat_map(|layout| layout.runtime_candidates(logical))
            .collect();
        if let Some(depth) = candidates.iter().map(|(depth, _)| *depth).max() {
            candidates.retain(|(candidate, _)| *candidate == depth);
            return candidates
                .into_iter()
                .map(|(_, path)| path)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
        }
        // An ancestor inserted solely to contain a relocated root is not
        // a projection of the coincidentally named caller directory.
        if self.0.iter().any(|layout| {
            layout.runtime_synthetic_ancestor(logical)
                || layout.runtime_logical_path(logical) != logical
        }) {
            return Vec::new();
        }
        vec![logical.to_owned()]
    }

    fn logical(&self, physical: &Path) -> Result<PathBuf> {
        let choices: BTreeSet<_> = self
            .0
            .iter()
            .map(|layout| layout.runtime_logical_path(physical))
            .filter(|logical| logical != physical)
            .collect();
        ensure!(choices.len() <= 1, "ambiguous runtime symlink relocation");
        Ok(choices
            .into_iter()
            .next()
            .unwrap_or_else(|| physical.to_owned()))
    }
}

struct Capture<'a> {
    coordinates: Coordinates<'a>,
    spec: &'a ExecutionSpec,
    mapping: MappedTree,
    members: MappedTree,
    /// Recheck all lookup witnesses after hashing. A path appearing during
    /// preparation cannot silently change the approved action.
    witnesses: BTreeMap<BuildPath, Candidate>,
    content_paths: BTreeSet<BuildPath>,
    directories: BTreeMap<BuildPath, Vec<Vec<u8>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Candidate {
    Private,
    Absent,
    Present {
        physical: PathBuf,
        kind: PathKind,
        version: FileVersion,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileVersion {
    device: u64,
    inode: u64,
    mode: u32,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl From<&fs::Metadata> for FileVersion {
    fn from(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
            size: metadata.size(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

impl<'a> Capture<'a> {
    fn new(plan: &'a CompilerPlan) -> Self {
        Self {
            coordinates: Coordinates(&plan.runtime_coordinates),
            spec: &plan.spec,
            mapping: MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
            members: MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
            witnesses: BTreeMap::new(),
            content_paths: BTreeSet::new(),
            directories: BTreeMap::new(),
        }
    }

    fn private(&self, path: &BuildPath) -> bool {
        // A writable overlay is not a private namespace: Rust may use
        // its source directory as an output/scratch directory, and a
        // previously unadmitted caller input can still be selected there.
        // Generated inode provenance is established by observed mutations,
        // not by the fact that its parent directory is writable.
        self.spec
            .late_link
            .as_ref()
            .is_some_and(|link| path.within(link.control.as_bytes()))
            || self
                .spec
                .outputs
                .values()
                .any(|output| output.path == *path && !output.kind.is_tree())
            || (private_temp(&self.spec.command)
                && path.within(TEMP_DIRECTORY.as_bytes())
                && self
                    .spec
                    .scratch
                    .iter()
                    .any(|scratch| scratch.as_bytes() == TEMP_DIRECTORY.as_bytes()))
            || path.within(b"/proc")
            || path.within(b"/dev")
            || path.within(b"/out")
    }

    fn candidate(&self, path: &BuildPath) -> Result<Candidate> {
        if self.private(path) {
            return Ok(Candidate::Private);
        }
        let candidates = self.coordinates.candidates(host_path(path));
        if candidates.is_empty() {
            return Ok(Candidate::Private);
        }
        let mut found = None;
        let mut kernel_resource = false;
        for physical in candidates {
            let metadata = match fs::symlink_metadata(&physical) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("runtime caller path {}", physical.display()));
                }
            };
            if kernel_managed(&physical)
                .with_context(|| format!("classify runtime caller path {}", physical.display()))?
            {
                kernel_resource = true;
                continue;
            }
            let kind = if metadata.is_dir() {
                PathKind::Directory
            } else if metadata.is_file() {
                PathKind::File
            } else if metadata.is_symlink() {
                let target = fs::read_link(&physical)?;
                let target = if target.is_absolute() {
                    self.coordinates.logical(&target)?
                } else {
                    target
                };
                PathKind::Symlink(target.as_os_str().as_bytes().to_vec())
            } else {
                anyhow::bail!(
                    "runtime caller input is not a regular file, directory or symlink: {}",
                    physical.display()
                );
            };
            let version = FileVersion::from(&metadata);
            if let Some(Candidate::Present {
                version: previous,
                kind: previous_kind,
                ..
            }) = &found
            {
                // Relocated aliases of the same inode are harmless. Distinct
                // physical trees must not silently shadow one another.
                ensure!(
                    *previous == version && *previous_kind == kind,
                    "ambiguous caller placement for {path:?}"
                );
            } else {
                found = Some(Candidate::Present {
                    physical,
                    kind,
                    version,
                });
            }
        }
        Ok(found.unwrap_or(if kernel_resource {
            Candidate::Private
        } else {
            Candidate::Absent
        }))
    }

    fn names(&self, path: &BuildPath) -> Result<Vec<Vec<u8>>> {
        if self.private(path) {
            return Ok(Vec::new());
        }
        let mut names = BTreeSet::new();
        for physical in self.coordinates.candidates(host_path(path)) {
            match kernel_managed(&physical) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error)
                    if error.downcast_ref::<rustix::io::Errno>()
                        == Some(&rustix::io::Errno::NOENT) =>
                {
                    continue;
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("classify runtime caller directory {}", physical.display())
                    });
                }
            }
            let entries = match fs::read_dir(&physical) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("runtime caller directory {}", physical.display())
                    });
                }
            };
            for entry in entries {
                names.insert(entry?.file_name().as_bytes().to_vec());
            }
        }
        Ok(names.into_iter().collect())
    }

    fn log(&self, validation: Validation) {
        if validation == Validation::Retry {
            debug!(
                "runtime closure additional paths: {:?}",
                self.witnesses
                    .iter()
                    .filter_map(|(path, candidate)| match candidate {
                        Candidate::Present { .. } => Some(host_path(path)),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            );
            debug!(
                "runtime closure materialized paths: {:?}",
                self.content_paths.iter().map(host_path).collect::<Vec<_>>()
            );
        } else {
            debug!(
                "runtime closure negative witnesses: {:?}",
                self.witnesses
                    .iter()
                    .filter_map(|(path, candidate)| (*candidate == Candidate::Absent)
                        .then_some(host_path(path)))
                    .collect::<Vec<_>>()
            );
        }
    }

    fn recheck(&self) -> Result<()> {
        for (path, previous) in &self.witnesses {
            ensure!(
                self.candidate(path)? == *previous,
                "runtime caller lookup changed during capture: {path:?}"
            );
        }
        for (path, previous) in &self.directories {
            ensure!(
                self.names(path)? == *previous,
                "runtime caller directory changed during capture: {path:?}"
            );
        }
        Ok(())
    }
}

impl CallerNamespace for Capture<'_> {
    fn discover(&mut self, path: &BuildPath) -> Result<CallerEntry> {
        let candidate = self.candidate(path)?;
        let result = match &candidate {
            Candidate::Private => CallerEntry::Private,
            Candidate::Absent => CallerEntry::Absent,
            Candidate::Present { physical, kind, .. } => {
                self.content_paths.insert(path.clone());
                let destination = TreePath::new(path.as_bytes()[1..].to_vec())?;
                match kind {
                    PathKind::Directory => self.mapping.add_directory(destination)?,
                    PathKind::File => self.mapping.add_file(
                        destination,
                        physical.canonicalize()?,
                        MappedMetadata::Normalize(TreeMetadata::COMPILER_DIRECTORY.modified),
                    )?,
                    PathKind::CharacterDevice
                    | PathKind::MagicLink(_)
                    | PathKind::Fifo
                    | PathKind::Socket => {
                        anyhow::bail!("kernel resource cannot be captured as a caller input")
                    }
                    PathKind::Symlink(target) => self.mapping.add_observed_symlink(
                        destination,
                        physical,
                        target.clone(),
                        TreeMetadata::COMPILER_DIRECTORY.modified,
                    )?,
                }
                CallerEntry::Present(kind.clone())
            }
        };
        self.witnesses.insert(path.clone(), candidate);
        Ok(result)
    }

    fn member(&mut self, path: &BuildPath) -> Result<CallerEntry> {
        let candidate = self.candidate(path)?;
        if matches!(
            &candidate,
            Candidate::Present {
                kind: PathKind::File,
                ..
            }
        ) {
            let destination = TreePath::new(path.as_bytes()[1..].to_vec())?;
            self.members
                .add_bytes(destination, Vec::new(), TreeMetadata::MEMBERSHIP_FILE)?;
            self.witnesses.insert(path.clone(), candidate);
            Ok(CallerEntry::Present(PathKind::File))
        } else {
            self.discover(path)
        }
    }

    fn children(&mut self, path: &BuildPath) -> Result<Vec<Vec<u8>>> {
        let names = self.names(path)?;
        self.directories.insert(path.clone(), names.clone());
        Ok(names)
    }
}

pub(super) fn resolve(
    plan: &mut CompilerPlan,
    native: Option<&NativePreparation>,
    receipt: &RuntimeReceipt,
) -> Result<DependencyDecision> {
    let (mut root, members) = plan
        .spec
        .root
        .recipe
        .compose_prepared_membership(&plan.inputs)?;
    let members = members
        .into_iter()
        .map(|path| BuildPath::new([b"/", path.as_bytes()].concat()))
        .collect::<Result<BTreeSet<_>>>()?;
    plan.spec.root.verify(root.id()?)?;
    if let Some(response) = crate::build_runtime::runtime_response_tree(&plan.spec, &root)? {
        for (path, entry) in response.entries {
            ensure!(
                root.entries.insert(path, entry).is_none(),
                "generated response file shadows immutable input"
            );
        }
        root.validate()?;
    }
    let mounts = plan
        .spec
        .mounts
        .iter()
        .map(|(path, id)| {
            let tree = plan
                .inputs
                .iter()
                .find(|tree| tree.id() == *id)
                .context("missing runtime mount input")?;
            Ok((path.clone(), tree.manifest()))
        })
        .collect::<Result<_>>()?;
    let namespace = ManifestNamespace::new(&root, mounts)?;
    let mut capture = Capture::new(plan);
    let mut private_mounts = BTreeSet::new();
    if plan.spec.rust_incremental_family()?.is_some() {
        private_mounts.insert(BuildPath::new(
            crate::build_runtime::RUST_INCREMENTAL_DIRECTORY
                .as_bytes()
                .to_vec(),
        )?);
    }
    let validation = reconcile(&namespace, &mut capture, receipt, &private_mounts, &members)?;
    capture.log(validation);
    if let Validation::Verified(evidence) = validation {
        capture.recheck()?;
        return Ok(DependencyDecision::Verified(evidence));
    }
    let mapping = std::mem::replace(
        &mut capture.mapping,
        MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
    );
    let members = std::mem::replace(
        &mut capture.members,
        MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
    )
    .prepare()?;
    let tree = if let Some(native) = native {
        native.prepare_mapping(mapping)
    } else {
        mapping.prepare()
    }
    .context("capture runtime-discovered caller inputs")?;
    capture.recheck()?;
    let previous = plan.spec.root.id;
    plan.extend_membership(members)?;
    plan.extend_inputs(vec![tree])?;
    ensure!(
        plan.spec.root.id != previous,
        "runtime input discovery did not extend the root"
    );
    Ok(DependencyDecision::Retry)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn caller_kernel_resources_are_not_snapshot_inputs() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let ordinary = directory.path().join("cgroup.controllers");
        fs::write(&ordinary, b"ordinary project data")?;
        assert!(!kernel_managed(directory.path())?);
        assert!(!kernel_managed(&ordinary)?);
        assert!(kernel_managed(Path::new("/proc"))?);
        let alias = directory.path().join("alias");
        std::os::unix::fs::symlink("/proc", &alias)?;
        // The ordinary filesystem owns this link; traversal of its target
        // is separately classified. Do not lose caller alias dependencies.
        assert!(!kernel_managed(&alias)?);
        Ok(())
    }
}
