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
    /// Recheck all lookup witnesses after hashing. A path appearing during
    /// preparation cannot silently change the approved action.
    witnesses: BTreeMap<BuildPath, Candidate>,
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
            witnesses: BTreeMap::new(),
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
        for physical in candidates {
            let metadata = match fs::symlink_metadata(&physical) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("runtime caller path {}", physical.display()));
                }
            };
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
        Ok(found.unwrap_or(Candidate::Absent))
    }

    fn names(&self, path: &BuildPath) -> Result<Vec<Vec<u8>>> {
        if self.private(path) {
            return Ok(Vec::new());
        }
        let mut names = BTreeSet::new();
        for physical in self.coordinates.candidates(host_path(path)) {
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
                    PathKind::Symlink(target) => self.mapping.add_symlink(
                        destination,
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
    let mut root = plan.spec.root.recipe.compose_prepared(&plan.inputs)?;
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
    let validation = reconcile(&namespace, &mut capture, receipt, &private_mounts)?;
    if validation == Validation::Retry {
        debug!(
            "runtime closure additional paths: {:?}",
            capture
                .witnesses
                .iter()
                .filter_map(|(path, candidate)| match candidate {
                    Candidate::Present { .. } => Some(path),
                    _ => None,
                })
                .collect::<Vec<_>>()
        );
    } else {
        debug!(
            "runtime closure negative witnesses: {:?}",
            capture
                .witnesses
                .iter()
                .filter_map(|(path, candidate)| (*candidate == Candidate::Absent).then_some(path))
                .collect::<Vec<_>>()
        );
    }
    let mapping = std::mem::replace(
        &mut capture.mapping,
        MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
    );
    let tree = if validation == Validation::Retry {
        Some(if let Some(native) = native {
            native
                .prepare_mapping(mapping)
                .context("capture runtime-discovered caller inputs")?
        } else {
            mapping
                .prepare()
                .context("capture runtime-discovered caller inputs")?
        })
    } else {
        None
    };
    capture.recheck()?;
    match validation {
        Validation::Retry => {
            let previous = plan.spec.root.id;
            plan.extend_inputs(vec![tree.context("missing captured runtime closure")?])?;
            ensure!(
                plan.spec.root.id != previous,
                "runtime input discovery did not extend the root"
            );
            Ok(DependencyDecision::Retry)
        }
        Validation::Verified(evidence) => Ok(DependencyDecision::Verified(evidence)),
    }
}
