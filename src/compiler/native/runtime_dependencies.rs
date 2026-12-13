//! Resolve missing worker paths in the original caller coordinates and
//! prepare only the inputs requested by actual execution.
use super::{CompilerPlan, NativePreparation, RuntimeNamespace};
use crate::{
    build_runtime::{
        BuildPath, ContentId, ExecutionSpec, FileVersion, MappedMetadata, MappedTree,
        PreparedComposition, PreparedTree, TreeEntry, TreeLayer, TreeLayerKind, TreeManifest,
        TreeMetadata, TreePath,
        runtime_receipt::{
            RuntimeReceipt,
            namespace::ManifestNamespace,
            overlay::PathKind,
            validation::{CallerEntry, CallerNamespace, Validation, absence_identity, reconcile},
        },
        wire::{DependencyDecision, IncrementalProof, RuntimeDependencies},
    },
    dist::PathLayout,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

/// Dedicated worker-owned temporary namespace. Unlike /tmp itself, this
/// location is deliberately empty at admission and has no caller counterpart.
pub(in crate::compiler) const TEMP_DIRECTORY: &str = "/tmp/sccache-runtime-temp";

pub(super) fn configure_temp(
    command: &mut crate::build_runtime::CommandSpec,
    observes: bool,
    normalized_environment: bool,
    rust: bool,
) {
    if observes
        && (normalized_environment
            || (!rust
                && command
                    .environment
                    .get(b"TMPDIR".as_slice())
                    .is_some_and(|value| value == b"/tmp")))
    {
        command
            .environment
            .insert(b"TMPDIR".to_vec(), TEMP_DIRECTORY.as_bytes().to_vec());
    }
}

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

    fn candidate(&self, path: &BuildPath, candidates: Vec<PathBuf>) -> Result<Candidate> {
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
            if kernel_managed(&physical)
                .with_context(|| format!("classify runtime caller path {}", physical.display()))?
            {
                continue;
            }
            let kind = if metadata.is_dir() {
                PathKind::Directory
            } else if metadata.is_file() {
                PathKind::File
            } else if metadata.is_symlink() {
                let target = fs::read_link(&physical)?;
                let target = if target.is_absolute() {
                    self.logical(&target)?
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
                    **previous == version && *previous_kind == kind,
                    "ambiguous caller placement for {path:?}"
                );
            } else {
                found = Some(Candidate::Present {
                    physical,
                    kind,
                    version: Box::new(version),
                });
            }
        }
        // These filesystems are deliberately not imported into the worker.
        // Unlike the separately declared private /proc and /dev mounts,
        // a missing lookup here is a real absence in the realized action.
        // Bind that absence equally whether the caller exposes a kernel
        // object or lacks the path; a later ordinary file must invalidate it.
        Ok(found.unwrap_or(Candidate::Absent))
    }

    fn moved_literal(&self, logical: &Path) -> bool {
        self.0
            .iter()
            .any(|layout| layout.replannable_root_moves(logical))
    }

    fn parent_conflict(&self, from: &BuildPath, to: &BuildPath) -> Option<PathBuf> {
        let from = host_path(from);
        let to = host_path(to);
        // Toolchain packages own their declared virtual topology. A source
        // layout can also map the same installation, but a parent lookup
        // from the packaged root must use the worker's parent, not the
        // unrelated caller installation directory.
        let fixed = |depth| {
            self.0.iter().any(|layout| {
                layout
                    .runtime_candidates(from)
                    .into_iter()
                    .any(|(candidate, physical)| {
                        candidate >= depth && !layout.replannable_root_moves(&physical)
                    })
            })
        };
        self.0
            .iter()
            .find_map(|layout| layout.projection_parent_conflict(from, to, fixed))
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

/// Resolve an output role against the same directory topology as the
/// actual worker. The filename may not exist yet, and its parent's
/// spelling can contain symlinks or parent traversal.
fn output_destination(
    namespace: &ManifestNamespace<'_>,
    coordinates: &Coordinates<'_>,
    path: &Path,
) -> Result<Option<BuildPath>> {
    use crate::build_runtime::runtime_receipt::{ObservedPath, namespace::NamespaceLookup};
    let parent = path.parent().context("missing linker output parent")?;
    let name = path.file_name().context("missing linker output name")?;
    let observed = ObservedPath::new(parent.as_os_str().as_bytes().to_vec())?;
    if let NamespaceLookup::Present { path, object } = namespace.resolve(&observed, true)? {
        ensure!(
            object.is_directory(),
            "linker output parent is not a directory"
        );
        return Ok(Some(BuildPath::new(
            host_path(&path).join(name).as_os_str().as_bytes().to_vec(),
        )?));
    }
    // A live linker can name an output directory that the current root
    // has not captured yet. Resolve the real caller parent if available,
    // preserving symlink traversal rather than lexically deleting '..'.
    let mut resolved = BTreeSet::new();
    for physical in coordinates.candidates(parent) {
        match physical.canonicalize() {
            Ok(parent) => {
                ensure!(
                    parent.is_dir(),
                    "caller linker output parent is not a directory"
                );
                let logical = coordinates.logical(&parent)?.join(name);
                resolved.insert(BuildPath::new(logical.as_os_str().as_bytes().to_vec())?);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("resolve caller linker output parent"),
        }
    }
    ensure!(resolved.len() <= 1, "ambiguous linker output coordinate");
    if let Some(path) = resolved.into_iter().next() {
        return Ok(Some(path));
    }
    // A not-yet-created parent has no old caller output to exclude.
    // Canonically spelled generated names can still be declared now.
    Ok(BuildPath::new(path.as_os_str().as_bytes().to_vec()).ok())
}

fn manifest_mounts(plan: &CompilerPlan) -> Result<BTreeMap<BuildPath, &TreeManifest>> {
    plan.spec
        .mounts
        .iter()
        .map(|(path, id)| {
            let tree = plan
                .inputs
                .iter()
                .find(|tree| tree.id() == *id)
                .context("missing declared namespace mount")?;
            Ok((path.clone(), tree.manifest()))
        })
        .collect()
}

pub(super) struct LinkOutputLayout {
    pub(super) private: BTreeSet<BuildPath>,
    pub(super) companions: BTreeMap<BuildPath, (PathBuf, bool)>,
}

/// Resolve private and deliverable output roles against the same immutable
/// namespace. Most links have no companions and need no physical delivery
/// lookup or additional root composition.
pub(super) fn link_output_layout(
    plan: &CompilerPlan,
    outputs: &super::link_inputs::auxiliary::AuxiliaryOutputs,
    companions: &super::link_inputs::auxiliary::AuxiliaryOutputs,
    cwd: &Path,
) -> Result<LinkOutputLayout> {
    let root = if let Some(cached) = plan.current_namespace() {
        std::borrow::Cow::Borrowed(cached.namespace.prepared.manifest())
    } else {
        std::borrow::Cow::Owned(plan.spec.root.recipe.compose_prepared(&plan.inputs)?)
    };
    let namespace = ManifestNamespace::new(&root, manifest_mounts(plan)?)?;
    let coordinates = Coordinates(&plan.runtime_coordinates);
    let mut result = LinkOutputLayout {
        private: BTreeSet::new(),
        companions: BTreeMap::new(),
    };
    for (path, output) in &outputs.files {
        if output.append {
            continue;
        }
        let companion = companions.files.contains_key(path);
        let Some(logical) = output_destination(&namespace, &coordinates, &cwd.join(path))? else {
            ensure!(
                !companion,
                "invalid linker companion path: {}",
                path.display()
            );
            continue;
        };
        result.private.insert(logical.clone());
        if !companion {
            continue;
        }
        let Some(destination) =
            companion_destination(plan, &coordinates, &logical, output.required)?
        else {
            continue;
        };
        match result.companions.entry(logical) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert((destination, output.required));
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                ensure!(
                    entry.get().0 == destination,
                    "conflicting linker companion destinations"
                );
                entry.get_mut().1 |= output.required;
            }
        }
    }
    Ok(result)
}

/// Writable scratch is not synonymous with a private namespace. Rust
/// admits the caller's cwd and output directories as scratch so codegen
/// can create temporaries; explicit linker outputs there still belong
/// to the caller. Only genuinely worker-owned roots are private.
fn worker_private_path(
    spec: &ExecutionSpec,
    private_roots: &BTreeSet<BuildPath>,
    path: &BuildPath,
) -> bool {
    private_roots
        .iter()
        .any(|root| path.within(root.as_bytes()))
        || spec
            .late_link
            .as_ref()
            .is_some_and(|link| path.within(link.control.as_bytes()))
        || (private_temp(&spec.command)
            && path.within(TEMP_DIRECTORY.as_bytes())
            && spec
                .scratch
                .iter()
                .any(|scratch| scratch.as_bytes() == TEMP_DIRECTORY.as_bytes()))
        || path.within(b"/proc")
        || path.within(b"/dev")
}

/// A worker-private artifact never becomes a caller destination. A named
/// child of a split-link generated tree is staged next to that tree and
/// joined only after verified delivery.
fn companion_destination(
    plan: &CompilerPlan,
    coordinates: &Coordinates<'_>,
    logical: &BuildPath,
    required: bool,
) -> Result<Option<PathBuf>> {
    if worker_private_path(&plan.spec, &plan.runtime_private_roots, logical) {
        return Ok(None);
    }
    if let Some((tree_name, _)) = plan.spec.outputs.iter().find(|(_, tree)| {
        tree.kind == crate::build_runtime::OutputKind::GeneratedTree
            && logical != &tree.path
            && logical.within(tree.path.as_bytes())
    }) {
        let stage = plan
            .destinations
            .get(tree_name)
            .context("missing generated tree staging destination")?
            .parent()
            .context("missing generated tree staging parent")?
            .join(crate::build_runtime::wire::link_output_name(logical));
        return Ok(Some(stage));
    }
    let parent = host_path(logical)
        .parent()
        .context("missing linker companion parent")?;
    let name = host_path(logical)
        .file_name()
        .context("missing linker companion filename")?;
    let mut destinations = BTreeSet::new();
    for candidate in coordinates.candidates(parent) {
        match candidate.canonicalize() {
            Ok(parent) => {
                ensure!(
                    parent.is_dir(),
                    "linker companion parent is not a directory"
                );
                destinations.insert(parent.join(name));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("resolve linker companion destination"),
        }
    }
    ensure!(
        destinations.len() <= 1,
        "ambiguous linker companion destination"
    );
    let destination = destinations.into_iter().next();
    ensure!(
        destination.is_some() || !required,
        "missing caller linker companion parent: {logical:?}"
    );
    Ok(destination)
}

/// Prior cold observation revalidated by this origin before seed restoration.
#[derive(Clone)]
pub(super) struct RetainedRuntimeProof {
    pub(super) proof: IncrementalProof,
    /// Full evidence revalidated at preflight using the current source bytes.
    pub(super) evidence: ContentId,
    pub(super) link_contexts: Vec<ContentId>,
    pub(super) link_required: BTreeSet<TreePath>,
}

struct Capture<'a> {
    coordinates: Coordinates<'a>,
    spec: &'a ExecutionSpec,
    private_outputs: &'a BTreeSet<BuildPath>,
    projected_dirs: &'a BTreeSet<BuildPath>,
    private_roots: &'a BTreeSet<BuildPath>,
    mapping: MappedTree,
    members: MappedTree,
    /// Recheck all lookup witnesses after hashing. A path appearing during
    /// preparation cannot silently change the approved action.
    witnesses: BTreeMap<BuildPath, Candidate>,
    content_paths: BTreeSet<BuildPath>,
    directories: BTreeMap<BuildPath, Vec<Vec<u8>>>,
    used_content: BTreeSet<BuildPath>,
    compiler_source_content: BTreeSet<BuildPath>,
    analyzed_source_content: BTreeSet<BuildPath>,
    opaque_content: BTreeSet<BuildPath>,
    used_metadata: BTreeSet<BuildPath>,
    opaque_metadata: BTreeSet<BuildPath>,
    used_topology: BTreeSet<BuildPath>,
    negative: BTreeSet<BuildPath>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Candidate {
    Private,
    Absent,
    Present {
        physical: PathBuf,
        kind: PathKind,
        version: Box<FileVersion>,
    },
}

/// A caller namespace changed during optimistic capture. Discard the whole
/// capture, not just the changed witness: the other observations may depend
/// on the old directory or inode. Only this typed conflict is retryable.
#[derive(Debug)]
struct CaptureChanged(BuildPath);

impl std::fmt::Display for CaptureChanged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "runtime caller namespace changed during capture: {:?}",
            self.0
        )
    }
}

impl std::error::Error for CaptureChanged {}

fn ensure_stable<T: PartialEq>(path: &BuildPath, previous: &T, current: &T) -> Result<()> {
    if previous != current {
        return Err(CaptureChanged(path.clone()).into());
    }
    Ok(())
}

fn retry_capture<T>(attempts: u32, mut capture: impl FnMut() -> Result<T>) -> Result<T> {
    ensure!(attempts > 0, "zero runtime capture attempts");
    for _ in 1..attempts {
        match capture() {
            Err(error) if error.is::<CaptureChanged>() => {
                debug!("discarding unstable runtime capture: {error:#}");
            }
            result => return result,
        }
    }
    capture()
}

impl<'a> Capture<'a> {
    fn new(plan: &'a CompilerPlan) -> Self {
        Self {
            coordinates: Coordinates(&plan.runtime_coordinates),
            spec: &plan.spec,
            private_outputs: &plan.runtime_private_outputs,
            projected_dirs: &plan.runtime_projected_dirs,
            private_roots: &plan.runtime_private_roots,
            mapping: MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
            members: MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
            witnesses: BTreeMap::new(),
            content_paths: BTreeSet::new(),
            directories: BTreeMap::new(),
            used_content: BTreeSet::new(),
            compiler_source_content: BTreeSet::new(),
            analyzed_source_content: BTreeSet::new(),
            opaque_content: BTreeSet::new(),
            used_metadata: BTreeSet::new(),
            opaque_metadata: BTreeSet::new(),
            used_topology: BTreeSet::new(),
            negative: BTreeSet::new(),
        }
    }

    fn private(&self, path: &BuildPath) -> bool {
        self.private_outputs.contains(path)
            || worker_private_path(self.spec, self.private_roots, path)
            || self
                .spec
                .outputs
                .values()
                .any(|output| output.path == *path && !output.kind.is_tree())
    }

    fn literal_conflict(&self, physical: PathBuf) -> anyhow::Error {
        if self.spec.rust_argument_offset.is_some() {
            super::RuntimeLiteralConflict(physical).into()
        } else {
            crate::compiler::artifact_relocation::RelocationFailure::SourceProjection.into()
        }
    }

    fn candidate(&self, path: &BuildPath) -> Result<Candidate> {
        if self.private(path) {
            return Ok(Candidate::Private);
        }
        let candidates = self.coordinates.candidates(host_path(path));
        if candidates.is_empty() {
            // A literal absolute reference to a moved source name is not
            // an absent caller input. Do not silently hide it or create a
            // second artificial inode; execute the physical namespace.
            if self.coordinates.moved_literal(host_path(path)) {
                return match fs::symlink_metadata(host_path(path)) {
                    Ok(_) => Err(self.literal_conflict(host_path(path).to_owned()))
                        .with_context(|| format!("runtime literal caller path {path:?}")),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        Ok(Candidate::Absent)
                    }
                    Err(error) => {
                        Err(error).with_context(|| format!("inspect literal source path {path:?}"))
                    }
                };
            }
            return Ok(Candidate::Private);
        }
        self.coordinates.candidate(path, candidates)
    }

    fn names(&self, path: &BuildPath) -> Result<Vec<Vec<u8>>> {
        // The compiler selected the exact crate dependency set in its
        // origin-side, no-codegen query. The worker enumerates that
        // admitted projection, not unrelated crate candidates. Named
        // runtime lookups still resolve normally against the caller.
        if self.private(path) || self.projected_dirs.contains(path) {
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
                "runtime closure keyed negative witnesses: {:?}",
                self.negative.iter().map(host_path).collect::<Vec<_>>()
            );
        }
    }

    fn recheck(&self) -> Result<()> {
        for (path, previous) in &self.witnesses {
            ensure_stable(path, previous, &self.candidate(path)?)?;
        }
        for (path, previous) in &self.directories {
            ensure_stable(path, previous, &self.names(path)?)?;
        }
        Ok(())
    }
    fn prepare_trees(
        mut self,
        native: Option<&NativePreparation>,
    ) -> Result<(PreparedTree, PreparedTree)> {
        let mapping = std::mem::replace(
            &mut self.mapping,
            MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
        );
        let members = std::mem::replace(
            &mut self.members,
            MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
        )
        .prepare()?;
        let tree = if let Some(native) = native {
            native.prepare_mapping(mapping)
        } else {
            mapping.prepare()
        };
        // If a file disappeared during preparation, prefer the typed
        // namespace conflict over the incidental capture error. A stable
        // namespace with a real I/O failure still reports that failure.
        self.recheck()?;
        Ok((
            members,
            tree.context("capture runtime-discovered caller inputs")?,
        ))
    }
}

impl CallerNamespace for Capture<'_> {
    fn used(&mut self, path: &BuildPath, content: bool) {
        if content {
            self.used_content.insert(path.clone());
            self.opaque_content.insert(path.clone());
        } else {
            self.used_topology.insert(path.clone());
        }
    }

    fn used_compiler_source(&mut self, path: &BuildPath, analyzed: bool) {
        self.used_content.insert(path.clone());
        self.compiler_source_content.insert(path.clone());
        if analyzed {
            self.analyzed_source_content.insert(path.clone());
        } else {
            // A loader call alone is not evidence that rustc owns
            // invalidation of the resulting bytes.
            self.opaque_content.insert(path.clone());
        }
    }

    fn used_metadata(&mut self, path: &BuildPath) {
        self.used_metadata.insert(path.clone());
    }

    fn used_opaque_metadata(&mut self, path: &BuildPath) {
        self.used_metadata(path);
        self.opaque_metadata.insert(path.clone());
    }

    fn negative_witnesses(&mut self, paths: &BTreeSet<BuildPath>) {
        self.negative.extend(paths.iter().cloned());
    }

    fn parent_step(&mut self, from: &BuildPath, to: &BuildPath) -> Result<()> {
        if let Some(physical) = self.coordinates.parent_conflict(from, to) {
            return Err(self.literal_conflict(physical))
                .with_context(|| format!("runtime parent step {from:?} -> {to:?}"));
        }
        Ok(())
    }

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
                    | PathKind::AnonymousLink(_)
                    | PathKind::ExternalFileLink(_)
                    | PathKind::DescriptorLink { .. }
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

pub(super) struct ObservableInodes(BTreeMap<TreePath, Vec<TreePath>>);

impl ObservableInodes {
    pub(super) fn new(root: &TreeManifest) -> Self {
        let mut groups = BTreeMap::<TreePath, Vec<TreePath>>::new();
        for (path, entry) in &root.entries {
            if let TreeEntry::Hardlink(target) = entry {
                groups.entry(target.clone()).or_default().push(path.clone());
            }
        }
        Self(groups)
    }

    fn retain(&self, content: &mut BTreeSet<TreePath>, topology: &BTreeSet<TreePath>) {
        // Retain inode equivalence and link counts of every observable alias.
        for (target, aliases) in &self.0 {
            if std::iter::once(target)
                .chain(aliases)
                .any(|path| content.contains(path) || topology.contains(path))
            {
                content.insert(target.clone());
                content.extend(aliases.iter().cloned());
            }
        }
    }
}

/// Refine only speculative runtime layers, never a frontend or linker
/// input. A reduced root must execute again before any result is approved.
fn refine(
    plan: &mut CompilerPlan,
    namespace: &RuntimeNamespace,
    content: BTreeSet<BuildPath>,
    topology: BTreeSet<BuildPath>,
) -> Result<bool> {
    if !plan
        .spec
        .root
        .recipe
        .layers
        .iter()
        .any(|layer| layer.kind.is_runtime())
    {
        return Ok(false);
    }
    let relative = |paths: BTreeSet<BuildPath>| -> Result<BTreeSet<TreePath>> {
        paths
            .into_iter()
            .filter(|path| path.as_bytes() != b"/")
            .map(|path| TreePath::new(path.as_bytes()[1..].to_vec()))
            .collect()
    };
    let mut content = relative(content)?;
    content.extend(plan.runtime_link_required.iter().cloned());
    let topology = relative(topology)?;
    namespace.inodes.retain(&mut content, &topology);
    let recipe = plan.spec.root.recipe.clone();
    let mut layers = Vec::new();
    let mut added = Vec::<PreparedTree>::new();
    let mut marker = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
    let mut downgraded = BTreeSet::new();
    for layer in &recipe.layers {
        if !layer.kind.is_runtime() || layer.kind.is_link_source() {
            layers.push(layer.clone());
            continue;
        }
        let tree = plan
            .inputs
            .iter()
            .find(|tree| tree.id() == layer.tree)
            .context("missing runtime layer")?;
        let keep = |path: &TreePath, entry: &TreeEntry| {
            content.contains(path)
                || (topology.contains(path)
                    && (layer.kind.is_membership() || !matches!(entry, TreeEntry::File { .. })))
        };
        let projected = tree.select_matching(keep)?;
        // Only a discarded regular content entry can become a membership
        // marker. An unchanged projection needs no marker traversal.
        if projected
            .as_ref()
            .is_none_or(|projected| projected.id() != tree.id())
        {
            for (path, entry) in &tree.manifest().entries {
                if !keep(path, entry)
                    && topology.contains(path)
                    && matches!(entry, TreeEntry::File { .. })
                    && downgraded.insert(path.clone())
                {
                    marker.add_bytes(path.clone(), Vec::new(), TreeMetadata::MEMBERSHIP_FILE)?;
                }
            }
        }
        if let Some(projected) = projected {
            layers.push(TreeLayer {
                tree: projected.id(),
                ..layer.clone()
            });
            if projected.id() != tree.id() {
                added.push(projected);
            }
        }
    }
    if !downgraded.is_empty() {
        let marker = marker.prepare()?;
        layers.push(TreeLayer {
            tree: marker.id(),
            kind: TreeLayerKind::RuntimeMembership,
            source: None,
            destination: None,
        });
        added.push(marker);
    }
    commit_refinement(plan, recipe, layers, added)
}

fn commit_refinement(
    plan: &mut CompilerPlan,
    mut recipe: crate::build_runtime::TreeRecipe,
    layers: Vec<TreeLayer>,
    added: Vec<PreparedTree>,
) -> Result<bool> {
    if layers == recipe.layers
        && plan
            .current_namespace()
            .is_some_and(|cached| cached.hardlinks_bound)
    {
        return Ok(false);
    }
    recipe.layers = layers;
    recipe.hardlinks.clear();
    recipe.capture_hardlinks(plan.inputs.iter().chain(&added))?;
    if recipe == plan.spec.root.recipe {
        if let Some(cached) = &mut plan.runtime_namespace {
            cached.hardlinks_bound = true;
        }
        return Ok(false);
    }
    let mut packages = plan.inputs.clone();
    packages.extend(added.iter().cloned());
    let refined = PreparedComposition::new(recipe, &packages)?.finish_namespace()?;
    if refined.root().id == plan.spec.root.id {
        // An approval preserves the exact declaration of the executing
        // attempt, including its membership roles. Do not install an
        // alternate recipe merely because it has the same physical digest.
        return Ok(false);
    }
    debug!(
        "runtime closure refined from {:?} to {:?}",
        plan.spec.root.id,
        refined.root().id
    );
    plan.install_namespace(refined, true)?;
    plan.inputs.extend(added);
    plan.spec.validate()?;
    Ok(true)
}

/// Prepopulate known loader inputs in the ordinary runtime layer, not
/// the immutable compiler package. Resolve the real caller topology using
/// the same path traversal and capture machinery as a missing observation.
pub(super) fn seed_bootstrap(
    plan: &mut CompilerPlan,
    native: Option<&NativePreparation>,
) -> Result<()> {
    use crate::build_runtime::runtime_receipt::{
        ObservedPath,
        namespace::{NamespaceLookup, ResolutionPolicy, resolve_path_with_parent},
    };
    let RuntimeDependencies::Observe { max_attempts } = plan.spec.runtime_dependencies else {
        anyhow::bail!("runtime bootstrap requires observation");
    };
    for path in plan.runtime_bootstrap.clone() {
        let operand = ObservedPath::new(path.as_os_str().as_bytes().to_vec())?;
        let prepared = retry_capture(max_attempts, || {
            let namespace = plan.runtime_namespace()?;
            let base = &namespace.prepared;
            let mut capture = Capture::new(plan);
            let resolved = resolve_path_with_parent(
                &operand,
                ResolutionPolicy::ordinary(true),
                |path, from| {
                    if let Some(from) = from {
                        capture.parent_step(from, path)?;
                    }
                    if path.as_bytes() == b"/" {
                        return Ok(Some(PathKind::Directory));
                    }
                    let relative = TreePath::new(path.as_bytes()[1..].to_vec())?;
                    if let Some(entry) = base.entry(&relative)
                        && !base.is_membership(&relative)
                    {
                        let entry = if let TreeEntry::Hardlink(target) = entry {
                            base.entry(target)
                                .context("missing bootstrap hardlink target")?
                        } else {
                            entry
                        };
                        return Ok(Some(match entry {
                            TreeEntry::Directory(_) => PathKind::Directory,
                            TreeEntry::File { .. } => PathKind::File,
                            TreeEntry::Symlink { target, .. } => PathKind::Symlink(target.clone()),
                            TreeEntry::Hardlink(_) => anyhow::bail!("nested bootstrap hardlink"),
                        }));
                    }
                    Ok(match capture.discover(path)? {
                        CallerEntry::Present(kind) => Some(kind),
                        CallerEntry::Absent | CallerEntry::Private => None,
                    })
                },
            )?;
            // An absent or non-file loader configuration must not create
            // speculative parent directories in the worker.
            if !matches!(
                resolved,
                NamespaceLookup::Present {
                    object: PathKind::File,
                    ..
                }
            ) || capture.content_paths.is_empty()
            {
                return Ok(None);
            }
            let (_, tree) = capture.prepare_trees(native)?;
            Ok(Some(tree))
        })?;
        if let Some(tree) = prepared {
            plan.extend_inputs_inner(vec![tree], TreeLayerKind::RuntimeContent, true)?;
        }
    }
    Ok(())
}

/// Reconstruct only the final attempt's retained caller nodes. No old
/// provisional lookups or bytes are needed to reproduce a cache identity.
pub(super) fn restore_seed(
    plan: &mut CompilerPlan,
    native: Option<&NativePreparation>,
    seed: &crate::build_runtime::wire::RuntimeSeed,
) -> Result<()> {
    let namespace = plan.runtime_namespace()?;
    let base = &namespace.prepared;
    let mut capture = Capture::new(plan);
    // Auto-generated parent entries may be synthetic ancestors of a
    // relocated toolchain. Trust only directories already established by
    // the initial plan. All other retained directories must still be real
    // caller directories; never follow a newly substituted ancestor link.
    for path in &seed.directories {
        if let Some(entry) = base.entry(path) {
            ensure!(
                matches!(entry, TreeEntry::Directory(_)),
                "retained runtime parent changed type: {path:?}"
            );
            continue;
        }
        let path = BuildPath::new([b"/", path.as_bytes()].concat())?;
        ensure!(
            capture.discover(&path)? == CallerEntry::Present(PathKind::Directory),
            "retained runtime parent changed type or disappeared: {path:?}"
        );
    }
    for path in &seed.content {
        if base.entry(path).is_some() && !base.is_membership(path) {
            continue;
        }
        let path = BuildPath::new([b"/", path.as_bytes()].concat())?;
        ensure!(
            matches!(capture.discover(&path)?, CallerEntry::Present(_)),
            "retained runtime input disappeared: {path:?}"
        );
    }
    for path in &seed.membership {
        if base.entry(path).is_some() {
            continue;
        }
        let path = BuildPath::new([b"/", path.as_bytes()].concat())?;
        ensure!(
            matches!(capture.member(&path)?, CallerEntry::Present(_)),
            "retained directory member disappeared: {path:?}"
        );
    }
    let (members, tree) = capture.prepare_trees(native)?;
    plan.extend_runtime_inputs(members, tree)
}

// Keep execution-root identity separate from reusable result identity.
// The admitted root remains immutable throughout the approved attempt,
// while the verified closure binds each observed input according to use.
#[derive(serde::Serialize)]
enum RuntimeInputEvidence<'a> {
    Content(&'a TreeEntry),
    Metadata {
        size: u64,
        attributes: TreeMetadata,
    },
    Member,
    /// Retain the inode's declared attributes and topology; the compiler
    /// owns invalidation of the source contents and their length.
    CompilerSource {
        attributes: TreeMetadata,
    },
}

/// The source graph can own bytes independently of explicit metadata use.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceProjection {
    CompilerOwned,
    MetadataObserved,
}

struct RuntimeProjection<'a> {
    root: TreeMetadata,
    entries: BTreeMap<&'a TreePath, RuntimeInputEvidence<'a>>,
    negative: ContentId,
    live_links: &'a [ContentId],
    mount_layout: Option<ContentId>,
    external: bool,
}

impl RuntimeProjection<'_> {
    fn identity(&self) -> Result<ContentId> {
        let mut digest = crate::util::CompilerKeyHasher::new();
        if self.external {
            digest.delimiter(b"native-observed-external-closure-v1");
        } else {
            digest.delimiter(b"native-observed-runtime-closure-v4");
        }
        digest.update(self.negative.as_bytes());
        if let Some(layout) = self.mount_layout {
            digest.delimiter(b"observed-mount-layout");
            digest.update(layout.as_bytes());
        }
        digest.update(&sccache_binary_codec::encoding().encode(&(
            self.root,
            &self.entries,
            self.live_links,
        ))?);
        Ok(digest.finish())
    }

    /// The trace compares the exact projected values, not the unprojected
    /// tree or the order of the compiler's syscalls.
    fn trace_fields(
        &self,
        negative_paths: &BTreeSet<BuildPath>,
    ) -> Result<Vec<(String, ContentId)>> {
        use crate::compiler::input_evidence::bounded_role_with_limit;
        use crate::util::CompilerKeyHasher;
        let codec = sccache_binary_codec::encoding();
        let mut fields = vec![
            (
                "closure/root-metadata".into(),
                ContentId::of(&codec.encode(&self.root)?),
            ),
            ("closure/absence".into(), self.negative),
            (
                "closure/live-links".into(),
                ContentId::of(&codec.encode(&self.live_links)?),
            ),
        ];
        if let Some(layout) = self.mount_layout {
            fields.push(("closure/mount-layout".into(), layout));
        }
        let mut roles = BTreeMap::<&str, CompilerKeyHasher>::new();
        let mut entries = BTreeMap::<&str, BTreeMap<String, ContentId>>::new();
        for (path, entry) in &self.entries {
            let role = match entry {
                RuntimeInputEvidence::Content(TreeEntry::File { .. }) => "content",
                RuntimeInputEvidence::Content(_) => "topology",
                RuntimeInputEvidence::Metadata { .. } => "metadata",
                RuntimeInputEvidence::Member => "member",
                RuntimeInputEvidence::CompilerSource { .. } => "compiler-source",
            };
            let value = ContentId::of(&codec.encode(entry)?);
            let digest = roles.entry(role).or_default();
            digest.delimiter(path.as_bytes());
            digest.delimiter(value.as_bytes());
            entries.entry(role).or_default().insert(
                format!("entry/{role}/{}", ContentId::of(path.as_bytes()).to_hex()),
                value,
            );
        }
        fields.extend(
            roles
                .into_iter()
                .map(|(role, digest)| (format!("closure/role/{role}"), digest.finish())),
        );
        // Separate budgets keep sparse metadata-only probes identifiable
        // even when the toolchain contains thousands of unrelated names.
        for (role, entries) in entries {
            fields.extend(bounded_role_with_limit(
                &format!("entry/{role}"),
                entries,
                if role == "content" { 128 } else { 64 },
            ));
        }
        fields.extend(bounded_role_with_limit(
            "absence",
            negative_paths
                .iter()
                .map(|path| {
                    let id = ContentId::of(path.as_bytes());
                    (format!("absence/{}", id.to_hex()), id)
                })
                .collect(),
            64,
        ));
        Ok(fields)
    }
}

/// Diagnostic state is local to the origin and is never part of a request,
/// result receipt, or cache key. Only the ultimately approved plan is emitted.
#[derive(Clone, Default)]
pub(super) enum ClosureAudit {
    #[default]
    Disabled,
    Requested,
    Verified {
        identity: ContentId,
        fields: Vec<(String, ContentId)>,
    },
}

impl ClosureAudit {
    pub(super) fn for_request(dependencies: RuntimeDependencies) -> Self {
        if dependencies.observes() && crate::server::activity::trace_context().is_some() {
            Self::Requested
        } else {
            Self::Disabled
        }
    }

    const fn enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    fn approve(&mut self, audit: Option<Self>, decision: &DependencyDecision) {
        if matches!(decision, DependencyDecision::Verified { .. })
            && let Some(audit) = audit
        {
            *self = audit;
        }
    }

    pub(super) fn emit(
        &self,
        request: &crate::build_runtime::wire::ActionRequest,
        dependencies: RuntimeDependencies,
        key: crate::build_runtime::ActionKey,
    ) {
        let Self::Verified { identity, fields } = self else {
            return;
        };
        if dependencies
            != (RuntimeDependencies::Verified {
                evidence: *identity,
            })
        {
            return;
        }
        let mut fields = fields.clone();
        fields.push(("closure/digest".into(), *identity));
        // A semantic result key hashes the exact execution context into
        // one component. Retain independently comparable context fields.
        fields.extend(crate::compiler::input_evidence::bounded_role_with_limit(
            "context",
            request
                .execution_context_fingerprint()
                .components
                .iter()
                .map(|(name, id)| {
                    let name = if name.is_ascii() && name.len() <= 248 {
                        format!("context/{name}")
                    } else {
                        format!("context-digest/{}", ContentId::of(name.as_bytes()).to_hex())
                    };
                    (name, *id)
                })
                .collect(),
            64,
        ));
        crate::compiler::input_evidence::emit(
            crate::server::activity::NATIVE_CLOSURE_EVIDENCE_KIND,
            ContentId(key.0),
            fields,
        );
    }
}

fn projected_runtime_evidence<'a>(
    root: &'a TreeManifest,
    inodes: &ObservableInodes,
    [content, metadata, topology]: [&BTreeSet<BuildPath>; 3],
    negative: ContentId,
    live_links: &'a [ContentId],
    mount_layout: Option<ContentId>,
    sources: Option<&BTreeMap<TreePath, SourceProjection>>,
) -> Result<RuntimeProjection<'a>> {
    let mut content = content
        .iter()
        .filter(|path| path.as_bytes() != b"/")
        .map(|path| TreePath::new(path.as_bytes()[1..].to_vec()))
        .collect::<Result<BTreeSet<_>>>()?;
    let metadata = metadata
        .iter()
        .filter(|path| path.as_bytes() != b"/")
        .map(|path| TreePath::new(path.as_bytes()[1..].to_vec()))
        .collect::<Result<BTreeSet<_>>>()?;
    let topology = topology
        .iter()
        .filter(|path| path.as_bytes() != b"/")
        .map(|path| TreePath::new(path.as_bytes()[1..].to_vec()))
        .collect::<Result<BTreeSet<_>>>()?;
    let observed_names = metadata.union(&topology).cloned().collect();
    inodes.retain(&mut content, &observed_names);
    let mut entries = BTreeMap::new();
    // Keep admitted topology, even for an unobserved member. Inode
    // assignment, link counts and directory ordering depend on namespace
    // geometry, not on unrelated regular-file bytes. No additional caller
    // directory is inventoried for this identity.
    for (path, entry) in &root.entries {
        let source = sources.and_then(|sources| sources.get(path));
        let entry = match (entry, source) {
            (
                TreeEntry::File {
                    metadata: attributes,
                    ..
                },
                Some(SourceProjection::CompilerOwned),
            ) => RuntimeInputEvidence::CompilerSource {
                attributes: *attributes,
            },
            (
                TreeEntry::File {
                    blob,
                    metadata: attributes,
                },
                Some(SourceProjection::MetadataObserved),
            ) => RuntimeInputEvidence::Metadata {
                size: blob.size,
                attributes: *attributes,
            },
            (
                TreeEntry::File {
                    blob,
                    metadata: attributes,
                },
                _,
            ) if !content.contains(path) => {
                if metadata.contains(path) {
                    RuntimeInputEvidence::Metadata {
                        size: blob.size,
                        attributes: *attributes,
                    }
                } else {
                    RuntimeInputEvidence::Member
                }
            }
            _ => RuntimeInputEvidence::Content(entry),
        };
        entries.insert(path, entry);
    }
    Ok(RuntimeProjection {
        root: root.root,
        entries,
        negative,
        live_links,
        mount_layout,
        external: sources.is_some(),
    })
}

/// Candidate compiler-owned file projection. Use the canonical inode, not
/// the source spelling: an independent byte or metadata read through any
/// hardlink member is a dependency of the same regular file.
fn source_projection(
    root: &TreeManifest,
    analyzed: &BTreeSet<BuildPath>,
    opaque_content: &BTreeSet<BuildPath>,
    opaque_metadata: &BTreeSet<BuildPath>,
) -> Result<BTreeMap<TreePath, SourceProjection>> {
    let canonical = |paths: &BTreeSet<BuildPath>| -> Result<BTreeSet<TreePath>> {
        let mut inodes = BTreeSet::new();
        for path in paths {
            if path.as_bytes() == b"/" {
                continue;
            }
            let path = TreePath::new(path.as_bytes()[1..].to_vec())?;
            match root.entries.get(&path) {
                Some(TreeEntry::File { .. }) => {
                    inodes.insert(path);
                }
                Some(TreeEntry::Hardlink(target))
                    if matches!(root.entries.get(target), Some(TreeEntry::File { .. })) =>
                {
                    inodes.insert(target.clone());
                }
                _ => {}
            }
        }
        Ok(inodes)
    };
    let analyzed = canonical(analyzed)?;
    let external = canonical(opaque_content)?;
    let metadata = canonical(opaque_metadata)?;
    Ok(analyzed
        .difference(&external)
        .map(|path| {
            (
                path.clone(),
                if metadata.contains(path) {
                    SourceProjection::MetadataObserved
                } else {
                    SourceProjection::CompilerOwned
                },
            )
        })
        .collect())
}

/// A dep-info entry describes a compiler input, not every use of that
/// input by a reused work product. In particular the assembler can consume
/// an ordinary Rust source dependency independently. Until the compiler can
/// provide a work-product-level dependency proof, bind a retained observed
/// session to the complete verified action, including its command context.
fn incremental_evidence(
    spec: &ExecutionSpec,
    evidence: crate::build_runtime::ContentId,
) -> Result<crate::build_runtime::ContentId> {
    let mut resolved = spec.clone();
    resolved.resolve_dependencies(Some(evidence))?;
    let key = resolved.action_request()?.action_fingerprint()?.key()?;
    let mut digest = crate::util::CompilerKeyHasher::new();
    digest.delimiter(b"native-observed-incremental-approval-v2");
    digest.update(&key.0);
    Ok(digest.finish())
}

/// Bind the exact execution context separately from compiler-owned source
/// contents. The toolchain is immutable, including the admitted driver.
fn external_guard(spec: &ExecutionSpec, external: ContentId) -> Result<ContentId> {
    let mut resolved = spec.clone();
    resolved.compiler_result = None;
    resolved.resolve_dependencies(Some(external))?;
    let key = resolved.action_request()?.action_fingerprint()?.key()?;
    let toolchain = spec
        .root
        .recipe
        .layers
        .first()
        .context("missing incremental toolchain")?
        .tree;
    let mut digest = crate::util::CompilerKeyHasher::new();
    digest.delimiter(b"native-observed-incremental-external-v1");
    digest.update(&key.0);
    digest.update(&toolchain.0);
    Ok(digest.finish())
}

fn reconcile_attempt(
    namespace: &ManifestNamespace<'_>,
    capture: &mut Capture<'_>,
    receipt: &RuntimeReceipt,
    private_mounts: &BTreeSet<BuildPath>,
    members: &BTreeSet<BuildPath>,
    warm: bool,
) -> Result<Validation> {
    let prior_usage = (warm && log::log_enabled!(log::Level::Debug)).then(|| {
        (
            capture.used_content.clone(),
            capture.used_metadata.clone(),
            capture.used_topology.clone(),
            capture.negative.clone(),
        )
    });
    let validation = reconcile(namespace, capture, receipt, private_mounts, members)?;
    if let Some((content, metadata, topology, negative)) = prior_usage {
        for (role, current, previous) in [
            ("content", &capture.used_content, &content),
            ("metadata", &capture.used_metadata, &metadata),
            ("topology", &capture.used_topology, &topology),
            ("absence", &capture.negative, &negative),
        ] {
            debug!(
                "warm runtime additional {role}: {:?}",
                current
                    .difference(previous)
                    .map(host_path)
                    .collect::<Vec<_>>()
            );
        }
    }
    Ok(validation)
}

fn replay_retained(
    prior: &RetainedRuntimeProof,
    current_contexts: &[ContentId],
    namespace: &ManifestNamespace<'_>,
    capture: &mut Capture<'_>,
    private_mounts: &BTreeSet<BuildPath>,
    members: &BTreeSet<BuildPath>,
) -> bool {
    if !current_contexts.is_empty() && current_contexts != prior.link_contexts {
        return false;
    }
    match reconcile(
        namespace,
        capture,
        &prior.proof.replay.receipt,
        private_mounts,
        members,
    ) {
        Ok(Validation::Verified(_)) => true,
        Ok(Validation::Retry) => false,
        Err(error) => {
            debug!("retained dependency proof changed during execution: {error:#}");
            false
        }
    }
}

fn extend_discovered_inputs(
    plan: &mut CompilerPlan,
    members: PreparedTree,
    tree: PreparedTree,
) -> Result<DependencyDecision> {
    let previous = plan.spec.root.id;
    plan.extend_runtime_inputs(members, tree)?;
    ensure!(
        plan.spec.root.id != previous,
        "runtime input discovery did not extend the root"
    );
    Ok(DependencyDecision::Retry)
}

fn authorized_private_mounts(spec: &ExecutionSpec) -> Result<BTreeSet<BuildPath>> {
    let mut private_mounts = BTreeSet::new();
    if spec.rust_incremental_family()?.is_some() {
        private_mounts.insert(BuildPath::new(
            crate::build_runtime::RUST_INCREMENTAL_DIRECTORY
                .as_bytes()
                .to_vec(),
        )?);
    }
    Ok(private_mounts)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValidationScope {
    Complete,
    Early,
}

impl ValidationScope {
    fn unverified(self, complete: DependencyDecision) -> DependencyDecision {
        match self {
            Self::Complete => complete,
            Self::Early => DependencyDecision::EarlyArtifact { approved: false },
        }
    }

    fn verified(
        self,
        receipt: &RuntimeReceipt,
        evidence: ContentId,
        incremental_guard: ContentId,
    ) -> DependencyDecision {
        if receipt
            .incremental_guard
            .is_some_and(|previous| previous != incremental_guard)
        {
            debug!(
                "retained incremental external dependency proof changed; retrying cold: {:?} -> {incremental_guard:?}",
                receipt.incremental_guard
            );
            return self.unverified(DependencyDecision::RetryCold);
        }
        match self {
            Self::Complete => DependencyDecision::Verified {
                evidence,
                incremental_guard,
            },
            Self::Early => DependencyDecision::EarlyArtifact { approved: true },
        }
    }
}

pub(super) fn resolve(
    plan: &mut CompilerPlan,
    native: Option<&NativePreparation>,
    receipt: &RuntimeReceipt,
) -> Result<DependencyDecision> {
    let RuntimeDependencies::Observe { max_attempts } = plan.spec.runtime_dependencies else {
        anyhow::bail!("runtime capture requires an observed action");
    };
    if plan.runtime_closure_audit.enabled() {
        plan.runtime_closure_audit = ClosureAudit::Requested;
    }
    retry_capture(max_attempts, || {
        resolve_attempt(plan, native, receipt, ValidationScope::Complete)
    })
}

/// A prefix can authorize exact metadata bytes, but cannot refine or extend
/// a running attempt's immutable namespace. Final validation remains required.
pub(super) fn resolve_early(
    plan: &mut CompilerPlan,
    attempt_root: crate::build_runtime::TreeId,
    receipt: &RuntimeReceipt,
) -> DependencyDecision {
    if plan.spec.root.id == attempt_root {
        match resolve_attempt(plan, None, receipt, ValidationScope::Early) {
            Ok(decision) => return decision,
            Err(error) => debug!("early metadata proof not yet complete: {error:#}"),
        }
    }
    DependencyDecision::EarlyArtifact { approved: false }
}

/// Separate the reusable external proof from complete current result evidence.
/// Preflight replays the cold receipt against current source bytes. Its full
/// evidence must still describe the union of cold and warm accesses.
/// This allows retaining one replay without losing newly observed inputs or
/// incorrectly publishing a result under the old source identity.
struct ReplayEvidence {
    full: ContentId,
    external: Option<ContentId>,
    audit: Option<ClosureAudit>,
}

impl ReplayEvidence {
    fn capture(
        capture: &Capture<'_>,
        namespace: &RuntimeNamespace,
        receipt: &RuntimeReceipt,
        live_links: &[ContentId],
        mount_layout: ContentId,
        audit: bool,
    ) -> Result<Self> {
        let root = namespace.prepared.manifest();
        let negative = absence_identity(&capture.negative)?;
        let roles = [
            &capture.used_content,
            &capture.used_metadata,
            &capture.used_topology,
        ];
        let projection = projected_runtime_evidence(
            root,
            &namespace.inodes,
            roles,
            negative,
            live_links,
            Some(mount_layout),
            None,
        )?;
        let full = projection.identity()?;
        let audit = if audit {
            match projection.trace_fields(&capture.negative) {
                Ok(fields) => Some(ClosureAudit::Verified {
                    identity: full,
                    fields,
                }),
                Err(error) => {
                    debug!("Could not audit verified runtime closure: {error:#}");
                    None
                }
            }
        } else {
            None
        };
        let external =
            if capture.spec.source_driver.is_some() && receipt.analyzed_sources().is_some() {
                let sources = source_projection(
                    root,
                    &capture.analyzed_source_content,
                    &capture.opaque_content,
                    &capture.opaque_metadata,
                )?;
                Some(
                    projected_runtime_evidence(
                        root,
                        &namespace.inodes,
                        roles,
                        negative,
                        live_links,
                        Some(mount_layout),
                        Some(&sources),
                    )?
                    .identity()?,
                )
            } else {
                None
            };
        Ok(Self {
            full,
            external,
            audit,
        })
    }

    fn guard(&self, spec: &ExecutionSpec) -> Result<ContentId> {
        if spec.rust_incremental_family()?.is_none() {
            return Ok(self.full);
        }
        self.external.map_or_else(
            || incremental_evidence(spec, self.full),
            |external| external_guard(spec, external),
        )
    }
}

/// Refine the next attempt only after the current receipt is fully verified.
fn refine_verified_attempt(
    plan: &mut CompilerPlan,
    namespace: &RuntimeNamespace,
    mut used_content: BTreeSet<BuildPath>,
    used_metadata: BTreeSet<BuildPath>,
    used_topology: BTreeSet<BuildPath>,
    retained_links: Option<BTreeSet<TreePath>>,
) -> Result<bool> {
    // Metadata observations require the actual file attributes on the
    // next attempt, not a zero-size directory membership marker.
    used_content.extend(used_metadata);
    if let Some(prior) = &retained_links {
        for path in prior {
            used_content.insert(BuildPath::new([b"/", path.as_bytes()].concat())?);
        }
    }
    if plan.live_link_source.is_some() {
        let mut actual = plan.runtime_link_required.clone();
        if let Some(prior) = retained_links {
            actual.extend(prior);
        }
        let observed = used_content
            .iter()
            .chain(&used_topology)
            .filter(|path| path.as_bytes() != b"/")
            .map(|path| TreePath::new(path.as_bytes()[1..].to_vec()))
            .collect::<Result<BTreeSet<_>>>()?;
        if plan.finish_live_link_source(&actual, &observed)? {
            return Ok(true);
        }
    }
    refine(plan, namespace, used_content, used_topology)
}

fn resolve_attempt(
    plan: &mut CompilerPlan,
    native: Option<&NativePreparation>,
    receipt: &RuntimeReceipt,
    scope: ValidationScope,
) -> Result<DependencyDecision> {
    receipt.validate_source_authority(plan.spec.source_driver.is_some())?;
    if scope == ValidationScope::Early
        && receipt.incremental_guard.is_some()
        && plan.spec.source_driver.is_some()
    {
        return Ok(DependencyDecision::EarlyArtifact { approved: false });
    }
    let immutable = plan.runtime_namespace()?;
    let evidence_root = immutable.prepared.manifest();
    let response = crate::build_runtime::runtime_response_tree(&plan.spec, evidence_root)?;
    let members = &immutable.members;
    let namespace =
        ManifestNamespace::new_prepared(&immutable.prepared, manifest_mounts(plan)?, response)?
            .with_execution_layout(&plan.spec)?;
    let mut capture = Capture::new(plan);
    let private_mounts = authorized_private_mounts(&plan.spec)?;
    // A warm compiler can skip reads entirely. Independently replay the cold
    // attempt in a fresh overlay, retaining its dependencies alongside the
    // actual warm observations. Never replay mutations into the warm overlay.
    let retained = if let Some(guard) = receipt.incremental_guard {
        let prior = plan
            .retained_runtime
            .as_deref()
            .context("missing approved incremental proof")?;
        ensure!(
            prior.proof.guard == guard,
            "incremental proof changed after preflight"
        );
        if !replay_retained(
            prior,
            &plan.runtime_link_contexts,
            &namespace,
            &mut capture,
            &private_mounts,
            members,
        ) {
            return Ok(scope.unverified(DependencyDecision::RetryCold));
        }
        Some(prior)
    } else {
        None
    };
    let mount_layout = namespace.mount_layout_identity()?;
    let link_contexts = retained.map_or(plan.runtime_link_contexts.as_slice(), |prior| {
        prior.link_contexts.as_slice()
    });
    let validation = reconcile_attempt(
        &namespace,
        &mut capture,
        receipt,
        &private_mounts,
        members,
        retained.is_some(),
    )?;
    capture.log(validation);
    if let Validation::Verified(_) = validation {
        capture.recheck()?;
        // A cold compiler has no reused work products to qualify.
        // Its completed namespace observations suffice for this artifact.
        if scope == ValidationScope::Early && retained.is_none() {
            return Ok(DependencyDecision::EarlyArtifact { approved: true });
        }
        let proof = ReplayEvidence::capture(
            &capture,
            &immutable,
            receipt,
            link_contexts,
            mount_layout,
            scope == ValidationScope::Complete && plan.runtime_closure_audit.enabled(),
        )?;
        let incremental_guard = proof.guard(&plan.spec)?;
        if retained.is_some_and(|prior| prior.evidence != proof.full) {
            debug!(
                "warm dependency closure differs from the current preflight replay; retrying cold"
            );
            return Ok(scope.unverified(DependencyDecision::RetryCold));
        }
        let used_content = std::mem::take(&mut capture.used_content);
        let used_metadata = std::mem::take(&mut capture.used_metadata);
        let used_topology = std::mem::take(&mut capture.used_topology);
        drop(capture);
        let retained_links = retained.map(|prior| prior.link_required.clone());
        if scope == ValidationScope::Complete
            && refine_verified_attempt(
                plan,
                &immutable,
                used_content,
                used_metadata,
                used_topology,
                retained_links,
            )?
        {
            return Ok(DependencyDecision::Retry);
        }
        let decision = scope.verified(receipt, proof.full, incremental_guard);
        plan.runtime_closure_audit.approve(proof.audit, &decision);
        return Ok(decision);
    }
    if scope == ValidationScope::Early {
        return Ok(DependencyDecision::EarlyArtifact { approved: false });
    }
    let (members, tree) = capture.prepare_trees(native)?;
    extend_discovered_inputs(plan, members, tree)
}

/// Assert that the completed receipt would require a full caller input even
/// if the candidate had been admitted only as a directory member. This
/// exercises reconciliation of the actual namespace (including aliases,
/// failed lookups, and descriptor operations), not a pathname text search.
#[cfg(test)]
pub(super) fn verify_requires_content(
    plan: &mut CompilerPlan,
    receipt: &RuntimeReceipt,
    path: &TreePath,
) -> Result<()> {
    let immutable = plan.runtime_namespace()?;
    let response =
        crate::build_runtime::runtime_response_tree(&plan.spec, immutable.prepared.manifest())?;
    let namespace =
        ManifestNamespace::new_prepared(&immutable.prepared, manifest_mounts(plan)?, response)?
            .with_execution_layout(&plan.spec)?;
    let private = authorized_private_mounts(&plan.spec)?;
    let mut baseline = Capture::new(plan);
    assert!(matches!(
        reconcile(
            &namespace,
            &mut baseline,
            receipt,
            &private,
            &immutable.members
        )?,
        Validation::Verified(_)
    ));
    let path = BuildPath::new([b"/", path.as_bytes()].concat())?;
    let mut members = immutable.members.clone();
    assert!(members.insert(path.clone()));
    let mut candidate = Capture::new(plan);
    let validation = reconcile(&namespace, &mut candidate, receipt, &private, &members)?;
    assert!(
        validation == Validation::Retry && candidate.content_paths.contains(&path),
        "retained metadata did not require materialization during the final receipt: {path:?}; validation={validation:?}; observed content={:?}; metadata={:?}; topology={:?}",
        baseline.used_content.contains(&path),
        baseline.used_metadata.contains(&path),
        baseline.used_topology.contains(&path)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_capture_restarts_after_concurrent_directory_publication() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = BuildPath::new(directory.path().as_os_str().as_bytes().to_vec())?;
        let names = || -> Result<BTreeSet<_>> {
            fs::read_dir(directory.path())?
                .map(|entry| Ok(entry?.file_name()))
                .collect()
        };
        let original = directory.path().join("original");
        fs::write(&original, b"input")?;
        let mut published = false;
        let approved = retry_capture(2, || {
            let before = names()?;
            if !published {
                fs::write(directory.path().join("new-artifact"), b"new")?;
                published = true;
            }
            ensure_stable(&path, &before, &names()?)?;
            Ok(before)
        })?;
        assert_eq!(approved, names()?);
        assert_eq!(approved.len(), 2);
        // Continuous changes must never yield a partial approved capture.
        let mut generation = 0;
        let error = retry_capture(2, || {
            let before = names()?;
            generation += 1;
            fs::write(directory.path().join(generation.to_string()), b"new")?;
            ensure_stable(&path, &before, &names()?)?;
            Ok(before)
        })
        .expect_err("unstable capture cannot be approved");
        assert!(error.is::<CaptureChanged>());
        assert_eq!(generation, 2);
        Ok(())
    }

    #[test]
    fn semantic_runtime_identity_binds_selected_bytes_and_directory_topology() -> Result<()> {
        use crate::build_runtime::{BlobRef, ContentId};
        let entry = |bytes: &[u8]| TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(bytes),
                size: bytes.len() as u64,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        };
        let selected = BuildPath::new(b"/selected".to_vec())?;
        let member = BuildPath::new(b"/member".to_vec())?;
        let metadata = BTreeSet::from([BuildPath::new(b"/attributes".to_vec())?]);
        let content = BTreeSet::from([selected]);
        let topology = BTreeSet::from([member]);
        let mut root = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([
                (TreePath::new(b"selected".to_vec())?, entry(b"original")),
                (TreePath::new(b"member".to_vec())?, entry(b"unused")),
                (TreePath::new(b"attributes".to_vec())?, entry(b"old")),
                (TreePath::new(b"unobserved".to_vec())?, entry(b"unobserved")),
            ]),
        };
        let negative = ContentId::of(b"absence");
        let key = |root: &TreeManifest, negative| {
            projected_runtime_evidence(
                root,
                &ObservableInodes::new(root),
                [&content, &metadata, &topology],
                negative,
                &[],
                None,
                None,
            )?
            .identity()
        };
        let before = key(&root, negative)?;
        root.entries.insert(
            TreePath::new(b"member".to_vec())?,
            entry(b"new unused bytes"),
        );
        root.entries
            .insert(TreePath::new(b"unobserved".to_vec())?, entry(b"different"));
        root.entries
            .insert(TreePath::new(b"attributes".to_vec())?, entry(b"new"));
        assert_eq!(before, key(&root, negative)?);
        root.entries
            .insert(TreePath::new(b"attributes".to_vec())?, entry(b"longer"));
        assert_ne!(before, key(&root, negative)?);
        root.entries
            .insert(TreePath::new(b"attributes".to_vec())?, entry(b"old"));
        let additional = TreePath::new(b"new-name".to_vec())?;
        root.entries.insert(additional.clone(), entry(b""));
        assert_ne!(before, key(&root, negative)?);
        root.entries.remove(&additional);
        assert_ne!(before, key(&root, ContentId::of(b"new absence"))?);
        root.entries.insert(
            TreePath::new(b"selected".to_vec())?,
            entry(b"selected changed"),
        );
        assert_ne!(before, key(&root, negative)?);
        Ok(())
    }

    #[test]
    fn runtime_closure_trace_explains_actual_projected_identity() -> Result<()> {
        use crate::build_runtime::BlobRef;
        let file = |bytes: &[u8]| TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(bytes),
                size: bytes.len() as u64,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        };
        let path = |name: &str| TreePath::new(name.as_bytes().to_vec());
        let absolute = |name: &str| BuildPath::new(format!("/{name}").into_bytes());
        let mut root = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([
                (path("selected")?, file(b"one")),
                (path("metadata")?, file(b"old")),
                (path("unobserved")?, file(b"unused")),
            ]),
        };
        let selected = BTreeSet::from([absolute("selected")?]);
        let metadata = BTreeSet::from([absolute("metadata")?]);
        let topology = BTreeSet::new();
        let absent = BTreeSet::from([absolute("missing")?]);
        let links = [ContentId::of(b"linker context")];
        let layout = ContentId::of(b"mount layout");
        let project = |root: &TreeManifest,
                       absent: &BTreeSet<BuildPath>,
                       links: &[ContentId],
                       layout|
         -> Result<_> {
            let projection = projected_runtime_evidence(
                root,
                &ObservableInodes::new(root),
                [&selected, &metadata, &topology],
                absence_identity(absent)?,
                links,
                Some(layout),
                None,
            )?;
            Ok((
                projection.identity()?,
                projection
                    .trace_fields(absent)?
                    .into_iter()
                    .collect::<BTreeMap<_, _>>(),
            ))
        };
        let original = project(&root, &absent, &links, layout)?;
        root.entries
            .insert(path("unobserved")?, file(b"arbitrary unobserved content"));
        root.entries.insert(path("metadata")?, file(b"new"));
        assert_eq!(original, project(&root, &absent, &links, layout)?);
        let changed = |after: (ContentId, BTreeMap<String, ContentId>), field: &str| {
            assert_ne!(original.0, after.0);
            assert_ne!(original.1.get(field), after.1.get(field), "{field}");
        };
        root.entries.insert(path("selected")?, file(b"two"));
        changed(
            project(&root, &absent, &links, layout)?,
            "closure/role/content",
        );
        root.entries.insert(path("selected")?, file(b"one"));
        root.entries.insert(path("metadata")?, file(b"longer"));
        changed(
            project(&root, &absent, &links, layout)?,
            "closure/role/metadata",
        );
        root.entries.insert(path("metadata")?, file(b"new"));
        root.entries
            .insert(path("directory")?, TreeEntry::Directory(root.root));
        changed(
            project(&root, &absent, &links, layout)?,
            "closure/role/topology",
        );
        root.entries.remove(&path("directory")?);
        changed(
            project(
                &root,
                &BTreeSet::from([absolute("different")?]),
                &links,
                layout,
            )?,
            "closure/absence",
        );
        changed(
            project(&root, &absent, &[ContentId::of(b"different")], layout)?,
            "closure/live-links",
        );
        changed(
            project(&root, &absent, &links, ContentId::of(b"different"))?,
            "closure/mount-layout",
        );
        assert_eq!(original, project(&root, &absent, &links, layout)?);
        Ok(())
    }

    #[test]
    fn runtime_closure_trace_preserves_sparse_probes_in_large_namespaces() -> Result<()> {
        let mut root = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::new(),
        };
        for index in 0..300 {
            root.entries.insert(
                TreePath::new(format!("member{index}").into_bytes())?,
                TreeEntry::File {
                    blob: crate::build_runtime::BlobRef {
                        id: ContentId::of(b"member"),
                        size: 6,
                    },
                    metadata: TreeMetadata::compiler_file(0o644),
                },
            );
        }
        let absent = BTreeSet::new();
        let path = TreePath::new(b"probe".to_vec())?;
        let probe = BuildPath::new(b"/probe".to_vec())?;
        let metadata = BTreeSet::from([probe]);
        let empty = BTreeSet::new();
        let fields = |root: &TreeManifest| -> Result<_> {
            let projection = projected_runtime_evidence(
                root,
                &ObservableInodes::new(root),
                [&empty, &metadata, &empty],
                absence_identity(&absent)?,
                &[],
                None,
                None,
            )?;
            Ok(projection
                .trace_fields(&absent)?
                .into_iter()
                .collect::<BTreeMap<_, _>>())
        };
        root.entries.insert(
            path.clone(),
            TreeEntry::File {
                blob: crate::build_runtime::BlobRef {
                    id: ContentId::of(b"a"),
                    size: 1,
                },
                metadata: TreeMetadata::compiler_file(0o644),
            },
        );
        let before = fields(&root)?;
        let label = format!("entry/metadata/{}", ContentId::of(b"probe").to_hex());
        assert!(before.contains_key(&label));
        assert!(before.len() <= 80);
        root.entries.insert(
            path,
            TreeEntry::File {
                blob: crate::build_runtime::BlobRef {
                    id: ContentId::of(b"aa"),
                    size: 2,
                },
                metadata: TreeMetadata::compiler_file(0o644),
            },
        );
        let after = fields(&root)?;
        assert_ne!(before[&label], after[&label]);
        for (name, digest) in before
            .iter()
            .filter(|(name, _)| name.starts_with("entry/member-bucket/"))
        {
            assert_eq!(after.get(name), Some(digest));
        }
        Ok(())
    }

    #[test]
    fn projected_external_closure_retains_dual_role_inode_dependencies() -> Result<()> {
        let file = |bytes: &[u8]| TreeEntry::File {
            blob: crate::build_runtime::BlobRef {
                id: ContentId::of(bytes),
                size: bytes.len() as u64,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        };
        let path = |name: &[u8]| TreePath::new(name.to_vec());
        let absolute = |name: &[u8]| BuildPath::new([b"/", name].concat());
        let source = path(b"source")?;
        let alias = path(b"alias")?;
        let mut root = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([
                (source.clone(), file(b"old")),
                (alias.clone(), TreeEntry::Hardlink(source.clone())),
                (path(b"external")?, file(b"outside")),
            ]),
        };
        let analyzed = BTreeSet::from([absolute(b"source")?]);
        let external = BTreeSet::from([absolute(b"external")?]);
        let content = analyzed.union(&external).cloned().collect::<BTreeSet<_>>();
        let topology = BTreeSet::from([absolute(b"alias")?]);
        let digest = |root: &TreeManifest,
                      opaque: &BTreeSet<BuildPath>,
                      explicit_metadata: &BTreeSet<BuildPath>|
         -> Result<ContentId> {
            let sources = source_projection(root, &analyzed, opaque, explicit_metadata)?;
            projected_runtime_evidence(
                root,
                &ObservableInodes::new(root),
                [&content, &content, &topology],
                ContentId::of(b"absence"),
                &[],
                None,
                Some(&sources),
            )?
            .identity()
        };
        let no_metadata = BTreeSet::new();
        let alias_metadata = BTreeSet::from([absolute(b"alias")?]);
        let alias_content = external
            .union(&alias_metadata)
            .cloned()
            .collect::<BTreeSet<_>>();
        let original = digest(&root, &external, &no_metadata)?;
        let metadata_guard = digest(&root, &external, &alias_metadata)?;
        let content_guard = digest(&root, &alias_content, &no_metadata)?;
        root.entries.insert(source.clone(), file(b"new"));
        assert_eq!(original, digest(&root, &external, &no_metadata)?);
        assert_eq!(metadata_guard, digest(&root, &external, &alias_metadata)?);
        assert_ne!(content_guard, digest(&root, &alias_content, &no_metadata)?);
        root.entries.insert(source, file(b"longer source"));
        assert_eq!(original, digest(&root, &external, &no_metadata)?);
        assert_ne!(metadata_guard, digest(&root, &external, &alias_metadata)?);
        root.entries.insert(path(b"external")?, file(b"changed"));
        assert_ne!(original, digest(&root, &external, &no_metadata)?);
        root.entries.insert(path(b"external")?, file(b"outside"));
        root.entries.insert(alias, file(b"longer source"));
        assert_ne!(original, digest(&root, &external, &no_metadata)?);
        Ok(())
    }

    #[test]
    fn linker_output_parent_follows_actual_namespace_traversal() -> Result<()> {
        let mut root = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::new(),
        };
        for name in [
            b"work".as_slice(),
            b"work/sub",
            b"elsewhere",
            b"elsewhere/deep",
            b"elsewhere/out",
            b"work/out",
        ] {
            root.entries.insert(
                TreePath::new(name.to_vec())?,
                TreeEntry::Directory(root.root),
            );
        }
        root.entries.insert(
            TreePath::new(b"work/alias".to_vec())?,
            TreeEntry::Symlink {
                target: b"/elsewhere/deep".to_vec(),
                modified: root.root.modified,
            },
        );
        root.validate()?;
        let namespace = ManifestNamespace::new(&root, BTreeMap::new())?;
        let coordinates = Coordinates(&[]);
        for (operand, expected) in [
            ("/work/sub/../out/probe", "/work/out/probe"),
            ("/work/alias/../out/probe", "/elsewhere/out/probe"),
        ] {
            let path = output_destination(&namespace, &coordinates, Path::new(operand))?
                .context("missing resolved output")?;
            assert_eq!(path.as_bytes(), expected.as_bytes());
        }
        Ok(())
    }

    #[test]
    fn virtual_toolchain_parent_is_not_a_caller_installation_parent() -> Result<()> {
        use crate::build_runtime::runtime_receipt::{
            ObservedPath,
            namespace::{NamespaceLookup, ResolutionPolicy, resolve_path_with_parent},
        };
        let rust = PathBuf::from("/install/toolchains/nightly");
        let project = PathBuf::from("/checkout/project");
        let mut source = crate::dist::PathTransformer::new();
        source.add_replannable_root_mapping(rust.clone(), "/rust");
        source.add_replannable_root_mapping(PathBuf::from("/install/alias"), "/rust");
        source.add_replannable_root_mapping(project.clone(), "/project");
        let mut toolchain = crate::dist::PathTransformer::new();
        toolchain.add_root_mapping(rust.clone(), "/rust");
        let layouts = [source.into_layout(), toolchain.into_layout()];
        let coordinates = Coordinates(&layouts);
        let lookup = |operand: &[u8]| {
            resolve_path_with_parent(
                &ObservedPath::new(operand.to_vec())?,
                ResolutionPolicy::ordinary(true),
                |path, from| {
                    if let Some(from) = from
                        && let Some(conflict) = coordinates.parent_conflict(from, path)
                    {
                        return Err(super::super::RuntimeLiteralConflict(conflict).into());
                    }
                    Ok(match path.as_bytes() {
                        b"/" | b"/rust" | b"/project" => Some(PathKind::Directory),
                        b"/config" => Some(PathKind::File),
                        _ => None,
                    })
                },
            )
        };
        assert!(matches!(
            lookup(b"/rust/../config")?,
            NamespaceLookup::Present { path, .. } if path.as_bytes() == b"/config"
        ));
        let error = lookup(b"/project/../config").expect_err("source parent must be preserved");
        assert_eq!(
            error
                .downcast_ref::<super::super::RuntimeLiteralConflict>()
                .map(|conflict| &conflict.0),
            Some(&project)
        );
        // A literal caller-side reference into the installation is still
        // different from a traversal of the packaged virtual root.
        assert!(coordinates.moved_literal(&rust.join("lib/input")));
        Ok(())
    }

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
        let logical = BuildPath::new(b"/external-kernel-view".to_vec())?;
        let coordinates = Coordinates(&[]);
        let absent = coordinates.candidate(&logical, vec![directory.path().join("absent")])?;
        let kernel = coordinates.candidate(&logical, vec![PathBuf::from("/proc")])?;
        assert_eq!(absent, Candidate::Absent);
        assert_eq!(kernel, absent);
        assert!(matches!(
            coordinates.candidate(&logical, vec![ordinary])?,
            Candidate::Present {
                kind: PathKind::File,
                ..
            }
        ));
        assert!(matches!(
            coordinates.candidate(&logical, vec![alias])?,
            Candidate::Present {
                kind: PathKind::Symlink(_),
                ..
            }
        ));
        Ok(())
    }
}
