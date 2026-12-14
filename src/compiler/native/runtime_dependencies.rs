//! Resolve missing worker paths in the original caller coordinates and
//! prepare only the inputs requested by actual execution.
use super::{CompilerPlan, NativePreparation, RuntimeNamespace};
use crate::{
    build_runtime::{
        BuildPath, ContentId, ExecutionSpec, FileVersion, MappedMetadata, MappedTree, PreparedTree,
        TreeEntry, TreeLayerKind, TreeManifest, TreeMetadata, TreePath,
        runtime_receipt::{
            RuntimeReceipt,
            namespace::ManifestNamespace,
            overlay::PathKind,
            validation::{CallerEntry, CallerNamespace, Validation, absence_identity, reconcile},
        },
        wire::{DependencyDecision, IncrementalProof, RuntimeDependencies, RuntimeSeed},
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
    environment: Option<&crate::server::shared::installations::PreparedEnvironment>,
    outputs: &BTreeMap<String, crate::build_runtime::OutputSpec>,
) -> Result<()> {
    let temp = BuildPath::new(TEMP_DIRECTORY.as_bytes().to_vec())?;
    let relative = TreePath::new(temp.as_bytes()[1..].to_vec())?;
    // This is a new private namespace, not a mount hiding caller files.
    // Refuse collisions with any admitted input or output.
    ensure!(
        inputs
            .iter()
            .all(|tree| !tree.contains_path_or_descendant(&relative))
            && environment.is_none_or(|image| image.entry(relative.as_bytes()).is_none())
            && outputs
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

fn open_caller_path(path: &Path) -> rustix::io::Result<fs::File> {
    use rustix::fs::{Mode, OFlags, open};
    open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(fs::File::from)
}

/// Kernel-generated objects are resources of the execution namespace, not
/// immutable caller files. In particular sysfs and cgroupfs report synthetic
/// sizes and expose the caller's machine rather than the worker's machine.
/// Classify the actual filesystem of the inode, not its spelling: bind
/// mounts and symlinks into arbitrary directories obey the same contract.
fn kernel_managed_descriptor(descriptor: &fs::File) -> Result<bool> {
    let filesystem = rustix::fs::fstatfs(descriptor)?.f_type;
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

fn kernel_managed(path: &Path) -> Result<bool> {
    kernel_managed_descriptor(&open_caller_path(path)?)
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

    // Classify and inspect one pinned inode. A concurrent rename or removal
    // must not combine metadata from an old entry with the filesystem or
    // symlink target of its replacement. The capture rechecks the pathname
    // before approving or extending the execution namespace.
    fn inspect_candidate(
        &self,
        physical: PathBuf,
        descriptor: &fs::File,
    ) -> Result<Option<Candidate>> {
        if kernel_managed_descriptor(descriptor)
            .with_context(|| format!("classify runtime caller path {}", physical.display()))?
        {
            return Ok(None);
        }
        let metadata = descriptor.metadata()?;
        let kind = if metadata.is_dir() {
            PathKind::Directory
        } else if metadata.is_file() {
            PathKind::File
        } else if metadata.is_symlink() {
            let target = rustix::fs::readlinkat(descriptor, "", Vec::new())?;
            let target = Path::new(std::ffi::OsStr::from_bytes(target.as_bytes()));
            let target = if target.is_absolute() {
                self.logical(target)?
            } else {
                target.to_owned()
            };
            PathKind::Symlink(target.as_os_str().as_bytes().to_vec())
        } else {
            anyhow::bail!(
                "runtime caller input is not a regular file, directory or symlink: {}",
                physical.display()
            );
        };
        Ok(Some(Candidate::Present {
            physical,
            kind,
            version: Box::new(FileVersion::from(&metadata)),
        }))
    }

    fn candidate(&self, path: &BuildPath, candidates: Vec<PathBuf>) -> Result<Candidate> {
        let mut found = None;
        for physical in candidates {
            let descriptor = match open_caller_path(&physical) {
                Ok(descriptor) => descriptor,
                Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => continue,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("runtime caller path {}", physical.display()));
                }
            };
            let Some(candidate) = self
                .inspect_candidate(physical, &descriptor)
                .map_err(|error| capture_path_error(path, error))?
            else {
                continue;
            };
            if let Some(previous) = &found {
                // Relocated aliases of the same inode are harmless. Distinct
                // physical trees must not silently shadow one another.
                ensure!(
                    candidate.same_inode(previous),
                    "ambiguous caller placement for {path:?}"
                );
            } else {
                found = Some(candidate);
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
    environment: Option<&'a crate::server::shared::installations::PreparedEnvironment>,
    coordinates: Coordinates<'a>,
    spec: &'a ExecutionSpec,
    private_outputs: &'a BTreeSet<BuildPath>,
    observed_replacements: BTreeSet<BuildPath>,
    projected_dirs: &'a BTreeSet<BuildPath>,
    private_roots: &'a BTreeSet<BuildPath>,
    immutable_roots: &'a BTreeSet<BuildPath>,
    graph_owned_search_dirs: bool,
    mapping: MappedTree,
    members: MappedTree,
    /// Recheck all lookup witnesses after hashing. A path appearing during
    /// preparation cannot silently change the approved action.
    witnesses: BTreeMap<BuildPath, Candidate>,
    content_paths: BTreeSet<BuildPath>,
    directories: BTreeMap<BuildPath, Vec<Vec<u8>>>,
    used_content: BTreeSet<BuildPath>,
    used_metadata: BTreeSet<BuildPath>,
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

impl Candidate {
    fn same_inode(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (
                Self::Present { version, kind, .. },
                Self::Present { version: other_version, kind: other_kind, .. }
            ) if version == other_version && kind == other_kind
        )
    }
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

// Only disappearance or replacement during an already-started observation
// is a retryable namespace conflict. Other I/O errors remain fatal.
fn capture_path_error(path: &BuildPath, error: anyhow::Error) -> anyhow::Error {
    let vanished = error
        .downcast_ref::<rustix::io::Errno>()
        .is_some_and(|errno| {
            matches!(*errno, rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR)
        })
        || error.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            )
        });
    if vanished {
        CaptureChanged(path.clone()).into()
    } else {
        error
    }
}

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

fn immutable_image_directory(
    image: &crate::server::shared::installations::PreparedEnvironment,
    path: &Path,
) -> bool {
    let sealed = [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/opt/sccache-rustup",
    ]
    .iter()
    .any(|root| path.starts_with(root))
        && !path.starts_with("/usr/local");
    sealed
        && path.strip_prefix("/").is_ok_and(|relative| {
            matches!(
                image.entry(relative.as_os_str().as_bytes()),
                Some(TreeEntry::Directory(_))
            )
        })
}

impl<'a> Capture<'a> {
    fn new(plan: &'a CompilerPlan) -> Self {
        Self {
            environment: plan.environment.as_deref(),
            coordinates: Coordinates(&plan.runtime_coordinates),
            spec: &plan.spec,
            private_outputs: &plan.runtime_private_outputs,
            observed_replacements: BTreeSet::new(),
            projected_dirs: &plan.runtime_projected_dirs,
            private_roots: &plan.runtime_private_roots,
            immutable_roots: &plan.runtime_immutable_roots,
            graph_owned_search_dirs: plan.graph_owned_search_dirs,
            mapping: MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
            members: MappedTree::new(TreeMetadata::COMPILER_DIRECTORY),
            witnesses: BTreeMap::new(),
            content_paths: BTreeSet::new(),
            directories: BTreeMap::new(),
            used_content: BTreeSet::new(),
            used_metadata: BTreeSet::new(),
            used_topology: BTreeSet::new(),
            negative: BTreeSet::new(),
        }
    }

    fn private(&self, path: &BuildPath) -> bool {
        self.private_outputs.contains(path)
            || worker_private_path(self.spec, self.private_roots, path)
            || self.spec.outputs.values().any(|output| {
                output.path == *path
                    && !output.kind.is_tree()
                    && !self.observed_replacements.contains(path)
            })
    }

    /// A declared generated regular file is an output by default. Only a
    /// lookup that actually observes its prior state exposes caller bytes.
    fn expose_replacement(&mut self, path: &BuildPath) -> bool {
        if self.spec.outputs.values().any(|output| {
            output.path == *path && output.kind == crate::build_runtime::OutputKind::FileWithParents
        }) {
            self.observed_replacements.insert(path.clone());
            true
        } else {
            false
        }
    }

    fn literal_conflict(&self, physical: PathBuf) -> anyhow::Error {
        if self.spec.rust_argument_offset.is_some() {
            super::RuntimeLiteralConflict(physical).into()
        } else {
            crate::compiler::artifact_relocation::RelocationFailure::SourceProjection.into()
        }
    }

    fn image_mount(&self, path: &BuildPath) -> bool {
        self.spec
            .mounts
            .keys()
            .any(|mount| path.within(mount.as_bytes()))
    }

    fn candidate(&self, path: &BuildPath) -> Result<Candidate> {
        if self.private(path) {
            return Ok(Candidate::Private);
        }
        if self.image_mount(path)
            || self
                .immutable_roots
                .iter()
                .any(|root| path.within(root.as_bytes()))
        {
            // Every entry below this root was admitted from the exact retained
            // package tree. A missing entry cannot be supplied by the caller.
            return Ok(Candidate::Absent);
        }
        if self.graph_owned_search_dirs
            && self
                .projected_dirs
                .iter()
                .any(|root| host_path(path).parent() == Some(host_path(root)))
        {
            // The graph-owned search directory contains precisely its
            // admitted artifacts, not other unrelated build results.
            return Ok(Candidate::Absent);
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
        if self.private(path)
            || self.image_mount(path)
            || self.projected_dirs.contains(path)
            || self
                .immutable_roots
                .iter()
                .any(|root| path.within(root.as_bytes()))
        {
            return Ok(Vec::new());
        }
        let mut names = BTreeSet::new();
        for physical in self.coordinates.candidates(host_path(path)) {
            if physical == host_path(path)
                && self
                    .environment
                    .is_some_and(|tree| immutable_image_directory(tree, &physical))
            {
                // All names in this directory belong to the immutable
                // image and are already present in the baseline.
                continue;
            }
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
    fn discover_candidate(
        &mut self,
        path: &BuildPath,
        candidate: Candidate,
    ) -> Result<CallerEntry> {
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
                        physical
                            .canonicalize()
                            .map_err(|error| capture_path_error(path, error.into()))?,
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
        } else {
            self.used_topology.insert(path.clone());
        }
    }

    fn used_metadata(&mut self, path: &BuildPath) {
        self.used_metadata.insert(path.clone());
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
        self.discover_candidate(path, self.candidate(path)?)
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
            self.discover_candidate(path, candidate)
        }
    }

    fn observed_member(&mut self, path: &BuildPath, provisional: bool) -> Result<CallerEntry> {
        // A missing upstream input may have prevented a producer from
        // writing this output. Retry with that input before exposing an
        // old caller file to a later stage of the incomplete execution.
        if !provisional && self.expose_replacement(path) {
            // Do not feed a zero-length membership placeholder to the
            // compiler's serialized AST reader.
            self.discover(path)
        } else {
            self.member(path)
        }
    }

    fn children(&mut self, path: &BuildPath) -> Result<Vec<Vec<u8>>> {
        let names = self.names(path)?;
        self.directories.insert(path.clone(), names.clone());
        Ok(names)
    }
}

/// Retain the observed caller inputs without replacing the namespace that
/// already produced a valid result. Only the replay coordinates are reduced.
fn selected_runtime_seed(
    plan: &CompilerPlan,
    namespace: &RuntimeNamespace,
    content: BTreeSet<BuildPath>,
    topology: BTreeSet<BuildPath>,
) -> Result<RuntimeSeed> {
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
    namespace.prepared.manifest().retain_linked_paths(
        namespace.prepared.hardlinks(),
        &mut content,
        &topology,
    );
    RuntimeSeed::selected(
        &plan.spec.root,
        |id| {
            Ok(plan
                .inputs
                .iter()
                .find(|tree| tree.id() == id)
                .context("missing runtime layer")?
                .manifest())
        },
        &content,
        &topology,
    )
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
        namespace::{ManifestObject, NamespaceLookup, ResolutionPolicy, resolve_path_with_parent},
    };
    let RuntimeDependencies::Observe { max_attempts } = plan.spec.runtime_dependencies else {
        anyhow::bail!("runtime bootstrap requires observation");
    };
    for path in plan.runtime_bootstrap.clone() {
        let operand = ObservedPath::new(path.as_os_str().as_bytes().to_vec())?;
        let prepared = retry_capture(max_attempts, || {
            let namespace = plan.runtime_namespace()?;
            let base = &namespace.prepared;
            let admitted = ManifestNamespace::new_prepared(base, manifest_mounts(plan)?, None)?;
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
                    if !base.is_membership(&relative)
                        && let Some(object) = admitted.object_at(path)?
                    {
                        return Ok(Some(match object {
                            ManifestObject::Directory(_)
                            | ManifestObject::Entry(TreeEntry::Directory(_)) => PathKind::Directory,
                            ManifestObject::Entry(TreeEntry::File { .. }) => PathKind::File,
                            ManifestObject::Entry(TreeEntry::Symlink { target, .. }) => {
                                PathKind::Symlink(target.clone())
                            }
                            ManifestObject::Entry(TreeEntry::Hardlink(_)) => {
                                anyhow::bail!("nested bootstrap hardlink")
                            }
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

/// Current-origin capture of a historical seed. The seed itself is only
/// a set of coordinates; these trees retain the actual prepared content.
pub(super) struct RuntimeSeedSnapshot {
    base: Option<crate::build_runtime::ExecutionRoot>,
    witnesses: BTreeMap<BuildPath, Candidate>,
    replacements: BTreeSet<BuildPath>,
    files: BTreeMap<BuildPath, bool>,
    clock: Option<crate::build_runtime::MetadataClock>,
    members: PreparedTree,
    content: PreparedTree,
}

impl RuntimeSeedSnapshot {
    fn blob(&self, path: &BuildPath) -> Option<crate::build_runtime::BlobRef> {
        let entries = &self.content.manifest().entries;
        let mut entry = entries.get(&path.as_bytes()[1..])?;
        if let TreeEntry::Hardlink(target) = entry {
            entry = entries.get(target)?;
        }
        match entry {
            TreeEntry::File { blob, .. } => Some(*blob),
            _ => None,
        }
    }

    fn verify(&self, plan: &CompilerPlan) -> Result<bool> {
        if self
            .base
            .as_ref()
            .is_some_and(|base| base != &plan.spec.root)
        {
            return Ok(false);
        }
        let mut capture = Capture::new(plan);
        capture.observed_replacements.clone_from(&self.replacements);
        let clock_current = self
            .clock
            .is_some_and(crate::build_runtime::MetadataClock::is_current);
        let referenced = self
            .content
            .referenced_blobs()
            .map(|blob| blob.id)
            .collect::<BTreeSet<_>>();
        let mut reread = BTreeSet::new();
        for (path, previous) in &self.witnesses {
            if capture.candidate(path)? != *previous {
                return Ok(false);
            }
            let Some(mature) = self.files.get(path) else {
                continue;
            };
            let Candidate::Present {
                physical, version, ..
            } = previous
            else {
                return Ok(false);
            };
            let Some(blob) = self.blob(path) else {
                return Ok(false);
            };
            // The currently selected immutable attachment directly identifies
            // the prepared bytes. Its earlier provider is retained by the
            // snapshot, so no download or generation-specific memo is needed.
            if let Some((actual, reference)) =
                crate::build_runtime::intermediate_fs::intermediate_path_observation(
                    physical, false,
                )?
            {
                if actual != **version || reference.reference.blob != blob {
                    return Ok(false);
                }
                continue;
            }
            if *mature && clock_current && !referenced.contains(&blob.id) {
                continue;
            }
            // Fresh ordinary files have no reusable timestamp proof.
            // Re-read only their distinct inodes, not the whole namespace.
            if reread.insert((**version, blob.id)) {
                let pinned = crate::build_runtime::PinnedInput::open(physical, false)?;
                if FileVersion::from(&pinned.file().metadata()?) != **version
                    || crate::build_runtime::hash_descriptor(&pinned.open_data()?)? != blob
                {
                    return Ok(false);
                }
                pinned.verify()?;
            }
        }
        // Verify all path selections after the necessary fresh reads.
        if !reread.is_empty() {
            for (path, previous) in &self.witnesses {
                if capture.candidate(path)? != *previous {
                    return Ok(false);
                }
            }
        }
        Ok(!clock_current
            || self
                .clock
                .is_some_and(crate::build_runtime::MetadataClock::is_current))
    }

    pub(super) fn current(&self, plan: &CompilerPlan) -> bool {
        match self.verify(plan) {
            Ok(valid) => valid,
            Err(error) => {
                debug!("retained runtime seed changed: {error:#}");
                false
            }
        }
    }

    /// A working-producer replay may have temporarily installed historical
    /// codegen bytes. Retain only newly captured caller layers outside that
    /// generated namespace; neither its base recipe nor its link plan is
    /// allowed to become a cold execution input.
    pub(super) fn external(mut self, roots: &BTreeSet<TreePath>) -> Result<Self> {
        let external = |path: &[u8]| {
            !roots.iter().any(|root| {
                path == root.as_bytes()
                    || path
                        .strip_prefix(root.as_bytes())
                        .is_some_and(|suffix| suffix.starts_with(b"/"))
            })
        };
        let project = |tree: &PreparedTree| -> Result<PreparedTree> {
            tree.select_matching(|path, _| external(path.as_bytes()))?
                .map_or_else(|| MappedTree::new(tree.manifest().root).prepare(), Ok)
        };
        self.members = project(&self.members)?;
        self.content = project(&self.content)?;
        self.witnesses
            .retain(|path, _| external(&path.as_bytes()[1..]));
        self.files.retain(|path, _| external(&path.as_bytes()[1..]));
        self.replacements
            .retain(|path| external(&path.as_bytes()[1..]));
        self.base = None;
        Ok(self)
    }

    pub(super) fn apply(&self, plan: &mut CompilerPlan) -> Result<()> {
        plan.extend_runtime_inputs(self.members.clone(), self.content.clone())
    }
}

/// Reconstruct only the final attempt's retained caller nodes. No old
/// provisional lookups or bytes are needed to reproduce a cache identity.
#[cfg(test)]
pub(super) fn restore_seed(
    plan: &mut CompilerPlan,
    native: Option<&NativePreparation>,
    seed: &crate::build_runtime::wire::RuntimeSeed,
) -> Result<()> {
    restore_seed_captured(plan, native, seed, false).map(|_| ())
}

/// Capture the caller's seed once, optionally retaining a freshness witness
/// for later exact-miss preflight. This does not authorize an exact result.
pub(super) fn restore_seed_captured(
    plan: &mut CompilerPlan,
    native: Option<&NativePreparation>,
    seed: &RuntimeSeed,
    retain: bool,
) -> Result<Option<RuntimeSeedSnapshot>> {
    let clock = retain
        .then(crate::build_runtime::MetadataClock::capture)
        .flatten();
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
        capture.expose_replacement(&path);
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
            matches!(
                capture.observed_member(&path, false)?,
                CallerEntry::Present(_)
            ),
            "retained directory member disappeared: {path:?}"
        );
    }
    let witnesses = retain.then(|| {
        let files = capture
            .content_paths
            .iter()
            .filter_map(|path| match capture.witnesses.get(path) {
                Some(Candidate::Present {
                    kind: PathKind::File,
                    version,
                    ..
                }) => Some((path.clone(), version.is_mature())),
                _ => None,
            })
            .collect();
        (
            capture.witnesses.clone(),
            capture.observed_replacements.clone(),
            files,
        )
    });
    let (members, tree) = capture.prepare_trees(native)?;
    let snapshot = witnesses.map(|(witnesses, replacements, files)| RuntimeSeedSnapshot {
        base: Some(plan.spec.root.clone()),
        witnesses,
        replacements,
        files,
        clock: clock.filter(|clock| clock.is_current()),
        members: members.clone(),
        content: tree.clone(),
    });
    plan.extend_runtime_inputs(members, tree)?;
    Ok(snapshot)
}

// Keep execution-root identity separate from reusable result identity.
// The admitted root remains immutable throughout the approved attempt,
// while the verified closure binds each observed input according to use.
#[derive(serde::Serialize)]
enum RuntimeInputEvidence<'a> {
    Content(&'a TreeEntry),
    Metadata { size: u64, attributes: TreeMetadata },
    Member,
}

struct RuntimeProjection<'a> {
    environment: Option<crate::build_runtime::TreeId>,
    root: TreeMetadata,
    entries: BTreeMap<&'a TreePath, RuntimeInputEvidence<'a>>,
    negative: ContentId,
    live_links: &'a [ContentId],
    mount_layout: Option<ContentId>,
}

impl RuntimeProjection<'_> {
    fn identity(&self) -> Result<ContentId> {
        let mut digest = crate::util::CompilerKeyHasher::new();
        digest.delimiter(b"native-observed-runtime-closure-v5");
        if let Some(environment) = self.environment {
            digest.delimiter(b"immutable-environment");
            digest.update(&environment.0);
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
        if let Some(environment) = self.environment {
            fields.push((
                "closure/immutable-environment".into(),
                ContentId(environment.0),
            ));
        }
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
    (root, environment): (
        &'a TreeManifest,
        Option<&crate::server::shared::installations::PreparedEnvironment>,
    ),
    inodes: &BTreeMap<TreePath, Vec<TreePath>>,
    [content, metadata, topology]: [&BTreeSet<BuildPath>; 3],
    negative: ContentId,
    live_links: &'a [ContentId],
    mount_layout: Option<ContentId>,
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
    root.retain_linked_paths(inodes, &mut content, &observed_names);
    let mut projected = BTreeMap::new();
    // Only observed names enter the runtime identity. An unchanged entry
    // of the immutable image is already described by its generation ID.
    for selected in content.union(&observed_names) {
        let Some((path, entry)) = root.entries.get_key_value(selected) else {
            continue;
        };
        if environment.is_some_and(|image| image.matches_entry(path, entry)) {
            continue;
        }

        let entry = match entry {
            TreeEntry::File {
                blob,
                metadata: attributes,
            } if !content.contains(path) => {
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
        projected.insert(path, entry);
    }
    Ok(RuntimeProjection {
        environment: environment.map(crate::server::shared::installations::PreparedEnvironment::id),
        root: root.root,
        entries: projected,
        negative,
        live_links,
        mount_layout,
    })
}

/// Rustc owns the invalidation of its declared inputs. The native runtime
/// only needs to invalidate a session when inputs discovered outside that
/// declaration change (e.g. assembler or native linker inputs). Hash the
/// composed runtime entries, not the action key or the shape of the layers.
fn incremental_guard(
    plan: &CompilerPlan,
    root: &TreeManifest,
    full: ContentId,
    seed: &RuntimeSeed,
) -> Result<ContentId> {
    let Some(family) = plan.spec.rust_incremental_family()? else {
        return Ok(full);
    };
    let mut external = BTreeMap::new();
    for layer in &plan.spec.root.recipe.layers {
        if layer.kind != crate::build_runtime::TreeLayerKind::RuntimeContent {
            continue;
        }
        let tree = plan
            .inputs
            .iter()
            .find(|tree| tree.id() == layer.tree)
            .context("missing runtime input layer")?;
        for path in tree.manifest().entries.keys() {
            if seed.content.contains(path)
                && let Some(entry) = root.entries.get(path)
                && !matches!(entry, TreeEntry::Directory(_))
            {
                external.insert(path, entry);
            }
        }
    }
    let mut digest = crate::util::CompilerKeyHasher::new();
    digest.delimiter(b"native-rust-incremental-runtime-inputs-v1");
    digest.update(family.as_bytes());
    digest.update(&sccache_binary_codec::encoding().encode(&external)?);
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
    let validation = match reconcile(namespace, capture, receipt, private_mounts, members) {
        Ok(validation) => validation,
        Err(error) => {
            // A directory member can disappear after enumeration, causing
            // replay to fail before the normal end-of-capture witness check.
            // Recheck the observed namespace before reporting a fatal error.
            capture.recheck()?;
            return Err(error);
        }
    };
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
        seed: RuntimeSeed,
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
                seed: Box::new(seed),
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

/// Exact current result evidence, independent of rustc's retained session.
struct ReplayEvidence {
    full: ContentId,
    audit: Option<ClosureAudit>,
}

impl ReplayEvidence {
    fn capture(
        capture: &Capture<'_>,
        namespace: &RuntimeNamespace,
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
            (root, capture.environment),
            namespace.prepared.hardlinks(),
            roles,
            negative,
            live_links,
            Some(mount_layout),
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
        Ok(Self { full, audit })
    }
}

/// Live linker representation changes can affect the actual bytes read by
/// the frontend; unlike pruning unused replay inputs, they require execution.
fn finish_verified_link_source(
    plan: &mut CompilerPlan,
    used_content: &BTreeSet<BuildPath>,
    used_topology: &BTreeSet<BuildPath>,
    retained_links: Option<&BTreeSet<TreePath>>,
) -> Result<bool> {
    if plan.live_link_source.is_none() {
        return Ok(false);
    }
    let mut actual = plan.runtime_link_required.clone();
    if let Some(prior) = retained_links {
        actual.extend(prior.iter().cloned());
    }
    let observed = used_content
        .iter()
        .chain(used_topology)
        .filter(|path| path.as_bytes() != b"/")
        .map(|path| TreePath::new(path.as_bytes()[1..].to_vec()))
        .collect::<Result<BTreeSet<_>>>()?;
    plan.finish_live_link_source(&actual, &observed)
}

fn resolve_attempt(
    plan: &mut CompilerPlan,
    native: Option<&NativePreparation>,
    receipt: &RuntimeReceipt,
    scope: ValidationScope,
) -> Result<DependencyDecision> {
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
            link_contexts,
            mount_layout,
            scope == ValidationScope::Complete && plan.runtime_closure_audit.enabled(),
        )?;
        if retained.is_some_and(|prior| prior.evidence != proof.full) {
            debug!(
                "warm dependency closure differs from the current preflight replay; retrying cold"
            );
            return Ok(scope.unverified(DependencyDecision::RetryCold));
        }
        let mut used_content = std::mem::take(&mut capture.used_content);
        // Replay metadata uses the original file attributes, not membership markers.
        used_content.append(&mut capture.used_metadata);
        let used_topology = std::mem::take(&mut capture.used_topology);
        drop(capture);
        let retained_links = retained.map(|prior| prior.link_required.clone());
        if let Some(prior) = &retained_links {
            for path in prior {
                used_content.insert(BuildPath::new([b"/", path.as_bytes()].concat())?);
            }
        }
        if scope == ValidationScope::Complete
            && finish_verified_link_source(
                plan,
                &used_content,
                &used_topology,
                retained_links.as_ref(),
            )?
        {
            return Ok(DependencyDecision::Retry);
        }
        let seed = selected_runtime_seed(plan, &immutable, used_content, used_topology)?;
        let incremental_guard = incremental_guard(plan, evidence_root, proof.full, &seed)?;
        let decision = scope.verified(receipt, proof.full, incremental_guard, seed);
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
    fn runtime_caller_inspection_survives_unlinked_publication_directory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let stage = directory.path().join("stage");
        fs::create_dir(&stage)?;
        let path = BuildPath::new(stage.as_os_str().as_bytes().to_vec())?;
        let coordinates = Coordinates(&[]);
        let descriptor = open_caller_path(&stage)?;
        fs::remove_dir(&stage)?;

        // This is the exact publication interleaving: the pathname is gone,
        // but the opened inode remains classifiable.
        let previous = coordinates
            .inspect_candidate(stage.clone(), &descriptor)?
            .context("ordinary directory must be inspectable")?;
        assert!(matches!(
            previous,
            Candidate::Present {
                kind: PathKind::Directory,
                ..
            }
        ));
        let absent = coordinates.candidate(&path, vec![stage.clone()])?;
        assert_eq!(absent, Candidate::Absent);
        assert!(
            ensure_stable(&path, &previous, &absent)
                .is_err_and(|error| error.is::<CaptureChanged>())
        );

        // Replacing the name must not make the old descriptor report
        // the new entry's kind or symlink target.
        std::os::unix::fs::symlink("replacement", &stage)?;
        let replacement = coordinates.candidate(&path, vec![stage.clone()])?;
        assert!(matches!(
            replacement,
            Candidate::Present { kind: PathKind::Symlink(ref target), .. }
                if target == b"replacement"
        ));
        assert!(matches!(
            coordinates.inspect_candidate(stage, &descriptor)?,
            Some(Candidate::Present {
                kind: PathKind::Directory,
                ..
            })
        ));
        Ok(())
    }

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
    fn immutable_environment_generation_replaces_static_entry_projection() -> Result<()> {
        let metadata = TreeMetadata::COMPILER_DIRECTORY;
        let key = |installed: &[u8], used: &[u8], unused: &[u8]| -> Result<_> {
            let path = |name: &str| TreePath::new(name.as_bytes().to_vec());
            let mut environment = MappedTree::new(metadata);
            environment.add_bytes(
                path("usr/lib/tool")?,
                installed.to_vec(),
                TreeMetadata::compiler_file(0o644),
            )?;
            environment.add_directory(path("usr/local")?)?;
            environment.add_directory(path("etc")?)?;
            environment.add_directory(path("opt/project")?)?;
            let environment = crate::server::shared::installations::PreparedEnvironment::whole(
                environment.prepare()?,
            );
            assert!(immutable_image_directory(
                &environment,
                Path::new("/usr/lib")
            ));
            for path in ["/usr/local", "/etc", "/opt/project"] {
                assert!(!immutable_image_directory(&environment, Path::new(path)));
            }
            let mut project = MappedTree::new(metadata);
            for (name, data) in [("project/used", used), ("project/unused", unused)] {
                project.add_bytes(
                    path(name)?,
                    data.to_vec(),
                    TreeMetadata::compiler_file(0o644),
                )?;
            }
            let project = project.prepare()?;
            let recipe =
                crate::build_runtime::TreeRecipe::union(metadata, [environment.id(), project.id()]);
            let inputs = [environment.residual().clone(), project];
            let namespace = crate::build_runtime::PreparedComposition::new(recipe, &inputs)?
                .finish_namespace()?;
            let content = BTreeSet::from([BuildPath::new(b"/project/used".to_vec())?]);
            let empty = BTreeSet::new();
            projected_runtime_evidence(
                (namespace.manifest(), Some(&environment)),
                namespace.hardlinks(),
                [&content, &empty, &empty],
                ContentId::of(b"absence"),
                &[],
                None,
            )?
            .identity()
        };
        let original = key(b"system", b"used", b"unused")?;
        assert_eq!(
            original,
            key(b"system", b"used", b"different unused bytes")?
        );
        assert_ne!(original, key(b"new system", b"used", b"unused")?);
        assert_ne!(original, key(b"system", b"new used", b"unused")?);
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
                (root, None),
                &root.hardlink_index(),
                [&content, &metadata, &topology],
                negative,
                &[],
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
        assert_eq!(before, key(&root, negative)?);
        root.entries.remove(&additional);
        root.entries.remove(&TreePath::new(b"unobserved".to_vec())?);
        assert_eq!(before, key(&root, negative)?);
        // A newly enumerated name is an observed topology input.
        let mut enumerated = topology.clone();
        enumerated.insert(BuildPath::new(b"/new-name".to_vec())?);
        root.entries.insert(additional.clone(), entry(b""));
        assert_ne!(
            before,
            projected_runtime_evidence(
                (&root, None),
                &root.hardlink_index(),
                [&content, &metadata, &enumerated],
                negative,
                &[],
                None,
            )?
            .identity()?
        );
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
        let topology = BTreeSet::from([absolute("directory")?]);
        let absent = BTreeSet::from([absolute("missing")?]);
        let links = [ContentId::of(b"linker context")];
        let layout = ContentId::of(b"mount layout");
        let project = |root: &TreeManifest,
                       absent: &BTreeSet<BuildPath>,
                       links: &[ContentId],
                       layout|
         -> Result<_> {
            let projection = projected_runtime_evidence(
                (root, None),
                &root.hardlink_index(),
                [&selected, &metadata, &topology],
                absence_identity(absent)?,
                links,
                Some(layout),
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
                (root, None),
                &root.hardlink_index(),
                [&empty, &metadata, &empty],
                absence_identity(&absent)?,
                &[],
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
