//! Run a declared native action and retain independently readable output
//! descriptors. Captured outputs are hashed once and stored in the worker's
//! selected physical format: plain on ZFS, indexed Zstd elsewhere. Transfers
//! may encode the plain ZFS bytes temporarily to save network bandwidth.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt, process::ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

use rustix::{
    fs::{Mode, OFlags, ResolveFlags, Stat, openat2},
    io::Errno,
};

use crate::{
    Artifact, BlobEncoding, BlobRef, BuildPath, Checkpoint, ContentId, ExecutionSpec, MountedTree,
    NativeStore, OutputKind, ResultManifest, StageBudget, StagedBlob, TreeEntry, TreeId, TreeLease,
    TreeManifest, TreePath,
    checkpoint::CheckedReader,
    sandbox::{MountAccess, SandboxInvocation, SandboxPath, SandboxPlan},
    store::CapturedStage,
};

#[cfg(any(
    test,
    not(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
use crate::process_capture::RunningChild;
#[cfg(any(
    test,
    not(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::{Pid, PidfdFlags, pidfd_open},
    time::Timespec,
};

mod cgroup;
mod response;
pub use cgroup::CompilerCgroup;
pub use response::runtime_response_tree;
mod early;
pub use early::{EarlyArtifact, EarlyArtifactObserver};
use early::{EarlyCapture, MetadataEvents};

/// Worker-local policy, not part of the client-controlled action.
///
/// The deployment-provided platform digest must match the declared execution
/// contract. Time and storage limits reject execution instead of changing the
/// identity of successful outputs.
pub struct ExecutionPolicy {
    pub platform: ContentId,
    pub bubblewrap: PathBuf,
    pub scratch: PathBuf,
    pub timeout: Duration,
    pub max_result_bytes: u64,
    pub compiler_cgroup: Option<CompilerCgroup>,
}

/// Actual execution boundaries, including failures before output capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionPhase {
    Preparation,
    /// Bounded diagnostics within preparation; this does not change the
    /// compiler admission phase. The optional identity is an admitted tree.
    PreparationDetail {
        name: &'static str,
        tree: Option<TreeId>,
    },
    Process,
    Capture,
}

impl ExecutionPhase {
    pub(crate) const fn detail(name: &'static str, tree: Option<TreeId>) -> Self {
        Self::PreparationDetail { name, tree }
    }
}

/// An isolated process's captured output and diagnostics.
///
/// Failed processes retain diagnostics for delivery but cannot produce a
/// successful result manifest. All readers use positional reads of regular
/// files opened before releasing the private build directory.
pub struct CapturedExecution {
    status: ExitStatus,
    timings: ExecutionTimings,
    manifest: ResultManifest,
    files: BTreeMap<ContentId, Arc<File>>,
    staged: BTreeMap<ContentId, CapturedStage>,
    encoding: BlobEncoding,
    incremental: Option<IncrementalWorkspace>,
    // Keep early objects resident until normal publication acquires its pins.
    _early_leases: Vec<Arc<TreeLease>>,
}

/// Wall-clock phase durations of a native action. Process time includes
/// namespace setup and child execution; it is not pure compiler CPU time.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExecutionTimings {
    pub preparation: Duration,
    pub process: Duration,
    pub capture: Duration,
}

impl CapturedExecution {
    /// Whether a previous incremental session was materialized before execution.
    #[must_use = "the result identifies whether an incremental seed was materialized"]
    pub fn incremental_seed_used(&self) -> bool {
        self.incremental
            .as_ref()
            .is_some_and(|workspace| workspace.seeded)
    }

    /// Retain the successful compiler's advisory session in the ordinary CAS.
    /// Call after committing the exact result; this is never part of its identity.
    ///
    /// # Errors
    /// Returns an error if the snapshot cannot be retained within the budget.
    pub async fn retain_incremental(
        &mut self,
        store: &NativeStore,
        timeout: Duration,
        predecessors: Vec<crate::IncrementalPredecessor>,
    ) -> Result<Option<crate::IncrementalSupersession>> {
        let Some(workspace) = self.incremental.take() else {
            return Ok(None);
        };
        let store = store.clone();
        tokio::task::spawn_blocking(move || {
            let deadline = Instant::now()
                .checked_add(timeout)
                .context("incremental retention deadline overflow")?;
            let mut progress = || Ok(());
            let mut control = ExecutionControl {
                store: &store,
                deadline,
                last_space: None,
                progress: &mut progress,
            };
            let lease =
                store.capture_tree_checked(workspace.tree.root(), &mut || control.check())?;
            // The capture checked its deadline immediately before publishing.
            // Always register a committed tree so it remains reclaimable.
            store.publish_incremental(
                workspace.identity,
                workspace.generation,
                lease,
                predecessors,
            )
        })
        .await?
    }

    #[must_use = "the timings report execution phase durations"]
    pub const fn timings(&self) -> ExecutionTimings {
        self.timings
    }

    #[must_use = "the status distinguishes successful from failed execution"]
    pub const fn status(&self) -> ExitStatus {
        self.status
    }

    /// Obtain a publication manifest only for a successful process.
    #[must_use = "only successful execution produces artifacts"]
    pub fn successful_result(&self) -> Option<&ResultManifest> {
        self.status.success().then_some(&self.manifest)
    }

    /// Shell-style signal statuses and launch failures are not deterministic
    /// compiler errors. Bubblewrap's status record carries an exit code, not
    /// an independent signal bit, so do not retain its reserved range.
    #[must_use = "identifies a completed result eligible for publication"]
    pub fn cacheable_result(&self) -> Option<&ResultManifest> {
        matches!(self.status.code(), Some(0..=125)).then_some(&self.manifest)
    }

    #[must_use = "the references identify the captured process diagnostics"]
    pub const fn diagnostics(&self) -> (Option<BlobRef>, Option<BlobRef>) {
        (self.manifest.stdout, self.manifest.stderr)
    }

    /// Return failure diagnostics for transport without publishing a cache hit.
    /// # Errors
    /// Returns an error for a successful execution or a diagnostic read failure.
    pub fn failure_result(&self) -> Result<crate::wire::NativeRunResult> {
        ensure!(!self.status.success(), "expected failed execution");
        let diagnostic = |reference: Option<BlobRef>| -> Result<Vec<u8>> {
            let mut bytes = Vec::new();
            if let Some(reference) = reference {
                self.open_blob(reference.id)?.read_to_end(&mut bytes)?;
                ensure!(
                    u64::try_from(bytes.len())? == reference.size,
                    "failed diagnostic length mismatch"
                );
            }
            Ok(bytes)
        };
        Ok(crate::wire::NativeRunResult::Failed {
            code: self.status.code(),
            signal: self.status.signal(),
            stdout: diagnostic(self.manifest.stdout)?,
            stderr: diagnostic(self.manifest.stderr)?,
        })
    }

    /// Open a fresh independent stream of captured content.
    ///
    /// # Errors
    /// Returns an error for an undeclared blob or descriptor failure.
    pub fn open_blob(&self, id: ContentId) -> Result<impl Read + Seek + Send + 'static> {
        crate::BlobReader::open(self.open_file(id)?, self.encoding)
    }

    #[must_use = "result transport must advertise the physical encoding actually captured"]
    pub const fn physical_encoding(&self) -> BlobEncoding {
        self.encoding
    }

    /// Open the immutable physical CAS representation without decoding it,
    /// suitable for verified scheduler upload without another compression.
    ///
    /// # Errors
    /// Returns an error for undeclared content or descriptor failure.
    pub fn open_file(&self, id: ContentId) -> Result<File> {
        let file = self.files.get(&id).context("uncaptured result blob")?;
        // A dup shares the original open-file description and seek cursor.
        // Reopening the pinned descriptor provides an independent cursor even
        // after the captured file was unlinked from its temporary directory.
        Ok(File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?)
    }

    /// Return the original captured inodes required for local publication,
    /// syncing them on the asynchronous disk executor when available.
    /// Already resident outputs need no writeback. The returned group must
    /// be admitted atomically with `NativeStore::admit_captured_group` before
    /// publication.
    ///
    /// # Errors
    /// Returns an error if a requested capture is missing or cannot be synced.
    pub async fn seal_staged(&mut self, missing: &[BlobRef]) -> Result<Vec<StagedBlob>> {
        let mut pending = std::mem::take(&mut self.staged);
        let selected = missing
            .iter()
            .map(|blob| {
                let stage = pending
                    .remove(&blob.id)
                    .context("missing staged compiler output")?;
                ensure!(
                    stage.reference() == *blob,
                    "staged compiler output length mismatch"
                );
                Ok(stage)
            })
            .collect::<Result<Vec<_>>>()?;
        drop(pending);
        let mut selected = selected.into_iter();
        let mut active = tokio::task::JoinSet::new();
        // Keep per-result fanout bounded; the disk executor separately
        // controls global in-flight operations across all publishers.
        for stage in selected.by_ref().take(32) {
            active.spawn(stage.seal());
        }
        let mut sealed = Vec::with_capacity(missing.len());
        while let Some(stage) = active.join_next().await {
            sealed.push(stage??);
            if let Some(stage) = selected.next() {
                active.spawn(stage.seal());
            }
        }
        Ok(sealed)
    }
}

struct OutputLocation {
    directory: File,
    relative: PathBuf,
    baseline: Option<GeneratedBaseline>,
    previous_file: Option<crate::FileVersion>,
}

impl OutputLocation {
    fn open(&self, kind: OutputKind, required: bool) -> Result<Option<File>> {
        let flags = OFlags::RDONLY
            | OFlags::CLOEXEC
            | OFlags::NONBLOCK
            | if kind.is_tree() {
                OFlags::DIRECTORY
            } else {
                OFlags::empty()
            };
        if self.relative.as_os_str().is_empty() {
            return Ok(Some(self.directory.try_clone()?));
        }
        match openat2(
            &self.directory,
            &self.relative,
            flags,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        ) {
            Ok(fd) => Ok(Some(File::from(fd))),
            Err(Errno::NOENT) if !required => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// An untouched optional replacement is not a new artifact. Deletion
    /// cannot be represented by an absent result.
    fn completed_file(&self, file: Option<File>, required: bool) -> Result<Option<File>> {
        let Some(previous) = self.previous_file else {
            return Ok(file);
        };
        let file = file.context("declared read-before-write output removed its input")?;
        let stat = rustix::fs::fstat(&file)?;
        if !required && crate::FileVersion::from(&stat) == previous {
            return Ok(None);
        }
        Ok(Some(file))
    }

    fn observe_file(&mut self, kind: OutputKind, caller_input: bool) -> Result<()> {
        if kind.is_regular_file()
            && let Some(file) = self.open(kind, false)?
        {
            let stat = rustix::fs::fstat(&file)?;
            ensure!(
                rustix::fs::FileType::from_raw_mode(stat.st_mode)
                    == rustix::fs::FileType::RegularFile
                    && stat.st_nlink == 1,
                "read-before-write output must be an unaliased regular input"
            );
            if caller_input {
                self.previous_file = Some(crate::FileVersion::from(&stat));
            }
        }
        Ok(())
    }
}

/// The existing immutable inputs inside a generated-output directory.
/// Capture their actual private-view metadata without reading their bytes.
/// An identical input is not a generated artifact and must not be sent back.
struct GeneratedBaseline {
    tree: TreeManifest,
    files: BTreeMap<TreePath, Stat>,
}

impl GeneratedBaseline {
    fn capture(
        directory: &File,
        relative: &Path,
        input: &TreeManifest,
        immutable: &TreeManifest,
        check: &mut Checkpoint<'_>,
    ) -> Result<Self> {
        let mut files = BTreeMap::new();
        let mut tree = crate::source::capture_tree(directory, check, |path, _, stat, _| {
            let logical = relative.join(host_path(path.as_bytes()));
            let key = TreePath::new(logical.as_os_str().as_bytes().to_vec())?;
            let entry = input
                .entries
                .get(&key)
                .context("generated root contains an undeclared input")?;
            let entry = if let TreeEntry::Hardlink(target) = entry {
                input
                    .entries
                    .get(target)
                    .context("missing input hardlink target")?
            } else {
                entry
            };
            let TreeEntry::File { blob, .. } = entry else {
                anyhow::bail!("generated root input is not a regular file");
            };
            ensure!(
                u64::try_from(stat.st_size)? == blob.size,
                "materialized input size changed"
            );
            if immutable.entries.contains_key(&key) {
                files.insert(path.clone(), *stat);
            }
            Ok(*blob)
        })?;
        let owned = tree
            .entries
            .keys()
            .filter_map(|path| {
                let logical = relative.join(host_path(path.as_bytes()));
                (!immutable
                    .entries
                    .contains_key(logical.as_os_str().as_bytes()))
                .then_some(path.clone())
            })
            .collect::<Vec<_>>();
        for path in owned {
            check()?;
            tree.entries.remove(&path);
        }
        tree.validate()?;
        Ok(Self { tree, files })
    }

    fn existing_file(&self, path: &TreePath, stat: &Stat) -> Result<Option<BlobRef>> {
        if let Some(before) = self.files.get(path) {
            crate::source::unchanged(before, stat)
                .context("generated output modified an input file")?;
            let Some(TreeEntry::File { blob, .. }) = self.tree.entries.get(path) else {
                anyhow::bail!("generated baseline file missing");
            };
            Ok(Some(*blob))
        } else {
            ensure!(
                !self.tree.entries.contains_key(path),
                "generated output replaced an input"
            );
            Ok(None)
        }
    }

    fn additions(
        &self,
        mut actual: TreeManifest,
        named: &BTreeMap<&[u8], &String>,
        captured: &BTreeMap<String, Artifact>,
        check: &mut Checkpoint<'_>,
    ) -> Result<TreeManifest> {
        ensure!(
            actual.root.mode == self.tree.root.mode,
            "generated output changed input root permissions"
        );
        for (path, before) in &self.tree.entries {
            check()?;
            let after = actual
                .entries
                .get(path)
                .context("generated output removed an input")?;
            if named
                .get(path.as_bytes())
                .is_some_and(|name| captured.contains_key(*name))
            {
                ensure!(
                    matches!(after, TreeEntry::File { .. }),
                    "named replacement output is not a regular file"
                );
                continue;
            }
            let unchanged = match (before, after) {
                (TreeEntry::Directory(before), TreeEntry::Directory(after)) => {
                    before.mode == after.mode
                }
                _ => before == after,
            };
            ensure!(
                unchanged,
                "generated output changed an input: {:?}",
                path.as_bytes()
            );
        }

        // Named replacements have been validated above. Their separately
        // captured bytes are not part of this generated-directory delta.
        // Existing directories are included only when needed as parents of
        // generated entries. No unchanged regular files, links, or unrelated
        // input directories are copied into the result.
        let mut parents = BTreeSet::new();
        for path in actual.entries.keys().filter(|path| {
            !self.tree.entries.contains_key(*path) && !named.contains_key(path.as_bytes())
        }) {
            check()?;
            for (index, _) in path
                .as_bytes()
                .iter()
                .enumerate()
                .filter(|(_, byte)| **byte == b'/')
            {
                parents.insert(TreePath::new(path.as_bytes()[..index].to_vec())?);
            }
        }
        actual.entries.retain(|path, _| {
            !named.contains_key(path.as_bytes())
                && (!self.tree.entries.contains_key(path) || parents.contains(path))
        });
        // This also rejects aliases to inputs outside the generated tree.
        actual.validate()?;
        Ok(actual)
    }
}

struct IncrementalWorkspace {
    tree: crate::MaterializedTree,
    #[cfg(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    initial_manifest: TreeManifest,
    _directory: tempfile::TempDir,
    identity: crate::incremental::IncrementalIdentity,
    generation: u64,
    seeded: bool,
}

impl IncrementalWorkspace {
    fn prepare(
        spec: &ExecutionSpec,
        store: &NativeStore,
        scratch: &Path,
        root: &TreeLease,
        check: &mut Checkpoint<'_>,
    ) -> Result<Option<Self>> {
        let Some(identity) = spec.rust_incremental_identity()? else {
            return Ok(None);
        };
        ensure!(
            !root
                .manifest()
                .entries
                .contains_key(b"tmp/sccache-rust-incremental".as_slice()),
            "incremental state would hide declared input"
        );
        let generation = store.begin_incremental()?;
        let directory = tempfile::Builder::new()
            .prefix("build-mutable-rust-incremental-")
            .tempdir_in(scratch)?;
        let seed = match store.incremental_seed(identity) {
            Ok(seed) => seed,
            Err(error) => {
                log::warn!("incremental candidate lookup failed: {error:#}");
                None
            }
        };
        let restored = seed
            .as_ref()
            .map(|seed| seed.materialize(directory.path(), check))
            .transpose();
        let seeded = matches!(&restored, Ok(Some(_)));
        let mut tree = match restored {
            Ok(Some(tree)) => tree,
            other => {
                if let Err(error) = other {
                    check()?;
                    log::warn!("incremental candidate could not be restored: {error:#}");
                }
                crate::materialize_tree(
                    &TreeManifest {
                        root: crate::TreeMetadata::COMPILER_DIRECTORY,
                        entries: BTreeMap::new(),
                    },
                    directory.path(),
                    check,
                    |_, _, _| anyhow::bail!("empty incremental tree contains a file"),
                )?
            }
        };
        #[cfg(all(
            feature = "normalized-discovery",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let initial_manifest = if seeded {
            seed.as_ref()
                .context("missing restored incremental seed")?
                .manifest()
                .clone()
        } else {
            TreeManifest {
                root: crate::TreeMetadata::COMPILER_DIRECTORY,
                entries: BTreeMap::new(),
            }
        };
        tree.mark_writable(Path::new(""));
        Ok(Some(Self {
            tree,
            #[cfg(all(
                feature = "normalized-discovery",
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            initial_manifest,
            _directory: directory,
            identity,
            generation,
            seeded,
        }))
    }
}

struct PreparedBuild {
    invocation: SandboxInvocation,
    plan: SandboxPlan,
    stdin: Stdio,
    outputs: BTreeMap<String, OutputLocation>,
    views: BTreeMap<BuildPath, MountedTree>,
    writable: BTreeSet<BuildPath>,
    incremental: Option<IncrementalWorkspace>,
}

fn host_path(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

fn backing<'a, T>(
    locations: &'a BTreeMap<BuildPath, T>,
    path: &BuildPath,
) -> Result<(&'a BuildPath, &'a T)> {
    locations
        .iter()
        .filter(|(point, _)| path.within(point.as_bytes()))
        .max_by_key(|(point, _)| point.as_bytes().len())
        .context("missing native backing tree")
}

fn relative<'a>(path: &'a BuildPath, mount: &BuildPath) -> Result<&'a Path> {
    host_path(path.as_bytes())
        .strip_prefix(host_path(mount.as_bytes()))
        .context("native path lies outside its backing tree")
}

fn require_directory(tree: &TreeLease, path: &Path) -> Result<()> {
    if !path.as_os_str().is_empty() {
        let relative = TreePath::new(path.as_os_str().as_bytes().to_vec())?;
        ensure!(
            matches!(
                tree.manifest().entries.get(&relative),
                Some(TreeEntry::Directory(_))
            ),
            "native directory is not declared: {}",
            path.display()
        );
    }
    Ok(())
}

fn writable_locations(
    spec: &ExecutionSpec,
    leases: &BTreeMap<BuildPath, Arc<TreeLease>>,
) -> Result<BTreeSet<BuildPath>> {
    let root = BuildPath::new(b"/".to_vec())?;
    let manifest = leases.get(&root).context("missing native root")?.manifest();
    let mounts = leases
        .iter()
        .filter(|(path, _)| **path != root)
        .map(|(path, lease)| (path.clone(), lease.manifest()))
        .collect();
    crate::runtime_receipt::namespace::ManifestNamespace::new(manifest, mounts)?
        .writable_locations(spec)
}

fn capture_locations(
    spec: &ExecutionSpec,
    views: &BTreeMap<BuildPath, MountedTree>,
    writable: &BTreeSet<BuildPath>,
    immutable_root: Option<&TreeManifest>,
    check: &mut Checkpoint<'_>,
) -> Result<BTreeMap<String, OutputLocation>> {
    let mut outputs = BTreeMap::new();
    for (name, output) in &spec.outputs {
        check()?;
        // Capture from the *writable bind's* backing directory, not the
        // underlying immutable FUSE tree hidden by that bind.
        let parent = writable
            .iter()
            .filter(|path| output.path.within(path.as_bytes()))
            .max_by_key(|path| path.as_bytes().len())
            .context("output is not in a declared writable mount")?;
        let (point, view) = backing(views, parent)?;
        let mut location = OutputLocation {
            directory: File::open(view.writable_path(relative(parent, point)?)?)?,
            relative: relative(&output.path, parent)?.to_owned(),
            baseline: None,
            previous_file: None,
        };
        let immutable = if point.as_bytes() == b"/" {
            immutable_root.unwrap_or_else(|| view.manifest())
        } else {
            view.manifest()
        };
        let backing_path = relative(&output.path, point)?;
        let caller_input = immutable
            .entries
            .contains_key(backing_path.as_os_str().as_bytes());
        location.observe_file(output.kind, caller_input)?;
        if matches!(
            output.kind,
            OutputKind::GeneratedTree | OutputKind::GeneratedFiles
        ) && let Some(directory) = location.open(output.kind, false)?
        {
            location.baseline = Some(GeneratedBaseline::capture(
                &directory,
                backing_path,
                view.manifest(),
                immutable,
                check,
            )?);
        }
        outputs.insert(name.clone(), location);
    }
    Ok(outputs)
}

/// Traced execution must not expose optional physical mount boundaries.
const fn exact_input_mounts() -> bool {
    cfg!(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
}

/// The complete invocation and all mandatory bindings share one Bubblewrap
/// argument budget. Optional cached-view overlays cannot consume another
/// view's reserved arguments.
fn overlay_capacity<T>(
    invocation: &SandboxInvocation,
    views: &BTreeMap<BuildPath, T>,
    writable: &BTreeSet<BuildPath>,
    incremental: bool,
) -> usize {
    let mandatory = views.len().saturating_sub(1)
        + writable
            .iter()
            .filter(|path| !views.contains_key(*path))
            .count()
        + usize::from(incremental);
    crate::sandbox::overlay_binding_capacity(invocation, mandatory)
}

/// Mount every declared backing input, permitting target-file overlays only
/// where no writable directory or more-specific immutable mount can hide it.
fn mount_input_views(
    spec: &ExecutionSpec,
    store: &NativeStore,
    scratch: &Path,
    leases: BTreeMap<BuildPath, Arc<TreeLease>>,
    writable: &BTreeSet<BuildPath>,
    mut remaining_overlays: usize,
    (check, phase): (&mut Checkpoint<'_>, &mut dyn FnMut(ExecutionPhase)),
) -> Result<BTreeMap<BuildPath, MountedTree>> {
    let protected_system = [
        BuildPath::new(b"/proc".to_vec())?,
        BuildPath::new(b"/dev".to_vec())?,
    ];
    let views: BTreeMap<BuildPath, MountedTree> = leases
        .into_iter()
        .map(|(point, lease)| {
            phase(ExecutionPhase::detail(
                "sandbox_mount_policy",
                Some(lease.id()),
            ));
            check()?;
            // A private output mount or nested explicit input mount
            // shadows its backing root. Do not insert file overlays
            // within those regions or split an inode group there.
            let protected = writable
                .iter()
                .filter(|path| path.within(point.as_bytes()))
                .chain(
                    spec.mounts
                        .keys()
                        .filter(|path| **path != point && path.within(point.as_bytes())),
                )
                .chain(
                    protected_system
                        .iter()
                        .filter(|path| path.within(point.as_bytes())),
                )
                .map(|path| relative(path, &point).map(Path::to_owned))
                .collect::<Result<Vec<_>>>()?;
            let view = store.mount_tree_protected_observed(
                remaining_overlays,
                lease,
                scratch,
                &protected,
                (check, phase),
            )?;
            remaining_overlays -= view.overlay_bindings().count();
            Ok((point, view))
        })
        .collect::<Result<_>>()?;
    Ok(views)
}

/// Bind target-specific immutable regular files after the larger input
/// mounts. The immutable base and exact target content stay pinned by views.
fn bind_file_overlays(
    plan: &mut SandboxPlan,
    views: &BTreeMap<BuildPath, MountedTree>,
    check: &mut Checkpoint<'_>,
) -> Result<()> {
    for (point, view) in views {
        if let Some(stats) = view.overlay_stats() {
            log::debug!(
                "native CAS action mount {} reused base with {} block clones and {} bytes copied",
                host_path(point.as_bytes()).display(),
                stats.cloned_files,
                stats.copied_bytes,
            );
        }
        for (path, physical) in view.overlay_bindings() {
            check()?;
            let destination = host_path(point.as_bytes()).join(OsStr::from_bytes(path.as_bytes()));
            plan.bind(
                physical,
                SandboxPath::new(&destination)?,
                MountAccess::ReadOnly,
            )?;
        }
    }
    Ok(())
}

fn immutable_input_root(
    spec: &ExecutionSpec,
    inputs: &BTreeMap<TreeId, Arc<TreeLease>>,
) -> Result<Option<TreeManifest>> {
    if spec.working_inputs.is_empty() {
        return Ok(None);
    }
    let mut recipe = spec.root.recipe.clone();
    recipe.layers.retain(|layer| {
        !layer
            .destination
            .as_ref()
            .is_some_and(|path| spec.working_inputs.contains(path))
    });
    let manifests = inputs
        .iter()
        .map(|(id, lease)| (*id, lease.manifest()))
        .collect();
    Ok(Some(recipe.compose(&manifests)?))
}

fn prepare_stdin(
    input: Option<crate::CommandInput>,
    inputs: &BTreeMap<TreeId, Arc<TreeLease>>,
    scratch: &Path,
    check: &mut Checkpoint<'_>,
) -> Result<Stdio> {
    check()?;
    Ok(match input {
        Some(input) => {
            let tree = inputs
                .get(&input.tree)
                .context("stdin tree is not admitted")?;
            ensure!(
                tree.blobs().get(&input.blob.id) == Some(&input.blob.size),
                "stdin blob is not declared in its input tree"
            );
            let decoded = tree.open_decoded(input.blob.id)?;
            let file = if decoded.is_encoded() {
                let mut file = tempfile::tempfile_in(scratch)?;
                let copied = std::io::copy(&mut CheckedReader::new(decoded, check), &mut file)?;
                ensure!(copied == input.blob.size, "stdin content length mismatch");
                file.rewind()?;
                file
            } else {
                decoded.into_file()
            };
            Stdio::from(file)
        }
        None => Stdio::null(),
    })
}

fn sandbox_plan_with_views(
    views: &BTreeMap<BuildPath, MountedTree>,
    writable: &BTreeSet<BuildPath>,
    check: &mut Checkpoint<'_>,
) -> Result<SandboxPlan> {
    let root_point = &BuildPath::new(b"/".to_vec())?;
    let root = views.get(root_point).context("native root view missing")?;
    let root_writable = writable.contains(root_point);
    let root_source = if root_writable {
        root.writable_path(Path::new(""))?.to_owned()
    } else {
        root.root().to_owned()
    };
    let mut plan = SandboxPlan::new(
        &root_source,
        if root_writable {
            MountAccess::Writable
        } else {
            MountAccess::ReadOnly
        },
    )?;
    for (path, view) in views {
        check()?;
        if path != root_point {
            let is_writable = writable.contains(path);
            let source = if is_writable {
                view.writable_path(Path::new(""))?.to_owned()
            } else {
                view.root().to_owned()
            };
            plan.bind(
                &source,
                SandboxPath::new(host_path(path.as_bytes()))?,
                if is_writable {
                    MountAccess::Writable
                } else {
                    MountAccess::ReadOnly
                },
            )?;
        }
    }
    for path in writable {
        check()?;
        // A writable view root is bound above; nested paths override the
        // immutable source with a private writable directory.
        if views.contains_key(path) {
            continue;
        }
        let (point, view) = backing(views, path)?;
        plan.bind(
            view.writable_path(relative(path, point)?)?,
            SandboxPath::new(host_path(path.as_bytes()))?,
            MountAccess::Writable,
        )?;
    }
    bind_file_overlays(&mut plan, views, check)?;
    Ok(plan)
}

impl PreparedBuild {
    fn prepare(
        spec: &ExecutionSpec,
        store: &NativeStore,
        scratch: &Path,
        inputs: &[Arc<TreeLease>],
        check: &mut Checkpoint<'_>,
        phase: &mut dyn FnMut(ExecutionPhase),
    ) -> Result<Self> {
        phase(ExecutionPhase::detail("sandbox_input_closure", None));
        check()?;
        let inputs = admitted_inputs(spec, store, inputs)?;
        let stdin = prepare_stdin(spec.command.stdin, &inputs, scratch, check)?;
        let root_point = BuildPath::new(b"/".to_vec())?;
        let mut leases: BTreeMap<BuildPath, Arc<TreeLease>> = spec
            .mounts
            .iter()
            .map(|(path, id)| {
                Ok((
                    path.clone(),
                    Arc::clone(inputs.get(id).context("native input tree unavailable")?),
                ))
            })
            .collect::<Result<_>>()?;
        phase(ExecutionPhase::detail(
            "sandbox_root_recipe",
            Some(spec.root.id),
        ));
        leases.insert(
            root_point.clone(),
            store.resident_recipe(&spec.root, &inputs, check)?,
        );
        check()?;
        let root = leases.get(&root_point).context("native root unavailable")?;
        spec.root.verify(root.id())?;
        let root = Arc::clone(root);
        // Never mount through a symlink or a nonexistent parent in the root.
        for path in spec.mounts.keys().map(BuildPath::as_bytes).chain([
            b"/tmp".as_slice(),
            b"/proc",
            b"/dev",
        ]) {
            require_directory(&root, host_path(&path[1..]))?;
        }
        phase(ExecutionPhase::detail("sandbox_incremental_seed", None));
        let incremental = IncrementalWorkspace::prepare(spec, store, scratch, &root, check)?;
        phase(ExecutionPhase::detail(
            "sandbox_response_lower",
            Some(root.id()),
        ));
        // Derive the incremental family from the logical command before
        // lowering its arguments into physical response files.
        let (physical_root, invocation) = response::lower(spec, store, &root, check)?;
        leases.insert(root_point.clone(), physical_root);
        phase(ExecutionPhase::detail("sandbox_writable_layout", None));
        let writable = writable_locations(spec, &leases)?;
        // Reuse immutable compressed FUSE views. Only output parents
        // normally need private scratch.
        // An optional bind overlay changes observable mount boundaries and
        // inode/device relations. These must not depend on resident CAS views
        // when an execution receipt is replayed against the immutable root.
        let capacity = if exact_input_mounts() {
            0
        } else {
            overlay_capacity(&invocation, &leases, &writable, incremental.is_some())
        };
        let mut views = mount_input_views(
            spec,
            store,
            scratch,
            leases,
            &writable,
            capacity,
            (check, phase),
        )?;
        for path in &writable {
            check()?;
            let (point, view) = backing(&views, path)?;
            phase(ExecutionPhase::detail(
                "sandbox_writable_region",
                Some(view.target_lease().id()),
            ));
            let point = point.clone();
            let relative = relative(path, &point)?.to_owned();
            views
                .get_mut(&point)
                .context("native input view missing")?
                .mark_writable(&relative, check)?;
        }
        phase(ExecutionPhase::detail("sandbox_bindings", None));
        let mut plan = sandbox_plan_with_views(&views, &writable, check)?;
        if let Some(workspace) = &incremental {
            plan.bind(
                workspace.tree.root(),
                SandboxPath::new(Path::new(crate::RUST_INCREMENTAL_DIRECTORY))?,
                MountAccess::Writable,
            )?;
        }
        phase(ExecutionPhase::detail("sandbox_output_locations", None));
        let immutable_root = immutable_input_root(spec, &inputs)?;
        let outputs = capture_locations(spec, &views, &writable, immutable_root.as_ref(), check)?;
        check()?;
        Ok(Self {
            invocation,
            plan,
            stdin,
            outputs,
            views,
            writable,
            incremental,
        })
    }
}

#[cfg(any(
    test,
    not(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
impl RunningChild {
    fn wait(
        &mut self,
        deadline: Instant,
        stderr: &File,
        early: Option<&mut EarlyCapture<'_, '_>>,
        progress: &mut Checkpoint<'_>,
    ) -> Result<ExitStatus> {
        let mut early = early
            .map(|capture| -> Result<_> { Ok((MetadataEvents::new(stderr)?, capture)) })
            .transpose()?;
        // The unreaped child PID cannot be recycled. pidfd readiness wakes
        // immediately on exit instead of occupying a compiler slot for the
        // remainder of a 50 ms polling interval.
        let pidfd = pidfd_open(Pid::from_child(&self.0), PidfdFlags::empty())?;
        if let Some((events, capture)) = &mut early {
            events.drain(stderr, capture, progress, &mut |_, _| Ok(true))?;
        }
        loop {
            if let Some(status) = self.0.try_wait()? {
                return Ok(status);
            }
            ensure!(Instant::now() < deadline, "native execution timed out");
            progress()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            ensure!(!remaining.is_zero(), "native execution timed out");
            let interval = Timespec::try_from(remaining.min(Duration::from_millis(50)))?;
            let mut fds = [
                PollFd::new(&pidfd, PollFlags::IN),
                PollFd::new(&pidfd, PollFlags::IN),
            ];
            let mut count = 1;
            if let Some((events, _)) = &early {
                fds[count] = PollFd::new(&events.watch, PollFlags::IN);
                count += 1;
            }
            let result = poll(&mut fds[..count], Some(&interval));
            let changed = early.is_some() && !fds[1].revents().is_empty();
            if changed && let Some((events, capture)) = &mut early {
                events.drain(stderr, capture, progress, &mut |_, _| Ok(true))?;
            }
            match result {
                Ok(_) | Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

fn admitted_inputs(
    spec: &ExecutionSpec,
    store: &NativeStore,
    inputs: &[Arc<TreeLease>],
) -> Result<BTreeMap<TreeId, Arc<TreeLease>>> {
    let required = spec.input_trees();
    let mut admitted = BTreeMap::new();
    for lease in inputs {
        ensure!(
            lease.belongs_to(store) && lease.is_indexed(),
            "native input lease is not an indexed tree from this store"
        );
        ensure!(
            required.contains(&lease.id()),
            "unexpected native input lease"
        );
        admitted
            .entry(lease.id())
            .or_insert_with(|| Arc::clone(lease));
    }
    ensure!(
        admitted.len() == required.len(),
        "native input closure incomplete"
    );
    Ok(admitted)
}

/// Acquire all declared input leases for direct execution. Distributed
/// workers pass their already admitted leases to execution instead.
/// # Errors
/// Returns an error for an invalid specification or missing input tree.
pub fn acquire_execution_inputs(
    spec: &ExecutionSpec,
    store: &NativeStore,
) -> Result<Vec<Arc<TreeLease>>> {
    spec.action_request()?
        .input_trees
        .into_iter()
        .map(|id| {
            store
                .lookup_shared_tree(id)?
                .context("native input tree unavailable")
        })
        .collect()
}

/// One execution deadline and periodic filesystem headroom observation.
struct ExecutionControl<'a> {
    store: &'a NativeStore,
    deadline: Instant,
    last_space: Option<Instant>,
    progress: &'a mut Checkpoint<'a>,
}

impl ExecutionControl<'_> {
    fn check(&mut self) -> Result<()> {
        ensure!(Instant::now() < self.deadline, "native execution timed out");
        (self.progress)()?;
        // Directory entries and bounded reads can be very small. Check the
        // lease every time but avoid a statvfs syscall for every entry.
        if self
            .last_space
            .is_none_or(|last| last.elapsed() >= Duration::from_millis(20))
        {
            self.store.check_execution_space()?;
            self.last_space = Some(Instant::now());
        }
        ensure!(Instant::now() < self.deadline, "native execution timed out");
        Ok(())
    }
}

struct ProcessResult {
    status: ExitStatus,
    stdout: File,
    stderr: File,
}

struct ChildLaunch {
    command: std::process::Command,
    files: ChildFiles,
}

struct ChildFiles {
    stdout: File,
    stderr: File,
    sandbox_status: File,
}

impl ChildLaunch {
    fn new(
        plan: &SandboxPlan,
        stdin: Stdio,
        invocation: &SandboxInvocation,
        policy: &ExecutionPolicy,
        check: &mut Checkpoint<'_>,
        observe: bool,
    ) -> Result<Self> {
        let files = ChildFiles {
            stdout: tempfile::tempfile_in(&policy.scratch)?,
            stderr: tempfile::tempfile_in(&policy.scratch)?,
            sandbox_status: tempfile::tempfile_in(&policy.scratch)?,
        };
        check()?;
        #[cfg(all(
            feature = "normalized-discovery",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let mut command = if observe {
            plan.observation_command(
                &policy.bubblewrap,
                invocation,
                files.sandbox_status.try_clone()?,
                crate::discovery::runtime::filter_file(&policy.scratch)?,
            )?
        } else {
            plan.command(
                &policy.bubblewrap,
                invocation,
                files.sandbox_status.try_clone()?,
            )?
        };
        #[cfg(not(all(
            feature = "normalized-discovery",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let mut command = {
            ensure!(
                !observe,
                "runtime dependency observation is unsupported on this worker ABI"
            );
            plan.command(
                &policy.bubblewrap,
                invocation,
                files.sandbox_status.try_clone()?,
            )?
        };
        command
            .stdin(stdin)
            .stdout(files.stdout.try_clone()?)
            .stderr(files.stderr.try_clone()?);
        if let Some(cgroup) = &policy.compiler_cgroup {
            cgroup.attach(&mut command)?;
        }
        Ok(Self { command, files })
    }
}

impl ChildFiles {
    fn finish(mut self, status: ExitStatus, check: &mut Checkpoint<'_>) -> Result<ProcessResult> {
        self.sandbox_status.rewind()?;
        if let Err(error) = crate::sandbox::verify_status(self.sandbox_status, status) {
            self.stderr.rewind()?;
            let mut diagnostic = Vec::new();
            (&mut self.stderr)
                .take(16 * 1024)
                .read_to_end(&mut diagnostic)?;
            return Err(error.context(format!(
                "Bubblewrap did not complete compiler execution ({status}): {}",
                String::from_utf8_lossy(&diagnostic)
            )));
        }
        check()?;
        Ok(ProcessResult {
            status,
            stdout: self.stdout,
            stderr: self.stderr,
        })
    }
}

#[cfg(any(
    test,
    not(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
struct ChildExecution {
    child: RunningChild,
    files: ChildFiles,
}

#[cfg(any(
    test,
    not(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
impl ChildExecution {
    fn start(
        plan: &SandboxPlan,
        stdin: Stdio,
        invocation: &SandboxInvocation,
        policy: &ExecutionPolicy,
        check: &mut Checkpoint<'_>,
    ) -> Result<Self> {
        let ChildLaunch { command, files } =
            ChildLaunch::new(plan, stdin, invocation, policy, check, false)?;
        Ok(Self {
            child: RunningChild(crate::process_spawn::spawn(command)?),
            files,
        })
    }
}

#[cfg(any(
    test,
    not(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
fn run_child(
    plan: &SandboxPlan,
    stdin: Stdio,
    invocation: &SandboxInvocation,
    policy: &ExecutionPolicy,
    deadline: Instant,
    check: &mut Checkpoint<'_>,
    early: Option<&mut EarlyCapture<'_, '_>>,
) -> Result<ProcessResult> {
    let mut execution = ChildExecution::start(plan, stdin, invocation, policy, check)?;
    let status = execution
        .child
        .wait(deadline, &execution.files.stderr, early, check)?;
    execution.files.finish(status, check)
}

/// Execution callbacks. Early observation is explicit and requires the
/// compiler command to emit newline-delimited artifact JSON.
pub struct ExecutionObserver<'a, P> {
    pub phase: P,
    pub early: Option<EarlyArtifactObserver<'a>>,
}

/// Execute one immutable declared build on a worker.
///
/// The progress callback runs throughout preparation, process execution and
/// capture under one absolute deadline. It may cancel execution or verify
/// scheduler lease health and must return promptly. Output
/// capture uses opened regular files under the private backing views, not
/// paths supplied by the child. The caller controls the lifetime and quota
/// of the scratch filesystem.
///
/// # Errors
/// Returns an error for an invalid specification, incompatible platform,
/// preparation/capture error, cancellation, or timeout.
pub fn execute(
    spec: &ExecutionSpec,
    store: &NativeStore,
    policy: &ExecutionPolicy,
    inputs: &[Arc<TreeLease>],
    budget: Option<StageBudget>,
    mut progress: impl FnMut() -> Result<()>,
    observer: ExecutionObserver<'_, impl FnMut(ExecutionPhase)>,
) -> Result<CapturedExecution> {
    execute_inner(spec, store, policy, inputs, budget, &mut progress, observer)
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn observe_with_early(
    command: std::process::Command,
    stderr: &File,
    session: &crate::discovery::runtime::ObservationSession,
    early: Option<&mut EarlyCapture<'_, '_>>,
    check: &mut Checkpoint<'_>,
) -> Result<ExitStatus> {
    let mut early = early
        .map(|capture| -> Result<_> { Ok((MetadataEvents::new(stderr)?, capture)) })
        .transpose()?;
    crate::discovery::runtime::observe_command(command, session, &mut || {
        check()?;
        if let Some((events, capture)) = &mut early {
            events.drain(stderr, capture, check, &mut |_, _| Ok(true))?;
        }
        Ok(())
    })
}

impl PreparedBuild {
    #[cfg(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn live_manifest_namespace(
        &self,
    ) -> Result<crate::runtime_receipt::namespace::ManifestNamespace<'_>> {
        use crate::runtime_receipt::namespace::ManifestNamespace;
        let root = self
            .views
            .get(&BuildPath::new(b"/".to_vec())?)
            .context("missing live namespace root")?;
        let mounts = self
            .views
            .iter()
            .filter(|(point, _)| point.as_bytes() != b"/")
            .map(|(point, view)| (point.clone(), view.manifest()))
            .collect();
        let mut writable = self.writable.clone();
        if self.incremental.is_some() {
            writable.insert(BuildPath::new(
                crate::RUST_INCREMENTAL_DIRECTORY.as_bytes().to_vec(),
            )?);
        }
        Ok(ManifestNamespace::new(root.manifest(), mounts)?.with_runtime_mounts(writable))
    }
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn prepare_observation(
    build: &PreparedBuild,
) -> Result<crate::discovery::runtime::ObservationSession> {
    let mut private_mounts = BTreeMap::new();
    if let Some(incremental) = &build.incremental {
        private_mounts.insert(
            BuildPath::new(crate::RUST_INCREMENTAL_DIRECTORY.as_bytes().to_vec())?,
            incremental.initial_manifest.clone(),
        );
    }
    // A cross-binding hardlink group materializes its entire backing
    // view. Canonicalize directory streams even in the read-only region
    // of that physical tree, not just in declared writable locations.
    let mut physical_directories = build.writable.clone();
    physical_directories.extend(
        build
            .views
            .iter()
            .filter(|(_, view)| view.has_physical_root())
            .map(|(point, _)| point.clone()),
    );
    let namespace = build.live_manifest_namespace()?;
    crate::discovery::runtime::ObservationSession::metadata_only(
        private_mounts,
        physical_directories,
        &namespace,
    )
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn run_static_traced(
    build: &PreparedBuild,
    stdin: Stdio,
    policy: &ExecutionPolicy,
    early: Option<&mut EarlyCapture<'_, '_>>,
    check: &mut Checkpoint<'_>,
) -> Result<ProcessResult> {
    let session = prepare_observation(build)?;
    let ChildLaunch { command, files } =
        ChildLaunch::new(&build.plan, stdin, &build.invocation, policy, check, true)?;
    let status = observe_with_early(command, &files.stderr, &session, early, check)?;
    files.finish(status, check)
}

fn execute_inner(
    spec: &ExecutionSpec,
    store: &NativeStore,
    policy: &ExecutionPolicy,
    inputs: &[Arc<TreeLease>],
    budget: Option<StageBudget>,
    progress: &mut dyn FnMut() -> Result<()>,
    observer: ExecutionObserver<'_, impl FnMut(ExecutionPhase)>,
) -> Result<CapturedExecution> {
    let ExecutionObserver { mut phase, early } = observer;
    let started = Instant::now();
    phase(ExecutionPhase::Preparation);
    phase(ExecutionPhase::detail("sandbox_validate", None));
    spec.validate()?;
    ensure!(
        budget
            .as_ref()
            .is_none_or(|budget| budget.belongs_to(store)),
        "capture budget belongs to another store"
    );
    ensure!(
        spec.platform == policy.platform,
        "native execution platform mismatch"
    );
    ensure!(
        !policy.timeout.is_zero() && policy.max_result_bytes > 0,
        "invalid execution limits"
    );
    let deadline = started
        .checked_add(policy.timeout)
        .context("native execution deadline overflow")?;
    let mut control = ExecutionControl {
        store,
        deadline,
        last_space: None,
        progress,
    };
    let mut check = || control.check();
    check()?;
    let mut build =
        PreparedBuild::prepare(spec, store, &policy.scratch, inputs, &mut check, &mut phase)?;
    phase(ExecutionPhase::detail("sandbox_early_capture", None));
    check()?;
    let mut early = early
        .filter(|observer| !observer.outputs.is_empty())
        .map(|observer| {
            EarlyCapture::new(
                spec,
                &build.outputs,
                store,
                policy.max_result_bytes,
                observer,
            )
        })
        .transpose()?;
    let preparation = started.elapsed();
    let running = Instant::now();
    phase(ExecutionPhase::Process);
    let stdin = std::mem::replace(&mut build.stdin, Stdio::null());
    #[cfg(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let process_result = run_static_traced(&build, stdin, policy, early.as_mut(), &mut check)?;
    #[cfg(not(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    let process_result = run_child(
        &build.plan,
        stdin,
        &build.invocation,
        policy,
        deadline,
        &mut check,
        early.as_mut(),
    )?;
    let process = running.elapsed();
    phase(ExecutionPhase::Capture);
    check()?;
    let capture = Capture {
        files: BTreeMap::new(),
        staged: BTreeMap::new(),
        budget,
        encoding: store.physical_encoding(),
        remaining: policy.max_result_bytes,
        scratch: policy.scratch.clone(),
    };
    let mut result = capture_process_result(
        process_result,
        spec,
        &build.outputs,
        capture,
        early,
        &mut check,
    )?;
    store.check_execution_space()?;
    check()?;
    record_timings(&mut result, preparation, process, running.elapsed());
    if result.status.success() {
        result.incremental = build.incremental;
    }
    Ok(result)
}

fn record_timings(
    result: &mut CapturedExecution,
    preparation: Duration,
    process: Duration,
    elapsed: Duration,
) {
    let timings = ExecutionTimings {
        preparation,
        process,
        capture: elapsed.saturating_sub(process),
    };
    log::debug!(
        "native execution phases: preparation={:?} process={:?} capture={:?}",
        timings.preparation,
        timings.process,
        timings.capture
    );
    result.timings = timings;
}

fn capture_process_result(
    process: ProcessResult,
    spec: &ExecutionSpec,
    locations: &BTreeMap<String, OutputLocation>,
    mut capture: Capture,
    early: Option<EarlyCapture<'_, '_>>,
    check: &mut Checkpoint<'_>,
) -> Result<CapturedExecution> {
    let ProcessResult {
        status,
        stdout,
        stderr,
    } = process;
    if !matches!(status.code(), Some(0..=125)) {
        // Non-cacheable failures are delivered once, never published. Their
        // private original diagnostic files are already the required bytes.
        capture.budget = None;
        capture.encoding = BlobEncoding::Raw;
    }
    let stdout = capture.diagnostic(stdout, check)?;
    if !spec.early_outputs.is_empty() {
        early::strip_artifact_messages(&stderr, check)?;
    }
    let stderr = capture.diagnostic(stderr, check)?;
    let (outputs, early_leases) = if status.success() {
        let verified = early
            .map(|early| early.finish(&mut capture, check))
            .transpose()?
            .unwrap_or_default();
        (
            capture.remaining_outputs(locations, spec, verified.artifacts, check)?,
            verified.leases,
        )
    } else {
        (BTreeMap::new(), Vec::new())
    };
    let manifest = ResultManifest {
        exit_code: status
            .code()
            .map(u8::try_from)
            .transpose()?
            .unwrap_or_default(),
        outputs,
        stdout,
        stderr,
    };
    Ok(CapturedExecution {
        status,
        timings: ExecutionTimings::default(),
        manifest,
        files: capture.files,
        staged: capture.staged,
        encoding: capture.encoding,
        incremental: None,
        _early_leases: early_leases,
    })
}

struct Capture {
    files: BTreeMap<ContentId, Arc<File>>,
    staged: BTreeMap<ContentId, CapturedStage>,
    budget: Option<StageBudget>,
    encoding: BlobEncoding,
    remaining: u64,
    scratch: PathBuf,
}

impl Capture {
    fn diagnostic(&mut self, file: File, check: &mut Checkpoint<'_>) -> Result<Option<BlobRef>> {
        check()?;
        let stat = rustix::fs::fstat(&file)?;
        let size = u64::try_from(stat.st_size)?;
        if size == 0 {
            Ok(None)
        } else if self.budget.is_none() && self.encoding == BlobEncoding::Raw {
            ensure!(size <= self.remaining, "native result byte limit exceeded");
            let reference = crate::source::hash_file(&file, &stat, check)?;
            // Keep only an independent read-only descriptor of the private
            // child capture; the process and every writer have exited.
            let readonly = File::open(crate::source::descriptor_path(&file))?;
            self.files
                .entry(reference.id)
                .or_insert_with(|| Arc::new(readonly));
            self.remaining -= size;
            Ok(Some(reference))
        } else {
            self.file(file, check).map(Some)
        }
    }

    fn file(&mut self, file: File, check: &mut Checkpoint<'_>) -> Result<BlobRef> {
        self.capture_file(file, false, check)
    }

    fn capture_file(
        &mut self,
        mut file: File,
        normalize: bool,
        check: &mut Checkpoint<'_>,
    ) -> Result<BlobRef> {
        check()?;
        let stat = rustix::fs::fstat(&file)?;
        ensure!(
            rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::RegularFile,
            "native output is not a regular file"
        );
        let size = u64::try_from(stat.st_size)?;
        ensure!(size <= self.remaining, "native result byte limit exceeded");
        file.seek(SeekFrom::Start(0))?;
        let reference = if normalize {
            let mut reader = crate::archive::normalized_reader(&mut file, size)?;
            self.capture_bytes(&mut reader, size, check)?
        } else if self.encoding == BlobEncoding::Raw && self.budget.is_some() {
            let budget = self.budget.as_mut().context("missing capture budget")?;
            if let Some(stage) = budget.try_stage_capture_file(size, &mut file, check)? {
                self.record_stage(stage)
            } else {
                self.budget = None;
                self.capture_bytes(&mut file, size, check)?
            }
        } else {
            self.capture_bytes(&mut file, size, check)?
        };
        crate::source::unchanged(&stat, &rustix::fs::fstat(&file)?)?;
        check()?;
        self.remaining -= size;
        Ok(reference)
    }

    fn record_stage(&mut self, stage: CapturedStage) -> BlobRef {
        let reference = stage.reference();
        self.files
            .entry(reference.id)
            .or_insert_with(|| stage.file());
        self.staged.entry(reference.id).or_insert(stage);
        reference
    }

    fn capture_bytes(
        &mut self,
        reader: &mut (impl Read + Seek),
        size: u64,
        check: &mut Checkpoint<'_>,
    ) -> Result<BlobRef> {
        let stage = self
            .budget
            .as_mut()
            .map(|budget| budget.try_stage_capture(size, CheckedReader::new(&mut *reader, check)))
            .transpose()?
            .flatten();
        let (reference, physical) = if let Some(stage) = stage {
            let reference = self.record_stage(stage);
            let physical = Arc::clone(&self.files[&reference.id]);
            (reference, physical)
        } else {
            // Failure diagnostics must remain deliverable even when the
            // worker store is full. Successful results may only publish
            // from resident content or verified CAS-backed captures.
            self.budget = None;
            let mut physical = tempfile::tempfile_in(&self.scratch)?;
            let reference = crate::blob_codec::encode_as(
                self.encoding,
                CheckedReader::new(&mut *reader, check),
                &mut physical,
                Some(size),
            )?;
            physical.rewind()?;
            (reference, Arc::new(physical))
        };
        ensure!(
            reference.size == size && reader.stream_position()? == size,
            "native output changed during compression and hashing"
        );
        self.files.entry(reference.id).or_insert(physical);
        Ok(reference)
    }

    fn output_tree(
        &mut self,
        kind: OutputKind,
        directory: &File,
        location: &OutputLocation,
        named: &BTreeMap<&[u8], &String>,
        captured: &BTreeMap<String, Artifact>,
        check: &mut Checkpoint<'_>,
    ) -> Result<Artifact> {
        let tree = crate::source::capture_tree(directory, check, |path, file, stat, check| {
            let reference = if let Some(name) = named.get(path.as_bytes())
                && let Some(Artifact::File { blob, .. } | Artifact::AppendFile { blob, .. }) =
                    captured.get(*name)
            {
                ensure!(
                    blob.size == u64::try_from(stat.st_size)?,
                    "named output changed size before directory capture"
                );
                *blob
            } else if let Some(baseline) = &location.baseline
                && let Some(blob) = baseline.existing_file(path, stat)?
            {
                return Ok(blob);
            } else {
                ensure!(
                    !named.contains_key(path.as_bytes()),
                    "named output appeared after file capture"
                );
                self.file(crate::source::open_pinned_data(&file, stat)?, check)?
            };
            crate::source::unchanged(stat, &rustix::fs::fstat(&file)?)?;
            Ok(reference)
        })?;
        if kind == OutputKind::Tree {
            return Ok(Artifact::Tree(tree));
        }
        let mut generated = if let Some(baseline) = &location.baseline {
            baseline.additions(tree, named, captured, check)?
        } else {
            let mut tree = tree;
            if kind == OutputKind::GeneratedTree && !named.is_empty() {
                tree.entries
                    .retain(|path, _| !named.contains_key(path.as_bytes()));
                tree.validate()?;
            }
            tree
        };
        // Validate immutable inputs before normalizing generated metadata.
        generated.normalize_generated_metadata();
        if kind == OutputKind::GeneratedFiles {
            generated.entries.retain(|path, entry| {
                let bytes = path.as_bytes();
                let named_ancestor = matches!(entry, TreeEntry::Directory(_))
                    && named.keys().any(|name| {
                        name.strip_prefix(bytes)
                            .is_some_and(|suffix| suffix.starts_with(b"/"))
                    });
                !(named.contains_key(bytes) || named_ancestor)
            });
            ensure!(
                generated
                    .entries
                    .iter()
                    .all(|(path, entry)| !path.as_bytes().contains(&b'/')
                        && matches!(entry, TreeEntry::File { .. })),
                "generated file output contains a nonregular or nested addition"
            );
            Ok(Artifact::GeneratedFiles(generated))
        } else {
            Ok(Artifact::GeneratedTree(generated))
        }
    }

    fn remaining_outputs(
        &mut self,
        locations: &BTreeMap<String, OutputLocation>,
        spec: &ExecutionSpec,
        mut outputs: BTreeMap<String, Artifact>,
        check: &mut Checkpoint<'_>,
    ) -> Result<BTreeMap<String, Artifact>> {
        // Capture independently declared files before directory additions so
        // their bytes are never compressed twice by the overlay contract.
        let ordered = spec
            .outputs
            .iter()
            .filter(|(_, output)| !output.kind.is_tree())
            .chain(
                spec.outputs
                    .iter()
                    .filter(|(_, output)| output.kind.is_tree()),
            );
        for (name, output) in ordered {
            check()?;
            if outputs.contains_key(name) {
                continue;
            }
            let location = locations
                .get(name)
                .context("declared output location missing")?;
            let file = location
                .open(output.kind, output.required)
                .with_context(|| format!("open declared output {name}"))?;
            let Some(file) = location.completed_file(file, output.required)? else {
                continue;
            };
            let artifact = match output.kind {
                OutputKind::File | OutputKind::FileWithParents | OutputKind::AppendFile => {
                    let mode = Some(file.metadata()?.mode() & 0o777);
                    let normalize =
                        output.kind == OutputKind::File && spec.normalize_incremental_archives();
                    let blob = self.capture_file(file, normalize, check)?;
                    if output.kind == OutputKind::AppendFile {
                        Artifact::AppendFile { blob, mode }
                    } else {
                        Artifact::File { blob, mode }
                    }
                }
                OutputKind::Tree | OutputKind::GeneratedTree | OutputKind::GeneratedFiles => {
                    let named = spec
                        .outputs
                        .iter()
                        .filter_map(|(name, child)| {
                            output.generated_file_child(child).map(|path| (path, name))
                        })
                        .collect::<BTreeMap<_, _>>();
                    self.output_tree(output.kind, &file, location, &named, &outputs, check)?
                }
            };
            outputs.insert(name.clone(), artifact);
        }
        Ok(outputs)
    }
}

#[cfg(test)]
mod tests;
