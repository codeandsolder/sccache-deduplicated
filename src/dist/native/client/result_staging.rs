//! Plan private output files before performing bounded, unique-content fetches.
use super::{
    LocalInputs, StageDirectories, StagedFile, StagedOutput, StagedResult, delivery_mode,
    delivery_tree, generated_file_destination, reset_file, validate_manifest,
};
use crate::build_runtime::{
    Artifact, BlobDestinationError, BlobEncoding, BlobRef, ContentId, ExecutionSpec, OpenedBlob,
    OutputKind, ResultManifest, TreeEntry, transfer_native_blob,
};
use crate::server::activity::{IntervalKind, TraceInterval};
use anyhow::{Context, Result, bail, ensure};
use sccache_build::process_spawn::ProtectedFile;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Seek, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
#[cfg(test)]
use tempfile::NamedTempFile;

pub(in crate::dist::native) const RESULT_BATCH_WIDTH: usize = 8;
const RESULT_BATCH_BYTES: u64 = 64 << 20;

/// At most one oversized blob is admitted alone, never an oversized group.
pub(in crate::dist::native) fn valid_result_batch(blobs: &[BlobRef]) -> bool {
    !blobs.is_empty()
        && blobs.len() <= RESULT_BATCH_WIDTH
        && (blobs.len() == 1
            || blobs.iter().map(|blob| u128::from(blob.size)).sum::<u128>()
                <= u128::from(RESULT_BATCH_BYTES))
        && blobs
            .iter()
            .map(|blob| blob.id)
            .collect::<BTreeSet<_>>()
            .len()
            == blobs.len()
}

enum FileTarget {
    Output(usize),
    Diagnostic(usize),
    New(PathBuf),
}

impl FileTarget {
    fn open(&self, plan: &ResultPlan<'_>, create: bool) -> Result<ProtectedFile> {
        match self {
            Self::Output(index) => plan
                .outputs
                .get(*index)
                .context("missing staged output")?
                .0
                .file(),
            Self::Diagnostic(index) => Ok(plan
                .diagnostics
                .get(*index)
                .and_then(Option::as_ref)
                .context("missing diagnostic target")?
                .try_clone()?),
            Self::New(path) => Ok(ProtectedFile::open(|| {
                fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(create)
                    .open(path)
            })?),
        }
    }
}

struct PendingBlob {
    blob: BlobRef,
    existing: Option<PathBuf>,
    target: FileTarget,
}

enum PendingOutput<'a> {
    File(StagedFile, Option<u32>, Option<u32>),
    Append(StagedFile, u32),
    Tree(crate::build_runtime::TreeStaging<'a>),
}

impl PendingOutput<'_> {
    fn file(&self) -> Result<ProtectedFile> {
        match self {
            Self::File(file, ..) | Self::Append(file, _) => file.open(),
            Self::Tree(_) => bail!("a tree cannot be opened as an output file"),
        }
    }

    fn finish(self) -> Result<StagedOutput> {
        Ok(match self {
            Self::File(file, mode, parent_mode) => {
                if let Some(mode) = mode {
                    file.open()?
                        .set_permissions(fs::Permissions::from_mode(mode))?;
                }
                match parent_mode {
                    Some(mode) => StagedOutput::FileWithParents(file, mode),
                    None => StagedOutput::File(file),
                }
            }
            Self::Append(file, mode) => StagedOutput::Append(file, mode),
            Self::Tree(tree) => StagedOutput::Tree(tree.finish(&mut || Ok(()))?),
        })
    }
}

/// The caller's artifact transformation, independent of the worker result
/// identity. It is also used to select eager delivery before staging.
#[derive(Clone, Copy, Default)]
pub(in crate::dist::native) enum ArtifactDelivery<'a> {
    #[default]
    Exact,
    SplitDwarf,
    Gcov(&'a crate::compiler::CoverageDelivery),
}

impl ArtifactDelivery<'_> {
    pub(in crate::dist::native) fn requires_eager(self, name: &str) -> bool {
        match self {
            Self::Exact => false,
            Self::SplitDwarf => matches!(name, "obj" | "dwo"),
            Self::Gcov(_) => matches!(name, "obj" | "gcno"),
        }
    }
}

/// A result owns only private staging until every requested byte is verified.
struct ResultPlan<'a> {
    exit_code: u8,
    diagnostics: [Option<ProtectedFile>; 2],
    directories: StageDirectories,
    outputs: Vec<(PendingOutput<'a>, PathBuf)>,
    pending: Vec<PendingBlob>,
    relocation: Option<ResultRelocation>,
}

enum ResultRelocation {
    SplitDwarf(PathBuf, PathBuf),
    Gcov(GcovStaging),
}

struct GcovStaging {
    delivery: crate::compiler::artifact_relocation::gcov::CoverageDelivery,
    object: PathBuf,
    notes: Option<PathBuf>,
    runtime: Vec<u8>,
}

impl<'a> ResultPlan<'a> {
    fn new(
        spec: &ExecutionSpec,
        manifest: &'a ResultManifest,
        destinations: &BTreeMap<String, PathBuf>,
        umask: Option<u32>,
    ) -> Result<Self> {
        let mut plan = Self {
            exit_code: manifest.exit_code,
            diagnostics: [None, None],
            directories: StageDirectories::default(),
            outputs: Vec::new(),
            pending: Vec::new(),
            relocation: None,
        };
        for (index, blob) in [manifest.stdout, manifest.stderr].into_iter().enumerate() {
            if let Some(blob) = blob {
                plan.pending.push(PendingBlob {
                    blob,
                    existing: None,
                    target: FileTarget::Diagnostic(index),
                });
                plan.diagnostics[index] = Some(ProtectedFile::open(tempfile::tempfile)?);
            }
        }
        for (name, artifact) in &manifest.outputs {
            let Some(path) = destinations.get(name) else {
                continue;
            };
            let parent = path.parent().context("native output has no parent")?;
            match artifact {
                Artifact::File { blob, mode } => {
                    let (stage_parent, parent_mode) =
                        if spec.outputs[name].kind == OutputKind::FileWithParents {
                            let (existing, resolved) =
                                crate::output_staging::resolve_output_parent(parent)?;
                            ensure!(
                                resolved == parent,
                                "generated output parent changed after verification"
                            );
                            (existing, Some(delivery_mode(0o777, umask)))
                        } else {
                            (parent, None)
                        };
                    let (file, _) = plan.directories.create(stage_parent)?;
                    plan.file(
                        *blob,
                        path,
                        PendingOutput::File(
                            file,
                            mode.map(|mode| delivery_mode(mode, umask)),
                            parent_mode,
                        ),
                    );
                }
                Artifact::AppendFile { blob, mode } => {
                    let (file, _) = plan.directories.create(parent)?;
                    plan.file(
                        *blob,
                        path,
                        PendingOutput::Append(file, delivery_mode(mode.unwrap_or(0o666), umask)),
                    );
                }
                Artifact::GeneratedFiles(tree) => {
                    for (relative, entry) in &tree.entries {
                        let TreeEntry::File { blob, metadata } = entry else {
                            bail!("generated result contains a nonregular file");
                        };
                        let destination = generated_file_destination(path, relative)?;
                        let (file, _) = plan.directories.create(path)?;
                        plan.file(
                            *blob,
                            &destination,
                            PendingOutput::File(
                                file,
                                Some(delivery_mode(metadata.mode, umask)),
                                None,
                            ),
                        );
                    }
                }
                Artifact::Tree(tree) | Artifact::GeneratedTree(tree) => {
                    let staging = crate::build_runtime::TreeStaging::new(
                        delivery_tree(tree, umask),
                        parent,
                        &mut || Ok(()),
                    )?;
                    plan.pending
                        .extend(staging.files().map(|(blob, path)| PendingBlob {
                            blob,
                            existing: None,
                            target: FileTarget::New(path),
                        }));
                    plan.outputs
                        .push((PendingOutput::Tree(staging), path.clone()));
                }
            }
        }
        Ok(plan)
    }

    fn file(&mut self, blob: BlobRef, path: &Path, output: PendingOutput<'a>) {
        self.pending.push(PendingBlob {
            blob,
            existing: matches!(output, PendingOutput::File(..)).then(|| path.to_owned()),
            target: FileTarget::Output(self.outputs.len()),
        });
        self.outputs.push((output, path.to_owned()));
    }

    fn relocate_split_dwarf(&self, object: &Path, companion: &Path) -> Result<()> {
        for (path, is_companion) in [(object, false), (companion, true)] {
            let (mut file, bytes) = self.staged_bytes(path)?;
            let relocated = crate::compiler::artifact_relocation::split_dwarf(
                &bytes,
                is_companion,
                b"/out/object.dwo",
                companion.as_os_str().as_encoded_bytes(),
            )?;
            replace_staged_bytes(&mut file, &relocated)?;
        }
        Ok(())
    }

    fn staged_bytes(&self, path: &Path) -> Result<(ProtectedFile, Vec<u8>)> {
        let (output, _) = self
            .outputs
            .iter()
            .find(|(_, destination)| destination == path)
            .context("missing staged artifact")?;
        let mut file = output.file()?;
        let mut bytes = Vec::new();
        file.rewind()?;
        file.read_to_end(&mut bytes)?;
        Ok((file, bytes))
    }

    fn relocate_gcov(&self, stage: &GcovStaging) -> Result<()> {
        use crate::compiler::artifact_relocation::gcov;
        let (mut object, bytes) = self.staged_bytes(&stage.object)?;
        let notes = stage
            .notes
            .as_ref()
            .map(|path| self.staged_bytes(path))
            .transpose()?;
        let relocated = gcov::object(
            &bytes,
            notes.as_ref().map(|(_, bytes)| bytes.as_slice()),
            &stage.delivery,
            &stage.runtime,
            stage
                .object
                .with_extension("gcda")
                .as_os_str()
                .as_encoded_bytes(),
        )?;
        replace_staged_bytes(&mut object, &relocated)?;
        if let Some((mut file, bytes)) = notes {
            let relocated = gcov::notes(&bytes, &stage.delivery)?;
            replace_staged_bytes(&mut file, &relocated)?;
        }
        Ok(())
    }

    fn finish(self) -> Result<StagedResult> {
        match &self.relocation {
            Some(ResultRelocation::Gcov(stage)) => self.relocate_gcov(stage),
            Some(ResultRelocation::SplitDwarf(object, companion)) => {
                self.relocate_split_dwarf(object, companion)
            }
            None => Ok(()),
        }
        .context(crate::compiler::artifact_relocation::RelocationFailure::Companion)?;
        let diagnostic = |file: Option<ProtectedFile>| -> Result<Vec<u8>> {
            let mut bytes = Vec::new();
            if let Some(mut file) = file {
                file.rewind()?;
                file.read_to_end(&mut bytes)?;
            }
            Ok(bytes)
        };
        let [stdout, stderr] = self.diagnostics;
        Ok(StagedResult {
            exit_code: self.exit_code,
            stdout: diagnostic(stdout)?,
            stderr: diagnostic(stderr)?,
            files: self
                .outputs
                .into_iter()
                .map(|(output, path)| Ok((output.finish()?, path)))
                .collect::<Result<_>>()?,
        })
    }
}

fn replace_staged_bytes(file: &mut ProtectedFile, bytes: &[u8]) -> Result<()> {
    file.rewind()?;
    file.write_all(bytes)?;
    file.set_len(u64::try_from(bytes.len())?)?;
    Ok(())
}

fn existing_source(path: &Path, blob: BlobRef) -> Option<OpenedBlob> {
    let file = crate::build_runtime::PinnedInput::open(path, false).ok()?;
    if file.size().ok()? != blob.size
        || crate::build_runtime::intermediate_fs::intermediate_reference(&file)
            .ok()
            .flatten()
            .is_some()
    {
        return None;
    }
    Some(OpenedBlob::File(file.open_data().ok()?))
}

/// A local candidate is not yet a trusted result. Verify the actual
/// private COW snapshot, never hash the mutable original and then clone it.
fn stage_local_candidate(
    source: OpenedBlob,
    blob: BlobRef,
    mut destination: &fs::File,
) -> Result<()> {
    reset_file(destination)?;
    match source {
        OpenedBlob::File(mut source) => {
            // A clone error may originate at either descriptor. Use the same
            // source's checked copy to establish which side actually failed.
            // A successful clone is verified from the private destination.
            let cloned = match crate::build_runtime::try_reflink(&source, destination) {
                Ok(cloned) => cloned,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::StorageFull
                            | io::ErrorKind::ReadOnlyFilesystem
                            | io::ErrorKind::QuotaExceeded
                            | io::ErrorKind::FileTooLarge
                    ) =>
                {
                    return Err(anyhow::Error::from(error).context(BlobDestinationError));
                }
                Err(error) => {
                    debug!("native result clone failed; verifying source by copy: {error}");
                    false
                }
            };
            if cloned {
                destination.rewind().context(BlobDestinationError)?;
                ensure!(
                    crate::build_runtime::hash_descriptor(destination)
                        .context(BlobDestinationError)?
                        == blob,
                    "cloned native result digest or length mismatch"
                );
                return Ok(());
            }
            // An unsupported clone may have partially modified the file.
            reset_file(destination)?;
            source.rewind()?;
            transfer_native_blob(source, io::sink(), destination, blob, BlobEncoding::Raw)
        }
        OpenedBlob::Reader(source) => {
            transfer_native_blob(source, io::sink(), destination, blob, BlobEncoding::Raw)
        }
    }
}

/// Keep the first private output as the verified source for all aliases.
/// No persistent digest cache or intermediate spool is needed.
struct ContentGroup {
    blob: BlobRef,
    targets: Vec<PendingBlob>,
}

fn group_content(pending: Vec<PendingBlob>) -> Vec<ContentGroup> {
    let mut groups = Vec::<ContentGroup>::new();
    let mut indices = BTreeMap::<ContentId, usize>::new();
    for target in pending {
        let blob = target.blob;
        match indices.entry(blob.id) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                groups[*entry.get()].targets.push(target);
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(groups.len());
                groups.push(ContentGroup {
                    blob,
                    targets: vec![target],
                });
            }
        }
    }
    groups
}

/// Keep the primary private destination by name/index after local staging;
/// never retain an open descriptor per missing tree object.
struct MissingContent {
    blob: BlobRef,
    primary: FileTarget,
    aliases: Vec<FileTarget>,
}

impl MissingContent {
    fn prepare(
        group: ContentGroup,
        inputs: &LocalInputs<'_>,
        plan: &ResultPlan<'_>,
    ) -> Result<Option<Self>> {
        let ContentGroup { blob, targets } = group;
        let (paths, files): (Vec<_>, Vec<_>) = targets
            .into_iter()
            .map(|target| (target.existing, target.target))
            .unzip();
        let sources = paths
            .iter()
            .filter_map(|path| path.as_deref().and_then(|path| existing_source(path, blob)))
            .chain(inputs.matching_sources(blob));
        let mut targets = files.into_iter();
        let primary = targets.next().context("empty content group")?;
        let file = primary.open(plan, true)?;
        let aliases: Vec<_> = targets.collect();
        for candidate in sources {
            match stage_local_candidate(candidate, blob, &file) {
                Ok(()) => {
                    copy_aliases(&file, &aliases, plan)?;
                    return Ok(None);
                }
                Err(error) if error.is::<BlobDestinationError>() => return Err(error),
                Err(error) => debug!("local result source rejected: {error:#}"),
            }
        }
        reset_file(&file)?;
        Ok(Some(Self {
            blob,
            primary,
            aliases,
        }))
    }
}

fn copy_aliases(mut file: &fs::File, aliases: &[FileTarget], plan: &ResultPlan<'_>) -> Result<()> {
    let size = file.metadata()?.len();
    for alias in aliases {
        let mut destination = alias.open(plan, true)?;
        if !crate::build_runtime::try_reflink(file, &destination)? {
            reset_file(&destination)?;
            file.rewind()?;
            ensure!(
                io::copy(&mut file, &mut destination)? == size,
                "incomplete result alias copy"
            );
        }
        ensure!(
            destination.metadata()?.len() == size,
            "result alias length mismatch"
        );
    }
    Ok(())
}

pub(in crate::dist::native) struct PreparedResult<'a> {
    plan: ResultPlan<'a>,
    missing: Vec<MissingContent>,
}

impl PreparedResult<'_> {
    pub(in crate::dist::native) fn missing(&self) -> BTreeMap<ContentId, u64> {
        self.missing
            .iter()
            .map(|content| (content.blob.id, content.blob.size))
            .collect()
    }

    pub(in crate::dist::native) fn download(
        self,
        mut download: impl FnMut(&mut [(BlobRef, ProtectedFile)]) -> Result<()>,
    ) -> Result<StagedResult> {
        let _interval = TraceInterval::new(IntervalKind::ResultDownload);
        let Self { plan, missing } = self;
        let mut pending = missing.into_iter().peekable();
        while pending.peek().is_some() {
            let mut files = Vec::with_capacity(RESULT_BATCH_WIDTH);
            let mut contents = Vec::with_capacity(RESULT_BATCH_WIDTH);
            let mut bytes = 0_u64;
            while let Some(next) = pending.peek() {
                if !files.is_empty()
                    && (files.len() == RESULT_BATCH_WIDTH
                        || bytes.saturating_add(next.blob.size) > RESULT_BATCH_BYTES)
                {
                    break;
                }
                let item = pending.next().context("missing pending result")?;
                bytes = bytes.saturating_add(item.blob.size);
                files.push((item.blob, item.primary.open(&plan, false)?));
                contents.push(item);
            }
            download(&mut files)?;
            for ((_, file), content) in files.into_iter().zip(contents) {
                copy_aliases(&file, &content.aliases, &plan)?;
            }
        }
        plan.finish()
    }
}

/// Verify and stage local content exactly once before pricing network delivery.
/// This keeps all output paths private until the result is completely verified.
pub(in crate::dist::native) fn prepare_result<'a>(
    spec: &ExecutionSpec,
    manifest: &'a ResultManifest,
    destinations: &BTreeMap<String, PathBuf>,
    inputs: &LocalInputs<'_>,
    max_result_bytes: u64,
    delivery_umask: Option<u32>,
    delivery: ArtifactDelivery<'_>,
) -> Result<(PreparedResult<'a>, BTreeMap<ContentId, u64>)> {
    let _interval = TraceInterval::new(IntervalKind::ResultLocalStage);
    let selected = destinations.keys().cloned().collect();
    let declared = validate_manifest(spec, manifest, max_result_bytes, Some(&selected))?;
    let mut plan = ResultPlan::new(spec, manifest, destinations, delivery_umask)?;
    match (manifest.success(), delivery) {
        (false, _) | (_, ArtifactDelivery::Exact) => {}
        (true, ArtifactDelivery::SplitDwarf) => {
            let object = destinations
                .get("obj")
                .context("missing object destination")?;
            let companion = destinations.get("dwo").context("missing DWO destination")?;
            plan.relocation = Some(ResultRelocation::SplitDwarf(
                object.clone(),
                companion.clone(),
            ));
        }
        (true, ArtifactDelivery::Gcov(delivery)) => {
            use std::os::unix::ffi::OsStrExt;
            let object = destinations
                .get("obj")
                .context("missing gcov object destination")?;
            // GCC's runtime filename follows the actual lexical output operand,
            // not the normalized destination in the output manifest.
            let mut arguments = spec.command.arguments.iter();
            let operand = arguments
                .find(|arg| arg.as_slice() == b"-o")
                .and_then(|_| arguments.next())
                .context("missing gcov output operand")?;
            let runtime = Path::new(std::ffi::OsStr::from_bytes(spec.command.cwd.as_bytes()))
                .join(std::ffi::OsStr::from_bytes(operand))
                .with_extension("gcda")
                .as_os_str()
                .as_encoded_bytes()
                .to_vec();
            plan.relocation = Some(ResultRelocation::Gcov(GcovStaging {
                delivery: delivery.clone(),
                object: object.clone(),
                notes: destinations.get("gcno").cloned(),
                runtime,
            }));
        }
    }
    let mut missing = Vec::new();
    for group in group_content(std::mem::take(&mut plan.pending)) {
        if let Some(content) = MissingContent::prepare(group, inputs, &plan)? {
            missing.push(content);
        }
    }
    Ok((PreparedResult { plan, missing }, declared))
}

#[cfg(test)]
pub(in crate::dist::native) fn fetch_result(
    spec: &ExecutionSpec,
    manifest: &ResultManifest,
    destinations: &BTreeMap<String, PathBuf>,
    inputs: &LocalInputs<'_>,
    max_result_bytes: u64,
    delivery_umask: Option<u32>,
    download: impl FnMut(&mut [(BlobRef, ProtectedFile)]) -> Result<()>,
) -> Result<StagedResult> {
    let (prepared, _) = prepare_result(
        spec,
        manifest,
        destinations,
        inputs,
        max_result_bytes,
        delivery_umask,
        ArtifactDelivery::Exact,
    )?;
    prepared.download(download)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_result_snapshot_verifies_bytes_and_is_independent_of_original() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("existing");
        fs::write(&source, b"expected")?;
        let blob = BlobRef {
            id: ContentId::of(b"expected"),
            size: 8,
        };
        let staged = NamedTempFile::new_in(dir.path())?;
        stage_local_candidate(
            OpenedBlob::File(fs::File::open(&source)?),
            blob,
            staged.as_file(),
        )?;
        fs::write(&source, b"wrong!!!")?;
        assert_eq!(fs::read(staged.path())?, b"expected");
        assert!(
            stage_local_candidate(
                OpenedBlob::File(fs::File::open(&source)?),
                blob,
                staged.as_file(),
            )
            .is_err()
        );
        stage_local_candidate(
            OpenedBlob::Reader(Box::new(std::io::Cursor::new(b"expected"))),
            blob,
            staged.as_file(),
        )?;
        assert_eq!(fs::read(staged.path())?, b"expected");
        Ok(())
    }

    #[test]
    fn result_aliases_are_independent_files_with_verified_length() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("primary");
        let alias = dir.path().join("alias");
        fs::write(&source, b"verified output")?;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&source)?;
        let plan = ResultPlan {
            exit_code: 0,
            diagnostics: [None, None],
            directories: StageDirectories::default(),
            outputs: Vec::new(),
            pending: Vec::new(),
            relocation: None,
        };
        copy_aliases(&file, &[FileTarget::New(alias.clone())], &plan)?;
        assert_eq!(fs::read(&alias)?, b"verified output");
        fs::write(&source, b"replaced")?;
        assert_eq!(fs::read(&alias)?, b"verified output");
        Ok(())
    }

    #[test]
    fn result_batch_limits_unique_content_and_allows_one_large_artifact() {
        let reference = |index: u8, size| BlobRef {
            id: ContentId::of(&[index]),
            size,
        };
        assert!(!valid_result_batch(&[]));
        let one = reference(1, RESULT_BATCH_BYTES);
        assert!(valid_result_batch(&[one]));
        assert!(!valid_result_batch(&[one, one]));
        assert!(!valid_result_batch(&[one, reference(2, 1)]));
        assert!(valid_result_batch(&[reference(1, RESULT_BATCH_BYTES + 1)]));
        assert!(valid_result_batch(&[
            reference(1, RESULT_BATCH_BYTES / 2),
            reference(2, RESULT_BATCH_BYTES / 2)
        ]));
        let small = (0..=u8::try_from(RESULT_BATCH_WIDTH).unwrap())
            .map(|index| reference(index, 1))
            .collect::<Vec<_>>();
        assert!(valid_result_batch(&small[..RESULT_BATCH_WIDTH]));
        assert!(!valid_result_batch(&small));
    }
}
