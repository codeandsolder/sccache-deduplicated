//! Plan private output files before performing bounded, unique-content fetches.
use super::super::{result_target::ResultTarget, stage_local_candidate};
use super::{
    LocalInputs, StageDirectories, StagedFile, StagedOutput, StagedResult, delivery_mode,
    delivery_tree, generated_file_destination, validate_manifest,
};
use crate::build_runtime::{
    Artifact, BlobDestinationError, BlobEncoding, BlobRef, ContentId, ExecutionSpec, OpenedBlob,
    OutputKind, ResultManifest, TreeEntry,
};
use crate::server::activity::{IntervalKind, TraceInterval};
use anyhow::{Context, Result, bail, ensure};
use sccache_build::process_spawn::ProtectedFile;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Seek, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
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
    PlannedDepInfo,
    New(PathBuf),
}

impl FileTarget {
    fn open(&self, plan: &ResultPlan<'_>, create: bool) -> Result<ResultTarget> {
        match self {
            Self::Output(index) => Ok(ResultTarget::from_file(
                plan.outputs
                    .get(*index)
                    .context("missing staged output")?
                    .0
                    .file()?,
            )),
            Self::Diagnostic(index) => Ok(plan
                .diagnostics
                .get(*index)
                .and_then(Option::as_ref)
                .context("missing diagnostic target")?
                .clone()),
            Self::PlannedDepInfo => Ok(plan
                .dep_info
                .as_ref()
                .context("missing dep-info buffer")?
                .buffer
                .clone()),
            Self::New(path) => Ok(ResultTarget::from_file(ProtectedFile::open(|| {
                fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(create)
                    .open(path)
            })?)),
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
    PlannedDepInfo(&'a Arc<crate::compiler::PlannedDepInfo>),
}

impl ArtifactDelivery<'_> {
    pub(in crate::dist::native) fn requires_eager(self, name: &str) -> bool {
        match self {
            Self::Exact => false,
            Self::PlannedDepInfo(dep) => dep.matches(name),
            Self::SplitDwarf => matches!(name, "obj" | "dwo"),
            Self::Gcov(_) => matches!(name, "obj" | "gcno"),
        }
    }
}

/// A result owns only private staging until every requested byte is verified.
struct ResultPlan<'a> {
    exit_code: u8,
    diagnostics: [Option<ResultTarget>; 2],
    directories: StageDirectories,
    outputs: Vec<(PendingOutput<'a>, PathBuf)>,
    pending: Vec<PendingBlob>,
    relocation: Option<ResultRelocation>,
    dep_info: Option<StagedDepInfo>,
}

enum ResultRelocation {
    SplitDwarf(PathBuf, PathBuf),
    Gcov(GcovStaging),
}

struct StagedDepInfo {
    delivery: Arc<crate::compiler::PlannedDepInfo>,
    buffer: ResultTarget,
    output_index: usize,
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
        delivery: ArtifactDelivery<'_>,
    ) -> Result<Self> {
        let mut plan = Self {
            exit_code: manifest.exit_code,
            diagnostics: [None, None],
            directories: StageDirectories::default(),
            outputs: Vec::new(),
            pending: Vec::new(),
            relocation: None,
            dep_info: None,
        };
        plan.add_diagnostics(manifest)?;
        for (name, artifact) in &manifest.outputs {
            let Some(path) = destinations.get(name) else {
                continue;
            };
            let parent = path.parent().context("native output has no parent")?;
            if let ArtifactDelivery::PlannedDepInfo(dep) = delivery
                && manifest.success()
                && dep.matches(name)
            {
                plan.plan_dep_info(dep, artifact, path, parent, umask)?;
                continue;
            }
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
        ensure!(
            !manifest.success()
                || !matches!(delivery, ArtifactDelivery::PlannedDepInfo(_))
                || plan.dep_info.is_some(),
            "worker result is missing planned dep-info"
        );
        Ok(plan)
    }

    fn add_diagnostics(&mut self, manifest: &ResultManifest) -> Result<()> {
        for (index, blob) in [manifest.stdout, manifest.stderr].into_iter().enumerate() {
            if let Some(blob) = blob {
                self.pending.push(PendingBlob {
                    blob,
                    existing: None,
                    target: FileTarget::Diagnostic(index),
                });
                self.diagnostics[index] = Some(ResultTarget::buffered(blob)?);
            }
        }
        Ok(())
    }

    fn plan_dep_info(
        &mut self,
        delivery: &Arc<crate::compiler::PlannedDepInfo>,
        artifact: &Artifact,
        path: &Path,
        parent: &Path,
        umask: Option<u32>,
    ) -> Result<()> {
        let Artifact::File { blob, .. } = artifact else {
            bail!("planned dep-info must be a regular file");
        };
        // Receive the canonical bytes in the original verified result batch.
        // Never install a lazy reference merely to refetch it through FUSE.
        let (stage, _) = self.directories.create(parent)?;
        self.dep_info = Some(StagedDepInfo {
            delivery: Arc::clone(delivery),
            buffer: ResultTarget::buffered(*blob)?,
            output_index: self.outputs.len(),
        });
        self.outputs.push((
            PendingOutput::File(stage, Some(delivery_mode(0o600, umask)), None),
            path.to_owned(),
        ));
        self.pending.push(PendingBlob {
            blob: *blob,
            existing: None,
            target: FileTarget::PlannedDepInfo,
        });
        Ok(())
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

    fn finish(mut self) -> Result<StagedResult> {
        if let Some(dep) = self.dep_info.take() {
            let _span = TraceInterval::new(IntervalKind::PlannedDepInfoDelivery);
            let bytes = dep.buffer.into_bytes()?;
            let text = dep.delivery.relocate(std::str::from_utf8(&bytes)?)?;
            let mut file = self.outputs[dep.output_index].0.file()?;
            file.write_all(text.as_bytes())?;
        }
        match &self.relocation {
            Some(ResultRelocation::Gcov(stage)) => self.relocate_gcov(stage),
            Some(ResultRelocation::SplitDwarf(object, companion)) => {
                self.relocate_split_dwarf(object, companion)
            }
            None => Ok(()),
        }
        .context(crate::compiler::artifact_relocation::RelocationFailure::Companion)?;
        let diagnostic = |target: Option<ResultTarget>| -> Result<Vec<u8>> {
            target.map_or_else(|| Ok(Vec::new()), ResultTarget::into_bytes)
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
            let result = if let Some(destination) = file.as_file() {
                stage_local_candidate(candidate, blob, destination)
            } else {
                match candidate {
                    OpenedBlob::File(mut source) => (|| {
                        source.rewind()?;
                        file.transfer(source, BlobEncoding::Raw, blob)
                    })(),
                    OpenedBlob::Reader(source) => file.transfer(source, BlobEncoding::Raw, blob),
                }
            };
            match result {
                Ok(()) => {
                    copy_aliases(&file, &aliases, plan)?;
                    return Ok(None);
                }
                Err(error) if error.is::<BlobDestinationError>() => return Err(error),
                Err(error) => debug!("local result source rejected: {error:#}"),
            }
        }
        file.reset()?;
        Ok(Some(Self {
            blob,
            primary,
            aliases,
        }))
    }
}

fn copy_aliases(
    source: &ResultTarget,
    aliases: &[FileTarget],
    plan: &ResultPlan<'_>,
) -> Result<()> {
    let size = source.len()?;
    for alias in aliases {
        let mut destination = alias.open(plan, true)?;
        let cloned = match (source.as_file(), destination.as_file()) {
            (Some(source), Some(destination)) => {
                crate::build_runtime::try_reflink(source, destination)?
            }
            _ => false,
        };
        if !cloned {
            destination.reset()?;
            match (source.as_file(), destination.as_file()) {
                (Some(source), Some(destination)) => {
                    let mut source = &**source;
                    source.rewind()?;
                    std::io::copy(&mut source, &mut &**destination)?;
                }
                _ => source.write_to(&mut destination)?,
            }
        }
        ensure!(destination.len()? == size, "result alias length mismatch");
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
        mut download: impl FnMut(&mut [(BlobRef, ResultTarget)]) -> Result<()>,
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
    let mut plan = ResultPlan::new(spec, manifest, destinations, delivery_umask, delivery)?;
    match (manifest.success(), delivery) {
        (false, _) | (_, ArtifactDelivery::Exact | ArtifactDelivery::PlannedDepInfo(_)) => {}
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
    download: impl FnMut(&mut [(BlobRef, ResultTarget)]) -> Result<()>,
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
            dep_info: None,
        };
        let source_target =
            ResultTarget::from_file(ProtectedFile::open(|| Ok::<_, std::io::Error>(file))?);
        copy_aliases(&source_target, &[FileTarget::New(alias.clone())], &plan)?;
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
