//! Plan private output files before performing bounded, unique-content fetches.
use super::{
    BlobDownload, LocalInputs, StagedOutput, StagedResult, delivery_mode, delivery_tree,
    generated_file_destination, reset_file, validate_manifest,
};
use crate::build_runtime::{
    Artifact, BlobRef, ContentId, ExecutionSpec, ResultManifest, TreeEntry,
};
use crate::dist::native::copy_verified;
use anyhow::{Context, Result, bail};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Seek},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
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
    fn open(self, plan: &ResultPlan<'_>) -> Result<fs::File> {
        match self {
            Self::Output(index) => plan
                .outputs
                .get(index)
                .context("missing staged output")?
                .0
                .file(),
            Self::Diagnostic(index) => Ok(plan
                .diagnostics
                .get(index)
                .and_then(Option::as_ref)
                .context("missing diagnostic target")?
                .try_clone()?),
            Self::New(path) => Ok(fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(path)?),
        }
    }
}

struct PendingBlob {
    blob: BlobRef,
    existing: Option<PathBuf>,
    target: FileTarget,
}

enum PendingOutput<'a> {
    File(NamedTempFile, Option<u32>),
    Append(NamedTempFile, u32),
    Tree(crate::build_runtime::TreeStaging<'a>),
}

impl PendingOutput<'_> {
    fn file(&self) -> Result<fs::File> {
        match self {
            Self::File(file, _) | Self::Append(file, _) => Ok(file.as_file().try_clone()?),
            Self::Tree(_) => bail!("a tree cannot be opened as an output file"),
        }
    }

    fn finish(self) -> Result<StagedOutput> {
        Ok(match self {
            Self::File(file, mode) => {
                if let Some(mode) = mode {
                    file.as_file()
                        .set_permissions(fs::Permissions::from_mode(mode))?;
                }
                StagedOutput::File(file)
            }
            Self::Append(file, mode) => StagedOutput::Append(file, mode),
            Self::Tree(tree) => StagedOutput::Tree(tree.finish()?),
        })
    }
}

/// A result owns only private staging until every requested byte is verified.
struct ResultPlan<'a> {
    diagnostics: [Option<fs::File>; 2],
    outputs: Vec<(PendingOutput<'a>, PathBuf)>,
    pending: Vec<PendingBlob>,
}

impl<'a> ResultPlan<'a> {
    fn new(
        manifest: &'a ResultManifest,
        destinations: &BTreeMap<String, PathBuf>,
        umask: Option<u32>,
    ) -> Result<Self> {
        let mut plan = Self {
            diagnostics: [None, None],
            outputs: Vec::new(),
            pending: Vec::new(),
        };
        for (index, blob) in [manifest.stdout, manifest.stderr].into_iter().enumerate() {
            if let Some(blob) = blob {
                plan.pending.push(PendingBlob {
                    blob,
                    existing: None,
                    target: FileTarget::Diagnostic(index),
                });
                plan.diagnostics[index] = Some(tempfile::tempfile()?);
            }
        }
        for (name, artifact) in &manifest.outputs {
            let Some(path) = destinations.get(name) else {
                continue;
            };
            let parent = path.parent().context("native output has no parent")?;
            match artifact {
                Artifact::File { blob, mode } => {
                    let file = NamedTempFile::new_in(parent)?;
                    plan.file(
                        *blob,
                        path,
                        PendingOutput::File(file, mode.map(|mode| delivery_mode(mode, umask))),
                    );
                }
                Artifact::AppendFile { blob, mode } => {
                    let file = NamedTempFile::new_in(parent)?;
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
                        let file = NamedTempFile::new_in(path)?;
                        plan.file(
                            *blob,
                            &destination,
                            PendingOutput::File(file, Some(delivery_mode(metadata.mode, umask))),
                        );
                    }
                }
                Artifact::Tree(tree) | Artifact::GeneratedTree(tree) => {
                    let staging =
                        crate::build_runtime::TreeStaging::new(delivery_tree(tree, umask), parent)?;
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

    fn finish(self) -> Result<StagedResult> {
        let diagnostic = |file: Option<fs::File>| -> Result<Vec<u8>> {
            let mut bytes = Vec::new();
            if let Some(mut file) = file {
                file.rewind()?;
                file.read_to_end(&mut bytes)?;
            }
            Ok(bytes)
        };
        let [stdout, stderr] = self.diagnostics;
        Ok(StagedResult {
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

fn existing_source(path: &Path, blob: BlobRef) -> Option<Box<dyn Read + Send>> {
    let file = crate::build_runtime::open_input_descriptor(path, false).ok()?;
    if file.metadata().ok()?.len() != blob.size
        || crate::build_runtime::intermediate_fs::intermediate_reference(&file)
            .ok()
            .flatten()
            .is_some()
    {
        return None;
    }
    Some(Box::new(crate::build_runtime::open_input_data(&file).ok()?))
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

struct StagedContent {
    file: fs::File,
    aliases: Vec<FileTarget>,
}

impl StagedContent {
    fn prepare(
        group: ContentGroup,
        inputs: &LocalInputs<'_>,
        plan: &ResultPlan<'_>,
    ) -> Result<(Self, bool)> {
        let ContentGroup { blob, targets } = group;
        let (paths, files): (Vec<_>, Vec<_>) = targets
            .into_iter()
            .map(|target| (target.existing, target.target))
            .unzip();
        let sources = paths
            .iter()
            .filter_map(|path| path.as_deref().and_then(|path| existing_source(path, blob)))
            .chain(inputs.matching_sources(blob.id));
        let mut targets = files.into_iter();
        // Open the primary only. Aliases will be opened individually after
        // all acquisitions finish, so large trees do not exhaust descriptors.
        let primary = targets.next().context("empty content group")?;
        let mut file = primary.open(plan)?;
        let mut reused = false;
        for candidate in sources {
            reset_file(&file)?;
            if copy_verified(candidate, blob, &mut file).is_ok() {
                reused = true;
                break;
            }
        }
        if !reused {
            reset_file(&file)?;
        }
        let aliases = targets.collect();
        Ok((Self { file, aliases }, reused))
    }

    fn finish(mut self, plan: &ResultPlan<'_>) -> Result<()> {
        for alias in self.aliases {
            self.file.rewind()?;
            io::copy(&mut self.file, &mut alias.open(plan)?)?;
        }
        Ok(())
    }
}

fn acquire_batch(
    groups: Vec<ContentGroup>,
    inputs: &LocalInputs<'_>,
    plan: &ResultPlan<'_>,
    download: &mut BlobDownload<'_>,
) -> Result<()> {
    let mut contents = Vec::with_capacity(groups.len());
    let mut missing = Vec::new();
    for group in groups {
        let blob = group.blob;
        let (content, reused) = StagedContent::prepare(group, inputs, plan)?;
        if !reused {
            missing.push((blob, content.file.try_clone()?));
        }
        contents.push(content);
    }
    if !missing.is_empty() {
        download(&mut missing)?;
    }
    for content in contents {
        content.finish(plan)?;
    }
    Ok(())
}

/// Result installation is shared by direct HTTP and namespace callers.
/// Resolve local reuse first, then fetch only unique missing content into
/// private destination files. A failed batch never exposes an output.
pub(in crate::dist::native) fn fetch_result(
    spec: &ExecutionSpec,
    manifest: &ResultManifest,
    destinations: &BTreeMap<String, PathBuf>,
    inputs: &LocalInputs<'_>,
    max_result_bytes: u64,
    delivery_umask: Option<u32>,
    mut download: impl FnMut(&mut [(BlobRef, fs::File)]) -> Result<()>,
) -> Result<StagedResult> {
    validate_manifest(spec, manifest, max_result_bytes)?;
    let mut plan = ResultPlan::new(manifest, destinations, delivery_umask)?;
    let mut pending = group_content(std::mem::take(&mut plan.pending))
        .into_iter()
        .peekable();
    while pending.peek().is_some() {
        let mut batch = Vec::with_capacity(RESULT_BATCH_WIDTH);
        let mut bytes = 0_u64;
        while let Some(next) = pending.peek() {
            if !batch.is_empty()
                && (batch.len() == RESULT_BATCH_WIDTH
                    || bytes.saturating_add(next.blob.size) > RESULT_BATCH_BYTES)
            {
                break;
            }
            let item = pending.next().context("missing pending result")?;
            bytes = bytes.saturating_add(item.blob.size);
            batch.push(item);
        }
        acquire_batch(batch, inputs, &plan, &mut download)?;
    }
    plan.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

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
