//! LLVM extraction from verified native execution artifacts. One execution
//! supplies both impact evidence and ordinary aggregate coverage.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};
use tempfile::{NamedTempFile, TempDir};

use crate::build_runtime::{
    Artifact, ContentId, PreparedTree, ResultId, TreeEntry, TreePath,
    test_runtime::coverage::{
        AttributedCoverage, CoverageIndex, ImageCoverage, PROFILE_OUTPUT, Profile, ProfileImage,
    },
    test_runtime::{
        TestBaseline, TestId, TestReceipt,
        impact::{ImpactObservation, SourceSnapshot, TestInputs},
    },
};

use crate::dist::native::copy_verified;

/// LLVM tools from the exact selected Rust toolchain.
///
/// Their identities must participate in the test scope fingerprint.
pub struct CoverageTools {
    pub profdata: PathBuf,
    pub cov: PathBuf,
}

impl CoverageTools {
    /// Export the function map from verified immutable executable bytes.
    ///
    /// # Errors
    /// Invalid image references, changed content, malformed coverage and
    /// LLVM tool failures prevent attribution.
    pub fn export(
        &self,
        inputs: &PreparedTree,
        image: &TreePath,
        structural: BTreeSet<TreePath>,
        resolve: impl FnMut(&str) -> Result<Option<TreePath>>,
    ) -> Result<ImageCoverage> {
        let TreeEntry::File { blob, .. } = inputs
            .manifest()
            .entries
            .get(image)
            .context("coverage image is not in the admitted tree")?
        else {
            anyhow::bail!("coverage image must be a regular file");
        };
        let executable = NamedTempFile::new()?;
        copy_verified(inputs.open_blob(blob.id)?, *blob, executable.as_file())?;
        let empty = NamedTempFile::new()?;
        let profile = self.merge([empty.path()])?;
        let mut command = Command::new(&self.cov);
        command
            .arg("export")
            .arg("--format=text")
            .arg("--instr-profile")
            .arg(profile.path())
            .arg(executable.path());
        let json = checked_output(&mut command)?;
        ImageCoverage::parse(blob.id, &json, structural, resolve)
    }

    /// Compact one test's delivered raw-profile tree, verifying each blob
    /// against the successful native result manifest before invoking LLVM.
    ///
    /// # Errors
    /// Missing profiles, invalid tree entries, corrupt bytes and LLVM
    /// failures prevent publication of an indexed profile.
    pub fn collect(&self, receipt: &TestReceipt, delivered: &Path) -> Result<CollectedProfile> {
        let artifact = receipt
            .manifest()
            .outputs
            .get(PROFILE_OUTPUT)
            .context("missing declared test profile output")?;
        let (Artifact::Tree(tree) | Artifact::GeneratedTree(tree)) = artifact else {
            anyhow::bail!("test profile output must be a directory artifact");
        };
        tree.validate()?;
        let scratch = TempDir::new()?;
        let mut inputs = Vec::new();
        for (path, entry) in &tree.entries {
            let blob = match entry {
                TreeEntry::Directory(_) => continue,
                TreeEntry::File { blob, .. } => *blob,
                _ => anyhow::bail!("unexpected non-regular test profile entry"),
            };
            let relative = Path::new(std::ffi::OsStr::from_bytes(path.as_bytes()));
            ensure!(
                relative.extension().is_some_and(|ext| ext == "profraw"),
                "unexpected test profile file"
            );
            let input = scratch.path().join(inputs.len().to_string());
            copy_verified(
                File::open(delivered.join(relative))?,
                blob,
                File::create(&input)?,
            )?;
            inputs.push(input);
        }
        let indexed = self.merge(inputs.iter().map(PathBuf::as_path))?;
        let mut command = Command::new(&self.profdata);
        command
            .args(["merge", "--text", "--failure-mode=any", "-o", "-"])
            .arg(indexed.path());
        let text = String::from_utf8(checked_output(&mut command)?)?;
        Ok(CollectedProfile {
            indexed,
            text,
            test: receipt.test().clone(),
            subject: receipt.subject(),
            result: receipt.manifest().id()?,
        })
    }

    fn merge<'a>(&self, inputs: impl IntoIterator<Item = &'a Path>) -> Result<NamedTempFile> {
        let inputs = inputs.into_iter().collect::<Vec<_>>();
        ensure!(!inputs.is_empty(), "cannot merge an empty LLVM profile set");
        let output = NamedTempFile::new()?;
        let mut command = Command::new(&self.profdata);
        command
            .args(["merge", "--sparse", "--failure-mode=any", "-o"])
            .arg(output.path())
            .args(inputs);
        checked_output(&mut command)?;
        Ok(output)
    }
}

fn checked_output(command: &mut Command) -> Result<Vec<u8>> {
    let output = command
        .output()
        .with_context(|| format!("execute {}", command.get_program().display()))?;
    ensure!(
        output.status.success(),
        "{} failed: {}",
        command.get_program().display(),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

/// One compact profile serves both impact attribution and aggregate reports.
pub struct CollectedProfile {
    indexed: NamedTempFile,
    text: String,
    test: TestId,
    subject: ContentId,
    result: ResultId,
}

impl CollectedProfile {
    /// Without verified per-process image provenance, retain every plausible
    /// image association. Never infer a unique executable from a symbol name.
    ///
    /// # Errors
    /// Unsupported profile records or incomplete coverage prevent attribution.
    pub fn attribute(&self, index: &CoverageIndex<'_>) -> Result<AttributedCoverage> {
        index.attribute(&[Profile::parse(ProfileImage::Ambiguous, &self.text)?])
    }

    /// Attribute this verified profile to an exact source snapshot and its
    /// compiler/runtime dependency contract for subsequent shadow prediction.
    ///
    /// # Errors
    /// Invalid or incomplete coverage and mismatched dependencies fail.
    pub fn observe(
        &self,
        source: &SourceSnapshot<'_>,
        inputs: TestInputs,
        index: &CoverageIndex<'_>,
    ) -> Result<ImpactObservation> {
        ImpactObservation::from_result(
            self.test.clone(),
            self.subject,
            self.result,
            source,
            inputs,
            self.attribute(index)?,
        )
    }
}

/// Logarithmic fan-in of per-test indexed profiles.
///
/// Each occupied level contains exactly 2^level inputs. No raw profiles are retained here.
#[derive(Default)]
pub struct AggregateProfiles {
    levels: Vec<Option<NamedTempFile>>,
    subject: Option<ContentId>,
    results: BTreeMap<TestId, ResultId>,
}

impl AggregateProfiles {
    /// Merge a test's profile into the aggregate without reexecuting it.
    ///
    /// # Errors
    /// LLVM failures leave the aggregate unchanged.
    pub fn add(&mut self, tools: &CoverageTools, profile: CollectedProfile) -> Result<()> {
        ensure!(
            self.subject
                .is_none_or(|subject| subject == profile.subject),
            "cannot combine profiles from different test attempts"
        );
        ensure!(
            !self.results.contains_key(&profile.test),
            "duplicate test profile"
        );
        let vacant = self
            .levels
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.levels.len());
        let mut carry = profile.indexed;
        // Don't consume existing slots until every merge succeeds.
        for previous in self.levels.iter().take(vacant).flatten() {
            carry = tools.merge([carry.path(), previous.path()])?;
        }
        for previous in self.levels.iter_mut().take(vacant) {
            *previous = None;
        }
        if vacant == self.levels.len() {
            self.levels.push(Some(carry));
        } else {
            self.levels[vacant] = Some(carry);
        }
        self.subject = Some(profile.subject);
        self.results.insert(profile.test, profile.result);
        Ok(())
    }

    /// Atomically publish the aggregate after validating every input against
    /// the complete successful test baseline.
    ///
    /// # Errors
    /// Empty aggregates, LLVM failures or output publication failures are
    /// reported to the caller.
    pub fn finish(
        self,
        tools: &CoverageTools,
        baseline: &TestBaseline,
        output: &Path,
    ) -> Result<()> {
        baseline.validate_profiles(self.subject.context("empty aggregate")?, &self.results)?;
        let parent = output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let merged = tools.merge(self.levels.iter().flatten().map(NamedTempFile::path))?;
        let mut destination = NamedTempFile::new_in(parent)?;
        std::io::copy(&mut File::open(merged.path())?, destination.as_file_mut())?;
        destination
            .persist(output)
            .context("publish aggregate LLVM profile")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
