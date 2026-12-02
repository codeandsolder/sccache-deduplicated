//! LLVM function coverage, indexed once per immutable executable image.
//! Source coordinates belong to the admitted source snapshot, not to the
//! physical checkout that happened to compile a binary.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{ContentId, TreePath};

/// The single profile output role shared by the runner and the collector.
pub const PROFILE_OUTPUT: &str = "llvm-profiles";

/// Profile persistence must agree with the instrumentation of every image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileMode {
    Exit,
    Continuous,
}

impl ProfileMode {
    /// Flags to append to the actual effective Cargo compiler arguments.
    #[must_use = "instrumentation must be present in the compiled binaries"]
    pub const fn rustc_flags(self) -> &'static [&'static str] {
        match self {
            Self::Exit => &["-C", "instrument-coverage"],
            Self::Continuous => &[
                "-C",
                "instrument-coverage",
                "-C",
                "llvm-args=-runtime-counter-relocation",
            ],
        }
    }

    /// Declare a private profile directory as a native result artifact.
    ///
    /// Continuous mode requires a successfully probed toolchain/runtime.
    /// The caller must provide a directory whose parent is present in the
    /// immutable execution tree and whose path does not alias other outputs.
    ///
    /// # Errors
    /// Conflicting profile declarations and invalid execution specs fail.
    pub fn configure(
        self,
        mut spec: crate::ExecutionSpec,
        directory: crate::BuildPath,
    ) -> Result<crate::ExecutionSpec> {
        ensure!(
            spec.compiler_result.is_none(),
            "test profiling requires an exact action"
        );
        ensure!(
            !directory.as_bytes().contains(&b'%'),
            "LLVM profile directory contains a substitution marker"
        );
        let mut pattern = directory.as_bytes().to_vec();
        pattern.extend_from_slice(match self {
            Self::Exit => b"/%p-%m.profraw",
            Self::Continuous => b"/%p-%m%c.profraw",
        });
        ensure!(
            spec.command
                .environment
                .insert(b"LLVM_PROFILE_FILE".to_vec(), pattern)
                .is_none(),
            "conflicting LLVM_PROFILE_FILE in test action"
        );
        ensure!(
            spec.outputs
                .insert(
                    PROFILE_OUTPUT.into(),
                    crate::OutputSpec {
                        path: directory,
                        // Missing coverage must not change a successful test outcome.
                        // Attribution/aggregate publication separately require evidence.
                        required: false,
                        kind: crate::OutputKind::GeneratedTree,
                    }
                )
                .is_none(),
            "conflicting test profile output"
        );
        spec.validate()?;
        Ok(spec)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SourceRange {
    pub path: TreePath,
    pub first_line: u64,
    pub last_line: u64,
}

#[derive(Deserialize)]
struct Export {
    #[serde(rename = "type")]
    kind: String,
    version: String,
    data: Vec<ExportData>,
}

#[derive(Deserialize)]
struct ExportData {
    functions: Vec<Function>,
}

#[derive(Deserialize)]
struct Function {
    name: String,
    filenames: Vec<String>,
    regions: Vec<Vec<u64>>,
}

/// One coverage map associated with the content identity of its executable.
///
/// Retain external function names as well as workspace names, so missing
/// evidence is distinguishable from explicitly mapped external code.
#[derive(Debug)]
pub struct ImageCoverage {
    image: ContentId,
    functions: BTreeMap<String, BTreeSet<SourceRange>>,
    structural: BTreeSet<TreePath>,
}

impl ImageCoverage {
    /// Decode the LLVM export for an already verified executable image.
    /// The resolver returns None only for explicitly accounted-for external
    /// code (e.g. toolchain code); unrecognized paths must be errors.
    ///
    /// # Errors
    /// Invalid region coordinates, unknown source names and unsupported
    /// export versions cannot produce a coverage map.
    pub fn parse(
        image: ContentId,
        json: &[u8],
        structural: BTreeSet<TreePath>,
        mut resolve: impl FnMut(&str) -> Result<Option<TreePath>>,
    ) -> Result<Self> {
        let export: Export = serde_json::from_slice(json).context("decode LLVM coverage map")?;
        ensure!(
            export.kind == "llvm.coverage.json.export"
                && export.version.split('.').next() == Some("2"),
            "unsupported LLVM coverage export"
        );
        let mut functions = BTreeMap::<String, BTreeSet<SourceRange>>::new();
        let mut paths = BTreeMap::<String, Option<TreePath>>::new();
        for function in export.data.into_iter().flat_map(|data| data.functions) {
            ensure!(!function.name.is_empty(), "empty LLVM function name");
            let ranges = functions.entry(function.name).or_default();
            let files = function
                .filenames
                .into_iter()
                .map(|name| match paths.entry(name) {
                    std::collections::btree_map::Entry::Occupied(entry) => Ok(entry.get().clone()),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        let path = resolve(entry.key())?;
                        entry.insert(path.clone());
                        Ok(path)
                    }
                })
                .collect::<Result<Vec<_>>>()?;
            // Use the entire function extent per source file, including gaps
            // between regions. An edit in a previously unexecuted branch can
            // change an executed function's behavior.
            let mut extents = BTreeMap::<usize, (u64, u64)>::new();
            for region in function.regions {
                let [first, _, last, _, _, file, ..] = region.as_slice() else {
                    anyhow::bail!("truncated LLVM coverage region");
                };
                ensure!(*first > 0 && first <= last, "invalid LLVM source range");
                let file = usize::try_from(*file)?;
                ensure!(file < files.len(), "LLVM coverage file ID out of range");
                extents
                    .entry(file)
                    .and_modify(|extent| {
                        extent.0 = extent.0.min(*first);
                        extent.1 = extent.1.max(*last);
                    })
                    .or_insert((*first, *last));
            }
            for (file, (first_line, last_line)) in extents {
                if let Some(path) = &files[file] {
                    ranges.insert(SourceRange {
                        path: path.clone(),
                        first_line,
                        last_line,
                    });
                }
            }
        }
        ensure!(!functions.is_empty(), "empty LLVM coverage map");
        Ok(Self {
            image,
            functions,
            structural,
        })
    }
}

/// Profile association must come from verified runtime evidence, never from
/// shared function names or a guessed filename.
#[derive(Debug, Clone, Copy)]
pub enum ProfileImage {
    Exact(ContentId),
    Ambiguous,
}

/// Executed symbols from an LLVM instrumentation text profile.
#[derive(Debug)]
pub struct Profile<'a> {
    pub image: ProfileImage,
    functions: BTreeSet<&'a str>,
}

impl<'a> Profile<'a> {
    /// Parse the instrumentation-only text emitted by llvm-profdata.
    ///
    /// # Errors
    /// Truncated records, unsupported sections and empty execution evidence
    /// are rejected instead of returning a partial profile.
    pub fn parse(image: ProfileImage, text: &'a str) -> Result<Self> {
        let mut tokens = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .peekable();
        while tokens.peek().is_some_and(|line| line.starts_with(':')) {
            tokens.next();
        }
        let mut functions = BTreeSet::new();
        while let Some(name) = tokens.next() {
            ensure!(
                !name.starts_with(['$', ':']),
                "unsupported LLVM profile section"
            );
            let mut number = || -> Result<u64> {
                tokens
                    .next()
                    .context("truncated LLVM profile record")?
                    .parse()
                    .with_context(|| format!("invalid LLVM profile record {name}"))
            };
            let _hash = number()?;
            let count = number()?;
            ensure!(count > 0, "LLVM function has no counters");
            let mut hit = false;
            for _ in 0..count {
                hit |= number()? != 0;
            }
            if hit {
                functions.insert(name);
            }
        }
        ensure!(
            !functions.is_empty(),
            "profile contains no executed functions"
        );
        Ok(Self { image, functions })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedCoverage {
    pub ranges: BTreeSet<SourceRange>,
    /// Whole-file dependencies such as crate roots, generated inputs or
    /// runtime fixtures for which line-level evidence is insufficient.
    pub structural: BTreeSet<TreePath>,
}

/// Index executable maps once, including all eligible child executables.
///
/// The caller must establish the image set covers the execution's runtime
/// closure; uninstrumented executable dependencies are tracked separately.
pub struct CoverageIndex<'a> {
    images: BTreeMap<ContentId, &'a ImageCoverage>,
    names: BTreeMap<&'a str, Vec<&'a BTreeSet<SourceRange>>>,
    structural: BTreeSet<TreePath>,
}

impl<'a> CoverageIndex<'a> {
    /// Build a reusable index for an admitted executable closure.
    ///
    /// # Errors
    /// Missing or repeated image maps are rejected.
    pub fn new(images: impl IntoIterator<Item = &'a ImageCoverage>) -> Result<Self> {
        let mut index = Self {
            images: BTreeMap::new(),
            names: BTreeMap::new(),
            structural: BTreeSet::new(),
        };
        for image in images {
            ensure!(
                index.images.insert(image.image, image).is_none(),
                "duplicate coverage image"
            );
            index.structural.extend(image.structural.iter().cloned());
            for (name, ranges) in &image.functions {
                index.names.entry(name).or_default().push(ranges);
            }
        }
        ensure!(!index.images.is_empty(), "no admitted coverage images");
        Ok(index)
    }

    /// All mapped function extents, including unexecuted functions.
    #[must_use = "the extents identify structural edits outside mapped functions"]
    pub fn mapped_ranges(&self) -> BTreeSet<SourceRange> {
        self.images
            .values()
            .flat_map(|image| image.functions.values())
            .flatten()
            .cloned()
            .collect()
    }

    /// Join profile evidence from the harness and descendants. Ambiguous
    /// associations union all matching ranges and retain every eligible
    /// executable's structural dependencies.
    ///
    /// # Errors
    /// Absent profiles, unknown images or unmatched executed symbols make
    /// attribution incomplete; do not use that evidence to exclude tests.
    pub fn attribute(&self, profiles: &[Profile<'_>]) -> Result<AttributedCoverage> {
        ensure!(!profiles.is_empty(), "missing test profile evidence");
        let mut result = AttributedCoverage::default();
        for profile in profiles {
            match profile.image {
                ProfileImage::Exact(id) => {
                    let image = self.images.get(&id).context("profile image not admitted")?;
                    result.structural.extend(image.structural.iter().cloned());
                    for name in &profile.functions {
                        let ranges = image.functions.get(*name).with_context(|| {
                            format!("executed symbol {name} missing from its image")
                        })?;
                        result.ranges.extend(ranges.iter().cloned());
                    }
                }
                ProfileImage::Ambiguous => {
                    result.structural.extend(self.structural.iter().cloned());
                    for name in &profile.functions {
                        let matches = self.names.get(*name).with_context(|| {
                            format!("executed symbol {name} missing from admitted images")
                        })?;
                        for ranges in matches {
                            result.ranges.extend(ranges.iter().cloned());
                        }
                    }
                }
            }
        }
        ensure!(
            !result.ranges.is_empty() || !result.structural.is_empty(),
            "no project coverage evidence"
        );
        Ok(result)
    }
}

#[cfg(test)]
mod tests;
