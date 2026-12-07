//! Coverage-based shadow selection. Unlike exact action reuse, a prediction
//! is not a successful execution receipt and cannot satisfy an execution gate.

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    ops::RangeInclusive,
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use super::{
    TestBaseline, TestId, TestInventory, TestReceipt, TestReuse,
    coverage::{AttributedCoverage, SourceRange},
};
use crate::{ContentId, ResultId, TreeEntry, TreeId, TreeManifest, TreePath};

mod archive;
pub use archive::BaselineArchive;
#[cfg(feature = "store")]
pub use archive::{BaselineHandle, StoredBaseline};
mod delta;
pub mod projection;
use delta::Change;
pub use delta::{BlobChange, LineEdit, SourceDelta, VerifiedLines};

/// Validate and identify the source tree once, not once per test.
pub struct SourceSnapshot<'a> {
    tree: &'a TreeManifest,
    id: TreeId,
}

impl<'a> SourceSnapshot<'a> {
    /// Admit a complete immutable source manifest.
    ///
    /// # Errors
    /// Malformed tree topology or metadata is rejected.
    pub fn new(tree: &'a TreeManifest) -> Result<Self> {
        Ok(Self {
            tree,
            id: tree.id()?,
        })
    }

    #[must_use = "this identity binds coverage to the exact source snapshot"]
    pub const fn id(&self) -> TreeId {
        self.id
    }
}

/// A compiler/runtime dependency's treatment by the shadow selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputKind {
    /// A declared directory entry, without recursive enumeration.
    DirectoryPresence,
    /// A source with known function coverage. Non-function edits still
    /// invalidate the entire file.
    Code,
    /// Build inputs, runtime files, structural dependencies and directories.
    /// A directory includes every descendant, including newly added paths.
    Whole,
}

/// Complete logical dependencies for an admitted test.
///
/// The producer accounts for all observable inputs, including the transitive
/// compile graph and runtime reads. Anything not expressible as a source
/// path (compiler flags, toolchain, external inputs, execution environment)
/// belongs in context. Missing evidence is represented by absence, never an
/// empty dependency set purporting to be complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestInputs {
    source: TreeId,
    contract: ContentId,
    paths: Arc<BTreeMap<TreePath, InputKind>>,
}

impl TestInputs {
    /// Admit logical paths against the exact source snapshot.
    ///
    /// # Errors
    /// Missing paths, empty input sets, or non-regular line-sensitive sources
    /// cannot produce dependency evidence.
    pub fn new(
        snapshot: &SourceSnapshot<'_>,
        context: ContentId,
        paths: BTreeMap<TreePath, InputKind>,
    ) -> Result<Self> {
        ensure!(!paths.is_empty(), "empty test dependency evidence");
        for (path, kind) in &paths {
            path.validate()?;
            let entry = snapshot
                .tree
                .entries
                .get(path)
                .context("dependency not in source snapshot")?;
            ensure!(
                match kind {
                    InputKind::Code => matches!(entry, TreeEntry::File { .. }),
                    InputKind::DirectoryPresence => matches!(entry, TreeEntry::Directory(_)),
                    InputKind::Whole => true,
                },
                "dependency role does not match source entry"
            );
        }
        Ok(Self {
            source: snapshot.id,
            contract: ContentId(crate::identity::typed_digest(
                b"sccache-test-dependency-contract-v1\0",
                &(context, &paths),
            )?),
            paths: Arc::new(paths),
        })
    }

    fn same_contract(&self, other: &Self) -> bool {
        self.contract == other.contract
    }

    fn kind(&self, path: &TreePath) -> Option<InputKind> {
        let direct = self.paths.get(path).copied();
        if direct == Some(InputKind::Whole)
            || ancestors(path).any(|parent| self.paths.get(parent) == Some(&InputKind::Whole))
        {
            return Some(InputKind::Whole);
        }
        if direct.is_some() {
            return direct;
        }
        // Directory metadata/topology is observable by every dependency
        // below it, even when only the individual files were recorded.
        let prefix = child_prefix(path);
        if self
            .paths
            .range::<[u8], _>((
                std::ops::Bound::Included(prefix.as_slice()),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .is_some_and(|(candidate, _)| candidate.as_bytes().starts_with(&prefix))
        {
            return Some(InputKind::Whole);
        }
        direct
    }
}

fn ancestors(path: &TreePath) -> impl Iterator<Item = &[u8]> {
    fn parent(path: &[u8]) -> Option<&[u8]> {
        path.iter()
            .rposition(|byte| *byte == b'/')
            .map(|end| &path[..end])
    }
    std::iter::successors(parent(path.as_bytes()), |path| parent(path))
}

fn child_prefix(path: &TreePath) -> Vec<u8> {
    let mut prefix = path.as_bytes().to_vec();
    prefix.push(b'/');
    prefix
}

/// A successful test's coverage evidence tied to a native receipt and source
/// snapshot, rather than a mutable coverage database row.
#[derive(Debug)]
pub struct ImpactObservation {
    test: TestId,
    subject: ContentId,
    result: ResultId,
    source: TreeId,
    inputs: TestInputs,
    coverage: AttributedCoverage,
}

impl ImpactObservation {
    /// Bind an observed profile to its execution and complete dependencies.
    ///
    /// # Errors
    /// Coverage outside the admitted logical dependency closure is rejected.
    pub fn new(
        receipt: &TestReceipt,
        source: &SourceSnapshot<'_>,
        inputs: TestInputs,
        coverage: AttributedCoverage,
    ) -> Result<Self> {
        Self::from_result(
            receipt.test().clone(),
            receipt.subject(),
            receipt.manifest().id()?,
            source,
            inputs,
            coverage,
        )
    }

    /// Bind coverage already extracted from a verified result artifact.
    ///
    /// # Errors
    /// Invalid or undeclared source coordinates cannot be admitted.
    pub fn from_result(
        test: TestId,
        subject: ContentId,
        result: ResultId,
        source: &SourceSnapshot<'_>,
        inputs: TestInputs,
        coverage: AttributedCoverage,
    ) -> Result<Self> {
        ensure!(
            inputs.source == source.id,
            "dependency evidence belongs to a different source snapshot"
        );
        ensure!(
            !coverage.ranges.is_empty() || !coverage.structural.is_empty(),
            "empty test coverage"
        );
        for range in &coverage.ranges {
            validate_range(range, source)?;
            ensure!(
                inputs.kind(&range.path).is_some(),
                "coverage path missing from dependency closure"
            );
        }
        for path in &coverage.structural {
            ensure!(
                source.tree.entries.contains_key(path),
                "structural path missing from source snapshot"
            );
            ensure!(
                inputs.kind(path).is_some(),
                "structural path missing from dependency closure"
            );
        }
        Ok(Self {
            test,
            subject,
            result,
            source: source.id,
            inputs,
            coverage,
        })
    }
}

fn validate_range(range: &SourceRange, source: &SourceSnapshot<'_>) -> Result<()> {
    ensure!(
        range.first_line > 0 && range.first_line <= range.last_line,
        "invalid source extent"
    );
    ensure!(
        matches!(
            source.tree.entries.get(&range.path),
            Some(TreeEntry::File { .. })
        ),
        "coverage does not refer to a regular source file"
    );
    Ok(())
}

/// A successful authoritative run and its optional per-test observations.
///
/// Unobserved tests remain in the execution baseline and are selected on the
/// next prediction. An incomplete profile does not erase the successful test.
pub struct ShadowBaseline {
    execution: TestBaseline,
    source: TreeId,
    observations: BTreeMap<TestId, ImpactObservation>,
    mapped: BTreeMap<TreePath, Vec<RangeInclusive<u64>>>,
}

impl ShadowBaseline {
    /// Admit observations against a complete successful execution baseline.
    ///
    /// Mapped extents include unexecuted functions, enabling structural-edit
    /// detection even when no test reached the modified function.
    ///
    /// # Errors
    /// Cross-attempt or mismatched profiles and invalid source extents fail.
    pub fn new(
        execution: TestBaseline,
        source: &SourceSnapshot<'_>,
        mapped: impl IntoIterator<Item = SourceRange>,
        observations: impl IntoIterator<Item = ImpactObservation>,
    ) -> Result<Self> {
        let source_id = source.id;
        ensure!(
            execution.source == source_id,
            "execution baseline belongs to a different source snapshot"
        );
        let mut indexed = BTreeMap::<TreePath, Vec<RangeInclusive<u64>>>::new();
        for range in mapped {
            validate_range(&range, source)?;
            indexed
                .entry(range.path)
                .or_default()
                .push(range.first_line..=range.last_line);
        }
        // Keep function boundaries. Merging adjacent/overlapping ranges
        // could turn a structural edit across functions into a body edit.
        for extents in indexed.values_mut() {
            extents.sort_unstable_by_key(|range| (*range.start(), *range.end()));
            extents.dedup();
            let mut last = 0;
            for extent in extents {
                last = last.max(*extent.end());
                *extent = *extent.start()..=last;
            }
        }
        let mut admitted = BTreeMap::new();
        for observation in observations {
            let receipt = execution
                .receipts
                .get(&observation.test)
                .context("coverage for unknown test")?;
            ensure!(
                observation.source == source_id
                    && observation.subject == execution.subject
                    && receipt.subject == execution.subject
                    && receipt.manifest.id()? == observation.result,
                "coverage observation does not match the baseline receipt"
            );
            ensure!(
                observation.coverage.ranges.iter().all(|range| {
                    indexed.get(&range.path).is_some_and(|extents| {
                        contains_extent(extents, &(range.first_line..=range.last_line))
                    })
                }),
                "observed coverage is absent from the source coverage map"
            );
            match admitted.entry(observation.test.clone()) {
                Entry::Vacant(slot) => {
                    slot.insert(observation);
                }
                Entry::Occupied(_) => anyhow::bail!("duplicate test coverage observation"),
            }
        }
        Ok(Self {
            execution,
            source: source_id,
            observations: admitted,
            mapped: indexed,
        })
    }

    #[must_use = "this baseline contains the complete verified execution receipts"]
    pub const fn execution(&self) -> &TestBaseline {
        &self.execution
    }

    /// Whether this baseline has function extents for the given source.
    #[must_use = "only mapped files benefit from line-level diff refinement"]
    pub fn maps_source(&self, path: &TreePath) -> bool {
        self.mapped.contains_key(path)
    }

    fn body_edit(&self, path: &TreePath, change: &Change) -> bool {
        let Change::Lines(lines) = change else {
            return false;
        };
        self.mapped
            .get(path)
            .is_some_and(|extents| lines.iter().all(|line| contains_body_extent(extents, line)))
    }

    /// Produce advisory predictions for the current admitted inventory.
    ///
    /// Current dependencies are keyed by test identity and must describe the
    /// same source snapshot. Missing/changed closures, unknown changed paths,
    /// and changed execution scope force selection. No decision here grants
    /// permission to skip an actual test action.
    #[must_use = "compare these predictions with authoritative execution outcomes"]
    pub fn predict(
        &self,
        inventory: &TestInventory,
        current: &CurrentInputs,
        delta: &SourceDelta,
    ) -> ShadowPlan {
        let global = self.global_reason(inventory, current, delta);
        let structural = delta
            .changes
            .iter()
            .filter_map(|(path, change)| (!self.body_edit(path, change)).then_some(path))
            .collect::<BTreeSet<_>>();
        let decisions = inventory
            .cases
            .values()
            .map(|case| {
                let decision = global.map_or_else(
                    || self.predict_case(case, current, delta, &structural),
                    ShadowDecision::Selected,
                );
                (case.id.clone(), decision)
            })
            .collect();
        ShadowPlan {
            subject: inventory.subject,
            decisions,
        }
    }

    fn global_reason(
        &self,
        inventory: &TestInventory,
        current: &CurrentInputs,
        delta: &SourceDelta,
    ) -> Option<ImpactReason> {
        if inventory.scope != self.execution.scope {
            return Some(ImpactReason::ScopeChanged);
        }
        if delta.before != self.source
            || delta.after != current.source
            || current.subject != inventory.subject
        {
            return Some(ImpactReason::InvalidDelta);
        }
        if delta.root_changed {
            return Some(ImpactReason::UnclassifiedChange);
        }
        if delta.changes.is_empty() {
            return None;
        }
        // Changes not accounted for by any admitted logical dependency
        // cannot be called irrelevant. Scope policy can explicitly classify
        // global inputs by changing its fingerprint.
        let mut known = BTreeMap::new();
        let mut seen_contracts = BTreeSet::new();
        for inputs in self
            .observations
            .values()
            .map(|observation| &observation.inputs)
            .chain(current.tests.values())
        {
            if !seen_contracts.insert(inputs.contract) {
                continue;
            }
            for (path, kind) in inputs.paths.iter() {
                let entry = known.entry(path.as_bytes()).or_insert(*kind);
                if *kind == InputKind::Whole {
                    *entry = InputKind::Whole;
                }
            }
        }
        for path in delta.changes.keys() {
            if known.contains_key(path.as_bytes())
                || ancestors(path).any(|parent| known.get(parent) == Some(&InputKind::Whole))
            {
                continue;
            }
            let prefix = child_prefix(path);
            if known
                .range(prefix.as_slice()..)
                .next()
                .is_some_and(|(child, _)| child.starts_with(&prefix))
            {
                continue;
            }
            return Some(ImpactReason::UnclassifiedChange);
        }
        None
    }

    fn predict_case(
        &self,
        case: &super::TestCase,
        current: &CurrentInputs,
        delta: &SourceDelta,
        structural: &BTreeSet<&TreePath>,
    ) -> ShadowDecision {
        let reason = if case.reuse == TestReuse::AlwaysRun {
            Some(ImpactReason::NonHermetic)
        } else if !self.execution.receipts.contains_key(&case.id) {
            Some(ImpactReason::NewTest)
        } else if let (Some(prior), Some(now)) =
            (self.observations.get(&case.id), current.tests.get(&case.id))
        {
            if prior.inputs.same_contract(now) {
                changed_dependency(prior, delta, structural)
            } else {
                Some(ImpactReason::DependencyChanged)
            }
        } else {
            Some(ImpactReason::MissingEvidence)
        };
        reason.map_or(ShadowDecision::NoObservedImpact, ShadowDecision::Selected)
    }
}

fn contains_extent(extents: &[RangeInclusive<u64>], change: &RangeInclusive<u64>) -> bool {
    let index = extents.partition_point(|range| range.start() <= change.start());
    index
        .checked_sub(1)
        .is_some_and(|index| extents[index].end() >= change.end())
}

// Signature and function-boundary changes can affect code that was not
// executed in this test (trait resolution, macros, and newly added calls).
// Even for shadow reporting only strictly interior edits are body candidates.
fn contains_body_extent(extents: &[RangeInclusive<u64>], change: &RangeInclusive<u64>) -> bool {
    let index = extents.partition_point(|range| range.start() < change.start());
    index
        .checked_sub(1)
        .is_some_and(|index| extents[index].end() > change.end())
}

fn changed_dependency(
    observation: &ImpactObservation,
    delta: &SourceDelta,
    structural: &BTreeSet<&TreePath>,
) -> Option<ImpactReason> {
    for path in delta.changes.keys() {
        let Some(kind) = observation.inputs.kind(path) else {
            continue;
        };
        if kind != InputKind::Code
            || observation.coverage.structural.contains(path)
            || structural.contains(path)
        {
            return Some(ImpactReason::WholeInputChanged);
        }
    }
    for covered in &observation.coverage.ranges {
        if let Some(Change::Lines(changes)) = delta.changes.get(&covered.path)
            && changes.iter().any(|change| {
                *change.start() <= covered.last_line && *change.end() >= covered.first_line
            })
        {
            return Some(ImpactReason::CoveredCodeChanged);
        }
    }
    None
}

/// Current compiler/runtime dependency evidence for one admitted inventory.
pub struct CurrentInputs {
    subject: ContentId,
    source: TreeId,
    tests: BTreeMap<TestId, TestInputs>,
}

impl CurrentInputs {
    /// Attach the complete known dependency sets to the current snapshot.
    ///
    /// # Errors
    /// Unknown test IDs or invalid logical dependencies are rejected.
    pub fn new(
        inventory: &TestInventory,
        source: &SourceSnapshot<'_>,
        tests: BTreeMap<TestId, TestInputs>,
    ) -> Result<Self> {
        ensure!(
            inventory.source == source.id,
            "test inventory belongs to a different source snapshot"
        );
        for (id, inputs) in &tests {
            ensure!(
                inventory.cases.contains_key(id),
                "dependency evidence for unknown test"
            );
            ensure!(
                inputs.source == source.id,
                "current dependency evidence belongs to a different source snapshot"
            );
        }
        Ok(Self {
            subject: inventory.subject,
            source: source.id,
            tests,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ImpactReason {
    MissingBaseline,
    ScopeChanged,
    InvalidDelta,
    UnclassifiedChange,
    NonHermetic,
    NewTest,
    DependencyChanged,
    MissingEvidence,
    WholeInputChanged,
    CoveredCodeChanged,
}

/// Advisory only; this deliberately cannot be converted into `ActionMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ShadowDecision {
    Selected(ImpactReason),
    NoObservedImpact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum TestOutcome {
    Passed,
    Failed,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct ShadowComparison {
    pub executed: usize,
    pub selected: usize,
    pub failed: usize,
    pub missed_failures: BTreeSet<TestId>,
    pub missing_outcomes: usize,
}

pub struct ShadowPlan {
    subject: ContentId,
    decisions: BTreeMap<TestId, ShadowDecision>,
}

impl ShadowPlan {
    /// A first run has no prior evidence and must select every test.
    #[must_use = "the plan describes the entire admitted test inventory"]
    pub fn initial(inventory: &TestInventory) -> Self {
        Self {
            subject: inventory.subject,
            decisions: inventory
                .cases
                .keys()
                .map(|id| {
                    (
                        id.clone(),
                        ShadowDecision::Selected(ImpactReason::MissingBaseline),
                    )
                })
                .collect(),
        }
    }

    #[must_use = "the decisions describe the predicted affected test set"]
    pub const fn decisions(&self) -> &BTreeMap<TestId, ShadowDecision> {
        &self.decisions
    }

    /// Compare with terminal outcomes of the same authoritative attempt.
    ///
    /// Missing outcomes (e.g. fail-fast or cancellation) are counted rather
    /// than silently treated as successful omitted tests.
    ///
    /// # Errors
    /// Unexpected tests and results from a different attempt are rejected.
    pub fn compare(
        &self,
        subject: ContentId,
        outcomes: &BTreeMap<TestId, TestOutcome>,
    ) -> Result<ShadowComparison> {
        ensure!(subject == self.subject, "shadow outcome attempt mismatch");
        let mut comparison = ShadowComparison {
            executed: outcomes.len(),
            missing_outcomes: self
                .decisions
                .len()
                .checked_sub(outcomes.len())
                .context("too many test outcomes")?,
            ..ShadowComparison::default()
        };
        for (id, outcome) in outcomes {
            let decision = self.decisions.get(id).context("outcome for unknown test")?;
            let selected = matches!(decision, ShadowDecision::Selected(_));
            comparison.selected += usize::from(selected);
            if *outcome == TestOutcome::Failed {
                comparison.failed += 1;
                if !selected {
                    comparison.missed_failures.insert(id.clone());
                }
            }
        }
        Ok(comparison)
    }
}

#[cfg(test)]
mod tests;
