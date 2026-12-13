use super::*;
use crate::{
    BlobRef, TreeMetadata,
    test_runtime::{
        TestAttempt, TestDecision, TestRunReason,
        tests::{case, receipt, scope, test_id},
    },
};

pub(super) const CODE: &[u8] = b"fn a() {\n    a();\n}\n\nfn b() {\n    b();\n}\n";
pub(super) const CHANGED: &[u8] = b"fn a() {\n    changed();\n}\n\nfn b() {\n    b();\n}\n";

pub(super) fn path(name: &str) -> Result<TreePath> {
    TreePath::new(name.as_bytes().to_vec())
}

fn blob(data: &[u8]) -> Result<BlobRef> {
    Ok(BlobRef {
        id: ContentId::of(data),
        size: u64::try_from(data.len())?,
    })
}

fn file(data: &[u8]) -> Result<TreeEntry> {
    Ok(TreeEntry::File {
        blob: blob(data)?,
        metadata: TreeMetadata::compiler_file(0o644),
    })
}

pub(super) fn tree(code: &[u8]) -> Result<TreeManifest> {
    Ok(TreeManifest {
        root: TreeMetadata::COMPILER_DIRECTORY,
        entries: BTreeMap::from([
            (path("src.rs")?, file(code)?),
            (
                path("assets")?,
                TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
            ),
            (path("assets/data")?, file(b"fixture")?),
        ]),
    })
}

pub(super) fn extent(first_line: u64, last_line: u64) -> Result<SourceRange> {
    Ok(SourceRange {
        path: path("src.rs")?,
        first_line,
        last_line,
    })
}

pub(super) fn inputs(
    snapshot: &SourceSnapshot<'_>,
    reads_assets: bool,
    context: &[u8],
) -> Result<TestInputs> {
    let mut paths = BTreeMap::from([(path("src.rs")?, InputKind::Code)]);
    if reads_assets {
        paths.insert(path("assets")?, InputKind::Whole);
    }
    TestInputs::new(snapshot, ContentId::of(context), paths)
}

pub(super) fn observation(
    receipt: &TestReceipt,
    source: &SourceSnapshot<'_>,
    range: SourceRange,
    reads_assets: bool,
) -> Result<ImpactObservation> {
    ImpactObservation::new(
        receipt,
        source,
        inputs(source, reads_assets, b"stable compiler/runtime")?,
        AttributedCoverage {
            ranges: BTreeSet::from([range]),
            structural: BTreeSet::new(),
        },
    )
}

pub(super) fn inventory(
    source: &SourceSnapshot<'_>,
    attempt: &[u8],
    policy: &[u8],
    names: &[&str],
) -> Result<TestInventory> {
    TestInventory::new(
        &scope(policy),
        TestAttempt {
            run: ContentId::of(attempt),
            source: source.id(),
        },
        names
            .iter()
            .map(|name| case(name, &source.id().0, TestReuse::Exact))
            .collect::<Result<Vec<_>>>()?,
    )
}

pub(super) fn baseline(source: &SourceSnapshot<'_>, observe_b: bool) -> Result<ShadowBaseline> {
    let original = inventory(source, b"old attempt", b"provider", &["a", "b"])?;
    let a = receipt(&original, "a")?;
    let b = receipt(&original, "b")?;
    let mut observations = vec![observation(&a, source, extent(1, 3)?, true)?];
    if observe_b {
        observations.push(observation(&b, source, extent(5, 7)?, false)?);
    }
    let execution = original.merge([original.shard([a, b])?])?;
    ShadowBaseline::new(
        execution,
        source,
        [extent(1, 3)?, extent(5, 7)?],
        observations,
    )
}

pub(super) fn current(
    inventory: &TestInventory,
    source: &SourceSnapshot<'_>,
) -> Result<CurrentInputs> {
    let tests = BTreeMap::from([
        (
            test_id("a"),
            inputs(source, true, b"stable compiler/runtime")?,
        ),
        (
            test_id("b"),
            inputs(source, false, b"stable compiler/runtime")?,
        ),
    ]);
    CurrentInputs::new(inventory, source, tests)
}

pub(super) fn line_delta(
    before: &SourceSnapshot<'_>,
    after: &SourceSnapshot<'_>,
    old: &[u8],
    new: &[u8],
    edits: &[LineEdit],
) -> Result<SourceDelta> {
    SourceDelta::between(before, after, |candidates| {
        let path = path("src.rs")?;
        let change = candidates.get(&path).context("missing changed source")?;
        Ok(BTreeMap::from([(
            path,
            VerifiedLines::new(change.before, change.after, old, new, edits)?,
        )]))
    })
}

pub(super) fn replace_line(index: usize) -> LineEdit {
    LineEdit {
        old_start: index,
        old_len: 1,
        new_start: index,
        new_len: 1,
    }
}

#[test]
fn selects_covered_function_but_never_turns_a_prediction_into_a_cache_hit() -> Result<()> {
    let before = tree(CODE)?;
    let before = SourceSnapshot::new(&before)?;
    let after = tree(CHANGED)?;
    let after = SourceSnapshot::new(&after)?;
    let baseline = baseline(&before, true)?;
    let inventory = inventory(&after, b"current", b"provider", &["a", "b"])?;
    let delta = line_delta(&before, &after, CODE, CHANGED, &[replace_line(1)])?;
    let plan = baseline.predict(&inventory, &current(&inventory, &after)?, &delta);
    assert_eq!(
        plan.decisions().get(&test_id("a")),
        Some(&ShadowDecision::Selected(ImpactReason::CoveredCodeChanged))
    );
    assert_eq!(
        plan.decisions().get(&test_id("b")),
        Some(&ShadowDecision::NoObservedImpact)
    );
    assert!(
        inventory
            .plan(Some(&baseline.execution), false)
            .values()
            .all(|decision| { *decision == TestDecision::Run(TestRunReason::ActionChanged) })
    );

    let outcomes = BTreeMap::from([
        (test_id("a"), TestOutcome::Passed),
        (test_id("b"), TestOutcome::Failed),
    ]);
    let result = plan.compare(inventory.subject(), &outcomes)?;
    assert_eq!(
        result,
        ShadowComparison {
            executed: 2,
            selected: 1,
            failed: 1,
            missed_failures: BTreeSet::from([test_id("b")]),
            missing_outcomes: 0,
        }
    );
    let partial = plan.compare(
        inventory.subject(),
        &BTreeMap::from([(test_id("a"), TestOutcome::Passed)]),
    )?;
    assert_eq!(partial.missing_outcomes, 1);
    assert!(
        plan.compare(ContentId::of(b"wrong attempt"), &outcomes)
            .is_err()
    );
    assert!(
        plan.compare(
            inventory.subject(),
            &BTreeMap::from([(test_id("unknown"), TestOutcome::Passed)])
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn body_edits_require_coverage_of_both_neighboring_lines() {
    // Includes nested/overlapping ranges using the index's prefix maximum end.
    let extents = [1..=4, 3..=4, 6..=10];
    for (change, contained, interior) in [
        (1..=1, true, false),
        (2..=3, true, true),
        (3..=4, true, false),
        (4..=6, false, false),
        (6..=9, true, false),
        (7..=9, true, true),
        (0..=0, false, false),
        (u64::MAX..=u64::MAX, false, false),
    ] {
        assert_eq!(
            super::contains_extent(&extents, &change),
            contained,
            "{change:?}"
        );
        assert_eq!(
            super::contains_body_extent(&extents, &change),
            interior,
            "{change:?}"
        );
    }
}

#[test]
fn signature_and_between_function_insertions_are_structural() -> Result<()> {
    let old = tree(CODE)?;
    let old = SourceSnapshot::new(&old)?;
    let baseline = baseline(&old, true)?;
    for (new, edit) in [
        (
            b"fn a() -> u32 {\n    a();\n}\n\nfn b() {\n    b();\n}\n".as_slice(),
            replace_line(0),
        ),
        (
            b"fn a() {\n    a();\n}\nconst X: u32 = 1;\n\nfn b() {\n    b();\n}\n".as_slice(),
            LineEdit {
                old_start: 3,
                old_len: 0,
                new_start: 3,
                new_len: 1,
            },
        ),
    ] {
        let new_tree = tree(new)?;
        let new_snapshot = SourceSnapshot::new(&new_tree)?;
        let inventory = inventory(&new_snapshot, b"current", b"provider", &["a", "b"])?;
        let delta = line_delta(&old, &new_snapshot, CODE, new, &[edit])?;
        let plan = baseline.predict(&inventory, &current(&inventory, &new_snapshot)?, &delta);
        assert!(
            plan.decisions()
                .values()
                .all(|decision| *decision
                    == ShadowDecision::Selected(ImpactReason::WholeInputChanged))
        );
    }
    Ok(())
}

#[test]
fn whole_directory_and_unknown_workflow_changes() -> Result<()> {
    let old = tree(CODE)?;
    let old = SourceSnapshot::new(&old)?;
    let baseline = baseline(&old, true)?;
    let mut new_tree = tree(CODE)?;
    new_tree
        .entries
        .insert(path("assets/new")?, file(b"additional fixture")?);
    let new = SourceSnapshot::new(&new_tree)?;
    let next = inventory(&new, b"current", b"provider", &["a", "b"])?;
    let delta = SourceDelta::between(&old, &new, |_| Ok(BTreeMap::new()))?;
    let plan = baseline.predict(&next, &current(&next, &new)?, &delta);
    assert_eq!(
        plan.decisions().get(&test_id("a")),
        Some(&ShadowDecision::Selected(ImpactReason::WholeInputChanged))
    );
    assert_eq!(
        plan.decisions().get(&test_id("b")),
        Some(&ShadowDecision::NoObservedImpact)
    );

    new_tree
        .entries
        .insert(path("workflow.yml")?, file(b"new global CI config")?);
    let new = SourceSnapshot::new(&new_tree)?;
    let next = inventory(&new, b"another", b"provider", &["a", "b"])?;
    let delta = SourceDelta::between(&old, &new, |_| Ok(BTreeMap::new()))?;
    let plan = baseline.predict(&next, &current(&next, &new)?, &delta);
    assert!(plan.decisions().values().all(|decision| *decision == ShadowDecision::Selected(ImpactReason::UnclassifiedChange)));
    Ok(())
}

#[test]
fn scope_new_tests_missing_evidence_and_dependency_context_are_distinct() -> Result<()> {
    let source_tree = tree(CODE)?;
    let source = SourceSnapshot::new(&source_tree)?;
    let baseline = baseline(&source, false)?;
    let delta = SourceDelta::between(&source, &source, |_| Ok(BTreeMap::new()))?;
    let next = inventory(&source, b"current", b"provider", &["a", "b", "new"])?;
    let inputs = CurrentInputs::new(
        &next,
        &source,
        BTreeMap::from([(
            test_id("a"),
            inputs(&source, true, b"changed external dependency")?,
        )]),
    )?;
    let plan = baseline.predict(&next, &inputs, &delta);
    for (name, reason) in [
        ("a", ImpactReason::DependencyChanged),
        ("b", ImpactReason::MissingEvidence),
        ("new", ImpactReason::NewTest),
    ] {
        assert_eq!(
            plan.decisions().get(&test_id(name)),
            Some(&ShadowDecision::Selected(reason))
        );
    }
    let changed = inventory(&source, b"another", b"new provider pin", &["a", "b"])?;
    let plan = baseline.predict(&changed, &current(&changed, &source)?, &delta);
    assert!(
        plan.decisions()
            .values()
            .all(|decision| *decision == ShadowDecision::Selected(ImpactReason::ScopeChanged))
    );
    let wrong_attempt = inventory(
        &source,
        b"different attempt",
        b"provider",
        &["a", "b", "new"],
    )?;
    assert!(
        baseline
            .predict(&wrong_attempt, &inputs, &delta)
            .decisions()
            .values()
            .all(|decision| *decision == ShadowDecision::Selected(ImpactReason::InvalidDelta))
    );
    Ok(())
}

#[test]
fn line_alignment_rejects_missing_edits_and_wrong_content() -> Result<()> {
    let old = b"a\nb\nc\nd\n";
    let new = b"aa\nb\nc\ndd\n";
    let before = blob(old)?;
    let after = blob(new)?;
    for edits in [
        vec![],
        vec![replace_line(0)],
        vec![replace_line(3)],
        vec![replace_line(0), replace_line(0), replace_line(3)],
        vec![replace_line(0), replace_line(usize::MAX)],
    ] {
        assert!(VerifiedLines::new(before, after, old, new, &edits).is_err());
    }
    let edits = [replace_line(0), replace_line(3)];
    VerifiedLines::new(before, after, old, new, &edits)?;
    assert!(VerifiedLines::new(after, before, old, new, &edits).is_err());
    Ok(())
}

#[test]
fn observations_cannot_be_resealed_for_another_attempt_or_snapshot() -> Result<()> {
    let old_tree = tree(CODE)?;
    let old = SourceSnapshot::new(&old_tree)?;
    let other_tree = tree(CHANGED)?;
    let other = SourceSnapshot::new(&other_tree)?;
    let first = inventory(&old, b"first", b"provider", &["a"])?;
    let second = inventory(&old, b"second", b"provider", &["a"])?;
    let previous = receipt(&first, "a")?;
    let observation = observation(&previous, &old, extent(1, 3)?, true)?;
    let fresh = receipt(&second, "a")?;
    let execution = second.merge([second.shard([fresh])?])?;
    assert!(ShadowBaseline::new(execution, &old, [extent(1, 3)?], [observation]).is_err());
    assert!(
        ImpactObservation::new(
            &previous,
            &other,
            inputs(&old, true, b"context")?,
            AttributedCoverage {
                ranges: BTreeSet::from([extent(1, 3)?]),
                structural: BTreeSet::new()
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn dependency_paths_observe_ancestor_metadata_and_hardlink_content() -> Result<()> {
    let mut old = tree(CODE)?;
    let target = path("assets/data")?;
    old.entries
        .insert(path("alias")?, TreeEntry::Hardlink(target.clone()));
    let mut new = old.clone();
    new.entries.insert(target, file(b"changed")?);
    let directory = path("assets")?;
    new.entries.insert(
        directory.clone(),
        TreeEntry::Directory(TreeMetadata {
            mode: 0o700,
            ..TreeMetadata::COMPILER_DIRECTORY
        }),
    );
    let old = SourceSnapshot::new(&old)?;
    let new = SourceSnapshot::new(&new)?;
    let delta = SourceDelta::between(&old, &new, |_| Ok(BTreeMap::new()))?;
    assert!(matches!(
        delta.changes.get(&path("alias")?),
        Some(Change::Whole)
    ));
    assert!(matches!(delta.changes.get(&directory), Some(Change::Whole)));
    let child_only = TestInputs::new(
        &old,
        ContentId::of(b"context"),
        BTreeMap::from([(path("assets/data")?, InputKind::Whole)]),
    )?;
    assert_eq!(child_only.kind(&directory), Some(InputKind::Whole));
    Ok(())
}
