use super::super::tests::{
    CHANGED, CODE, baseline, extent, inputs, inventory, line_delta, path, replace_line, tree,
};
use super::super::{CurrentInputs, ImpactReason, ShadowDecision};
use super::*;
use crate::test_runtime::tests::{receipt, test_id};
use std::collections::BTreeSet;

const LIMIT: u64 = 1024 * 1024;

fn fixture(source: &SourceSnapshot<'_>) -> Result<(TestInventory, ShadowBaseline)> {
    let inventory = inventory(source, b"old attempt", b"provider", &["a", "b"])?;
    let a = receipt(&inventory, "a")?;
    let b = receipt(&inventory, "b")?;
    let common = inputs(source, true, b"shared runtime")?;
    let observations = [
        ImpactObservation::new(
            &a,
            source,
            common.clone(),
            AttributedCoverage {
                ranges: [extent(1, 3)?].into(),
                structural: BTreeSet::new(),
            },
        )?,
        ImpactObservation::new(
            &b,
            source,
            common,
            AttributedCoverage {
                ranges: [extent(5, 7)?].into(),
                structural: BTreeSet::new(),
            },
        )?,
    ];
    let execution = inventory.merge([inventory.shard([a, b])?])?;
    let baseline = ShadowBaseline::new(
        execution,
        source,
        [extent(1, 3)?, extent(5, 7)?],
        observations,
    )?;
    Ok((inventory, baseline))
}

#[test]
fn roundtrip_retains_prediction_and_shared_dependency_paths() -> Result<()> {
    let old = tree(CODE)?;
    let source = SourceSnapshot::new(&old)?;
    let (inventory, baseline) = fixture(&source)?;
    let archive = BaselineArchive::seal(&inventory, &baseline)?;
    assert_eq!(archive.paths.len(), 1);
    let bytes = archive.encode(LIMIT)?;
    let restored = BaselineArchive::decode(&bytes, LIMIT)?.restore(&source)?;
    let first = &restored.observations[&test_id("a")];
    let second = &restored.observations[&test_id("b")];
    assert_eq!(first.inputs, baseline.observations[&test_id("a")].inputs);
    assert_eq!(second.inputs, baseline.observations[&test_id("b")].inputs);

    let new = tree(CHANGED)?;
    let new = SourceSnapshot::new(&new)?;
    let next = super::super::tests::inventory(&new, b"new attempt", b"provider", &["a", "b"])?;
    let common = inputs(&new, true, b"shared runtime")?;
    let current = CurrentInputs::new(
        &next,
        &new,
        BTreeMap::from([(test_id("a"), common.clone()), (test_id("b"), common)]),
    )?;
    let delta = line_delta(&source, &new, CODE, CHANGED, &[replace_line(1)])?;
    let predicted = restored.predict(&next, &current, &delta);
    assert_eq!(
        predicted.decisions(),
        baseline.predict(&next, &current, &delta).decisions()
    );
    assert_eq!(
        predicted.decisions().get(&test_id("a")),
        Some(&ShadowDecision::Selected(ImpactReason::CoveredCodeChanged))
    );
    assert_eq!(
        predicted.decisions().get(&test_id("b")),
        Some(&ShadowDecision::NoObservedImpact)
    );
    Ok(())
}

#[test]
fn incomplete_or_mismatched_archive_is_rejected() -> Result<()> {
    let old = tree(CODE)?;
    let source = SourceSnapshot::new(&old)?;
    let (inventory, baseline) = fixture(&source)?;
    let seal = || BaselineArchive::seal(&inventory, &baseline);
    let mut incomplete = seal()?;
    incomplete.execution.receipts.remove(&test_id("b"));
    assert!(incomplete.restore(&source).is_err());
    let mut wrong_action = seal()?;
    wrong_action.cases[0].action = crate::ActionKey([0; 32]);
    assert!(wrong_action.restore(&source).is_err());
    let mut wrong_result = seal()?;
    wrong_result
        .observations
        .get_mut(&test_id("a"))
        .context("missing observation")?
        .result = ResultId([0; 32]);
    assert!(wrong_result.restore(&source).is_err());
    let mut wrong_map = seal()?;
    wrong_map
        .paths
        .values_mut()
        .next()
        .context("missing path map")?
        .insert(path("unknown")?, InputKind::Whole);
    assert!(wrong_map.restore(&source).is_err());
    let mut missing_map = seal()?;
    missing_map.paths.clear();
    assert!(missing_map.restore(&source).is_err());
    let new = tree(CHANGED)?;
    assert!(seal()?.restore(&SourceSnapshot::new(&new)?).is_err());
    let other =
        super::super::tests::inventory(&source, b"different attempt", b"provider", &["a", "b"])?;
    assert!(BaselineArchive::seal(&other, &baseline).is_err());
    Ok(())
}

#[test]
fn missing_coverage_does_not_invalidate_complete_execution() -> Result<()> {
    let old = tree(CODE)?;
    let source = SourceSnapshot::new(&old)?;
    let original = inventory(&source, b"old attempt", b"provider", &["a", "b"])?;
    let baseline = baseline(&source, false)?;
    let restored = BaselineArchive::seal(&original, &baseline)?.restore(&source)?;
    assert_eq!(restored.execution.receipts.len(), 2);
    assert_eq!(restored.observations.len(), 1);
    assert!(!restored.observations.contains_key(&test_id("b")));
    Ok(())
}

#[test]
fn archive_codec_rejects_bad_version_trailing_bytes_and_bounds() -> Result<()> {
    let old = tree(CODE)?;
    let source = SourceSnapshot::new(&old)?;
    let (inventory, baseline) = fixture(&source)?;
    let mut archive = BaselineArchive::seal(&inventory, &baseline)?;
    assert!(archive.encode(1).is_err());
    let mut bytes = archive.encode(LIMIT)?;
    assert!(BaselineArchive::decode(&bytes, 1).is_err());
    bytes.push(0);
    assert!(BaselineArchive::decode(&bytes, LIMIT).is_err());
    for version in [1, ARCHIVE_VERSION + 1] {
        archive.version = version;
        assert!(archive.encode(LIMIT).is_err());
        let invalid = encoding().with_limit(LIMIT).encode(&archive)?;
        assert!(BaselineArchive::decode(&invalid, LIMIT).is_err());
    }
    Ok(())
}

#[cfg(feature = "store")]
#[test]
fn native_cas_retains_verified_source_until_baseline_lease_is_released() -> Result<()> {
    use crate::{Eviction, MappedTree, NativeStore, TreeMetadata};
    use std::io::Read;
    let temp = tempfile::tempdir()?;
    let mut mapped = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
    mapped.add_bytes(
        path("src.rs")?,
        CODE.to_vec(),
        TreeMetadata::compiler_file(0o644),
    )?;
    mapped.add_bytes(
        path("assets/data")?,
        b"fixture".to_vec(),
        TreeMetadata::compiler_file(0o644),
    )?;
    let source = mapped.prepare()?;
    let snapshot = SourceSnapshot::new(source.manifest())?;
    let (inventory, baseline) = fixture(&snapshot)?;
    let handle = {
        let store = NativeStore::open(temp.path())?;
        let handle = StoredBaseline::publish(&store, &inventory, &baseline, &source, LIMIT)?;
        assert_eq!(
            StoredBaseline::publish(&store, &inventory, &baseline, &source, LIMIT)?,
            handle
        );
        assert!(StoredBaseline::publish(&store, &inventory, &baseline, &source, 1).is_err());
        handle
    };
    let store = NativeStore::open(temp.path())?;
    let wrong = BaselineHandle {
        result: ResultId([0; 32]),
        ..handle
    };
    assert!(StoredBaseline::load(&store, wrong, LIMIT).is_err());
    assert!(StoredBaseline::load(&store, handle, 1).is_err());
    let loaded = StoredBaseline::load(&store, handle, LIMIT)?.context("missing stored baseline")?;
    assert_eq!(loaded.source().id(), source.id());
    assert_eq!(loaded.baseline().execution().subject, inventory.subject());
    assert_eq!(store.evict(handle.action)?, Eviction::Pinned);
    let mut bytes = Vec::new();
    loaded
        .source()
        .open_blob(ContentId::of(CODE))?
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, CODE);
    drop(loaded);
    assert!(matches!(
        store.evict(handle.action)?,
        Eviction::Removed { .. }
    ));
    assert!(StoredBaseline::load(&store, handle, LIMIT)?.is_none());
    Ok(())
}
