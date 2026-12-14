use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};

use super::*;
use crate::{
    Artifact, BlobRef, BuildPath, CommandSpec, CompilerResultIdentity, ExecutionRoot, OutputKind,
    OutputSpec, TreeId, TreeMetadata, TreeRecipe,
};

pub(super) fn test_id(name: &str) -> TestId {
    TestId {
        binary: "crate::integration".into(),
        name: name.into(),
    }
}

fn spec(name: &str, input: &[u8]) -> Result<ExecutionSpec> {
    let root = TreeId(ContentId::of(input).0);
    Ok(ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: crate::wire::RuntimeDependencies::Static,
        incremental_auxiliary: None,
        rust_argument_offset: None,
        incremental_toolchain: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: BTreeSet::new(),
        working_producer: None,
        scratch: BTreeSet::new(),
        platform: ContentId::of(b"linux-runtime"),
        root: ExecutionRoot {
            id: root,
            recipe: TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [root]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o022,
            stdin: None,
            executable: BuildPath::new(b"/test/integration".to_vec())?,
            arguments: vec![b"--exact".to_vec(), name.as_bytes().to_vec()],
            cwd: BuildPath::new(b"/test".to_vec())?,
            environment: BTreeMap::new(),
        },
        outputs: BTreeMap::from([(
            "profile".into(),
            OutputSpec {
                path: BuildPath::new(b"/out/profile.profdata".to_vec())?,
                required: true,
                kind: OutputKind::File,
            },
        )]),
    })
}

pub(super) fn case(name: &str, input: &[u8], reuse: TestReuse) -> Result<TestCase> {
    TestCase::new(test_id(name), &spec(name, input)?, reuse)
}

pub(super) fn scope(workflow: &[u8]) -> ActionFingerprint {
    ActionFingerprint {
        schema: "native-test-policy-v1".into(),
        components: BTreeMap::from([("ci/provider".into(), ContentId::of(workflow))]),
    }
}

pub(super) fn manifest() -> ResultManifest {
    ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "profile".into(),
            Artifact::File {
                blob: BlobRef {
                    id: ContentId::of(b"profile"),
                    size: 7,
                },
                mode: None,
            },
        )]),
        stdout: None,
        stderr: None,
    }
}

pub(super) fn receipt(inventory: &TestInventory, name: &str) -> Result<TestReceipt> {
    let id = test_id(name);
    let case = inventory.cases.get(&id).context("fixture test")?;
    inventory.record(&id, case.action(), true, manifest())
}

#[test]
fn workflow_change_invalidates_every_reusable_test() -> Result<()> {
    let tests = [
        case("child", b"unchanged", TestReuse::Exact)?,
        case("parent", b"unchanged", TestReuse::Exact)?,
        case("daemon", b"unchanged", TestReuse::Exact)?,
    ];
    let before = make_inventory(&scope(b"old shared CI pin"), tests.clone())?;
    let baseline = before.merge([before.shard([
        receipt(&before, "child")?,
        receipt(&before, "parent")?,
        receipt(&before, "daemon")?,
    ])?])?;
    let after = make_inventory(&scope(b"new shared CI pin"), tests)?;
    assert!(
        after
            .plan(Some(&baseline), false)
            .values()
            .all(|decision| *decision == TestDecision::Run(TestRunReason::ScopeChanged))
    );
    Ok(())
}

#[test]
fn exact_reuse_and_new_changed_or_nonhermetic_tests() -> Result<()> {
    let before = make_inventory(
        &scope(b"provider"),
        [
            case("stable", b"same input", TestReuse::Exact)?,
            case("fixture", b"original fixture", TestReuse::Exact)?,
            case("network", b"same input", TestReuse::AlwaysRun)?,
        ],
    )?;
    let baseline = before.merge([before.shard([
        receipt(&before, "stable")?,
        receipt(&before, "fixture")?,
        receipt(&before, "network")?,
    ])?])?;
    let after = make_inventory(
        &scope(b"provider"),
        [
            case("stable", b"same input", TestReuse::Exact)?,
            case("fixture", b"changed fixture", TestReuse::Exact)?,
            case("network", b"same input", TestReuse::AlwaysRun)?,
            case("new", b"new test", TestReuse::Exact)?,
        ],
    )?;
    let plan = after.plan(Some(&baseline), false);
    assert_eq!(
        plan.get(&test_id("stable")),
        Some(&TestDecision::Reuse(manifest().id()?))
    );
    for (name, reason) in [
        ("fixture", TestRunReason::ActionChanged),
        ("network", TestRunReason::NonHermetic),
        ("new", TestRunReason::NewTest),
    ] {
        assert_eq!(plan.get(&test_id(name)), Some(&TestDecision::Run(reason)));
    }
    assert!(
        after
            .plan(Some(&baseline), true)
            .values()
            .all(|decision| { *decision == TestDecision::Run(TestRunReason::FullRequested) })
    );
    Ok(())
}

#[test]
fn exact_action_includes_environment_platform_and_output_contract() -> Result<()> {
    let original = spec("test", b"inputs")?;
    let original_case = TestCase::new(test_id("test"), &original, TestReuse::Exact)?;
    let mut changed = original.clone();
    changed
        .command
        .environment
        .insert(b"FEATURE".to_vec(), b"1".to_vec());
    let environment = TestCase::new(test_id("test"), &changed, TestReuse::Exact)?;
    assert_ne!(original_case.action(), environment.action());
    changed = original.clone();
    changed.platform = ContentId::of(b"different runtime");
    let platform = TestCase::new(test_id("test"), &changed, TestReuse::Exact)?;
    assert_ne!(original_case.action(), platform.action());
    changed = original;
    changed
        .outputs
        .get_mut("profile")
        .context("profile")?
        .required = false;
    let output = TestCase::new(test_id("test"), &changed, TestReuse::Exact)?;
    assert_ne!(original_case.action(), output.action());
    changed.compiler_result = Some(CompilerResultIdentity {
        semantic: ContentId::of(b"compiler-only"),
    });
    assert!(TestCase::new(test_id("test"), &changed, TestReuse::Exact).is_err());
    Ok(())
}

#[test]
fn shard_merge_requires_exact_complete_nonoverlapping_inventory() -> Result<()> {
    let tests = [
        case("a", b"input", TestReuse::Exact)?,
        case("b", b"input", TestReuse::Exact)?,
    ];
    let inventory = make_inventory(&scope(b"provider"), tests.clone())?;
    let a = inventory.shard([receipt(&inventory, "a")?])?;
    let b = inventory.shard([receipt(&inventory, "b")?])?;
    assert!(inventory.merge([a.clone()]).is_err());
    assert!(inventory.merge([a.clone(), a.clone()]).is_err());
    let changed = make_inventory(&scope(b"changed provider"), tests)?;
    assert!(changed.merge([a.clone(), b.clone()]).is_err());
    let baseline = inventory.merge([a, b])?;
    assert!(
        inventory
            .plan(Some(&baseline), false)
            .values()
            .all(|decision| matches!(decision, TestDecision::Reuse(_)))
    );
    Ok(())
}

#[test]
fn failed_invalid_or_wrong_action_cannot_publish() -> Result<()> {
    let admitted = case("a", b"input", TestReuse::Exact)?;
    let id = admitted.id().clone();
    let action = admitted.action();
    let inventory = make_inventory(&scope(b"provider"), [admitted])?;
    assert!(inventory.record(&id, action, false, manifest()).is_err());
    assert!(
        inventory
            .record(&id, ActionKey([0; 32]), true, manifest())
            .is_err()
    );
    let mut invalid = manifest();
    invalid.outputs.clear();
    assert!(inventory.record(&id, action, true, invalid).is_err());
    assert!(
        inventory
            .record(&test_id("other"), action, true, manifest())
            .is_err()
    );
    let duplicate = receipt(&inventory, "a")?;
    assert!(inventory.shard([duplicate.clone(), duplicate]).is_err());
    Ok(())
}

#[test]
fn reuse_policy_change_cannot_promote_an_unhermetic_receipt() -> Result<()> {
    let before = make_inventory(
        &scope(b"provider"),
        [case("network", b"input", TestReuse::AlwaysRun)?],
    )?;
    let baseline = before.merge([before.shard([receipt(&before, "network")?])?])?;
    let after = make_inventory(
        &scope(b"provider"),
        [case("network", b"input", TestReuse::Exact)?],
    )?;
    assert_eq!(
        after.plan(Some(&baseline), false).get(&test_id("network")),
        Some(&TestDecision::Run(TestRunReason::InvalidReceipt))
    );
    Ok(())
}

#[test]
fn old_receipts_cannot_be_resealed_as_current_scope_results() -> Result<()> {
    let tests = [case("same", b"inputs", TestReuse::Exact)?];
    let before = make_inventory(&scope(b"old"), tests.clone())?;
    let after = make_inventory(&scope(b"new"), tests)?;
    let old = receipt(&before, "same")?;
    assert!(after.shard([old]).is_err());
    let (action, decision) =
        after.admit(&test_id("same"), &spec("same", b"inputs")?, None, false)?;
    assert_eq!(action, after.cases[&test_id("same")].action());
    assert_eq!(decision.action_mode(), ActionMode::Refresh);
    assert!(
        after
            .admit(&test_id("same"), &spec("same", b"wrong")?, None, false)
            .is_err()
    );
    Ok(())
}

fn attempt(run: &[u8]) -> TestAttempt {
    TestAttempt {
        run: ContentId::of(run),
        source: TreeId(ContentId::of(b"fixture source").0),
    }
}

fn make_inventory(
    scope: &ActionFingerprint,
    cases: impl IntoIterator<Item = TestCase>,
) -> Result<TestInventory> {
    TestInventory::new(scope, attempt(b"fixture attempt"), cases)
}

#[test]
fn previous_attempt_receipts_cannot_publish_new_attempt() -> Result<()> {
    let policy = scope(b"same provider");
    let cases = [case("stable", b"same input", TestReuse::Exact)?];
    let before = TestInventory::new(&policy, attempt(b"attempt one"), cases.clone())?;
    let after = TestInventory::new(&policy, attempt(b"attempt two"), cases)?;
    let old = receipt(&before, "stable")?;
    let baseline = before.merge([before.shard([old.clone()])?])?;
    assert_ne!(before.subject(), after.subject());
    assert!(after.shard([old]).is_err());
    assert_eq!(
        after.plan(Some(&baseline), false).get(&test_id("stable")),
        Some(&TestDecision::Reuse(manifest().id()?))
    );
    Ok(())
}

#[test]
fn aggregate_profile_inventory_requires_exact_receipts() -> Result<()> {
    let inventory = make_inventory(
        &scope(b"provider"),
        [
            case("a", b"inputs", TestReuse::Exact)?,
            case("b", b"inputs", TestReuse::Exact)?,
        ],
    )?;
    let baseline = inventory
        .merge([inventory.shard([receipt(&inventory, "a")?, receipt(&inventory, "b")?])?])?;
    let mut profiles = BTreeMap::from([(test_id("a"), manifest().id()?)]);
    assert!(
        baseline
            .validate_profiles(inventory.subject(), &profiles)
            .is_err()
    );
    profiles.insert(test_id("b"), ResultId([0; 32]));
    assert!(
        baseline
            .validate_profiles(inventory.subject(), &profiles)
            .is_err()
    );
    profiles.insert(test_id("b"), manifest().id()?);
    baseline.validate_profiles(inventory.subject(), &profiles)?;
    assert!(
        baseline
            .validate_profiles(ContentId::of(b"other attempt"), &profiles)
            .is_err()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn profiling_declares_private_outputs_and_changes_exact_action() -> Result<()> {
    use super::coverage::{PROFILE_OUTPUT, ProfileMode};
    let spec = spec("profile", b"input")?;
    let path = BuildPath::new(b"/out/profiles".to_vec())?;
    let exit = ProfileMode::Exit.configure(spec.clone(), path.clone())?;
    let continuous = ProfileMode::Continuous.configure(spec, path)?;
    assert_eq!(
        continuous
            .command
            .environment
            .get(b"LLVM_PROFILE_FILE".as_slice())
            .map(Vec::as_slice),
        Some(b"/out/profiles/%p-%m%c.profraw".as_slice())
    );
    assert_eq!(exit.outputs[PROFILE_OUTPUT].kind, OutputKind::GeneratedTree);
    assert!(!exit.outputs[PROFILE_OUTPUT].required);
    assert_ne!(
        exit.action_request()?.action_fingerprint()?.key()?,
        continuous.action_request()?.action_fingerprint()?.key()?
    );
    assert!(
        ProfileMode::Exit
            .configure(exit, BuildPath::new(b"/out/other".to_vec())?)
            .is_err()
    );
    Ok(())
}

#[test]
fn source_snapshot_is_part_of_test_attempt_identity() -> Result<()> {
    let policy = scope(b"provider");
    let cases = [case("same", b"inputs", TestReuse::Exact)?];
    let original_attempt = attempt(b"same attempt");
    let changed = TestAttempt {
        source: TreeId(ContentId::of(b"different source").0),
        ..original_attempt
    };
    let original = TestInventory::new(&policy, original_attempt, cases.clone())?;
    let current = TestInventory::new(&policy, changed, cases)?;
    assert_ne!(original.subject(), current.subject());
    assert!(current.shard([receipt(&original, "same")?]).is_err());
    Ok(())
}
