use super::*;
use sccache::build_runtime::{
    BuildPath, CommandSpec, ExecutionRoot, TreeId, TreeMetadata, TreeRecipe, TreeTimestamp,
};
use std::collections::BTreeMap;

fn spec(args: &[&str]) -> anyhow::Result<ExecutionSpec> {
    let root = TreeId([0; 32]);
    Ok(ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: sccache_build::wire::RuntimeDependencies::Static,
        incremental_auxiliary: None,
        rust_argument_offset: None,
        incremental_toolchain: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: std::collections::BTreeSet::new(),
        working_producer: None,
        scratch: std::collections::BTreeSet::new(),
        platform: ContentId::of(b"platform"),
        root: ExecutionRoot {
            id: root,
            recipe: TreeRecipe::union(
                TreeMetadata {
                    mode: 0o755,
                    modified: TreeTimestamp {
                        seconds: 1,
                        nanoseconds: 0,
                    },
                },
                [root],
            ),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
            address_space: sccache::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o022,
            stdin: None,
            executable: BuildPath::new(b"/toolchain/bin/rustc".to_vec())?,
            arguments: args.iter().map(|arg| arg.as_bytes().to_vec()).collect(),
            cwd: BuildPath::new(b"/src".to_vec())?,
            environment: BTreeMap::new(),
        },
        outputs: BTreeMap::new(),
    })
}

#[test]
fn native_cost_class_ignores_rust_identity_hashes_but_not_codegen() -> anyhow::Result<()> {
    let a = spec(&[
        "--crate-name",
        "foo",
        "--extern",
        "dep=/a/libdep-a.rlib",
        "-C",
        "metadata=123",
        "-Cextra-filename=-aaa",
        "--emit=link",
        "-Copt-level=3",
    ])?;
    let b = spec(&[
        "--crate-name",
        "foo",
        "--extern=dep=/b/libdep-b.rlib",
        "-Cmetadata=456",
        "-C",
        "extra-filename=-bbb",
        "--emit=link",
        "-Copt-level=3",
    ])?;
    assert_eq!(ActionClass::from_spec(&a)?, ActionClass::from_spec(&b)?);
    let mut changed = b.clone();
    changed.command.arguments.push(b"--test".to_vec());
    assert_ne!(
        ActionClass::from_spec(&a)?,
        ActionClass::from_spec(&changed)?
    );
    changed = b.clone();
    changed.command.arguments[6] = b"--emit=metadata".to_vec();
    assert_ne!(
        ActionClass::from_spec(&a)?,
        ActionClass::from_spec(&changed)?
    );
    changed = b;
    changed.platform = ContentId::of(b"different platform");
    assert_ne!(
        ActionClass::from_spec(&a)?,
        ActionClass::from_spec(&changed)?
    );
    Ok(())
}

#[test]
fn native_cost_class_distinguishes_output_contracts() -> anyhow::Result<()> {
    use sccache::build_runtime::{OutputKind, OutputSpec};
    let mut action = spec(&["--crate-name", "foo"])?;
    let mut classes = Vec::new();
    for kind in [
        OutputKind::File,
        OutputKind::Tree,
        OutputKind::GeneratedTree,
    ] {
        action.outputs.insert(
            "artifact".into(),
            OutputSpec {
                path: BuildPath::new(b"/src/output".to_vec())?,
                required: true,
                kind,
            },
        );
        classes.push(ActionClass::from_spec(&action)?);
    }
    assert_ne!(classes[0], classes[1]);
    assert_ne!(classes[1], classes[2]);
    assert_ne!(classes[0], classes[2]);
    Ok(())
}

#[test]
fn native_cost_history_shrinks_expires_and_bounds_samples() -> anyhow::Result<()> {
    let class = ActionClass::from_spec(&spec(&["--crate-name", "foo"])?)?;
    let now = Instant::now();
    let placement = NativePlacement::default();
    let prior = ActionCost::baseline(&placement);
    let mut costs = ActionCosts::default();
    let observation = ActionObservation {
        execution_nanoseconds: 9_000_000_000,
        worker_timing: None,
        warm_staging_nanoseconds: None,
        publication_setup_nanoseconds: None,
    };
    assert_eq!(costs.predict(Some(class), &placement, now), prior);
    costs.observe(class, observation, 752, now);
    let first = costs.predict(Some(class), &placement, now);
    assert!(first.execution_nanoseconds > prior.execution_nanoseconds);
    assert!(first.execution_nanoseconds < observation.execution_nanoseconds);
    let mut previous = first.execution_nanoseconds;
    for _ in 0..32 {
        costs.observe(class, observation, 752, now);
        let estimate = costs
            .predict(Some(class), &placement, now)
            .execution_nanoseconds;
        assert!((previous..=observation.execution_nanoseconds).contains(&estimate));
        previous = estimate;
    }
    let learned = costs.predict(Some(class), &placement, now);
    assert!(
        learned
            .execution_nanoseconds
            .abs_diff(observation.execution_nanoseconds)
            < observation.execution_nanoseconds / 20
    );
    assert!(learned.result_bytes.abs_diff(752) < 38);
    assert_eq!(learned.phase, prior.phase);
    costs.observe(
        class,
        ActionObservation {
            execution_nanoseconds: 0,
            ..observation
        },
        752,
        now,
    );
    assert_eq!(costs.predict(Some(class), &placement, now), learned);
    let later = now + MAX_AGE;
    assert_eq!(costs.predict(Some(class), &placement, later), prior);
    costs.observe(class, observation, 752, later);
    assert_eq!(costs.predict(Some(class), &placement, later), first);
    // Capacity pressure must retire old advice, not affect unrelated priors.
    let latest = later + Duration::from_secs(1);
    for n in 0..MAX_CLASSES {
        costs.observe(
            ActionClass(ContentId::of(&n.to_le_bytes())),
            observation,
            752,
            latest,
        );
    }
    assert!(costs.entries.len() <= MAX_CLASSES);
    assert_eq!(costs.predict(Some(class), &placement, latest), prior);
    assert_ne!(
        costs.predict(
            Some(ActionClass(ContentId::of(&(MAX_CLASSES - 1).to_le_bytes()))),
            &placement,
            latest
        ),
        prior
    );
    Ok(())
}
