use std::collections::BTreeMap;

use super::*;
use crate::build_runtime::{
    ActionFingerprint, BlobRef, BuildPath, CommandSpec, ExecutionRoot, ExecutionSpec,
    ResultManifest, TreeId, TreeManifest, TreeMetadata, TreeRecipe,
    test_runtime::{TestAttempt, TestCase, TestInventory, TestReuse, coverage::ProfileMode},
};

fn tools() -> Result<CoverageTools> {
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let mut command = Command::new(compiler);
    command.args(["--print", "target-libdir"]);
    let output = String::from_utf8(checked_output(&mut command)?)?;
    let bin = Path::new(output.trim())
        .parent()
        .context("missing rustc target directory")?
        .join("bin");
    Ok(CoverageTools {
        profdata: bin.join("llvm-profdata"),
        cov: bin.join("llvm-cov"),
    })
}

fn case(name: &str) -> Result<TestCase> {
    let root = TreeId(ContentId::of(b"fixture root").0);
    let spec = ProfileMode::Exit.configure(
        ExecutionSpec {
            unkeyed_environment: std::collections::BTreeSet::new(),
            late_link: None,
            runtime_dependencies: crate::build_runtime::wire::RuntimeDependencies::Static,
            incremental_auxiliary: None,
            rust_argument_offset: None,
            incremental_toolchain: None,
            early_outputs: std::collections::BTreeSet::new(),
            compiler_result: None,
            working_inputs: BTreeSet::new(),
            working_producer: None,
            scratch: BTreeSet::new(),
            platform: ContentId::of(b"test runtime"),
            root: ExecutionRoot {
                id: root,
                recipe: TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [root]),
            },
            mounts: BTreeMap::new(),
            command: CommandSpec {
                address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
                argv0: None,
                umask: 0o022,
                stdin: None,
                executable: BuildPath::new(b"/test/harness".to_vec())?,
                arguments: vec![name.as_bytes().to_vec()],
                cwd: BuildPath::new(b"/test".to_vec())?,
                environment: BTreeMap::new(),
            },
            outputs: BTreeMap::new(),
        },
        BuildPath::new(b"/out/profiles".to_vec())?,
    )?;
    TestCase::new(
        TestId {
            binary: "fixture".into(),
            name: name.into(),
        },
        &spec,
        TestReuse::Exact,
    )
}

fn receipt(inventory: &TestInventory, case: &TestCase, data: &[u8]) -> Result<TestReceipt> {
    let blob = BlobRef {
        id: ContentId::of(data),
        size: u64::try_from(data.len())?,
    };
    inventory.record(
        case.id(),
        case.action(),
        true,
        ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                PROFILE_OUTPUT.into(),
                Artifact::GeneratedTree(TreeManifest {
                    root: TreeMetadata::COMPILER_DIRECTORY,
                    entries: BTreeMap::from([(
                        TreePath::new(b"fixture.profraw".to_vec())?,
                        TreeEntry::File {
                            blob,
                            metadata: TreeMetadata::compiler_file(0o644),
                        },
                    )]),
                }),
            )]),
            stdout: None,
            stderr: None,
        },
    )
}

#[test]
#[ignore = "requires matching rustc llvm-tools"]
fn llvm_aggregate_accepts_exact_verified_profile_inventory() -> Result<()> {
    let tools = tools()?;
    let scope = ActionFingerprint {
        schema: "test-coverage-fixture".into(),
        components: BTreeMap::from([("toolchain".into(), ContentId::of(b"fixture"))]),
    };
    let a = case("a")?;
    let b = case("b")?;
    let inventory = TestInventory::new(
        &scope,
        TestAttempt {
            run: ContentId::of(b"attempt"),
            source: TreeId(ContentId::of(b"fixture source").0),
        },
        [a.clone(), b.clone()],
    )?;
    // The real LLVM tool accepts its textual instrumentation profile format.
    // These are synthetic inputs, not evidence from an executed test.
    let first = b"shared\n123\n1\n2\n";
    let second = b"shared\n123\n1\n5\n";
    let ra = receipt(&inventory, &a, first)?;
    let rb = receipt(&inventory, &b, second)?;
    let dir = TempDir::new()?;
    let delivered = dir.path().join("fixture.profraw");
    std::fs::write(&delivered, first)?;
    let pa = tools.collect(&ra, dir.path())?;
    let duplicate = tools.collect(&ra, dir.path())?;
    assert!(
        tools.collect(&rb, dir.path()).is_err(),
        "different profile bytes"
    );
    std::fs::write(&delivered, second)?;
    let pb = tools.collect(&rb, dir.path())?;
    let baseline = inventory.merge([inventory.shard([ra, rb])?])?;
    let mut aggregate = AggregateProfiles::default();
    aggregate.add(&tools, pa)?;
    assert!(aggregate.add(&tools, duplicate).is_err());
    aggregate.add(&tools, pb)?;
    let output = dir.path().join("all.profdata");
    aggregate.finish(&tools, &baseline, &output)?;
    let mut command = Command::new(&tools.profdata);
    command.args(["merge", "--text", "-o", "-"]).arg(output);
    let text = String::from_utf8(checked_output(&mut command)?)?;
    let lines = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>();
    assert_eq!(lines, ["shared", "123", "1", "7"]);
    Ok(())
}
