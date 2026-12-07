//! Differential qualification of configured build-script result selection.
use super::*;
use crate::{Lockfile, ResolveOptions, Sources};
use std::fs;

fn override_fixture(root: &Path) -> Result<()> {
    for (path, contents) in [
        (
            "Cargo.toml",
            include_str!("../../../../tests/fixtures/native-links-override/Cargo.toml"),
        ),
        (
            "build.rs",
            include_str!("../../../../tests/fixtures/native-links-override/build.rs"),
        ),
        (
            "src/main.rs",
            include_str!("../../../../tests/fixtures/native-links-override/src/main.rs"),
        ),
        (
            "native/Cargo.toml",
            include_str!("../../../../tests/fixtures/native-links-override/native/Cargo.toml"),
        ),
        (
            "native/build.rs",
            include_str!("../../../../tests/fixtures/native-links-override/native/build.rs"),
        ),
        (
            "native/src/lib.rs",
            include_str!("../../../../tests/fixtures/native-links-override/native/src/lib.rs"),
        ),
        (
            "poison/Cargo.toml",
            include_str!("../../../../tests/fixtures/native-links-override/poison/Cargo.toml"),
        ),
        (
            "poison/src/lib.rs",
            include_str!("../../../../tests/fixtures/native-links-override/poison/src/lib.rs"),
        ),
    ] {
        let path = root.join(path);
        fs::create_dir_all(path.parent().context("missing fixture parent")?)?;
        fs::write(path, contents)?;
    }
    Ok(())
}

fn assert_cargo_override_closure(root: &Path) -> Result<()> {
    let home = root.join("oracle-home");
    fs::create_dir(&home)?;
    let result = crate::test_support::cargo_oracle(root, &home)?
        .args([
            "-Z",
            "unstable-options",
            "build",
            "--unit-graph",
            "--offline",
        ])
        .output()?;
    ensure!(
        result.status.success(),
        "Cargo unit-graph: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let graph: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    let units = graph["units"].as_array().context("missing Cargo units")?;
    assert_eq!(units.len(), 5);
    assert!(units.iter().all(|unit| {
        !unit["pkg_id"]
            .as_str()
            .is_some_and(|id| id.contains("/poison#"))
    }));
    let native: Vec<_> = units
        .iter()
        .filter(|unit| {
            unit["pkg_id"]
                .as_str()
                .is_some_and(|id| id.contains("/native#"))
        })
        .collect();
    assert_eq!(native.len(), 2);
    let configured = native
        .iter()
        .find(|unit| unit["mode"] == "run-custom-build")
        .context("missing configured script unit")?;
    assert_eq!(
        configured["dependencies"]
            .as_array()
            .context("missing dependencies")?
            .len(),
        0
    );
    Ok(())
}

fn assert_override_command(
    command: &CommandSpec,
    planner: &Planner<'_>,
    unit: usize,
) -> Result<()> {
    assert_eq!(
        command
            .environment
            .get(b"OVERRIDE".as_slice())
            .map(Vec::as_slice),
        Some(b"configured".as_slice())
    );
    assert_eq!(
        command
            .environment
            .get(b"OUT_DIR".as_slice())
            .map(Vec::as_slice),
        Some(
            planner
                .script_out(unit)
                .context("missing OUT_DIR")?
                .as_os_str()
                .as_encoded_bytes()
        )
    );
    assert_eq!(command.cwd.as_path(), planner.workspace.root);
    assert!(
        command
            .arguments
            .iter()
            .any(|arg| arg == b"native/src/lib.rs")
    );
    assert_eq!(
        command
            .environment
            .get(b"SCCACHE_CANONICAL_BUILD_ROOT".as_slice())
            .map(Vec::as_slice),
        Some(planner.workspace.root.as_os_str().as_encoded_bytes())
    );
    let search = command
        .arguments
        .windows(2)
        .filter_map(|pair| {
            (pair[0] == b"-L"
                && (pair[1].starts_with(b"/unused/") || pair[1] == b"native=relative"))
                .then_some(pair[1].as_slice())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        search,
        [
            b"/unused/flags".as_slice(),
            b"/unused/first".as_slice(),
            b"native=relative".as_slice(),
            b"/unused/second".as_slice()
        ]
    );
    assert!(
        command
            .arguments
            .windows(2)
            .any(|pair| pair[0] == b"--cfg" && pair[1] == b"custom=\"value\"")
    );
    Ok(())
}

fn assert_override_execution(
    planner: &Planner<'_>,
    mut readiness: BuildGraph,
    native: usize,
) -> Result<()> {
    let configured = planner.scripts[native].context("missing configured script")?;
    assert!(planner.script_capture(native).is_err());
    assert!(planner.nodes[configured].deps.is_empty());
    let mut executed = 0;
    while let Some(index) = readiness.take_ready() {
        let prepared = planner.prepare(index)?;
        prepared.validate()?;
        for directory in &prepared.directories {
            fs::create_dir_all(directory.as_path())?;
        }
        match &prepared.action {
            PlanAction::CreateDirectory { path } => {
                fs::create_dir(path.as_path())?;
                assert_eq!(index, configured);
                assert_eq!(prepared.required_outputs.len(), 1);
                assert!(prepared.required_outputs[0].as_path().is_dir());
                planner.complete(index, PlanCompletion::Finished)?;
            }
            PlanAction::BuildScript { command, .. } => {
                assert_eq!(
                    command
                        .environment
                        .get(b"DEP_FIXTURE_TOKEN".as_slice())
                        .map(Vec::as_slice),
                    Some(b"configured".as_slice())
                );
                assert_eq!(
                    command
                        .environment
                        .get(b"CARGO_CFG_FEATURE".as_slice())
                        .map(Vec::as_slice),
                    Some(b"".as_slice())
                );
                let Action::Script { unit, .. } = planner.nodes[index].action else {
                    bail!("invalid fixture");
                };
                let state = planner.script_state(unit)?;
                let capture = planner.script_capture(unit)?;
                fs::create_dir_all(&state.out)?;
                fs::write(&capture.stdout, b"")?;
                fs::write(&capture.stderr, b"")?;
                planner.complete(
                    index,
                    PlanCompletion::BuildScript(sccache_build::ScriptCompletion {
                        tree: fs::File::open(&state.out)?,
                        stdout: fs::File::open(&capture.stdout)?,
                        stderr: fs::File::open(&capture.stderr)?,
                    }),
                )?;
                executed += 1;
            }
            PlanAction::Compile { command } => {
                let Action::Compile { unit, script, .. } = planner.nodes[index].action else {
                    bail!("invalid fixture");
                };
                if unit == native {
                    assert!(!script);
                    assert_override_command(command, planner, unit)?;
                }
                planner.complete(index, PlanCompletion::Finished)?;
            }
            _ => planner.complete(index, PlanCompletion::Finished)?,
        }
        readiness.complete(index)?;
    }
    assert!(readiness.is_complete());
    assert_eq!(executed, 1);
    Ok(())
}

#[test]
fn configured_scripts_prune_build_only_closure_and_supply_metadata() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    override_fixture(&root)?;
    let mut settings = Settings::default();
    let host = crate::CompilerIdentity::discover(&root, None, None)?
        .platforms(None, &settings)?
        .host
        .triple;
    let config = format!(
        r#"
[target.{host}.fixture]
rustc-env = {{ OVERRIDE = "configured" }}
token = "configured"
rustc-link-search = ["/unused/first", "native=relative", "/unused/second"]
rustc-link-lib = ["static=fixture"]
rustc-flags = "-L /unused/flags"
rustc-cfg = ['custom="value"']
"#
    );
    fs::create_dir(root.join(".cargo"))?;
    fs::write(root.join(".cargo/config.toml"), &config)?;
    assert_cargo_override_closure(&root)?;
    settings.document = toml::from_str(&config)?;
    let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
    let toolchain =
        crate::CompilerIdentity::discover(&root, None, None)?.platforms(None, &settings)?;
    let graph = fixture_graph(&root, &workspace, &toolchain)?;
    let options = PlanOptions::default();
    let selected = Planner::select(
        &graph,
        &workspace,
        &settings,
        &toolchain,
        &options,
        root.join("intermediate"),
        root.join("target"),
    )?;
    let active: BTreeSet<_> = selected
        .active_units()
        .map(|unit| graph.manifest(unit).package.name.as_str())
        .collect();
    assert_eq!(active, BTreeSet::from(["native", "override-app"]));
    let native = selected
        .active_units()
        .find(|&unit| graph.manifest(unit).package.name == "native")
        .context("missing native unit")?;
    let (planner, readiness) = selected.lower()?;
    assert_override_execution(&planner, readiness, native)?;
    Ok(())
}

#[test]
fn configured_scripts_are_selected_by_execution_domain_and_shared_by_platform() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    override_fixture(&root)?;
    let manifest = root.join("Cargo.toml");
    let mut definition = fs::read_to_string(&manifest)?;
    definition.push_str("\n[build-dependencies]\nnative={path='native'}\n");
    fs::write(&manifest, definition)?;
    let workspace = Workspace::discover(&manifest)?;
    let mut settings = Settings::default();
    let host = crate::CompilerIdentity::discover(&root, None, None)?
        .platforms(None, &settings)?
        .host
        .triple;
    let target = "wasm32-unknown-unknown";
    let config = format!(
        r#"
[target.{target}.fixture]
token = "target-only"
[target.'cfg(unix)'.fixture]
token = "not-a-triple-override"
"#
    );
    fs::create_dir(root.join(".cargo"))?;
    fs::write(root.join(".cargo/config.toml"), &config)?;
    assert_cargo_cross_override(&root, target)?;

    for explicit in [Some(OsStr::new(target)), None] {
        settings.document = if explicit.is_some() {
            toml::from_str(&config)?
        } else {
            toml::from_str(&format!("[target.{host}.fixture]\ntoken='shared'"))?
        };
        let toolchain =
            crate::CompilerIdentity::discover(&root, None, None)?.platforms(explicit, &settings)?;
        let graph = fixture_graph(&root, &workspace, &toolchain)?;
        let options = PlanOptions::default();
        let selected = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &options,
            root.join("intermediate"),
            root.join("target"),
        )?;
        assert_selected_domains(&selected, explicit.is_some())?;
    }
    Ok(())
}

fn assert_cargo_cross_override(root: &Path, target: &str) -> Result<()> {
    let home = root.join("oracle-home");
    fs::create_dir(&home)?;
    let oracle = crate::test_support::cargo_oracle(root, &home)?
        .args([
            "-Z",
            "unstable-options",
            "build",
            "--unit-graph",
            "--offline",
            "--target",
            target,
        ])
        .output()?;
    ensure!(
        oracle.status.success(),
        "Cargo cross-target unit graph: {}",
        String::from_utf8_lossy(&oracle.stderr)
    );
    let graph: serde_json::Value = serde_json::from_slice(&oracle.stdout)?;
    let units = graph["units"].as_array().context("missing Cargo units")?;
    let native: Vec<_> = units
        .iter()
        .filter(|unit| {
            unit["pkg_id"]
                .as_str()
                .is_some_and(|id| id.contains("/native#"))
                && unit["mode"] == "run-custom-build"
        })
        .collect();
    assert_eq!(native.len(), 2);
    assert!(native.iter().any(|unit| unit["platform"] == target
        && unit["dependencies"].as_array().is_some_and(Vec::is_empty)));
    assert!(native.iter().any(|unit| {
        unit["platform"].is_null()
            && unit["dependencies"]
                .as_array()
                .is_some_and(|deps| !deps.is_empty())
    }));

    Ok(())
}

fn assert_selected_domains(selected: &SelectedPlan<'_>, cross_target: bool) -> Result<()> {
    let configured = |domain| -> Result<&ScriptExecution> {
        let unit = selected
            .active_units()
            .find(|&unit| {
                selected.planner.graph.manifest(unit).package.name == "native"
                    && selected.planner.graph.units[unit].domain == domain
            })
            .context("missing native domain")?;
        let action = &selected.planner.nodes
            [selected.planner.scripts[unit].context("missing script action")?]
        .action;
        let Action::Script { execution, .. } = action else {
            bail!("invalid script action");
        };
        Ok(execution)
    };
    let host = configured(BuildDomain::Host)?;
    let target = configured(BuildDomain::Target)?;
    if cross_target {
        assert!(matches!(host, ScriptExecution::Process { .. }));
        assert!(
            matches!(target, ScriptExecution::Configured { output, .. } if output.metadata["token"] == "target-only")
        );
        assert!(
            selected
                .active_units()
                .any(|unit| selected.planner.graph.manifest(unit).package.name == "poison")
        );
    } else {
        let (
            ScriptExecution::Configured { output: host, .. },
            ScriptExecution::Configured { output: target, .. },
        ) = (host, target)
        else {
            bail!("missing same-platform overrides");
        };
        assert_eq!(host.metadata["token"], "shared");
        assert_eq!(host.metadata, target.metadata);
        assert_eq!(host.env, target.env);
        assert_eq!(host.cfg, target.cfg);
        assert!(
            !selected
                .active_units()
                .any(|unit| selected.planner.graph.manifest(unit).package.name == "poison")
        );
    }
    Ok(())
}

fn fixture_graph(root: &Path, workspace: &Workspace, toolchain: &Toolchain) -> Result<Graph> {
    let sources = Sources::new(
        workspace,
        Lockfile::load(&root.join("Cargo.lock"))?,
        None,
        root.join("sources"),
    );
    Graph::resolve(
        &sources,
        ResolveOptions {
            selected: workspace.defaults.clone(),
            features: BTreeSet::new(),
            default_features: true,
            all_features: false,
            dev_dependencies: false,
            host: toolchain.host.clone(),
            target: toolchain.target.clone(),
            source_jobs: std::num::NonZeroUsize::MIN,
        },
    )
}
