//! Scope stock Cargo's mutable freshness state to a workspace and its
//! effective final publication directory, even under a shared retention root.
use super::{
    cargo_command,
    publication::Operation,
    runtime_profile::{ConfigPriority, directory_queries, insert_config},
};
use anyhow::{Context, Result, ensure};
use serde::de::DeserializeOwned;
use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::Command,
};

const BUILD_DIR: &str = "CARGO_BUILD_BUILD_DIR";
const WORKSPACE: &str = "{workspace-path-hash}";
const PROBE: &str = "/__sccache_cargo_retention_probe__/{workspace-path-hash}";

fn partitioned(root: &Path) -> bool {
    use std::path::Component;
    // A template component is sufficient only if subsequent parent
    // components do not remove either part of Cargo's expanded hash.
    let mut found = false;
    let mut suffix_depth = 0usize;
    for component in root.components() {
        match component {
            Component::Normal(name) if name == WORKSPACE => {
                found = true;
                suffix_depth = 0;
            }
            Component::Normal(_) if found => suffix_depth += 1,
            Component::ParentDir if found => {
                if suffix_depth == 0 {
                    found = false;
                } else {
                    suffix_depth -= 1;
                }
            }
            _ => {}
        }
    }
    found
}

fn partition(root: &OsStr) -> PathBuf {
    let root = Path::new(root);
    if partitioned(root) {
        root.to_path_buf()
    } else {
        root.join(WORKSPACE)
    }
}

fn config_value(key: &str, value: &OsStr) -> Result<OsString> {
    Ok(format!(
        "{key}={}",
        toml::Value::String(
            value
                .to_str()
                .context("non-Unicode Cargo directory")?
                .into()
        )
    )
    .into())
}

fn json<T: DeserializeOwned>(
    args: Vec<OsString>,
    build_dir: Option<&OsStr>,
    target_dir: Option<&OsStr>,
) -> Result<T> {
    let mut command = cargo_command(args, None)?;
    if let Some(value) = build_dir {
        command.env(BUILD_DIR, value);
    } else {
        command.env_remove(BUILD_DIR);
    }
    if let Some(value) = target_dir {
        // Cargo's CARGO_TARGET_DIR outranks build.target-dir config; the
        // actual --target-dir option outranks both.
        command.env("CARGO_TARGET_DIR", value);
    }
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "Cargo retained-directory discovery failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).context("decode Cargo retained-directory discovery")
}

#[derive(serde::Deserialize)]
struct Metadata {
    build_directory: PathBuf,
    target_directory: PathBuf,
    workspace_root: PathBuf,
}

/// Cargo's freshness fingerprints assume the final target coordinate is
/// constant, including compile-time `CARGO_BIN_EXE` values. Hash the actual
/// absolute target path and workspace coordinate, not their contents. Both
/// the publication lock and its nested build tree must be workspace-owned.
fn scope_root(root: &Path, target: &Path, workspace: &Path) -> PathBuf {
    let target = blake3::hash(target.as_os_str().as_encoded_bytes());
    let workspace = blake3::hash(workspace.as_os_str().as_encoded_bytes());
    root.join(".sccache-retained")
        .join(target.to_hex().as_str())
        .join(workspace.to_hex().as_str())
}

#[derive(Default)]
pub(super) struct Retention {
    nested: Option<PathBuf>,
    pub(super) publication: Option<Operation>,
}

impl Retention {
    const fn nested(directory: Option<PathBuf>) -> Self {
        Self {
            nested: directory,
            publication: None,
        }
    }

    pub(super) fn configure(&self, command: &mut Command) {
        if let Some(directory) = &self.nested {
            command.env(BUILD_DIR, directory);
        }
    }
}

/// Resolve the original retention root using Cargo, before replacing the
/// final target selector. The new target determines the fingerprint scope,
/// not where the caller's persistent storage is allocated.
pub(super) fn prepare(
    args: &mut Vec<OsString>,
    leased: bool,
    inherited: Option<&OsStr>,
    execution: Option<&super::ExecutionRoots>,
) -> Result<Retention> {
    // The executing test binaries, build-script outputs and final aliases
    // must all be private. Even equal literal paths in different runtime
    // mounts do not make a shared retained test binary invocation-owned.
    if let Some(roots) = execution {
        let queries = directory_queries(args)?.context("missing execution directory selectors")?;
        let config = config_value("build.build-dir", roots.build.as_os_str())?;
        insert_config(args, queries.end, config, ConfigPriority::Override);
        return Ok(Retention::nested(Some(roots.nested.clone())));
    }
    // A genuinely invocation-owned lease has no earlier freshness state.
    if leased
        && inherited.is_none()
        && !args
            .iter()
            .take_while(|arg| *arg != "--")
            .any(|arg| arg == "--config" || arg.to_string_lossy().starts_with("--config="))
    {
        return Ok(Retention::default());
    }
    let Some(queries) = directory_queries(args)? else {
        // Opaque subcommands own any additional configuration they forward.
        return Ok(Retention::nested(inherited.map(partition)));
    };
    if leased && inherited.is_none() {
        if !queries.cli_config {
            return Ok(Retention::default());
        }
        // Only a CLI build-directory override can displace an owned lease.
        // Query the specific key with a probe; aggregate config omits env-only
        // keys. Cargo resolves relative config files at their actual origin.
        let mut config = queries.config;
        config.push("build.build-dir".into());
        if json::<String>(config, Some(OsStr::new(PROBE)), None)? == PROBE {
            return Ok(Retention::default());
        }
    }

    let mut metadata = queries.metadata;
    metadata.push("--no-deps".into());
    let metadata: Metadata = json(metadata, inherited, queries.target_dir.as_deref())?;
    let root = scope_root(
        &metadata.build_directory,
        &metadata.target_directory,
        &metadata.workspace_root,
    );
    let current = super::publication::current(&root);
    // Stock Cargo owns the complete current generation. Recursive Cargo
    // has an independent workspace lock beneath it, so full clean reclaims
    // both primary and nested output without duplicating Cargo's grammar.
    let config = config_value("build.build-dir", current.as_os_str())?;
    let publication = match super::command_index(args).and_then(|index| args[index].to_str()) {
        Some("clean") if !queries.dry_run => Some(Operation::Clean(root)),
        Some("clean" | "metadata") | None => None,
        Some(_) => Some(Operation::Build(root)),
    };
    insert_config(args, queries.end, config, ConfigPriority::Override);
    Ok(Retention {
        nested: Some(current.join("nested").join(WORKSPACE)),
        publication,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn retained_root_is_partitioned_once() {
        for root in ["/retained", "relative/retained", "/retained with spaces"] {
            let partitioned = partition(OsStr::new(root));
            assert_eq!(partitioned, Path::new(root).join(WORKSPACE));
            assert_eq!(partition(partitioned.as_os_str()), partitioned);
        }
        let nested = Path::new("/retained/{workspace-path-hash}/nested");
        assert_eq!(partition(nested.as_os_str()), nested);
        let escaped = Path::new("/retained/{workspace-path-hash}/../..");
        assert_eq!(partition(escaped.as_os_str()), escaped.join(WORKSPACE));
    }

    fn resolve_retention(
        channel: &str,
        workspace: &Path,
        leased: bool,
        cli: Vec<OsString>,
        env: Option<&OsStr>,
        target: &Path,
    ) -> Result<PathBuf> {
        // Query a real explicit target selector. CARGO_TARGET_DIR has
        // higher precedence than build.target-dir, including the CI
        // job's ambient environment.
        let target = target.to_owned();
        let mut args = vec![
            format!("+{channel}").into(),
            "check".into(),
            "--offline".into(),
            "--manifest-path".into(),
            workspace.join("Cargo.toml").into_os_string(),
            "--target-dir".into(),
            target.clone().into_os_string(),
        ];
        args.extend(cli);
        let dir = prepare(&mut args, leased, env, None)?;
        // Read Cargo's own interpretation of the resulting config;
        // metadata accepts CARGO_TARGET_DIR rather than --target-dir.
        args.drain(5..7);
        args[1] = "metadata".into();
        args.extend(["--no-deps".into(), "--format-version=1".into()]);
        let mut command = cargo_command(args, None)?;
        command.env_remove(BUILD_DIR);
        command.env("CARGO_TARGET_DIR", target);
        dir.configure(&mut command);
        let output = command.output()?;
        ensure!(
            output.status.success(),
            "Cargo metadata: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let metadata: Metadata = serde_json::from_slice(&output.stdout)?;
        Ok(metadata.build_directory)
    }

    #[test]
    fn exclusive_execution_uses_compile_only_build_coordinate() -> Result<()> {
        use super::super::{ScratchLayout, ScratchLease};

        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let lease = ScratchLease::create(root, ScratchLayout::RuntimePrimary)?;
        let roots = lease.execution_roots();
        let mut nested_dirs = Vec::new();
        for name in ["first", "relocated"] {
            let workspace = root.join(name);
            fs::create_dir_all(workspace.join("src"))?;
            fs::write(
                workspace.join("Cargo.toml"),
                "[package]\nname='execution-coordinate-oracle'\nversion='0.1.0'\nedition='2024'\n[workspace]\n",
            )?;
            fs::write(workspace.join("src/lib.rs"), "pub fn example() {}")?;
            let args = || {
                vec![
                    "metadata".into(),
                    "--offline".into(),
                    "--no-deps".into(),
                    "--format-version=1".into(),
                ]
            };
            let query = |mut command: Command| -> Result<Metadata> {
                let output = command.current_dir(&workspace).output()?;
                ensure!(
                    output.status.success(),
                    "Cargo metadata: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                Ok(serde_json::from_slice(&output.stdout)?)
            };
            let build = query(cargo_command(args(), Some(&lease))?)?;
            let mut execution_args = args();
            let retained = root.join("caller-retained");
            execution_args.extend([
                "--config".into(),
                config_value("build.build-dir", retained.as_os_str())?,
            ]);
            let retention = prepare(
                &mut execution_args,
                true,
                Some(retained.as_os_str()),
                Some(&roots),
            )?;
            let mut execution = cargo_command(execution_args, Some(&lease))?;
            retention.configure(&mut execution);
            let execution = query(execution)?;
            assert_eq!(execution.build_directory, build.build_directory);
            assert!(!execution.build_directory.starts_with(&retained));
            assert_ne!(roots.target, execution.build_directory);
            assert!(retention.publication.is_none());
            let mut nested = cargo_command(args(), None)?;
            retention.configure(&mut nested);
            let nested = query(nested)?;
            assert_ne!(nested.build_directory, execution.build_directory);
            nested_dirs.push(nested.build_directory);
        }
        assert_ne!(nested_dirs[0], nested_dirs[1]);
        Ok(())
    }

    #[test]
    fn stock_cargo_clean_recovers_and_reclaims_complete_generation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        fs::create_dir_all(workspace.join("src"))?;
        fs::write(
            workspace.join("Cargo.toml"),
            "[package]\nname='clean-oracle'\nversion='0.1.0'\nedition='2024'\n[workspace]\n",
        )?;
        fs::write(workspace.join("src/lib.rs"), "pub fn example() {}")?;
        let pin: toml::Value = toml::from_str(include_str!("../../rust-toolchain.toml"))?;
        let channel = pin["toolchain"]["channel"]
            .as_str()
            .context("missing toolchain")?;
        let target = root.join("target");
        for storage in [&root.join("external"), &target] {
            let build = resolve_retention(
                channel,
                &workspace,
                false,
                Vec::new(),
                Some(storage.as_os_str()),
                &target,
            )?;
            let scope = build.parent().context("missing generation parent")?;
            let run_clean = |extra: &[&str]| -> Result<()> {
                let mut args = vec![
                    format!("+{channel}").into(),
                    "clean".into(),
                    "--offline".into(),
                    "--manifest-path".into(),
                    workspace.join("Cargo.toml").into_os_string(),
                    "--target-dir".into(),
                    target.clone().into_os_string(),
                ];
                args.extend(extra.iter().copied().map(OsString::from));
                let retention = prepare(&mut args, false, Some(storage.as_os_str()), None)?;
                let mut command = cargo_command(args, None)?;
                command.env("CARGO_TARGET_DIR", &target);
                retention.configure(&mut command);
                let code = if let Some(operation) = retention.publication {
                    operation.execute(command)?
                } else {
                    super::super::exit_code(command.status()?)?
                };
                assert_eq!(code, 0);
                Ok(())
            };
            // Valid stock Cargo roots with a committed nested artifact and
            // an interrupted replacement. No compiler is needed to exercise
            // Cargo's actual cleanup behavior.
            fs::create_dir_all(build.join("nested/debug"))?;
            fs::create_dir_all(target.join("doc"))?;
            for dir in [&build, &target] {
                fs::write(
                    dir.join("CACHEDIR.TAG"),
                    "Signature: 8a477f597d28d172789f06886806bc55\n",
                )?;
            }
            fs::write(build.join("nested/debug/witness"), b"committed")?;
            fs::write(target.join("doc/witness"), b"docs")?;
            fs::rename(&build, scope.join("previous"))?;
            fs::create_dir(&build)?;
            fs::write(
                build.join("CACHEDIR.TAG"),
                "Signature: 8a477f597d28d172789f06886806bc55\n",
            )?;
            fs::write(build.join("interrupted"), b"partial")?;
            fs::File::create_new(scope.join(".pending"))?;

            for flag in ["--dry-run", "-vn"] {
                run_clean(&[flag])?;
                assert!(scope.join(".pending").is_file());
                assert!(build.join("interrupted").is_file());
                assert!(scope.join("previous/nested/debug/witness").is_file());
            }

            run_clean(&["--doc"])?;
            assert!(!scope.join(".pending").exists());
            assert!(!scope.join("previous").exists());
            assert!(!build.join("interrupted").exists());
            assert_eq!(fs::read(build.join("nested/debug/witness"))?, b"committed");
            assert!(!target.join("doc/witness").exists());

            run_clean(&[])?;
            assert!(!build.exists());
            assert!(!target.exists());
            assert!(!scope.join("previous").exists());
            assert!(!scope.join(".pending").exists());
        }
        Ok(())
    }

    #[test]
    fn stock_cargo_retention_honors_config_origins_and_cli_precedence() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let mut workspaces = Vec::new();
        for name in ["first", "second"] {
            let workspace = root.join(name);
            fs::create_dir_all(workspace.join("src"))?;
            fs::write(
                workspace.join("Cargo.toml"),
                "[package]\nname = \"retention-oracle\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace]\n",
            )?;
            fs::write(workspace.join("src/lib.rs"), "pub fn example() {}")?;
            workspaces.push(workspace);
        }
        let pin: toml::Value = toml::from_str(include_str!("../../rust-toolchain.toml"))?;
        let channel = pin["toolchain"]["channel"]
            .as_str()
            .context("missing toolchain")?;
        let config_dir = root.join("config/.cargo");
        fs::create_dir_all(&config_dir)?;
        let config_file = config_dir.join("retained.toml");
        fs::write(&config_file, "[build]\nbuild-dir = \"shared\"\n")?;
        let base = root.join("config/shared");
        let inherited = root.join("inherited");

        let public = root.join("public-target");
        let resolve = |workspace: &Path,
                       leased: bool,
                       cli: Vec<OsString>,
                       env: Option<&OsStr>,
                       target: Option<&Path>| {
            resolve_retention(
                channel,
                workspace,
                leased,
                cli,
                env,
                target.unwrap_or(&public),
            )
        };

        let mut selected = Vec::new();
        for workspace in &workspaces {
            let via_file = resolve(
                workspace,
                true,
                vec!["--config".into(), config_file.clone().into_os_string()],
                None,
                None,
            )?;
            assert!(via_file.starts_with(&base));
            let via_cli = resolve(
                workspace,
                false,
                vec![
                    "--config".into(),
                    config_value("build.build-dir", base.as_os_str())?,
                ],
                Some(inherited.as_os_str()),
                None,
            )?;
            assert_eq!(via_cli, via_file);
            let via_env = resolve(workspace, false, Vec::new(), Some(base.as_os_str()), None)?;
            assert_eq!(via_env, via_file);
            let via_unrelated = resolve(
                workspace,
                false,
                vec!["--config".into(), "net.offline=true".into()],
                Some(base.as_os_str()),
                None,
            )?;
            assert_eq!(via_unrelated, via_file);
            let private = root.join("execution-target");
            let via_alternate = resolve(
                workspace,
                false,
                Vec::new(),
                Some(base.as_os_str()),
                Some(&private),
            )?;
            let via_alternate_cli = resolve(
                workspace,
                true,
                vec!["--config".into(), config_file.clone().into_os_string()],
                None,
                Some(&private),
            )?;
            assert_eq!(via_alternate, via_alternate_cli);
            assert_ne!(via_alternate, via_file);
            assert_eq!(
                via_alternate,
                resolve(
                    workspace,
                    false,
                    Vec::new(),
                    Some(base.as_os_str()),
                    Some(&private)
                )?
            );
            selected.push(via_file);
        }
        assert_ne!(selected[0], selected[1]);
        Ok(())
    }
}
