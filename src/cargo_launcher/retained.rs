//! Scope stock Cargo's mutable freshness state to a workspace and its
//! effective final publication directory, even under a shared retention root.
use super::{cargo_command, runtime_profile::directory_queries};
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
    pub(super) publication: Option<PathBuf>,
}

impl Retention {
    fn nested(directory: Option<PathBuf>) -> Self {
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

/// Install the current scope as an invocation-only CLI selection. Raw
/// recursive Cargo inherits a distinct workspace-partitioned tree, so it
/// cannot mutate or lock the caller's current fingerprint state.
fn install_scope(args: &mut Vec<OsString>, end: usize, root: &Path) -> Result<PathBuf> {
    let current = root.join(WORKSPACE);
    let config = config_value("build.build-dir", current.as_os_str())?;
    args.splice(end..end, ["--config".into(), config]);
    Ok(root.join("nested").join(WORKSPACE))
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
        return Ok(Retention::nested(Some(install_scope(
            args,
            queries.end,
            &roots.build,
        )?)));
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
    let primary = current.join("primary");
    let config = config_value("build.build-dir", primary.as_os_str())?;
    let builds = super::command_index(args)
        .is_some_and(|index| !matches!(args[index].to_str(), Some("clean" | "metadata")));
    args.splice(queries.end..queries.end, ["--config".into(), config]);
    Ok(Retention {
        nested: Some(current.join("nested").join(WORKSPACE)),
        publication: builds.then_some(root),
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
