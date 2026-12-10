//! Keep stock Cargo's mutable freshness state local to a workspace even
//! when the caller selects a shared retention root.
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
struct Configuration {
    build: Option<Build>,
}

#[derive(serde::Deserialize)]
struct Build {
    #[serde(rename = "build-dir")]
    directory: Option<String>,
}

#[derive(serde::Deserialize)]
struct Metadata {
    build_directory: PathBuf,
}

/// Resolve CLI overrides with Cargo itself. Config files have a different
/// relative-path origin from inline CLI assignments; do not guess it.
pub(super) fn prepare(
    args: &mut Vec<OsString>,
    leased: bool,
    inherited: Option<&OsStr>,
) -> Result<Option<PathBuf>> {
    let normal = inherited.map(partition);
    let managed_default = leased || inherited.is_some();
    if managed_default
        && !args
            .iter()
            .take_while(|arg| *arg != "--")
            .any(|arg| arg == "--config" || arg.to_string_lossy().starts_with("--config="))
    {
        return Ok(normal);
    }
    let Some(queries) = directory_queries(args)? else {
        return Ok(normal);
    };
    if managed_default && !queries.cli_config {
        return Ok(normal);
    }

    // Only an actual CLI build-dir override can displace an inherited or
    // leased directory. A probe distinguishes that case from project config.
    let configured = if managed_default {
        // Cargo's aggregate config dump omits env-only keys. Query this
        // specific key when the probe guarantees that it exists.
        let mut config = queries.config;
        config.push("build.build-dir".into());
        Some(json::<String>(config, Some(OsStr::new(PROBE)), None)?)
    } else {
        let configuration: Configuration = json(queries.config, None, None)?;
        configuration.build.and_then(|build| build.directory)
    };
    if configured.as_deref() == Some(PROBE) {
        return Ok(normal);
    }
    if configured
        .as_deref()
        .is_some_and(|value| partitioned(Path::new(value)))
    {
        return Ok(normal);
    }

    let mut metadata = queries.metadata;
    metadata.push("--no-deps".into());
    let metadata: Metadata = json(metadata, inherited, queries.target_dir.as_deref())?;
    let directory = partition(metadata.build_directory.as_os_str());
    if queries.cli_config {
        // Preserve the actual CLI's precedence, including external Cargo
        // subcommands which forward their own CLI configuration to Cargo.
        let config = config_value("build.build-dir", directory.as_os_str())?;
        args.splice(queries.end..queries.end, ["--config".into(), config]);
    }
    Ok(Some(directory))
}

pub(super) fn configure(command: &mut Command, directory: Option<&Path>) {
    if let Some(directory) = directory {
        command.env(BUILD_DIR, directory);
    }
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

        let resolve = |workspace: &Path,
                       leased: bool,
                       cli: Vec<OsString>,
                       env: Option<&OsStr>|
         -> Result<PathBuf> {
            let mut args = vec![
                format!("+{channel}").into(),
                "metadata".into(),
                "--format-version=1".into(),
                "--no-deps".into(),
                "--offline".into(),
                "--manifest-path".into(),
                workspace.join("Cargo.toml").into_os_string(),
            ];
            args.extend(cli);
            let dir = prepare(&mut args, leased, env)?;
            let mut command = cargo_command(args, None)?;
            command.env_remove(BUILD_DIR);
            configure(&mut command, dir.as_deref());
            let output = command.output()?;
            ensure!(
                output.status.success(),
                "Cargo metadata: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let metadata: Metadata = serde_json::from_slice(&output.stdout)?;
            Ok(metadata.build_directory)
        };

        let mut selected = Vec::new();
        for workspace in &workspaces {
            let via_file = resolve(
                workspace,
                true,
                vec!["--config".into(), config_file.clone().into_os_string()],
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
            )?;
            assert_eq!(via_cli, via_file);
            let via_env = resolve(workspace, false, Vec::new(), Some(base.as_os_str()))?;
            assert_eq!(via_env, via_file);
            let via_unrelated = resolve(
                workspace,
                false,
                vec!["--config".into(), "net.offline=true".into()],
                Some(base.as_os_str()),
            )?;
            assert_eq!(via_unrelated, via_file);
            selected.push(via_file);
        }
        assert_ne!(selected[0], selected[1]);
        Ok(())
    }
}
