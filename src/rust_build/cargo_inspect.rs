//! Package-manager inspection tools only. Ordinary compiler planning and
//! execution never invoke Cargo; callers own the managed installation lease.
use super::{Mode, RustBuildArgs, frontend_environment, managed_toolchain};
use anyhow::{Context, Result};
use sccache_rust_build::{Settings, settings};
use std::{os::unix::process::ExitStatusExt as _, path::Path, process::Command};

pub(super) fn installation(
    args: &RustBuildArgs,
    cwd: &Path,
    import: Option<&Path>,
) -> Result<managed_toolchain::Installation> {
    let settings = Settings::load(cwd, import)?;
    managed_toolchain::select(args, cwd, &settings, args.offline)?
        .context("Cargo inspection requires a managed Rust installation")
}

pub(super) fn command(installation: &Path) -> Result<Command> {
    let root = installation.canonicalize()?;
    let mut command = Command::new(settings::installation_tool(&root, "cargo")?);
    command
        .env_clear()
        .envs(frontend_environment(std::env::vars_os().collect()))
        .env("RUSTC", settings::installation_tool(&root, "rustc")?);
    Ok(command)
}

/// A public resolved graph outlives the native build namespace. Let the
/// selected release resolve directly into its caller-visible source cache;
/// do not first acquire a second graph or export temporary FUSE paths.
pub(super) fn inspect(
    args: &RustBuildArgs,
    installation: &Path,
    import: Option<&Path>,
) -> Result<i32> {
    let mut cmd = command(installation)?;
    let mode = match args.mode {
        Mode::Metadata => {
            cmd.args(["metadata", "--format-version", "1"]);
            for platform in args.filter_platform.iter().chain(args.target.iter()) {
                cmd.arg("--filter-platform").arg(platform);
            }
            "metadata"
        }
        Mode::Tree => {
            cmd.arg("tree");
            args.tree.append(&mut cmd, args);
            "tree"
        }
        _ => anyhow::bail!("only read-only Cargo inspection modes may run here"),
    };
    if let Some(color) = args.color {
        cmd.arg("--color").arg(color.as_str());
    }
    if let Some(home) = import {
        cmd.env("CARGO_HOME", home);
    }
    if let Some(target) = &args.target_dir {
        cmd.env("CARGO_TARGET_DIR", target);
    }
    if let Some(path) = &args.manifest_path {
        cmd.arg("--manifest-path").arg(path);
    }
    if !args.features.is_empty() {
        cmd.arg("--features").arg(args.features.join(","));
    }
    for (enabled, arg) in [
        (args.all_features, "--all-features"),
        (args.no_default_features, "--no-default-features"),
        // Inspecting a tree must never create or rewrite the caller's lockfile.
        (args.locked || args.mode == Mode::Tree, "--locked"),
        (args.offline, "--offline"),
    ] {
        if enabled {
            cmd.arg(arg);
        }
    }
    for _ in 0..args.verbose {
        cmd.arg("-v");
    }
    let status = cmd.status().with_context(|| format!("run pinned Cargo {mode}"))?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}
