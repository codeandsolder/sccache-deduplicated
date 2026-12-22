//! Package-manager inspection tools only. Ordinary compiler planning and
//! execution never invoke Cargo; callers own the managed installation lease.
use anyhow::Result;
use sccache_rust_build::settings;
use std::{path::Path, process::Command};

pub(super) fn command(installation: &Path) -> Result<Command> {
    let root = installation.canonicalize()?;
    let mut command = Command::new(settings::installation_tool(&root, "cargo")?);
    command.env("RUSTC", settings::installation_tool(&root, "rustc")?);
    Ok(command)
}
