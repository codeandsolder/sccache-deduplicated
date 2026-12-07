//! Independent Cargo format and semantic oracles. These helpers are test-only;
//! no Cargo process participates in native resolution or planning.
use anyhow::{Result, ensure};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

pub fn cargo_oracle(workspace: &Path, home: &Path) -> Result<Command> {
    let sysroot = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()?;
    ensure!(sysroot.status.success(), "locate pinned Cargo oracle");
    let bin = PathBuf::from(std::str::from_utf8(&sysroot.stdout)?.trim()).join("bin");
    let cargo = bin.join(format!("cargo{}", std::env::consts::EXE_SUFFIX));
    let real = bin.join(format!("cargo.real{}", std::env::consts::EXE_SUFFIX));
    let cargo = if real.is_file() { real } else { cargo };
    let mut command = Command::new(cargo);
    command
        .current_dir(workspace)
        .env_clear()
        .env("HOME", home)
        .env("CARGO_HOME", home)
        .env(
            "RUSTC",
            bin.join(format!("rustc{}", std::env::consts::EXE_SUFFIX)),
        );
    Ok(command)
}
