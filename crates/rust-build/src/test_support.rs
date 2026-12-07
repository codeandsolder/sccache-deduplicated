//! Independent Cargo format and semantic oracles. These helpers are test-only;
//! no Cargo process participates in native resolution or planning.
use anyhow::{Result, ensure};
use std::{
    fs,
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

pub fn git_at(root: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "user.name=Audit",
            "-c",
            "user.email=audit@example.invalid",
        ])
        .args(args)
        .output()?;
    ensure!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub fn commit_all(root: &Path) -> Result<String> {
    git_at(root, &["add", "."])?;
    git_at(root, &["commit", "--quiet", "-m", "fixture"])?;
    git_at(root, &["rev-parse", "HEAD"])
}

pub fn add_gitlink(root: &Path, name: &str, path: &str, url: &str, commit: &str) -> Result<()> {
    git_at(
        root,
        &[
            "config",
            "--file",
            ".gitmodules",
            &format!("submodule.{name}.path"),
            path,
        ],
    )?;
    git_at(
        root,
        &[
            "config",
            "--file",
            ".gitmodules",
            &format!("submodule.{name}.url"),
            url,
        ],
    )?;
    git_at(
        root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{commit},{path}"),
        ],
    )?;
    // Match a real checkout's empty gitlink directory so git add does
    // not interpret the deliberately unmaterialized link as a deletion.
    fs::create_dir_all(root.join(path))?;
    Ok(())
}
