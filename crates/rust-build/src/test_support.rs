//! Independent Cargo format and semantic oracles. These helpers are test-only;
//! no Cargo process participates in native resolution or planning.
use anyhow::{Result, ensure};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Resolve the test process's installed compiler only for independent oracles.
pub(crate) fn rustc() -> Result<PathBuf> {
    static COMPILER: std::sync::OnceLock<Result<PathBuf, String>> = std::sync::OnceLock::new();
    COMPILER
        .get_or_init(|| {
            let resolve = || -> Result<PathBuf> {
                let output = Command::new("rustc").arg("--print=sysroot").output()?;
                ensure!(output.status.success(), "locate test compiler");
                let compiler = PathBuf::from(std::str::from_utf8(&output.stdout)?.trim())
                    .join("bin")
                    .join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
                ensure!(compiler.is_file(), "test compiler installation missing");
                Ok(compiler)
            };
            resolve().map_err(|error| format!("{error:#}"))
        })
        .clone()
        .map_err(anyhow::Error::msg)
}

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

/// Build a deterministic fixture receipt from the actual source tree. No
/// archive or daemon lease is fabricated by production source acquisition.
pub fn registry_projection(
    root: &Path,
    request: &crate::RegistryRequest,
) -> Result<sccache_build::RegistryProjection> {
    use sccache_build::{
        BlobRef, ContentId, PackageReceipt, PackageSource, RegistryProjection, RetainedPackage,
        TreeEntry, TreeManifest, TreeMetadata, TreePath, wire::Ticket,
    };
    use std::collections::BTreeMap;
    let root = root.canonicalize()?;
    let parent = root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("fixture root has no parent"))?;
    let mut entries = BTreeMap::new();
    let mut pending = vec![root.clone()];
    while let Some(path) = pending.pop() {
        let relative = TreePath::new(
            path.strip_prefix(parent)?
                .as_os_str()
                .as_encoded_bytes()
                .to_vec(),
        )?;
        let entry = if path.is_dir() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
            TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY)
        } else {
            let bytes = fs::read(&path)?;
            TreeEntry::File {
                blob: BlobRef {
                    id: ContentId::of(&bytes),
                    size: bytes.len() as u64,
                },
                metadata: TreeMetadata::compiler_file(0o644),
            }
        };
        entries.insert(relative, entry);
    }
    let manifest = TreeManifest {
        root: TreeMetadata::COMPILER_DIRECTORY,
        entries,
    };
    let identity = request.archive().identity();
    let receipt = PackageReceipt {
        source: PackageSource { identity, size: 1 },
        tree: manifest.id()?,
    };
    let session = Ticket(ContentId::of(parent.as_os_str().as_encoded_bytes()).0);
    RegistryProjection::new(
        root,
        session,
        RetainedPackage { receipt, manifest },
        identity,
        request.archive().stem(),
    )
}
