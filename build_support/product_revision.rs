//! Source identity for the full sccache executable, including native Cargo planning.
#[path = "../crates/scheduler-dashboard/src/source_digest.rs"]
mod source_digest;

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

pub const INPUTS: &[&str] = &[
    "build.rs",
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "src",
    "build_support",
    "crates/rust-build/Cargo.toml",
    "crates/rust-build/src",
    "crates/build-runtime/Cargo.toml",
    "crates/build-runtime/src",
    "crates/cluster-identity/Cargo.toml",
    "crates/cluster-identity/src",
    "crates/peer-identity/Cargo.toml",
    "crates/peer-identity/src",
    "crates/scheduler-dashboard/Cargo.toml",
    "crates/scheduler-dashboard/build.rs",
    "crates/scheduler-dashboard/src",
    "scripts/build-scheduler-dashboard.sh",
    "scripts/repository-rust-toolchain",
    "scripts/publish-dashboard-assets.sh",
    "contrib/codeandsolder/release-protocol.env",
];

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).ok())
        .flatten()
        .map(|value| value.trim().to_owned())
}

fn valid_revision(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn watch(path: &Path) {
    println!("cargo:rerun-if-changed={}", path.display());
}

fn git_path(root: &Path, name: &str, watch_parent: bool) {
    if let Some(path) = git(
        root,
        &["rev-parse", "--path-format=absolute", "--git-path", name],
    ) {
        let path = PathBuf::from(path);
        if path.exists() {
            watch(&path);
        } else if watch_parent
            && let Some(parent) = path.ancestors().skip(1).find(|parent| parent.exists())
        {
            // A new loose ref can replace a packed ref.
            watch(parent);
        }
    }
}

pub fn revision(root: &Path) -> io::Result<String> {
    let archive_path = root.join("source-revision");
    watch(&archive_path);
    // Prefer a real checkout over a potentially locally edited archive marker.
    // Git archives expand the placeholder and may themselves be nested in a
    // different repository, so the top-level directory must match exactly.
    let checkout = git(root, &["rev-parse", "--show-toplevel"])
        .and_then(|top| Path::new(&top).canonicalize().ok())
        .is_some_and(|top| top == root);
    if !checkout {
        let archive = fs::read_to_string(&archive_path)?;
        return Ok(if valid_revision(archive.trim()) {
            archive.trim().to_owned()
        } else {
            "unknown".into()
        });
    }
    for name in ["HEAD", "index", "packed-refs"] {
        git_path(root, name, false);
    }
    if let Some(reference) = git(root, &["symbolic-ref", "-q", "HEAD"]) {
        git_path(root, &reference, true);
    }
    let Some(sha) = git(root, &["rev-parse", "--verify", "HEAD"]).filter(|sha| valid_revision(sha))
    else {
        return Ok("unknown".into());
    };
    let mut args = vec![
        "--no-optional-locks",
        "status",
        "--porcelain",
        "--untracked-files=normal",
        "--",
    ];
    args.extend_from_slice(INPUTS);
    let dirty = git(root, &args).is_none_or(|status| !status.is_empty());
    if dirty {
        let digest = source_digest::digest(root, INPUTS)?;
        Ok(format!("{sha}-dirty-{digest}"))
    } else {
        Ok(sha)
    }
}
