//! Dashboard asset generation identity, separate from the product revision.
#[path = "source_digest.rs"]
mod source_digest;

use std::{io, path::Path};

pub const INPUTS: &[&str] = &[
    "build.rs",
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "src",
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

pub fn generation(root: &Path) -> io::Result<String> {
    Ok(format!(
        "sccache-dashboard-generation-v1:{}",
        source_digest::digest(root, INPUTS)?
    ))
}
