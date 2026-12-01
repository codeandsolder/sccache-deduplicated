//! Cargo's metadata lints observe the workspace, not just the current crate.
//! Ask Cargo which packages and targets exist and retain its observed manifest
//! and configuration inputs. Do not copy unselected workspace source trees.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use crate::compiler::discovery::DiscoveryPaths;

#[derive(Deserialize)]
struct Metadata {
    workspace_root: PathBuf,
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    manifest_path: PathBuf,
    targets: Vec<Target>,
    readme: Option<PathBuf>,
    license_file: Option<PathBuf>,
}

#[derive(Deserialize)]
struct Target {
    src_path: PathBuf,
}

pub(super) fn discover(
    cargo: &Path,
    cwd: &Path,
    environment: Vec<(OsString, OsString)>,
) -> Result<Vec<PathBuf>> {
    let private = tempfile::Builder::new()
        .prefix("sccache-cargo-workspace-")
        .tempdir()?;
    let mut environment = environment.into_iter().collect::<BTreeMap<_, _>>();
    // Match the native compiler's private HOME, not the user's persistent
    // Cargo cache, and keep the query non-networked.
    environment.insert("HOME".into(), private.path().as_os_str().into());
    let args = [
        "metadata",
        "--offline",
        "--no-deps",
        "--format-version",
        "1",
    ]
    .map(OsString::from);
    let (output, observed) =
        DiscoveryPaths::query(cargo, &args, cwd, &environment, private.path(), None)?;
    ensure!(
        output.status.success(),
        "Cargo workspace metadata discovery failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: Metadata =
        serde_json::from_slice(&output.stdout).context("decode Cargo workspace metadata")?;
    let mut files = BTreeSet::from([metadata.workspace_root.join("Cargo.toml"), cargo.to_owned()]);
    // Cargo may read manifests outside workspace membership (path dependencies
    // and inherited workspace fields), as well as ancestor configuration.
    files.extend(observed.files.into_iter().filter(|path| {
        matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("Cargo.toml" | "Cargo.lock")
        ) || (path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == ".cargo")
            && matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("config" | "config.toml")
            ))
    }));
    for package in metadata.packages {
        let directory = package
            .manifest_path
            .parent()
            .context("package manifest parent")?;
        files.extend(package.targets.into_iter().map(|target| target.src_path));
        files.extend(
            package
                .readme
                .into_iter()
                .chain(package.license_file)
                .map(|path| directory.join(path)),
        );
        files.insert(package.manifest_path);
    }
    // Cargo can report optional paths that do not currently exist.
    files.retain(|path| path.is_file());
    Ok(files.into_iter().collect())
}
