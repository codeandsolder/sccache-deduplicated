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

use crate::{compiler::discovery::DiscoveryPaths, util::Digest};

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

/// Cargo metadata discovers target paths from filesystem presence, while the
/// compiler separately discovers the contents it actually consumes.
#[derive(Default)]
pub(super) struct Inputs {
    root: PathBuf,
    pub files: Vec<PathBuf>,
    pub targets: Vec<PathBuf>,
}

impl Inputs {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.targets.is_empty()
    }

    pub fn hash_targets(&self, digest: &mut Digest) {
        if self.targets.is_empty() {
            return;
        }
        digest.delimiter(b"cargo-metadata-target-presence-v1");
        digest.update(&(self.targets.len() as u128).to_le_bytes());
        for target in &self.targets {
            let path = target.strip_prefix(&self.root).unwrap_or(target);
            crate::compiler::c::hash_length_prefixed(digest, path.as_os_str().as_encoded_bytes());
        }
    }

    /// The same physical file may be discovered through a different alias
    /// or be covered by an explicitly declared directory. Content inputs
    /// always take precedence over a metadata-only presence marker.
    pub fn add_presence_files<'a>(
        &self,
        generated: &mut BTreeMap<PathBuf, Vec<u8>>,
        content: impl IntoIterator<Item = &'a PathBuf>,
    ) -> Result<()> {
        if self.targets.is_empty() {
            return Ok(());
        }
        let mut files = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for path in content {
            let physical = path.canonicalize()?;
            if physical.is_dir() {
                directories.insert(physical);
            } else {
                files.insert(physical);
            }
        }
        for target in &self.targets {
            let physical = target.canonicalize()?;
            if !files.contains(&physical)
                && !directories
                    .iter()
                    .any(|directory| physical.starts_with(directory))
            {
                generated.entry(physical).or_default();
            }
        }
        Ok(())
    }
}

pub(super) fn discover(
    cargo: &Path,
    cwd: &Path,
    environment: Vec<(OsString, OsString)>,
) -> Result<Inputs> {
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
    let mut targets = BTreeSet::new();
    for package in metadata.packages {
        let directory = package
            .manifest_path
            .parent()
            .context("package manifest parent")?;
        targets.extend(package.targets.into_iter().map(|target| target.src_path));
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
    targets.retain(|path| path.is_file());
    // If Cargo itself opens a target, retain its content rather than
    // assuming that every target in every Cargo version is presence-only.
    let opened = observed
        .opened_files
        .iter()
        .filter_map(|path| path.canonicalize().ok())
        .collect::<BTreeSet<_>>();
    for target in &targets {
        if opened.contains(&target.canonicalize()?) {
            files.insert(target.clone());
        }
    }
    Ok(Inputs {
        root: metadata.workspace_root,
        files: files.into_iter().collect(),
        targets: targets.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn metadata_target_identity_tracks_presence_not_contents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let target = root.join("sibling/src/lib.rs");
        fs::create_dir_all(target.parent().context("target parent")?)?;
        fs::write(&target, b"pub fn first() {}")?;
        let mut inputs = Inputs {
            root: root.to_owned(),
            targets: vec![target.clone()],
            ..Default::default()
        };
        let key = |inputs: &Inputs| {
            let mut digest = Digest::new();
            inputs.hash_targets(&mut digest);
            digest.finish()
        };
        let before = key(&inputs);
        fs::write(&target, b"pub fn second() {}")?;
        assert_eq!(before, key(&inputs));
        let mut generated = BTreeMap::new();
        inputs.add_presence_files(&mut generated, [])?;
        assert_eq!(generated.get(&target.canonicalize()?), Some(&Vec::new()));
        inputs.targets.push(root.join("sibling/src/main.rs"));
        assert_ne!(before, key(&inputs));
        Ok(())
    }

    #[test]
    fn independently_consumed_target_aliases_and_directories_retain_contents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let dir = root.join("src");
        fs::create_dir(&dir)?;
        let target = dir.join("lib.rs");
        fs::write(&target, b"real input")?;
        let alias = root.join("alias.rs");
        symlink(&target, &alias)?;
        let inputs = Inputs {
            root: root.to_owned(),
            targets: vec![target],
            ..Default::default()
        };
        for content in [&alias, &dir] {
            let mut generated = BTreeMap::new();
            inputs.add_presence_files(&mut generated, [content])?;
            assert!(generated.is_empty());
        }
        Ok(())
    }
}
