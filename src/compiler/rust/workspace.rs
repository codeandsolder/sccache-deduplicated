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

use crate::{
    compiler::{c::hash_length_prefixed, discovery::DiscoveryPaths},
    util::Digest,
};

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

/// Cargo metadata observes the presence of targets and package documentation.
///
/// The compiler separately discovers the contents it actually consumes.
#[derive(Default)]
pub(super) struct Inputs {
    root: PathBuf,
    toolchain_files: BTreeSet<PathBuf>,
    pub files: Vec<PathBuf>,
    pub presence_paths: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
}

impl Inputs {
    pub const fn is_empty(&self) -> bool {
        self.files.is_empty() && self.presence_paths.is_empty() && self.directories.is_empty()
    }

    /// The metadata query must still see these paths at their original
    /// locations. Cargo itself is independently packaged with the toolchain.
    fn physical_files(&self) -> impl Iterator<Item = &Path> {
        self.files
            .iter()
            .filter(|path| !self.toolchain_files.contains(*path))
            .map(PathBuf::as_path)
    }

    pub fn physical_paths(&self) -> impl Iterator<Item = &Path> {
        std::iter::once(self.root.as_path())
            .chain(self.physical_files())
            .chain(self.presence_paths.iter().map(PathBuf::as_path))
            .chain(self.directories.iter().map(PathBuf::as_path))
    }

    pub fn hash_identity(&self, digest: &mut Digest) {
        if self.is_empty() {
            return;
        }
        // Cargo runs in the literal workspace namespace. External manifests
        // and configurations are not interchangeable with equally sized
        // graphs at different physical paths.
        digest.delimiter(b"cargo-metadata-physical-graph-v1");
        hash_length_prefixed(digest, self.root.as_os_str().as_encoded_bytes());
        digest.update(&(self.physical_files().count() as u128).to_le_bytes());
        for path in self.physical_files() {
            hash_length_prefixed(digest, path.as_os_str().as_encoded_bytes());
        }
        digest.delimiter(b"cargo-metadata-path-presence-v2");
        digest.update(&(self.presence_paths.len() as u128).to_le_bytes());
        for path in &self.presence_paths {
            hash_length_prefixed(digest, path.as_os_str().as_encoded_bytes());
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
        if self.presence_paths.is_empty() {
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
        for path in &self.presence_paths {
            let physical = path.canonicalize()?;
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
    collect_inputs(cargo, metadata, observed)
}

fn collect_inputs(cargo: &Path, metadata: Metadata, observed: DiscoveryPaths) -> Result<Inputs> {
    let mut files = BTreeSet::from([metadata.workspace_root.join("Cargo.toml"), cargo.to_owned()]);
    let mut presence_paths = BTreeSet::new();
    for package in metadata.packages {
        let directory = package
            .manifest_path
            .parent()
            .context("package manifest parent")?;
        presence_paths.extend(package.targets.into_iter().map(|target| target.src_path));
        presence_paths.extend(
            package
                .readme
                .into_iter()
                .chain(package.license_file)
                .map(|path| directory.join(path)),
        );
        files.insert(package.manifest_path);
    }
    // Cargo can report optional paths that do not currently exist.
    presence_paths.retain(|path| path.is_file());
    // Metadata without dependency resolution still opens external path
    // dependency manifests and checks their inferred targets. Capture
    // the actual successful observations, not just packages in the JSON
    // response or a fixed set of manifest/config filenames.
    let toolchain = cargo
        .parent()
        .and_then(Path::parent)
        .context("Cargo toolchain root")?
        .canonicalize()?;
    let opened = observed
        .opened_files
        .iter()
        .filter_map(|path| path.canonicalize().ok())
        .collect::<BTreeSet<_>>();
    let mut toolchain_files = BTreeSet::from([cargo.to_owned()]);
    for path in observed.files {
        let resolved = path.canonicalize()?;
        let runtime = resolved.starts_with(&toolchain)
            && !matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("Cargo.toml" | "Cargo.lock")
            );
        if runtime {
            toolchain_files.insert(path.clone());
        }
        if runtime || opened.contains(&resolved) {
            files.insert(path);
        } else {
            // Preserve a real file for the metadata query without making
            // unrelated target/documentation contents compile inputs.
            presence_paths.insert(path);
        }
    }
    for path in &presence_paths {
        if opened.contains(&path.canonicalize()?) {
            files.insert(path.clone());
        }
    }
    let directories = observed
        .directories
        .into_iter()
        .filter(|path| {
            path.canonicalize()
                .is_ok_and(|resolved| !resolved.starts_with(&toolchain))
        })
        .collect();
    Ok(Inputs {
        root: metadata.workspace_root,
        toolchain_files,
        files: files.into_iter().collect(),
        presence_paths: presence_paths.into_iter().collect(),
        directories,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn metadata_path_identity_tracks_presence_not_contents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let target = root.join("sibling/src/lib.rs");
        fs::create_dir_all(target.parent().context("target parent")?)?;
        fs::write(&target, b"pub fn first() {}")?;
        let mut inputs = Inputs {
            root: root.to_owned(),
            presence_paths: vec![target.clone()],
            ..Inputs::default()
        };
        let key = |inputs: &Inputs| {
            let mut digest = Digest::new();
            inputs.hash_identity(&mut digest);
            digest.finish()
        };
        let before = key(&inputs);
        fs::write(&target, b"pub fn second() {}")?;
        assert_eq!(before, key(&inputs));
        let mut generated = BTreeMap::new();
        inputs.add_presence_files(&mut generated, [])?;
        assert_eq!(generated.get(&target.canonicalize()?), Some(&Vec::new()));
        inputs.presence_paths.push(root.join("sibling/src/main.rs"));
        assert_ne!(before, key(&inputs));
        Ok(())
    }

    #[test]
    fn metadata_observations_retain_external_targets_and_opened_config() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let workspace = root.join("workspace");
        let dependency = root.join("dependency");
        let config = root.join("config");
        let cargo = root.join("toolchain/bin/cargo");
        for directory in [
            &workspace,
            &dependency,
            &config,
            cargo.parent().context("cargo parent")?,
        ] {
            fs::create_dir_all(directory)?;
        }
        let manifest = workspace.join("Cargo.toml");
        let external_manifest = dependency.join("Cargo.toml");
        let external_target = dependency.join("lib.rs");
        let config_file = config.join("included-config.toml");
        let runtime = cargo.with_file_name("rustc");
        for file in [
            &manifest,
            &external_manifest,
            &external_target,
            &config_file,
            &cargo,
            &runtime,
        ] {
            fs::write(file, b"fixture")?;
        }
        let observed = DiscoveryPaths {
            files: BTreeSet::from([
                external_manifest.clone(),
                external_target.clone(),
                config_file.clone(),
                runtime.clone(),
            ]),
            opened_files: BTreeSet::from([external_manifest.clone(), config_file.clone()]),
            directories: BTreeSet::from([dependency.clone(), config]),
            executed_files: BTreeSet::new(),
            interpreter_files: BTreeSet::new(),
        };
        let inputs = collect_inputs(
            &cargo,
            Metadata {
                workspace_root: workspace,
                packages: Vec::new(),
            },
            observed,
        )?;
        assert!(inputs.files.contains(&external_manifest));
        assert!(inputs.files.contains(&config_file));
        assert!(inputs.files.contains(&runtime));
        assert!(!inputs.files.contains(&external_target));
        assert!(inputs.presence_paths.contains(&external_target));
        assert!(inputs.directories.contains(&dependency));
        assert!(!inputs.physical_paths().any(|path| path == runtime));
        assert!(inputs.physical_paths().any(|path| path == external_target));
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
            presence_paths: vec![target],
            ..Inputs::default()
        };
        for content in [&alias, &dir] {
            let mut generated = BTreeMap::new();
            inputs.add_presence_files(&mut generated, [content])?;
            assert!(generated.is_empty());
        }
        Ok(())
    }
}
