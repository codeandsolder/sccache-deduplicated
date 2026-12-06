//! Filesystem observations made by the native workspace reader. A snapshot
//! validates content and namespace queries, never inode timestamps.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Borrow,
    collections::BTreeMap,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
};
use toml::Table;

/// A native path encoded with the operating system's lossless string format.
/// Unlike `PathBuf`'s ordinary serde representation, this preserves non-UTF8
/// POSIX paths across the host/container resolution boundary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PortablePath(#[serde(with = "path_encoding")] PathBuf);

#[expect(
    clippy::ref_option,
    reason = "serde serialize_with requires a reference to the field type"
)]
pub fn serialize_optional_path<S: serde::Serializer>(
    path: &Option<PathBuf>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    path.as_deref().map(Path::as_os_str).serialize(serializer)
}

mod path_encoding {
    use super::{Deserialize, OsString, Path, PathBuf, Serialize};
    pub fn serialize<S: serde::Serializer>(
        path: &Path,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        path.as_os_str().serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<PathBuf, D::Error> {
        OsString::deserialize(deserializer).map(PathBuf::from)
    }
}

impl From<PathBuf> for PortablePath {
    fn from(path: PathBuf) -> Self {
        Self(path)
    }
}
impl From<&Path> for PortablePath {
    fn from(path: &Path) -> Self {
        Self(path.to_owned())
    }
}
impl Borrow<Path> for PortablePath {
    fn borrow(&self) -> &Path {
        &self.0
    }
}
impl PortablePath {
    pub(crate) fn as_path(&self) -> &Path {
        &self.0
    }
    pub(crate) fn into_path(self) -> PathBuf {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum PathKind {
    File,
    Directory,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PathState {
    kind: PathKind,
    resolved: PortablePath,
}

fn path_state(path: &Path) -> Result<Option<PathState>> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    };
    let kind = if metadata.is_file() {
        PathKind::File
    } else if metadata.is_dir() {
        PathKind::Directory
    } else {
        PathKind::Other
    };
    Ok(Some(PathState {
        kind,
        resolved: path.canonicalize()?.into(),
    }))
}

fn directory_entries(path: &Path) -> Result<Vec<OsString>> {
    let mut entries = fs::read_dir(path)?
        .map(|entry| Ok(entry?.file_name()))
        .collect::<Result<Vec<_>>>()?;
    entries.sort_unstable();
    Ok(entries)
}

/// Manifest paths are normalized before filesystem resolution, matching the
/// declaration semantics even if a component preceding `..` is a symlink.
pub fn lexical_path(base: &Path, path: &Path) -> PathBuf {
    use std::path::Component;
    let mut result = PathBuf::new();
    for component in base.join(path).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            _ => result.push(component.as_os_str()),
        }
    }
    result
}

fn glob_entries(root: &Path, pattern: &str) -> Result<Vec<PortablePath>> {
    let root = root.to_str().context("workspace root is not UTF-8")?;
    let pattern = format!("{}/{pattern}", glob::Pattern::escape(root));
    let options = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: true,
    };
    // Only directories with manifests participate in workspace membership.
    // Raw glob matches also include target dirs, logs and other build output.
    let mut manifests = Vec::new();
    for path in glob::glob_with(&pattern, options)? {
        let path = path?;
        match fs::metadata(path.join("Cargo.toml")) {
            Ok(metadata) if metadata.is_file() => manifests.push(path.into()),
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(manifests)
}

/// The exact namespace and content queries used to construct a workspace.
///
/// Negative probes and glob results are retained so adding a manifest, config
/// or inferred target cannot make a previously valid snapshot silently stale.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceInputs {
    files: BTreeMap<PortablePath, [u8; 32]>,
    paths: BTreeMap<PortablePath, Option<PathState>>,
    directories: BTreeMap<PortablePath, Vec<OsString>>,
    globs: BTreeMap<(PortablePath, String), Vec<PortablePath>>,
}

fn merge_observations<K: Ord + Clone + std::fmt::Debug, V: Eq + Clone>(
    target: &mut BTreeMap<K, V>,
    source: &BTreeMap<K, V>,
) -> Result<()> {
    for (key, value) in source {
        match target.entry(key.clone()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(value.clone());
            }
            std::collections::btree_map::Entry::Occupied(entry) => anyhow::ensure!(
                entry.get() == value,
                "workspace input changed during resolution: {:?}",
                entry.key()
            ),
        }
    }
    Ok(())
}

impl WorkspaceInputs {
    /// Combine observations from independent readers, rejecting inconsistent
    /// reads rather than accepting whichever reader finished last.
    /// # Errors
    /// A shared input was observed with two different values.
    pub fn merge(&mut self, other: &Self) -> Result<()> {
        merge_observations(&mut self.files, &other.files)?;
        merge_observations(&mut self.paths, &other.paths)?;
        merge_observations(&mut self.directories, &other.directories)?;
        merge_observations(&mut self.globs, &other.globs)
    }

    /// Content-bearing manifest and configuration inputs.
    pub fn files(&self) -> impl Iterator<Item = &Path> {
        self.files.keys().map(PortablePath::as_path)
    }

    pub(crate) fn observes_manifest(&self, root: &Path) -> bool {
        self.files.contains_key(root.join("Cargo.toml").as_path())
    }

    /// Existing file names observed without reading their content. Actual
    /// compiler input content is independently discovered and hashed.
    pub fn presence_files(&self) -> impl Iterator<Item = &Path> {
        self.paths.iter().filter_map(|(path, state)| {
            (state
                .as_ref()
                .is_some_and(|state| state.kind == PathKind::File)
                && !self.files.contains_key(path))
            .then_some(path.as_path())
        })
    }

    /// Existing directories observed by the reader.
    pub fn directories(&self) -> impl Iterator<Item = &Path> {
        self.paths.iter().filter_map(|(path, state)| {
            state
                .as_ref()
                .is_some_and(|state| state.kind == PathKind::Directory)
                .then_some(path.as_path())
        })
    }

    /// Verify the complete observation set against the current filesystem.
    /// A positive result permits reuse only with the same invocation inputs.
    /// # Errors
    /// Filesystem or glob traversal errors (not ordinary missing inputs).
    pub fn validate(&self) -> Result<bool> {
        for (path, expected) in &self.paths {
            if path_state(path.as_path())? != *expected {
                return Ok(false);
            }
        }
        for (path, expected) in &self.files {
            let bytes = match fs::read(path.as_path()) {
                Ok(bytes) => bytes,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(false);
                }
                Err(error) => return Err(error.into()),
            };
            if blake3::hash(&bytes).as_bytes() != expected {
                return Ok(false);
            }
        }
        for (path, expected) in &self.directories {
            if directory_entries(path.as_path())? != *expected {
                return Ok(false);
            }
        }
        for ((root, pattern), expected) in &self.globs {
            if glob_entries(root.as_path(), pattern)? != *expected {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Memoize exact reads within one workspace snapshot. This is intentionally
/// not a process-global cache: a new snapshot starts from the filesystem.
#[derive(Default)]
pub struct Reader {
    pub inputs: WorkspaceInputs,
    documents: BTreeMap<PathBuf, Table>,
}

impl Reader {
    fn state(&mut self, path: &Path) -> Result<Option<&PathState>> {
        use std::collections::btree_map::Entry;
        let state = match self.inputs.paths.entry(path.into()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(path_state(path)?),
        };
        Ok(state.as_ref())
    }

    pub(crate) fn exists(&mut self, path: &Path) -> Result<bool> {
        Ok(self.state(path)?.is_some())
    }

    pub(crate) fn is_file(&mut self, path: &Path) -> Result<bool> {
        Ok(self
            .state(path)?
            .is_some_and(|state| state.kind == PathKind::File))
    }

    pub(crate) fn is_dir(&mut self, path: &Path) -> Result<bool> {
        Ok(self
            .state(path)?
            .is_some_and(|state| state.kind == PathKind::Directory))
    }

    pub(crate) fn canonicalize(&mut self, path: &Path) -> Result<PathBuf> {
        Ok(self
            .state(path)?
            .with_context(|| format!("missing workspace input {}", path.display()))?
            .resolved
            .as_path()
            .to_owned())
    }

    pub(crate) fn document(&mut self, path: &Path) -> Result<Table> {
        if let Some(document) = self.documents.get(path) {
            return Ok(document.clone());
        }
        self.canonicalize(path)?;
        let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let document: Table = toml::from_str(std::str::from_utf8(&bytes)?)
            .with_context(|| format!("parse {}", path.display()))?;
        self.inputs
            .files
            .insert(path.into(), *blake3::hash(&bytes).as_bytes());
        self.documents.insert(path.to_owned(), document.clone());
        Ok(document)
    }

    pub(crate) fn entries(&mut self, path: &Path) -> Result<Vec<PathBuf>> {
        self.canonicalize(path)?;
        let entries = match self.inputs.directories.entry(path.into()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(directory_entries(path)?)
            }
        };
        Ok(entries.iter().map(|name| path.join(name)).collect())
    }

    pub(crate) fn glob(&mut self, root: &Path, pattern: &str) -> Result<Vec<PathBuf>> {
        let key = (root.into(), pattern.to_owned());
        let entries = match self.inputs.globs.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(glob_entries(root, pattern)?)
            }
        };
        Ok(entries
            .iter()
            .cloned()
            .map(PortablePath::into_path)
            .collect())
    }
}

/// Return a path relative to the package root when both paths have a common
/// filesystem root. Inherited README/license paths are defined at the
/// workspace root, not in each member.
pub fn relative_path(base: &Path, path: &Path) -> PathBuf {
    for (parents, ancestor) in base.ancestors().enumerate() {
        if let Ok(suffix) = path.strip_prefix(ancestor) {
            let mut relative = PathBuf::new();
            for _ in 0..parents {
                relative.push("..");
            }
            relative.push(suffix);
            return relative;
        }
    }
    path.to_owned()
}
