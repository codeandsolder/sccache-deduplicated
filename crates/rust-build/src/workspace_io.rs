//! Filesystem observations made by the native workspace reader. A snapshot
//! validates content and namespace queries, never inode timestamps.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Borrow,
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{self, Read as _},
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

fn missing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

fn path_state(path: &Path) -> Result<Option<PathState>> {
    // Resolve the pathname first, then inspect that resolution. Recording
    // kind from one symlink target and identity from another makes a
    // namespace observation that never actually existed.
    let resolved = match path.canonicalize() {
        Ok(resolved) => resolved,
        Err(error) if missing(&error) => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("resolve {}", path.display())),
    };
    let metadata = match fs::metadata(&resolved) {
        Ok(metadata) => metadata,
        Err(error) if missing(&error) => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("inspect {}", resolved.display())),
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
        resolved: resolved.into(),
    }))
}

fn read_bytes(mut file: fs::File) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_document(path: &Path) -> io::Result<Vec<u8>> {
    read_bytes(sccache_bounded_io::open_regular(path)?)
}

pub fn read_optional_document(path: &Path) -> io::Result<Option<Vec<u8>>> {
    sccache_bounded_io::open_optional_regular(path)?
        .map(read_bytes)
        .transpose()
}

fn directory_entries(path: &Path) -> io::Result<Vec<OsString>> {
    let mut entries = fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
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

fn validate_merge<K: Ord + std::fmt::Debug, V: Eq>(
    target: &BTreeMap<K, V>,
    source: &BTreeMap<K, V>,
) -> Result<()> {
    for (key, value) in source {
        ensure!(
            target.get(key).is_none_or(|previous| previous == value),
            "workspace input changed during resolution: {key:?}"
        );
    }
    Ok(())
}

fn insert_missing<K: Ord + Clone, V: Clone>(target: &mut BTreeMap<K, V>, source: &BTreeMap<K, V>) {
    // Shared snapshots often contain the same large directory/glob lists.
    // Do not clone and replace an already validated observation.
    for (key, value) in source {
        if !target.contains_key(key) {
            target.insert(key.clone(), value.clone());
        }
    }
}

impl WorkspaceInputs {
    /// Combine observations from independent readers, rejecting inconsistent
    /// reads rather than accepting whichever reader finished last.
    /// # Errors
    /// A shared input was observed with two different values.
    pub fn merge(&mut self, other: &Self) -> Result<()> {
        // Validate every observation category before modifying any of
        // them. A rejected snapshot must not leak a partial observation
        // into a later resolution attempt.
        validate_merge(&self.files, &other.files)?;
        validate_merge(&self.paths, &other.paths)?;
        validate_merge(&self.directories, &other.directories)?;
        validate_merge(&self.globs, &other.globs)?;
        insert_missing(&mut self.files, &other.files);
        insert_missing(&mut self.paths, &other.paths);
        insert_missing(&mut self.directories, &other.directories);
        insert_missing(&mut self.globs, &other.globs);
        Ok(())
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
            let Some(state) = self
                .paths
                .get(path)
                .and_then(Option::as_ref)
                .filter(|state| state.kind == PathKind::File)
            else {
                return Ok(false);
            };
            // Use the recorded resolution rather than opening a possibly
            // retargeted alias. Revalidate the alias after reading as well.
            let file = match sccache_bounded_io::open_regular(state.resolved.as_path()) {
                Ok(file) => file,
                Err(error) if missing(&error) || error.kind() == io::ErrorKind::InvalidData => {
                    return Ok(false);
                }
                Err(error) => return Err(error.into()),
            };
            let mut hasher = blake3::Hasher::new();
            hasher.update_reader(file)?;
            if hasher.finalize().as_bytes() != expected
                || path_state(path.as_path())?.as_ref() != Some(state)
            {
                return Ok(false);
            }
        }
        for (path, expected) in &self.directories {
            let Some(state) = self
                .paths
                .get(path)
                .and_then(Option::as_ref)
                .filter(|state| state.kind == PathKind::Directory)
            else {
                return Ok(false);
            };
            let observed = match directory_entries(state.resolved.as_path()) {
                Ok(entries) => entries,
                Err(error) if missing(&error) => return Ok(false),
                Err(error) => return Err(error.into()),
            };
            if observed != *expected || path_state(path.as_path())?.as_ref() != Some(state) {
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
        let state = self
            .state(path)?
            .filter(|state| state.kind == PathKind::File)
            .with_context(|| format!("workspace input is not a regular file: {}", path.display()))?
            .clone();
        let bytes = read_document(state.resolved.as_path())
            .with_context(|| format!("read {}", path.display()))?;
        ensure!(
            path_state(path)?.as_ref() == Some(&state),
            "workspace document changed resolution while reading: {}",
            path.display()
        );
        let document: Table = toml::from_str(std::str::from_utf8(&bytes)?)
            .with_context(|| format!("parse {}", path.display()))?;
        self.inputs
            .files
            .insert(path.into(), *blake3::hash(&bytes).as_bytes());
        self.documents.insert(path.to_owned(), document.clone());
        Ok(document)
    }

    pub(crate) fn entries(&mut self, path: &Path) -> Result<Vec<PathBuf>> {
        let state = self
            .state(path)?
            .filter(|state| state.kind == PathKind::Directory)
            .with_context(|| format!("workspace input is not a directory: {}", path.display()))?
            .clone();
        let entries = match self.inputs.directories.entry(path.into()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let entries = directory_entries(state.resolved.as_path())?;
                ensure!(
                    path_state(path)?.as_ref() == Some(&state),
                    "workspace directory changed resolution while reading: {}",
                    path.display()
                );
                entry.insert(entries)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicting_namespace_merge_does_not_add_unrelated_documents() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let later = root.join("later");
        let manifest = root.join("Cargo.toml");
        let mut first = Reader::default();
        assert!(!first.exists(&later)?);
        fs::write(&manifest, "[package]\nname='example'\n")?;
        fs::write(&later, "")?;
        let mut second = Reader::default();
        second.document(&manifest)?;
        assert!(second.exists(&later)?);

        assert!(first.inputs.merge(&second.inputs).is_err());
        assert_eq!(first.inputs.files().count(), 0);
        fs::remove_file(later)?;
        assert!(first.inputs.validate()?);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cached_document_resolution_cannot_be_substituted_by_a_fifo() -> Result<()> {
        use std::{os::unix::fs::symlink, process::Command};
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("Cargo.toml");
        let target = directory.path().join("real.toml");
        fs::write(&target, "[package]\nname='original'\n")?;
        symlink(&target, &path)?;
        let mut first = Reader::default();
        first.document(&path)?;
        let mut second = Reader::default();
        assert!(second.is_file(&path)?);
        fs::remove_file(&target)?;
        ensure!(
            Command::new("mkfifo").arg(&target).status()?.success(),
            "create FIFO"
        );
        // Neither the fresh read, the previously observed file read, nor
        // validation may wait for a FIFO writer.
        assert!(Reader::default().document(&path).is_err());
        assert!(second.document(&path).is_err());
        assert!(!first.inputs.validate()?);
        assert!(crate::Lockfile::load(&path).is_err());
        fs::remove_file(&target)?;
        // A missing optional document is valid, a dangling declaration
        // is not. Do not silently substitute an empty lockfile.
        assert!(read_optional_document(&target)?.is_none());
        assert!(read_optional_document(&path).is_err());
        assert!(crate::Lockfile::load(&path).is_err());
        fs::write(&target, "[package]\nname='original'\n")?;
        assert!(first.inputs.validate()?);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn document_and_directory_reads_reject_changed_alias_resolution() -> Result<()> {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let first = root.join("first");
        let second = root.join("second");
        for (path, name) in [(&first, "first"), (&second, "second")] {
            fs::create_dir(path)?;
            fs::write(
                path.join("Cargo.toml"),
                format!("[package]\nname='{name}'\n"),
            )?;
        }
        let alias = root.join("selected");
        symlink(&first, &alias)?;
        let mut reader = Reader::default();
        assert!(reader.is_dir(&alias)?);
        assert!(reader.is_file(&alias.join("Cargo.toml"))?);
        fs::remove_file(&alias)?;
        symlink(&second, &alias)?;
        assert!(reader.entries(&alias).is_err());
        assert!(reader.document(&alias.join("Cargo.toml")).is_err());
        let mut new_reader = Reader::default();
        let document = new_reader.document(&alias.join("Cargo.toml"))?;
        assert_eq!(document["package"]["name"].as_str(), Some("second"));
        assert!(new_reader.inputs.validate()?);
        Ok(())
    }
}
