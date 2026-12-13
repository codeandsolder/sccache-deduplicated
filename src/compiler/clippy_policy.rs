//! The pinned Clippy compiler searches the nearest configuration directory,
//! preferring .clippy.toml over clippy.toml at that directory.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use super::canonical_paths::CanonicalRustPaths;
use crate::util::CompilerKeyHasher;

#[derive(Clone, Debug)]
pub(super) struct ClippyPolicy {
    pub(super) start: PathBuf,
    pub(super) files: Vec<PathBuf>,
    pub(super) directories: Vec<PathBuf>,
    selected_directory: Option<PathBuf>,
    physical_names: bool,
}

impl ClippyPolicy {
    pub(super) fn discover(environment: &[(OsString, OsString)], cwd: &Path) -> Option<Self> {
        let start = ["CLIPPY_CONF_DIR", "CARGO_MANIFEST_DIR"]
            .into_iter()
            .find_map(|name| {
                environment
                    .iter()
                    .rev()
                    .find_map(|(key, value)| (key == name).then_some(value))
            })
            .map_or_else(|| cwd.to_owned(), |value| cwd.join(value));
        // The compiler's own discovery reports invalid search origins.
        Some(Self::from_start(start.canonicalize().ok()?))
    }

    pub(super) fn from_start(start: PathBuf) -> Self {
        let mut files = Vec::new();
        let mut directories = Vec::new();
        if start.is_dir() {
            directories.push(start.clone());
        } else if start.is_file() {
            // Clippy canonicalizes its origin before walking ancestors,
            // even when an unusual explicit origin names a regular file.
            files.push(start.clone());
        }
        let mut selected_directory = None;
        let mut physical_names = false;
        for directory in start.ancestors() {
            let entries = [".clippy.toml", "clippy.toml"].map(|name| directory.join(name));
            if !entries.iter().any(|entry| entry.is_file()) {
                continue;
            }
            selected_directory = Some(directory.to_owned());
            for entry in entries {
                if let Ok(resolved) = entry.canonicalize() {
                    physical_names |= entry != resolved;
                    if resolved.is_file() {
                        files.push(entry);
                    } else if resolved.is_dir() {
                        // Clippy may mention an existing second filename in
                        // its duplicate-config warning. Retain its topology,
                        // not the unrelated files inside a directory.
                        directories.push(entry);
                    }
                }
            }
            break;
        }
        Self {
            start,
            files,
            directories,
            selected_directory,
            physical_names,
        }
    }

    pub(super) fn mapping_root(&self) -> &Path {
        self.selected_directory.as_deref().unwrap_or(&self.start)
    }

    pub(super) fn canonical_visible(&self, paths: &CanonicalRustPaths) -> bool {
        // The canonical input packager currently realizes file aliases as
        // regular files. Clippy canonicalizes the selected filename itself;
        // preserve the physical namespace for symlinked policies.
        if self.physical_names {
            return paths.literal_input_is_visible(&self.start)
                && self
                    .files
                    .iter()
                    .chain(&self.directories)
                    .all(|path| paths.literal_input_is_visible(path));
        }
        paths.root_is_known(&self.start)
            && self.selected_directory.as_ref().is_none_or(|directory| {
                paths.root_is_known(directory)
                    && paths
                        .to_canonical(&self.start)
                        .starts_with(paths.to_canonical(directory))
                    && self
                        .files
                        .iter()
                        .filter(|file| file.parent() == Some(directory))
                        .all(|file| {
                            paths.to_canonical(file).parent()
                                == Some(paths.to_canonical(directory).as_path())
                        })
            })
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn constrain_layout(&self, paths: &mut CanonicalRustPaths) -> bool {
        self.canonical_visible(paths)
            || paths.preserve_literal_namespaces(
                std::iter::once(self.start.as_path()).chain(
                    self.files
                        .iter()
                        .chain(&self.directories)
                        .map(PathBuf::as_path),
                ),
            ) && self.canonical_visible(paths)
    }

    pub(super) fn hash_identity(
        &self,
        digest: &mut CompilerKeyHasher,
        canonical: Option<&CanonicalRustPaths>,
    ) {
        // File contents are independently hashed as selected source inputs.
        // Names and directory presence affect selection and diagnostics.
        for (role, path) in self
            .files
            .iter()
            .map(|path| (b"file".as_slice(), path))
            .chain(
                self.directories
                    .iter()
                    .filter(|path| *path != &self.start)
                    .map(|path| (b"directory".as_slice(), path)),
            )
        {
            digest.delimiter(role);
            let logical = canonical.map_or_else(|| path.clone(), |paths| paths.to_canonical(path));
            digest.delimiter(logical.as_os_str().as_encoded_bytes());
            if let Ok(resolved) = path.canonicalize()
                && resolved != *path
            {
                let logical = canonical
                    .map_or_else(|| resolved.clone(), |paths| paths.to_canonical(&resolved));
                digest.delimiter(b"resolved");
                digest.delimiter(logical.as_os_str().as_encoded_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::fs;

    #[test]
    fn search_origin_precedence_and_nearest_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        for dir in ["cwd/child", "manifest/child", "external/child"] {
            fs::create_dir_all(root.join(dir))?;
        }
        for file in [
            "cwd/.clippy.toml",
            "manifest/clippy.toml",
            "external/clippy.toml",
            "external/.clippy.toml",
        ] {
            fs::write(root.join(file), "disallowed-names = []")?;
        }
        let cwd = root.join("cwd/child");
        let manifest = (
            "CARGO_MANIFEST_DIR".into(),
            root.join("manifest/child").into_os_string(),
        );
        let explicit = (
            "CLIPPY_CONF_DIR".into(),
            root.join("external/child").into_os_string(),
        );
        let implicit = ClippyPolicy::discover(&[], &cwd).unwrap();
        assert_eq!(implicit.files, [root.join("cwd/.clippy.toml")]);
        let cargo = ClippyPolicy::discover(std::slice::from_ref(&manifest), &cwd).unwrap();
        assert_eq!(cargo.files, [root.join("manifest/clippy.toml")]);
        let policy = ClippyPolicy::discover(&[manifest, explicit], &cwd).unwrap();
        assert_eq!(
            policy.files,
            [
                root.join("external/.clippy.toml"),
                root.join("external/clippy.toml")
            ]
        );
        fs::write(
            root.join("external/child/clippy.toml"),
            "disallowed-names = []",
        )?;
        let nearest = ClippyPolicy::from_start(root.join("external/child"));
        assert_eq!(nearest.files, [root.join("external/child/clippy.toml")]);
        Ok(())
    }
}
