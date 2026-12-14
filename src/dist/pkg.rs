// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#[cfg(unix)]
use fs_err as fs;
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};

use crate::errors::{Context, Result, bail};

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use self::toolchain_imp::ToolchainPackageBuilder;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod installed;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) use installed::{InstalledFiles, InventoryObservation, InventoryWitness};

mod inputs;
pub(crate) use inputs::{CompilerInputs, InputRole};

// Rustup's installation transaction ledger records all installed components.
// The ordinary compiler does not consult it. These files are not standard
// library content, codegen inputs, or executable dependencies. If source code
// explicitly reads one, input discovery packages that file separately.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(crate) fn rustlib_ignored_entry(name: &std::ffi::OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b"manifest-")
        || matches!(
            name.to_str(),
            Some(
                "src"
                    | "etc"
                    | "components"
                    | "rust-installer-version"
                    | "multirust-config.toml"
                    | "multirust-channel-manifest.toml"
            )
        )
}

/// Native package and the execution search environment selected by its
/// discovery. No caller path list is used as the compiler's runtime contract.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct NativeToolchain {
    pub mapping: crate::build_runtime::MappedTree,
    pub search: Option<NativeSearchEnvironment>,
    pub(crate) coordinates: super::PathLayout,
    pub(crate) runtime_bootstrap: std::collections::BTreeSet<PathBuf>,
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct NativeSearchEnvironment {
    pub path: Option<Vec<u8>>,
    pub libraries: Option<Vec<u8>>,
}

/// Ordered source identity prefix substitutions: compiler-realized maps
/// and checkout-relative source paths.
#[cfg(target_os = "linux")]
pub type SourcePrefixMaps = Vec<(Vec<u8>, Vec<u8>)>;

/// Native input contents and the frontend's explicit codegen-only roles.
#[cfg(target_os = "linux")]
pub struct NativeInputPlan {
    pub mapping: crate::build_runtime::MappedTree,
    pub codegen_only: std::collections::BTreeSet<crate::build_runtime::TreePath>,
    pub link_metadata: std::collections::BTreeSet<crate::build_runtime::TreePath>,
    pub link_archives: std::collections::BTreeSet<crate::build_runtime::TreePath>,
    pub source_prefix_maps: Option<SourcePrefixMaps>,
    pub compiler_projected_dirs: std::collections::BTreeSet<crate::build_runtime::BuildPath>,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod toolchain_imp {
    use super::PhysicalInputLayout;
    use fs_err as fs;
    use std::path::{Component, Path, PathBuf};
    use std::{
        collections::{BTreeMap, BTreeSet},
        ffi::OsString,
    };
    use walkdir::WalkDir;

    use crate::errors::{Context, Result, bail};

    /// One discovered physical file and its optional normalized content.
    #[derive(Clone)]
    struct ToolchainFile {
        source: super::InputSource,
        generated: Option<Vec<u8>>,
    }

    impl ToolchainFile {
        fn merge(&mut self, other: Self) -> Result<()> {
            if let (Some(previous), Some(bytes)) = (&self.generated, &other.generated) {
                anyhow::ensure!(previous == bytes, "conflicting generated file contents");
            }
            self.source.merge(other.source)?;
            if self.generated.is_none() {
                self.generated = other.generated;
            }
            Ok(())
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct LoaderContext {
        cwd: PathBuf,
        environment: BTreeMap<OsString, OsString>,
    }

    #[derive(Clone)]
    pub struct ToolchainPackageBuilder {
        // Put dirs and file in a deterministic order (map from logical path to physical path)
        file_set: BTreeMap<PathBuf, ToolchainFile>,
        probed_executables: BTreeMap<LoaderContext, BTreeSet<PathBuf>>,
        // Use the same physical path graph as compiler input discovery.
        // Generated helper aliases are not paths on the caller filesystem.
        physical: PhysicalInputLayout,
        helper_aliases: BTreeMap<PathBuf, PathBuf>,
        roots: super::ToolchainRoots,
        native_search: Option<super::NativeSearchEnvironment>,
        runtime_bootstrap: BTreeSet<PathBuf>,
    }

    impl ToolchainPackageBuilder {
        #[must_use = "the returned toolchain inventory must be populated by the caller"]
        pub const fn new() -> Self {
            Self {
                file_set: BTreeMap::new(),
                probed_executables: BTreeMap::new(),
                physical: PhysicalInputLayout::new(),
                helper_aliases: BTreeMap::new(),
                roots: super::ToolchainRoots::new(),
                native_search: None,
                runtime_bootstrap: BTreeSet::new(),
            }
        }

        pub fn add_root_mapping(&mut self, local_root: PathBuf, logical_root: PathBuf) {
            self.roots.add(local_root, logical_root);
        }

        /// Realize a new coordinate using the already observed physical graph.
        /// Re-index file placements without rediscovering the filesystem.
        pub(crate) fn with_root_mapping(
            mut self,
            local: PathBuf,
            logical: PathBuf,
        ) -> Result<Self> {
            self.add_root_mapping(local, logical);
            for (_, file) in std::mem::take(&mut self.file_set) {
                let destination =
                    relative_tree_path(self.roots.map(&file.source.resolved).into_owned());
                match self.file_set.entry(destination) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(file);
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        entry.get_mut().merge(file)?;
                    }
                }
            }
            Ok(self)
        }

        /// Add paths that every packaged toolchain requires.
        ///
        /// # Errors
        ///
        /// Returns an error if a required common path cannot be added.
        pub fn add_common(&mut self) -> Result<()> {
            self.add_dir(Path::new("/tmp"))
        }

        /// Add an executable and the dynamic libraries required to run it.
        ///
        /// # Errors
        ///
        /// Returns an error if a path is not absolute or dependency discovery fails.
        pub fn add_executable_and_deps(
            &mut self,
            executable: PathBuf,
            environment: &[(OsString, OsString)],
            cwd: &Path,
        ) -> Result<()> {
            if !executable.is_absolute() {
                bail!(
                    "toolchain executable path is not absolute: {}",
                    executable.display()
                );
            }
            let context = LoaderContext {
                cwd: cwd.to_owned(),
                environment: environment.iter().cloned().collect(),
            };
            if self
                .probed_executables
                .get(&context)
                .is_some_and(|paths| paths.contains(&executable))
            {
                return Ok(());
            }
            // The ELF interpreter reports the complete transitive closure selected in this
            // executable's loader context. Re-probing each selected library
            // independently can choose different dependencies or lose RPATH.
            // A file already captured as a dependency is not necessarily an
            // executable whose own runtime closure has been discovered.
            let libraries = crate::compiler::dynamic_dependencies::selected_runtime_files(
                &executable,
                environment,
                cwd,
            )
            .with_context(|| {
                format!(
                    "Failed to resolve ELF dependencies for {}",
                    executable.display()
                )
            })?;
            self.add_resolved_executable(&executable, &libraries, cwd)?;
            self.probed_executables
                .entry(context)
                .or_default()
                .insert(executable);
            Ok(())
        }

        /// Record an already-resolved ELF closure without probing individual
        /// libraries a second time (which would lose the executable RUNPATH).
        ///
        /// # Errors
        /// Returns an error if an executable or selected library cannot be captured.
        pub fn add_resolved_executable(
            &mut self,
            executable: &Path,
            libraries: &[PathBuf],
            cwd: &Path,
        ) -> Result<()> {
            if self.runtime_bootstrap.is_empty() {
                self.runtime_bootstrap.extend(
                    crate::compiler::dynamic_dependencies::runtime_bootstrap_file(executable, cwd)?,
                );
            }
            self.add_file(executable.to_owned())?;
            for library in libraries {
                self.add_file(library.clone())?;
            }
            Ok(())
        }

        /// Include the loader configuration in the declared toolchain rather
        /// than discovering it again after execution.
        pub(crate) fn admit_loader_configuration(&mut self) -> Result<()> {
            for path in std::mem::take(&mut self.runtime_bootstrap) {
                match fs::metadata(&path) {
                    Ok(metadata) if metadata.is_file() => self.add_file(path)?,
                    Ok(_) => anyhow::bail!(
                        "loader configuration is not a regular file: {}",
                        path.display()
                    ),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        }

        /// Publish the exact selected helper name in a private executable
        /// search directory. Names may be used by drivers as fallback
        /// searches, independently of their compiled-in absolute paths.
        ///
        /// # Errors
        /// Returns an error if the alias is invalid, resolution fails, or names conflict.
        pub fn add_native_helper(
            &mut self,
            name: &std::ffi::OsStr,
            executable: &Path,
        ) -> Result<()> {
            let alias = Path::new("/__sccache/toolchain/bin").join(name);
            anyhow::ensure!(
                name == alias.file_name().unwrap_or_default(),
                "invalid native helper name"
            );
            let executable = executable.canonicalize()?;
            if let Some(previous) = self.helper_aliases.insert(alias, executable.clone()) {
                anyhow::ensure!(
                    previous == executable,
                    "conflicting selected native helpers"
                );
            }
            Ok(())
        }

        pub fn set_native_search(&mut self, path: Option<Vec<u8>>, libraries: Option<Vec<u8>>) {
            self.native_search = Some(super::NativeSearchEnvironment { path, libraries });
        }

        /// Finalize the discovered tree together with its runtime search paths.
        ///
        /// # Errors
        /// Returns an error if the mapped inventory cannot be constructed.
        pub fn into_native_toolchain(self) -> Result<super::NativeToolchain> {
            self.into_native_toolchain_with(|_, _, _| Ok(false))
        }

        pub(crate) fn into_native_toolchain_with(
            mut self,
            reference: impl FnMut(
                &Path,
                &mut crate::build_runtime::MappedTree,
                crate::build_runtime::TreePath,
            ) -> Result<bool>,
        ) -> Result<super::NativeToolchain> {
            let search = self.native_search.take();
            let coordinates = self.roots.runtime_layout()?;
            let runtime_bootstrap = std::mem::take(&mut self.runtime_bootstrap);
            Ok(super::NativeToolchain {
                mapping: self.into_native_mapping_with(reference)?,
                search,
                coordinates,
                runtime_bootstrap,
            })
        }

        /// Add a directory entry to the package.
        ///
        /// # Errors
        ///
        /// Returns an error if `dir_path` is not an absolute directory or path processing fails.
        pub fn add_dir(&mut self, dir_path: &Path) -> Result<()> {
            let path = self.roots.resolve_alias(dir_path);
            self.physical.add_directory(&path)?;
            Ok(())
        }

        /// Add a file entry to the package.
        ///
        /// # Errors
        ///
        /// Returns an error if `file_path` is not an absolute file or path processing fails.
        pub fn add_file(&mut self, file_path: PathBuf) -> Result<()> {
            self.insert_file(file_path, None)
        }

        fn insert_file(&mut self, observed: PathBuf, generated: Option<Vec<u8>>) -> Result<()> {
            if !observed.is_absolute() {
                bail!(
                    "toolchain file path is not absolute: {}",
                    observed.display()
                );
            }
            if !observed.is_file() {
                bail!(
                    "{} was not a file during toolchain discovery",
                    observed.display()
                );
            }
            let (resolved, destination) = self.resolve_tree_path(&observed)?;
            let file = ToolchainFile {
                source: super::InputSource::new(observed, resolved),
                generated,
            };
            match self.file_set.entry(destination) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(file);
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    entry.get_mut().merge(file).with_context(|| {
                        format!(
                            "conflicting toolchain files or generated contents at {}",
                            entry.key().display()
                        )
                    })?;
                }
            }
            Ok(())
        }

        /// Capture a file at its resolved path with explicitly normalized
        /// contents. Preserve the same lexical aliases and executable class.
        /// The caller resolves content roles before adding replacements.
        ///
        /// # Errors
        /// Returns an error for an invalid path or conflicting file contents.
        pub fn add_file_bytes(&mut self, file_path: &Path, bytes: Vec<u8>) -> Result<()> {
            self.insert_file(file_path.to_owned(), Some(bytes))
        }

        /// Add all regular files reachable directly beneath `dir_path`.
        ///
        /// # Errors
        ///
        /// Returns an error if directory traversal, metadata lookup, or file insertion fails.
        pub fn add_dir_contents(&mut self, dir_path: &Path) -> Result<()> {
            self.add_dir_contents_observed(dir_path, |_, _| {})
        }

        pub(crate) fn add_dir_contents_observed(
            &mut self,
            dir_path: &Path,
            mut observe: impl FnMut(&Path, super::InventoryObservation),
        ) -> Result<()> {
            // Although by not following symlinks we could break a custom
            // constructed toolchain with links everywhere, this is just a
            // best-effort auto packaging
            for entry in WalkDir::new(dir_path).follow_links(false) {
                let entry = entry?;
                let file_type = entry.file_type();
                observe(entry.path(), file_type.into());
                if file_type.is_dir() {
                    continue;
                }
                if file_type.is_symlink() {
                    let metadata = fs::metadata(entry.path())?;
                    if !metadata.file_type().is_file() {
                        continue;
                    }
                } else if !file_type.is_file() {
                    // Device or other oddity
                    continue;
                }
                trace!("walkdir add_file {}", entry.path().display());
                // It's either a file, or a symlink pointing to a file
                self.add_file(entry.path().to_owned())?;
            }
            Ok(())
        }

        /// Record actual physical resolution, including intermediate aliases
        /// that need not occur as entries in the selected directory walk.
        pub(crate) fn witness_inventory(&self, witness: &mut super::InventoryWitness) {
            for node in &self.physical.nodes {
                witness.ancestor(node);
            }
            for link in self.physical.links.keys() {
                witness.observe(link);
            }
        }

        /// Record exactly which spellings and logical file placements this
        /// installation inventory supplies. A later selection may still add
        /// other aliases or files outside this closure.
        pub(crate) fn installed_files(&self) -> super::InstalledFiles {
            use std::os::unix::ffi::OsStrExt;
            let mut destinations = BTreeMap::new();
            for (destination, file) in &self.file_set {
                destinations.insert(
                    destination.as_os_str().as_bytes().to_vec(),
                    file.source.resolved.as_os_str().as_bytes().to_vec(),
                );
            }
            super::InstalledFiles { destinations }
        }

        /// Reuse the exact installed file, not just another file with equal
        /// bytes. Keep any freshly discovered loader aliases and topology.
        pub(crate) fn reuse_installed_files(
            &mut self,
            trees: &[crate::build_runtime::PreparedTree],
            installed: &super::InstalledFiles,
        ) -> Result<()> {
            use std::os::unix::ffi::OsStrExt;
            let mut reused = Vec::new();
            for (destination, file) in &self.file_set {
                if let Some(expected) = installed
                    .destinations
                    .get(destination.as_os_str().as_bytes())
                {
                    anyhow::ensure!(
                        file.source.resolved.as_os_str().as_bytes() == expected,
                        "conflicting installed toolchain file source"
                    );
                    anyhow::ensure!(
                        file.generated.is_none(),
                        "generated toolchain file overlaps installed inventory"
                    );
                    file.source.validate()?;
                    anyhow::ensure!(
                        relative_tree_path(self.roots.map(&file.source.resolved).into_owned())
                            == *destination,
                        "toolchain root mapping changed after discovery"
                    );
                    // Fresh runtime discovery may have raced a toolchain
                    // change. Only remove the duplicate capture when it is
                    // still the admitted mature inode, not just the same path.
                    let path = crate::build_runtime::TreePath::new(
                        destination.as_os_str().as_bytes().to_vec(),
                    )?;
                    if trees
                        .iter()
                        .any(|tree| tree.has_current_local_file(&path, &file.source.resolved))
                    {
                        reused.push(destination.clone());
                    }
                }
            }
            for path in reused {
                self.file_set.remove(&path);
            }
            Ok(())
        }

        /// Physical ordinary files selected by the runtime resolver.
        pub(crate) fn reference_sources(&self) -> impl Iterator<Item = &Path> {
            self.file_set
                .values()
                .filter(|file| file.generated.is_none())
                .map(|file| file.source.resolved.as_path())
        }

        /// The exact regular-file placements for selected physical inputs.
        /// Generated replacements have already chosen a different content role.
        pub(crate) fn selected_native_files(
            &self,
            selected: &BTreeSet<PathBuf>,
        ) -> Result<BTreeSet<crate::build_runtime::TreePath>> {
            use std::os::unix::ffi::OsStrExt;
            self.file_set
                .iter()
                .filter(|(_, file)| {
                    file.generated.is_none() && selected.contains(&file.source.resolved)
                })
                .map(|(destination, _)| {
                    crate::build_runtime::TreePath::new(destination.as_os_str().as_bytes().to_vec())
                })
                .collect()
        }

        /// Convert discovered toolchain paths directly into native CAS inputs.
        ///
        /// # Errors
        /// Returns an error for conflicting paths or a source that cannot be resolved.
        pub fn into_native_mapping(self) -> Result<crate::build_runtime::MappedTree> {
            self.into_native_mapping_with(|_, _, _| Ok(false))
        }

        pub(crate) fn native_path(&self, path: &Path) -> Result<crate::build_runtime::TreePath> {
            use std::os::unix::ffi::OsStrExt;
            crate::build_runtime::TreePath::new(
                relative_tree_path(self.roots.map(path).into_owned())
                    .as_os_str()
                    .as_bytes()
                    .to_vec(),
            )
        }

        pub(crate) fn into_native_mapping_with(
            self,
            mut reference: impl FnMut(
                &Path,
                &mut crate::build_runtime::MappedTree,
                crate::build_runtime::TreePath,
            ) -> Result<bool>,
        ) -> Result<crate::build_runtime::MappedTree> {
            use crate::build_runtime::{MappedMetadata, MappedTree, TreeMetadata, TreePath};
            use std::os::unix::ffi::OsStrExt;

            let directories = crate::build_runtime::TreeMetadata::COMPILER_DIRECTORY;
            let modified = directories.modified;
            let mut mapping = MappedTree::new(directories);
            let relative = |path: &Path| TreePath::new(path.as_os_str().as_bytes().to_vec());
            for mount in ["out", "tmp", "dev", "proc"] {
                mapping.add_directory(relative(Path::new(mount))?)?;
            }
            // Validate all original spellings before consuming the inventory.
            // Comparing the actual resolved path (not just its relocated name)
            // also catches a changed source under equivalent root mappings.
            for (destination, file) in &self.file_set {
                file.source.validate()?;
                anyhow::ensure!(
                    relative_tree_path(self.roots.map(&file.source.resolved).into_owned())
                        == *destination,
                    "toolchain root mapping changed after discovery: {}",
                    file.source.resolved.display()
                );
            }
            self.roots.validate_aliases()?;
            self.physical
                .append_native_topology(&mut mapping, Some(&self.roots))?;
            for (from, to) in &self.helper_aliases {
                mapping.add_symlink(
                    relative(&relative_tree_path(from.clone()))?,
                    self.roots.map(to).as_os_str().as_bytes().to_vec(),
                    modified,
                )?;
            }
            for (destination, file) in self.file_set {
                let path = relative(&destination)?;
                if let Some(bytes) = file.generated {
                    use std::os::unix::fs::MetadataExt;
                    let metadata = fs::metadata(&file.source.resolved)?;
                    mapping.add_bytes(path, bytes, TreeMetadata::compiler_file(metadata.mode()))?;
                } else if !reference(&file.source.resolved, &mut mapping, path.clone())? {
                    mapping.add_file(
                        path,
                        file.source.resolved,
                        MappedMetadata::Normalize(modified),
                    )?;
                }
            }
            Ok(mapping)
        }

        /// Simplify the path and strip the leading slash.
        ///
        /// Symlinks in the path are recorded for inclusion in the native tree.
        fn resolve_tree_path(&mut self, path: &Path) -> Result<(PathBuf, PathBuf)> {
            let path = self.roots.resolve_alias(path);
            let resolved = self.physical.resolve(&path)?;
            let destination = relative_tree_path(self.roots.map(&resolved).into_owned());
            Ok((resolved, destination))
        }
    }

    impl Default for ToolchainPackageBuilder {
        fn default() -> Self {
            Self::new()
        }
    }

    #[test]
    fn executable_discovery_is_distinct_from_file_capture() -> Result<()> {
        let executable = std::env::current_exe()?;
        let libraries = crate::compiler::dynamic_dependencies::selected_runtime_files(
            &executable,
            &[],
            &std::env::current_dir()?,
        )?;
        let mut builder = ToolchainPackageBuilder::new();
        builder.add_file(executable.clone())?;
        assert!(builder.probed_executables.is_empty());
        builder.add_executable_and_deps(executable.clone(), &[], &std::env::current_dir()?)?;
        assert_eq!(
            builder.probed_executables.values().next(),
            Some(&BTreeSet::from([executable.clone()]))
        );
        for library in libraries {
            let (_, path) = builder.resolve_tree_path(&library)?;
            assert!(builder.file_set.contains_key(&path));
        }
        let files = builder.file_set.keys().cloned().collect::<Vec<_>>();
        builder.add_executable_and_deps(executable, &[], &std::env::current_dir()?)?;
        assert_eq!(builder.file_set.keys().cloned().collect::<Vec<_>>(), files);
        assert_eq!(builder.probed_executables.len(), 1);
        // Same executable in a distinct probe context must not reuse the
        // earlier closure without resolving it.
        let executable = std::env::current_exe()?;
        let other = tempfile::tempdir()?;
        builder.add_executable_and_deps(executable, &[], other.path())?;
        assert_eq!(builder.probed_executables.len(), 2);
        Ok(())
    }

    #[test]
    fn native_package_identity_tracks_content_not_mount_alias() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        fs::create_dir(&first)?;
        fs::create_dir(&second)?;
        fs::write(first.join("compiler"), b"compiler bytes")?;
        fs::copy(first.join("compiler"), second.join("compiler"))?;
        let inventory = |root: &Path| -> Result<_> {
            let mut builder = ToolchainPackageBuilder::new();
            builder.add_root_mapping(root.to_owned(), PathBuf::from("/toolchain"));
            builder.add_file(root.join("compiler"))?;
            builder.into_native_mapping()?.prepare()
        };
        let original = inventory(&first)?;
        assert_eq!(original.id(), inventory(&second)?.id());
        fs::write(second.join("compiler"), b"different compiler")?;
        assert_ne!(original.id(), inventory(&second)?.id());
        Ok(())
    }

    #[test]
    fn toolchain_relocation_rejects_conflicting_files_but_preserves_aliases() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        fs::create_dir(&first)?;
        fs::create_dir(&second)?;
        fs::write(first.join("compiler"), b"first compiler")?;
        fs::write(second.join("compiler"), b"second compiler")?;
        std::os::unix::fs::symlink("compiler", first.join("alias"))?;
        let mut builder = ToolchainPackageBuilder::new();
        builder.add_root_mapping(first.clone(), "/toolchain".into());
        builder.add_root_mapping(second.clone(), "/toolchain".into());
        builder.add_file(first.join("compiler"))?;
        builder.add_file(first.join("alias"))?;
        builder.add_file(first.join("compiler"))?;
        let error = builder
            .add_file(second.join("compiler"))
            .expect_err("different physical files must not overwrite one logical path");
        assert!(error.to_string().contains("conflicting toolchain files"));
        let tree = builder.into_native_mapping()?.prepare()?;
        assert!(
            tree.manifest()
                .entries
                .contains_key(b"toolchain/compiler".as_slice())
        );
        assert!(
            tree.manifest()
                .entries
                .contains_key(b"toolchain/alias".as_slice())
        );
        Ok(())
    }

    #[test]
    fn toolchain_directory_observations_share_root_relocation_and_validation() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let physical = root.join("installation");
        let empty = physical.join("empty");
        fs::create_dir_all(&empty)?;
        let mut builder = ToolchainPackageBuilder::new();
        builder.add_root_mapping(physical.clone(), "/toolchain".into());
        builder.add_dir(&empty)?;
        let tree = builder.into_native_mapping()?.prepare()?;
        assert!(
            tree.manifest()
                .entries
                .contains_key(b"toolchain/empty".as_slice())
        );

        let mut builder = ToolchainPackageBuilder::new();
        builder.add_root_mapping(physical.clone(), "/toolchain".into());
        builder.add_dir(&empty)?;
        fs::remove_dir(&empty)?;
        fs::create_dir(physical.join("other"))?;
        symlink("other", &empty)?;
        let error = builder
            .into_native_mapping()
            .err()
            .context("stale directory accepted")?;
        assert!(
            error
                .to_string()
                .contains("input directory changed during tree planning")
        );
        Ok(())
    }

    #[test]
    fn normalized_toolchain_file_merges_independently_of_observation_order() -> Result<()> {
        use crate::build_runtime::TreeEntry;
        use std::{
            io::Read as _,
            os::unix::fs::{PermissionsExt, symlink},
        };
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let source = root.join("compiler");
        let alias = root.join("alias");
        fs::write(&source, b"original")?;
        fs::set_permissions(&source, std::fs::Permissions::from_mode(0o755))?;
        symlink("compiler", &alias)?;
        let capture = |generated_first: bool| -> Result<_> {
            let mut builder = ToolchainPackageBuilder::new();
            builder.add_root_mapping(root.clone(), "/toolchain".into());
            if generated_first {
                builder.add_file_bytes(&alias, b"normalized".to_vec())?;
                builder.add_file(source.clone())?;
            } else {
                builder.add_file(source.clone())?;
                builder.add_file_bytes(&alias, b"normalized".to_vec())?;
            }
            builder.add_file_bytes(&source, b"normalized".to_vec())?;
            assert!(
                builder
                    .add_file_bytes(&alias, b"different".to_vec())
                    .is_err()
            );
            assert_eq!(builder.file_set.len(), 1);
            builder.into_native_mapping()?.prepare()
        };
        let tree = capture(false)?;
        assert_eq!(tree.id(), capture(true)?.id());
        let Some(TreeEntry::File { blob, metadata }) = tree
            .manifest()
            .entries
            .get(b"toolchain/compiler".as_slice())
        else {
            bail!("normalized file missing");
        };
        assert_eq!(metadata.mode, 0o755);
        let mut bytes = Vec::new();
        tree.open_blob(blob.id)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"normalized");
        Ok(())
    }

    #[test]
    fn toolchain_rejects_source_change_hidden_by_root_relocation() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        let alias = temp.path().join("installation");
        for root in [&first, &second] {
            fs::create_dir(root)?;
            fs::write(root.join("compiler"), b"compiler")?;
        }
        symlink(&first, &alias)?;
        let mut builder = ToolchainPackageBuilder::new();
        builder.add_root_mapping(alias.clone(), "/toolchain".into());
        builder.add_root_mapping(second.clone(), "/toolchain".into());
        builder.add_file(alias.join("compiler"))?;
        fs::remove_file(&alias)?;
        symlink(&second, &alias)?;
        let error = builder
            .into_native_mapping()
            .err()
            .context("changed source accepted")?;
        assert!(
            error
                .to_string()
                .contains("input source changed after discovery")
        );
        Ok(())
    }

    #[test]
    fn native_cross_toolchain_preserves_gcc_lexical_helper_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let toolchain = temp.path().join("toolchain");
        fs::create_dir_all(toolchain.join("bin"))?;
        fs::create_dir_all(toolchain.join("lib/gcc/cross-target/1"))?;
        fs::create_dir_all(toolchain.join("cross-target/bin"))?;
        fs::write(toolchain.join("cross-target/bin/as"), b"fake assembler")?;
        let reported =
            toolchain.join("bin/../lib/gcc/cross-target/1/../../../../cross-target/bin/as");
        let mut builder = ToolchainPackageBuilder::new();
        builder.add_file(reported.clone())?;
        let store = crate::build_runtime::NativeStore::open(&temp.path().join("store"))?;
        let tree = builder.into_native_mapping()?.prepare()?.import(&store)?;
        let view = tree.materialize(temp.path(), &mut || Ok(()))?;
        assert_eq!(
            fs::read(view.root().join(reported.strip_prefix("/")?))?,
            b"fake assembler"
        );
        Ok(())
    }

    #[test]
    fn toolchain_root_mapping_changes_logical_path() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let sysroot = temp.path().join("toolchain");
        std::fs::create_dir_all(sysroot.join("bin"))?;
        let rustc = sysroot.join("bin/rustc");
        std::fs::write(&rustc, b"rustc")?;

        let mut builder = ToolchainPackageBuilder::new();
        builder.add_root_mapping(sysroot, PathBuf::from("/rust"));
        assert_eq!(
            builder.resolve_tree_path(&rustc)?.1,
            PathBuf::from("rust/bin/rustc")
        );
        Ok(())
    }

    #[cfg(feature = "native-store")]
    #[test]
    fn native_toolchain_mapping_ignores_declared_root_alias_topology() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("real-toolchain");
        std::fs::create_dir_all(root.join("bin"))?;
        std::fs::write(root.join("bin/compiler"), b"compiler")?;
        std::os::unix::fs::symlink("compiler", root.join("bin/inner"))?;
        let campaign = temp.path().join("campaign/rustup/toolchains");
        std::fs::create_dir_all(&campaign)?;
        let alias = campaign.join("nightly");
        std::os::unix::fs::symlink(&root, &alias)?;
        let capture = |path: &Path| -> Result<_> {
            let mut builder = ToolchainPackageBuilder::new();
            builder.add_root_mapping(root.clone(), "/rust".into());
            builder.add_root_mapping(path.to_owned(), "/rust".into());
            builder.add_file(path.join("bin/inner"))?;
            builder.into_native_mapping()?.prepare()
        };
        let direct = capture(&root)?;
        let aliased = capture(&alias)?;
        assert_eq!(direct.manifest(), aliased.manifest());
        Ok(())
    }

    #[cfg(feature = "native-store")]
    #[test]
    fn native_toolchain_mapping_rebases_symlink_sources_and_targets() -> Result<()> {
        use crate::build_runtime::{NativeStore, TreeEntry, TreePath};
        let temp = tempfile::tempdir()?;
        let sysroot = temp.path().join("toolchain");
        std::fs::create_dir_all(sysroot.join("bin"))?;
        std::fs::write(sysroot.join("bin/compiler"), b"compiler")?;
        std::os::unix::fs::symlink("compiler", sysroot.join("bin/alias"))?;

        let mut builder = ToolchainPackageBuilder::new();
        builder.add_root_mapping(sysroot.clone(), "/rust".into());
        builder.add_file(sysroot.join("bin/alias"))?;
        let store = NativeStore::open(&temp.path().join("cas"))?;
        let tree = builder.into_native_mapping()?.prepare()?.import(&store)?;
        let entries = &tree.manifest().entries;
        assert!(matches!(
            entries.get(&TreePath::new(b"rust/bin/compiler".to_vec())?),
            Some(TreeEntry::File { .. })
        ));
        assert!(matches!(
            entries.get(&TreePath::new(b"rust/bin/alias".to_vec())?),
            Some(TreeEntry::Symlink { target, .. }) if target == b"/rust/bin/compiler"
        ));
        Ok(())
    }

    #[test]
    fn native_toolchain_and_source_observations_share_physical_symlink_topology() -> Result<()> {
        use crate::build_runtime::{TreeEntry, TreeMetadata, TreePath, TreeRecipe};
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        fs::create_dir_all(root.join("actual/deep"))?;
        fs::write(root.join("actual/lib.so.1"), b"library")?;
        std::os::unix::fs::symlink("lib.so.1", root.join("actual/lib.so"))?;
        std::os::unix::fs::symlink("actual", root.join("lib"))?;
        let alias = root.join("lib/deep/../lib.so");
        let mut builder = ToolchainPackageBuilder::new();
        builder.add_file(alias.clone())?;
        let toolchain = builder.into_native_mapping()?.prepare()?;
        let mut inputs = super::CompilerInputs::new(crate::dist::PathTransformer::new());
        inputs.file(&alias, None)?;
        inputs.directory(&root.join("lib/deep"))?;
        let inputs = inputs.into_native_mapping()?.prepare()?;
        let union = TreeRecipe::union(
            TreeMetadata::COMPILER_DIRECTORY,
            [toolchain.id(), inputs.id()],
        )
        .compose(&BTreeMap::from([
            (toolchain.id(), toolchain.manifest()),
            (inputs.id(), inputs.manifest()),
        ]))?;
        let relative = |path: &Path| {
            TreePath::new(
                path.strip_prefix("/")?
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            )
        };
        for (link, target) in [
            ("lib", b"actual".as_slice()),
            ("actual/lib.so", b"lib.so.1".as_slice()),
        ] {
            assert!(
                matches!(union.entries.get(&relative(&root.join(link))?), Some(TreeEntry::Symlink { target: actual, .. }) if actual == target)
            );
        }
        Ok(())
    }

    /// Strip a leading slash, if any.
    fn relative_tree_path(path: PathBuf) -> PathBuf {
        path.strip_prefix(Component::RootDir)
            .map(ToOwned::to_owned)
            .unwrap_or(path)
    }
}

/// A resolved physical source and the distinct spellings that selected it.
/// An unaliased file needs no separate spelling allocation. All declarations
/// of a logical file must select the same physical path, and every observed
/// alias must still select it when the inventory is consumed.
#[derive(Clone)]
struct InputSource {
    resolved: PathBuf,
    aliases: Vec<PathBuf>,
}

impl InputSource {
    fn new(observed: PathBuf, resolved: PathBuf) -> Self {
        let aliases = if observed == resolved {
            Vec::new()
        } else {
            vec![observed]
        };
        Self { resolved, aliases }
    }

    fn merge(&mut self, other: Self) -> Result<()> {
        anyhow::ensure!(
            self.resolved == other.resolved,
            "conflicting compiler input sources"
        );
        for alias in other.aliases {
            if !self.aliases.contains(&alias) {
                self.aliases.push(alias);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn validate(&self) -> Result<()> {
        for path in std::iter::once(&self.resolved).chain(&self.aliases) {
            anyhow::ensure!(
                path.canonicalize()? == self.resolved,
                "input source changed after discovery: {}",
                path.display()
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn resolve(self) -> Result<PathBuf> {
        self.validate()?;
        Ok(self.resolved)
    }
}

/// Plan compiler-input tree paths in a single namespace. In the physical
/// Unix layout this preserves symlink and parent-traversal semantics. In the
/// relocated layout, use the compiler's root mappings for mapped inputs and
/// preserve physical topology for unmapped inputs. Directory inputs never
/// imply copying a directory tree.
pub(crate) struct InputTreePaths {
    layout: crate::dist::PathLayout,
    directories: std::collections::BTreeSet<String>,
    mapped_directories: std::collections::BTreeMap<PathBuf, InputSource>,
    #[cfg(unix)]
    physical: PhysicalInputLayout,
}

impl InputTreePaths {
    pub(crate) fn new(transformer: crate::dist::PathTransformer) -> Self {
        Self {
            layout: transformer.into_layout(),
            directories: std::collections::BTreeSet::new(),
            mapped_directories: std::collections::BTreeMap::new(),
            #[cfg(unix)]
            physical: PhysicalInputLayout::default(),
        }
    }

    fn tree_path(&self, path: &Path) -> Result<String> {
        self.layout
            .logical_absolute_path(path)
            .with_context(|| format!("Unable to transform compiler input {}", path.display()))
    }

    fn record_mapped_directory(&mut self, logical: String) {
        if logical != "/" {
            self.directories.insert(logical);
        }
    }

    /// Normalize the worker spelling, recording every directory that must
    /// be entered before a parent step. The worker's root mappings need
    /// not have the same depth or nesting as the caller's physical roots.
    fn normalize_logical_path(&mut self, logical: String) -> Result<String> {
        anyhow::ensure!(
            logical.starts_with('/'),
            "compiler input path is not absolute"
        );
        if logical == "/"
            || logical
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
        {
            return Ok(logical);
        }
        let mut components = Vec::new();
        for part in logical.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if !components.is_empty() {
                        self.record_mapped_directory(format!("/{}", components.join("/")));
                        components.pop();
                    }
                }
                _ => components.push(part),
            }
        }
        Ok(format!("/{}", components.join("/")))
    }

    #[cfg(unix)]
    fn physical_tree_path(path: &Path) -> Result<String> {
        path.to_str()
            .map(str::to_owned)
            .with_context(|| format!("Unable to encode compiler input {}", path.display()))
    }

    fn resolve_mapped(&mut self, path: &Path) -> Result<(InputSource, String)> {
        // Resolve the original host spelling using the kernel's filesystem
        // semantics, including symlinks and every traversed directory.
        // Independently normalize the worker spelling: relocated inputs are
        // flat logical placements, not a reconstruction of host symlinks.
        let logical = self.tree_path(path)?;
        let resolved = path.canonicalize()?;
        Ok((
            InputSource::new(path.to_owned(), resolved),
            self.normalize_logical_path(logical)?,
        ))
    }

    #[cfg(target_os = "linux")]
    fn validate_mapped_directories(&self) -> Result<()> {
        for source in self.mapped_directories.values() {
            source.validate()?;
            anyhow::ensure!(
                source.resolved.is_dir(),
                "input directory changed during tree planning: {}",
                source.resolved.display()
            );
        }
        Ok(())
    }

    fn file(&mut self, path: &Path) -> Result<(InputSource, String)> {
        #[cfg(unix)]
        if !self.layout.has_root_mapping(path) {
            let resolved = self.physical.resolve(path)?;
            // A physical symlink can point into a relocated source root.
            // Its literal target must exist independently of the mapped copy.
            let remote = Self::physical_tree_path(&resolved)?;
            return Ok((InputSource::new(path.to_owned(), resolved), remote));
        }
        self.resolve_mapped(path)
    }

    /// Preserve real prefix traversal, without turning a generated output
    /// directory into an input merely because a previous build created it.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn generated_output_parent(&mut self, path: &Path, cwd: &Path) -> Result<String> {
        use crate::build_runtime::lexical_path;
        let (existing, resolved) = crate::output_staging::resolve_output_parent(path)?;
        let existing_resolved = existing.canonicalize()?;
        if existing_resolved == lexical_path(existing) {
            // Select a stable writable anchor independent of the presence
            // of intermediate generated directories. Actual observed
            // directories are separately captured by the input discovery.
            let common = cwd
                .ancestors()
                .find(|ancestor| existing_resolved.starts_with(ancestor))
                .context("missing generated output anchor")?;
            let anchor = if common == Path::new("/") {
                existing_resolved.components().take(2).collect::<PathBuf>()
            } else {
                common.to_owned()
            };
            self.directory(&anchor)?;
            if self.layout.has_root_mapping(path) {
                let logical = self.tree_path(path)?;
                return self.normalize_logical_path(logical);
            }
            // Resolve existing lexical traversal and record any directories
            // that must be entered before a parent step.
            self.physical.resolve(existing)?;
        } else {
            // Preserve a caller-provided symlink and its existing target.
            // Projected module actions qualify only nonaliased parents.
            self.directory(existing)?;
        }
        self.tree_path(&resolved)
    }

    pub(crate) fn directory(&mut self, path: &Path) -> Result<String> {
        #[cfg(unix)]
        if !self.layout.has_root_mapping(path) {
            let resolved = self.physical.add_directory(path)?;
            return Self::physical_tree_path(&resolved);
        }
        let (source, remote) = self.resolve_mapped(path)?;
        anyhow::ensure!(
            source.resolved.is_dir(),
            "Missing compiler input directory {}",
            path.display()
        );
        match self.mapped_directories.entry(source.resolved.clone()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(source);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                entry.get_mut().merge(source)?;
            }
        }
        self.record_mapped_directory(remote.clone());
        Ok(remote)
    }
}

/// Toolchain root relocation is independent of observed filesystem topology.
#[cfg(target_os = "linux")]
#[derive(Clone)]
struct ToolchainRoots {
    mappings: super::roots::RootTable<PathBuf>,
    // Declared installation aliases are resolved before walking physical paths;
    // these aliases themselves are not sandbox entries.
    aliases: super::roots::RootTable<PathBuf>,
}

#[cfg(target_os = "linux")]
impl ToolchainRoots {
    const fn new() -> Self {
        Self {
            mappings: super::roots::RootTable::new(),
            aliases: super::roots::RootTable::new(),
        }
    }

    fn add(&mut self, local: PathBuf, logical: PathBuf) {
        let real = local.canonicalize().unwrap_or_else(|_| local.clone());
        if real != local {
            self.aliases.insert(local, real.clone());
        }
        self.mappings.insert(real, logical);
    }

    fn resolve_alias<'a>(&self, path: &'a Path) -> std::borrow::Cow<'a, Path> {
        self.aliases
            .find(path, [])
            .map_or(std::borrow::Cow::Borrowed(path), |(_, real, suffix)| {
                std::borrow::Cow::Owned(real.join(suffix))
            })
    }

    fn map<'a>(&self, path: &'a Path) -> std::borrow::Cow<'a, Path> {
        let path = self.resolve_alias(path);
        if let Some((_, logical, suffix)) = self.mappings.find(&path, []) {
            return std::borrow::Cow::Owned(logical.join(suffix));
        }
        path
    }

    const fn is_empty(&self) -> bool {
        self.mappings.is_empty()
    }

    fn runtime_layout(&self) -> Result<super::PathLayout> {
        let mut transformer = super::PathTransformer::new();
        for (physical, logical) in self.mappings.iter() {
            transformer.add_root_mapping(
                physical.clone(),
                logical.to_str().context("non-UTF8 toolchain root")?,
            );
        }
        Ok(transformer.into_layout())
    }

    fn validate_aliases(&self) -> Result<()> {
        for (alias, expected) in self.aliases.iter() {
            anyhow::ensure!(
                alias.canonicalize()? == *expected,
                "toolchain root alias changed after discovery: {}",
                alias.display()
            );
        }
        Ok(())
    }

    fn relocate_link(
        &self,
        link: &Path,
        literal_target: &Path,
    ) -> Result<Option<(PathBuf, PathBuf)>> {
        let from = self.map(link);
        let target = link
            .parent()
            .context("toolchain symlink has no parent")?
            .join(literal_target);
        let resolved = target.canonicalize()?;
        let relocated = self.map(&resolved);
        if from == relocated {
            return Ok(None);
        }
        // A physical link preserves literal bytes and intermediate hops.
        // Relocated toolchain roots retain the canonical target contract.
        let to = if from == link && relocated == resolved {
            literal_target.to_owned()
        } else {
            relocated.into_owned()
        };
        Ok(Some((from.into_owned(), to)))
    }
}

/// A literal path needs its endpoint and symlink spellings, plus the
/// directories entered before a parent step. The latter only need directory
/// entries: unrelated descendants can still be placed in relocated roots.
#[cfg(target_os = "linux")]
pub(crate) struct LiteralInputCoordinates {
    pub paths: Vec<PathBuf>,
    pub traversal_directories: std::collections::BTreeSet<PathBuf>,
}

#[cfg(target_os = "linux")]
pub(crate) fn literal_input_coordinates(path: &Path) -> Result<LiteralInputCoordinates> {
    let mut layout = PhysicalInputLayout::new();
    let resolved = layout.resolve(path)?;
    Ok(LiteralInputCoordinates {
        paths: std::iter::once(path.to_owned())
            .chain(std::iter::once(resolved))
            .chain(layout.links.into_keys())
            .collect(),
        traversal_directories: layout.directories,
    })
}

/// Physical-layout Rust inputs must retain the paths by which the compiler
/// reaches them, not merely the bytes at their canonical destinations.
/// Resolve file and directory inputs into a single logical namespace, retaining
/// traversed directories and symlink entries along the way. No tree entry
/// contains a parent component, and no file is emitted beneath a symlink.
#[cfg(unix)]
#[derive(Clone, Default)]
struct PhysicalInputLayout {
    directories: std::collections::BTreeSet<PathBuf>,
    links: std::collections::BTreeMap<PathBuf, PathBuf>,
    nodes: std::collections::BTreeSet<PathBuf>,
}

#[cfg(unix)]
impl PhysicalInputLayout {
    const fn new() -> Self {
        Self {
            directories: std::collections::BTreeSet::new(),
            links: std::collections::BTreeMap::new(),
            nodes: std::collections::BTreeSet::new(),
        }
    }

    /// Resolve an existing absolute input, remembering the filesystem entries
    /// required to resolve its original spelling inside a worker's root.
    fn resolve(&mut self, path: &Path) -> Result<PathBuf> {
        if !path.is_absolute() {
            bail!("Physical tree input must be absolute: {}", path.display());
        }
        // Let the OS validate existence, trailing slashes, and symlink loops,
        // and check that the collected topology agrees with its resolution.
        let expected = path.canonicalize()?;
        let resolved = self.resolve_components(path, 0)?;
        if resolved != expected {
            bail!(
                "Input path changed during tree planning: {}",
                path.display()
            );
        }
        Ok(resolved)
    }

    fn resolve_components(&mut self, path: &Path, depth: usize) -> Result<PathBuf> {
        if depth > 40 {
            bail!("Too many input symlink traversals: {}", path.display());
        }
        let mut current = PathBuf::from("/");
        for component in path.components() {
            match component {
                Component::RootDir => current = PathBuf::from("/"),
                Component::CurDir => {}
                Component::ParentDir => {
                    // The kernel must enter this directory before processing
                    // .., including when the preceding component was a link.
                    if current != Path::new("/") {
                        self.directories.insert(current.clone());
                    }
                    current.pop();
                }
                Component::Normal(name) => {
                    let candidate = current.join(name);
                    if self.nodes.contains(&candidate) {
                        current = candidate;
                        continue;
                    }
                    let target = if let Some(target) = self.links.get(&candidate) {
                        Some(target.clone())
                    } else if fs::symlink_metadata(&candidate)?.is_symlink() {
                        let target = candidate.read_link()?;
                        self.links.insert(candidate.clone(), target.clone());
                        Some(target)
                    } else {
                        self.nodes.insert(candidate.clone());
                        None
                    };
                    current = if let Some(target) = target {
                        self.resolve_components(&current.join(target), depth + 1)?
                    } else {
                        candidate
                    };
                }
                Component::Prefix(_) => bail!("Unexpected prefix in Unix tree input"),
            }
        }
        Ok(current)
    }

    /// Validate the literal link targets, not merely their final canonical
    /// destinations. Equivalent retargeting can still be visible to readlink
    /// and must not publish the stale topology of a previous observation.
    fn validate_links(&self) -> Result<()> {
        for (link, target) in &self.links {
            anyhow::ensure!(
                link.read_link()? == *target,
                "input symlink changed during tree planning: {}",
                link.display()
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn validate_topology(&self) -> Result<()> {
        self.validate_links()?;
        for directory in &self.directories {
            anyhow::ensure!(
                directory.is_dir() && directory.canonicalize()? == *directory,
                "input directory changed during tree planning: {}",
                directory.display()
            );
        }
        Ok(())
    }

    /// Emit the same validated physical topology for compiler inputs and
    /// toolchains. Only explicit toolchain relocation needs to canonicalize
    /// symlink targets; physical captures retain their exact observed bytes.
    #[cfg(target_os = "linux")]
    fn append_native_topology(
        &self,
        mapping: &mut crate::build_runtime::MappedTree,
        roots: Option<&ToolchainRoots>,
    ) -> Result<()> {
        use crate::build_runtime::{TreeMetadata, TreePath};
        use std::{borrow::Cow, os::unix::ffi::OsStrExt};

        self.validate_topology()?;
        let roots = roots.filter(|roots| !roots.is_empty());
        let relative =
            |path: &Path| TreePath::new(path.strip_prefix("/")?.as_os_str().as_bytes().to_vec());
        for directory in &self.directories {
            let destination = roots.map_or(Cow::Borrowed(directory.as_path()), |roots| {
                roots.map(directory)
            });
            if destination != Path::new("/") {
                mapping.add_directory(relative(&destination)?)?;
            }
        }
        for (link, target) in &self.links {
            if let Some(roots) = roots {
                if let Some((from, to)) = roots.relocate_link(link, target)? {
                    mapping.add_observed_symlink(
                        relative(&from)?,
                        link,
                        to.as_os_str().as_bytes().to_vec(),
                        TreeMetadata::COMPILER_DIRECTORY.modified,
                    )?;
                }
            } else {
                mapping.add_observed_symlink(
                    relative(link)?,
                    link,
                    target.as_os_str().as_bytes().to_vec(),
                    TreeMetadata::COMPILER_DIRECTORY.modified,
                )?;
            }
        }
        Ok(())
    }

    fn add_directory(&mut self, path: &Path) -> Result<PathBuf> {
        let resolved = self.resolve(path)?;
        if !resolved.is_dir() {
            bail!(
                "Physical tree directory is not a directory: {}",
                path.display()
            );
        }
        if resolved != Path::new("/") {
            self.directories.insert(resolved.clone());
        }
        Ok(resolved)
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn physical_native_tree_preserves_aliases_and_parent_traversal() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    for dir in [
        "project",
        "actual/deep",
        "actual/policy",
        "actual/empty",
        "project/policy",
    ] {
        fs::create_dir_all(root.join(dir))?;
    }
    let policy = root.join("actual/policy");
    fs::write(policy.join("actual.toml"), b"actual policy")?;
    fs::write(root.join("project/policy/clippy.toml"), b"wrong policy")?;
    symlink("actual.toml", policy.join("clippy.toml"))?;
    symlink("../actual/deep", root.join("project/hop"))?;
    symlink("hop", root.join("project/link"))?;
    symlink("../actual/empty", root.join("project/empty"))?;
    let lexical = root.join("project/link/../policy");
    let file = lexical.join("clippy.toml");

    let mut inputs = CompilerInputs::new(crate::dist::PathTransformer::new());
    inputs.directory(&lexical)?;
    inputs.directory(&root.join("project/empty"))?;
    inputs.file(&file, None)?;
    inputs.file(&policy.join("actual.toml"), None)?;
    let store = crate::build_runtime::NativeStore::open(&root.join("store"))?;
    let tree = inputs.into_native_mapping()?.prepare()?.import(&store)?;
    let view = tree.materialize(&root, &mut || Ok(()))?;
    let in_tree =
        |path: &Path| -> Result<PathBuf> { Ok(view.root().join(path.strip_prefix("/")?)) };
    assert_eq!(fs::read(in_tree(&file)?)?, b"actual policy");
    assert!(in_tree(&root.join("project/empty"))?.is_dir());
    assert!(in_tree(&root.join("actual/deep"))?.is_dir());
    assert_eq!(
        fs::read_link(in_tree(&root.join("project/link"))?)?,
        Path::new("hop")
    );
    assert_eq!(
        fs::read_link(in_tree(&root.join("project/hop"))?)?,
        Path::new("../actual/deep")
    );
    assert_eq!(
        fs::read_link(in_tree(&policy.join("clippy.toml"))?)?,
        Path::new("actual.toml")
    );
    assert!(!in_tree(&root.join("project/policy/clippy.toml"))?.exists());
    Ok(())
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn native_inventories_reject_changed_literal_symlink_targets() -> Result<()> {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let source = root.join("file");
    let alias = root.join("alias");
    fs::write(&source, b"data")?;
    symlink("file", &alias)?;
    let mut inputs = CompilerInputs::new(crate::dist::PathTransformer::new());
    inputs.file(&alias, None)?;
    let mut tools = ToolchainPackageBuilder::new();
    tools.add_file(alias.clone())?;
    let mut probe = CompilerInputs::new(crate::dist::PathTransformer::new());
    probe.file(&alias, None)?;
    fs::remove_file(&alias)?;
    symlink("./file", &alias)?;
    assert_eq!(alias.canonicalize()?, source);
    let inputs_error = inputs
        .into_native_mapping()
        .err()
        .context("stale input symlink accepted")?;
    let tools_error = tools
        .into_native_mapping()
        .err()
        .context("stale toolchain symlink accepted")?;
    let probe_error = probe
        .discovery_sandbox(&root.join("probe"))
        .err()
        .context("stale probe symlink accepted")?;
    for error in [inputs_error, tools_error, probe_error] {
        assert!(
            error
                .to_string()
                .contains("input symlink changed during tree planning")
        );
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn physical_input_rejects_missing_traversal_and_symlink_loops() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fs::write(root.join("file"), b"data")?;
    symlink("loop", root.join("loop"))?;
    let mut paths = InputTreePaths::new(crate::dist::PathTransformer::new());
    assert!(paths.file(&root.join("missing/../file")).is_err());
    assert!(paths.directory(&root.join("loop")).is_err());
    assert!(paths.directory(&root.join("file")).is_err());
    Ok(())
}
