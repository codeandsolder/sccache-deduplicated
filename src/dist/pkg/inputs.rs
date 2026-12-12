//! Compiler input discovery and path topology for native CAS capture.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    path::{Path, PathBuf},
};

use fs_err as fs;

use super::{InputSource, InputTreePaths};
use crate::{
    dist::PathTransformer,
    errors::{Context, Result, anyhow},
};

/// Independent link consumption wins over any narrower frontend role.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InputRole {
    CodegenOnly,
    RustMetadata,
    RustArchive,
    Shared,
}

impl InputRole {
    const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Shared, _) | (_, Self::Shared) => Self::Shared,
            (Self::RustMetadata, Self::RustArchive) | (Self::RustArchive, Self::RustMetadata) => {
                Self::Shared
            }
            (Self::RustMetadata, _) | (_, Self::RustMetadata) => Self::RustMetadata,
            (Self::RustArchive, _) | (_, Self::RustArchive) => Self::RustArchive,
            (Self::CodegenOnly, Self::CodegenOnly) => Self::CodegenOnly,
        }
    }
}

struct InputFile {
    source: InputSource,
    generated: Option<Vec<u8>>,
    role: InputRole,
}

/// A private input may be readable to the requesting process but inaccessible
/// after Bubblewrap remaps its UID/GID (notably a root request for a user-owned
/// mode-0600 file). Materialize only such restricted inodes, with the same
/// permissions as the worker's normalized compiler tree. Retain normal
/// read-only bindings for publicly accessible toolchain and source files.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct RestrictedProbeInputs {
    copies: BTreeMap<(u64, u64), (crate::build_runtime::FileVersion, PathBuf)>,
}

#[cfg(target_os = "linux")]
impl RestrictedProbeInputs {
    fn place(&mut self, source: &Path, local: &Path, generated: Option<Vec<u8>>) -> Result<bool> {
        use crate::build_runtime::{FileVersion, TreeMetadata, try_reflink};
        use std::{
            io::Write as _,
            os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
        };
        let metadata = fs::metadata(source)?;
        let normalized = TreeMetadata::compiler_file(metadata.mode());
        let public = normalized.mode & 0o005;
        if generated.is_none() && metadata.mode() & public == public {
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(local)?;
            return Ok(false);
        }
        if let Some(bytes) = generated {
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(local)?;
            file.write_all(&bytes)?;
            file.set_permissions(std::fs::Permissions::from_mode(normalized.mode))?;
            return Ok(true);
        }
        let input = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(source)?;
        let version = FileVersion::from(&metadata);
        anyhow::ensure!(
            FileVersion::from(&input.metadata()?) == version,
            "restricted probe input changed before capture"
        );
        let identity = (metadata.dev(), metadata.ino());
        if let Some((previous_version, previous)) = self.copies.get(&identity) {
            anyhow::ensure!(
                *previous_version == version,
                "restricted probe hardlink changed during capture"
            );
            fs::hard_link(previous, local)?;
        } else {
            let mut output = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(local)?;
            if !try_reflink(&input, &output)? {
                output.set_len(0)?;
                anyhow::ensure!(
                    std::io::copy(&mut &input, &mut output)? == metadata.len(),
                    "restricted probe input length changed"
                );
            }
            output.set_permissions(std::fs::Permissions::from_mode(normalized.mode))?;
            self.copies.insert(identity, (version, local.to_owned()));
        }
        anyhow::ensure!(
            FileVersion::from(&input.metadata()?) == version
                && FileVersion::from(&fs::metadata(source)?) == version,
            "restricted probe input changed during capture"
        );
        Ok(true)
    }
}

pub struct CompilerInputs {
    paths: InputTreePaths,
    files: BTreeMap<String, InputFile>,
    #[cfg(target_os = "linux")]
    compiler_projected_dirs: std::collections::BTreeSet<crate::build_runtime::BuildPath>,
}

impl CompilerInputs {
    pub fn new(transformer: PathTransformer) -> Self {
        Self {
            paths: InputTreePaths::new(transformer),
            files: BTreeMap::new(),
            #[cfg(target_os = "linux")]
            compiler_projected_dirs: std::collections::BTreeSet::new(),
        }
    }

    pub fn directory(&mut self, path: &Path) -> Result<String> {
        self.paths.directory(path)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn compiler_projected_directory(&mut self, path: &Path) -> Result<()> {
        let logical = crate::build_runtime::BuildPath::new(self.directory(path)?.into_bytes())?;
        self.compiler_projected_dirs.insert(logical);
        Ok(())
    }

    pub fn file(&mut self, path: &Path, generated: Option<Vec<u8>>) -> Result<()> {
        self.file_with_role(path, |_| generated, InputRole::Shared)
    }

    /// The frontend discovered this file through codegen-only dependency
    /// discovery. Any independent declaration as a link input overrides
    /// this role, even when two spellings resolve to the same file.
    pub fn codegen_file(&mut self, path: &Path) -> Result<()> {
        self.file_with_role(path, |_| None, InputRole::CodegenOnly)
    }

    pub(crate) fn file_with_role(
        &mut self,
        path: &Path,
        generated: impl FnOnce(&Path) -> Option<Vec<u8>>,
        role: InputRole,
    ) -> Result<()> {
        self.record_file(path, generated, role).map(|_| ())
    }

    /// The actual normalized placement of an observed file. Qualification
    /// must compare this coordinate, not the unnormalized argv spelling.
    #[cfg(target_os = "linux")]
    pub(crate) fn observed_file_placement(&mut self, path: &Path) -> Result<String> {
        self.record_file(path, |_| None, InputRole::Shared)
    }

    fn record_file(
        &mut self,
        path: &Path,
        generated: impl FnOnce(&Path) -> Option<Vec<u8>>,
        role: InputRole,
    ) -> Result<String> {
        let (source, destination) = self.paths.file(path)?;
        let input = InputFile {
            generated: generated(&source.resolved),
            source,
            role,
        };
        match self.files.entry(destination.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(input);
            }
            Entry::Occupied(mut entry) => {
                if entry.get().generated != input.generated {
                    return Err(anyhow!(
                        "conflicting compiler input paths at {}",
                        entry.key()
                    ));
                }
                entry
                    .get_mut()
                    .source
                    .merge(input.source)
                    .with_context(|| {
                        format!("conflicting compiler input paths at {}", entry.key())
                    })?;
                entry.get_mut().role = entry.get().role.merge(role);
            }
        }
        Ok(destination)
    }

    /// Reuse the compiler's input placement for a metadata-only discovery
    /// query. Bind existing regular files read-only, rather than copying the
    /// toolchain or populating a second content store. The caller owns the
    /// private root until the query exits.
    #[cfg(target_os = "linux")]
    pub(crate) fn discovery_sandbox(
        self,
        root: &Path,
    ) -> Result<crate::build_runtime::sandbox::SandboxPlan> {
        use crate::build_runtime::sandbox::{MountAccess, SandboxPath, SandboxPlan};
        use std::os::unix::fs::symlink;

        let destination = |path: &Path| -> Result<PathBuf> {
            let path = SandboxPath::new(path)?;
            Ok(root.join(path.as_path().strip_prefix("/")?))
        };
        self.paths.validate_mapped_directories()?;
        self.paths.physical.validate_topology()?;
        let mut plan = SandboxPlan::new(root, MountAccess::ReadOnly)?;
        for directory in self
            .paths
            .directories
            .iter()
            .map(Path::new)
            .chain(self.paths.physical.directories.iter().map(PathBuf::as_path))
            .chain(["/tmp/home", "/proc", "/dev"].map(Path::new))
        {
            fs::create_dir_all(destination(directory)?)?;
        }
        // Cargo's discovery scratch is private. Keep any selected physical
        // paths under /tmp visible, rather than mounting over them.
        plan.bind(
            &root.join("tmp"),
            SandboxPath::new(Path::new("/tmp"))?,
            MountAccess::Writable,
        )?;
        let mut restricted = RestrictedProbeInputs::default();
        for (logical, input) in self.files {
            let source = input.source.resolve()?;
            let path = Path::new(&logical);
            let local = destination(path)?;
            fs::create_dir_all(
                local
                    .parent()
                    .ok_or_else(|| anyhow!("missing probe parent"))?,
            )?;
            if !restricted.place(&source, &local, input.generated)? {
                plan.bind(&source, SandboxPath::new(path)?, MountAccess::ReadOnly)?;
            }
        }
        // Install links only after all regular-file and directory creation.
        // Never follow a caller-supplied link outside the private probe root.
        let links = self
            .paths
            .physical
            .links
            .into_iter()
            .map(|(path, target)| Ok((destination(&path)?, target)))
            .collect::<Result<Vec<_>>>()?;
        for (local, _) in &links {
            fs::create_dir_all(
                local
                    .parent()
                    .ok_or_else(|| anyhow!("missing probe link parent"))?,
            )?;
        }
        for (local, target) in links {
            symlink(target, local)?;
        }
        Ok(plan)
    }

    /// Run a metadata-only query against precisely this input placement.
    #[cfg(target_os = "linux")]
    pub(crate) fn projected_discovery(
        self,
        invocation: &crate::build_runtime::sandbox::SandboxInvocation,
        control: &crate::build_runtime::QueryControl<'_>,
    ) -> Result<std::process::Output> {
        control.check()?;
        let scratch = tempfile::tempdir()?;
        let root = scratch.path().join("root");
        fs::create_dir(&root)?;
        self.discovery_sandbox(&root)?.discovery_output(
            Path::new("/usr/bin/bwrap"),
            invocation,
            control,
        )
    }

    #[cfg(target_os = "linux")]
    pub fn into_native_mapping(self) -> Result<crate::build_runtime::MappedTree> {
        Ok(self.into_native_input_plan()?.mapping)
    }

    #[cfg(target_os = "linux")]
    pub fn into_native_input_plan(self) -> Result<super::NativeInputPlan> {
        use crate::build_runtime::{MappedMetadata, MappedTree, TreeMetadata, TreePath};
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};

        self.paths.validate_mapped_directories()?;
        let directories = crate::build_runtime::TreeMetadata::COMPILER_DIRECTORY;
        let mut mapping = MappedTree::new(directories);
        let mut codegen_only = std::collections::BTreeSet::new();
        let mut link_metadata = std::collections::BTreeSet::new();
        let mut link_archives = std::collections::BTreeSet::new();
        let relative = |path: &Path| -> Result<TreePath> {
            TreePath::new(path.strip_prefix("/")?.as_os_str().as_bytes().to_vec())
        };
        for (destination, input) in self.files {
            let logical = Path::new(&destination);
            let path = relative(logical)?;
            match input.role {
                InputRole::CodegenOnly => {
                    codegen_only.insert(path.clone());
                }
                InputRole::RustMetadata => {
                    link_metadata.insert(path.clone());
                }
                InputRole::RustArchive => {
                    link_archives.insert(path.clone());
                }
                InputRole::Shared => {}
            }
            let source = input.source.resolve()?;
            if let Some(bytes) = input.generated {
                let metadata = fs::metadata(&source)?;
                mapping.add_bytes(path, bytes, TreeMetadata::compiler_file(metadata.mode()))?;
            } else {
                mapping.add_file(
                    path,
                    source,
                    MappedMetadata::Normalize(directories.modified),
                )?;
            }
        }
        for directory in &self.paths.directories {
            mapping.add_directory(relative(Path::new(directory))?)?;
        }
        self.paths
            .physical
            .append_native_topology(&mut mapping, None)?;
        Ok(super::NativeInputPlan {
            mapping,
            codegen_only,
            link_metadata,
            link_archives,
            source_prefix_maps: None,
            verified_tree: None,
            compiler_projected_dirs: self.compiler_projected_dirs,
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::build_runtime::TreePath;

    #[test]
    fn independently_declared_input_overrides_codegen_only_role() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        fs::write(root.join("source.rs"), b"source")?;
        fs::write(root.join("shared"), b"shared")?;
        fs::create_dir(root.join("sub"))?;
        let mut transformer = PathTransformer::new();
        transformer.add_root_mapping(root.clone(), "/workspace");
        let mut inputs = CompilerInputs::new(transformer);
        inputs.codegen_file(&root.join("source.rs"))?;
        inputs.codegen_file(&root.join("sub/../shared"))?;
        inputs.file(&root.join("shared"), None)?;
        inputs.codegen_file(&root.join("shared"))?;
        inputs.file_with_role(
            &root.join("sub/../shared"),
            |_| None,
            InputRole::RustMetadata,
        )?;
        fs::write(root.join("metadata.rmeta"), b"metadata")?;
        inputs.file_with_role(
            &root.join("metadata.rmeta"),
            |_| None,
            InputRole::RustMetadata,
        )?;
        inputs.codegen_file(&root.join("metadata.rmeta"))?;
        let plan = inputs.into_native_input_plan()?;
        assert_eq!(
            plan.link_metadata,
            std::iter::once(TreePath::new(b"workspace/metadata.rmeta".to_vec())?).collect()
        );
        assert_eq!(
            plan.codegen_only,
            std::iter::once(TreePath::new(b"workspace/source.rs".to_vec())?).collect()
        );
        let prepared = plan.mapping.prepare()?;
        assert!(
            prepared
                .manifest()
                .entries
                .contains_key(&TreePath::new(b"workspace/shared".to_vec())?)
        );
        Ok(())
    }
    #[test]
    fn independently_declared_native_input_overrides_rust_archive_role() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let archive = root.join("lib.rlib");
        let ordinary = root.join("ordinary.rlib");
        let alias = root.join("alias");
        fs::write(&archive, b"same")?;
        fs::write(&ordinary, b"same")?;
        std::os::unix::fs::symlink(&archive, &alias)?;
        let mut inputs = CompilerInputs::new(PathTransformer::new());
        inputs.file_with_role(&archive, |_| None, InputRole::RustArchive)?;
        inputs.file_with_role(&ordinary, |_| None, InputRole::RustArchive)?;
        inputs.file(&alias, None)?;
        let plan = inputs.into_native_input_plan()?;
        let path = TreePath::new(
            ordinary
                .strip_prefix("/")?
                .as_os_str()
                .as_encoded_bytes()
                .to_vec(),
        )?;
        assert_eq!(plan.link_archives, std::collections::BTreeSet::from([path]));
        Ok(())
    }

    #[test]
    fn relocated_inputs_preserve_unmapped_symlink_topology() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let runtime = root.join("runtime");
        fs::create_dir(&workspace)?;
        fs::create_dir(&runtime)?;
        fs::write(workspace.join("source.rs"), b"source")?;
        fs::write(runtime.join("lib.so.1"), b"runtime library")?;
        std::os::unix::fs::symlink("lib.so.1", runtime.join("lib.so"))?;
        std::os::unix::fs::symlink(workspace.join("source.rs"), runtime.join("source-link"))?;
        let mut transformer = PathTransformer::new();
        transformer.add_root_mapping(workspace.clone(), "/build");
        let mut inputs = CompilerInputs::new(transformer);
        inputs.file(&workspace.join("source.rs"), None)?;
        inputs.file(&runtime.join("lib.so"), None)?;
        inputs.directory(&runtime)?;
        let prepared = inputs.into_native_mapping()?.prepare()?;
        let relative = |path: &Path| -> Result<TreePath> {
            TreePath::new(
                path.strip_prefix("/")?
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            )
        };
        let entries = &prepared.manifest().entries;
        assert!(entries.contains_key(&TreePath::new(b"build/source.rs".to_vec())?));
        assert!(entries.contains_key(&relative(&runtime.join("lib.so.1"))?));
        assert!(matches!(
            entries.get(&relative(&runtime.join("lib.so"))?),
            Some(crate::build_runtime::TreeEntry::Symlink { target, .. }) if target == b"lib.so.1".as_slice()
        ));
        assert!(!entries.contains_key(&relative(&workspace.join("source.rs"))?));

        let mut transformer = PathTransformer::new();
        transformer.add_root_mapping(workspace.clone(), "/build");
        let mut inputs = CompilerInputs::new(transformer);
        inputs.file(&workspace.join("source.rs"), None)?;
        inputs.file(&runtime.join("source-link"), None)?;
        let prepared = inputs.into_native_mapping()?.prepare()?;
        let entries = &prepared.manifest().entries;
        assert!(entries.contains_key(&TreePath::new(b"build/source.rs".to_vec())?));
        assert!(entries.contains_key(&relative(&workspace.join("source.rs"))?));
        assert!(matches!(
            entries.get(&relative(&runtime.join("source-link"))?),
            Some(crate::build_runtime::TreeEntry::Symlink { target, .. })
                if target == workspace.join("source.rs").as_os_str().as_encoded_bytes()
        ));
        Ok(())
    }

    #[test]
    fn relocated_parent_traversal_preserves_the_workers_actual_coordinates() -> Result<()> {
        use crate::build_runtime::NativeStore;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let nested = workspace.join("sub/deep");
        fs::create_dir_all(&nested)?;
        let source = workspace.join("source");
        fs::write(&source, b"source")?;
        let mut transformer = PathTransformer::new();
        transformer.add_root_mapping(workspace.clone(), "/build");
        transformer.add_root_mapping(workspace.join("sub"), "/other/nested");
        let mut inputs = CompilerInputs::new(transformer);
        inputs.file(&nested.join("../../source"), None)?;
        inputs.file(&source, None)?;
        let prepared = inputs.into_native_mapping()?.prepare()?;
        let entries = &prepared.manifest().entries;
        for path in [
            "other/nested/deep",
            "other/nested",
            "other/source",
            "build/source",
        ] {
            assert!(entries.contains_key(path.as_bytes()), "missing {path}");
        }
        let store = NativeStore::open(&root.join("store"))?;
        let view = prepared
            .import(&store)?
            .materialize(&root, &mut || Ok(()))?;
        assert_eq!(
            fs::read(view.root().join("other/nested/deep/../../source"))?,
            b"source"
        );
        assert_eq!(fs::read(view.root().join("build/source"))?, b"source");
        Ok(())
    }

    #[test]
    fn relocated_parent_traversal_across_root_keeps_logical_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("project");
        fs::create_dir(&workspace)?;
        fs::create_dir(root.join("sibling"))?;
        let mut transformer = PathTransformer::new();
        transformer.add_root_mapping(workspace.clone(), "/nested/build");
        let mut inputs = CompilerInputs::new(transformer);
        assert_eq!(
            inputs.directory(&workspace.join("../sibling"))?,
            "/nested/sibling"
        );
        let tree = inputs.into_native_mapping()?.prepare()?;
        assert!(
            tree.manifest()
                .entries
                .contains_key(b"nested/build".as_slice())
        );
        assert!(
            tree.manifest()
                .entries
                .contains_key(b"nested/sibling".as_slice())
        );
        Ok(())
    }

    #[test]
    fn relocated_parent_traversal_uses_kernel_resolution_before_logical_placement() -> Result<()> {
        use crate::build_runtime::NativeStore;
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let target = root.join("outside/deep");
        fs::create_dir(&workspace)?;
        fs::create_dir_all(&target)?;
        fs::write(root.join("outside/source"), b"through symlink")?;
        fs::write(workspace.join("source"), b"direct path")?;
        symlink(&target, workspace.join("alias"))?;
        let mut transformer = PathTransformer::new();
        transformer.add_root_mapping(workspace.clone(), "/build");

        let mut inputs = CompilerInputs::new(transformer.fork_layout());
        assert!(
            inputs
                .file(&workspace.join("missing/../source"), None)
                .is_err()
        );
        inputs.file(&workspace.join("alias/../source"), None)?;
        let tree = inputs.into_native_mapping()?.prepare()?;
        let store = NativeStore::open(&root.join("store"))?;
        let view = tree.import(&store)?.materialize(&root, &mut || Ok(()))?;
        assert_eq!(
            fs::read(view.root().join("build/alias/../source"))?,
            b"through symlink"
        );

        let mut inputs = CompilerInputs::new(transformer);
        inputs.file(&workspace.join("alias/../source"), None)?;
        assert!(inputs.file(&workspace.join("source"), None).is_err());
        Ok(())
    }

    #[test]
    fn generated_input_lookup_uses_the_captured_physical_source() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let source = root.join("source");
        fs::write(&source, b"original")?;
        symlink(&source, root.join("alias"))?;
        let mut transformer = PathTransformer::new();
        transformer.add_root_mapping(root.clone(), "/build");
        let mut inputs = CompilerInputs::new(transformer);
        inputs.file_with_role(
            &root.join("alias"),
            |resolved| {
                assert_eq!(resolved, source);
                Some(b"normalized".to_vec())
            },
            InputRole::Shared,
        )?;
        let prepared = inputs.into_native_mapping()?.prepare()?;
        let store = crate::build_runtime::NativeStore::open(&root.join("store"))?;
        let view = prepared
            .import(&store)?
            .materialize(&root, &mut || Ok(()))?;
        assert_eq!(fs::read(view.root().join("build/alias"))?, b"normalized");
        Ok(())
    }

    #[test]
    fn relocated_aliases_are_merged_and_all_observed_spellings_validated() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let first = root.join("first");
        let second = root.join("second");
        let actual = root.join("actual");
        let other = root.join("other");
        for directory in [&actual, &other] {
            fs::create_dir(directory)?;
            fs::write(directory.join("file"), b"data")?;
        }
        symlink(&actual, &first)?;
        symlink(&actual, &second)?;
        let mut transformer = PathTransformer::new();
        transformer.add_root_mapping(first.clone(), "/build");
        transformer.add_root_mapping(second.clone(), "/build");
        let mut inputs = CompilerInputs::new(transformer.fork_layout());
        inputs.codegen_file(&first.join("file"))?;
        inputs.file(&second.join("file"), None)?;
        assert_eq!(inputs.files.len(), 1);
        let source = &inputs
            .files
            .values()
            .next()
            .context("missing merged source")?
            .source;
        assert_eq!(source.aliases.len(), 2);

        let mut directories = CompilerInputs::new(transformer);
        directories.directory(&first)?;
        directories.directory(&second)?;
        fs::remove_file(&second)?;
        symlink(&other, &second)?;
        for inventory in [inputs, directories] {
            let error = inventory
                .into_native_mapping()
                .err()
                .context("changed alias accepted")?;
            assert!(
                error
                    .to_string()
                    .contains("input source changed after discovery")
            );
        }
        Ok(())
    }

    #[test]
    fn physical_and_identity_relocated_declarations_share_a_source() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        fs::create_dir(&workspace)?;
        let file = workspace.join("source");
        fs::write(&file, b"source")?;
        let alias = root.join("alias");
        symlink(&file, &alias)?;
        for physical_first in [false, true] {
            let mut transformer = PathTransformer::new();
            transformer.add_root_mapping(
                workspace.clone(),
                workspace.to_str().context("fixture path")?,
            );
            let mut inputs = CompilerInputs::new(transformer);
            let order = if physical_first {
                [&alias, &file]
            } else {
                [&file, &alias]
            };
            inputs.codegen_file(order[0])?;
            inputs.file(order[1], None)?;
            assert_eq!(inputs.files.len(), 1);
            let entry = inputs
                .files
                .values()
                .next()
                .context("missing merged source")?;
            assert_eq!(entry.source.resolved, file);
            let plan = inputs.into_native_input_plan()?;
            assert!(plan.codegen_only.is_empty());
            let prepared = plan.mapping.prepare()?;
            let relative = file.strip_prefix("/")?.as_os_str().as_encoded_bytes();
            assert!(prepared.manifest().entries.contains_key(relative));
        }
        Ok(())
    }

    #[test]
    fn physical_compiler_file_cannot_turn_into_an_unobserved_symlink() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let file = root.join("source");
        let other = root.join("other");
        fs::write(&file, b"source")?;
        fs::write(&other, b"replacement")?;
        let mut inputs = CompilerInputs::new(PathTransformer::new());
        inputs.file(&file, None)?;
        let mut probe = CompilerInputs::new(PathTransformer::new());
        probe.file(&file, None)?;
        fs::remove_file(&file)?;
        symlink(&other, &file)?;
        let error = inputs
            .into_native_mapping()
            .err()
            .ok_or_else(|| anyhow!("stale physical file accepted"))?;
        assert!(
            error
                .to_string()
                .contains("input source changed after discovery")
        );
        let probe_root = root.join("probe");
        fs::create_dir(&probe_root)?;
        let error = probe
            .discovery_sandbox(&probe_root)
            .err()
            .ok_or_else(|| anyhow!("stale physical probe accepted"))?;
        assert!(
            error
                .to_string()
                .contains("input source changed after discovery")
        );
        Ok(())
    }

    #[test]
    fn projected_private_inputs_have_worker_permissions_and_preserve_aliases() -> Result<()> {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let source = root.join("private");
        let alias = root.join("alias");
        fs::write(&source, b"private source")?;
        fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600))?;
        fs::hard_link(&source, &alias)?;
        let mut inputs = CompilerInputs::new(PathTransformer::new());
        inputs.file(&source, None)?;
        inputs.file(&alias, None)?;
        let probe = root.join("probe");
        fs::create_dir(&probe)?;
        let _plan = inputs.discovery_sandbox(&probe)?;
        let projected = probe.join(source.strip_prefix("/")?);
        let projected_alias = probe.join(alias.strip_prefix("/")?);
        assert_eq!(fs::read(&projected)?, b"private source");
        let metadata = fs::metadata(&projected)?;
        assert_eq!(metadata.mode() & 0o777, 0o644);
        assert_eq!(metadata.ino(), fs::metadata(projected_alias)?.ino());
        assert_eq!(fs::metadata(source)?.mode() & 0o777, 0o600);
        Ok(())
    }

    #[test]
    fn compiler_snapshot_ignores_delivery_mode_and_mtime() -> Result<()> {
        use std::{
            os::unix::fs::PermissionsExt,
            time::{Duration, UNIX_EPOCH},
        };
        let temp = tempfile::tempdir()?;
        let source = temp.path().canonicalize()?.join("source");
        fs::write(&source, b"immutable input")?;
        let capture = |mode: u32, timestamp: u64, generated: bool| -> Result<_> {
            fs::set_permissions(&source, std::fs::Permissions::from_mode(mode))?;
            fs::File::open(&source)?.set_times(
                std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(timestamp)),
            )?;
            let mut inputs = CompilerInputs::new(PathTransformer::new());
            inputs.file(&source, generated.then(|| b"immutable input".to_vec()))?;
            inputs.into_native_mapping()?.prepare()
        };
        let first = capture(0o600, 100, false)?;
        assert_eq!(first.id(), capture(0o664, 200, false)?.id());
        assert_eq!(first.id(), capture(0o444, 300, true)?.id());
        assert_ne!(first.id(), capture(0o700, 400, false)?.id());
        assert_eq!(
            capture(0o700, 400, false)?.id(),
            capture(0o755, 500, true)?.id()
        );
        Ok(())
    }
}
