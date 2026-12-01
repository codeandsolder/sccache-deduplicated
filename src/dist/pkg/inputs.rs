//! Compiler input discovery and path topology for native CAS capture.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    path::{Path, PathBuf},
};

use fs_err as fs;

use super::InputArchivePaths;
use crate::{
    dist::PathTransformer,
    errors::{Result, anyhow},
};

#[derive(PartialEq, Eq)]
struct InputFile {
    source: PathBuf,
    generated: Option<Vec<u8>>,
    codegen_only: bool,
}

pub struct CompilerInputs {
    paths: InputArchivePaths,
    files: BTreeMap<String, InputFile>,
}

impl CompilerInputs {
    pub fn new(transformer: PathTransformer) -> Self {
        Self {
            paths: InputArchivePaths::new(transformer),
            files: BTreeMap::new(),
        }
    }

    pub fn directory(&mut self, path: &Path) -> Result<String> {
        self.paths.directory(path)
    }

    pub fn file(&mut self, path: &Path, generated: Option<Vec<u8>>) -> Result<()> {
        self.file_with_role(path, generated, false)
    }

    /// The frontend discovered this file through codegen-only dependency
    /// discovery. Any independent declaration as a link input overrides
    /// this role, even when two spellings resolve to the same file.
    pub fn codegen_file(&mut self, path: &Path) -> Result<()> {
        self.file_with_role(path, None, true)
    }

    fn file_with_role(
        &mut self,
        path: &Path,
        generated: Option<Vec<u8>>,
        codegen_only: bool,
    ) -> Result<()> {
        let (source, destination) = self.paths.file(path)?;
        let input = InputFile {
            source,
            generated,
            codegen_only,
        };
        match self.files.entry(destination) {
            Entry::Vacant(entry) => {
                entry.insert(input);
            }
            Entry::Occupied(mut entry) => {
                if entry.get().source != input.source || entry.get().generated != input.generated {
                    return Err(anyhow!(
                        "conflicting compiler input paths at {}",
                        entry.key()
                    ));
                }
                entry.get_mut().codegen_only &= codegen_only;
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn into_native_mapping(self) -> Result<crate::build_runtime::MappedTree> {
        Ok(self.into_native_input_plan()?.mapping)
    }

    #[cfg(target_os = "linux")]
    pub fn into_native_input_plan(self) -> Result<super::NativeInputPlan> {
        use crate::build_runtime::{MappedMetadata, MappedTree, TreeMetadata, TreePath};
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};

        let directories = super::native_directory_metadata()?;
        let mut mapping = MappedTree::new(directories);
        let mut codegen_only = std::collections::BTreeSet::new();
        let relative = |path: &Path| -> Result<TreePath> {
            TreePath::new(path.strip_prefix("/")?.as_os_str().as_bytes().to_vec())
        };
        for (destination, input) in self.files {
            let logical = Path::new(&destination);
            let path = relative(logical)?;
            if input.codegen_only {
                codegen_only.insert(path.clone());
            }
            let source = input.source.canonicalize()?;
            if let Some(bytes) = input.generated {
                let metadata = fs::metadata(&source)?;
                mapping.add_bytes(
                    path,
                    bytes,
                    TreeMetadata {
                        mode: if metadata.mode() & 0o100 == 0 {
                            0o644
                        } else {
                            0o755
                        },
                        modified: directories.modified,
                    },
                )?;
            } else {
                mapping.add_file(
                    path,
                    source,
                    MappedMetadata::Normalize(directories.modified),
                )?;
            }
        }
        for directory in self.paths.directories.keys() {
            mapping.add_directory(relative(Path::new(directory))?)?;
        }
        if let Some(physical) = self.paths.physical {
            for directory in physical.directories {
                mapping.add_directory(relative(&directory)?)?;
            }
            for (path, target) in physical.links {
                mapping.add_symlink(
                    relative(&path)?,
                    target.as_os_str().as_bytes().to_vec(),
                    directories.modified,
                )?;
            }
        }
        Ok(super::NativeInputPlan {
            mapping,
            codegen_only,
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
        let plan = inputs.into_native_input_plan()?;
        assert_eq!(
            plan.codegen_only,
            [TreePath::new(b"workspace/source.rs".to_vec())?]
                .into_iter()
                .collect()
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
