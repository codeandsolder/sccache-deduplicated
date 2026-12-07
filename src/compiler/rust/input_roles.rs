//! Resolve explicit Rust inputs and discovered sources through one path-role
//! index. The same alias observation controls both selected extern bindings
//! and exclusion from the generic source fingerprint.

use super::{ArgData, ArgExtern, Argument, CanonicalRustPaths};
use crate::util::CompilerKeyHasher;
use anyhow::{Context, Result, ensure};
use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
};

// Keep pathless search distinct from an explicitly supplied but unselected
// crate: rustc's unused-crate-dependencies lint treats them differently.
pub(super) const UNSELECTED_EXTERN: &str = "unselected-explicit-extern-v1";

pub(super) struct ExternOperand<'a> {
    name: &'a str,
    path: Option<&'a Path>,
    digest: &'a str,
}

/// Resolve each typed explicit extern operand once, preserving its name,
/// optional path and compiler-selected content identity.
pub(super) fn extern_operands<'a>(
    args: &'a [Argument<ArgData>],
    cwd: &Path,
    paths: &'a [PathBuf],
    hashes: &'a [String],
) -> Result<Vec<ExternOperand<'a>>> {
    ensure!(paths.len() == hashes.len(), "missing Rust extern digest");
    let by_path = paths
        .iter()
        .map(PathBuf::as_path)
        .zip(hashes)
        .collect::<HashMap<_, _>>();
    args.iter()
        .filter_map(|arg| match arg.get_data() {
            Some(ArgData::Extern(ArgExtern { name, path })) => Some((name, path)),
            _ => None,
        })
        .map(|(name, path)| {
            let (path, digest) = if let Some(path) = path {
                let absolute = cwd.join(path);
                let (&path, &digest) = by_path
                    .get_key_value(absolute.as_path())
                    .context("missing explicit Rust extern digest")?;
                (Some(path), digest.as_str())
            } else {
                (None, "")
            };
            Ok(ExternOperand { name, path, digest })
        })
        .collect()
}

/// Bind selected contents to their logical extern names and modifiers.
pub(super) fn extern_bindings(operands: &[ExternOperand<'_>]) -> Vec<(String, String)> {
    let selected_names = operands
        .iter()
        .filter(|op| !op.digest.is_empty())
        .map(|op| op.name)
        .collect::<HashSet<_>>();
    let mut bindings = operands
        .iter()
        .filter(|op| {
            !op.digest.is_empty() || op.path.is_none() || !selected_names.contains(op.name)
        })
        .map(|op| {
            let digest = if op.path.is_some() && op.digest.is_empty() {
                UNSELECTED_EXTERN
            } else {
                op.digest
            };
            (op.name.to_owned(), digest.to_owned())
        })
        .collect::<Vec<_>>();
    bindings.sort_unstable();
    bindings.dedup();
    bindings
}

/// Bind the path-bearing compiler result to its execution coordinates.
///
/// A serialized .rlink carries resolved dependency coordinates, not only
/// their contents. Preserve the explicit name-to-coordinate association as
/// well as compiler-reported paths (including transitive crates and visualizers).
pub(super) fn split_link_coordinate_identity(
    sources: (&[PathBuf], &[String]),
    externs: &[ExternOperand<'_>],
    arguments: &[Argument<ArgData>],
    cwd: &Path,
    canonical: Option<&CanonicalRustPaths>,
) -> Result<String> {
    ensure!(
        sources.0.len() == sources.1.len(),
        "missing split-link source digest"
    );
    let coordinate = |path: &Path| {
        // The physical layout retains symlink traversal; never fold `..`
        // across a symlink. Canonical roots map the verified lexical operand.
        let physical = super::super::canonical_paths::physical_operand(cwd, path)
            .unwrap_or_else(|| cwd.join(path));
        if let Some(paths) = canonical {
            paths.to_canonical(&physical)
        } else {
            physical
        }
    };
    let mut digest = CompilerKeyHasher::new();
    digest.delimiter(b"rust-split-link-coordinates-v2");
    // Serialized codegen-unit and output paths can be relative to the
    // execution cwd. The generated tree's absolute destination alone does
    // not identify their spelling or the base used to resolve them.
    let execution_cwd = canonical.map_or_else(|| cwd.to_owned(), |paths| paths.canonical_cwd(cwd));
    super::super::c::hash_length_prefixed(
        &mut digest,
        execution_cwd.as_os_str().as_encoded_bytes(),
    );
    let out_dir = arguments.iter().rev().find_map(|arg| match arg.get_data() {
        Some(ArgData::OutDir(path)) => Some(path.as_os_str()),
        _ => None,
    });
    if let Some(path) = out_dir {
        digest.update(&[1]);
        let operand =
            canonical.map_or_else(|| path.to_owned(), |paths| paths.normalize_os_value(path));
        super::super::c::hash_length_prefixed(&mut digest, operand.as_encoded_bytes());
    } else {
        digest.update(&[0]);
    }
    let observed = sources
        .0
        .iter()
        .zip(sources.1)
        .map(|(path, hash)| (coordinate(path), hash))
        .collect::<BTreeSet<_>>();
    digest.update(&(observed.len() as u128).to_le_bytes());
    for (path, hash) in observed {
        super::super::c::hash_length_prefixed(&mut digest, path.as_os_str().as_encoded_bytes());
        super::super::c::hash_length_prefixed(&mut digest, hash.as_bytes());
    }
    let bindings = externs
        .iter()
        .filter_map(|op| {
            op.path
                .filter(|_| !op.digest.is_empty())
                .map(|path| (op.name, coordinate(path), op.digest))
        })
        .collect::<BTreeSet<_>>();
    digest.update(&(bindings.len() as u128).to_le_bytes());
    for (name, path, hash) in bindings {
        super::super::c::hash_length_prefixed(&mut digest, name.as_bytes());
        super::super::c::hash_length_prefixed(&mut digest, path.as_os_str().as_encoded_bytes());
        super::super::c::hash_length_prefixed(&mut digest, hash.as_bytes());
    }
    Ok(digest.finish_key())
}

pub(super) fn hash_rust_extern_bindings(
    digest: &mut CompilerKeyHasher,
    bindings: &[(String, String)],
) {
    // The binding is the input, not the physical file's position in a
    // sorted list of paths. Names and modifiers retain their meaning.
    digest.delimiter(b"rust-extern-bindings-v1");
    digest.update(&(bindings.len() as u128).to_le_bytes());
    for (name, hash) in bindings {
        for field in [name, hash] {
            digest.update(&(field.len() as u128).to_le_bytes());
            digest.update(field.as_bytes());
        }
    }
}

pub(super) struct RustInputRoles {
    explicit_sources: Vec<bool>,
    selected_externs: Vec<Option<usize>>,
}

impl RustInputRoles {
    pub(super) fn new(
        sources: &[PathBuf],
        hashes: &[String],
        externs: &[PathBuf],
        other_explicit: &[PathBuf],
    ) -> Result<Self> {
        ensure!(sources.len() == hashes.len(), "missing Rust source digest");
        let explicit = externs
            .iter()
            .chain(other_explicit)
            .map(|path| (path.as_path(), path.canonicalize().ok()))
            .collect::<HashMap<_, _>>();
        if explicit.is_empty() {
            return Ok(Self {
                explicit_sources: vec![false; sources.len()],
                selected_externs: Vec::new(),
            });
        }
        let physical_paths = explicit
            .values()
            .filter_map(|path| path.as_deref())
            .collect::<HashSet<_>>();
        let mut selected_paths = HashMap::<&Path, usize>::new();
        let mut selected_physical = HashMap::<PathBuf, usize>::new();
        let mut explicit_sources = Vec::with_capacity(sources.len());
        for (index, path) in sources.iter().enumerate() {
            let physical = explicit.get(path.as_path()).map_or_else(
                || path.canonicalize().ok().map(Cow::Owned),
                |resolved| resolved.as_deref().map(Cow::Borrowed),
            );
            let literal_match = explicit.contains_key(path.as_path());
            let physical_match = physical
                .as_deref()
                .is_some_and(|resolved| physical_paths.contains(resolved));
            let is_explicit =
                literal_match || physical_paths.contains(path.as_path()) || physical_match;
            explicit_sources.push(is_explicit);
            if literal_match && let Some(previous) = selected_paths.insert(path, index) {
                ensure!(
                    hashes[previous] == hashes[index],
                    "conflicting Rust input digests"
                );
            }
            if physical_match
                && let Some(resolved) = physical
                && let Some(previous) = selected_physical.insert(resolved.into_owned(), index)
            {
                ensure!(
                    hashes[previous] == hashes[index],
                    "conflicting Rust input alias digests"
                );
            }
        }
        let selected_externs = externs
            .iter()
            .map(|path| {
                selected_paths.get(path.as_path()).copied().or_else(|| {
                    explicit
                        .get(path.as_path())
                        .and_then(|resolved| resolved.as_deref())
                        .and_then(|resolved| selected_physical.get(resolved).copied())
                })
            })
            .collect();
        Ok(Self {
            explicit_sources,
            selected_externs,
        })
    }

    pub(super) fn explicit_sources(&self) -> &[bool] {
        &self.explicit_sources
    }

    /// An empty digest denotes an operand whose contents rustc did not select.
    pub(super) fn selected_extern_hashes(&self, hashes: &[String]) -> Vec<String> {
        self.selected_externs
            .iter()
            .map(|index| index.map_or_else(String::new, |index| hashes[index].clone()))
            .collect()
    }

    /// Use the exact digests already observed by rustc.
    ///
    /// Binary dep-info reports rlib/rmeta/dylib selections but not every possible extension
    /// (notably sdylib interfaces); opaque code can read otherwise unused
    /// operands after discovery. Hash those remaining operands explicitly.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) async fn complete_extern_hashes(
        &self,
        source_hashes: &[String],
        externs: &[PathBuf],
        opaque: bool,
        native: &super::super::native::NativePreparation,
        pool: &tokio::runtime::Handle,
    ) -> Result<Vec<String>> {
        let mut hashes = self.selected_extern_hashes(source_hashes);
        let indices = required_unselected_externs(externs, &hashes, opaque);
        if !indices.is_empty() {
            let paths = indices
                .iter()
                .map(|&index| externs[index].clone())
                .collect::<Vec<_>>();
            let additional = native.hash_files(&paths, pool).await?;
            ensure!(
                additional.len() == indices.len(),
                "missing Rust extern digest"
            );
            for (index, digest) in indices.into_iter().zip(additional) {
                hashes[index] = digest;
            }
        }
        Ok(hashes)
    }
}

#[cfg(any(test, all(feature = "dist-client", target_os = "linux")))]
fn required_unselected_externs(externs: &[PathBuf], hashes: &[String], opaque: bool) -> Vec<usize> {
    externs
        .iter()
        .zip(hashes)
        .enumerate()
        .filter_map(|(index, (path, hash))| {
            (hash.is_empty()
                && (opaque
                    || !path
                        .extension()
                        .is_some_and(|ext| ext == "rlib" || ext == "rmeta")))
            .then_some(index)
        })
        .collect()
}

/// A verified Rust dependency is exclusive to its compiler role unless an
/// independent native operand names the same inode (including symlinks and
/// hardlinks). The captured final linker closure must also confirm the role.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn exclusive_compiler_paths(
    mut metadata: BTreeSet<PathBuf>,
    explicit_externs: &[PathBuf],
    independent: &BTreeSet<PathBuf>,
) -> BTreeSet<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    if metadata.is_empty() {
        return metadata;
    }
    let inode = |path: &Path| {
        std::fs::metadata(path)
            .ok()
            .filter(std::fs::Metadata::is_file)
            .map(|metadata| (metadata.dev(), metadata.ino()))
    };
    let physical = independent
        .iter()
        .filter_map(|path| inode(path))
        .collect::<BTreeSet<_>>();
    let mut selected = BTreeSet::new();
    metadata.retain(|path| {
        !independent.contains(path)
            && inode(path).is_some_and(|resolved| {
                if physical.contains(&resolved) {
                    false
                } else {
                    selected.insert(resolved);
                    true
                }
            })
    });
    // The dependency probe may report a resolved filename while an explicit
    // extern names an alias. Both roles must agree at the packager's path.
    metadata.extend(
        explicit_externs
            .iter()
            .filter(|path| {
                !independent.contains(*path)
                    && inode(path).is_some_and(|resolved| selected.contains(&resolved))
            })
            .cloned(),
    );
    metadata
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn independent_native_alias_retains_verified_metadata() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let shared = temp.path().join("shared.rmeta");
        let exclusive = temp.path().join("exclusive.rmeta");
        let alias = temp.path().join("native-operand");
        let extern_alias = temp.path().join("extern-alias.rmeta");
        for path in [&shared, &exclusive] {
            std::fs::write(path, b"fixture")?;
        }
        std::os::unix::fs::symlink(&shared, &alias)?;
        std::os::unix::fs::symlink(&exclusive, &extern_alias)?;
        assert_eq!(
            exclusive_compiler_paths(
                BTreeSet::from([shared, exclusive.clone()]),
                std::slice::from_ref(&extern_alias),
                &BTreeSet::from([alias])
            ),
            BTreeSet::from([exclusive, extern_alias])
        );
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn native_hardlink_alias_blocks_archive_role_but_equal_independent_bytes_do_not() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let original = temp.path().join("archive.rlib");
        let equal = temp.path().join("equal.rlib");
        let alias = temp.path().join("raw-input");
        std::fs::write(&original, b"fixture")?;
        std::fs::write(&equal, b"fixture")?;
        std::fs::hard_link(&original, &alias)?;
        assert_eq!(
            exclusive_compiler_paths(
                BTreeSet::from([original, equal.clone()]),
                &[],
                &BTreeSet::from([alias]),
            ),
            BTreeSet::from([equal])
        );
        Ok(())
    }

    #[test]
    fn opaque_and_unreported_extern_flavors_retain_contents() {
        let paths = [
            "used.rlib",
            "unused.rlib",
            "unused.rmeta",
            "interface.rs",
            "macro.so",
        ]
        .map(PathBuf::from);
        let hashes = ["used", "", "", "", ""].map(String::from);
        assert_eq!(required_unselected_externs(&paths, &hashes, false), [3, 4]);
        assert_eq!(
            required_unselected_externs(&paths, &hashes, true),
            [1, 2, 3, 4]
        );
    }

    #[cfg(unix)]
    #[test]
    fn one_alias_resolution_controls_both_roles() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let actual = root.join("lib.rmeta");
        let alias = root.join("alias.rmeta");
        let another = root.join("another.rmeta");
        let target = root.join("target.json");
        let source = root.join("source.rs");
        for path in [&actual, &target, &source] {
            std::fs::write(path, b"fixture")?;
        }
        std::os::unix::fs::symlink(&actual, &alias)?;
        std::os::unix::fs::symlink(&actual, &another)?;
        let paths = [source, alias, actual, target.clone()];
        let hashes = ["source", "metadata", "metadata", "target"].map(String::from);
        let externs = [another, root.join("unused.rlib")];
        let roles = RustInputRoles::new(&paths, &hashes, &externs, &[target])?;
        assert_eq!(roles.explicit_sources(), [false, true, true, true]);
        assert_eq!(roles.selected_extern_hashes(&hashes), ["metadata", ""]);
        let inconsistent = ["source", "metadata", "different", "target"].map(String::from);
        assert!(RustInputRoles::new(&paths, &inconsistent, &externs, &[]).is_err());
        Ok(())
    }
}
