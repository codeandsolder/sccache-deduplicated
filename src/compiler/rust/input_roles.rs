//! Resolve explicit Rust inputs and discovered sources through one path-role
//! index. The same alias observation controls both selected extern bindings
//! and exclusion from the generic source fingerprint.

use anyhow::{Result, ensure};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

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
}

#[cfg(test)]
mod tests {
    use super::*;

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
