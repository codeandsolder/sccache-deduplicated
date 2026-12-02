//! Explicit native namespace to repository-coordinate mapping.

use std::collections::BTreeMap;

use anyhow::{Result, ensure};

use super::{InputKind, Role, SourceSnapshot};
use crate::{
    BuildPath, TreeEntry, TreePath,
    provenance::{CoordinateMappings, InputLocation, ObservedInput},
};

/// Native logical roots and their repository-relative prefixes.
///
/// A nested workspace must carry its Git-root prefix explicitly. Aliases
/// (including user-selected remaps) use the same component-boundary rules.
#[derive(Debug, Default)]
pub struct WorkspaceMapping {
    roots: BTreeMap<BuildPath, Root>,
}

#[derive(Debug, PartialEq, Eq)]
enum Root {
    Source(Option<TreePath>),
    External,
}

impl WorkspaceMapping {
    /// Map actual frontend aliases into a particular repository snapshot.
    ///
    /// Intersect both ancestor and descendant roots with the physical
    /// repository root. Reject conflicting repository coordinates rather
    /// than choosing one of two equally plausible physical aliases.
    ///
    /// # Errors
    /// Conflicting mappings or noncanonical paths are rejected.
    pub fn from_coordinates(
        repository: &BuildPath,
        coordinates: &CoordinateMappings,
    ) -> Result<Self> {
        let mut mapping = Self::default();
        for (logical, aliases) in coordinates {
            let mut inside = BTreeMap::new();
            for physical in aliases {
                let (root, prefix) = if physical.within(repository.as_bytes()) {
                    (logical.clone(), relative(physical, repository)?)
                } else if repository.within(physical.as_bytes()) {
                    let suffix = relative(repository, physical)?
                        .ok_or_else(|| anyhow::anyhow!("missing ancestor suffix"))?;
                    (append(logical, &suffix)?, None)
                } else {
                    continue;
                };
                if let Some(previous) = inside.insert(root, prefix.clone()) {
                    ensure!(
                        previous == prefix,
                        "ambiguous compiler repository coordinates"
                    );
                }
            }
            if !inside.contains_key(logical) {
                mapping.add_root(logical.clone(), Root::External)?;
            }
            for (root, prefix) in inside {
                mapping.add_root(root, Root::Source(prefix))?;
            }
        }
        // Unrelocated paths retain their physical repository spelling.
        if !mapping.roots.contains_key(repository) {
            mapping.insert(repository.clone(), None)?;
        }
        Ok(mapping)
    }

    /// Register a namespace prefix. None denotes the repository root.
    ///
    /// # Errors
    /// Conflicting mappings or malformed paths are rejected.
    pub fn insert(&mut self, root: BuildPath, prefix: Option<TreePath>) -> Result<()> {
        BuildPath::new(root.as_bytes().to_vec())?;
        if let Some(prefix) = &prefix {
            prefix.validate()?;
        }
        self.add_root(root, Root::Source(prefix))
    }

    fn add_root(&mut self, root: BuildPath, mapping: Root) -> Result<()> {
        match self.roots.entry(root) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(mapping);
            }
            std::collections::btree_map::Entry::Occupied(entry) => {
                ensure!(*entry.get() == mapping, "conflicting workspace mapping");
            }
        }
        Ok(())
    }

    /// Resolve a native input location to repository coordinates.
    /// The most specific matching root wins; stdin has no path.
    ///
    /// # Errors
    /// Invalid mapped paths are rejected.
    pub fn resolve(&self, location: &InputLocation) -> Result<Option<TreePath>> {
        let absolute = match location {
            InputLocation::RootDirectory => b"/".to_vec(),
            InputLocation::Root(path) => [b"/", path.as_bytes()].concat(),
            InputLocation::MountRoot(at) => at.as_bytes().to_vec(),
            InputLocation::Mount { at, path } => return self.resolve_absolute(&append(at, path)?),
            InputLocation::Stdin => return Ok(None),
        };
        self.resolve_absolute(&BuildPath::new(absolute)?)
    }

    /// Resolve an absolute compiler or coverage path through these roots.
    ///
    /// # Errors
    /// Invalid mapped source coordinates are rejected.
    pub fn resolve_absolute(&self, absolute: &BuildPath) -> Result<Option<TreePath>> {
        let Some((root, prefix)) = self
            .roots
            .iter()
            .filter(|(root, _)| absolute.within(root.as_bytes()))
            .max_by_key(|(root, _)| root.as_bytes().len())
        else {
            return Ok(None);
        };
        let Root::Source(prefix) = prefix else {
            return Ok(None);
        };
        let suffix = relative(absolute, root)?;
        match (prefix, suffix) {
            (Some(prefix), Some(suffix)) => Ok(Some(TreePath::new(
                [prefix.as_bytes(), b"/", suffix.as_bytes()].concat(),
            )?)),
            (Some(prefix), None) => Ok(Some(prefix.clone())),
            (None, suffix) => Ok(suffix),
        }
    }

    /// Classify a source observation against the admitted snapshot.
    ///
    /// Only actual regular source files and compiler directory-presence
    /// entries are refined. Other observations must be classified separately
    /// (typically opaque). The caller establishes whether a verified regular
    /// source is safe for function coverage refinement.
    ///
    /// # Errors
    /// A mapped regular file with different bytes is rejected.
    pub fn source_role(
        &self,
        source: &SourceSnapshot<'_>,
        input: &ObservedInput,
        line_sensitive: impl FnOnce(&TreePath) -> bool,
    ) -> Result<Option<Role>> {
        let Some(path) = self.resolve(&input.location)? else {
            return Ok(None);
        };
        let role = match (&input.entry, source.tree.entries.get(&path)) {
            (TreeEntry::File { blob, .. }, Some(TreeEntry::File { blob: expected, .. })) => {
                ensure!(
                    blob == expected,
                    "mapped compiler input differs from source snapshot"
                );
                let kind = if line_sensitive(&path) {
                    InputKind::Code
                } else {
                    InputKind::Whole
                };
                Role::Source { path, kind }
            }
            (TreeEntry::Directory(_), Some(TreeEntry::Directory(_))) => {
                Role::SourceDirectory { path }
            }
            _ => return Ok(None),
        };
        Ok(Some(role))
    }
}

fn relative(path: &BuildPath, root: &BuildPath) -> Result<Option<TreePath>> {
    ensure!(path.within(root.as_bytes()), "path outside coordinate root");
    let suffix = path
        .as_bytes()
        .strip_prefix(root.as_bytes())
        .ok_or_else(|| anyhow::anyhow!("missing coordinate prefix"))?;
    let suffix = suffix.strip_prefix(b"/").unwrap_or(suffix);
    if suffix.is_empty() {
        Ok(None)
    } else {
        TreePath::new(suffix.to_vec()).map(Some)
    }
}

fn append(root: &BuildPath, suffix: &TreePath) -> Result<BuildPath> {
    let separator = if root.as_bytes() == b"/" {
        b"".as_slice()
    } else {
        b"/".as_slice()
    };
    BuildPath::new([root.as_bytes(), separator, suffix.as_bytes()].concat())
}
