//! One prefix-selection policy for compiler coordinates and packaged trees.
use std::path::{Path, PathBuf};

/// Select the most specific component prefix. Equal prefixes retain their
/// declaration order; literal placements win equal or less-specific mappings.
pub(crate) fn longest_prefix<'a, 'p, T>(
    path: &'p Path,
    roots: impl IntoIterator<Item = (&'a Path, &'a T)>,
    literal_roots: impl IntoIterator<Item = &'a Path>,
) -> Option<(usize, &'a T, &'p Path)>
where
    T: 'a,
{
    let matched = roots
        .into_iter()
        .filter_map(|(root, value)| {
            let suffix = path.strip_prefix(root).ok()?;
            Some((root.components().count(), value, suffix))
        })
        .min_by_key(|(depth, _, _)| std::cmp::Reverse(*depth))?;
    if literal_roots
        .into_iter()
        .any(|root| path.starts_with(root) && root.components().count() >= matched.0)
    {
        return None;
    }
    Some(matched)
}

/// A mapping table with deterministic most-specific-first enumeration.
/// Sorting once also preserves the historical reverse-lookup precedence.
#[derive(Clone, Debug)]
pub(crate) struct RootTable<T> {
    entries: Vec<(PathBuf, T)>,
}

impl<T> Default for RootTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> RootTable<T> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub(crate) fn insert(&mut self, root: PathBuf, value: T) {
        let depth = root.components().count();
        let position = self
            .entries
            .partition_point(|(path, _)| path.components().count() >= depth);
        self.entries.insert(position, (root, value));
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &(PathBuf, T)> {
        self.entries.iter()
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(crate) const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn find<'a, 'p>(
        &'a self,
        path: &'p Path,
        literal_roots: impl IntoIterator<Item = &'a Path>,
    ) -> Option<(usize, &'a T, &'p Path)> {
        longest_prefix(
            path,
            self.iter().map(|(root, value)| (root.as_path(), value)),
            literal_roots,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_prefix_precedence_and_literal_shadowing() {
        let root = Path::new("/work");
        let nested = root.join("nested");
        let input = nested.join("file");
        let mut table = RootTable::new();
        table.insert(root.to_owned(), "outer");
        table.insert(nested.clone(), "inner");
        table.insert(nested.clone(), "later");
        assert_eq!(
            table
                .find(&input, [])
                .map(|(_, value, suffix)| (*value, suffix)),
            Some(("inner", Path::new("file")))
        );
        assert_eq!(
            table.find(&input, [root]).map(|(_, value, _)| *value),
            Some("inner")
        );
        assert!(table.find(&input, [nested.as_path()]).is_none());
        assert!(table.find(&input, [input.as_path()]).is_none());
        assert!(table.find(Path::new("/worker"), []).is_none());
    }
}
