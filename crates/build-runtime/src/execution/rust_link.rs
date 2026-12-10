//! Normalize private Rust split-link outputs after verifying the immutable
//! lower tree. The normalized manifest still names the actual, exact bytes
//! that the downstream link-only action will materialize and hash.

use super::{Capture, OutputLocation, host_path};
use crate::{Artifact, BlobReader, ContentId, ExecutionSpec, NativeStore, TreeEntry, TreePath};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Component, Path, PathBuf},
};

mod codec;

type Renames = BTreeMap<String, BTreeMap<TreePath, TreePath>>;

fn logical_path(cwd: &Path, path: &str) -> Option<PathBuf> {
    let path = cwd.join(path);
    // Do not infer the meaning of parent traversal through symlinks.
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some(path.components().collect())
}

fn output_path(spec: &ExecutionSpec, path: &Path) -> Option<(String, TreePath)> {
    spec.outputs.iter().find_map(|(name, output)| {
        if output.kind != crate::OutputKind::GeneratedTree {
            return None;
        }
        let relative = path.strip_prefix(host_path(output.path.as_bytes())).ok()?;
        Some((
            name.clone(),
            TreePath::new(relative.as_os_str().as_bytes().to_vec()).ok()?,
        ))
    })
}

// The replay can also create compiler-private temporary files (for
// example rustc_link_metadata and rustc_link_symbols) that did not exist
// during codegen. Reserve the complete canonical temporary-name namespace
// against the lower tree and other generated files before changing the nonce.
fn canonical_temp_name(path: &TreePath) -> bool {
    const MARKER: &[u8] = b".0000000";
    let (_, name) = path.parent_and_name();
    name.ends_with(MARKER)
        || name
            .windows(MARKER.len() + b".rcgu.".len())
            .any(|part| part.starts_with(MARKER) && part.ends_with(b".rcgu."))
}

fn canonical_namespace_available(
    locations: &BTreeMap<String, OutputLocation>,
    outputs: &BTreeMap<String, Artifact>,
) -> bool {
    outputs.values().all(|artifact| {
        let Artifact::GeneratedTree(tree) = artifact else {
            return true;
        };
        !tree.entries.keys().any(canonical_temp_name)
            && !tree
                .entries
                .values()
                .any(|entry| matches!(entry, TreeEntry::Symlink { .. }))
    }) && locations.values().all(|location| {
        location
            .baseline
            .as_ref()
            .is_none_or(|baseline| !baseline.tree.entries.keys().any(canonical_temp_name))
    })
}

// Resolve only explicitly serialized CompiledModule paths, not arbitrary
// files whose names happen to contain the same seven characters.
fn plan_renames(
    spec: &ExecutionSpec,
    locations: &BTreeMap<String, OutputLocation>,
    outputs: &BTreeMap<String, Artifact>,
    paths: &BTreeMap<String, String>,
) -> Result<Option<Renames>> {
    let cwd = host_path(spec.command.cwd.as_bytes());
    let mut renames = Renames::new();
    for (old, new) in paths {
        let Some(old) = logical_path(cwd, old) else {
            return Ok(None);
        };
        let Some(new) = logical_path(cwd, new) else {
            return Ok(None);
        };
        let Some((name, old)) = output_path(spec, &old) else {
            return Ok(None);
        };
        let Some((new_name, new)) = output_path(spec, &new) else {
            return Ok(None);
        };
        ensure!(name == new_name, "rlink rename crosses generated roots");
        let Some(Artifact::GeneratedTree(tree)) = outputs.get(&name) else {
            return Ok(None);
        };
        if !matches!(
            tree.entries.get(&old),
            Some(TreeEntry::File { .. } | TreeEntry::Hardlink(_))
        ) {
            // A compiler may already have consumed an auxiliary artifact.
            // Keep its exact spelling rather than asserting ownership.
            return Ok(None);
        }
        if tree.entries.contains_key(&new)
            || locations
                .get(&name)
                .and_then(|location| location.baseline.as_ref())
                .is_some_and(|baseline| baseline.tree.entries.contains_key(&new))
        {
            // A user-owned file at the canonical path must never be replaced.
            return Ok(None);
        }
        let previous = renames.entry(name).or_default().insert(old, new.clone());
        ensure!(
            previous.is_none_or(|previous| previous == new),
            "inconsistent rlink path alias"
        );
    }
    for (name, paths) in &renames {
        let destinations = paths.values().collect::<BTreeSet<_>>();
        ensure!(
            destinations.len() == paths.len(),
            "colliding canonical rlink paths"
        );
        let Some(Artifact::GeneratedTree(tree)) = outputs.get(name) else {
            unreachable!()
        };
        // Symbolic links are opaque path bytes, unlike manifest hardlinks.
        // Do not change their referents without a proven typed ownership.
        if tree
            .entries
            .values()
            .any(|entry| matches!(entry, TreeEntry::Symlink { .. }))
        {
            return Ok(None);
        }
    }
    Ok(Some(renames))
}

fn rename_entries(outputs: &mut BTreeMap<String, Artifact>, renames: Renames) -> Result<()> {
    for (name, paths) in renames {
        let Some(Artifact::GeneratedTree(tree)) = outputs.get_mut(&name) else {
            unreachable!()
        };
        for (old, new) in &paths {
            let entry = tree
                .entries
                .remove(old)
                .context("missing generated rlink module")?;
            ensure!(
                tree.entries.insert(new.clone(), entry).is_none(),
                "canonical rlink collision"
            );
        }
        for entry in tree.entries.values_mut() {
            if let TreeEntry::Hardlink(target) = entry
                && let Some(new) = paths.get(target)
            {
                *target = new.clone();
            }
        }
        tree.validate()?;
    }
    Ok(())
}

impl Capture {
    pub(super) fn normalize_rust_link(
        &mut self,
        spec: &ExecutionSpec,
        locations: &BTreeMap<String, OutputLocation>,
        outputs: &mut BTreeMap<String, Artifact>,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<Option<ContentId>> {
        if !spec.rust_incremental_split_link() || !spec.normalize_incremental_archives() {
            return Ok(None);
        }
        let mut candidate = None;
        for (name, artifact) in outputs.iter() {
            let Artifact::GeneratedTree(tree) = artifact else {
                continue;
            };
            for (path, entry) in &tree.entries {
                if !path.as_bytes().ends_with(b".rlink") {
                    continue;
                }
                let TreeEntry::File { blob, .. } = entry else {
                    continue;
                };
                if candidate
                    .replace((name.clone(), path.clone(), *blob))
                    .is_some()
                {
                    return Ok(None);
                }
            }
        }
        let Some((name, path, original)) = candidate else {
            return Ok(None);
        };
        check()?;
        let file = self
            .files
            .get(&original.id)
            .context("missing captured rlink")?;
        let file = File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        let mut reader = BlobReader::open(file, NativeStore::physical_encoding())?;
        let Some(normalized) = codec::normalize(&mut reader, original.size, check)? else {
            return Ok(None);
        };
        if normalized.nonce_changed && !canonical_namespace_available(locations, outputs) {
            return Ok(None);
        }
        let Some(renames) = plan_renames(spec, locations, outputs, &normalized.renames)? else {
            return Ok(None);
        };
        let Some(Artifact::GeneratedTree(tree)) = outputs.get(&name) else {
            unreachable!()
        };
        if tree
            .entries
            .values()
            .any(|entry| matches!(entry, TreeEntry::Hardlink(target) if target == &path))
        {
            return Ok(None);
        }
        let replacement = if normalized.changed {
            let size = normalized.size;
            ensure!(size <= original.size, "rlink normalization grew output");
            // The original has already been charged against the output byte
            // budget. The replacement is smaller and independently hashed.
            self.capture_bytes(&mut normalized.reader(reader)?, size, check)?
        } else {
            original
        };
        rename_entries(outputs, renames)?;
        let Some(Artifact::GeneratedTree(tree)) = outputs.get_mut(&name) else {
            unreachable!()
        };
        let Some(TreeEntry::File { blob, .. }) = tree.entries.get_mut(&path) else {
            unreachable!()
        };
        *blob = replacement;
        check()?;
        Ok((replacement != original).then_some(original.id))
    }
}
