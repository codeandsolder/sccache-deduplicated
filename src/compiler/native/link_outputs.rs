//! Resolve declared linker sidecar destinations through the admitted namespace.
use super::CompilerPlan;
use crate::{
    build_runtime::{
        BuildPath, ExecutionSpec, TreeManifest, runtime_receipt::namespace::ManifestNamespace,
    },
    dist::PathLayout,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

const TEMP_DIRECTORY: &str = "/tmp/sccache-runtime-temp";
fn private_temp(command: &crate::build_runtime::CommandSpec) -> bool {
    command
        .environment
        .get(b"TMPDIR".as_slice())
        .is_some_and(|value| value == TEMP_DIRECTORY.as_bytes())
}
fn host_path(path: &BuildPath) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(path.as_bytes()))
}

struct Coordinates<'a>(&'a [PathLayout]);

impl Coordinates<'_> {
    fn candidates(&self, logical: &Path) -> Vec<PathBuf> {
        let mut candidates: Vec<_> = self
            .0
            .iter()
            .flat_map(|layout| layout.runtime_candidates(logical))
            .collect();
        if let Some(depth) = candidates.iter().map(|(depth, _)| *depth).max() {
            candidates.retain(|(candidate, _)| *candidate == depth);
            return candidates
                .into_iter()
                .map(|(_, path)| path)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
        }
        // An ancestor inserted solely to contain a relocated root is not
        // a projection of the coincidentally named caller directory.
        if self.0.iter().any(|layout| {
            layout.runtime_synthetic_ancestor(logical)
                || layout.runtime_logical_path(logical) != logical
        }) {
            return Vec::new();
        }
        vec![logical.to_owned()]
    }

    fn logical(&self, physical: &Path) -> Result<PathBuf> {
        let choices: BTreeSet<_> = self
            .0
            .iter()
            .map(|layout| layout.runtime_logical_path(physical))
            .filter(|logical| logical != physical)
            .collect();
        ensure!(choices.len() <= 1, "ambiguous runtime symlink relocation");
        Ok(choices
            .into_iter()
            .next()
            .unwrap_or_else(|| physical.to_owned()))
    }
}

/// Resolve an output role against the same directory topology as the
/// actual worker. The filename may not exist yet, and its parent's
/// spelling can contain symlinks or parent traversal.
fn output_destination(
    namespace: &ManifestNamespace<'_>,
    coordinates: &Coordinates<'_>,
    path: &Path,
) -> Result<Option<BuildPath>> {
    use crate::build_runtime::runtime_receipt::{ObservedPath, namespace::NamespaceLookup};
    let parent = path.parent().context("missing linker output parent")?;
    let name = path.file_name().context("missing linker output name")?;
    let observed = ObservedPath::new(parent.as_os_str().as_bytes().to_vec())?;
    if let NamespaceLookup::Present { path, object } = namespace.resolve(&observed, true)? {
        ensure!(
            object.is_directory(),
            "linker output parent is not a directory"
        );
        return Ok(Some(BuildPath::new(
            host_path(&path).join(name).as_os_str().as_bytes().to_vec(),
        )?));
    }
    // A live linker can name an output directory that the current root
    // has not captured yet. Resolve the real caller parent if available,
    // preserving symlink traversal rather than lexically deleting '..'.
    let mut resolved = BTreeSet::new();
    for physical in coordinates.candidates(parent) {
        match physical.canonicalize() {
            Ok(parent) => {
                ensure!(
                    parent.is_dir(),
                    "caller linker output parent is not a directory"
                );
                let logical = coordinates.logical(&parent)?.join(name);
                resolved.insert(BuildPath::new(logical.as_os_str().as_bytes().to_vec())?);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("resolve caller linker output parent"),
        }
    }
    ensure!(resolved.len() <= 1, "ambiguous linker output coordinate");
    if let Some(path) = resolved.into_iter().next() {
        return Ok(Some(path));
    }
    // A not-yet-created parent has no old caller output to exclude.
    // Canonically spelled generated names can still be declared now.
    Ok(BuildPath::new(path.as_os_str().as_bytes().to_vec()).ok())
}

fn manifest_mounts(plan: &CompilerPlan) -> Result<BTreeMap<BuildPath, &TreeManifest>> {
    plan.spec
        .mounts
        .iter()
        .map(|(path, id)| {
            let tree = plan
                .inputs
                .iter()
                .find(|tree| tree.id() == *id)
                .context("missing declared namespace mount")?;
            Ok((path.clone(), tree.manifest()))
        })
        .collect()
}

pub(super) struct LinkOutputLayout {
    pub(super) companions: BTreeMap<BuildPath, (PathBuf, bool)>,
}

/// Resolve private and deliverable output roles against the same immutable
/// namespace. Most links have no companions and need no physical delivery
/// lookup or additional root composition.
pub(super) fn link_output_layout(
    plan: &CompilerPlan,
    outputs: &super::link_inputs::auxiliary::AuxiliaryOutputs,
    companions: &super::link_inputs::auxiliary::AuxiliaryOutputs,
    cwd: &Path,
) -> Result<LinkOutputLayout> {
    let root = plan.spec.root.recipe.compose_prepared(&plan.inputs)?;
    let namespace = ManifestNamespace::new(&root, manifest_mounts(plan)?)?;
    let coordinates = Coordinates(&plan.runtime_coordinates);
    let mut result = LinkOutputLayout {
        companions: BTreeMap::new(),
    };
    for (path, output) in &outputs.files {
        if output.append {
            continue;
        }
        let companion = companions.files.contains_key(path);
        let Some(logical) = output_destination(&namespace, &coordinates, &cwd.join(path))? else {
            ensure!(
                !companion,
                "invalid linker companion path: {}",
                path.display()
            );
            continue;
        };
        if !companion {
            continue;
        }
        let Some(destination) =
            companion_destination(plan, &coordinates, &logical, output.required)?
        else {
            continue;
        };
        match result.companions.entry(logical) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert((destination, output.required));
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                ensure!(
                    entry.get().0 == destination,
                    "conflicting linker companion destinations"
                );
                entry.get_mut().1 |= output.required;
            }
        }
    }
    Ok(result)
}

/// Writable scratch is not synonymous with a private namespace. Rust
/// admits the caller's cwd and output directories as scratch so codegen
/// can create temporaries; explicit linker outputs there still belong
/// to the caller. Only genuinely worker-owned roots are private.
fn worker_private_path(
    spec: &ExecutionSpec,
    private_roots: &BTreeSet<BuildPath>,
    path: &BuildPath,
) -> bool {
    private_roots
        .iter()
        .any(|root| path.within(root.as_bytes()))
        || spec
            .late_link
            .as_ref()
            .is_some_and(|link| path.within(link.control.as_bytes()))
        || (private_temp(&spec.command)
            && path.within(TEMP_DIRECTORY.as_bytes())
            && spec
                .scratch
                .iter()
                .any(|scratch| scratch.as_bytes() == TEMP_DIRECTORY.as_bytes()))
        || path.within(b"/proc")
        || path.within(b"/dev")
}

/// A worker-private artifact never becomes a caller destination. A named
/// child of a split-link generated tree is staged next to that tree and
/// joined only after verified delivery.
fn companion_destination(
    plan: &CompilerPlan,
    coordinates: &Coordinates<'_>,
    logical: &BuildPath,
    required: bool,
) -> Result<Option<PathBuf>> {
    if worker_private_path(&plan.spec, &plan.runtime_private_roots, logical) {
        return Ok(None);
    }
    if let Some((tree_name, _)) = plan.spec.outputs.iter().find(|(_, tree)| {
        tree.kind == crate::build_runtime::OutputKind::GeneratedTree
            && logical != &tree.path
            && logical.within(tree.path.as_bytes())
    }) {
        let stage = plan
            .destinations
            .get(tree_name)
            .context("missing generated tree staging destination")?
            .parent()
            .context("missing generated tree staging parent")?
            .join(crate::build_runtime::wire::link_output_name(logical));
        return Ok(Some(stage));
    }
    let parent = host_path(logical)
        .parent()
        .context("missing linker companion parent")?;
    let name = host_path(logical)
        .file_name()
        .context("missing linker companion filename")?;
    let mut destinations = BTreeSet::new();
    for candidate in coordinates.candidates(parent) {
        match candidate.canonicalize() {
            Ok(parent) => {
                ensure!(
                    parent.is_dir(),
                    "linker companion parent is not a directory"
                );
                destinations.insert(parent.join(name));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("resolve linker companion destination"),
        }
    }
    ensure!(
        destinations.len() <= 1,
        "ambiguous linker companion destination"
    );
    let destination = destinations.into_iter().next();
    ensure!(
        destination.is_some() || !required,
        "missing caller linker companion parent: {logical:?}"
    );
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{TreeEntry, TreeMetadata, TreePath};
    #[test]
    fn linker_output_parent_follows_actual_namespace_traversal() -> Result<()> {
        let mut root = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::new(),
        };
        for name in [
            b"work".as_slice(),
            b"work/sub",
            b"elsewhere",
            b"elsewhere/deep",
            b"elsewhere/out",
            b"work/out",
        ] {
            root.entries.insert(
                TreePath::new(name.to_vec())?,
                TreeEntry::Directory(root.root),
            );
        }
        root.entries.insert(
            TreePath::new(b"work/alias".to_vec())?,
            TreeEntry::Symlink {
                target: b"/elsewhere/deep".to_vec(),
                modified: root.root.modified,
            },
        );
        root.validate()?;
        let namespace = ManifestNamespace::new(&root, BTreeMap::new())?;
        let coordinates = Coordinates(&[]);
        for (operand, expected) in [
            ("/work/sub/../out/probe", "/work/out/probe"),
            ("/work/alias/../out/probe", "/elsewhere/out/probe"),
        ] {
            let path = output_destination(&namespace, &coordinates, Path::new(operand))?
                .context("missing resolved output")?;
            assert_eq!(path.as_bytes(), expected.as_bytes());
        }
        Ok(())
    }
}
