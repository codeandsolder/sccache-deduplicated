//! Lower logical Rust argv only after the worker verifies the declared inputs.
use crate::{
    BuildPath, Checkpoint, ContentId, ExecutionSpec, MappedTree, NativeStore, PreparedTree, TreeId,
    TreeLease, TreeManifest, TreeMetadata, TreePath, TreeRecipe, rust_response,
    sandbox::SandboxInvocation,
};
use anyhow::{Context, Result};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::Path,
    sync::Arc,
};

/// Derive worker-generated response files from the exact declared command.
/// Both the origin validator and worker use this same lowering.
fn prepare(
    spec: &ExecutionSpec,
    root: &TreeManifest,
    check: &mut Checkpoint<'_>,
) -> Result<(SandboxInvocation, Option<PreparedTree>)> {
    let mut physical;
    let spec = if let Some(link) = &spec.late_link {
        physical = spec.clone();
        physical.command.arguments.clone_from(&link.relay_arguments);
        &physical
    } else {
        spec
    };
    let Some(offset) = spec.rust_response_offset() else {
        return Ok((SandboxInvocation::from_spec(&spec.command)?, None));
    };
    let mut command = spec.command.clone();
    let executable = if offset == 0 {
        command.executable.as_bytes()
    } else {
        &command.arguments[offset - 1]
    };
    let executable = Path::new(OsStr::from_bytes(executable)).to_path_buf();
    let expanded = command
        .arguments
        .split_off(offset)
        .into_iter()
        .map(OsString::from_vec)
        .collect::<Vec<_>>();
    let directories = root.root;
    let mut mapping = MappedTree::new(directories);
    let mut names = BTreeMap::<ContentId, TreePath>::new();
    let lowered = rust_response::encode(&executable, &expanded, |bytes| {
        check()?;
        let digest = ContentId::of(&bytes);
        let name = if let Some(name) = names.get(&digest) {
            name.clone()
        } else {
            let mut counter = 0_u64;
            let path = loop {
                let name = format!("__sccache_rust_args_{}_{counter}.rsp", digest.to_hex());
                let path = TreePath::new(name.into_bytes())?;
                let absolute = BuildPath::new([b"/", path.as_bytes()].concat())?;
                let overlaps = |region: &BuildPath| {
                    absolute.within(region.as_bytes()) || region.within(absolute.as_bytes())
                };
                if !root.entries.contains_key(&path)
                    && !spec.outputs.values().any(|output| overlaps(&output.path))
                    && !spec.scratch.iter().chain(spec.mounts.keys()).any(overlaps)
                {
                    break path;
                }
                counter = counter
                    .checked_add(1)
                    .context("Rust argument file namespace exhausted")?;
            };
            mapping.add_bytes(path.clone(), bytes, TreeMetadata::compiler_file(0o644))?;
            names.insert(digest, path.clone());
            path
        };
        Ok(OsString::from_vec([b"@/", name.as_bytes()].concat()))
    })?;
    command
        .arguments
        .extend(lowered.into_iter().map(OsString::into_vec));
    let invocation = SandboxInvocation::from_spec(&command)?;
    let response = if names.is_empty() {
        None
    } else {
        check()?;
        Some(mapping.prepare_checked(check)?)
    };
    Ok((invocation, response))
}

/// Reconstruct the physical root topology used by the worker, including
/// command-derived response files which are not caller inputs.
///
/// # Errors
/// Invalid command, response encoding, or an invalid root composition.
pub fn runtime_response_tree(
    spec: &ExecutionSpec,
    root: &TreeManifest,
) -> Result<Option<TreeManifest>> {
    let (_, response) = prepare(spec, root, &mut || Ok(()))?;
    Ok(response.map(|tree| tree.manifest().clone()))
}

pub(super) fn lower(
    spec: &ExecutionSpec,
    store: &NativeStore,
    root: &Arc<TreeLease>,
    check: &mut Checkpoint<'_>,
) -> Result<(Arc<TreeLease>, SandboxInvocation)> {
    let (invocation, response) = prepare(spec, root.manifest(), check)?;
    let Some(response) = response else {
        return Ok((Arc::clone(root), invocation));
    };
    let directories = root.manifest().root;
    let response = Arc::new(response.import(store)?);
    let recipe = TreeRecipe::union(directories, [root.id(), response.id()]);
    let inputs: BTreeMap<TreeId, Arc<TreeLease>> =
        [(root.id(), Arc::clone(root)), (response.id(), response)].into();
    let physical = Arc::new(store.compose_leased_recipe(&recipe, &inputs)?);
    check()?;
    Ok((physical, invocation))
}
