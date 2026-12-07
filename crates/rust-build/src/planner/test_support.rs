use super::{Graph, Toolchain, Workspace};
use crate::{Lockfile, ResolveOptions, Sources};
use anyhow::Result;
use std::{collections::BTreeSet, path::Path};

pub(super) fn fixture_graph(
    root: &Path,
    workspace: &Workspace,
    toolchain: &Toolchain,
) -> Result<Graph> {
    let sources = Sources::new(
        workspace,
        Lockfile::load(&root.join("Cargo.lock"))?,
        None,
        root.join("sources"),
    );
    Graph::resolve(
        &sources,
        ResolveOptions {
            selected: workspace.defaults.clone(),
            features: BTreeSet::new(),
            default_features: true,
            all_features: false,
            dev_dependencies: false,
            host: toolchain.host.clone(),
            target: toolchain.target.clone(),
            source_jobs: std::num::NonZeroUsize::MIN,
        },
    )
}

pub(super) fn complete_script_fixture(
    planner: &super::Planner<'_>,
    index: usize,
    outputs: &super::ScriptOutputs,
    directives: &[u8],
) -> Result<()> {
    use std::fs;
    fs::create_dir_all(outputs.tree.as_path())?;
    fs::write(outputs.stdout.as_path(), directives)?;
    fs::write(outputs.stderr.as_path(), b"")?;
    planner.complete(
        index,
        super::PlanCompletion::BuildScript(sccache_build::ScriptCompletion {
            tree: fs::File::open(outputs.tree.as_path())?,
            stdout: fs::File::open(outputs.stdout.as_path())?,
            stderr: fs::File::open(outputs.stderr.as_path())?,
        }),
    )
}
