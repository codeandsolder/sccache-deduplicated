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
