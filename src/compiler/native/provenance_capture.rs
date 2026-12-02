//! Retain immutable metadata only during explicitly configured observation.

use std::{
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};

use super::{CompilerPlan, NativeBuildResult};
use crate::{
    build_runtime::{
        BuildPath, ExecutionSpec, PreparedTree,
        provenance::{CoordinateMappings, Origin, ProvenanceJournal},
    },
    protocol::NativeBuildSource,
};

pub(super) struct Capture {
    directory: PathBuf,
    spec: ExecutionSpec,
    inputs: Vec<PreparedTree>,
    limit: u64,
    coordinates: CoordinateMappings,
}

impl Capture {
    pub(super) fn new(directory: &Path, plan: &CompilerPlan, limit: u64) -> Self {
        Self {
            directory: directory.to_owned(),
            spec: plan.spec.clone(),
            inputs: plan.inputs.clone(),
            limit,
            coordinates: plan.coordinates.clone(),
        }
    }

    pub(super) fn record(self, result: NativeBuildResult) -> Result<NativeBuildResult> {
        let manifest = result
            .manifest
            .as_ref()
            .context("missing successful native result for provenance")?;
        let origin = match result.source {
            NativeBuildSource::Hit => Origin::CacheHit,
            NativeBuildSource::Worker(_) => Origin::Executed,
        };
        let journal = ProvenanceJournal::open(self.directory, self.limit)?;
        journal.record(&self.spec, &self.inputs, manifest, origin, self.coordinates)?;
        Ok(result)
    }
}

pub(super) fn coordinates(
    transformer: &crate::dist::PathTransformer,
) -> Result<CoordinateMappings> {
    let mut mappings = CoordinateMappings::new();
    for (physical, logical) in transformer.path_mappings() {
        let logical = BuildPath::new(logical.into_bytes())?;
        let physical = BuildPath::new(physical.as_os_str().as_bytes().to_vec())?;
        mappings.entry(logical).or_default().insert(physical);
    }
    Ok(mappings)
}
