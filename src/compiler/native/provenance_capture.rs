//! Retain immutable metadata only during explicitly configured observation.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::{CompilerPlan, NativeBuildResult};
use crate::{
    build_runtime::{
        ExecutionSpec, PreparedTree,
        provenance::{Origin, ProvenanceJournal},
    },
    protocol::NativeBuildSource,
};

pub(super) struct Capture {
    directory: PathBuf,
    spec: ExecutionSpec,
    inputs: Vec<PreparedTree>,
    limit: u64,
}

impl Capture {
    pub(super) fn new(directory: &Path, plan: &CompilerPlan, limit: u64) -> Self {
        Self {
            directory: directory.to_owned(),
            spec: plan.spec.clone(),
            inputs: plan.inputs.clone(),
            limit,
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
        journal.record(&self.spec, &self.inputs, manifest, origin)?;
        Ok(result)
    }
}
