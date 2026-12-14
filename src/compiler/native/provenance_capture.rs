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
        provenance::{
            ArtifactRole, CoordinateMappings, FrontendEvidence, Origin, ProvenanceJournal,
        },
    },
    protocol::NativeBuildSource,
};

pub(super) struct Capture {
    directory: PathBuf,
    spec: ExecutionSpec,
    inputs: Vec<PreparedTree>,
    limit: u64,
    coordinates: CoordinateMappings,
    frontend: FrontendEvidence,
    codegen: bool,
    archive_projections: std::collections::BTreeMap<
        crate::build_runtime::TreePath,
        crate::build_runtime::provenance::ArchiveInputProjection,
    >,
}

impl Capture {
    pub(super) fn new(
        directory: &Path,
        plan: &CompilerPlan,
        limit: u64,
        frontend: FrontendEvidence,
    ) -> Self {
        Self {
            directory: directory.to_owned(),
            spec: plan.spec.clone(),
            inputs: plan.inputs.clone(),
            limit,
            coordinates: plan.coordinates.clone(),
            frontend,
            codegen: plan.codegen_provenance,
            archive_projections: plan.archive_projections.clone(),
        }
    }

    pub(super) fn record(self, result: NativeBuildResult) -> Result<NativeBuildResult> {
        let manifest = result
            .manifest
            .as_ref()
            .context("missing successful native result for provenance")?;
        let origin = match result.source {
            NativeBuildSource::Hit => Origin::CacheHit,
            NativeBuildSource::Static => {
                anyhow::bail!("static results carry their own admission receipts")
            }
            NativeBuildSource::Worker(_) => Origin::Executed,
        };
        let journal = ProvenanceJournal::open(self.directory, self.limit)?;
        let mut frontend = self.frontend;
        frontend.coordinates = self.coordinates;
        frontend.archive_projections = self.archive_projections;
        if self.codegen {
            for (name, output) in &self.spec.outputs {
                if output.kind == crate::build_runtime::OutputKind::GeneratedTree {
                    frontend
                        .outputs
                        .insert(name.clone(), ArtifactRole::RustCodegen);
                }
            }
        }
        journal.record(&self.spec, &self.inputs, manifest, origin, frontend)?;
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
