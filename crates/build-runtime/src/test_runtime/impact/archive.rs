//! Portable successful shadow baselines, with complete original inventory
//! admission and content-addressed shared dependency maps.

use sccache_binary_codec::encoding;
use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};

use serde::{Deserialize, Serialize};

use super::{
    AttributedCoverage, ImpactObservation, InputKind, ShadowBaseline, SourceRange, SourceSnapshot,
    TestInputs,
};
use crate::{
    ContentId, ResultId, TreePath,
    identity::typed_digest,
    test_runtime::{TestAttempt, TestBaseline, TestCase, TestId, TestInventory},
};

#[cfg(feature = "store")]
mod cas;
#[cfg(feature = "store")]
pub use cas::{BaselineHandle, StoredBaseline};

const ARCHIVE_VERSION: u32 = 2;

#[derive(Serialize, Deserialize)]
struct Observation {
    result: ResultId,
    contract: ContentId,
    paths: ContentId,
    coverage: AttributedCoverage,
}

/// Serializable evidence of one complete successful authoritative attempt.
///
/// A trusted coordinator must authenticate its content identity separately;
/// structural validation cannot prove an untrusted runner executed tests.
#[derive(Serialize, Deserialize)]
pub struct BaselineArchive {
    version: u32,
    scope: ContentId,
    attempt: TestAttempt,
    cases: Vec<TestCase>,
    execution: TestBaseline,
    mapped: Vec<SourceRange>,
    paths: BTreeMap<ContentId, BTreeMap<TreePath, InputKind>>,
    observations: BTreeMap<TestId, Observation>,
}

impl BaselineArchive {
    /// Seal an already admitted successful baseline with its exact inventory.
    ///
    /// # Errors
    /// Different attempts, incomplete receipts or invalid contracts fail.
    pub fn seal(inventory: &TestInventory, baseline: &ShadowBaseline) -> Result<Self> {
        validate_execution(inventory, &baseline.execution)?;
        let mut paths = BTreeMap::new();
        let mut shared = BTreeMap::new();
        let mut observations = BTreeMap::new();
        for (id, observation) in &baseline.observations {
            let map = &observation.inputs.paths;
            let path_id = match shared.entry(Arc::as_ptr(map)) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => {
                    let path_id = path_identity(map)?;
                    paths.entry(path_id).or_insert_with(|| (**map).clone());
                    *entry.insert(path_id)
                }
            };
            observations.insert(
                id.clone(),
                Observation {
                    result: observation.result,
                    contract: observation.inputs.contract,
                    paths: path_id,
                    coverage: observation.coverage.clone(),
                },
            );
        }
        let mapped = baseline
            .mapped
            .iter()
            .flat_map(|(path, ranges)| {
                ranges.iter().map(|range| SourceRange {
                    path: path.clone(),
                    first_line: *range.start(),
                    last_line: *range.end(),
                })
            })
            .collect();
        Ok(Self {
            version: ARCHIVE_VERSION,
            scope: inventory.scope,
            attempt: inventory.attempt,
            cases: inventory.cases.values().cloned().collect(),
            execution: baseline.execution.clone(),
            mapped,
            paths,
            observations,
        })
    }

    /// Encode within an explicit metadata budget.
    ///
    /// # Errors
    /// Serialization failure or exceeding the bound rejects publication.
    pub fn encode(&self, limit: u64) -> Result<Vec<u8>> {
        ensure!(
            self.version == ARCHIVE_VERSION,
            "unsupported baseline archive version"
        );
        Ok(encoding().with_limit(limit).encode(self)?)
    }

    /// Decode versioned archive payload only after authenticating its digest.
    ///
    /// # Errors
    /// Malformed, oversized or trailing metadata is rejected.
    pub fn decode(bytes: &[u8], limit: u64) -> Result<Self> {
        ensure!(
            u64::try_from(bytes.len())? <= limit,
            "baseline metadata exceeds limit"
        );
        let archive: Self = sccache_binary_codec::decode(bytes, limit)?;
        ensure!(
            archive.version == ARCHIVE_VERSION,
            "unsupported baseline archive version"
        );
        Ok(archive)
    }

    /// Reconstruct and revalidate the complete original inventory, receipts,
    /// shared source dependencies and coverage observation bindings.
    ///
    /// # Errors
    /// Any inconsistent identity, missing dependency or invalid coverage fails.
    pub fn restore(self, source: &SourceSnapshot<'_>) -> Result<ShadowBaseline> {
        ensure!(
            self.version == ARCHIVE_VERSION,
            "unsupported baseline archive version"
        );
        let inventory = TestInventory::from_scope(self.scope, self.attempt, self.cases)?;
        ensure!(
            source.id() == self.attempt.source,
            "archived source snapshot mismatch"
        );
        validate_execution(&inventory, &self.execution)?;
        let mut paths = BTreeMap::new();
        for (id, map) in self.paths {
            ensure!(
                path_identity(&map)? == id,
                "archived dependency map identity mismatch"
            );
            // Revalidate all path roles once, even when shared by many tests.
            let validated =
                TestInputs::new(source, ContentId::of(b"archive path validation"), map)?;
            paths.insert(id, validated.paths);
        }
        let observations = self
            .observations
            .into_iter()
            .map(|(test, stored)| {
                let inputs = TestInputs {
                    source: source.id(),
                    contract: stored.contract,
                    paths: Arc::clone(
                        paths
                            .get(&stored.paths)
                            .context("missing archived dependency map")?,
                    ),
                };
                ImpactObservation::from_result(
                    test,
                    inventory.subject(),
                    stored.result,
                    source,
                    inputs,
                    stored.coverage,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        ShadowBaseline::new(self.execution, source, self.mapped, observations)
    }
}

fn path_identity(paths: &BTreeMap<TreePath, InputKind>) -> Result<ContentId> {
    Ok(ContentId(typed_digest(
        b"native-baseline-paths-v1\0",
        paths,
    )?))
}

fn validate_execution(inventory: &TestInventory, execution: &TestBaseline) -> Result<()> {
    ensure!(
        execution.scope == inventory.scope
            && execution.source == inventory.source
            && execution.subject == inventory.subject(),
        "baseline inventory identity mismatch"
    );
    ensure!(
        execution.receipts.len() == inventory.cases.len(),
        "incomplete baseline receipts"
    );
    for (id, receipt) in &execution.receipts {
        ensure!(id == receipt.test(), "baseline receipt map key mismatch");
        inventory.validate_receipt(receipt)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
