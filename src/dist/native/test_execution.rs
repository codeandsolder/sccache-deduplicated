//! Test actions reuse the same verified worker execution and CAS delivery as
//! native builds, but a mandatory run always refreshes rather than hitting
//! an earlier result with the same execution key.

pub mod coverage;
pub mod impact;

use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context, Result, ensure};

use super::{NativeBuildPolicy, NativeBuildResult, NativeBuildSource, NativeCacheClient};
use crate::build_runtime::{
    ActionKey, BuildPath, ExecutionSpec, PreparedTree,
    test_runtime::{
        TestBaseline, TestDecision, TestId, TestInventory, TestReceipt,
        impact::{
            SourceSnapshot, TestInputs,
            projection::{CompilerDependencies, WorkspaceMapping, project_runtime},
        },
    },
};

#[derive(Clone, Copy)]
pub struct NativeTestAction<'a> {
    pub inventory: &'a TestInventory,
    pub test: &'a TestId,
    pub baseline: Option<&'a TestBaseline>,
    pub force_full: bool,
    pub spec: &'a ExecutionSpec,
    pub inputs: &'a [PreparedTree],
    pub destinations: &'a BTreeMap<String, PathBuf>,
}

impl NativeTestAction<'_> {
    /// Project the admitted runtime declaration before execution for shadow
    /// selection. The supplied images must be compiler-verified closures.
    ///
    /// # Errors
    /// Invalid inventory admission or incomplete runtime evidence fails.
    pub fn dependency_inputs(
        &self,
        source: &SourceSnapshot<'_>,
        mapping: &WorkspaceMapping,
        images: &BTreeMap<BuildPath, &CompilerDependencies>,
    ) -> Result<TestInputs> {
        ensure!(
            self.inventory.source() == source.id(),
            "native test source snapshot mismatch"
        );
        self.inventory
            .admit(self.test, self.spec, self.baseline, self.force_full)?;
        let trees = self
            .inputs
            .iter()
            .map(|tree| (tree.id(), tree.manifest()))
            .collect();
        project_runtime(source, self.spec, &trees, mapping, images)
    }
}

pub struct NativeTestResult {
    pub decision: TestDecision,
    pub execution: NativeBuildResult,
    /// Only successful and verified test actions produce a receipt.
    pub receipt: Option<TestReceipt>,
}

impl NativeCacheClient {
    /// Execute an admitted native test action or reuse its exact trusted
    /// result. A test failure is returned as an execution outcome, not
    /// published as successful coverage or converted into a cache miss.
    ///
    /// # Errors
    /// Invalid admission, cache identity mismatch, missing result manifests,
    /// and native transport or delivery failures prevent a success receipt.
    pub fn run_test(
        &self,
        test: NativeTestAction<'_>,
        policy: &NativeBuildPolicy,
    ) -> Result<NativeTestResult> {
        let (action, decision) =
            test.inventory
                .admit(test.test, test.spec, test.baseline, test.force_full)?;
        let policy = NativeBuildPolicy {
            mode: decision.action_mode(),
            ..*policy
        };
        let execution = self.run_action(test.spec, test.inputs, test.destinations, &policy)?;
        let receipt = verify_outcome(test.inventory, test.test, action, decision, &execution)?;
        Ok(NativeTestResult {
            decision,
            execution,
            receipt,
        })
    }
}

fn verify_outcome(
    inventory: &TestInventory,
    id: &TestId,
    action: ActionKey,
    decision: TestDecision,
    execution: &NativeBuildResult,
) -> Result<Option<TestReceipt>> {
    if execution.source == NativeBuildSource::Hit {
        let TestDecision::Reuse(expected) = decision else {
            anyhow::bail!("mandatory test execution unexpectedly returned a cache hit");
        };
        let manifest = execution
            .manifest
            .as_ref()
            .context("missing cached test manifest")?;
        ensure!(
            manifest.id()? == expected,
            "cached test result differs from the trusted baseline"
        );
    }
    if !execution.output.status.success() {
        ensure!(
            execution.manifest.is_none(),
            "failed test returned a success manifest"
        );
        return Ok(None);
    }
    let manifest = execution
        .manifest
        .clone()
        .context("successful test lacks a result manifest")?;
    inventory.record(id, action, true, manifest).map(Some)
}
