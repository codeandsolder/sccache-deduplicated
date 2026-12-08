//! Test actions reuse the same verified worker execution and CAS delivery as
//! native builds, but a mandatory run always refreshes rather than hitting
//! an earlier result with the same execution key.

pub mod coverage;
pub mod impact;
pub mod nextest;

use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context, Result, ensure};

use super::{NativeBuildPolicy, NativeBuildResult, NativeBuildSource, NativeCacheClient};
use crate::build_runtime::{
    ActionKey, ExecutionSpec, PreparedTree,
    test_runtime::{
        TestBaseline, TestDecision, TestId, TestInventory, TestReceipt, TestRunReason,
        impact::{TestInputs, projection::RuntimeInputs},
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
    /// Bind the admitted test command to its shared verified runtime namespace.
    ///
    /// # Errors
    /// Invalid inventory admission or incomplete runtime evidence fails.
    pub fn dependency_inputs(&self, runtime: &RuntimeInputs) -> Result<TestInputs> {
        ensure!(
            self.inventory.source() == runtime.source(),
            "native test source snapshot mismatch"
        );
        self.inventory
            .admit(self.test, self.spec, self.baseline, self.force_full)?;
        let supplied = self.inputs.iter().map(PreparedTree::id).collect();
        ensure!(
            self.spec.input_trees().is_subset(&supplied),
            "native test input tree missing"
        );
        runtime.bind(self.spec)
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
    /// An unavailable exact result triggers mandatory execution before any
    /// output installation. Invalid admission, failed execution, or failed
    /// verified delivery cannot produce a success receipt.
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
            ..policy.clone()
        };
        let execution = match decision {
            TestDecision::Reuse(expected) => {
                self.run_action_exact(test.spec, test.inputs, test.destinations, &policy, expected)?
            }
            TestDecision::Run(_) => {
                self.run_action(test.spec, test.inputs, test.destinations, &policy)?
            }
        };
        let decision = match (decision, execution.source) {
            (TestDecision::Reuse(_), NativeBuildSource::Worker(_)) => {
                TestDecision::Run(TestRunReason::ResultUnavailable)
            }
            (decision, _) => decision,
        };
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
        ensure!(
            matches!(decision, TestDecision::Reuse(_)) && execution.output.status.success(),
            "mandatory test execution unexpectedly returned a cache hit"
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
