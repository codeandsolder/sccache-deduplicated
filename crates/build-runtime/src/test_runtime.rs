//! Test execution identity and complete baseline publication.
//!
//! Compiler-result identities deliberately ignore some execution inputs.
//! Tests instead require an exact native execution contract. Only explicitly
//! deterministic, hermetic tests can reuse a previous successful result.

use std::collections::{BTreeMap, btree_map::Entry};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
pub mod coverage;
#[cfg(target_os = "linux")]
pub mod impact;
#[cfg(target_os = "linux")]
pub mod nextest;

use crate::{
    ActionFingerprint, ActionKey, ActionMode, ContentId, ExecutionSpec, ResultId, ResultManifest,
    TreeId, identity::typed_digest, wire::ActionRequest,
};

/// Stable Nextest binary and test identity, independent of the physical path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TestId {
    pub binary: String,
    pub name: String,
}

impl TestId {
    fn validate(&self) -> Result<()> {
        ensure!(
            [&self.binary, &self.name]
                .into_iter()
                .all(|value| !value.is_empty() && !value.contains('\0')),
            "invalid test identity"
        );
        Ok(())
    }
}

/// Reuse requires an explicit hermeticity and determinism contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TestReuse {
    AlwaysRun,
    Exact,
}

/// A named test and the action that will actually execute it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCase {
    id: TestId,
    action: ActionKey,
    request: ActionRequest,
    reuse: TestReuse,
}

impl TestCase {
    /// Build a test case from the complete native execution declaration.
    ///
    /// # Errors
    /// Invalid tests, compiler-semantic actions and invalid execution specs
    /// cannot participate in test result reuse.
    pub fn new(id: TestId, spec: &ExecutionSpec, reuse: TestReuse) -> Result<Self> {
        id.validate()?;
        ensure!(
            spec.compiler_result.is_none(),
            "test execution requires exact action identity"
        );
        let request = spec.action_request()?;
        let action = request.action_fingerprint()?.key()?;
        Ok(Self {
            id,
            action,
            request,
            reuse,
        })
    }

    #[must_use = "identifies the admitted test"]
    pub const fn id(&self) -> &TestId {
        &self.id
    }

    #[must_use = "identifies the exact execution"]
    pub const fn action(&self) -> ActionKey {
        self.action
    }
}

/// Successful output metadata from a test action, not the output payloads.
/// Receipts must originate from a trusted native executor, which verifies
/// the action and all result blobs before returning success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestReceipt {
    subject: ContentId,
    id: TestId,
    action: ActionKey,
    reuse: TestReuse,
    manifest: ResultManifest,
}

impl TestReceipt {
    #[must_use = "identifies the test producing the receipt"]
    pub const fn test(&self) -> &TestId {
        &self.id
    }

    #[must_use = "binds the receipt to an admitted test attempt"]
    pub const fn subject(&self) -> ContentId {
        self.subject
    }

    #[must_use = "defines the verified output contract of this test"]
    pub const fn manifest(&self) -> &ResultManifest {
        &self.manifest
    }

    fn validate(&self, case: &TestCase) -> Result<()> {
        ensure!(
            self.id == case.id && self.action == case.action && self.reuse == case.reuse,
            "test receipt does not match the admitted test action"
        );
        ensure!(
            self.manifest.success(),
            "failed test cannot publish a success receipt"
        );
        case.request.validate_result(&self.manifest)
    }
}

/// A fresh test attempt and the exact source snapshot it observes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestAttempt {
    pub run: ContentId,
    pub source: TreeId,
}

/// An exact current test inventory and its execution-policy identity.
///
/// The caller constructs the scope fingerprint from the runner, CI policy,
/// coverage schema and other scope-wide execution inputs. These inputs
/// cannot be inferred merely from a Rust source diff.
///
/// # Examples
///
/// The coordinator admits the complete list before collecting any receipts.
/// A baseline must include all tests, and exact reuse must be explicit.
/// The following metadata example assumes success reports came from a
/// trusted executor; it does not run the illustrated test executable.
///
/// ```
/// use sccache_build::{ActionFingerprint, ContentId, ResultManifest};
/// use sccache_build::test_runtime::{TestAttempt, TestCase, TestDecision,
///     TestId, TestInventory, TestReuse, TestRunReason};
/// # use sccache_build::{BuildPath, CommandSpec, ExecutionRoot, ExecutionSpec,
/// #     TreeManifest, TreeMetadata, TreeRecipe};
/// # use std::collections::{BTreeMap, BTreeSet};
/// # let source = TreeManifest { root: TreeMetadata::COMPILER_DIRECTORY, entries: BTreeMap::new() };
/// # let source_id = source.id()?;
/// # let spec = ExecutionSpec {
/// #     unkeyed_environment: BTreeSet::new(),
/// #     incremental_auxiliary: None,
/// #     rust_argument_offset: None,
/// #     incremental_toolchain: None,
/// #     late_link: None,
/// #     runtime_dependencies: sccache_build::wire::RuntimeDependencies::Static,
/// #     early_outputs: std::collections::BTreeSet::new(),
/// #     compiler_result: None, working_inputs: BTreeSet::new(), working_producer: None, scratch: BTreeSet::new(),
/// #     platform: ContentId::of(b"example-runtime-v1"),
/// #     root: ExecutionRoot::resolve(TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [source_id]),
/// #         &BTreeMap::from([(source_id, &source)]))?, mounts: BTreeMap::new(),
/// #     command: CommandSpec { address_space: sccache_build::AddressSpaceLayout::Inherited, argv0: None, umask: 0o022, stdin: None,
/// #         executable: BuildPath::new(b"/test".to_vec())?, arguments: vec![],
/// #         cwd: BuildPath::new(b"/".to_vec())?, environment: BTreeMap::new() },
/// #     outputs: BTreeMap::new(),
/// # };
/// let scope = ActionFingerprint {
///     schema: "test-policy-v1".into(),
///     components: BTreeMap::from([("runner".into(), ContentId::of(b"runner-v1"))]),
/// };
/// let a = TestId { binary: "example".into(), name: "pure".into() };
/// let b = TestId { binary: "example".into(), name: "network".into() };
/// let pure = TestCase::new(a.clone(), &spec, TestReuse::Exact)?;
/// let mut network_spec = spec.clone();
/// network_spec.command.arguments.push(b"network".to_vec());
/// let network = TestCase::new(b.clone(), &network_spec, TestReuse::AlwaysRun)?;
/// let cases = [pure.clone(), network.clone()];
/// let inventory = TestInventory::new(&scope,
///     TestAttempt { run: ContentId::of(b"unique-run-1"), source: source_id }, cases.clone())?;
/// let output = ResultManifest { exit_code: 0, outputs: BTreeMap::new(), stdout: None, stderr: None };
/// assert!(inventory.record(&a, pure.action(), false, output.clone()).is_err());
/// let first = inventory.shard([inventory.record(&a, pure.action(), true, output.clone())?])?;
/// assert!(inventory.merge([first.clone()]).is_err());
/// let second = inventory.shard([inventory.record(&b, network.action(), true, output.clone())?])?;
/// let baseline = inventory.merge([first, second])?;
///
/// let next = TestInventory::new(&scope,
///     TestAttempt { run: ContentId::of(b"unique-run-2"), source: source_id }, cases)?;
/// let plan = next.plan(Some(&baseline), false);
/// assert_eq!(plan[&a], TestDecision::Reuse(output.id()?));
/// assert_eq!(plan[&b], TestDecision::Run(TestRunReason::NonHermetic));
/// // A reuse decision still requires acquisition of the exact result from CAS.
/// # Ok::<(), anyhow::Error>(())
/// ```
#[derive(Debug)]
pub struct TestInventory {
    scope: ContentId,
    attempt: TestAttempt,
    subject: ContentId,
    source: TreeId,
    cases: BTreeMap<TestId, TestCase>,
}

impl TestInventory {
    /// Admit the complete test listing before running or sharding it.
    /// The trusted coordinator supplies a fresh run identity for every attempt,
    /// shared by all shards of that attempt.
    ///
    /// # Errors
    /// Empty policy identities, empty inventories, duplicate tests and
    /// unencodable identities are rejected.
    pub fn new(
        scope: &ActionFingerprint,
        attempt: TestAttempt,
        cases: impl IntoIterator<Item = TestCase>,
    ) -> Result<Self> {
        ensure!(!scope.schema.is_empty(), "empty test scope schema");
        ensure!(!scope.components.is_empty(), "empty test scope inputs");
        let scope = ContentId(typed_digest(b"sccache-test-scope-v1\0", scope)?);
        Self::from_scope(scope, attempt, cases)
    }

    fn from_scope(
        scope: ContentId,
        attempt: TestAttempt,
        cases: impl IntoIterator<Item = TestCase>,
    ) -> Result<Self> {
        let mut inventory = BTreeMap::new();
        for case in cases {
            case.id.validate()?;
            ensure!(
                case.request.result_fingerprint.is_none(),
                "test inventory contains semantic compiler action"
            );
            ensure!(
                case.action == case.request.action_fingerprint()?.key()?,
                "test action identity mismatch"
            );
            match inventory.entry(case.id.clone()) {
                Entry::Vacant(slot) => {
                    slot.insert(case);
                }
                Entry::Occupied(_) => anyhow::bail!("duplicate test identity"),
            }
        }
        ensure!(!inventory.is_empty(), "empty test inventory");
        let actions = inventory
            .values()
            .map(|case| (&case.id, case.action, case.reuse))
            .collect::<Vec<_>>();
        let subject = ContentId(typed_digest(
            b"sccache-test-inventory-v2\0",
            &(scope, attempt, actions),
        )?);
        Ok(Self {
            scope,
            attempt,
            subject,
            source: attempt.source,
            cases: inventory,
        })
    }

    /// The exact admitted execution subject; every shard must use this ID.
    #[must_use = "binds shard receipts to this attempt"]
    pub const fn subject(&self) -> ContentId {
        self.subject
    }

    #[must_use = "this identifies the original attempt, including its source snapshot"]
    pub const fn attempt(&self) -> TestAttempt {
        self.attempt
    }

    #[must_use = "this is the source snapshot admitted for the test attempt"]
    pub const fn source(&self) -> TreeId {
        self.source
    }

    /// Record a successful test outcome returned by the native executor.
    ///
    /// # Errors
    /// Failed execution, unexpected action keys, unknown tests and invalid
    /// result contracts cannot create a receipt.
    pub fn record(
        &self,
        id: &TestId,
        action: ActionKey,
        succeeded: bool,
        manifest: ResultManifest,
    ) -> Result<TestReceipt> {
        ensure!(succeeded, "failed test cannot publish a success receipt");
        let case = self.cases.get(id).context("unknown test identity")?;
        let receipt = TestReceipt {
            subject: self.subject,
            id: id.clone(),
            action,
            reuse: case.reuse,
            manifest,
        };
        receipt.validate(case)?;
        Ok(receipt)
    }

    /// Produce the execution plan. The optional baseline must have trusted
    /// provenance; deserializing a receipt is not a proof of execution.
    #[must_use = "determines which tests require execution"]
    pub fn plan(
        &self,
        baseline: Option<&TestBaseline>,
        force_full: bool,
    ) -> BTreeMap<TestId, TestDecision> {
        self.cases
            .values()
            .map(|case| {
                let decision = self.case_decision(case, baseline, force_full);
                (case.id.clone(), decision)
            })
            .collect()
    }

    /// Admit the exact execution specification and choose its cache policy.
    ///
    /// # Errors
    /// The test must be present in this inventory with the same exact action.
    pub fn admit(
        &self,
        id: &TestId,
        spec: &ExecutionSpec,
        baseline: Option<&TestBaseline>,
        force_full: bool,
    ) -> Result<(ActionKey, TestDecision)> {
        let case = self.cases.get(id).context("unknown test identity")?;
        ensure!(
            spec.compiler_result.is_none(),
            "test execution requires exact action identity"
        );
        let action = spec.action_request()?.action_fingerprint()?.key()?;
        ensure!(case.action == action, "test action changed after admission");
        Ok((action, self.case_decision(case, baseline, force_full)))
    }

    fn case_decision(
        &self,
        case: &TestCase,
        baseline: Option<&TestBaseline>,
        force_full: bool,
    ) -> TestDecision {
        if force_full {
            TestDecision::Run(TestRunReason::FullRequested)
        } else if case.reuse == TestReuse::AlwaysRun {
            TestDecision::Run(TestRunReason::NonHermetic)
        } else {
            self.reuse_decision(case, baseline)
        }
    }

    fn reuse_decision(&self, case: &TestCase, baseline: Option<&TestBaseline>) -> TestDecision {
        let Some(baseline) = baseline else {
            return TestDecision::Run(TestRunReason::MissingBaseline);
        };
        if baseline.scope != self.scope {
            return TestDecision::Run(TestRunReason::ScopeChanged);
        }
        let Some(receipt) = baseline.receipts.get(&case.id) else {
            return TestDecision::Run(TestRunReason::NewTest);
        };
        if receipt.action != case.action {
            return TestDecision::Run(TestRunReason::ActionChanged);
        }
        if receipt.subject != baseline.subject || receipt.validate(case).is_err() {
            return TestDecision::Run(TestRunReason::InvalidReceipt);
        }
        receipt.manifest.id().map_or(
            TestDecision::Run(TestRunReason::InvalidReceipt),
            TestDecision::Reuse,
        )
    }

    /// Seal one shard of this exact inventory.
    ///
    /// # Errors
    /// Duplicate, unknown, mismatched and empty shard receipts are rejected.
    pub fn shard(&self, receipts: impl IntoIterator<Item = TestReceipt>) -> Result<TestShard> {
        let mut shard = BTreeMap::new();
        for receipt in receipts {
            self.insert_receipt(&mut shard, receipt)?;
        }
        ensure!(!shard.is_empty(), "empty test shard");
        Ok(TestShard {
            subject: self.subject,
            receipts: shard,
        })
    }

    fn insert_receipt(
        &self,
        receipts: &mut BTreeMap<TestId, TestReceipt>,
        receipt: TestReceipt,
    ) -> Result<()> {
        self.validate_receipt(&receipt)?;
        match receipts.entry(receipt.id.clone()) {
            Entry::Vacant(slot) => {
                slot.insert(receipt);
            }
            Entry::Occupied(_) => anyhow::bail!("duplicate test receipt"),
        }
        Ok(())
    }

    fn validate_receipt(&self, receipt: &TestReceipt) -> Result<()> {
        let case = self
            .cases
            .get(&receipt.id)
            .context("receipt for unknown test")?;
        ensure!(
            receipt.subject == self.subject,
            "test receipt subject mismatch"
        );
        receipt.validate(case)
    }

    /// Publish a baseline only after every admitted test has succeeded once.
    ///
    /// # Errors
    /// Missing, duplicate, malformed and cross-subject receipts prevent
    /// baseline publication, even if all supplied shards individually passed.
    pub fn merge(&self, shards: impl IntoIterator<Item = TestShard>) -> Result<TestBaseline> {
        let mut receipts = BTreeMap::new();
        for shard in shards {
            ensure!(shard.subject == self.subject, "test shard subject mismatch");
            ensure!(!shard.receipts.is_empty(), "empty test shard");
            for (id, receipt) in shard.receipts {
                ensure!(id == receipt.id, "test receipt map key mismatch");
                self.insert_receipt(&mut receipts, receipt)?;
            }
        }
        ensure!(
            receipts.len() == self.cases.len(),
            "incomplete test inventory: {} of {} receipts",
            receipts.len(),
            self.cases.len()
        );
        Ok(TestBaseline {
            scope: self.scope,
            subject: self.subject,
            source: self.source,
            receipts,
        })
    }
}

/// A verified subset of a single admitted inventory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestShard {
    subject: ContentId,
    receipts: BTreeMap<TestId, TestReceipt>,
}

/// A complete successful baseline. Persist only after the authoritative
/// inventory has been verified; never admit untrusted PR artifacts as a
/// trusted baseline for unrelated revisions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestBaseline {
    scope: ContentId,
    subject: ContentId,
    source: TreeId,
    receipts: BTreeMap<TestId, TestReceipt>,
}

impl TestBaseline {
    /// Verify that aggregate profile inputs belong to every successful test
    /// receipt of this exact attempt, exactly once.
    ///
    /// # Errors
    /// A different attempt, missing test or mismatched result is rejected.
    pub fn validate_profiles(
        &self,
        subject: ContentId,
        profiles: &BTreeMap<TestId, ResultId>,
    ) -> Result<()> {
        ensure!(subject == self.subject, "profile attempt mismatch");
        ensure!(
            profiles.len() == self.receipts.len(),
            "incomplete aggregate profile inventory"
        );
        for (id, receipt) in &self.receipts {
            ensure!(
                profiles.get(id) == Some(&receipt.manifest.id()?),
                "aggregate profile result mismatch"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestRunReason {
    FullRequested,
    NonHermetic,
    MissingBaseline,
    ScopeChanged,
    NewTest,
    ActionChanged,
    InvalidReceipt,
    /// A trusted baseline result could not be acquired and delivered exactly.
    ResultUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestDecision {
    Run(TestRunReason),
    /// The caller still acquires and verifies this exact result through
    /// native CAS; absent or evicted payloads require actual execution.
    Reuse(ResultId),
}

impl TestDecision {
    /// A mandatory test execution must not be satisfied by a cache hit.
    #[must_use = "mandatory executions require refresh"]
    pub const fn action_mode(self) -> ActionMode {
        match self {
            Self::Run(_) => ActionMode::Refresh,
            Self::Reuse(_) => ActionMode::Reuse,
        }
    }
}

#[cfg(test)]
mod tests;
