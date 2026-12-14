//! Portable declarations for late-bound native dependency discovery.
use super::{
    BTreeMap, BTreeSet, BlobRef, ContentId, Deserialize, EarlyArtifactReceipt, ExecutionRoot,
    Result, ResultManifest, Serialize, TreeId, TreeManifest, ensure,
};
use crate::{
    Artifact, BuildPath, CommandSpec, OutputKind, OutputSpec, TreeEntry, TreePath,
    runtime_receipt::{ObservedPath, RuntimeReceipt},
    spec::{validate_arguments, validate_environment_entry},
};
use anyhow::Context;

/// Worker execution uses the relay arguments; the ordinary command is the
/// equivalent direct-link invocation used for the fully resolved action key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkContinuation {
    pub control: BuildPath,
    pub relay_arguments: Vec<Vec<u8>>,
    pub max_requests: u32,
}

impl LinkContinuation {
    pub(crate) fn validate(&self) -> Result<()> {
        self.control.validate()?;
        ensure!(
            self.control.as_bytes() != b"/",
            "invalid linker control path"
        );
        ensure!(self.max_requests > 0, "zero linker request limit");
        ensure!(
            !self.relay_arguments.is_empty(),
            "empty linker relay arguments"
        );
        validate_arguments(self.relay_arguments.iter().map(Vec::as_slice))?;
        Ok(())
    }
}

/// Byte-preserving observation of the compiler's actual linker invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRequest {
    pub arguments: Vec<Vec<u8>>,
    pub cwd: BuildPath,
    pub environment: BTreeMap<Vec<u8>, Vec<u8>>,
    pub responses: BTreeMap<usize, Vec<u8>>,
    pub snapshots: BTreeMap<LinkProbe, LinkProbeOutcome>,
    pub existing_paths: BTreeMap<Vec<u8>, BuildPath>,
}

/// A query selected by origin-side driver/linker planning. Ordinary
/// generated operands require identity, not a transfer of their contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LinkProbeKind {
    Contents,
    RegularFile,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LinkProbe {
    pub path: ObservedPath,
    pub kind: LinkProbeKind,
}

impl LinkProbe {
    fn validate(&self) -> Result<()> {
        self.path.validate()
    }

    fn validate_snapshot(&self, snapshot: &LinkProbeOutcome) -> Result<()> {
        self.validate()?;
        if let LinkProbeOutcome::Present(snapshot) = snapshot {
            snapshot.resolved.validate()?;
            ensure!(
                snapshot.bytes.is_some() == (self.kind == LinkProbeKind::Contents),
                "linker probe returned unexpected contents"
            );
        }
        Ok(())
    }

    fn validate_consistency(
        &self,
        snapshot: &LinkProbeOutcome,
        prior: &BTreeMap<Self, LinkProbeOutcome>,
    ) -> Result<()> {
        let other = Self {
            path: self.path.clone(),
            kind: match self.kind {
                LinkProbeKind::Contents => LinkProbeKind::RegularFile,
                LinkProbeKind::RegularFile => LinkProbeKind::Contents,
            },
        };
        if let Some(previous) = prior.get(&other) {
            ensure!(
                snapshot.identity() == previous.identity(),
                "linker operand changed between probe kinds"
            );
        }
        Ok(())
    }
}

/// Actual resolved pathname and optional bytes of a file in the paused
/// compiler namespace. An absent snapshot is not a caller absence witness:
/// the origin may still admit a previously unshipped input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkResponseSnapshot {
    pub resolved: BuildPath,
    /// The current regular file differs from an admitted object at this
    /// writable coordinate. Its live contents are worker-generated even
    /// though the original caller object may still be a dependency.
    pub modified_input: bool,
    pub bytes: Option<Vec<u8>>,
}

/// A missing worker file is not necessarily a missing caller file.
///
/// Shadowed names were admitted but are no longer regular files, or
/// currently resolve to a non-regular object. They must not be reimported
/// as speculative caller operands during this live invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkProbeOutcome {
    Missing,
    Shadowed,
    Present(LinkResponseSnapshot),
}

impl LinkProbeOutcome {
    const fn identity(&self) -> (bool, Option<(&BuildPath, bool)>) {
        match self {
            Self::Missing => (false, None),
            Self::Shadowed => (true, None),
            Self::Present(file) => (false, Some((&file.resolved, file.modified_input))),
        }
    }

    /// The actual regular operand, if present.
    #[must_use = "the returned snapshot identifies the actual regular operand"]
    pub const fn present(&self) -> Option<&LinkResponseSnapshot> {
        match self {
            Self::Present(file) => Some(file),
            Self::Missing | Self::Shadowed => None,
        }
    }
}

/// One answer batch to the exact origin-selected linker probes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkResponse {
    pub invocation: ContentId,
    pub snapshots: BTreeMap<LinkProbe, LinkProbeOutcome>,
}

impl LinkResponse {
    fn validate(&self) -> Result<()> {
        ensure!(!self.snapshots.is_empty(), "empty linker response batch");
        for (probe, snapshot) in &self.snapshots {
            probe.validate_snapshot(snapshot)?;
            probe.validate_consistency(snapshot, &self.snapshots)?;
        }
        Ok(())
    }

    /// Check that the response answers exactly the current challenge.
    #[must_use = "continuation responses must answer the exact pending probe set"]
    pub fn answers(&self, probes: &BTreeSet<LinkProbe>) -> bool {
        probes.iter().eq(self.snapshots.keys())
    }
}

fn invocation_id(cwd: &BuildPath, arguments: &[Vec<u8>]) -> Result<ContentId> {
    Ok(ContentId(crate::identity::typed_digest(
        b"native-link-invocation-v1\0",
        &(cwd, arguments),
    )?))
}

impl LinkRequest {
    /// Identify the invocation independently of the response-file rounds.
    ///
    /// # Errors
    /// The invocation cannot be serialized.
    pub fn invocation_id(&self) -> Result<ContentId> {
        invocation_id(&self.cwd, &self.arguments)
    }

    /// Retain a complete probe batch without replacing earlier observations.
    ///
    /// # Errors
    /// An answer belongs to another invocation, repeats a probe, or conflicts
    /// with a previously observed resolution.
    pub fn append_response(&mut self, response: LinkResponse) -> Result<()> {
        response.validate()?;
        ensure!(
            response.invocation == self.invocation_id()?,
            "response belongs to another linker invocation"
        );
        ensure!(
            response
                .snapshots
                .keys()
                .all(|probe| !self.snapshots.contains_key(probe)),
            "repeated linker response snapshot"
        );
        for (probe, snapshot) in &response.snapshots {
            probe.validate_consistency(snapshot, &self.snapshots)?;
        }
        self.snapshots.extend(response.snapshots);
        Ok(())
    }

    /// Validate metadata received from an authenticated worker.
    /// # Errors
    /// Malformed path, argument, environment or response-file index.
    pub fn validate(&self) -> Result<()> {
        self.cwd.validate()?;
        validate_arguments(self.arguments.iter().map(Vec::as_slice))?;
        for (name, value) in &self.environment {
            validate_environment_entry(name, value)?;
        }
        ensure!(
            self.responses.keys().all(|&index| self
                .arguments
                .get(index)
                .is_some_and(|arg| arg.starts_with(b"@"))),
            "invalid linker response-file index"
        );
        for (probe, snapshot) in &self.snapshots {
            probe.validate_snapshot(snapshot)?;
            probe.validate_consistency(snapshot, &self.snapshots)?;
        }
        for (path, resolved) in &self.existing_paths {
            ensure!(
                !path.is_empty() && !path.contains(&0),
                "invalid observed linker path"
            );
            resolved.validate()?;
        }
        Ok(())
    }
}

/// Runtime dependency discovery is a distinct cache contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeDependencies {
    #[default]
    Static,
    Observe {
        max_attempts: u32,
    },
    /// A replayed or origin-approved receipt, never an executable policy.
    Verified {
        evidence: ContentId,
    },
}

impl RuntimeDependencies {
    pub(crate) fn validate(self) -> Result<()> {
        if let Self::Observe { max_attempts } = self {
            ensure!(max_attempts > 0, "zero runtime observation attempts");
        }
        Ok(())
    }

    pub(crate) fn validate_contract(
        self,
        semantic_identity: bool,
        link_continuation: bool,
        root: &ExecutionRoot,
    ) -> Result<()> {
        self.validate()?;
        ensure!(
            self != Self::Static
                || !root
                    .recipe
                    .layers
                    .iter()
                    .any(|layer| layer.kind.is_runtime()),
            "static action contains runtime-discovered layers"
        );
        if self != Self::Static {
            ensure!(
                !(semantic_identity && link_continuation),
                "runtime discovery requires exact live-link identity"
            );
            ensure!(
                !matches!(self, Self::Verified { .. }) || !link_continuation,
                "verified runtime lookup cannot contain an executable relay"
            );
        }
        Ok(())
    }

    pub(crate) const fn requires_discovery(self, late_link: bool) -> bool {
        late_link || self.observes()
    }

    pub(crate) fn resolved(self, late_link: bool, evidence: Option<ContentId>) -> Result<Self> {
        ensure!(
            self.requires_discovery(late_link),
            "not a dependency discovery action"
        );
        ensure!(
            self.observes() == evidence.is_some(),
            "missing or unexpected runtime approval"
        );
        Ok(evidence.map_or(Self::Static, |evidence| Self::Verified { evidence }))
    }

    #[must_use = "observed actions require the discovery lifecycle"]
    pub const fn observes(self) -> bool {
        matches!(self, Self::Observe { .. })
    }
}

/// Separate request limits for each execution attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DependencyLimits {
    pub links_per_attempt: u32,
    pub runtime_attempts: u32,
    pub early_per_attempt: u32,
    pub incremental_preflight: bool,
}

impl DependencyLimits {
    /// Derive the request budget from the immutable execution declaration.
    ///
    /// # Errors
    /// Invalid or overflowing request limits.
    pub fn new(
        link: Option<&LinkContinuation>,
        runtime: RuntimeDependencies,
        incremental: bool,
        early_outputs: usize,
    ) -> Result<Self> {
        runtime.validate()?;
        let limits = Self {
            incremental_preflight: incremental && runtime.observes(),
            early_per_attempt: if runtime.observes() {
                u32::try_from(early_outputs)?
            } else {
                0
            },
            links_per_attempt: link.map_or(0, |link| link.max_requests),
            runtime_attempts: match runtime {
                RuntimeDependencies::Observe { max_attempts } => max_attempts,
                _ => 0,
            },
        };
        limits.max_initial_requests()?;
        Ok(limits)
    }

    /// Maximum number of invocations and attempt-ending requests.
    /// Response-file rounds consume the independent aggregate metadata budget.
    ///
    /// # Errors
    /// Overflow in the declared limits.
    fn max_initial_requests(self) -> Result<u32> {
        if self.runtime_attempts == 0 {
            Ok(self.links_per_attempt)
        } else {
            self.links_per_attempt
                .checked_add(self.early_per_attempt)
                .and_then(|per_attempt| per_attempt.checked_add(1))
                .and_then(|per_attempt| per_attempt.checked_mul(self.runtime_attempts))
                .and_then(|requests| requests.checked_add(1))
                .ok_or_else(|| anyhow::anyhow!("dependency request budget overflow"))
        }
    }
}

/// Incremental validation of the accepted request prefix. Retaining all
/// request bytes is necessary for publication, but rescanning them on every
/// operand would make linker continuations quadratic in the closure size.
#[cfg(all(unix, feature = "store"))]
#[derive(Clone, Copy, Default)]
pub struct DependencySequence {
    attempts: u32,
    links: u32,
    early: u32,
    seed_guard: Option<ContentId>,
    pub(crate) active_link: Option<ContentId>,
}

#[cfg(all(unix, feature = "store"))]
impl DependencySequence {
    pub(crate) fn advance(
        mut self,
        limits: DependencyLimits,
        index: usize,
        request: &DependencyRequest,
    ) -> Result<Self> {
        ensure!(
            limits.runtime_attempts == 0 || self.attempts < limits.runtime_attempts,
            "runtime observation attempt limit exceeded"
        );
        match request {
            DependencyRequest::Preflight(proof) => {
                ensure!(
                    limits.runtime_attempts != 0
                        && index == 0
                        && (proof.is_none() || limits.incremental_preflight),
                    "runtime preflight must precede all observed requests"
                );
                self.seed_guard = proof.as_ref().map(|proof| proof.guard);
            }
            DependencyRequest::Link(request) => {
                ensure!(
                    request.snapshots.is_empty(),
                    "initial linker invocation contains unrequested snapshots"
                );
                ensure!(
                    self.links < limits.links_per_attempt,
                    "linker request limit exceeded"
                );
                self.active_link = Some(request.invocation_id()?);
                self.links += 1;
            }
            DependencyRequest::LinkResponse(response) => {
                ensure!(
                    self.active_link == Some(response.invocation),
                    "response outside active linker invocation"
                );
            }
            DependencyRequest::EarlyArtifact(prefix) => {
                ensure!(
                    self.early < limits.early_per_attempt
                        && prefix
                            .receipt
                            .incremental_guard
                            .is_none_or(|guard| Some(guard) == self.seed_guard),
                    "unexpected early artifact observation"
                );
                self.early += 1;
            }
            DependencyRequest::Runtime(receipt) => {
                self.active_link = None;
                ensure!(
                    receipt.incremental_guard.is_none()
                        || receipt.incremental_guard == self.seed_guard,
                    "runtime receipt refers to a seed that was not offered"
                );
                ensure!(
                    self.attempts < limits.runtime_attempts,
                    "unexpected runtime receipt"
                );
                self.attempts += 1;
                self.links = 0;
                self.early = 0;
            }
            DependencyRequest::Replay(_) | DependencyRequest::ReplayWorking(_) => {
                anyhow::bail!("origin replay is not a worker request")
            }
        }
        Ok(self)
    }
}

/// Runtime evidence for one exact immutable metadata artifact.
///
/// Approval is independent of final publication authorization and cannot
/// change the executing attempt's namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlyArtifactProof {
    pub artifact: EarlyArtifactReceipt,
    pub receipt: RuntimeReceipt,
}

impl EarlyArtifactProof {
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.artifact.name.is_empty()
                && !self.artifact.name.contains('\0')
                && self.artifact.mode <= 0o777,
            "invalid early artifact declaration"
        );
        self.receipt.validate()
    }
}

/// One observed dependency demand from the assigned worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DependencyRequest {
    /// Establish known bootstrap inputs before starting the compiler and,
    /// when offered, validate the retained session's earlier approved closure.
    Preflight(Option<Box<IncrementalProof>>),
    Link(Box<LinkRequest>),
    LinkResponse(Box<LinkResponse>),
    Runtime(Box<RuntimeReceipt>),
    EarlyArtifact(Box<EarlyArtifactProof>),
    /// Cache lookup only; never accepted from an executing worker.
    Replay(Box<RuntimeReplay>),
    ReplayWorking(Box<WorkingRuntimeReplay>),
}

impl DependencyRequest {
    /// Return the identity of the active linker invocation, if any.
    ///
    /// # Errors
    /// The invocation cannot be serialized.
    pub fn link_invocation(&self) -> Result<Option<ContentId>> {
        match self {
            Self::Link(request) => Ok(Some(request.invocation_id()?)),
            Self::LinkResponse(response) => Ok(Some(response.invocation)),
            _ => Ok(None),
        }
    }

    /// # Errors
    /// Malformed linker request or runtime observation.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Preflight(proof) => proof.as_ref().map_or(Ok(()), |proof| proof.validate()),
            Self::Link(request) => request.validate(),
            Self::LinkResponse(response) => response.validate(),
            Self::Runtime(receipt) => receipt.validate(),
            Self::EarlyArtifact(prefix) => prefix.validate(),
            Self::Replay(_) | Self::ReplayWorking(_) => {
                anyhow::bail!("origin replay is not a worker request")
            }
        }
    }
}

/// Sequence numbers make worker requests and origin responses replayable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyDemand {
    pub sequence: u32,
    pub request: DependencyRequest,
}

/// The origin either resolves a linker invocation, requests a fresh execution
/// with an expanded root, or approves the completed runtime receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DependencyDecision {
    /// Preflight only. The restored caller closure may be used for a cold
    /// attempt too, but this decision never approves any compiler output.
    Preflight {
        reuse: bool,
    },
    Link(Box<CommandSpec>),
    /// Request independent operands selected by the real linker dialect.
    LinkSnapshot(BTreeSet<LinkProbe>),
    /// An independent prefix approval, never final action approval.
    EarlyArtifact {
        approved: bool,
    },
    Retry,
    /// The observed compiler reused an incremental session whose prior
    /// external dependency proof no longer matches this execution.
    RetryCold,
    Verified {
        evidence: ContentId,
        incremental_guard: ContentId,
        /// Only the inputs consumed by the approved attempt are needed for replay.
        seed: Box<RuntimeSeed>,
    },
}

/// The complete additional file contract approved by the origin for the
/// live linker. Physical delivery paths never cross the worker boundary.
pub type LinkOutputs = BTreeMap<String, OutputSpec>;

/// Stable name for an independently captured linker companion.
#[must_use = "the name binds the companion to its exact logical path"]
pub fn link_output_name(path: &BuildPath) -> String {
    format!("link-companion-{}", ContentId::of(path.as_bytes()).to_hex())
}

pub fn validate_link_outputs(outputs: &LinkOutputs) -> Result<()> {
    for (name, output) in outputs {
        output.path.validate()?;
        ensure!(
            name == &link_output_name(&output.path)
                && output.kind == OutputKind::File
                && output.path.as_bytes() != b"/"
                && !output.path.within(b"/dev")
                && !output.path.within(b"/proc"),
            "invalid live linker output contract"
        );
    }
    Ok(())
}

/// Root recipe with the origin's authenticated decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyResolution {
    pub root: ExecutionRoot,
    pub outputs: LinkOutputs,
    pub decision: DependencyDecision,
}

/// Change to the verified input contract, independently of the decision and outputs.
#[derive(Debug, PartialEq, Eq)]
pub enum DependencyInputTransition {
    /// The complete root declaration and active input set are unchanged.
    Unchanged,
    /// The root declaration or the active input set changed.
    Changed {
        /// All active inputs, including the original unmounted inputs.
        active: BTreeSet<TreeId>,
        /// Exactly the trees that require a new staging transition.
        added: BTreeSet<TreeId>,
    },
}

impl DependencyResolution {
    /// Derive the active inputs from the original action and the resolved root.
    #[must_use = "the active input contract must be used"]
    pub fn active_inputs(&self, initial: &BTreeSet<TreeId>) -> BTreeSet<TreeId> {
        initial
            .iter()
            .copied()
            .chain(self.root.recipe.layers.iter().map(|layer| layer.tree))
            .collect()
    }

    /// Classify a validated continuation against its previously staged inputs.
    /// A matching root digest alone does not establish an unchanged recipe.
    #[must_use = "the staging transition must be applied"]
    pub fn input_transition(
        &self,
        previous: &ExecutionRoot,
        initial: &BTreeSet<TreeId>,
        active: &BTreeSet<TreeId>,
    ) -> DependencyInputTransition {
        let next = self.active_inputs(initial);
        if &self.root == previous && &next == active {
            DependencyInputTransition::Unchanged
        } else {
            DependencyInputTransition::Changed {
                added: next.difference(active).copied().collect(),
                active: next,
            }
        }
    }

    fn preserves_immutable_inputs(&self, previous: &ExecutionRoot) -> bool {
        self.root
            .recipe
            .layers
            .iter()
            .filter(|layer| !layer.kind.is_runtime())
            .eq(previous
                .recipe
                .layers
                .iter()
                .filter(|layer| !layer.kind.is_runtime()))
    }

    fn validate_link_extension(
        &self,
        previous: &ExecutionRoot,
        previous_outputs: &LinkOutputs,
        observes: bool,
    ) -> Result<()> {
        if observes {
            // Observed execution restarts whenever its approved root changes.
            // A linker may therefore refine speculative caller inputs before
            // the next attempt, but cannot rewrite any immutable layer.
            ensure!(
                self.preserves_immutable_inputs(previous),
                "observed linker replaces a non-runtime input"
            );
        } else {
            ensure!(
                self.root.recipe.layers.starts_with(&previous.recipe.layers)
                    && self.root.recipe.hardlinks == previous.recipe.hardlinks,
                "live linker cannot replace admitted layers or inode equivalences"
            );
            for layer in &self.root.recipe.layers[previous.recipe.layers.len()..] {
                ensure!(
                    !layer.kind.is_membership()
                        && layer.source.is_none()
                        && layer.destination.is_none(),
                    "late linker input is not a root extension"
                );
            }
        }
        ensure!(
            previous_outputs.iter().all(|(name, old)| {
                self.outputs
                    .get(name)
                    .is_some_and(|new| new.path == old.path && (!old.required || new.required))
            }),
            "live linker cannot remove or weaken an active output"
        );
        Ok(())
    }

    /// Validate a live extension or a whole-attempt runtime refinement.
    ///
    /// # Errors
    /// Changed previous recipe, unsupported placement, mismatched decision,
    /// or an invalid linker command.
    pub fn validate(
        &self,
        demand: &DependencyDemand,
        previous: &ExecutionRoot,
        attempt_root: TreeId,
        previous_outputs: &LinkOutputs,
        attempt_outputs: &LinkOutputs,
        observes: bool,
    ) -> Result<()> {
        self.root.recipe.validate()?;
        validate_link_outputs(&self.outputs)?;
        let same_outputs = &self.outputs == previous_outputs;
        let stable_attempt = &self.outputs == attempt_outputs;
        ensure!(
            self.root.recipe.directories == previous.recipe.directories,
            "dependency root changes directory metadata"
        );
        match (&demand.request, &self.decision) {
            (DependencyRequest::Preflight(proof), DependencyDecision::Preflight { reuse }) => {
                ensure!(
                    demand.sequence == 0
                        && previous.id == attempt_root
                        && self.preserves_immutable_inputs(previous)
                        && (!reuse || proof.is_some())
                        && (*reuse || same_outputs),
                    "invalid runtime preflight resolution"
                );
            }
            (
                DependencyRequest::Link(_) | DependencyRequest::LinkResponse(_),
                DependencyDecision::LinkSnapshot(probes),
            ) => {
                ensure!(!probes.is_empty(), "empty linker probe batch");
                for probe in probes {
                    probe.validate()?;
                }
                ensure!(
                    &self.root == previous && same_outputs,
                    "response snapshot changes execution contract"
                );
            }
            (
                DependencyRequest::Link(_) | DependencyRequest::LinkResponse(_),
                DependencyDecision::Link(command),
            ) => {
                self.validate_link_extension(previous, previous_outputs, observes)?;
                command.validate()?;
                ensure!(
                    command.stdin.is_none()
                        && Some(invocation_id(&command.cwd, &command.arguments)?)
                            == demand.request.link_invocation()?,
                    "resolved linker differs from observed invocation"
                );
            }
            (
                DependencyRequest::EarlyArtifact(_),
                DependencyDecision::EarlyArtifact { approved },
            ) => {
                ensure!(
                    &self.root == previous
                        && same_outputs
                        && (!approved || (previous.id == attempt_root && stable_attempt)),
                    "early approval requires an unchanged attempt namespace"
                );
            }
            (DependencyRequest::Runtime(_), DependencyDecision::Retry) => {
                ensure!(
                    self.preserves_immutable_inputs(previous),
                    "runtime retry replaces a non-runtime input"
                );
                ensure!(
                    self.root.id != attempt_root || !stable_attempt,
                    "runtime retry must change the attempt contract"
                );
            }
            (DependencyRequest::Runtime(receipt), DependencyDecision::RetryCold) => {
                ensure!(
                    receipt.incremental_guard.is_some()
                        && &self.root == previous
                        && self.root.id == attempt_root
                        && same_outputs
                        && stable_attempt,
                    "cold retry requires a restored session and an unchanged attempt root"
                );
            }
            (
                DependencyRequest::Runtime(receipt),
                DependencyDecision::Verified {
                    incremental_guard,
                    seed,
                    ..
                },
            ) => {
                seed.validate()?;
                ensure!(
                    &self.root == previous
                        && self.root.id == attempt_root
                        && same_outputs
                        && stable_attempt,
                    "runtime approval requires one unchanged immutable attempt root"
                );
                validate_approved_guard(receipt, *incremental_guard)?;
            }
            _ => anyhow::bail!("dependency decision does not match the observed request"),
        }
        Ok(())
    }
}

fn validate_approved_guard(receipt: &RuntimeReceipt, incremental_guard: ContentId) -> Result<()> {
    ensure!(
        receipt
            .incremental_guard
            .is_none_or(|guard| guard == incremental_guard),
        "runtime approval cannot change a restored incremental proof"
    );
    Ok(())
}

/// A discovery receipt contains only the observed invocations, never final
/// executable bytes. Re-resolve against the current origin before looking
/// up the complete action identity.
pub const DEPENDENCY_DISCOVERY_OUTPUT: &str = "dependency-discovery";

/// The retained runtime input coordinates from the approved execution.
///
/// Paths, not content digests or caller inode numbers, are replayed against
/// the current origin. Directory topology is retained explicitly.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSeed {
    pub directories: BTreeSet<TreePath>,
    pub content: BTreeSet<TreePath>,
    pub membership: BTreeSet<TreePath>,
    /// Paths of the final attempt actually supplied in a qualified archive
    /// representation. Re-derive their bytes from current caller inputs;
    /// exact entries are not silently upgraded during receipt replay.
    pub archive_projections: BTreeSet<TreePath>,
}

impl RuntimeSeed {
    /// Select the replay coordinates from an already reconciled attempt.
    /// The admitted execution root is not modified: unconsumed speculative
    /// inputs have no bearing on the completed result.
    ///
    /// # Errors
    /// A runtime layer is missing or the selected coordinates conflict.
    pub fn selected<'a>(
        root: &ExecutionRoot,
        mut manifest: impl FnMut(TreeId) -> Result<&'a TreeManifest>,
        content: &BTreeSet<TreePath>,
        topology: &BTreeSet<TreePath>,
    ) -> Result<Self> {
        let mut seed = Self::default();
        for layer in &root.recipe.layers {
            if !layer.kind.is_runtime() {
                continue;
            }
            for (path, entry) in &manifest(layer.tree)?.entries {
                let read = content.contains(path) || layer.kind.is_link_source();
                if !read && !topology.contains(path) {
                    continue;
                }
                if matches!(entry, TreeEntry::Directory(_)) {
                    seed.directories.insert(path.clone());
                } else if matches!(entry, TreeEntry::File { .. })
                    && (layer.kind.is_membership() || !read)
                {
                    seed.membership.insert(path.clone());
                } else {
                    seed.content.insert(path.clone());
                    if layer.kind == crate::TreeLayerKind::RuntimeLinkProjection {
                        seed.archive_projections.insert(path.clone());
                    }
                }
                for parent in path.ancestors() {
                    seed.directories.insert(TreePath::new(parent.to_vec())?);
                }
            }
        }
        seed.membership.retain(|path| !seed.content.contains(path));
        seed.validate()?;
        Ok(seed)
    }

    #[cfg(test)]
    pub(crate) fn from_root<'a>(
        root: &ExecutionRoot,
        mut manifest: impl FnMut(TreeId) -> Result<&'a TreeManifest>,
    ) -> Result<Self> {
        let mut all = BTreeSet::new();
        for layer in &root.recipe.layers {
            if layer.kind.is_runtime() {
                all.extend(manifest(layer.tree)?.entries.keys().cloned());
            }
        }
        Self::selected(root, manifest, &all, &all)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.content.is_disjoint(&self.membership)
                && self.directories.is_disjoint(&self.content)
                && self.directories.is_disjoint(&self.membership)
                && self.archive_projections.is_subset(&self.content),
            "overlapping or unbound runtime seed entries"
        );
        Ok(())
    }
}

/// The producer action and all placement roots identify one opaque working set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkingProducer {
    pub action: crate::ActionKey,
    pub roots: BTreeSet<TreePath>,
}

impl WorkingProducer {
    /// Return the exact immutable layers making up this producer's result.
    /// # Errors
    /// Missing, duplicate or invalid working layer.
    pub fn layers<'a>(&self, root: &'a ExecutionRoot) -> Result<Vec<&'a crate::TreeLayer>> {
        ensure!(!self.roots.is_empty(), "empty working producer");
        self.roots
            .iter()
            .map(|path| {
                path.validate()?;
                let mut matching = root
                    .recipe
                    .layers
                    .iter()
                    .filter(|layer| layer.destination.as_ref() == Some(path));
                let layer = matching.next().context("missing producer layer")?;
                ensure!(
                    matching.next().is_none()
                        && layer.source.is_none()
                        && layer.kind == crate::TreeLayerKind::Immutable,
                    "invalid producer layer"
                );
                Ok(layer)
            })
            .collect()
    }
}

/// A historical coherent tree is a metadata witness for cache lookup, never
/// an alternative set of execution inputs. External observations are replayed
/// against this witness exactly as they were captured.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkingRuntimeReplay {
    pub producer: WorkingProducer,
    pub trees: BTreeMap<TreePath, TreeManifest>,
    pub runtime: RuntimeReplay,
}

impl WorkingRuntimeReplay {
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.trees.is_empty() && self.trees.keys().eq(self.producer.roots.iter()),
            "incomplete working producer witness"
        );
        for (path, tree) in &self.trees {
            path.validate()?;
            tree.validate()?;
        }
        ensure!(
            self.runtime.receipt.incremental_guard.is_none(),
            "working replay must be a complete observation"
        );
        self.runtime.validate()
    }
}

/// Only the approved attempt is used for runtime replay.
///
/// Only the linker invocations in that attempt establish preflight
/// dependencies and coordinate mappings. Earlier attempts are discarded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeReplay {
    pub links: Vec<LinkRequest>,
    pub seed: RuntimeSeed,
    pub receipt: RuntimeReceipt,
}

impl RuntimeReplay {
    fn validate(&self) -> Result<()> {
        self.seed.validate()?;
        self.receipt.validate()?;
        for link in &self.links {
            link.validate()?;
        }
        Ok(())
    }
}

/// Origin-approved dependency proof retained with a compiler session.
///
/// The receipt is re-resolved against the new caller, never trusted merely
/// because it accompanied a local or replicated CAS tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncrementalProof {
    pub guard: ContentId,
    pub replay: RuntimeReplay,
}

impl IncrementalProof {
    /// # Errors
    /// Invalid retained observation or inconsistent seed proof.
    pub fn validate(&self) -> Result<()> {
        self.replay.validate()?;
        ensure!(
            self.replay.receipt.incremental_guard.is_none(),
            "retained incremental proof must describe a complete cold observation"
        );
        ensure!(
            self.replay
                .receipt
                .private_mounts
                .keys()
                .any(|path| path.as_bytes() == crate::RUST_INCREMENTAL_DIRECTORY.as_bytes()),
            "retained incremental proof lacks its compiler session mount"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DependencyDiscovery {
    Link(Vec<LinkRequest>),
    Runtime(Box<RuntimeReplay>),
    WorkingRuntime(Box<WorkingRuntimeReplay>),
}

impl DependencyDiscovery {
    /// Distinct verified receipts under one provisional action must own
    /// independent, normally evictable CAS roots on both workers and the
    /// scheduler. Re-observing identical receipt bytes is idempotent.
    #[must_use = "the receipt fingerprint identifies the independent CAS alias"]
    pub fn fingerprint(
        provisional: crate::ActionKey,
        result: crate::ResultId,
    ) -> crate::ActionFingerprint {
        crate::ActionFingerprint {
            schema: "native-dependency-discovery-receipt-v1".into(),
            components: BTreeMap::from([
                ("action".into(), ContentId(provisional.0)),
                ("receipt".into(), ContentId(result.0)),
            ]),
        }
    }

    /// Build the same discovery artifact at worker and scheduler from the
    /// authenticated final root and actual requests.
    /// # Errors
    /// Missing manifest, invalid request or absent final observation.
    pub fn from_execution<'a>(
        requests: impl IntoIterator<Item = DependencyRequest>,
        root: &ExecutionRoot,
        working: Option<&WorkingProducer>,
        seed: Option<RuntimeSeed>,
        mut manifest: impl FnMut(TreeId) -> Result<&'a TreeManifest>,
    ) -> Result<Self> {
        let mut links = Vec::new();
        let mut receipt = None;
        let mut incremental = None;
        let mut preflight = false;
        for request in requests {
            match request {
                DependencyRequest::Preflight(proof) => {
                    ensure!(!preflight, "multiple runtime preflights");
                    preflight = true;
                    incremental = proof;
                }
                DependencyRequest::Link(link) => {
                    if receipt.take().is_some() {
                        links.clear();
                    }
                    links.push(*link);
                }
                DependencyRequest::LinkResponse(response) => {
                    ensure!(
                        receipt.is_none(),
                        "response after completed runtime observation"
                    );
                    links
                        .last_mut()
                        .context("response without linker invocation")?
                        .append_response(*response)?;
                }
                DependencyRequest::EarlyArtifact(_) => {}
                DependencyRequest::Runtime(observation) => {
                    if receipt.replace(observation).is_some() {
                        links.clear();
                    }
                }
                DependencyRequest::Replay(_) | DependencyRequest::ReplayWorking(_) => {
                    anyhow::bail!("origin replay is not an execution receipt")
                }
            }
        }
        let discovery = if let Some(receipt) = receipt {
            if let Some(guard) = receipt.incremental_guard {
                let proof = incremental.context("warm observation has no preflight proof")?;
                ensure!(
                    proof.guard == guard,
                    "warm observation changed its approved proof"
                );
                proof.validate()?;
                // The origin revalidated this cold replay against the current
                // source and required its full result evidence to equal the
                // union of cold and warm observations. The retained guard
                // binds the external dependency obligations, not necessarily
                // the source bytes. Replaying the same receipt rehashes the
                // current bytes; no old result key or receipt chain survives.
                return Ok(Self::Runtime(Box::new(proof.replay)));
            }
            let runtime = RuntimeReplay {
                links,
                seed: seed.context("missing approved runtime replay seed")?,
                receipt: *receipt,
            };
            if let Some(producer) = working {
                let trees = producer
                    .layers(root)?
                    .into_iter()
                    .map(|layer| {
                        let tree = manifest(layer.tree)?;
                        ensure!(
                            tree.id()? == layer.tree,
                            "working witness identity mismatch"
                        );
                        Ok((
                            layer
                                .destination
                                .clone()
                                .context("missing working destination")?,
                            tree.clone(),
                        ))
                    })
                    .collect::<Result<_>>()?;
                Self::WorkingRuntime(Box::new(WorkingRuntimeReplay {
                    producer: producer.clone(),
                    trees,
                    runtime,
                }))
            } else {
                Self::Runtime(Box::new(runtime))
            }
        } else {
            Self::Link(links)
        };
        discovery.validate()?;
        Ok(discovery)
    }

    fn validate(&self) -> Result<()> {
        let links = match self {
            Self::Link(links) => {
                ensure!(!links.is_empty(), "empty linker discovery");
                links
            }
            Self::Runtime(replay) => return replay.validate(),
            Self::WorkingRuntime(replay) => return replay.validate(),
        };
        for link in links {
            link.validate()?;
        }
        Ok(())
    }

    /// # Errors
    /// Invalid or empty discovery.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(sccache_binary_codec::encoding().encode(self)?)
    }

    /// # Errors
    /// Malformed, empty or oversized discovery.
    pub fn decode(bytes: &[u8], runtime: RuntimeDependencies, has_link: bool) -> Result<Self> {
        let discovery: Self = sccache_binary_codec::decode(bytes, u64::try_from(bytes.len())?)?;
        discovery.validate()?;
        // Historical receipts describe completed work, not a new execution.
        // The metadata byte limit bounds decoding; the request/attempt budget
        // is enforced only on actual worker continuation requests.
        match &discovery {
            Self::Link(_) => ensure!(
                runtime == RuntimeDependencies::Static && has_link,
                "unexpected linker discovery"
            ),
            Self::Runtime(replay) => ensure!(
                runtime.observes() && (has_link || replay.links.is_empty()),
                "unexpected runtime discovery"
            ),
            Self::WorkingRuntime(replay) => ensure!(
                runtime.observes() && (has_link || replay.runtime.links.is_empty()),
                "unexpected working runtime discovery"
            ),
        }
        Ok(discovery)
    }

    /// # Errors
    /// Invalid or unencodable discovery metadata.
    pub fn manifest(&self) -> Result<ResultManifest> {
        Self::manifest_bytes(&self.encode()?)
    }

    /// Identity of already encoded, validated replay metadata.
    /// # Errors
    /// Metadata length is not representable.
    pub(crate) fn manifest_bytes(bytes: &[u8]) -> Result<ResultManifest> {
        Ok(ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                DEPENDENCY_DISCOVERY_OUTPUT.into(),
                Artifact::File {
                    blob: BlobRef {
                        id: ContentId::of(bytes),
                        size: u64::try_from(bytes.len())?,
                    },
                    mode: None,
                },
            )]),
            stdout: None,
            stderr: None,
        })
    }

    /// # Errors
    /// A receipt other than the one independent discovery artifact.
    pub fn reference(manifest: &ResultManifest) -> Result<BlobRef> {
        ensure!(
            manifest.stdout.is_none() && manifest.stderr.is_none() && manifest.outputs.len() == 1,
            "invalid linker discovery receipt"
        );
        let Some(Artifact::File { blob, mode: None }) =
            manifest.outputs.get(DEPENDENCY_DISCOVERY_OUTPUT)
        else {
            anyhow::bail!("missing linker discovery artifact");
        };
        ensure!(blob.size > 0, "empty dependency discovery artifact");
        Ok(*blob)
    }
}

/// Authenticated origin response with manifests for the new inputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencySupply {
    pub sequence: u32,
    pub resolution: DependencyResolution,
    pub manifests: BTreeMap<TreeId, TreeManifest>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linker_probe_kinds_agree_on_presence_and_resolution() -> Result<()> {
        let mut request = LinkRequest {
            arguments: vec![b"@generated.rsp".to_vec()],
            cwd: BuildPath::new(b"/work".to_vec())?,
            environment: BTreeMap::new(),
            responses: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            existing_paths: BTreeMap::new(),
        };
        let path = ObservedPath::new(b"/work/generated.rsp".to_vec())?;
        let regular = LinkProbe {
            path: path.clone(),
            kind: LinkProbeKind::RegularFile,
        };
        let contents = LinkProbe {
            path,
            kind: LinkProbeKind::Contents,
        };
        let resolved = BuildPath::new(b"/tmp/generated.rsp".to_vec())?;
        let invocation = request.invocation_id()?;
        request.append_response(LinkResponse {
            invocation,
            snapshots: BTreeMap::from([(
                regular.clone(),
                LinkProbeOutcome::Present(LinkResponseSnapshot {
                    resolved: resolved.clone(),
                    modified_input: false,
                    bytes: None,
                }),
            )]),
        })?;
        let wrong = LinkProbeOutcome::Present(LinkResponseSnapshot {
            resolved: BuildPath::new(b"/tmp/replaced.rsp".to_vec())?,
            modified_input: false,
            bytes: Some(b"new.o".to_vec()),
        });
        let correct = LinkProbeOutcome::Present(LinkResponseSnapshot {
            resolved,
            modified_input: false,
            bytes: Some(b"generated.o".to_vec()),
        });
        let mut wrong_provenance = correct.clone();
        if let LinkProbeOutcome::Present(file) = &mut wrong_provenance {
            file.modified_input = true;
        }
        for conflicting in [
            LinkProbeOutcome::Missing,
            LinkProbeOutcome::Shadowed,
            wrong,
            wrong_provenance,
        ] {
            let previous = request.clone();
            assert!(
                request
                    .append_response(LinkResponse {
                        invocation,
                        snapshots: BTreeMap::from([(contents.clone(), conflicting)]),
                    })
                    .is_err()
            );
            assert_eq!(
                request, previous,
                "rejected snapshot changed the active request"
            );
        }
        request.append_response(LinkResponse {
            invocation,
            snapshots: BTreeMap::from([(contents.clone(), correct.clone())]),
        })?;
        request.validate()?;

        let contradictory = LinkResponse {
            invocation,
            snapshots: BTreeMap::from([
                (regular.clone(), LinkProbeOutcome::Missing),
                (contents, correct),
            ]),
        };
        assert!(contradictory.validate().is_err());
        request
            .snapshots
            .insert(regular, LinkProbeOutcome::Shadowed);
        assert!(request.validate().is_err());
        Ok(())
    }
}
