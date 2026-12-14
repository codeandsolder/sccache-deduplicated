//! Native cache wire messages, shared by clients and workers.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    ActionFingerprint, BlobRef, ContentId, ExecutionRoot, OutputKind, ResultManifest,
    RetainedPackage, TreeId, TreeManifest, identity::typed_digest,
};

mod dependency;
#[cfg(all(unix, feature = "store"))]
pub(crate) use dependency::DependencySequence;
pub(crate) use dependency::validate_link_outputs;
pub use dependency::{
    DEPENDENCY_DISCOVERY_OUTPUT, DependencyDecision, DependencyDemand, DependencyDiscovery,
    DependencyInputTransition, DependencyLimits, DependencyRequest, DependencyResolution,
    DependencySupply, EarlyArtifactProof, LinkContinuation, LinkOutputs, LinkProbe, LinkProbeKind,
    LinkProbeOutcome, LinkRequest, LinkResponse, LinkResponseSnapshot, RuntimeDependencies,
    RuntimeReplay, RuntimeSeed, WorkingProducer, WorkingRuntimeReplay, link_output_name,
};

/// Correlation only; never included in an action fingerprint or execution spec.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceContext {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
}

impl TraceContext {
    #[must_use = "the context identifies the client request, not the action"]
    pub fn request(id: &str) -> Self {
        let digest = blake3::hash(id.as_bytes());
        let mut trace_id = [0; 16];
        let mut span_id = [0; 8];
        trace_id.copy_from_slice(&digest.as_bytes()[..16]);
        span_id.copy_from_slice(&digest.as_bytes()[16..24]);
        Self { trace_id, span_id }
    }

    #[must_use = "the hexadecimal identifier selects a trace in the dashboard"]
    pub fn hex_id(self) -> String {
        use std::fmt::Write as _;
        self.trace_id
            .iter()
            .fold(String::with_capacity(32), |mut output, byte| {
                let _ = write!(output, "{byte:02x}");
                output
            })
    }

    #[must_use = "the IDs must be nonzero before accepting remote context"]
    pub fn valid(self) -> bool {
        self.trace_id != [0; 16] && self.span_id != [0; 8]
    }
}

/// Maximum request records in a single bounded live report.
pub const MAX_LIVE_TRACE_ROWS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveTraceRequest {
    pub trace: TraceContext,
    pub compiler: String,
    pub output: String,
    pub phase: String,
    pub elapsed_ms: u64,
    pub phase_age_ms: u64,
    pub worker: String,
    pub job: Option<u64>,
    pub producer: Option<TraceContext>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveTraceBatch {
    pub generation: u64,
    pub instance: String,
    pub active: u64,
    pub requests: Vec<LiveTraceRequest>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveTraceRow {
    pub peer: crate::PeerId,
    pub instance: String,
    pub observation_age_ms: u64,
    pub request: LiveTraceRequest,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveTraceSnapshot {
    pub active: u64,
    pub rows: Vec<LiveTraceRow>,
}

/// A short-lived, unguessable capability. Never log its bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Ticket(#[serde(with = "serde_bytes")] pub [u8; 32]);

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ticket([redacted])")
    }
}

/// Server-confirmed idle lifetime after a successful renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRenewal {
    pub valid_for: std::time::Duration,
}

/// Keep the four independent lease owners on one authenticated control path.
pub const MESH_RENEW_LEASE: u16 = 13;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum LeaseRenewalRequest {
    Action {
        ticket: Ticket,
        job: Option<u64>,
    },
    Retention {
        group: Ticket,
    },
    Tree {
        ticket: Ticket,
    },
    Input {
        ticket: Ticket,
        demand: InputDemand,
        remote: Ticket,
    },
}

/// Reservation creation and retirement are reliable logical lifecycle
/// operations. A lost physical response never creates a second ticket.
pub const MESH_RESERVATION_CONTROL: u16 = 19;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum ReservationControl {
    OpenAdmission,
    CancelAdmission(Ticket),
    OpenRetention,
    CloseRetention(Ticket),
    OpenTreeDelivery {
        action: Ticket,
        job: u64,
        target: TreeDeliveryTarget,
    },
    OpenTreeOffer,
    CancelTreeOffer(Ticket),
}

/// A reservation authorizes one declared input or one optional seed selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreeDeliveryTarget {
    Required(TreeId),
    Incremental,
}

/// Small action mutations use the authenticated caller's identity and an
/// optional assigned job. The transport retains the exact completion.
pub const MESH_ACTION_LIFECYCLE: u16 = 20;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct ActionLifecycleRequest {
    pub job: Option<u64>,
    pub operation: ActionLifecycle,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum ActionLifecycle {
    Fail(Ticket),
    Close {
        ticket: Ticket,
        delivery: Option<ClientDeliveryObservation>,
    },
    CloseTreeDelivery(Ticket),
    InputsStaged(Ticket),
    InputReceived {
        ticket: Ticket,
        blob: BlobRef,
    },
    InputUnavailable {
        ticket: Ticket,
        demand: InputDemand,
    },
}

/// Small worker-owned lease operations never carry an acquisition manifest.
pub const MESH_WORKER_OWNER_LEASE: u16 = 14;
pub const MESH_WORKER_TREE_LEASE: u16 = 15;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum WorkerLeaseControl {
    Renew(Ticket),
    Release(Ticket),
}

/// Only definitive ownership rejection proves loss. Busy or unavailable
/// services, including interrupted downstream renewals, are retryable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseRenewalFailure {
    Expired,
    Unauthorized,
    Busy,
    Unavailable,
}

impl std::fmt::Display for LeaseRenewalFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Expired => "scheduler no longer owns this lease (expired or restarted); restart the affected build",
            Self::Unauthorized => "scheduler rejected lease ownership",
            Self::Busy => "lease renewal service busy",
            Self::Unavailable => "lease renewal service unavailable",
        })
    }
}

impl std::error::Error for LeaseRenewalFailure {}

/// A manifest and its independently typed exact identity. Result and tree
/// closures share the same underlying blob pins, but never alias identities.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwnerObject {
    Result {
        id: crate::ResultId,
        manifest: Arc<ResultManifest>,
    },
    Tree {
        id: TreeId,
        manifest: Arc<TreeManifest>,
    },
    Package(Arc<RetainedPackage>),
}

#[cfg(all(unix, feature = "store"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum OwnerObjectId {
    Result(crate::ResultId),
    Tree(TreeId),
    Package(crate::PackageIdentity),
}

impl OwnerObject {
    #[cfg(all(unix, feature = "store"))]
    pub(crate) fn verified(&self) -> Result<(OwnerObjectId, BTreeMap<ContentId, u64>)> {
        use crate::OwnerManifest as _;
        match self {
            Self::Result { id, manifest } => {
                let (actual, blobs, _) = manifest.verified_identity()?;
                ensure!(actual == *id, "owner lease result identity mismatch");
                Ok((OwnerObjectId::Result(actual), blobs))
            }
            Self::Tree { id, manifest } => {
                let (actual, blobs, _) = manifest.verified_identity()?;
                ensure!(actual == *id, "owner lease tree identity mismatch");
                Ok((OwnerObjectId::Tree(actual), blobs))
            }
            Self::Package(package) => {
                let (identity, blobs, _) = package.verified_identity()?;
                Ok((OwnerObjectId::Package(identity), blobs))
            }
        }
    }
}

/// Result of deriving the link-facing archive for an exact retained original.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwnerProjection {
    /// A derived identity is now retained by the group.
    Projected(BlobRef),
    /// The original is unchanged or does not admit a metadata-only projection.
    Unchanged,
    /// The original bytes could not be opened.
    Unavailable,
    /// The requested owner group is no longer live.
    Expired,
    /// Keeping this recipe would exceed the active owner metadata budget.
    Capacity,
}

/// A scheduler-authorized retention group on one worker. A group can pin
/// multiple exact result and tree closures; renewal is independent of object count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwnerLeaseRequest {
    Acquire {
        /// Scheduler-generated capability. The first acquisition creates
        /// the group and pins the exact closure in one round trip.
        group: Ticket,
        create: bool,
        object: OwnerObject,
    },
    Renew {
        group: Ticket,
    },
    Release {
        group: Ticket,
    },
    /// Derive only from original content already retained by this group.
    ProjectArchives {
        group: Ticket,
        originals: Vec<BlobRef>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwnerLeaseReply {
    Acquired(LeaseRenewal),
    Renewed(LeaseRenewal),
    /// An exact closure is not fully resident on this worker.
    Unavailable,
    Expired,
    Capacity,
    Released,
    /// One outcome per original in request order.
    Projections(Vec<OwnerProjection>),
}

/// Identity of the authenticated party permitted to publish a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Publisher {
    Client,
    Worker { peer: crate::PeerId, job: u64 },
}

/// A client request for a complete native execution declaration.
///
/// A compiler front end may additionally supply a semantic result fingerprint;
/// the exact declaration is still compared when assigning and verifying work.
/// The output contract is a mandatory component of either result identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    pub(crate) late_link: Option<LinkContinuation>,
    pub(crate) runtime_dependencies: RuntimeDependencies,
    pub incremental: Option<crate::IncrementalIdentity>,
    pub working_producer: Option<WorkingProducer>,
    pub early_outputs: BTreeSet<String>,
    pub(crate) result_fingerprint: Option<ActionFingerprint>,
    pub(crate) fingerprint: ActionFingerprint,
    pub(crate) root: ExecutionRoot,
    pub input_trees: BTreeSet<TreeId>,
    pub required_outputs: BTreeMap<String, OutputKind>,
    pub optional_outputs: BTreeMap<String, OutputKind>,
}

impl ActionRequest {
    /// Apply the authenticated additional linker output contract to the
    /// scheduler's compact declaration, using the same output components
    /// as the worker's full execution specification.
    #[cfg(any(test, all(unix, feature = "store")))]
    pub(crate) fn replace_link_outputs(
        &mut self,
        previous: &LinkOutputs,
        next: &LinkOutputs,
    ) -> Result<()> {
        if previous == next {
            return Ok(());
        }
        ensure!(
            self.late_link.is_some() && self.result_fingerprint.is_none(),
            "dynamic linker outputs require exact linker execution"
        );
        dependency::validate_link_outputs(next)?;
        for (name, output) in previous {
            let declarations = if output.required {
                &mut self.required_outputs
            } else {
                &mut self.optional_outputs
            };
            ensure!(
                declarations.remove(name) == Some(output.kind),
                "missing previous linker output"
            );
            ensure!(
                self.fingerprint
                    .components
                    .remove(&format!("output/path/{name}"))
                    == Some(ContentId::of(output.path.as_bytes())),
                "missing previous linker output identity"
            );
        }
        for (name, output) in next {
            let component = ContentId::of(output.path.as_bytes());
            ensure!(
                !self.required_outputs.contains_key(name)
                    && !self.optional_outputs.contains_key(name)
                    && !self.fingerprint.components.iter().any(|(key, value)| {
                        key.starts_with("output/path/") && *value == component
                    }),
                "linker output overlaps an existing declaration"
            );
            let declarations = if output.required {
                &mut self.required_outputs
            } else {
                &mut self.optional_outputs
            };
            declarations.insert(name.clone(), output.kind);
            self.fingerprint
                .components
                .insert(format!("output/path/{name}"), component);
        }
        Ok(())
    }

    /// Exact execution context used to bind observed semantic results.
    /// The returned components explain the runtime-context digest without
    /// including the admitted root or the resolved dependency evidence.
    #[must_use = "these components identify the exact execution context"]
    pub const fn execution_context_fingerprint(&self) -> &ActionFingerprint {
        &self.fingerprint
    }

    /// Exact declaration identity, distinct from its potentially normalized result key.
    /// # Errors
    /// The request could not be serialized.
    pub fn declaration_digest(&self) -> Result<[u8; 32]> {
        typed_digest(b"sccache-native-allocation-declaration-v1\0", self)
    }

    /// Include the declared artifact contract in the semantic identity.
    ///
    /// # Errors
    /// Returns an error for invalid names or an ambiguous output declaration.
    pub fn action_fingerprint(&self) -> Result<ActionFingerprint> {
        ensure!(
            self.early_outputs
                .iter()
                .all(|name| self.required_outputs.get(name) == Some(&OutputKind::File)),
            "invalid early output declaration"
        );
        ensure!(!self.fingerprint.schema.is_empty(), "empty action schema");
        ensure!(
            self.required_outputs
                .keys()
                .all(|name| !self.optional_outputs.contains_key(name)),
            "ambiguous output contract"
        );
        ensure!(
            self.required_outputs
                .keys()
                .chain(self.optional_outputs.keys())
                .all(|name| !name.is_empty() && !name.contains('\0')),
            "invalid output name"
        );
        let mut fingerprint = self
            .result_fingerprint
            .as_ref()
            .unwrap_or(&self.fingerprint)
            .clone();
        ensure!(!fingerprint.schema.is_empty(), "empty result schema");
        let digest = ContentId(typed_digest(
            b"sccache-output-contract-v2\0",
            &(&self.required_outputs, &self.optional_outputs),
        )?);
        ensure!(
            fingerprint
                .components
                .insert("native/output-contract".into(), digest)
                .is_none(),
            "reserved output-contract component"
        );
        if let Some(continuation) = &self.late_link {
            continuation.validate()?;
            ensure!(
                self.result_fingerprint.is_none(),
                "late link requires exact action identity"
            );
            ensure!(
                fingerprint
                    .components
                    .insert(
                        "native/link-discovery".into(),
                        ContentId(typed_digest(
                            b"native-link-discovery-v5\0",
                            &(&continuation.control, &continuation.relay_arguments),
                        )?),
                    )
                    .is_none(),
                "reserved linker discovery component"
            );
        }
        self.runtime_dependencies.validate_contract(
            self.result_fingerprint.is_some(),
            self.late_link.is_some(),
            &self.root,
        )?;
        self.bind_runtime_identity(&mut fingerprint)?;
        let opaque = self.bind_working_producer_identity(&mut fingerprint)?;
        self.dependency_limits()?;
        self.root.recipe.validate()?;
        ensure!(
            self.root
                .recipe
                .layers
                .iter()
                .all(|layer| self.input_trees.contains(&layer.tree)),
            "native root recipe references an undeclared input"
        );
        // Runtime discovery groups are indexed by the command and output
        // contract, not the speculative root. Every candidate is replayed
        // against the current caller and admitted under its verified closure.
        // Exact roots remain in allocation declarations and attempt approval.
        // Only a static execution has no receipt with which to refine its
        // input identity.
        if !opaque
            && self.result_fingerprint.is_none()
            && self.runtime_dependencies == RuntimeDependencies::Static
        {
            ensure!(
                fingerprint
                    .components
                    .insert("root/tree".into(), ContentId(self.root.id.0))
                    .is_none(),
                "reserved root component"
            );
        }
        Ok(fingerprint)
    }

    fn bind_working_producer_identity(&self, fingerprint: &mut ActionFingerprint) -> Result<bool> {
        Ok(if let Some(producer) = &self.working_producer {
            ensure!(
                self.result_fingerprint.is_none()
                    && self.runtime_dependencies != RuntimeDependencies::Static,
                "opaque working producer requires observed exact execution"
            );
            let layers = producer.layers(&self.root)?;
            ensure!(
                fingerprint.components.get("output/working-inputs")
                    == Some(&ContentId(typed_digest(
                        b"native-working-inputs-v1\0",
                        &layers
                    )?)),
                "working producer does not match the exact working layers"
            );
            fingerprint.components.insert(
                "input/working-producer".into(),
                ContentId(typed_digest(b"native-working-producer-v1\0", producer)?),
            );
            if self.discovers_dependencies() {
                // A discovery hit revalidates the original coherent producer
                // tree; a worker reservation still carries the exact declaration.
                fingerprint.components.remove("output/working-inputs");
                // The non-producer root is an execution declaration, not
                // a discovery identity. Replay validates the original
                // coherent working set and all observed external inputs
                // against the caller's current namespace. Unobserved input
                // changes and recipe partitioning must not hide that receipt.
                true
            } else {
                false
            }
        } else {
            false
        })
    }

    fn bind_runtime_identity(&self, fingerprint: &mut ActionFingerprint) -> Result<()> {
        if self.runtime_dependencies != RuntimeDependencies::Static {
            if self.result_fingerprint.is_some() {
                // A receipt can only establish a closure for the command and
                // execution context actually observed. Do not bind unconsumed
                // tree bytes, but do bind the exact pre-execution declaration.
                ensure!(
                    fingerprint
                        .components
                        .insert(
                            "native/runtime-context".into(),
                            ContentId(typed_digest(
                                b"native-runtime-context-v1\0",
                                &self.fingerprint
                            )?),
                        )
                        .is_none(),
                    "reserved runtime context component"
                );
            }
            ensure!(
                fingerprint
                    .components
                    .insert(
                        "native/runtime-dependencies".into(),
                        if self.runtime_dependencies.observes() {
                            ContentId::of(b"native-runtime-discovery-v4")
                        } else {
                            ContentId(typed_digest(
                                b"native-runtime-dependencies-v2\0",
                                &self.runtime_dependencies,
                            )?)
                        }
                    )
                    .is_none(),
                "reserved runtime dependency component"
            );
        }
        Ok(())
    }

    #[must_use = "discovery actions require origin continuation"]
    pub const fn discovers_dependencies(&self) -> bool {
        self.runtime_dependencies
            .requires_discovery(self.late_link.is_some())
    }

    /// # Errors
    /// Invalid discovery request limits.
    pub fn dependency_limits(&self) -> Result<DependencyLimits> {
        ensure!(
            self.incremental.is_none() || self.runtime_dependencies == RuntimeDependencies::Static,
            "incremental compilation requires declared inputs"
        );
        DependencyLimits::new(
            self.late_link.as_ref(),
            self.runtime_dependencies,
            self.early_outputs.len(),
        )
    }

    /// Complete a late-bound action under its fully resolved root.
    ///
    /// # Errors
    /// Missing continuation or runtime approval.
    pub fn resolved_dependencies(&self, evidence: Option<ContentId>) -> Result<Self> {
        let resolved = self
            .runtime_dependencies
            .resolved(self.late_link.is_some(), evidence)?;
        let mut final_request = self.clone();
        final_request.runtime_dependencies = resolved;
        final_request.late_link = None;
        Ok(final_request)
    }

    /// Verify a successful result's outputs against the original declaration.
    ///
    /// # Errors
    /// Returns an error for missing required outputs, unexpected artifacts, invalid metadata,
    /// or conflicting content lengths anywhere in the result.
    pub fn validate_result(&self, result: &ResultManifest) -> Result<()> {
        self.validate_output_contract(result)?;
        result.blobs()?;
        Ok(())
    }

    pub(crate) fn validate_output_contract(&self, result: &ResultManifest) -> Result<()> {
        result.validate_output_contract(self.required_outputs.keys(), |name| {
            self.required_outputs
                .get(name)
                .or_else(|| self.optional_outputs.get(name))
                .copied()
        })
    }
}

/// The exact bytes of an early required file output, independently pinned
/// in the producing worker's CAS. This is not a successful result receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlyArtifactReceipt {
    pub name: String,
    pub blob: BlobRef,
    pub mode: u32,
}

impl EarlyArtifactReceipt {
    /// The exact final artifact contract.
    #[must_use = "compare the early output to the terminal result"]
    pub const fn artifact(&self) -> crate::Artifact {
        crate::Artifact::File {
            blob: self.blob,
            mode: Some(self.mode),
        }
    }
}

/// Admission controls are not part of the execution declaration or key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionPolicy {
    pub mode: crate::ActionMode,
    /// A replay candidate can hit or wait but must never negotiate compilation.
    pub lookup_only: bool,
    /// Catalog generations already replayed by this origin for this action.
    pub rejected_discoveries: BTreeSet<u64>,
}

impl From<crate::ActionMode> for AdmissionPolicy {
    fn from(mode: crate::ActionMode) -> Self {
        Self {
            mode,
            lookup_only: false,
            rejected_discoveries: BTreeSet::new(),
        }
    }
}

/// Result of requesting a native action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeAdmission {
    Hit {
        ticket: Ticket,
        manifest: ResultManifest,
    },
    InFlight {
        generation: Ticket,
        producer: Option<TraceContext>,
    },
    MissingInputs {
        trees: BTreeSet<TreeId>,
    },
    Compile {
        ticket: Ticket,
    },
    LookupMiss,
    /// Validated scheduler metadata, not a result-body delivery authorization.
    Discovery {
        generation: u64,
        bytes: Vec<u8>,
    },
}

/// A short-lived comparison is bound to the exact catalog generation and
/// original producer, not just content identity. The witness is not a grant;
/// a live, matching hit ticket is required when using it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecomputeWitness {
    pub(crate) action: crate::ActionKey,
    pub(crate) result: crate::ResultId,
    pub(crate) producer: crate::PeerId,
    pub(crate) generation: u64,
}

impl RecomputeWitness {
    /// The current owner against which retrieval was compared.
    #[must_use = "exclude the current result owner from alternate execution"]
    pub const fn producer(self) -> crate::PeerId {
        self.producer
    }
}

/// Read-only comparison request. Only the exact missing subset of the
/// selected leased output closure is eligible for a recomputation quote.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecomputeQuoteRequest {
    pub ticket: Ticket,
    pub spec: crate::ExecutionSpec,
    pub selected: BTreeSet<String>,
    pub missing: BTreeMap<ContentId, u64>,
    pub declared: BTreeMap<TreeId, TreeManifest>,
    pub receiver: ClientDeliveryRates,
}

/// A prediction, not a reservation. The receiver compares this to its
/// independently measured or estimated current result delivery cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecomputeQuote {
    pub witness: RecomputeWitness,
    pub worker: crate::PeerId,
    pub completion: std::time::Duration,
    pub cost: std::time::Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecomputeQuoteReply {
    Quote {
        /// Single-use preparation capability belonging to the original hit.
        token: Ticket,
        quote: RecomputeQuote,
    },
    MissingInputs {
        trees: BTreeSet<TreeId>,
    },
    Unavailable,
}

/// The receiver accepts a particular quote and limits the remaining total
/// forecast cost to strictly less than its estimated delivery cost.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecomputeReserveRequest {
    pub hit: Ticket,
    pub token: Ticket,
    pub quote: RecomputeQuote,
    pub max_cost: std::time::Duration,
    pub trace: Option<TraceContext>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecomputeReserveReply {
    Reserved(Ticket),
    Unavailable,
}

/// Scheduler-local constraint on the subsequent assignment. This is not
/// worker-supplied telemetry or part of the execution identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecomputeConstraint {
    pub worker: crate::PeerId,
    pub requester: crate::PeerId,
    pub profile: ContentId,
    pub deadline: std::time::Instant,
    pub remote_fraction: u64,
}

/// State of an admitted action as observed by its client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeStatus {
    Compiling,
    /// A worker has negotiated immutable successful output; durable commit is pending.
    Negotiated(ResultManifest),
    Ready(ResultManifest),
    Failed,
}

/// One requested input blob, routed to its original declared tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputDemand {
    pub tree: TreeId,
    pub blob: BlobRef,
}

pub const MESH_WAIT_INPUT: u16 = 5;
pub const MESH_WAIT_DEPENDENCY: u16 = 18;

/// Observe an already registered, sequence-bound dependency request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DependencyWatch {
    pub ticket: Ticket,
    pub job: u64,
    pub sequence: u32,
}

/// Observe transfers and dependency requests for one action. Acknowledging
/// initial staging keeps subsequent watches blocked until real new work.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InputWatch {
    pub ticket: Ticket,
    pub initial_staging_seen: bool,
}

impl InputWatch {
    #[must_use = "the watch tracks the staging milestone across polls"]
    pub const fn new(ticket: Ticket) -> Self {
        Self {
            ticket,
            initial_staging_seen: false,
        }
    }
}

/// Input observation continues through execution when live dependencies are
/// required, independently of the initial staging milestone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputPoll {
    Waiting,
    InitialStagingComplete,
    Dependency(Box<DependencyDemand>),
    Demand {
        input: InputDemand,
        offer: Box<RoutedTreeOffer>,
    },
    Complete,
}

/// Authorization for an exact peer-to-peer content transfer. Scheduler
/// recovery and member delivery use the same transport but distinct grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlobRecipient {
    Scheduler,
    Node(crate::PeerId),
}

/// A source for one exact content identity. The grant is never logged.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobSource {
    pub peer: crate::PeerId,
    pub routes: sccache_peer_identity::RouteSet,
    pub token: String,
}

impl std::fmt::Debug for BlobSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobSource")
            .field("peer", &self.peer)
            .field("routes", &self.routes)
            .finish_non_exhaustive()
    }
}

/// A receiver-specific offer. Scheduler residency is an observation, not
/// permission to assume a subsequent transfer will succeed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobSourcePlan {
    pub blob: BlobRef,
    pub sources: Vec<BlobSource>,
}

impl BlobSourcePlan {
    /// Verify the receiver-specific source set before using any grants.
    /// Each peer contributes one route set, not independently ranked duplicates.
    ///
    /// # Errors
    /// Too many sources, invalid route advertisements, or repeated peers.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.sources.len() <= MAX_BLOB_SOURCES,
            "too many content sources"
        );
        let mut peers = BTreeSet::new();
        ensure!(
            self.sources
                .iter()
                .all(|source| source.routes.valid() && peers.insert(source.peer)),
            "invalid or duplicate content source route"
        );
        Ok(())
    }

    /// Check that the entire response corresponds to the exact ordered request.
    /// Repeated requests are permitted; they still require matching replies.
    ///
    /// # Errors
    /// Missing, unexpected, out-of-order, or invalid plans.
    pub fn validate_reply(requested: &[BlobRef], plans: &[Self]) -> Result<()> {
        ensure!(
            requested.len() == plans.len(),
            "invalid content source reply count"
        );
        for (blob, plan) in requested.iter().zip(plans) {
            ensure!(*blob == plan.blob, "incorrect content source identity");
            plan.validate()?;
        }
        Ok(())
    }
}

/// Lifetime and explicit replica-admission capability of a peer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaPolicy {
    pub ephemeral: bool,
    /// Maximum logical closure size for opportunistic inbound copies.
    pub max_replica_bytes: Option<std::num::NonZeroU64>,
}

impl ReplicaPolicy {
    #[must_use = "ephemeral peers must not advertise persistent retention"]
    pub const fn valid(self) -> bool {
        !self.ephemeral || self.max_replica_bytes.is_none()
    }
}

/// One complete immutable content closure, with receiver-bound grants.
/// The scheduler supplies metadata only; the destination chooses routes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaPull {
    pub plans: Vec<BlobSourcePlan>,
    pub max_cost: std::time::Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplicaReply {
    Retained,
    Declined,
    Busy,
    Unavailable,
}

/// Advisory catalog and live routes. Discovery grants no archive access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageDiscovery {
    pub catalog: crate::PackageCatalog,
    pub owners: BTreeMap<ContentId, BTreeSet<crate::PeerId>>,
    pub routes: BTreeMap<crate::PeerId, sccache_peer_identity::RouteSet>,
}

/// The receiver selects a particular verified archive and owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSelection {
    pub blob: BlobRef,
    pub owner: crate::PeerId,
}

pub const MAX_PACKAGE_OWNER_ASSOCIATIONS: usize = 4096;
pub const MAX_PACKAGE_PINS: usize = 256;

pub const MAX_SOURCE_BATCH: usize = 256;
/// Limit cold archive derivation work per worker RPC.
pub const MAX_ARCHIVE_PROJECTION_BATCH: usize = 64;
/// Retained projection contains a ticket and a bounded vector of blob references.
/// Allow the complete Postcard representation, including its length prefix.
pub const MAX_RETAIN_PROJECTION_REQUEST_BYTES: usize =
    33 + 2 + MAX_SOURCE_BATCH * BlobRef::MAX_ENCODED_BYTES;
/// Owner projection adds a one-byte enum variant to the ticket and vector.
/// The maximum archive projection batch count fits in one varint byte.
pub const MAX_ARCHIVE_PROJECTION_REQUEST_BYTES: usize =
    1 + 33 + 1 + MAX_ARCHIVE_PROJECTION_BATCH * BlobRef::MAX_ENCODED_BYTES;
pub const MAX_BLOB_SOURCES: usize = 4;

/// Fixed header of an upload. Physical bytes follow in the declared encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadHeader {
    pub ticket: Ticket,
    pub blob: BlobRef,
    /// Byte representation of the verified `BlobEncoding` enum.
    pub encoding: u8,
}

impl UploadHeader {
    /// Size of the fixed header preceding the streamed blob body.
    pub const SIZE: usize = 73;

    /// Encode the header independently of the typed metadata codec.
    #[must_use = "the receiver needs the upload header before the physical body"]
    pub fn to_wire(self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[..32].copy_from_slice(&self.ticket.0);
        bytes[32..64].copy_from_slice(&self.blob.id.0);
        bytes[64..72].copy_from_slice(&self.blob.size.to_le_bytes());
        bytes[72] = self.encoding;
        bytes
    }

    /// Decode exactly the fixed header; the following body is not metadata.
    ///
    /// # Errors
    /// The physical representation tag is unknown.
    pub fn from_wire(bytes: [u8; Self::SIZE]) -> Result<Self> {
        ensure!(
            bytes[72] <= 1,
            "unknown CAS physical encoding: {}",
            bytes[72]
        );
        Ok(Self {
            ticket: Ticket(bytes[..32].try_into()?),
            blob: BlobRef {
                id: ContentId(bytes[32..64].try_into()?),
                size: u64::from_le_bytes(bytes[64..72].try_into()?),
            },
            encoding: bytes[72],
        })
    }
}

/// Distinguish a newly verified body from a replay of an existing stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreeUploadReply {
    Staged,
    AlreadyStaged,
}

/// Reservation for publishing one immutable input or package tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeOffer {
    pub ticket: Ticket,
    pub id: TreeId,
    pub missing: Vec<BlobRef>,
}

/// A scheduler-authorized direct upload target. The ticket is valid at
/// this exact worker, and the sender must authenticate as the named origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedTreeOffer {
    pub ticket: Ticket,
    pub id: TreeId,
    pub missing: Vec<BlobRef>,
    pub worker: crate::PeerId,
    pub routes: sccache_peer_identity::RouteSet,
}

/// Scheduler-only control for direct, sender-bound worker tree ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreeIngressRequest {
    /// Locate an advisory snapshot on this worker; no content is transferred.
    IncrementalHead(crate::IncrementalIdentity),
    /// Read the current incarnation even if its compiler is incompatible.
    IncrementalStamp(crate::ContentId),
    /// Pull one durable compiler publication which has not been acknowledged.
    IncrementalAnnouncement,
    IncrementalAnnounced {
        family: crate::ContentId,
        successor: crate::IncrementalHead,
    },
    /// Retire exactly the previously observed incarnation.
    IncrementalRetire {
        family: crate::ContentId,
        expected: crate::IncrementalHead,
    },
    Offer {
        ticket: Ticket,
        sender: crate::PeerId,
        manifest: Arc<TreeManifest>,
    },
    Commit {
        ticket: Ticket,
    },
    Renew {
        ticket: Ticket,
    },
    Release {
        ticket: Ticket,
    },
    /// Observe an existing ingress ticket. Unlike Offer, this never
    /// allocates or resurrects a retired worker reservation.
    Refresh {
        ticket: Ticket,
    },
}

impl TreeIngressRequest {
    /// Lease lifetime traffic uses the reliable authenticated mesh lane.
    /// All other operations use scheduler-authenticated HTTP metadata.
    /// Classify exhaustively so new requests cannot silently select a lane.
    #[must_use = "lease control must use the authenticated mesh lane"]
    pub const fn lease_control(&self) -> Option<WorkerLeaseControl> {
        match self {
            Self::Renew { ticket } => Some(WorkerLeaseControl::Renew(*ticket)),
            Self::Release { ticket } => Some(WorkerLeaseControl::Release(*ticket)),
            Self::IncrementalHead(_)
            | Self::IncrementalStamp(_)
            | Self::IncrementalAnnouncement
            | Self::IncrementalAnnounced { .. }
            | Self::IncrementalRetire { .. }
            | Self::Offer { .. }
            | Self::Commit { .. }
            | Self::Refresh { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreeIngressReply {
    IncrementalHead(Option<Arc<TreeManifest>>),
    IncrementalStamp(Option<crate::IncrementalHead>),
    IncrementalAnnouncement(Option<crate::IncrementalSupersession>),
    IncrementalAnnounced,
    IncrementalRetired(bool),
    Offered {
        offer: TreeOffer,
        lease: LeaseRenewal,
    },
    Committed(TreeId),
    Renewed(LeaseRenewal),
    Released,
}

/// A pinned tree and the manifest needed to provision it on a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeRead {
    pub ticket: Ticket,
    pub manifest: Arc<TreeManifest>,
}

/// Scheduler-issued capability to run exactly one native assignment over the
/// worker's existing authenticated HTTPS service.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerAllocation {
    pub peer: crate::PeerId,
    pub worker_name: Option<String>,
    pub routes: sccache_peer_identity::RouteSet,
    pub job: u64,
    pub auth: String,
}

impl std::fmt::Debug for WorkerAllocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerAllocation")
            .field("peer", &self.peer)
            .field("worker_name", &self.worker_name)
            .field("routes", &self.routes)
            .field("job", &self.job)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScheduleReply {
    Assigned(WorkerAllocation),
    Unavailable { message: String },
}

/// Encoded body goodput measured on a concrete authenticated connection.
/// The accepting peer observes path; the caller observes `caller_path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePathRate {
    pub path: crate::NetworkPath,
    /// Initiator's actual socket view; absent when the kernel metadata was unavailable.
    /// Never reconstruct this by reversing the accepting peer's path across NAT.
    pub caller_path: Option<crate::NetworkPath>,
    pub bytes_per_second: u64,
}

/// Fresh, authenticated cache-route body goodput, in worker-relative
/// directions. Absence is not a zero-rate link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePathRates {
    pub download: Option<CachePathRate>,
    pub upload: Option<CachePathRate>,
}

impl CachePathRates {
    #[must_use = "untrusted rate measurements must be validated"]
    pub fn valid(self) -> bool {
        [self.download, self.upload]
            .into_iter()
            .flatten()
            .all(|rate| {
                rate.path.valid()
                    && rate.caller_path.is_none_or(crate::NetworkPath::valid)
                    && (64 * 1024..=1_000_000_000_000).contains(&rate.bytes_per_second)
            })
    }
}

/// Verified logical service including encoding, transfer and verification.
///
/// The contacted peer reports its own socket view in path; `caller_path` is
/// the initiating endpoint view. Direction is determined by the containing
/// download or upload snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTransferRate {
    pub peer: crate::PeerId,
    pub path: crate::NetworkPath,
    /// Initiator's actual socket view; absent when the kernel metadata was unavailable.
    /// Never reconstruct this by reversing the accepting peer's path across NAT.
    pub caller_path: Option<crate::NetworkPath>,
    pub logical_bytes_per_second: u64,
    pub wire_per_mille: u64,
}

pub const MAX_PEER_TRANSFER_RATES: usize = 32;

impl PeerTransferRate {
    #[must_use = "untrusted delivery telemetry must be validated"]
    pub fn valid(self) -> bool {
        self.path.valid()
            && self.caller_path.is_none_or(crate::NetworkPath::valid)
            && (64 * 1024..=1_000_000_000_000).contains(&self.logical_bytes_per_second)
            && (1..=1100).contains(&self.wire_per_mille)
    }
}

/// Validate a bounded snapshot, canonically sorted by contacted peer.
#[must_use = "untrusted delivery telemetry must be validated"]
pub fn peer_transfer_rates_valid(rates: &[PeerTransferRate]) -> bool {
    rates.len() <= MAX_PEER_TRANSFER_RATES
        && rates.iter().all(|rate| rate.valid())
        && rates.windows(2).all(|pair| pair[0].peer < pair[1].peer)
}

/// Aggregate interface pressure, including other applications, sampled
/// on the endpoint itself. Nominal capacity is only set for a known
/// physical full-duplex Ethernet link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceDirection {
    pub total_bytes_per_second: u64,
    pub external_bytes_per_second: u64,
    pub active_streams: u32,
}

impl InterfaceDirection {
    const fn valid(self) -> bool {
        self.external_bytes_per_second <= self.total_bytes_per_second
            && self.total_bytes_per_second <= 1_000_000_000_000
            && self.active_streams <= 4096
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceTraffic {
    pub index: u32,
    pub addresses: Vec<std::net::IpAddr>,
    pub nominal_capacity: Option<u64>,
    pub send: InterfaceDirection,
    pub receive: InterfaceDirection,
}

/// An endpoint-local directional path. The local address belongs to the
/// reporting host; remote is the authenticated connection's other endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EndpointFlow {
    pub path: crate::NetworkPath,
    pub direction: crate::Direction,
}

impl EndpointFlow {
    const fn valid(self) -> bool {
        self.path.valid() && !self.path.local.is_loopback() && !self.path.remote.is_loopback()
    }
}

/// Observed effective aggregate service under simultaneous real task traffic.
/// This is not a physical topology assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointOverlap {
    pub flows: [EndpointFlow; 2],
    pub bytes_per_second: u64,
}

impl EndpointOverlap {
    fn valid(self) -> bool {
        self.flows[0] < self.flows[1]
            && self.flows.iter().all(|flow| flow.valid())
            && (128 * 1024..=2_000_000_000_000).contains(&self.bytes_per_second)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceReport {
    pub interfaces: Vec<InterfaceTraffic>,
    pub overlaps: Vec<EndpointOverlap>,
}

impl InterfaceReport {
    #[must_use = "untrusted interface telemetry must be validated"]
    pub fn valid(&self) -> bool {
        let mut addresses = BTreeSet::new();
        self.interfaces.len() <= 16
            && self
                .interfaces
                .windows(2)
                .all(|pair| pair[0].index < pair[1].index)
            && self.interfaces.iter().all(|interface| {
                interface.index != 0
                    && !interface.addresses.is_empty()
                    && interface.addresses.len() <= 8
                    && interface.addresses.windows(2).all(|pair| pair[0] < pair[1])
                    && interface.addresses.iter().all(|&address| {
                        sccache_peer_identity::RouteSet::eligible(std::net::SocketAddr::new(
                            address, 1,
                        )) && addresses.insert(address)
                    })
                    && interface
                        .nominal_capacity
                        .is_none_or(|rate| (125_000..=1_000_000_000_000).contains(&rate))
                    && interface.send.valid()
                    && interface.receive.valid()
            })
            && self.overlaps.len() <= 64
            && self
                .overlaps
                .windows(2)
                .all(|pair| pair[0].flows < pair[1].flows)
            && self.overlaps.iter().all(|overlap| {
                overlap.valid()
                    && overlap
                        .flows
                        .iter()
                        .all(|flow| self.at(flow.path.local).is_some())
            })
    }

    /// Effective aggregate service learned for exactly this pair of flows.
    #[must_use = "the observed constraint is scoped to the reported endpoint"]
    pub fn shared_rate(&self, a: EndpointFlow, b: EndpointFlow) -> Option<u64> {
        let mut flows = [a, b];
        flows.sort_unstable();
        self.overlaps
            .binary_search_by_key(&flows, |overlap| overlap.flows)
            .ok()
            .map(|index| self.overlaps[index].bytes_per_second)
    }

    #[must_use = "the interface is used for endpoint capacity estimates"]
    pub fn at(&self, address: std::net::IpAddr) -> Option<&InterfaceTraffic> {
        self.interfaces
            .iter()
            .find(|interface| interface.addresses.binary_search(&address).is_ok())
    }
}

impl InterfaceTraffic {
    /// Available wire service on an explicitly known full-duplex wired
    /// interface. Virtual or wireless routes have no invented ceiling.
    #[must_use = "available capacity constrains the transfer forecast"]
    pub fn available(&self, direction: crate::Direction) -> Option<u64> {
        let capacity = self.nominal_capacity?;
        let load = match direction {
            crate::Direction::Send => self.send,
            crate::Direction::Receive => self.receive,
        };
        Some(
            capacity
                .saturating_sub(load.external_bytes_per_second)
                .max(capacity / 8)
                .max(1),
        )
    }
}

/// In-process CAS service, never a network path. None means unmeasured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCasRates {
    pub read_bytes_per_second: Option<u64>,
    pub write_bytes_per_second: Option<u64>,
}

impl LocalCasRates {
    fn valid(self) -> bool {
        [self.read_bytes_per_second, self.write_bytes_per_second]
            .into_iter()
            .flatten()
            .all(|rate| (1..=1_000_000_000_000).contains(&rate))
    }
}

/// Fresh receiver-side service estimates for result delivery. The client
/// principal is established by the scheduler's authenticated connection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientDeliveryRates {
    pub local_cas: Option<LocalCasRates>,
    pub scheduler: Option<CachePathRate>,
    pub peers: Vec<PeerTransferRate>,
    pub uploads: Vec<PeerTransferRate>,
    pub interfaces: InterfaceReport,
}

impl ClientDeliveryRates {
    #[must_use = "untrusted receiver telemetry must be validated"]
    pub fn valid(&self) -> bool {
        CachePathRates {
            download: self.scheduler,
            upload: None,
        }
        .valid()
            && self.local_cas.is_none_or(LocalCasRates::valid)
            && peer_transfer_rates_valid(&self.peers)
            && peer_transfer_rates_valid(&self.uploads)
            && self.interfaces.valid()
    }
}

/// Scheduler-derived delivery profile, distinct from the action identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliverySelection {
    pub profile: ContentId,
    pub outputs: BTreeSet<String>,
}

impl DeliverySelection {
    /// The command-family hash and exact selected names form a stable profile.
    ///
    /// # Errors
    /// Returns an error for undeclared output names or encoding failure.
    pub fn new(spec: &crate::ExecutionSpec, outputs: BTreeSet<String>) -> Result<Self> {
        ensure!(
            outputs.iter().all(|name| spec.outputs.contains_key(name)),
            "undeclared selected output"
        );
        let profile = ContentId(typed_digest(
            b"sccache-delivery-profile-v1\0",
            &(spec.placement_class()?, &outputs),
        )?);
        Ok(Self { profile, outputs })
    }
}

/// Successfully staged unique content, split by the actual delivery source.
/// Counts exclude failed attempts and repeated reads of the same content.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientDeliveryObservation {
    /// Unique logical closure selected by the receiver, including local reuse.
    pub selected_bytes: u64,
    /// Verified logical bytes received over a peer network route.
    pub direct_bytes: u64,
    /// Verified logical bytes read from the receiver's own CAS.
    pub local_bytes: u64,
    pub unique_blobs: u64,
    pub staging_nanoseconds: u64,
}

/// Coherent snapshot of a worker's measured transfer and compiler service.
/// Revision is monotonic within the authenticated worker incarnation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerTiming {
    pub revision: u64,
    pub transfer: crate::PackageTransferCost,
    /// Zero denotes an unobserved execution prior.
    pub execution_nanoseconds: u64,
    /// Zero denotes an unobserved worker-local publication prior.
    pub publication_nanoseconds: u64,
    /// Mean full logical result size, including zero-sized results.
    pub expected_result_bytes: Option<u64>,
}

impl WorkerTiming {
    #[must_use = "worker timing is advisory and must be validated"]
    pub fn valid(self) -> bool {
        self.transfer.validate().is_ok()
            && self.execution_nanoseconds <= 3_600_000_000_000
            && self.publication_nanoseconds <= 60_000_000_000
            && self
                .expected_result_bytes
                .is_none_or(|bytes| bytes <= 1 << 40)
    }

    #[must_use = "unknown compiler service uses the configured initial prior"]
    pub const fn execution_estimate(self) -> u64 {
        if self.execution_nanoseconds == 0 {
            1_000_000_000
        } else {
            self.execution_nanoseconds
        }
    }

    #[must_use = "use the estimate when ranking workers"]
    pub const fn publication_estimate(self) -> u64 {
        if self.publication_nanoseconds == 0 {
            2_000_000
        } else {
            self.publication_nanoseconds
        }
    }

    #[must_use = "use the result size estimate when ranking workers"]
    pub const fn result_estimate(self) -> u64 {
        match self.expected_result_bytes {
            Some(bytes) => bytes,
            None => 1 << 20,
        }
    }

    /// Ignore stale snapshots from the same worker incarnation.
    pub fn adopt(&mut self, other: Self) {
        if other.revision > self.revision && other.valid() {
            *self = other;
        }
    }
}

/// Real service times for a successful
/// worker action. Advisory only; never changes the action identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionObservation {
    pub worker_timing: Option<WorkerTiming>,
    /// Warm staging service, excluding worker queue and grace-capacity waits.
    pub warm_staging_nanoseconds: Option<u64>,
    /// Worker-local durable publication before scheduler negotiation.
    pub publication_setup_nanoseconds: Option<u64>,
    pub execution_nanoseconds: u64,
}

impl ActionObservation {
    #[must_use = "untrusted timing samples must be validated"]
    pub fn valid(self) -> bool {
        (1..=3_600_000_000_000).contains(&self.execution_nanoseconds)
            && self.worker_timing.is_none_or(WorkerTiming::valid)
            && self
                .warm_staging_nanoseconds
                .is_none_or(|ns| ns <= 60_000_000_000)
            && self
                .publication_setup_nanoseconds
                .is_none_or(|ns| ns <= 60_000_000_000)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum NativeJobPhase {
    Assigned,
    Queued,
    Staging,
    Ready,
    Executing,
    AwaitingPublication,
    Publishing,
    Terminal,
}

impl NativeJobPhase {
    #[must_use = "active jobs retain a scheduler assignment"]
    pub const fn active(self) -> bool {
        !matches!(self, Self::Assigned | Self::Terminal)
    }

    #[must_use = "only pre-publication work competes for compiler admission"]
    pub const fn needs_compiler(self) -> bool {
        matches!(
            self,
            Self::Assigned | Self::Queued | Self::Staging | Self::Ready | Self::Executing
        )
    }

    #[must_use = "verified inputs may be reused by other assignments"]
    pub const fn inputs_ready(self) -> bool {
        matches!(
            self,
            Self::Ready | Self::Executing | Self::AwaitingPublication | Self::Publishing
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeRunRequest {
    Poll,
    Acknowledge,
}

/// Read-only, resumable worker phase subscription. The job grant is exactly
/// the same capability used to retrieve the terminal diagnostic receipt.
pub const MESH_WATCH_JOB: u16 = 1;
pub const MESH_WATCH_PUBLICATION: u16 = 2;
pub const MESH_WATCH_RECEIPTS: u16 = 10;
pub const MESH_UPDATE_RECEIPTS: u16 = 21;
pub const MESH_RECEIPT_EVENTS: u16 = 22;
/// Reverse acknowledgment after the exact subscription has been installed.
pub const MESH_RECEIPT_REGISTERED: u16 = 23;
/// A bounded batch is replayed until its claims are explicitly removed.
pub const MAX_RECEIPT_EVENT_BATCH: usize = 512;
pub const MESH_WATCH_DELEGATION: u16 = 11;
pub const MESH_WATCH_ADMISSION: u16 = 12;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct AdmissionWatch {
    pub ticket: Ticket,
    pub generation: Ticket,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct DelegationWatch {
    pub ticket: Ticket,
    pub job: u64,
    pub declaration: [u8; 32],
}

/// Exact allocation whose terminal receipt is retained by its worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ReceiptClaim {
    pub job: u64,
    pub ticket: Ticket,
}

/// A connection-owned receipt subscription. Only reconnects need a full snapshot.
#[derive(Clone, Serialize, Deserialize)]
pub struct ReceiptWatchOpen {
    pub subscription: Ticket,
    pub claims: Vec<ReceiptClaim>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ReceiptWatchDelta {
    pub added: Vec<ReceiptClaim>,
    pub removed: Vec<ReceiptClaim>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ReceiptWatchUpdate {
    pub subscription: Ticket,
    pub delta: ReceiptWatchDelta,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct JobWatch {
    pub job: u64,
    pub auth: String,
    pub after: Option<NativeJobPhase>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct PublicationWatch {
    pub ticket: Ticket,
    pub preview: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicationState {
    Negotiated,
    Ready,
    Failed,
}

/// Published terminal outcomes are available under the result lease.
/// Non-cacheable failures retain transient diagnostics until acknowledgement
/// or expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeRunResult {
    Pending(NativeJobPhase),
    InfrastructureFailure {
        message: String,
    },
    Acknowledged,
    Stored,
    Failed {
        code: Option<i32>,
        signal: Option<i32>,
        #[serde(with = "serde_bytes")]
        stdout: Vec<u8>,
        #[serde(with = "serde_bytes")]
        stderr: Vec<u8>,
    },
    JobNotFound,
    /// The scheduler revoked ownership before execution/publication finished.
    LeaseLost {
        message: String,
    },
}

#[cfg(test)]
mod owner_object_tests {
    use super::*;
    use crate::{PackageCompression, PackageIdentity, PackageReceipt, PackageSource, TreeMetadata};

    #[test]
    fn projection_requests_accept_full_width_blob_lengths() -> Result<()> {
        let codec = sccache_binary_codec::encoding();
        let blob = BlobRef {
            id: ContentId([0xff; 32]),
            size: u64::MAX,
        };
        let single = codec.with_limit(BlobRef::MAX_ENCODED_BYTES as u64);
        let bytes = single.encode(&blob)?;
        assert_eq!(bytes.len(), BlobRef::MAX_ENCODED_BYTES);
        assert_eq!(single.decode::<BlobRef>(&bytes)?, blob);
        let group = Ticket([0xab; 32]);
        let originals = |count: usize| {
            (0..count)
                .map(|index| BlobRef {
                    id: ContentId::of(&index.to_le_bytes()),
                    size: u64::MAX,
                })
                .collect::<Vec<_>>()
        };
        let retained = (group, originals(MAX_SOURCE_BATCH));
        let retain_codec = codec.with_limit(MAX_RETAIN_PROJECTION_REQUEST_BYTES as u64);
        let bytes = retain_codec.encode(&retained)?;
        assert_eq!(
            retain_codec.decode::<(Ticket, Vec<BlobRef>)>(&bytes)?,
            retained
        );
        assert!(
            retain_codec
                .encode(&(group, originals(MAX_SOURCE_BATCH + 1)))
                .is_err()
        );
        let projection = OwnerLeaseRequest::ProjectArchives {
            group,
            originals: originals(MAX_ARCHIVE_PROJECTION_BATCH),
        };
        let project_codec = codec.with_limit(MAX_ARCHIVE_PROJECTION_REQUEST_BYTES as u64);
        let bytes = project_codec.encode(&projection)?;
        assert_eq!(
            project_codec.decode::<OwnerLeaseRequest>(&bytes)?,
            projection
        );
        assert!(
            project_codec
                .encode(&OwnerLeaseRequest::ProjectArchives {
                    group,
                    originals: originals(MAX_ARCHIVE_PROJECTION_BATCH + 1),
                })
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn upload_and_package_headers_have_explicit_wire_layouts() -> Result<()> {
        let upload = UploadHeader {
            ticket: Ticket([0xab; 32]),
            blob: BlobRef {
                id: ContentId([0xcd; 32]),
                size: 0x0807_0605_0403_0201,
            },
            encoding: 1,
        };
        let mut bytes = [0; 73];
        bytes[..32].fill(0xab);
        bytes[32..64].fill(0xcd);
        bytes[64..73].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 1]);
        assert_eq!(upload.to_wire(), bytes);
        assert_eq!(UploadHeader::from_wire(bytes)?, upload);
        bytes[72] = 2;
        assert!(UploadHeader::from_wire(bytes).is_err());
        for (tag, compression) in [
            PackageCompression::Tar,
            PackageCompression::Gzip,
            PackageCompression::Xz,
            PackageCompression::Zstd,
        ]
        .into_iter()
        .enumerate()
        {
            let source = PackageSource {
                identity: PackageIdentity {
                    sha256: [0xef; 32],
                    compression,
                },
                size: 0x0807_0605_0403_0201,
            };
            let mut bytes = [0; 44];
            bytes[..32].fill(0xef);
            bytes[32] = u8::try_from(tag)?;
            bytes[36..44].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            assert_eq!(source.to_wire(), bytes);
            assert_eq!(PackageSource::from_wire(bytes)?, source);
            bytes[33] = 1;
            assert!(PackageSource::from_wire(bytes).is_err());
        }
        Ok(())
    }

    #[cfg(all(unix, feature = "store"))]
    #[test]
    fn owner_objects_verify_the_exact_manifest_identity_and_references() -> Result<()> {
        let blob = BlobRef {
            id: ContentId::of(b"data"),
            size: 4,
        };
        let tree = Arc::new(TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([(
                crate::TreePath::new(b"file".to_vec())?,
                crate::TreeEntry::File {
                    blob,
                    metadata: TreeMetadata::compiler_file(0o644),
                },
            )]),
        });
        let result = Arc::new(ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("obj".into(), crate::Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        });
        let tree_id = tree.id()?;
        let result_id = result.id()?;
        let package_identity = PackageIdentity {
            sha256: [1; 32],
            compression: PackageCompression::Gzip,
        };
        let package = RetainedPackage {
            receipt: PackageReceipt {
                source: PackageSource {
                    identity: package_identity,
                    size: 12,
                },
                tree: tree_id,
            },
            manifest: tree.as_ref().clone(),
        };
        let refs = BTreeMap::from([(blob.id, blob.size)]);
        let valid = [
            (
                OwnerObject::Tree {
                    id: tree_id,
                    manifest: Arc::clone(&tree),
                },
                OwnerObjectId::Tree(tree_id),
            ),
            (
                OwnerObject::Result {
                    id: result_id,
                    manifest: Arc::clone(&result),
                },
                OwnerObjectId::Result(result_id),
            ),
            (
                OwnerObject::Package(Arc::new(package.clone())),
                OwnerObjectId::Package(package_identity),
            ),
        ];
        for (object, identity) in valid {
            assert_eq!(object.verified()?, (identity, refs.clone()));
        }
        let mut wrong_package = package;
        wrong_package.receipt.tree = TreeId([0; 32]);
        for object in [
            OwnerObject::Tree {
                id: TreeId([0; 32]),
                manifest: tree,
            },
            OwnerObject::Result {
                id: crate::ResultId([0; 32]),
                manifest: result,
            },
            OwnerObject::Package(Arc::new(wrong_package)),
        ] {
            assert!(object.verified().is_err());
        }
        Ok(())
    }

    // The wire contract remains the value encoding, not an Arc identity.
    #[derive(Serialize)]
    enum ValueEncoding<'a> {
        Result {
            id: crate::ResultId,
            manifest: &'a ResultManifest,
        },
        Tree {
            id: TreeId,
            manifest: &'a TreeManifest,
        },
        Package(&'a RetainedPackage),
    }

    #[test]
    fn shared_owner_objects_preserve_wire_value_encoding() -> Result<()> {
        let result = Arc::new(ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::new(),
            stdout: None,
            stderr: None,
        });
        let tree = Arc::new(TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::new(),
        });
        let result_id = result.id()?;
        let tree_id = tree.id()?;
        let package = Arc::new(RetainedPackage {
            receipt: PackageReceipt {
                source: PackageSource {
                    identity: PackageIdentity {
                        sha256: [1; 32],
                        compression: PackageCompression::Gzip,
                    },
                    size: 12,
                },
                tree: tree_id,
            },
            manifest: tree.as_ref().clone(),
        });
        let cases = [
            (
                OwnerObject::Result {
                    id: result_id,
                    manifest: Arc::clone(&result),
                },
                ValueEncoding::Result {
                    id: result_id,
                    manifest: &result,
                },
            ),
            (
                OwnerObject::Tree {
                    id: tree_id,
                    manifest: Arc::clone(&tree),
                },
                ValueEncoding::Tree {
                    id: tree_id,
                    manifest: &tree,
                },
            ),
            (
                OwnerObject::Package(Arc::clone(&package)),
                ValueEncoding::Package(&package),
            ),
        ];
        for (object, expected) in cases {
            let bytes = sccache_binary_codec::encoding().encode(&object)?;
            assert_eq!(bytes, sccache_binary_codec::encoding().encode(&expected)?);
            assert_eq!(
                sccache_binary_codec::encoding().decode::<OwnerObject>(&bytes)?,
                object
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod endpoint_report_tests {
    use super::*;
    use crate::Direction;

    #[test]
    fn rate_validation_allows_distinct_address_families_but_not_invalid_socket_views() -> Result<()>
    {
        // NAT64: each view is a valid same-family socket pair, even though
        // the connection has different address families at the two hosts.
        let peer = "192.0.2.1,198.51.100.2".parse()?;
        let caller = "2001:db8::1,64:ff9b::c000:201".parse()?;
        let download = CachePathRate {
            path: peer,
            caller_path: Some(caller),
            bytes_per_second: 1 << 20,
        };
        let mut rates = CachePathRates {
            download: Some(download),
            upload: None,
        };
        assert!(rates.valid());
        rates.download = Some(CachePathRate {
            caller_path: None,
            ..download
        });
        assert!(rates.valid());
        let mixed = crate::NetworkPath::new(peer.local, caller.remote);
        rates.download = Some(CachePathRate {
            caller_path: Some(mixed),
            ..download
        });
        assert!(!rates.valid());
        Ok(())
    }

    #[test]
    fn endpoint_report_is_bounded_and_scopes_overlap_to_exact_paths() -> Result<()> {
        let first = EndpointFlow {
            path: "192.0.2.1,192.0.2.2".parse()?,
            direction: Direction::Send,
        };
        let second = EndpointFlow {
            path: "198.51.100.1,198.51.100.2".parse()?,
            direction: Direction::Receive,
        };
        let interface = |index, address| InterfaceTraffic {
            index,
            addresses: vec![address],
            nominal_capacity: None,
            send: InterfaceDirection::default(),
            receive: InterfaceDirection::default(),
        };
        let mut report = InterfaceReport {
            interfaces: vec![
                interface(1, first.path.local),
                interface(2, second.path.local),
            ],
            overlaps: vec![EndpointOverlap {
                flows: [first, second],
                bytes_per_second: 100 << 20,
            }],
        };
        assert!(report.valid());
        assert_eq!(report.shared_rate(second, first), Some(100 << 20));
        assert_eq!(
            report.shared_rate(
                first,
                EndpointFlow {
                    direction: Direction::Send,
                    ..second
                }
            ),
            None
        );
        report.overlaps[0].flows.reverse();
        assert!(!report.valid());
        report.overlaps[0].flows.reverse();
        report.interfaces.pop();
        assert!(!report.valid());
        Ok(())
    }
}

#[cfg(test)]
mod source_plan_tests {
    use super::*;
    use sccache_peer_identity::RouteSet;

    #[test]
    fn grants_must_match_complete_ordered_request_and_unique_peers() -> Result<()> {
        let a = BlobRef {
            id: ContentId::of(b"a"),
            size: 1,
        };
        let b = BlobRef {
            id: ContentId::of(b"bb"),
            size: 2,
        };
        let source = BlobSource {
            peer: crate::PeerId::from_digest([1; 32]),
            routes: RouteSet::new("100.64.0.1:1234".parse()?, []),
            token: "grant".into(),
        };
        let first = BlobSourcePlan {
            blob: a,
            sources: vec![source.clone()],
        };
        let second = BlobSourcePlan {
            blob: b,
            sources: Vec::new(),
        };
        let plans = [first.clone(), second];
        BlobSourcePlan::validate_reply(&[a, b], &plans)?;
        BlobSourcePlan::validate_reply(&[a, a], &[first.clone(), first.clone()])?;
        assert!(BlobSourcePlan::validate_reply(&[b, a], &plans).is_err());
        assert!(BlobSourcePlan::validate_reply(&[a], &plans).is_err());
        assert!(BlobSourcePlan::validate_reply(&[a, b], &plans[..1]).is_err());
        assert!(BlobSourcePlan::validate_reply(&[BlobRef { size: 3, ..a }], &plans[..1]).is_err());
        let mut duplicate = first;
        duplicate.sources.push(source);
        assert!(duplicate.validate().is_err());
        duplicate.sources.truncate(1);
        duplicate.sources[0].routes = RouteSet::new("0.0.0.0:0".parse()?, []);
        assert!(duplicate.validate().is_err());
        Ok(())
    }
}
