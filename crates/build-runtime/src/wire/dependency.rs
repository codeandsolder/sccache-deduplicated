//! Portable declarations for late-bound native dependency discovery.
use super::{
    BTreeMap, BTreeSet, BlobRef, ContentId, Deserialize, ExecutionRoot, Result, ResultManifest,
    Serialize, TreeId, TreeManifest, ensure,
};
use crate::{
    Artifact, BuildPath, CommandSpec, OutputKind, OutputSpec,
    runtime_receipt::ObservedPath,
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
    /// Coordinates and linker-selection environment of this discovery lookup.
    /// These are not part of the final reusable compiler result.
    pub replay_scope: Option<ContentId>,
    /// Selected linker inputs, in invocation order.
    pub selected: Vec<ContentId>,
}

impl LinkContinuation {
    pub(crate) fn result_identity(&self, base: ContentId) -> Result<ContentId> {
        Ok(ContentId(crate::identity::typed_digest(
            b"native-selected-link-result-v1\0",
            &(base, &self.selected),
        )?))
    }

    /// Extend the frontend result with one completed link selection.
    /// Snapshot rounds do not select a linker invocation.
    /// # Errors
    /// The origin supplied a semantic identity for the wrong decision.
    pub fn record_selection(&mut self, resolution: &DependencyResolution) -> Result<()> {
        let expected = self.replay_scope.is_some()
            && matches!(resolution.decision, DependencyDecision::Link(_));
        ensure!(
            resolution.link_identity.is_some() == expected,
            "invalid linker semantic input identity"
        );
        self.selected.extend(resolution.link_identity);
        Ok(())
    }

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
/// Maximum number of linker invocations in a single compiler execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DependencyLimits {
    pub max_requests: u32,
}

impl DependencyLimits {
    #[must_use = "the linker continuation must respect the declared request limit"]
    pub const fn new(link: Option<&LinkContinuation>) -> Self {
        Self {
            max_requests: match link {
                Some(link) => link.max_requests,
                None => 0,
            },
        }
    }
}

/// Incremental validation of the accepted request prefix. Retaining all
/// request bytes is necessary for publication, but rescanning them on every
/// operand would make linker continuations quadratic in the closure size.
#[cfg(all(unix, feature = "store"))]
#[derive(Clone, Copy, Default)]
pub struct DependencySequence {
    links: u32,
    pub(crate) active_link: Option<ContentId>,
}

#[cfg(all(unix, feature = "store"))]
impl DependencySequence {
    pub(crate) fn advance(
        mut self,
        limits: DependencyLimits,
        request: &DependencyRequest,
    ) -> Result<Self> {
        match request {
            DependencyRequest::Link(request) => {
                ensure!(
                    request.snapshots.is_empty(),
                    "initial linker invocation contains unrequested snapshots"
                );
                ensure!(
                    self.links < limits.max_requests,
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
        }
        Ok(self)
    }
}

/// The only late inputs are requested by the linker in the running compilation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DependencyRequest {
    Link(Box<LinkRequest>),
    LinkResponse(Box<LinkResponse>),
}

impl DependencyRequest {
    /// # Errors
    /// Invalid invocation identity.
    pub fn link_invocation(&self) -> Result<ContentId> {
        match self {
            Self::Link(request) => request.invocation_id(),
            Self::LinkResponse(response) => Ok(response.invocation),
        }
    }

    /// # Errors
    /// Invalid invocation or response snapshot.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Link(request) => request.validate(),
            Self::LinkResponse(response) => response.validate(),
        }
    }
}

/// Sequence numbers make worker requests and origin responses replayable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyDemand {
    pub sequence: u32,
    pub request: DependencyRequest,
}

/// Resolve the linker or request additional operands from the live namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DependencyDecision {
    Link(Box<CommandSpec>),
    LinkSnapshot(BTreeSet<LinkProbe>),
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
    /// Content identity of the selected native link inputs, not the staged
    /// root extension. Present for a semantic compiler result.
    pub link_identity: Option<ContentId>,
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

    fn validate_link_extension(
        &self,
        previous: &ExecutionRoot,
        previous_outputs: &LinkOutputs,
    ) -> Result<()> {
        ensure!(
            self.root.recipe.layers.starts_with(&previous.recipe.layers)
                && self.root.recipe.hardlinks == previous.recipe.hardlinks,
            "live linker cannot replace admitted layers or inode equivalences"
        );
        for layer in &self.root.recipe.layers[previous.recipe.layers.len()..] {
            ensure!(
                layer.source.is_none() && layer.destination.is_none(),
                "late linker input is not an immutable root extension"
            );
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

    /// Validate a live linker extension without changing admitted inputs.
    ///
    /// # Errors
    /// Changed previous recipe, unsupported placement, mismatched decision,
    /// or an invalid linker command.
    pub fn validate(
        &self,
        demand: &DependencyDemand,
        previous: &ExecutionRoot,
        previous_outputs: &LinkOutputs,
    ) -> Result<()> {
        self.root.recipe.validate()?;
        validate_link_outputs(&self.outputs)?;
        let same_outputs = &self.outputs == previous_outputs;
        ensure!(
            self.root.recipe.directories == previous.recipe.directories,
            "dependency root changes directory metadata"
        );
        match (&demand.request, &self.decision) {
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
                self.validate_link_extension(previous, previous_outputs)?;
                command.validate()?;
                ensure!(
                    command.stdin.is_none()
                        && invocation_id(&command.cwd, &command.arguments)?
                            == demand.request.link_invocation()?,
                    "resolved linker differs from observed invocation"
                );
            }
        }
        Ok(())
    }
}

/// A discovery receipt contains only the observed invocations, never final
/// executable bytes. Re-resolve against the current origin before looking
/// up the complete action identity.
pub const DEPENDENCY_DISCOVERY_OUTPUT: &str = "dependency-discovery";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyDiscovery(pub Vec<LinkRequest>);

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
            schema: "native-dependency-discovery-receipt-v2".into(),
            components: BTreeMap::from([
                ("action".into(), ContentId(provisional.0)),
                ("receipt".into(), ContentId(result.0)),
            ]),
        }
    }

    /// Build the same discovery artifact at worker and scheduler from the
    /// authenticated linker requests.
    /// # Errors
    /// Invalid request or response without an invocation.
    pub fn from_execution(requests: impl IntoIterator<Item = DependencyRequest>) -> Result<Self> {
        let mut links = Vec::<LinkRequest>::new();
        for request in requests {
            match request {
                DependencyRequest::Link(link) => links.push(*link),
                DependencyRequest::LinkResponse(response) => links
                    .last_mut()
                    .context("response without linker invocation")?
                    .append_response(*response)?,
            }
        }
        let discovery = Self(links);
        discovery.validate()?;
        Ok(discovery)
    }

    fn validate(&self) -> Result<()> {
        for link in &self.0 {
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
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let discovery: Self = sccache_binary_codec::decode(bytes, u64::try_from(bytes.len())?)?;
        discovery.validate()?;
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
