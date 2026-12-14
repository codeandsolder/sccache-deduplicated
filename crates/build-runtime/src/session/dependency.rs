//! Scheduler-side continuation coordination. No artifact bytes traverse this state.
use super::{
    Arc, Context, NativeSessions, Phase, Publisher, Result, ResultManifest, Ticket, VerifiedResult,
    bail, ensure,
};
use crate::{
    ContentId, TreeId,
    wire::{
        DependencyDecision, DependencyDemand, DependencyDiscovery, DependencyInputTransition,
        DependencyRequest, DependencyResolution, DependencySequence, DependencySupply,
        EarlyArtifactReceipt, LinkOutputs, LinkProbe,
    },
};

use std::collections::BTreeSet;

struct AcceptedDependency {
    resolution: DependencyResolution,
    // Preserve the accepted declaration across transport replay without
    // retaining or revalidating the potentially large manifest bodies.
    manifest_ids: BTreeSet<TreeId>,
}

pub(super) struct DependencyState {
    attempt_root: TreeId,
    outputs: LinkOutputs,
    attempt_outputs: LinkOutputs,
    initial_inputs: std::collections::BTreeSet<TreeId>,
    requests: Vec<(DependencyDemand, Option<AcceptedDependency>)>,
    sequence: DependencySequence,
    answered_probes: std::collections::BTreeSet<LinkProbe>,
    early_attempt_names: std::collections::BTreeMap<String, usize>,
    early_approvals: std::collections::BTreeMap<String, EarlyArtifactReceipt>,
    pub(super) discovery: Option<Arc<VerifiedResult>>,
    request_bytes: u64,
    early_request_bytes: u64,
}

impl DependencyState {
    pub(super) fn new(request: &crate::wire::ActionRequest) -> Self {
        Self {
            attempt_root: request.root.id,
            outputs: LinkOutputs::new(),
            attempt_outputs: LinkOutputs::new(),
            initial_inputs: request.input_trees.clone(),
            requests: Vec::new(),
            sequence: DependencySequence::default(),
            answered_probes: std::collections::BTreeSet::new(),
            early_attempt_names: std::collections::BTreeMap::new(),
            early_approvals: std::collections::BTreeMap::new(),
            discovery: None,
            request_bytes: 0,
            early_request_bytes: 0,
        }
    }

    pub(super) fn pending_demand(&self) -> Option<&DependencyDemand> {
        self.requests
            .last()
            .and_then(|(demand, resolution)| resolution.is_none().then_some(demand))
    }

    fn validate_link_round(&self, request: &DependencyRequest) -> Result<()> {
        match (self.requests.last(), request) {
            (Some((_, Some(resolution))), DependencyRequest::LinkResponse(response)) => {
                ensure!(
                    matches!(&resolution.resolution.decision, DependencyDecision::LinkSnapshot(probes) if response.answers(probes))
                        && self.sequence.active_link == Some(response.invocation),
                    "unrequested linker response snapshot"
                );
            }
            (_, DependencyRequest::LinkResponse(_)) => bail!("orphan linker response snapshot"),
            (Some((_, Some(resolution))), _) => ensure!(
                !matches!(
                    resolution.resolution.decision,
                    DependencyDecision::LinkSnapshot(_)
                ),
                "linker response snapshot still required"
            ),
            _ => {}
        }
        Ok(())
    }

    fn authorized_incremental_guard(&self) -> Option<ContentId> {
        let (first, resolution) = self.requests.first()?;
        let DependencyRequest::Preflight(Some(proof)) = &first.request else {
            return None;
        };
        if !matches!(
            resolution.as_ref()?.resolution.decision,
            DependencyDecision::Preflight { reuse: true }
        ) || self.requests.iter().any(|(_, resolution)| {
            resolution.as_ref().is_some_and(|resolution| {
                matches!(
                    resolution.resolution.decision,
                    DependencyDecision::RetryCold | DependencyDecision::Retry
                )
            })
        }) {
            return None;
        }
        Some(proof.guard)
    }

    fn validate_early_prefixes(
        &self,
        receipt: &crate::runtime_receipt::RuntimeReceipt,
    ) -> Result<()> {
        for &index in self.early_attempt_names.values() {
            let (demand, _) = &self.requests[index];
            let DependencyRequest::EarlyArtifact(prefix) = &demand.request else {
                bail!("invalid early observation index");
            };
            ensure!(
                receipt.private_mounts == prefix.receipt.private_mounts
                    && receipt.incremental_guard == prefix.receipt.incremental_guard,
                "runtime receipt changed its early observation namespace"
            );
            let mut observed = receipt.observations.iter();
            for entry in &prefix.receipt.observations {
                ensure!(
                    observed.any(|candidate| candidate == entry),
                    "runtime receipt does not extend its early observation prefix"
                );
            }
        }
        Ok(())
    }

    pub(super) fn early_approved(&self, receipt: &EarlyArtifactReceipt) -> bool {
        self.early_approvals.get(&receipt.name) == Some(receipt)
    }

    /// Advance the continuation metadata after the input/output contract is
    /// validated. Snapshot and early proof decisions cannot change either.
    fn record_resolution(
        &mut self,
        sequence: usize,
        resolution: DependencyResolution,
        manifest_ids: BTreeSet<TreeId>,
    ) -> Result<()> {
        let (demand, previous) = &mut self.requests[sequence];
        match &resolution.decision {
            DependencyDecision::LinkSnapshot(probes) => ensure!(
                probes.is_disjoint(&self.answered_probes),
                "linker probe batch repeats an answered operand"
            ),
            DependencyDecision::EarlyArtifact { approved } => {
                let DependencyRequest::EarlyArtifact(prefix) = &demand.request else {
                    bail!("early approval without an early proof");
                };
                if *approved {
                    self.early_approvals
                        .insert(prefix.artifact.name.clone(), prefix.artifact.clone());
                }
            }
            _ => {}
        }
        if self.outputs != resolution.outputs {
            self.outputs.clone_from(&resolution.outputs);
        }
        if matches!(
            resolution.decision,
            DependencyDecision::Preflight { .. }
                | DependencyDecision::Retry
                | DependencyDecision::RetryCold
        ) {
            self.attempt_root = resolution.root.id;
            self.attempt_outputs.clone_from(&self.outputs);
        }
        *previous = Some(AcceptedDependency {
            resolution,
            manifest_ids,
        });
        Ok(())
    }

    pub(super) fn evidence(&self) -> Option<ContentId> {
        self.requests.last().and_then(|(_, resolution)| {
            match &resolution.as_ref()?.resolution.decision {
                DependencyDecision::Verified { evidence, .. } => Some(*evidence),
                _ => None,
            }
        })
    }

    fn discovery(
        &self,
        request: &crate::wire::ActionRequest,
        inputs: &super::ResolvedInputs,
    ) -> Result<DependencyDiscovery> {
        let seed = self.requests.last().and_then(|(_, resolution)| {
            match &resolution.as_ref()?.resolution.decision {
                DependencyDecision::Verified { seed, .. } => Some(seed.as_ref().clone()),
                _ => None,
            }
        });
        DependencyDiscovery::from_execution(
            self.requests
                .iter()
                .map(|(demand, _)| demand.request.clone()),
            &request.root,
            request.working_producer.as_ref(),
            seed,
            |id| {
                Ok(inputs
                    .get(&id)
                    .context("missing discovery input")?
                    .manifest())
            },
        )
    }
}

impl NativeSessions {
    /// Register or replay a worker's observed dependency request.
    /// # Errors
    /// Invalid lease, sequence, request, or metadata budget.
    pub fn dependency_request(
        &self,
        ticket: Ticket,
        publisher: Publisher,
        demand: DependencyDemand,
    ) -> Result<Option<DependencyResolution>> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            "dependency request requires assigned worker"
        );
        demand.request.validate()?;
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        let action = self.pending_worker(&mut state, publisher)?;
        let limits = action.request.dependency_limits()?;
        let link = action
            .dependency
            .as_mut()
            .context("missing continuation state")?;
        let sequence = usize::try_from(demand.sequence)?;
        if let Some((previous, resolution)) = link.requests.get(sequence) {
            ensure!(previous == &demand, "dependency request changed on replay");
            return Ok(resolution
                .as_ref()
                .map(|accepted| accepted.resolution.clone()));
        }
        ensure!(
            sequence == link.requests.len()
                && link.evidence().is_none()
                && action.inputs_staged
                && link.pending_demand().is_none()
                && link.discovery.is_none(),
            "invalid dependency continuation sequence"
        );
        if let DependencyRequest::Runtime(receipt) = &demand.request {
            link.validate_early_prefixes(receipt)?;
            ensure!(
                receipt.incremental_guard.is_none()
                    || receipt.incremental_guard == link.authorized_incremental_guard(),
                "runtime receipt uses an unapproved retained session"
            );
        }
        if let DependencyRequest::EarlyArtifact(prefix) = &demand.request {
            ensure!(
                action.request.runtime_dependencies.observes()
                    && action.request.early_outputs.contains(&prefix.artifact.name)
                    && prefix.artifact.blob.size <= self.limits.max_result_bytes
                    && !link.early_attempt_names.contains_key(&prefix.artifact.name),
                "unexpected early artifact proof"
            );
            ensure!(
                prefix.receipt.incremental_guard.is_none()
                    || prefix.receipt.incremental_guard == link.authorized_incremental_guard(),
                "early receipt uses an unapproved retained session"
            );
        }
        link.validate_link_round(&demand.request)?;
        let next_sequence = link.sequence.advance(limits, sequence, &demand.request)?;
        let size = sccache_binary_codec::encoding().encoded_size(&demand.request)?;
        let preflight = matches!(&demand.request, DependencyRequest::Preflight(_));
        let early = matches!(&demand.request, DependencyRequest::EarlyArtifact(_));
        let request_bytes = if early {
            link.early_request_bytes
                .checked_add(size)
                .context("early proof metadata overflow")?
        } else if preflight {
            size
        } else {
            link.request_bytes
                .checked_add(size)
                .context("dependency metadata overflow")?
        };
        let limit = u64::try_from(self.limits.max_manifest_cache_bytes)?;
        ensure!(
            request_bytes
                .checked_add(8)
                .is_some_and(|size| size <= limit),
            "dependency discovery metadata limit exceeded"
        );
        match &demand.request {
            DependencyRequest::Link(_) => link.answered_probes.clear(),
            DependencyRequest::Runtime(_) => {
                link.answered_probes.clear();
                link.early_attempt_names.clear();
            }
            DependencyRequest::EarlyArtifact(prefix) => {
                link.early_attempt_names
                    .insert(prefix.artifact.name.clone(), sequence);
            }
            DependencyRequest::LinkResponse(response) => link
                .answered_probes
                .extend(response.snapshots.keys().cloned()),
            _ => {}
        }
        link.sequence = next_sequence;
        link.requests.push((demand, None));
        if early {
            link.early_request_bytes = request_bytes;
        } else if !preflight {
            link.request_bytes = request_bytes;
        }
        state.changes.send_replace(());
        drop(state);
        Ok(None)
    }

    /// Wait for the origin's resolution of an authenticated worker request.
    /// # Errors
    /// Invalid lease, publisher, or request sequence.
    pub async fn wait_dependency(
        &self,
        ticket: Ticket,
        publisher: Publisher,
        sequence: u32,
    ) -> Result<DependencyResolution> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            "dependency observation requires assigned worker"
        );
        loop {
            let mut changes = {
                let session = self.get(ticket)?;
                let mut state = Self::lock(&session)?;
                self.authorize(&mut state, publisher)?;
                let Phase::Pending(action) = &state.phase else {
                    bail!("dependency action is no longer pending")
                };
                let link = action
                    .dependency
                    .as_ref()
                    .context("missing continuation state")?;
                let (_, resolution) = link
                    .requests
                    .get(usize::try_from(sequence)?)
                    .context("unknown dependency request")?;
                if let Some(resolution) = resolution {
                    return Ok(resolution.resolution.clone());
                }
                let changes = state.changes.subscribe();
                drop(state);
                changes
            };
            changes
                .changed()
                .await
                .map_err(|_| crate::NativeLeaseRejected::Expired)?;
        }
    }

    /// Admit a verified dependency resolution from the assigned origin.
    /// # Errors
    /// Invalid origin, sequence, recipe, manifests or resource bounds.
    #[expect(
        clippy::too_many_lines,
        reason = "validate and commit one authenticated dependency transaction"
    )]
    pub fn dependency_supply(
        &self,
        ticket: Ticket,
        sender: crate::PeerId,
        supply: DependencySupply,
    ) -> Result<()> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize_origin(&mut state, sender)?;
        let Phase::Pending(action) = &mut state.phase else {
            bail!("dependency action is no longer pending")
        };
        let link = action
            .dependency
            .as_mut()
            .context("missing continuation state")?;
        let sequence = usize::try_from(supply.sequence)?;
        let (demand, previous) = link
            .requests
            .get(sequence)
            .context("unknown dependency request")?;
        if let Some(previous) = previous {
            ensure!(
                previous.resolution == supply.resolution
                    && previous.manifest_ids.iter().eq(supply.manifests.keys()),
                "dependency response changed on replay"
            );
            return Ok(());
        }
        ensure!(
            action.inputs_staged && link.discovery.is_none(),
            "dependency inputs not ready"
        );
        supply.resolution.validate(
            demand,
            &action.request.root,
            link.attempt_root,
            &link.outputs,
            &link.attempt_outputs,
            action.request.runtime_dependencies.observes(),
        )?;
        let transition = supply.resolution.input_transition(
            &action.request.root,
            &link.initial_inputs,
            &action.request.input_trees,
        );
        log::debug!(target: "native_runtime_observation", "scheduler dependency resolution {sequence}: {}", match &supply.resolution.decision {
            DependencyDecision::Preflight { .. } => "preflight",
            DependencyDecision::Link(_) => "link",
            DependencyDecision::LinkSnapshot(_) => "link_snapshot",
            DependencyDecision::EarlyArtifact { .. } => "early_artifact",
            DependencyDecision::Retry => "retry",
            DependencyDecision::RetryCold => "retry_cold",
            DependencyDecision::Verified { .. } => "verified",
        });
        let manifest_ids = supply.manifests.keys().copied().collect();
        match transition {
            DependencyInputTransition::Unchanged => {
                ensure!(
                    supply.manifests.is_empty(),
                    "unchanged input contract supplied unexpected manifests"
                );
                if link.outputs != supply.resolution.outputs {
                    let mut request = action.request.clone();
                    request.replace_link_outputs(&link.outputs, &supply.resolution.outputs)?;
                    action.request = request;
                }
            }
            DependencyInputTransition::Changed { active, added } => {
                let mut request = action.request.clone();
                request.root = supply.resolution.root.clone();
                request.input_trees = active;
                request.replace_link_outputs(&link.outputs, &supply.resolution.outputs)?;
                ensure!(
                    request.runtime_dependencies.observes()
                        || !request
                            .root
                            .recipe
                            .layers
                            .iter()
                            .any(|layer| layer.kind.is_runtime()),
                    "static continuation contains runtime-discovered layers"
                );
                let previous_recipe = &action.request.root.recipe;
                let validate_root = |next: &crate::TreeManifest| {
                    let refinement = matches!(
                        supply.resolution.decision,
                        DependencyDecision::Preflight { .. } | DependencyDecision::Retry
                    ) || (request.runtime_dependencies.observes()
                        && matches!(supply.resolution.decision, DependencyDecision::Link(_)));
                    if refinement
                        && (!previous_recipe.hardlinks.is_empty()
                            || !request.root.recipe.hardlinks.is_empty())
                    {
                        let packages = action
                            .inputs
                            .iter()
                            .map(|(&id, input)| (id, input.manifest()))
                            .collect();
                        previous_recipe.validate_immutable_inode_refinement(&packages, next)?;
                    }
                    Ok(())
                };
                let Ok(inputs) = self.resolve_action_inputs_with(
                    &request,
                    supply.manifests,
                    Some(&action.inputs),
                    validate_root,
                )?
                else {
                    bail!("missing dependency input manifest")
                };
                if request.input_trees != action.request.input_trees {
                    action.prepared_placement = None;
                }
                action.inputs = inputs;
                action.inputs_staged = added.is_empty();
                action.request = request;
            }
        }
        link.record_resolution(sequence, supply.resolution, manifest_ids)?;
        state.changes.send_replace(());
        drop(state);
        Ok(())
    }

    /// Validate the discovery receipt against the actual observed requests.
    /// # Errors
    /// Unresolved inputs, invalid receipt or unauthorized worker.
    pub fn dependency_begin(
        &self,
        ticket: Ticket,
        publisher: Publisher,
        manifest: ResultManifest,
    ) -> Result<()> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            "dependency publication requires assigned worker"
        );
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        let action = self.pending_worker(&mut state, publisher)?;
        let link = action
            .dependency
            .as_mut()
            .context("missing continuation state")?;
        if let Some(previous) = &link.discovery {
            ensure!(
                previous.manifest() == &manifest,
                "discovery declaration changed"
            );
            return Ok(());
        }
        ensure!(
            action.inputs_staged && link.pending_demand().is_none(),
            "dependency inputs not ready"
        );
        ensure!(
            !link
                .requests
                .last()
                .is_some_and(|(_, resolution)| resolution.as_ref().is_some_and(
                    |resolution| matches!(
                        resolution.resolution.decision,
                        DependencyDecision::LinkSnapshot(_)
                    )
                )),
            "cannot publish before completing linker response snapshots"
        );
        ensure!(
            action.request.runtime_dependencies.observes() == link.evidence().is_some(),
            "runtime observation has not been approved by the origin"
        );
        ensure!(
            link.discovery(&action.request, &action.inputs)?
                .manifest()?
                == manifest,
            "discovery differs from observed dependency requests"
        );
        ensure!(
            DependencyDiscovery::reference(&manifest)?.size
                <= u64::try_from(self.limits.max_manifest_cache_bytes)?,
            "final discovery exceeds metadata limit"
        );
        let verified = VerifiedResult::new(manifest)?;
        self.validate_result_limits(&verified)?;
        link.discovery = Some(verified);
        state.changes.send_replace(());
        drop(state);
        Ok(())
    }
}
