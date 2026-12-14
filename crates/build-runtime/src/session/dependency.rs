//! Scheduler-side continuation coordination. No artifact bytes traverse this state.
use super::{
    Context, NativeSessions, Phase, Publisher, Result, ResultManifest, Ticket, bail, ensure,
};
use crate::{
    TreeId,
    wire::{
        DependencyDecision, DependencyDemand, DependencyDiscovery, DependencyInputTransition,
        DependencyRequest, DependencyResolution, DependencySequence, DependencySupply, LinkOutputs,
        LinkProbe,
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
    outputs: LinkOutputs,
    initial_inputs: std::collections::BTreeSet<TreeId>,
    requests: Vec<(DependencyDemand, Option<AcceptedDependency>)>,
    sequence: DependencySequence,
    answered_probes: std::collections::BTreeSet<LinkProbe>,
    pub(super) discovery: Option<Vec<u8>>,
    request_bytes: u64,
}

impl DependencyState {
    pub(super) fn new(request: &crate::wire::ActionRequest) -> Self {
        Self {
            outputs: LinkOutputs::new(),
            initial_inputs: request.input_trees.clone(),
            requests: Vec::new(),
            sequence: DependencySequence::default(),
            answered_probes: std::collections::BTreeSet::new(),
            discovery: None,
            request_bytes: 0,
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

    /// Advance the continuation metadata after the input/output contract is
    /// validated. Snapshot and early proof decisions cannot change either.
    fn record_resolution(
        &mut self,
        sequence: usize,
        resolution: DependencyResolution,
        manifest_ids: BTreeSet<TreeId>,
    ) -> Result<()> {
        let (_, previous) = &mut self.requests[sequence];
        if let DependencyDecision::LinkSnapshot(probes) = &resolution.decision {
            ensure!(
                probes.is_disjoint(&self.answered_probes),
                "linker probe batch repeats an answered operand"
            );
        }
        if self.outputs != resolution.outputs {
            self.outputs.clone_from(&resolution.outputs);
        }
        *previous = Some(AcceptedDependency {
            resolution,
            manifest_ids,
        });
        Ok(())
    }

    fn discovery(&self) -> Result<DependencyDiscovery> {
        DependencyDiscovery::from_execution(
            self.requests
                .iter()
                .map(|(demand, _)| demand.request.clone()),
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
        let limits = action.request.dependency_limits();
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
                && action.inputs_staged
                && link.pending_demand().is_none()
                && link.discovery.is_none(),
            "invalid dependency continuation sequence"
        );
        link.validate_link_round(&demand.request)?;
        let next_sequence = link.sequence.advance(limits, &demand.request)?;
        let size = sccache_binary_codec::encoding().encoded_size(&demand.request)?;
        let request_bytes = link
            .request_bytes
            .checked_add(size)
            .context("linker metadata overflow")?;
        let limit = u64::try_from(self.limits.max_manifest_cache_bytes)?;
        ensure!(
            request_bytes
                .checked_add(8)
                .is_some_and(|size| size <= limit),
            "dependency discovery metadata limit exceeded"
        );
        match &demand.request {
            DependencyRequest::Link(_) => link.answered_probes.clear(),
            DependencyRequest::LinkResponse(response) => link
                .answered_probes
                .extend(response.snapshots.keys().cloned()),
        }
        link.sequence = next_sequence;
        link.requests.push((demand, None));
        link.request_bytes = request_bytes;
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
        supply
            .resolution
            .validate(demand, &action.request.root, &link.outputs)?;
        let mut continuation = action
            .request
            .late_link
            .clone()
            .context("missing linker continuation")?;
        continuation.record_selection(&supply.resolution)?;
        let transition = supply.resolution.input_transition(
            &action.request.root,
            &link.initial_inputs,
            &action.request.input_trees,
        );
        log::debug!(target: "native_link_continuation", "scheduler dependency resolution {sequence}: {}", match &supply.resolution.decision {
            DependencyDecision::Link(_) => "link",
            DependencyDecision::LinkSnapshot(_) => "link_snapshot",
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
                let Ok(inputs) = self.resolve_action_inputs_with(
                    &request,
                    supply.manifests,
                    Some(&action.inputs),
                    |_| Ok(()),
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
        action.request.late_link = Some(continuation);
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
        manifest: &ResultManifest,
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
                &DependencyDiscovery::manifest_bytes(previous)? == manifest,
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
        let bytes = link.discovery()?.encode()?;
        ensure!(
            &DependencyDiscovery::manifest_bytes(&bytes)? == manifest,
            "discovery differs from observed dependency requests"
        );
        ensure!(
            bytes.len() <= self.limits.max_manifest_cache_bytes,
            "final discovery exceeds metadata limit"
        );
        link.discovery = Some(bytes);
        state.changes.send_replace(());
        drop(state);
        Ok(())
    }
}
