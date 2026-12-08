//! Scheduler-side continuation coordination. No artifact bytes traverse this state.
use super::{
    Context, NativeSessions, Phase, Publisher, Result, ResultManifest, Ticket, bail, ensure,
};
use crate::wire::{LinkDemand, LinkDiscovery, LinkResolution, LinkSupply};

#[derive(Default)]
pub(super) struct LinkState {
    requests: Vec<(LinkDemand, Option<LinkResolution>)>,
    pub(super) discovery: Option<ResultManifest>,
}

impl LinkState {
    pub(super) fn pending_demand(&self) -> Option<&LinkDemand> {
        self.requests
            .last()
            .and_then(|(demand, resolution)| resolution.is_none().then_some(demand))
    }

    fn discovery(&self) -> LinkDiscovery {
        LinkDiscovery {
            requests: self
                .requests
                .iter()
                .map(|(demand, _)| demand.request.clone())
                .collect(),
        }
    }
}

impl NativeSessions {
    /// Register or replay a worker's observed linker invocation.
    /// # Errors
    /// Invalid lease, sequence, request, or metadata budget.
    pub fn link_request(
        &self,
        ticket: Ticket,
        publisher: Publisher,
        demand: LinkDemand,
    ) -> Result<Option<LinkResolution>> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            "link request requires assigned worker"
        );
        demand.request.validate()?;
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, publisher)?;
        let Phase::Pending(action) = &mut state.phase else {
            bail!("link action is no longer pending")
        };
        let continuation = action
            .request
            .late_link
            .as_ref()
            .context("not a link continuation")?;
        let link = action.link.as_mut().context("missing continuation state")?;
        let sequence = usize::try_from(demand.sequence)?;
        if let Some((previous, resolution)) = link.requests.get(sequence) {
            ensure!(previous == &demand, "link request changed on replay");
            return Ok(resolution.clone());
        }
        ensure!(
            sequence == link.requests.len()
                && demand.sequence < continuation.max_requests
                && action.inputs_staged
                && link.pending_demand().is_none()
                && link.discovery.is_none(),
            "invalid link continuation sequence"
        );
        link.requests.push((demand, None));
        if let Err(error) = link.discovery().encode().and_then(|bytes| {
            ensure!(
                bytes.len() <= self.limits.max_manifest_cache_bytes,
                "link discovery metadata limit exceeded"
            );
            Ok(())
        }) {
            link.requests.pop();
            return Err(error);
        }
        state.changes.send_replace(());
        drop(state);
        Ok(None)
    }

    /// Wait for the origin's resolution of an authenticated worker request.
    /// # Errors
    /// Invalid lease, publisher, or request sequence.
    pub async fn wait_link(
        &self,
        ticket: Ticket,
        publisher: Publisher,
        sequence: u32,
    ) -> Result<LinkResolution> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            "link observation requires assigned worker"
        );
        loop {
            let mut changes = {
                let session = self.get(ticket)?;
                let mut state = Self::lock(&session)?;
                self.authorize(&mut state, publisher)?;
                let Phase::Pending(action) = &state.phase else {
                    bail!("link action is no longer pending")
                };
                let link = action.link.as_ref().context("missing continuation state")?;
                let (_, resolution) = link
                    .requests
                    .get(usize::try_from(sequence)?)
                    .context("unknown link request")?;
                if let Some(resolution) = resolution {
                    return Ok(resolution.clone());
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

    /// Admit an append-only verified root extension from the assigned origin.
    /// # Errors
    /// Invalid origin, sequence, recipe, manifests or resource bounds.
    pub fn link_supply(
        &self,
        ticket: Ticket,
        sender: crate::PeerId,
        supply: LinkSupply,
    ) -> Result<()> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize_origin(&mut state, sender)?;
        let Phase::Pending(action) = &mut state.phase else {
            bail!("link action is no longer pending")
        };
        let link = action.link.as_mut().context("missing continuation state")?;
        let sequence = usize::try_from(supply.sequence)?;
        let (demand, previous) = link
            .requests
            .get_mut(sequence)
            .context("unknown link request")?;
        if let Some(previous) = previous {
            ensure!(
                previous == &supply.resolution,
                "link response changed on replay"
            );
            return Ok(());
        }
        ensure!(
            action.inputs_staged && link.discovery.is_none(),
            "link inputs not ready"
        );
        supply.resolution.validate(demand, &action.request.root)?;
        let mut request = action.request.clone();
        request.root = supply.resolution.root.clone();
        request
            .input_trees
            .extend(request.root.recipe.layers.iter().map(|layer| layer.tree));
        let Ok(inputs) = self.resolve_action_inputs(&request, supply.manifests)? else {
            bail!("missing linker input manifest")
        };
        action.request = request;
        action.inputs = inputs;
        action.inputs_staged = false;
        *previous = Some(supply.resolution);
        state.changes.send_replace(());
        drop(state);
        Ok(())
    }

    /// Validate the discovery receipt against the actual observed requests.
    /// # Errors
    /// Unresolved inputs, invalid receipt or unauthorized worker.
    pub fn link_begin(
        &self,
        ticket: Ticket,
        publisher: Publisher,
        manifest: ResultManifest,
    ) -> Result<()> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            "link publication requires assigned worker"
        );
        self.validate_result_limits(&manifest, &manifest.blobs()?)?;
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, publisher)?;
        let Phase::Pending(action) = &mut state.phase else {
            bail!("link action is no longer pending")
        };
        let link = action.link.as_mut().context("missing continuation state")?;
        ensure!(
            action.inputs_staged && link.pending_demand().is_none(),
            "link inputs not ready"
        );
        ensure!(
            link.discovery().manifest()? == manifest,
            "discovery differs from observed link requests"
        );
        link.discovery = Some(manifest);
        drop(state);
        Ok(())
    }
}
