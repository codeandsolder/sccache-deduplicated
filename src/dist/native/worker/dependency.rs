//! Shared worker continuation for actual compiler and linker dependencies.
use super::{
    ExecutionContext, LeaseCheck, NativeCacheClient, WorkerDelivery, WorkerLease, trace_tree_access,
};
use crate::build_runtime::{
    CapturedExecution, Checkpoint, ExecutionObserver, ExecutionPhase, ExecutionRoot, LinkExecution,
    LinkReply, LiveLinker, TreeId, TreeLease, execute_with_linker,
    wire::{
        ActionRequest, DependencyDecision, DependencyDemand, DependencyDiscovery,
        DependencyInputTransition, DependencyRequest, DependencyResolution, LinkContinuation,
        LinkOutputs, LinkRequest, LinkResponse, RuntimeDependencies,
    },
};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, sync::Arc, time::Instant};

pub(super) type CompletedDiscovery = (ActionRequest, DependencyDiscovery);

pub(super) struct DependencyExecution<'a> {
    context: ExecutionContext<'a>,
    client: &'a NativeCacheClient,
    lease: &'a WorkerLease,
    delivery: WorkerDelivery<'a>,
    check: &'a LeaseCheck<'a>,
    deadline: Instant,
    root: ExecutionRoot,
    outputs: LinkOutputs,
    initial_inputs: BTreeSet<TreeId>,
    leases: Vec<Arc<TreeLease>>,
    requests: Vec<DependencyRequest>,
}

impl<'a> DependencyExecution<'a> {
    pub(super) fn new(
        context: ExecutionContext<'a>,
        (lease, delivery): (&'a WorkerLease, WorkerDelivery<'a>),
        inputs: &[Arc<TreeLease>],
        check: &'a LeaseCheck<'a>,
        started: Instant,
    ) -> Result<Self> {
        Ok(Self {
            context,
            client: &lease.client,
            lease,
            delivery,
            check,
            deadline: started
                .checked_add(context.policy.timeout)
                .context("dependency execution deadline overflow")?,
            root: context.spec.root.clone(),
            outputs: LinkOutputs::new(),
            initial_inputs: context.spec.input_trees(),
            leases: inputs.to_vec(),
            requests: Vec::new(),
        })
    }

    fn resolve(&mut self, request: DependencyRequest) -> Result<DependencyDecision> {
        let demand = DependencyDemand {
            sequence: u32::try_from(self.requests.len())?,
            request,
        };
        log::debug!(target: "native_runtime_observation", "dependency request {}: {}", demand.sequence, match &demand.request {
            DependencyRequest::Preflight(_) => "preflight",
            DependencyRequest::Link(_) => "link",
            DependencyRequest::LinkResponse(_) => "link_response",
            DependencyRequest::Runtime(_) => "runtime",
            DependencyRequest::EarlyArtifact(_) => "early_artifact",
            DependencyRequest::Replay(_) | DependencyRequest::ReplayWorking(_) => "replay",
        });
        let resolution =
            crate::http_client::io_runtime()?.block_on(super::super::wait_for_worker_phase(
                (self.deadline, self.check),
                "runtime dependency resolution",
                self.lease.interrupted(),
                Box::pin(self.request(&demand)),
            ))?;
        self.root = resolution.root;
        self.outputs = resolution.outputs;
        self.requests.push(demand.request);
        Ok(resolution.decision)
    }

    async fn request(&mut self, demand: &DependencyDemand) -> Result<DependencyResolution> {
        let resolution = self.wait_resolution(demand).await?;
        resolution.validate(
            demand,
            &self.root,
            self.context.spec.root.id,
            &self.outputs,
            &LinkOutputs::new(),
            false,
        )?;
        if self.outputs != resolution.outputs {
            self.context.spec.with_link_outputs(&resolution.outputs)?;
        }
        let verified = matches!(resolution.decision, DependencyDecision::Verified { .. });
        if verified {
            log::debug!(target: "native_runtime_observation", "worker verified continuation begin");
        }
        let existing = self.leases.iter().map(|lease| lease.id()).collect();
        if let DependencyInputTransition::Changed { active, added } =
            resolution.input_transition(&self.root, &self.initial_inputs, &existing)
        {
            self.stage_extension(&active, &added).await?;
        }
        if verified {
            log::debug!(target: "native_runtime_observation", "worker verified continuation end");
        }
        Ok(resolution)
    }

    async fn wait_resolution(&self, demand: &DependencyDemand) -> Result<DependencyResolution> {
        // Register once (replaying only transport failures), then subscribe
        // to the exact authenticated request sequence. The receipt is never
        // repeatedly uploaded while waiting for origin validation.
        super::super::retry_staging_control(
            (self.deadline, self.check),
            self.client.timeout,
            |timeout| async move {
                self.client
                    .control_with_timeout_async::<_, Option<DependencyResolution>>(
                        "dependency_request",
                        &(self.context.ticket, demand),
                        timeout,
                    )
                    .await
                    .map(|_| ())
            },
        )
        .await?;
        self.client
            .await_dependency(self.context.ticket, demand.sequence, self.deadline)
            .await
    }

    async fn stage_extension(
        &mut self,
        active: &BTreeSet<TreeId>,
        added: &BTreeSet<TreeId>,
    ) -> Result<()> {
        let first_new = self.leases.len();
        for &id in added {
            let cached = self.context.store.lookup_shared_tree(id)?;
            let (lease, hit) = self
                .client
                .acquire_worker_input(
                    self.context.ticket,
                    (id, cached),
                    self.context.store,
                    self.delivery,
                    (self.deadline, self.check),
                    &mut |_| {},
                )
                .await?;
            trace_tree_access(id, &lease, hit);
            self.leases.push(lease);
        }
        if !added.is_empty() {
            self.client
                .announce_worker_inputs(self.context.ticket, self.deadline, self.check)
                .await?;
            super::record_worker_input_demand(self.context.store, &self.leases[first_new..]).await;
        }
        // An executing attempt owns its own leases. After refinement, no
        // obsolete speculative tree remains pinned by continuation state.
        self.leases.retain(|lease| active.contains(&lease.id()));
        Ok(())
    }

    fn link(
        &mut self,
        request: &LinkRequest,
        execution: &LinkExecution<'_>,
        checkpoint: &mut Checkpoint<'_>,
    ) -> Result<LinkReply> {
        let invocation = request.invocation_id()?;
        let mut decision = self.resolve(DependencyRequest::Link(Box::new(request.clone())))?;
        let command = loop {
            match decision {
                DependencyDecision::Link(command) => break command,
                DependencyDecision::LinkSnapshot(probes) => {
                    let snapshots = execution.snapshot_link_paths(&probes, checkpoint)?;
                    decision =
                        self.resolve(DependencyRequest::LinkResponse(Box::new(LinkResponse {
                            invocation,
                            snapshots,
                        })))?;
                }
                _ => anyhow::bail!("linker request returned a different dependency decision"),
            }
        };
        execution.declare_outputs(&self.outputs, checkpoint)?;
        execution.run_extended(&command, &self.root, &self.leases, checkpoint)
    }

    // Only the final accepted dependency closure represents successful execution.
    fn observe_successful_inputs(&self, captured: &CapturedExecution) {
        if captured.successful_result().is_some()
            && let Err(error) = self
                .context
                .store
                .defer_successful_input_demand(&self.leases)
        {
            log::warn!("could not observe successful dependency execution demand: {error:#}");
        }
    }

    fn complete(self) -> Result<CompletedDiscovery> {
        let discovery = DependencyDiscovery::from_execution(
            self.requests,
            &self.root,
            self.context
                .spec
                .action_request()?
                .working_producer
                .as_ref(),
            None,
            |id| {
                Ok(self
                    .leases
                    .iter()
                    .find(|lease| lease.id() == id)
                    .context("missing discovery input lease")?
                    .manifest())
            },
        )?;
        let mut final_spec = self.context.spec.with_link_outputs(&self.outputs)?;
        final_spec.root = self.root;
        final_spec.resolve_dependencies(None)?;
        Ok((final_spec.action_request()?, discovery))
    }

    pub(super) fn execute(
        mut self,
        observer: ExecutionObserver<'_, impl FnMut(ExecutionPhase)>,
    ) -> Result<(CapturedExecution, CompletedDiscovery)> {
        let spec = self.context.spec;
        ensure!(
            spec.runtime_dependencies == RuntimeDependencies::Static,
            "compiler action must declare its inputs before execution"
        );
        let config = spec
            .late_link
            .as_ref()
            .context("missing linker continuation")?;
        let captured = self.link_only(config, observer)?;
        self.observe_successful_inputs(&captured);
        Ok((captured, self.complete()?))
    }

    fn link_only(
        &mut self,
        config: &LinkContinuation,
        observer: ExecutionObserver<'_, impl FnMut(ExecutionPhase)>,
    ) -> Result<CapturedExecution> {
        let context = self.context;
        let inputs = self.leases.clone();
        let budget = Some(context.store.reserve_staging(0)?);
        execute_with_linker(
            context.spec,
            context.store,
            context.policy,
            &inputs,
            budget,
            self.check,
            observer,
            &mut LiveLinker {
                control: config.control.clone(),
                metadata_limit: self.client.metadata_limit,
                max_requests: usize::try_from(config.max_requests)?,
                resolve: &mut |request, execution, checkpoint| {
                    self.link(request, execution, checkpoint)
                },
            },
        )
    }
}
