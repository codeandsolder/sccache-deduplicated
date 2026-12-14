//! Shared worker continuation for actual compiler and linker dependencies.
use super::{
    ExecutionContext, LeaseCheck, NativeCacheClient, WorkerDelivery, WorkerLease, trace_tree_access,
};
use crate::build_runtime::{
    CapturedExecution, Checkpoint, ExecutionObserver, ExecutionPhase, ExecutionRoot, ExecutionSpec,
    LinkExecution, LinkExit, LinkReply, LiveLinker, TreeId, TreeLease, execute_with_linker,
    wire::{
        ActionRequest, DependencyDecision, DependencyDemand, DependencyDiscovery,
        DependencyInputTransition, DependencyRequest, DependencyResolution, LinkContinuation,
        LinkOutputs, LinkRequest, LinkResponse, RuntimeDependencies, RuntimeSeed,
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
    attempt_root: TreeId,
    outputs: LinkOutputs,
    attempt_outputs: LinkOutputs,
    initial_inputs: BTreeSet<TreeId>,
    leases: Vec<Arc<TreeLease>>,
    requests: Vec<DependencyRequest>,
    approved_seed: Option<RuntimeSeed>,
    reuse_incremental: bool,
    early_request_bytes: u64,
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
            attempt_root: context.spec.root.id,
            outputs: LinkOutputs::new(),
            attempt_outputs: LinkOutputs::new(),
            initial_inputs: context.spec.input_trees(),
            leases: inputs.to_vec(),
            requests: Vec::new(),
            approved_seed: None,
            reuse_incremental: true,
            early_request_bytes: 0,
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
        if matches!(
            resolution.decision,
            DependencyDecision::Preflight { .. }
                | DependencyDecision::Retry
                | DependencyDecision::RetryCold
        ) {
            self.attempt_root = self.root.id;
            self.attempt_outputs = self.outputs.clone();
        }
        self.requests.push(demand.request);
        Ok(resolution.decision)
    }

    async fn request(&mut self, demand: &DependencyDemand) -> Result<DependencyResolution> {
        let resolution = self.wait_resolution(demand).await?;
        resolution.validate(
            demand,
            &self.root,
            self.attempt_root,
            &self.outputs,
            &self.attempt_outputs,
            self.context.spec.runtime_dependencies.observes(),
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
            trace_tree_access(id, &lease, hit)?;
            self.leases.push(lease);
        }
        if !added.is_empty() {
            self.client
                .announce_worker_inputs(self.context.ticket, self.deadline, self.check)
                .await?;
            super::record_worker_input_demand(
                self.context.store,
                &self.leases[first_new..],
                self.delivery.transport,
            )
            .await;
        }
        // An executing attempt owns its own leases. After refinement, no
        // obsolete speculative tree remains pinned by continuation state.
        self.leases.retain(|lease| active.contains(&lease.id()));
        Ok(())
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn approve_early(
        &mut self,
        artifact: &crate::build_runtime::EarlyArtifact,
        receipt: crate::build_runtime::runtime_receipt::RuntimeReceipt,
    ) -> Result<bool> {
        let request = DependencyRequest::EarlyArtifact(Box::new(
            crate::build_runtime::wire::EarlyArtifactProof {
                artifact: artifact.receipt()?,
                receipt,
            },
        ));
        let size = match sccache_binary_codec::encoding()
            .with_limit(self.client.metadata_limit)
            .encoded_size(&request)
        {
            Ok(size) => size,
            Err(sccache_binary_codec::Error::SerializeBufferFull) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let Some(total) = self.early_request_bytes.checked_add(size) else {
            return Ok(false);
        };
        if total
            .checked_add(8)
            .is_none_or(|bytes| bytes > self.client.metadata_limit)
        {
            return Ok(false);
        }
        let DependencyDecision::EarlyArtifact { approved } = self.resolve(request)? else {
            anyhow::bail!("early artifact proof received a different dependency decision");
        };
        self.early_request_bytes = total;
        Ok(approved)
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
        if self.context.spec.runtime_dependencies.observes() {
            if self.root.id != self.attempt_root || self.outputs != self.attempt_outputs {
                // A result from two different immutable namespaces can
                // never be approved. In particular a promoted directory
                // member must not replace an inode visible to live codegen.
                return Ok(LinkReply {
                    status: LinkExit::Restart,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                });
            }
            return execution.run(&command, checkpoint);
        }
        execution.run_extended(&command, &self.root, &self.leases, checkpoint)
    }

    // Only the final accepted dependency closure represents successful execution.
    fn observe_successful_inputs(&self, captured: &CapturedExecution) {
        if captured.successful_result().is_some()
            && let Err(error) = self
                .context
                .store
                .record_successful_input_demand(self.leases.iter().map(Arc::as_ref))
        {
            log::warn!("could not observe successful dependency execution demand: {error:#}");
        }
    }

    fn complete(
        self,
        evidence: Option<crate::build_runtime::ContentId>,
    ) -> Result<CompletedDiscovery> {
        let discovery = DependencyDiscovery::from_execution(
            self.requests,
            &self.root,
            self.context
                .spec
                .action_request()?
                .working_producer
                .as_ref(),
            self.approved_seed,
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
        final_spec.resolve_dependencies(evidence)?;
        Ok((final_spec.action_request()?, discovery))
    }

    pub(super) fn execute(
        mut self,
        observer: ExecutionObserver<'_, impl FnMut(ExecutionPhase)>,
    ) -> Result<(CapturedExecution, CompletedDiscovery)> {
        let spec = self.context.spec;
        match spec.runtime_dependencies {
            RuntimeDependencies::Observe { max_attempts } => self.observed(observer, max_attempts),
            RuntimeDependencies::Static => {
                let config = spec
                    .late_link
                    .as_ref()
                    .context("missing linker continuation")?;
                let captured = self.link_only(config, observer)?;
                self.observe_successful_inputs(&captured);
                Ok((captured, self.complete(None)?))
            }
            RuntimeDependencies::Verified { .. } => {
                anyhow::bail!("verified dependency lookup cannot execute")
            }
        }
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

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn observed(
        mut self,
        observer: ExecutionObserver<'_, impl FnMut(ExecutionPhase)>,
        max_attempts: u32,
    ) -> Result<(CapturedExecution, CompletedDiscovery)> {
        let ExecutionObserver {
            mut phase,
            mut early,
        } = observer;
        let mut spec = self.context.spec.clone();
        let seed = match crate::build_runtime::ObservedIncrementalSeed::select(
            &spec,
            self.context.store,
            self.client.metadata_limit,
        ) {
            Ok(seed) => seed,
            Err(error) => {
                log::warn!("incremental candidate proof unavailable: {error:#}");
                None
            }
        };
        let DependencyDecision::Preflight { reuse } = self.resolve(
            DependencyRequest::Preflight(seed.as_ref().map(|seed| Box::new(seed.proof().clone()))),
        )?
        else {
            anyhow::bail!("runtime preflight received an execution decision");
        };
        self.reuse_incremental = reuse;
        let mut applied_outputs = LinkOutputs::new();
        for _ in 0..max_attempts {
            if applied_outputs != self.outputs {
                spec = self.context.spec.with_link_outputs(&self.outputs)?;
                applied_outputs.clone_from(&self.outputs);
            }
            spec.root = self.root.clone();
            let authorized = seed.as_ref().filter(|_| self.reuse_incremental);
            let early =
                early
                    .as_mut()
                    .map(|observer| crate::build_runtime::EarlyArtifactObserver {
                        outputs: observer.outputs,
                        ready: &mut *observer.ready,
                    });
            let (captured, evidence) =
                self.observed_attempt(&spec, authorized, &mut phase, early)?;
            if let Some(mut captured) = captured {
                self.observe_successful_inputs(&captured);
                let completed =
                    self.complete(Some(evidence.context("missing runtime approval")?))?;
                captured.qualify_incremental(&completed.1)?;
                return Ok((captured, completed));
            }
            ensure!(evidence.is_none(), "approved attempt discarded its result");
            self.reuse_incremental = false;
        }
        anyhow::bail!("runtime dependency closure did not converge within its attempt limit")
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn observed_attempt(
        &mut self,
        spec: &ExecutionSpec,
        incremental_seed: Option<&crate::build_runtime::ObservedIncrementalSeed>,
        phase: impl FnMut(ExecutionPhase),
        mut early: Option<crate::build_runtime::EarlyArtifactObserver<'_>>,
    ) -> Result<(
        Option<CapturedExecution>,
        Option<crate::build_runtime::ContentId>,
    )> {
        use crate::build_runtime::{
            ObservationAttempt, execute_observed, runtime_receipt::RuntimeReceipt,
        };
        use std::{
            cell::{Cell, RefCell},
            process::ExitStatus,
        };
        let active = spec.input_trees();
        let inputs = self
            .leases
            .iter()
            .filter(|lease| active.contains(&lease.id()))
            .cloned()
            .collect::<Vec<_>>();
        let context = self.context;
        let deadline = self.deadline;
        let check = self.check;
        let metadata_limit = self.client.metadata_limit;
        let state = RefCell::new(self);
        let evidence = Cell::new(None);
        let mut resolve = |request: &LinkRequest,
                           execution: &LinkExecution<'_>,
                           checkpoint: &mut Checkpoint<'_>| {
            state.borrow_mut().link(request, execution, checkpoint)
        };
        let mut linker = spec
            .late_link
            .as_ref()
            .map(|config| -> Result<_> {
                Ok(LiveLinker {
                    control: config.control.clone(),
                    metadata_limit,
                    max_requests: usize::try_from(config.max_requests)?,
                    resolve: &mut resolve,
                })
            })
            .transpose()?;
        let mut approve =
            |_: ExitStatus, receipt: RuntimeReceipt, checkpoint: &mut Checkpoint<'_>| {
                checkpoint()?;
                let decision = state
                    .borrow_mut()
                    .resolve(DependencyRequest::Runtime(Box::new(receipt)))?;
                match decision {
                    DependencyDecision::Retry | DependencyDecision::RetryCold => Ok(None),
                    DependencyDecision::Verified {
                        evidence: id,
                        incremental_guard,
                        seed,
                    } => {
                        state.borrow_mut().approved_seed = Some(*seed);
                        evidence.set(Some(id));
                        Ok(Some(incremental_guard))
                    }
                    DependencyDecision::EarlyArtifact { .. }
                    | DependencyDecision::Preflight { .. }
                    | DependencyDecision::Link(_)
                    | DependencyDecision::LinkSnapshot(_) => {
                        anyhow::bail!("runtime receipt received a linker decision")
                    }
                }
            };
        let mut approve_early = |artifact: &crate::build_runtime::EarlyArtifact,
                                 receipt: RuntimeReceipt,
                                 checkpoint: &mut Checkpoint<'_>| {
            checkpoint()?;
            state.borrow_mut().approve_early(artifact, receipt)
        };
        // Reborrow the outer publication callback for this attempt only.
        // Link and approval callbacks borrow the attempt-local state.
        let early = early
            .as_mut()
            .map(|observer| crate::build_runtime::EarlyArtifactObserver {
                outputs: observer.outputs,
                ready: &mut *observer.ready,
            });
        let approve_early = early.is_some().then_some(&mut approve_early as &mut _);
        let captured = execute_observed(
            spec,
            context.store,
            context.policy,
            &inputs,
            || {
                check()?;
                ensure!(
                    Instant::now() < deadline,
                    "runtime dependency execution deadline exceeded"
                );
                Ok(())
            },
            phase,
            ObservationAttempt {
                early,
                approve_early,
                incremental_seed,
                metadata_limit,
                linker: linker.as_mut(),
                approve: &mut approve,
            },
        )?;
        Ok((captured, evidence.get()))
    }

    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    fn observed(
        self,
        _observer: ExecutionObserver<'_, impl FnMut(ExecutionPhase)>,
        _max_attempts: u32,
    ) -> Result<(CapturedExecution, CompletedDiscovery)> {
        anyhow::bail!("runtime observation unsupported on worker ABI")
    }
}
