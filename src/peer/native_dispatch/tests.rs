use super::*;
use sccache::{
    build_runtime::{
        BuildPath, CommandSpec, ContentId, ExecutionRoot, ExecutionSpec, SpacePolicy, TreeId,
        TreeMetadata, TreeRecipe, TreeTimestamp,
        wire::{ReceiptClaim, Ticket},
    },
    config::{HTTPUrl, server::NativeWorkerConfig},
};
use std::{collections::BTreeMap, num::NonZeroUsize};

fn worker_config(root: &std::path::Path, url: url::Url) -> NativeWorkerConfig {
    NativeWorkerConfig {
        cache_url: HTTPUrl::from_url(url),
        directory: root.join("store"),
        index_directory: root.join("store"),
        space: SpacePolicy {
            min_available_bytes: 1 << 20,
            target_available_bytes: 2 << 20,
            max_resident_bytes: Some(1 << 30),
            target_resident_bytes: Some(1 << 29),
            max_evictions_per_pass: 8,
            gc_batch: 16,
        },
        request_timeout_secs: 5,
        max_metadata_bytes: 1 << 20,
        execution_cores: None,
        execution: Some(sccache::config::server::NativeExecutionConfig {
            scratch: root.join("scratch"),
            bubblewrap: "/usr/bin/bwrap".into(),
            platform_contract: "dispatch-test".into(),
            renewal_interval_secs: 1,
            execution_timeout_secs: 5,
            max_result_bytes: 1024,
            artifact_grace_secs: 300,
            artifact_grace_bytes: None,
            max_inflight_jobs: NonZeroUsize::new(2),
            priority: None,
            compiler_cgroup: None,
        }),
        package_import: None,
        package_upstreams: BTreeMap::new(),
        package_transfer: sccache::build_runtime::PackageTransferCost::default(),
        replication: sccache::build_runtime::wire::ReplicaPolicy::default(),
    }
}

fn worker(
    root: &std::path::Path,
    url: url::Url,
    peer: Arc<sccache_cluster_identity::PeerCredentials>,
) -> Result<NativeWorker> {
    NativeWorker::new(
        worker_config(root, url),
        sccache::dist::cluster::PeerTransport::new(peer),
    )
}

fn assignment(marker: u8) -> Result<NativeAssignment> {
    Ok(NativeAssignment {
        scheduler_incarnation: 41,
        trace: None,
        estimated_result_bytes: None,
        receiver: None,
        delivery_profile: None,
        recompute: None,
        ticket: Ticket([marker; 32]),
        input_totals: RemainingInputs::default(),
        input_closure: sccache::dist::NativeInputClosure::default(),
        spec: ExecutionSpec {
            unkeyed_environment: std::collections::BTreeSet::new(),
            late_link: None,
            runtime_dependencies: sccache_build::wire::RuntimeDependencies::Static,
            incremental_auxiliary: None,
            rust_argument_offset: None,
            incremental_toolchain: None,
            early_outputs: std::collections::BTreeSet::new(),
            compiler_result: None,
            working_inputs: std::collections::BTreeSet::new(),
            working_producer: None,
            scratch: std::collections::BTreeSet::new(),
            platform: ContentId::of(b"dispatch-test"),
            root: ExecutionRoot {
                id: TreeId([0; 32]),
                recipe: TreeRecipe::union(
                    TreeMetadata {
                        mode: 0o755,
                        modified: TreeTimestamp {
                            seconds: 1,
                            nanoseconds: 0,
                        },
                    },
                    [TreeId([0; 32])],
                ),
            },
            mounts: BTreeMap::new(),
            command: CommandSpec {
                address_space: sccache::build_runtime::AddressSpaceLayout::Inherited,
                argv0: None,
                umask: 0o022,
                stdin: None,
                executable: BuildPath::new(b"/bin/tool".to_vec())?,
                arguments: Vec::new(),
                cwd: BuildPath::new(b"/".to_vec())?,
                environment: BTreeMap::new(),
            },
            outputs: BTreeMap::new(),
        },
    })
}

#[test]
fn assignment_wire_size_is_independent_of_scheduler_blob_count() -> Result<()> {
    let mut assignment = assignment(1)?;
    let inputs = (0_u32..8192)
        .map(|n| (ContentId::of(&n.to_le_bytes()), u64::from(n) + 1))
        .collect::<BTreeMap<_, _>>();
    assignment.input_totals = RemainingInputs::from_blobs(&inputs);
    let codec = sccache_binary_codec::encoding();
    let compact = codec.encode(&assignment)?;
    assignment.input_closure = inputs.into();
    let actual = codec.encode(&assignment)?;
    assert_eq!(actual, compact);
    let decoded: NativeAssignment = codec.decode(&actual)?;
    assert_eq!(decoded.input_totals, assignment.input_totals);
    assert_eq!(
        decoded.spec.action_request()?.input_trees,
        assignment.spec.action_request()?.input_trees
    );
    assert!(decoded.input_closure.iter().next().is_none());
    Ok(())
}

struct RecordingRequester {
    states: mpsc::Sender<(JobId, JobState)>,
    releases: tokio::sync::watch::Receiver<HashSet<JobId>>,
}

struct RecordingSubscription {
    claims: Mutex<HashSet<ReceiptClaim>>,
    releases: tokio::sync::watch::Receiver<HashSet<JobId>>,
}

#[async_trait::async_trait]
impl sccache::dist::ReceiptSubscription for RecordingSubscription {
    async fn update(&self, delta: sccache::build_runtime::wire::ReceiptWatchDelta) -> Result<()> {
        let mut claims = self.claims.lock().unwrap();
        for claim in delta.removed {
            claims.remove(&claim);
        }
        claims.extend(delta.added);
        drop(claims);
        Ok(())
    }

    async fn released(&self) -> Result<Vec<ReceiptClaim>> {
        let mut changes = self.releases.clone();
        loop {
            let released: Vec<_> = self
                .claims
                .lock()
                .unwrap()
                .iter()
                .copied()
                .filter(|claim| changes.borrow().contains(&JobId(claim.job)))
                .collect();
            if !released.is_empty() {
                return Ok(released);
            }
            changes.changed().await?;
        }
    }
}

#[async_trait::async_trait]
impl ServerOutgoing for RecordingRequester {
    async fn open_receipt_subscription(
        &self,
        claims: Vec<ReceiptClaim>,
    ) -> Result<Box<dyn sccache::dist::ReceiptSubscription>> {
        Ok(Box::new(RecordingSubscription {
            claims: Mutex::new(claims.into_iter().collect()),
            releases: self.releases.clone(),
        }))
    }

    async fn do_update_job_state(
        &self,
        id: JobId,
        state: JobState,
    ) -> Result<UpdateJobStateResult> {
        self.states.send((id, state))?;
        Ok(UpdateJobStateResult::Success)
    }
}

fn active_jobs(dispatcher: &NativeDispatcher) -> Vec<JobId> {
    dispatcher
        .snapshot()
        .jobs
        .iter()
        .filter_map(|(&id, job)| job.phase.active().then_some(id))
        .collect()
}

fn terminal(dispatcher: &NativeDispatcher, id: JobId) -> Result<NativeRunResult> {
    let started = Instant::now();
    loop {
        let result = dispatcher.poll(id, NativeRunRequest::Poll)?;
        if !matches!(result, NativeRunResult::Pending(_)) {
            return Ok(result);
        }
        ensure!(
            started.elapsed() < Duration::from_secs(5),
            "dispatcher did not finish"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn asynchronous_stage_pool_bounds_active_tasks_and_drains_on_close() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let runtime = sccache::http_client::io_runtime()?;
    let (sender, receiver) = tokio::sync::mpsc::channel(8);
    let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let pool = spawn_async_pool(runtime, 3, receiver, {
        let gate = Arc::clone(&gate);
        let active = Arc::clone(&active);
        let completed = Arc::clone(&completed);
        move |id| {
            let gate = Arc::clone(&gate);
            let active = Arc::clone(&active);
            let completed = Arc::clone(&completed);
            let started = started.clone();
            async move {
                active.fetch_add(1, Ordering::AcqRel);
                if started.send(id).is_ok()
                    && let Ok(permit) = gate.acquire().await
                {
                    permit.forget();
                    completed.fetch_add(1, Ordering::AcqRel);
                }
                active.fetch_sub(1, Ordering::AcqRel);
            }
        }
    });
    runtime.block_on(async {
        for id in 0..8 {
            sender.send(id).await?;
        }
        drop(sender);
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_secs(5), observed.recv())
                .await?
                .context("stage task did not start")?;
        }
        assert_eq!(active.load(Ordering::Acquire), 3);
        assert!(observed.try_recv().is_err());
        gate.add_permits(8);
        tokio::time::timeout(Duration::from_secs(5), pool).await??;
        assert_eq!(active.load(Ordering::Acquire), 0);
        assert_eq!(completed.load(Ordering::Acquire), 8);
        Ok::<_, anyhow::Error>(())
    })
}

#[test]
fn storage_only_dispatcher_provisions_packages_without_compute() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let DelegationFixture {
        url,
        peer,
        verification_rx,
        stop,
        handle,
        ..
    } = delegation_fixture(directory.path())?;
    let result = (|| -> Result<()> {
        let mut config = worker_config(directory.path(), url);
        config.execution_cores = Some(0);
        config.package_import = Some(sccache::build_runtime::PackageImportLimits {
            retain_original: true,
            max_concurrent_imports: 2,
            max_archive_bytes: 1 << 20,
            max_entries: 100,
            max_expanded_bytes: 4 << 20,
            max_tar_bytes: 5 << 20,
            max_metadata_bytes: 1 << 20,
            decoder_memory_bytes: 512 << 20,
            decoder_timeout_secs: 120,
        });
        let queue = Arc::new(ExecutionQueue::new(config.execution_cores()));
        let dispatcher = NativeDispatcher::new(
            NativeWorker::new(config, sccache::dist::cluster::PeerTransport::new(peer))?,
            queue,
        )?;
        assert_eq!(dispatcher.snapshot(), NativeQueueSnapshot::storage_only());
        assert!(ServerIncoming::package_service(&dispatcher).is_some());
        let capabilities = dispatcher.capabilities();
        assert!(capabilities.native_platform.is_none());
        assert_eq!(
            capabilities.native_placement.queue,
            NativeQueueSnapshot::storage_only()
        );
        assert_eq!(dispatcher.executing_jobs(), 0);
        assert!(dispatcher.native_metadata_limit() > 0);
        assert_eq!(dispatcher.tree_ingress().active_uploads(), 0);
        assert_eq!(
            dispatcher.handle_reconcile_assignments(41, &[], Instant::now())?,
            0
        );
        assert!(!directory.path().join("scratch").exists());
        let (states, _) = mpsc::channel();
        let (_release, releases) = tokio::sync::watch::channel(HashSet::new());
        let requester: Arc<dyn ServerOutgoing> = Arc::new(RecordingRequester { states, releases });
        assert!(
            dispatcher
                .handle_assign_native_job(requester, JobId(1), assignment(1)?)
                .is_err()
        );
        assert!(verification_rx.try_recv().is_err());
        Ok(())
    })();
    let _ = stop.send(());
    handle
        .join()
        .map_err(|_| anyhow::anyhow!("test cache server panicked"))??;
    result
}

#[test]
fn native_dispatcher_assignment_starts_before_poll_but_after_delegation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let DelegationFixture {
        url,
        peer,
        verification_rx,
        mut delegation_tx,
        stop,
        handle,
    } = delegation_fixture(directory.path())?;
    let result = (|| -> Result<()> {
        let queue = Arc::new(ExecutionQueue::new(1));
        let dispatcher =
            NativeDispatcher::new(worker(directory.path(), url, peer)?, Arc::clone(&queue))?;
        let (state_tx, states) = mpsc::channel();
        let (release, releases) = tokio::sync::watch::channel(HashSet::new());
        let requester: Arc<dyn ServerOutgoing> = Arc::new(RecordingRequester {
            states: state_tx,
            releases,
        });
        let first = JobId(1);
        let second = JobId(2);
        let third = JobId(3);
        dispatcher.assign(first, assignment(1)?, Arc::clone(&requester))?;
        // No client status request has been issued.
        assert_eq!(verification_rx.recv_timeout(Duration::from_secs(5))?, first);
        // Replay the accepted assignment while authorization is blocked.
        // A lost response must not enqueue another worker action.
        dispatcher.assign(first, assignment(1)?, Arc::clone(&requester))?;
        assert!(
            dispatcher
                .assign(first, assignment(9)?, Arc::clone(&requester))
                .is_err()
        );
        assert_eq!(dispatcher.snapshot().jobs.len(), 1);
        assert!(verification_rx.try_recv().is_err());
        assert!(states.try_recv().is_err());
        assert_eq!(queue.active(), 0);
        dispatcher.assign(second, assignment(2)?, Arc::clone(&requester))?;
        // Despite one compiler and a blocked first authorization, the
        // second admitted job must be able to begin staging.
        assert_eq!(
            verification_rx.recv_timeout(Duration::from_secs(5))?,
            second
        );
        assert_eq!(dispatcher.snapshot().staging_slots, 2);
        assert_eq!(dispatcher.snapshot().publication_slots, 2);
        assert!(dispatcher.snapshot().valid());
        // Existing reservations remain replayable at full capacity.
        dispatcher.assign(first, assignment(1)?, Arc::clone(&requester))?;
        dispatcher.assign(second, assignment(2)?, Arc::clone(&requester))?;
        assert_eq!(dispatcher.snapshot().jobs.len(), 2);

        assert!(
            dispatcher
                .assign(third, assignment(3)?, Arc::clone(&requester))
                .is_err()
        );
        for id in [first, second] {
            assert_eq!(
                dispatcher.poll(id, NativeRunRequest::Poll)?,
                NativeRunResult::Pending(NativeJobPhase::Queued)
            );
            assert_eq!(
                dispatcher.poll(id, NativeRunRequest::Poll)?,
                NativeRunResult::Pending(NativeJobPhase::Queued)
            );
        }
        assert_eq!(
            active_jobs(&dispatcher).into_iter().collect::<HashSet<_>>(),
            HashSet::from([first, second])
        );
        assert!(
            dispatcher
                .poll(first, NativeRunRequest::Acknowledge)
                .is_err()
        );
        assert!(verification_rx.try_recv().is_err());
        assert!(states.try_recv().is_err());

        verify_cancelled_delegation(
            &dispatcher,
            &requester,
            &verification_rx,
            &states,
            &mut delegation_tx,
        )?;
        verify_stale_heartbeat_delegation(
            &dispatcher,
            &verification_rx,
            &states,
            &mut delegation_tx,
            &queue,
            &release,
        )?;
        verify_scheduler_replacement(&dispatcher, &requester, &verification_rx, &states)?;
        Ok(())
    })();
    let _ = stop.send(());
    handle
        .join()
        .map_err(|_| anyhow::anyhow!("test cache server panicked"))??;
    result
}

struct DelegationFixture {
    url: url::Url,
    peer: Arc<sccache_cluster_identity::PeerCredentials>,
    verification_rx: mpsc::Receiver<JobId>,
    delegation_tx: HashMap<JobId, tokio::sync::oneshot::Sender<u16>>,
    stop: tokio::sync::oneshot::Sender<()>,
    handle: thread::JoinHandle<Result<()>>,
}

fn delegation_fixture(directory: &std::path::Path) -> Result<DelegationFixture> {
    use sccache_cluster_identity::{
        ClusterCa, ClusterListener, EnrollmentAuthority, Identity, PeerConfig, Registry, Role,
        SchedulerEnrollment, TlsCredentials,
    };
    let (verification_tx, verification_rx) = mpsc::channel();
    let mut delegation_tx = HashMap::new();
    let mut delegation_rx = HashMap::new();
    for id in [JobId(1), JobId(2), JobId(3), JobId(4)] {
        let (send, receive) = tokio::sync::oneshot::channel::<u16>();
        delegation_tx.insert(id, send);
        delegation_rx.insert(id, receive);
    }
    let delegation_rx = Mutex::new(delegation_rx);
    // Model a scheduler which holds its admission lock until the worker
    // returns the assignment response. Verification is deliberately blocked.
    let cluster = directory.join("cluster");
    std::fs::create_dir_all(&cluster)?;
    let authority = EnrollmentAuthority::new(
        ClusterCa::open(&cluster.join("ca-key.pem"))?,
        Registry::initialize(&cluster.join("registry.bin"))?,
        7,
    )?;
    let identity = Identity::open(&cluster.join("key.pem"))?;
    let scheduler_id = identity.id()?;
    let leaf = authority.scheduler_certificate(&identity)?;
    let ca_certificate = cluster.join("ca.pem");
    sccache_cluster_identity::publish_trust_anchor(authority.certificate(), &ca_certificate)?;
    let credentials = TlsCredentials::new(
        identity,
        leaf,
        authority.certificate().clone(),
        Role::Scheduler,
    )?;
    let tls = Arc::new(ClusterListener::new(&credentials)?);
    let enrollment = Arc::new(SchedulerEnrollment::new(authority, |role, _, _, token| {
        role == Role::Node && token == "test"
    }));
    let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
    socket.set_nonblocking(true)?;
    let url = url::Url::parse(&format!("https://{}/", socket.local_addr()?))?;
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    let verification = register_delegation_fixture(&tls, verification_tx, delegation_rx)?;
    let renewal = register_renewal_fixture(&tls)?;
    let lifecycle = register_lifecycle_fixture(&tls)?;
    let router = delegation_router();
    let router = tls.scheduler_router(enrollment, router)?;
    let handle = thread::spawn(move || -> Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        rt.block_on(async move {
            let _verification = (verification, renewal, lifecycle);
            let socket = tokio::net::TcpListener::from_std(socket)?;
            loop {
                let (connection, _) = tokio::select! {
                    result = socket.accept() => result?,
                    _ = &mut stopped => return Ok(()),
                };
                let tls = Arc::clone(&tls);
                let router = router.clone();
                tokio::spawn(async move {
                    let _ = tls.serve(connection, router).await;
                });
            }
        })
    });
    let peer = sccache::dist::cluster::open_peer(
        PeerConfig {
            directory: cluster.join("worker"),
            ca_certificate,
            scheduler_id,
        },
        &url,
        Role::Node,
        || Ok("test".into()),
    )?;
    Ok(DelegationFixture {
        url,
        peer,
        verification_rx,
        delegation_tx,
        stop,
        handle,
    })
}

fn register_renewal_fixture(
    tls: &sccache_cluster_identity::ClusterListener,
) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
    use sccache_cluster_identity::Role;
    tls.mesh().register_reliable(
        sccache::build_runtime::wire::MESH_RENEW_LEASE,
        sccache_cluster_identity::mesh::ReliablePolicy::control(),
        |peer, body| async move {
            use sccache::build_runtime::wire::{
                LeaseRenewal, LeaseRenewalFailure, LeaseRenewalRequest,
            };
            let request: LeaseRenewalRequest = sccache_cluster_identity::mesh::decode(&body)?;
            let result = if peer.role == Role::Node
                && matches!(request, LeaseRenewalRequest::Action { job: Some(_), .. })
            {
                Ok(LeaseRenewal {
                    valid_for: Duration::from_secs(60),
                })
            } else {
                Err(LeaseRenewalFailure::Unauthorized)
            };
            sccache_cluster_identity::mesh::encode(&result)
        },
    )
}

fn register_delegation_fixture(
    tls: &sccache_cluster_identity::ClusterListener,
    verification_tx: mpsc::Sender<JobId>,
    delegation_rx: Mutex<HashMap<JobId, tokio::sync::oneshot::Receiver<u16>>>,
) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
    use sccache::build_runtime::wire::{
        DelegationWatch, LeaseRenewalFailure, MESH_WATCH_DELEGATION,
    };
    use sccache_cluster_identity::{
        Role,
        mesh::{decode, encode},
    };
    let delegation_rx = Arc::new(delegation_rx);
    tls.mesh()
        .register(MESH_WATCH_DELEGATION, move |peer, body| {
            let verification_tx = verification_tx.clone();
            let delegation_rx = Arc::clone(&delegation_rx);
            async move {
                ensure!(peer.role == Role::Node, "worker required");
                let watch: DelegationWatch = decode(&body)?;
                let id = JobId(watch.job);
                let receive = delegation_rx
                    .lock()
                    .unwrap()
                    .remove(&id)
                    .context("unknown delegation")?;
                verification_tx.send(id)?;
                let status = receive.await?;
                let result = match status {
                    200 => Ok(()),
                    410 => Err(LeaseRenewalFailure::Expired),
                    _ => Err(LeaseRenewalFailure::Unauthorized),
                };
                encode(&result)
            }
        })
}

fn register_lifecycle_fixture(
    tls: &sccache_cluster_identity::ClusterListener,
) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
    use sccache::build_runtime::wire::{
        ActionLifecycle, ActionLifecycleRequest, LeaseRenewalFailure, MESH_ACTION_LIFECYCLE,
    };
    use sccache_cluster_identity::{
        Role,
        mesh::{ReliablePolicy, decode, encode},
    };
    tls.mesh().register_reliable(
        MESH_ACTION_LIFECYCLE,
        ReliablePolicy::control(),
        |peer, body| async move {
            let request: ActionLifecycleRequest = decode(&body)?;
            let result = if peer.role == Role::Node
                && request.job.is_some()
                && matches!(request.operation, ActionLifecycle::Fail(_))
            {
                Ok(())
            } else {
                Err(LeaseRenewalFailure::Unauthorized)
            };
            encode(&result)
        },
    )
}

fn delegation_router() -> axum::Router {
    axum::Router::new().fallback(|| async { axum::http::StatusCode::CONFLICT })
}

fn verify_cancelled_delegation(
    dispatcher: &NativeDispatcher,
    requester: &Arc<dyn ServerOutgoing>,
    verification_rx: &mpsc::Receiver<JobId>,
    states: &mpsc::Receiver<(JobId, JobState)>,
    delegation_tx: &mut HashMap<JobId, tokio::sync::oneshot::Sender<u16>>,
) -> Result<()> {
    let (first, second, third) = (JobId(1), JobId(2), JobId(3));
    // Cancellation must unwind an outstanding authorization without waiting
    // for the scheduler's blocked assignment transaction to respond.
    assert_eq!(
        dispatcher.reconcile(41, &HashSet::from([first]), Instant::now()),
        1
    );
    assert_eq!(
        states.recv_timeout(Duration::from_secs(5))?,
        (second, JobState::Complete)
    );
    assert_eq!(
        dispatcher.reconcile(41, &HashSet::from([first]), Instant::now()),
        0
    );
    // The late result cannot start the cancelled compiler.
    let _ = delegation_tx
        .remove(&second)
        .context("second authorization")?
        .send(409);
    delegation_tx
        .remove(&first)
        .context("first authorization")?
        .send(200)
        .map_err(|_| anyhow::anyhow!("first authorization lost"))?;
    assert_eq!(
        states.recv_timeout(Duration::from_secs(5))?,
        (first, JobState::Started)
    );
    assert_eq!(
        states.recv_timeout(Duration::from_secs(5))?,
        (first, JobState::Complete)
    );
    assert!(verification_rx.try_recv().is_err());

    for id in [first, second] {
        let failure = terminal(dispatcher, id)?;
        if id == second {
            assert!(
                matches!(&failure, NativeRunResult::LeaseLost { message } if !message.is_empty())
            );
        } else {
            assert!(
                matches!(&failure, NativeRunResult::InfrastructureFailure { message } if !message.is_empty())
            );
        }
        assert_eq!(dispatcher.poll(id, NativeRunRequest::Poll)?, failure);
    }
    assert_eq!(active_jobs(dispatcher), [] as [sccache::dist::JobId; 0]);
    // Lost client ACKs cannot consume execution credits. A replay of the
    // original assignment is still idempotent while its receipt is retained.
    let cutoff = Instant::now();
    dispatcher.assign(third, assignment(3)?, Arc::clone(requester))?;
    assert_eq!(dispatcher.reconcile(41, &HashSet::new(), cutoff), 0);
    dispatcher.assign(first, assignment(1)?, Arc::clone(requester))?;
    assert_eq!(verification_rx.recv_timeout(Duration::from_secs(5))?, third);
    assert!(verification_rx.try_recv().is_err());
    assert!(matches!(
        dispatcher.poll(first, NativeRunRequest::Poll)?,
        NativeRunResult::InfrastructureFailure { .. }
    ));
    for _ in 0..2 {
        assert_eq!(
            dispatcher.poll(first, NativeRunRequest::Acknowledge)?,
            NativeRunResult::Acknowledged
        );
    }
    dispatcher.assign(first, assignment(1)?, Arc::clone(requester))?;
    assert_eq!(
        dispatcher.poll(first, NativeRunRequest::Poll)?,
        NativeRunResult::JobNotFound
    );
    assert!(verification_rx.try_recv().is_err());

    Ok(())
}

fn verify_stale_heartbeat_delegation(
    dispatcher: &NativeDispatcher,
    verification_rx: &mpsc::Receiver<JobId>,
    states: &mpsc::Receiver<(JobId, JobState)>,
    delegation_tx: &mut HashMap<JobId, tokio::sync::oneshot::Sender<u16>>,
    queue: &ExecutionQueue,
    release: &tokio::sync::watch::Sender<HashSet<JobId>>,
) -> Result<()> {
    let (second, third) = (JobId(2), JobId(3));
    // An older heartbeat cannot cancel a new assignment. A scheduler
    // that declines delegation must never observe Started.
    assert!(verification_rx.try_recv().is_err());
    assert!(states.try_recv().is_err());
    verify_terminal_ownership(dispatcher, second, third, release)?;
    delegation_tx
        .remove(&third)
        .context("third authorization")?
        .send(410)
        .map_err(|_| anyhow::anyhow!("third authorization lost"))?;
    assert_eq!(
        states.recv_timeout(Duration::from_secs(5))?,
        (third, JobState::Complete)
    );
    assert!(
        matches!(terminal(dispatcher, third)?, NativeRunResult::LeaseLost { message } if !message.is_empty())
    );
    assert!(states.try_recv().is_err());
    assert_eq!(queue.active(), 0);
    assert_eq!(
        dispatcher.poll(second, NativeRunRequest::Poll)?,
        NativeRunResult::JobNotFound
    );
    Ok(())
}

fn verify_scheduler_replacement(
    dispatcher: &NativeDispatcher,
    requester: &Arc<dyn ServerOutgoing>,
    verification_rx: &mpsc::Receiver<JobId>,
    states: &mpsc::Receiver<(JobId, JobState)>,
) -> Result<()> {
    assert!(matches!(
        dispatcher.poll(JobId(3), NativeRunRequest::Poll)?,
        NativeRunResult::LeaseLost { .. }
    ));
    let active = JobId(4);
    dispatcher.assign(active, assignment(4)?, Arc::clone(requester))?;
    assert_eq!(
        verification_rx.recv_timeout(Duration::from_secs(5))?,
        active
    );
    let cutoff = Instant::now();
    assert!(dispatcher.reconcile(42, &HashSet::new(), cutoff) > 0);
    assert_eq!(terminal(dispatcher, active)?, NativeRunResult::JobNotFound);
    assert_eq!(
        dispatcher.poll(JobId(3), NativeRunRequest::Poll)?,
        NativeRunResult::JobNotFound
    );
    assert!(states.try_recv().is_err());
    assert_eq!(dispatcher.reconcile(42, &HashSet::new(), Instant::now()), 0);
    Ok(())
}

// An arbitrarily old receipt remains readable until its exact owner releases it.
fn verify_terminal_ownership(
    dispatcher: &NativeDispatcher,
    completed: JobId,
    active: JobId,
    release: &tokio::sync::watch::Sender<HashSet<JobId>>,
) -> Result<()> {
    let failure = terminal(dispatcher, completed)?;
    assert!(matches!(&failure, NativeRunResult::LeaseLost { message } if !message.is_empty()));
    let old = Instant::now()
        .checked_sub(sccache_timing::timeouts().worker_result_replay() + Duration::from_secs(1))
        .context("retention timestamp")?;
    {
        let mut reservations = dispatcher.shared.reservations.lock().unwrap();
        let running = reservations
            .active
            .get_mut(&active)
            .context("missing active job")?;
        running.accepted_at = old;
        running.phase_since = old;
        reservations
            .receipts
            .get_mut(&completed)
            .context("missing terminal receipt")?
            .completed_at = old;
        drop(reservations);
    }
    assert_eq!(dispatcher.poll(completed, NativeRunRequest::Poll)?, failure);
    release.send_modify(|released| {
        released.insert(completed);
    });
    sccache::http_client::io_runtime()?.block_on(async {
        let mut changes = dispatcher.shared.queue_changed.subscribe();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if dispatcher.poll(completed, NativeRunRequest::Poll)?
                    == NativeRunResult::JobNotFound
                {
                    return Ok::<(), anyhow::Error>(());
                }
                changes.changed().await?;
            }
        })
        .await?
    })?;
    assert_eq!(
        dispatcher.poll(completed, NativeRunRequest::Poll)?,
        NativeRunResult::JobNotFound
    );
    assert!(matches!(
        dispatcher.poll(active, NativeRunRequest::Poll)?,
        NativeRunResult::Pending(_)
    ));
    assert!(
        dispatcher
            .poll(active, NativeRunRequest::Acknowledge)
            .is_err()
    );
    assert_eq!(
        dispatcher.poll(completed, NativeRunRequest::Acknowledge)?,
        NativeRunResult::Acknowledged
    );
    assert_eq!(
        dispatcher.poll(completed, NativeRunRequest::Poll)?,
        NativeRunResult::JobNotFound
    );
    Ok(())
}

#[test]
fn compound_execution_age_includes_preflight_and_all_sandbox_attempts() {
    use WorkerExecutionEvent::{Admitted, Sandbox};
    let now = Instant::now();
    let (changes, mut observed) = tokio::sync::watch::channel(NativeJobPhase::Ready);
    let mut reservation = Reservation {
        ticket: Ticket([0; 32]),
        scheduler_incarnation: 1,
        orphaned: false,
        declaration: ContentId::of(b"compound action"),
        accepted_at: now,
        phase_since: now,
        remaining: RemainingInputs::default(),
        cancelled: CancellationToken::new(),
        phase: NativeJobPhase::Ready,
        changes,
        trace: None,
    };
    let at = |seconds| now + Duration::from_secs(seconds);
    assert!(reservation.execution_event(Admitted, at(2)));
    assert_eq!(*observed.borrow_and_update(), NativeJobPhase::Executing);
    // Dependency preflight already owns a compiler slot before the first sandbox.
    assert_eq!(reservation.progress(at(4)).phase_nanoseconds, 2_000_000_000);
    for (second, event) in [
        (4, Sandbox(ExecutionPhase::Preparation)),
        (5, Sandbox(ExecutionPhase::Process)),
        (8, Sandbox(ExecutionPhase::Preparation)),
        (9, Sandbox(ExecutionPhase::Process)),
        (12, Sandbox(ExecutionPhase::Capture)),
    ] {
        assert!(!reservation.execution_event(event, at(second)));
        assert_eq!(
            reservation.progress(at(second)).phase,
            NativeJobPhase::Executing
        );
        assert_eq!(
            reservation.progress(at(second)).phase_nanoseconds,
            (second - 2) * 1_000_000_000
        );
        assert!(!observed.has_changed().unwrap());
    }
    assert!(reservation.transition(NativeJobPhase::AwaitingPublication, at(13)));
    assert_eq!(
        *observed.borrow_and_update(),
        NativeJobPhase::AwaitingPublication
    );
    assert_eq!(
        reservation.progress(at(14)).phase_nanoseconds,
        1_000_000_000
    );
}

#[test]
fn completion_reports_are_deadline_ordered_and_reconciliation_preserves_results() -> Result<()> {
    let events = Arc::new(receipt_watch::Journal::default());
    let mut reservations = Reservations::new(1024, 16 * 1024, events);
    let (states, _state_receiver) = mpsc::channel();
    let (_release, releases) = tokio::sync::watch::channel(HashSet::new());
    let owner: Arc<dyn ServerOutgoing> = Arc::new(RecordingRequester { states, releases });
    let started = Instant::now();
    for number in 0..1024_u64 {
        let id = JobId(number);
        assert!(reservations.can_admit(1024));
        reservations.active.insert(
            id,
            Reservation {
                ticket: Ticket([0; 32]),
                scheduler_incarnation: 1,
                orphaned: false,
                declaration: ContentId::of(b"result"),
                accepted_at: started,
                phase_since: started,
                remaining: RemainingInputs::default(),
                cancelled: CancellationToken::new(),
                phase: NativeJobPhase::Executing,
                changes: tokio::sync::watch::channel(NativeJobPhase::Executing).0,
                trace: None,
            },
        );
        reservations.complete(id, Terminal::Stored { failed: false }, Arc::clone(&owner));
        if number < 1022 {
            reservations.reconcile_reporter(id);
        }
    }
    reservations.reset_report();
    let now = Instant::now();
    let (ready, _) = reservations.due_reports(now, 1);
    let (first, generation, _) = ready.into_iter().next().context("missing oldest report")?;
    assert_eq!(first, JobId(1022));
    reservations.retry_report(first, generation, now);
    let (ready, next) = reservations.due_reports(now, 2);
    assert_eq!(
        ready.iter().map(|(id, _, _)| *id).collect::<Vec<_>>(),
        vec![JobId(1023)]
    );
    let retry = next.context("missing retry deadline")?;
    assert!(retry > now);
    reservations.reconcile_reporter(JobId(1023));
    let delta = reservations
        .take_delta(now, NativeQueueSnapshot::storage_only())
        .context("missing mutation report")?;
    assert!(delta.changed.is_empty());
    assert_eq!(
        delta.removed,
        std::collections::BTreeSet::from([JobId(1023)])
    );

    let (ready, _) = reservations.due_reports(retry, 1);
    assert_eq!(ready.first().context("missing retried report")?.0, first);
    reservations.reconcile_reporter(first);
    assert!(reservations.due_reports(retry, 2).0.is_empty());
    assert!(reservations.progress(retry).next().is_none());
    assert!(
        reservations
            .receipts
            .get(&first)
            .and_then(|entry| entry.result.as_ref())
            .is_some()
    );
    assert_eq!(reservations.retire_incarnations(1, retry), 0);
    assert_eq!(reservations.retire_incarnations(2, retry), 1024);
    assert!(reservations.receipts.is_empty());
    Ok(())
}
