use super::*;
use sccache::dist::NativeQueueSnapshot;

fn progress(phase: NativeJobPhase, elapsed: Duration, remaining: u64) -> NativeJobProgress {
    NativeJobProgress {
        phase,
        phase_nanoseconds: u64::try_from(elapsed.as_nanos()).unwrap(),
        remaining_input_bytes: remaining,
        remaining_input_blobs: u64::from(remaining != 0),
    }
}

fn publication_start(
    forecast: super::super::WorkerForecast<'_>,
    inputs: &NativeInputBlobs,
    raw: u64,
    contention: f64,
) -> f64 {
    publication_forecast(
        forecast,
        &inputs.clone().into(),
        None,
        DeliveryRates {
            raw,
            archive: forecast
                .placement
                .timing
                .transfer
                .archive_download_bytes_per_second,
            wire_per_mille: 1000,
            contention,
            local: None,
        },
        None,
    )
    .ready_at
}

fn placement() -> NativePlacement {
    let mut placement = NativePlacement {
        queue: NativeQueueSnapshot {
            capacity: 16,
            compiler_slots: 4,
            compiler_active: 0,
            staging_slots: 2,
            publication_slots: 2,
            receipt_credits: 65536,
            jobs: sccache::dist::JobMap::new(),
        },
        timing: sccache::build_runtime::wire::WorkerTiming {
            execution_nanoseconds: 1_000_000_000,
            ..Default::default()
        },
        ..Default::default()
    };
    placement.timing.transfer.raw_request_nanoseconds = 0;
    placement.timing.publication_nanoseconds = 1_000_000_000;
    placement
}

fn start(
    placement: &NativePlacement,
    assigned: &Assignments,
    requested: &NativeInputBlobs,
    cpus: f64,
) -> f64 {
    publication_start(
        super::super::WorkerForecast {
            observed: None,
            capacity: cpus,
            assigned,
            placement,
            recent: &RecentResidency::default(),
            cost: ActionCost::baseline(placement),
        },
        requested,
        100,
        1.0,
    )
}

fn phase_assignments(
    placement: &mut NativePlacement,
    inputs: &NativeInputBlobs,
    phases: impl IntoIterator<Item = (JobId, NativeJobPhase)>,
) -> Assignments {
    phases
        .into_iter()
        .map(|(id, phase)| {
            placement
                .queue
                .jobs
                .insert(id, progress(phase, Duration::ZERO, 0));
            (
                id,
                AssignedNative {
                    #[cfg(feature = "scheduler-dashboard")]
                    dashboard: None,
                    packages: None,
                    inputs: inputs.clone().into(),
                    class: None,
                    cost: None,
                    milestone: None,
                    local_write_rate: None,
                },
            )
        })
        .collect()
}

#[test]
fn transfer_demand_excludes_terminal_and_confirmed_closures_but_counts_unobserved_reservations() {
    let mut placement = placement();
    let resident = ContentId::of(b"resident");
    let staged = ContentId::of(b"staged");
    let backlog = ContentId::of(b"backlog");
    let terminal = ContentId::of(b"terminal");
    let unobserved = ContentId::of(b"unobserved");
    let new = ContentId::of(b"new");
    let mut assigned = phase_assignments(
        &mut placement,
        &NativeInputBlobs::new(),
        [
            (JobId(1), NativeJobPhase::Ready),
            (JobId(2), NativeJobPhase::Staging),
            (JobId(3), NativeJobPhase::Terminal),
            (JobId(4), NativeJobPhase::Staging),
        ],
    );
    for (job, inputs) in [
        (JobId(1), NativeInputBlobs::from([(resident, 10)])),
        (
            JobId(2),
            NativeInputBlobs::from([(staged, 20), (backlog, 30)]),
        ),
        (JobId(3), NativeInputBlobs::from([(terminal, 40)])),
        (JobId(4), NativeInputBlobs::from([(unobserved, 50)])),
    ] {
        assigned.get_mut(&job).unwrap().inputs = inputs.into();
    }
    placement.queue.jobs.insert(
        JobId(2),
        progress(NativeJobPhase::Staging, Duration::ZERO, 50),
    );
    placement.queue.jobs.remove(&JobId(4));
    let recent = RecentResidency::default();
    let warm = sccache::dist::NativeInputClosure::from(NativeInputBlobs::from([(resident, 10)]));
    assert_eq!(
        missing_input_bytes(&assigned, &placement, &recent, &warm),
        0
    );
    assert!(additional_inputs(&assigned, &placement, &recent, &warm).is_empty());
    let cold = sccache::dist::NativeInputClosure::from(NativeInputBlobs::from([
        (resident, 10),
        (staged, 20),
        (terminal, 40),
        (new, 60),
    ]));
    // Existing transfer demand is charged once, the terminal reservation
    // is not a source of residency, and unseen live reservations count.
    assert_eq!(
        missing_input_bytes(&assigned, &placement, &recent, &cold),
        200
    );
    assert_eq!(
        additional_inputs(&assigned, &placement, &recent, &cold),
        NativeInputBlobs::from([(terminal, 40), (new, 60)])
    );
    let unseen = NativeInputBlobs::from([(unobserved, 50)]);
    assert!(additional_inputs(&assigned, &placement, &recent, &unseen.into()).is_empty());
    let confirmed = confirmed_inputs(&assigned, &placement);
    assert!(confirmed.contains(resident, 10));
    for (id, size) in [
        (staged, 20),
        (backlog, 30),
        (terminal, 40),
        (unobserved, 50),
    ] {
        assert!(!confirmed.contains(id, size));
    }
}

#[test]
fn native_pipeline_releases_package_catalog_after_staging() {
    let packages = std::sync::Arc::new(PackageCatalog::default());
    let weak = std::sync::Arc::downgrade(&packages);
    let mut assigned = AssignedNative {
        #[cfg(feature = "scheduler-dashboard")]
        dashboard: None,
        packages: Some(packages),
        inputs: NativeInputBlobs::new().into(),
        class: None,
        cost: None,
        milestone: None,
        local_write_rate: None,
    };
    assigned.release_staging_catalog(NativeJobPhase::Staging);
    assert!(weak.upgrade().is_some());
    assigned.release_staging_catalog(NativeJobPhase::Ready);
    assert!(weak.upgrade().is_none());
}

#[test]
fn native_pipeline_does_not_charge_publication_or_terminal_as_cpu_work() {
    let mut placement = placement();
    let inputs = NativeInputBlobs::new();
    let assigned = phase_assignments(
        &mut placement,
        &inputs,
        [
            (JobId(1), NativeJobPhase::Publishing),
            (JobId(2), NativeJobPhase::Terminal),
        ],
    );
    assert_eq!(start(&placement, &assigned, &inputs, 1.0), 1.0);
    placement.queue.jobs.insert(
        JobId(1),
        progress(NativeJobPhase::Executing, Duration::from_millis(750), 0),
    );
    placement.queue.compiler_active = 1;
    assert_eq!(start(&placement, &assigned, &inputs, 1.0), 1.25);
    placement
        .queue
        .jobs
        .insert(JobId(1), progress(NativeJobPhase::Ready, Duration::ZERO, 0));
    placement.queue.compiler_active = 0;
    assert_eq!(start(&placement, &assigned, &inputs, 1.0), 2.0);
}

#[test]
fn native_pipeline_waits_for_staging_slots_and_reuses_future_content() {
    let mut placement = placement();
    let shared = ContentId::of(b"shared");
    let independent = ContentId::of(b"independent");
    let inputs = NativeInputBlobs::from([(shared, 1_000)]);
    let assigned = Assignments::from([(
        JobId(1),
        AssignedNative {
            #[cfg(feature = "scheduler-dashboard")]
            dashboard: None,
            packages: None,
            inputs: inputs.clone().into(),
            class: None,
            cost: None,
            milestone: None,
            local_write_rate: None,
        },
    )]);
    placement.queue.jobs.insert(
        JobId(1),
        progress(NativeJobPhase::Staging, Duration::ZERO, 200),
    );
    // Two staging slots allow a warm new job to pass a slow download.
    assert_eq!(
        start(&placement, &assigned, &NativeInputBlobs::new(), 2.0),
        1.0
    );
    // A consumer of the same immutable blob waits for the existing transfer,
    // not another 1000-byte transfer. Only 200 bytes remain.
    assert_eq!(start(&placement, &assigned, &inputs, 2.0), 3.0);
    let new = NativeInputBlobs::from([(shared, 1_000), (independent, 100)]);
    assert_eq!(start(&placement, &assigned, &new, 2.0), 4.0);
    placement.queue.staging_slots = 1;
    assert_eq!(
        start(&placement, &assigned, &NativeInputBlobs::new(), 2.0),
        3.0
    );
    // Verified closure overrides a stale or absent Bloom snapshot.
    placement
        .queue
        .jobs
        .insert(JobId(1), progress(NativeJobPhase::Ready, Duration::ZERO, 0));
    assert_eq!(start(&placement, &assigned, &inputs, 2.0), 1.0);
    assert!(confirmed_inputs(&assigned, &placement).contains(shared, 1_000));
}

#[test]
fn confirmed_shared_tree_is_resident_without_flattening_and_expires_with_lease() {
    let mut placement = placement();
    let sdk = (0_u32..8192)
        .map(|index| (ContentId::of(&index.to_le_bytes()), u64::from(index) + 1))
        .collect::<NativeInputBlobs>();
    let sdk_id = ContentId::of(&42_u32.to_le_bytes());
    let mut assigned = phase_assignments(
        &mut placement,
        &sdk,
        [
            (JobId(1), NativeJobPhase::Ready),
            (JobId(2), NativeJobPhase::Staging),
        ],
    );
    let shared = assigned[&JobId(1)].inputs.clone();
    assigned.get_mut(&JobId(2)).unwrap().inputs = shared.clone();
    placement.queue.jobs.insert(
        JobId(2),
        progress(NativeJobPhase::Staging, Duration::ZERO, 10),
    );
    let tree = shared.trees()[0].as_ref();
    let mut recent = RecentResidency::default();
    let confirmed = WorkerResidency::new(&assigned, &placement, &recent);
    assert!(confirmed.contains_tree(tree));
    assert!(confirmed.contains(sdk_id, 43));
    assert!(!confirmed.contains(sdk_id, 44));
    assert!(confirmed.missing(&shared).is_empty());
    let source = ContentId::of(b"new source");
    let requested = sccache::dist::NativeInputClosure::from_trees(vec![
        std::sync::Arc::clone(&shared.trees()[0]),
        std::sync::Arc::new(NativeInputBlobs::from([(source, 123), (sdk_id, 43)])),
    ]);
    assert_eq!(
        confirmed.missing(&requested),
        NativeInputBlobs::from([(source, 123)])
    );
    assert_eq!(
        missing_input_bytes(&assigned, &placement, &recent, &requested),
        123
    );
    assert_eq!(
        additional_inputs(&assigned, &placement, &recent, &requested),
        NativeInputBlobs::from([(source, 123)])
    );
    let forecast = publication_forecast(
        super::super::WorkerForecast {
            observed: None,
            capacity: 4.0,
            assigned: &assigned,
            placement: &placement,
            recent: &recent,
            cost: ActionCost::baseline(&placement),
        },
        &requested,
        None,
        DeliveryRates {
            raw: 1000,
            archive: 1000,
            wire_per_mille: 1000,
            contention: 1.0,
            local: None,
        },
        None,
    );
    assert_eq!(forecast.traffic.wire_bytes, 123);
    assert_eq!(confirmed.confirmed.large.len(), 1);
    assert!(confirmed.confirmed.small.is_empty());
    placement.queue.jobs.insert(
        JobId(1),
        progress(NativeJobPhase::Terminal, Duration::ZERO, 0),
    );
    let cold = WorkerResidency::new(&assigned, &placement, &recent);
    assert!(!cold.contains_tree(tree));
    assert!(!cold.contains(sdk_id, 43));
    recent.record_inputs(&shared, Instant::now());
    let recent = WorkerResidency::new(&assigned, &placement, &recent);
    assert!(recent.contains_tree(tree));
    assert!(recent.missing(&shared).is_empty());
}

#[test]
fn shared_tree_forecast_preserves_overlapping_transfer_dependencies() {
    let mut placement = placement();
    placement.queue.staging_slots = 4;
    let shared = ContentId::of(b"shared sdk");
    let other = ContentId::of(b"other sdk object");
    let unique = ContentId::of(b"unique source");
    let common = NativeInputBlobs::from([(shared, 100), (other, 100)]);
    let mut assigned = phase_assignments(
        &mut placement,
        &common,
        [
            (JobId(1), NativeJobPhase::Staging),
            (JobId(2), NativeJobPhase::Queued),
        ],
    );
    placement.queue.jobs.insert(
        JobId(1),
        progress(NativeJobPhase::Staging, Duration::ZERO, 200),
    );
    placement.queue.jobs.remove(&JobId(2));
    let common_inputs = assigned[&JobId(1)].inputs.clone();
    assigned.get_mut(&JobId(2)).unwrap().inputs = common_inputs;
    let requested = NativeInputBlobs::from([(shared, 100), (unique, 100)]);
    let with_shared = start(&placement, &assigned, &requested, 4.0);
    // The shared closure and a distinct manifest with identical content
    // must produce exactly the same transfer and execution forecast.
    assigned.get_mut(&JobId(2)).unwrap().inputs = common.clone().into();
    assert_eq!(with_shared, start(&placement, &assigned, &requested, 4.0));
    // The shared transfer is paid once, then the candidate's unique
    // bytes are staged. An unrelated warm request can pass the transfers.
    assert_eq!(with_shared, 4.0);
    assert_eq!(
        start(&placement, &assigned, &NativeInputBlobs::new(), 4.0),
        1.0
    );
}

#[test]
fn native_pipeline_predicts_publication_backpressure_separately() {
    let mut placement = placement();
    placement.queue.publication_slots = 1;
    let inputs = NativeInputBlobs::new();
    let assigned = phase_assignments(
        &mut placement,
        &inputs,
        [
            (JobId(1), NativeJobPhase::Publishing),
            (JobId(2), NativeJobPhase::AwaitingPublication),
        ],
    );
    assert_eq!(start(&placement, &assigned, &inputs, 4.0), 2.0);
    placement.queue.publication_slots = 2;
    assert_eq!(start(&placement, &assigned, &inputs, 4.0), 1.0);
}

#[test]
fn native_pipeline_capacity_counts_local_and_unobserved_reservations_once() {
    let mut placement = placement();
    placement.queue.capacity = 3;
    placement
        .queue
        .jobs
        .insert(JobId(1), progress(NativeJobPhase::Ready, Duration::ZERO, 0));
    placement.queue.jobs.insert(
        JobId(2),
        progress(NativeJobPhase::Terminal, Duration::ZERO, 0),
    );
    assert!(placement.queue.valid());
    assert!(placement.queue.has_capacity(std::iter::once(JobId(1))));
    assert!(
        placement
            .queue
            .has_capacity([JobId(1), JobId(3)].into_iter())
    );
    assert!(
        !placement
            .queue
            .has_capacity([JobId(1), JobId(3), JobId(4)].into_iter())
    );
    placement
        .queue
        .jobs
        .get_mut(&JobId(1))
        .unwrap()
        .remaining_input_blobs = 1;
    assert!(!placement.queue.valid());
}

#[test]
fn native_pipeline_counts_untracked_compiler_slots_without_inventing_publication() {
    let mut placement = placement();
    placement.queue.publication_slots = 1;
    let assigned = Assignments::new();
    let inputs = NativeInputBlobs::new();
    placement.queue.compiler_active = 2;
    assert_eq!(start(&placement, &assigned, &inputs, 1.0), 3.0);
    assert_eq!(start(&placement, &assigned, &inputs, 3.0), 1.0);
    assert_eq!(start(&placement, &assigned, &inputs, 2.0), 2.0);
    placement.queue.jobs.insert(
        JobId(1),
        progress(NativeJobPhase::Executing, Duration::ZERO, 0),
    );
    // A real executing job will publish before the candidate. Unlike
    // untracked occupancy, it consumes a known publication slot.
    assert_eq!(start(&placement, &assigned, &inputs, 3.0), 2.0);
    // With independent publication capacity the candidate uses the spare
    // compiler slot immediately, and does not double-count the tracked job.
    placement.queue.publication_slots = 2;
    assert_eq!(start(&placement, &assigned, &inputs, 3.0), 1.0);
    assert_eq!(start(&placement, &assigned, &inputs, 2.0), 2.0);
}

#[test]
fn native_pipeline_counts_orphaned_worker_jobs_until_drained() {
    let mut placement = placement();
    placement.queue.publication_slots = 1;
    let assigned = Assignments::new();
    let inputs = NativeInputBlobs::new();
    placement.queue.jobs.insert(
        JobId(1),
        progress(NativeJobPhase::Executing, Duration::ZERO, 0),
    );
    placement.queue.compiler_active = 1;
    assert_eq!(start(&placement, &assigned, &inputs, 1.0), 2.0);
    placement.queue.jobs.insert(
        JobId(1),
        progress(NativeJobPhase::Terminal, Duration::ZERO, 0),
    );
    placement.queue.compiler_active = 0;
    assert_eq!(start(&placement, &assigned, &inputs, 1.0), 1.0);
}

#[test]
fn native_pipeline_uses_each_reservations_learned_service_time() {
    let mut placement = placement();
    let inputs = NativeInputBlobs::new();
    let large = ActionCost {
        phase: super::super::cost::PhaseCost {
            staging: 0,
            publication: 3_000_000_000,
            commit: 1_000_000_000,
        },
        execution_nanoseconds: 8_000_000_000,
        result_bytes: 400,
    };
    let small = ActionCost {
        phase: crate::peer::placement::cost::PhaseCost::default(),
        execution_nanoseconds: 200_000_000,
        result_bytes: 0,
    };
    let assigned = Assignments::from([(
        JobId(1),
        AssignedNative {
            #[cfg(feature = "scheduler-dashboard")]
            dashboard: None,
            packages: None,
            inputs: inputs.clone().into(),
            class: None,
            cost: Some(large),
            milestone: None,
            local_write_rate: None,
        },
    )]);
    placement.queue.jobs.insert(
        JobId(1),
        progress(NativeJobPhase::Executing, Duration::from_secs(3), 0),
    );
    placement.queue.compiler_active = 1;
    let recent = RecentResidency::default();
    let forecast = super::super::WorkerForecast {
        observed: None,
        capacity: 1.0,
        assigned: &assigned,
        placement: &placement,
        recent: &recent,
        cost: small,
    };
    assert_eq!(publication_start(forecast, &inputs, 100, 1.0), 5.2);
    placement.queue.jobs.insert(
        JobId(1),
        progress(NativeJobPhase::Publishing, Duration::from_secs(1), 0),
    );
    placement.queue.compiler_active = 0;
    placement.queue.publication_slots = 1;
    let forecast = super::super::WorkerForecast {
        observed: None,
        placement: &placement,
        capacity: 4.0,
        assigned: &assigned,
        recent: &recent,
        cost: small,
    };
    assert_eq!(publication_start(forecast, &inputs, 100, 1.0), 3.0);
}

#[test]
fn native_pipeline_charges_warm_preparation_and_publication_without_uploads() {
    let mut placement = placement();
    placement.queue.staging_slots = 1;
    placement.queue.publication_slots = 1;
    let inputs = NativeInputBlobs::new();
    let action = ActionCost {
        phase: super::super::cost::PhaseCost {
            staging: 10_000_000,
            publication: 20_000_000,
            commit: 0,
        },
        execution_nanoseconds: 30_000_000,
        result_bytes: 0,
    };
    let assigned = Assignments::from([(
        JobId(1),
        AssignedNative {
            #[cfg(feature = "scheduler-dashboard")]
            dashboard: None,
            packages: None,
            inputs: inputs.clone().into(),
            class: None,
            cost: Some(action),
            milestone: None,
            local_write_rate: None,
        },
    )]);
    let recent = RecentResidency::default();
    let forecast = super::super::WorkerForecast {
        observed: None,
        capacity: 1.0,
        assigned: &assigned,
        placement: &placement,
        recent: &recent,
        cost: action,
    };
    let pipeline = publication_forecast(
        forecast,
        &inputs.into(),
        None,
        DeliveryRates {
            raw: 100,
            archive: 100,
            wire_per_mille: 1000,
            contention: 1.0,
            local: None,
        },
        None,
    );
    // One staging slot: 10ms per job. One compiler: first runs
    // from 10–40ms, second 40–70ms; first publication 40–60ms.
    assert_eq!(pipeline.inputs_ready_at, 0.020);
    assert_eq!(pipeline.ready_at, 0.070);
    assert_eq!(pipeline.traffic.wire_bytes, 0);
}

#[test]
fn direct_input_is_not_charged_to_scheduler_shared_link() {
    let mut placement = placement();
    placement.timing.transfer.raw_request_nanoseconds = 50_000_000;
    placement.timing.transfer.raw_parallelism = 1;
    let assigned = Assignments::default();
    let recent = RecentResidency::default();
    let direct_id = ContentId::of(b"resident on peer");
    let cold_id = ContentId::of(b"only scheduler");
    let requested = sccache::dist::NativeInputClosure::from(NativeInputBlobs::from([
        (direct_id, 1000),
        (cold_id, 1000),
    ]));
    let forecast = super::super::WorkerForecast {
        observed: None,
        capacity: 4.0,
        assigned: &assigned,
        placement: &placement,
        recent: &recent,
        cost: ActionCost::baseline(&placement),
    };
    let rates = DeliveryRates {
        raw: 1000,
        archive: 1000,
        wire_per_mille: 1000,
        contention: 2.0,
        local: None,
    };
    let baseline = publication_forecast(forecast, &requested, None, rates, None);
    assert_eq!(baseline.traffic.wire_bytes, 2000);
    let unrelated = ContentId::of(b"another queued stage");
    for direct in [
        DirectInputs::from([(direct_id, 10_000)]),
        DirectInputs::from([(direct_id, 10_000), (cold_id, 1000), (unrelated, 20_000)]),
    ] {
        let result = publication_forecast(forecast, &requested, None, rates, Some(&direct));
        assert_eq!(result.traffic.wire_bytes, 1000);
        assert_eq!(result.traffic.direct_bytes, 1000);
        assert_eq!(result.traffic.wire_time, Duration::from_secs(1));
        assert_eq!(result.traffic.direct_time, Duration::from_millis(100));
        // Moving one blob off the contended link saves 2 s minus its 100 ms
        // peer transfer, but both inputs still incur raw request processing.
        let saved = Duration::from_secs_f64(baseline.inputs_ready_at)
            .checked_sub(Duration::from_secs_f64(result.inputs_ready_at));
        assert_eq!(saved, Some(Duration::from_millis(1900)));
    }
}

#[test]
fn local_origin_staging_does_not_consume_network_capacity() {
    let placement = placement();
    let assigned = Assignments::default();
    let recent = RecentResidency::default();
    let requested = sccache::dist::NativeInputClosure::from(NativeInputBlobs::from([(
        ContentId::of(b"cold input"),
        1000,
    )]));
    let forecast = super::super::WorkerForecast {
        observed: None,
        capacity: 4.0,
        assigned: &assigned,
        placement: &placement,
        recent: &recent,
        cost: ActionCost::baseline(&placement),
    };
    let rates = DeliveryRates {
        raw: 100,
        archive: 100,
        wire_per_mille: 1000,
        contention: 3.0,
        local: Some(1000),
    };
    let local = publication_forecast(forecast, &requested, None, rates, None);
    assert_eq!(local.traffic.local_bytes, 1000);
    assert_eq!(local.traffic.local_time, Duration::from_secs(1));
    assert_eq!(local.traffic.wire_bytes, 0);
    let remote = publication_forecast(
        forecast,
        &requested,
        None,
        DeliveryRates {
            local: None,
            ..rates
        },
        None,
    );
    assert_eq!(remote.traffic.wire_bytes, 1000);
    assert_eq!(remote.traffic.local_bytes, 0);
    assert!(local.inputs_ready_at < remote.inputs_ready_at);
}

#[test]
fn queued_local_inputs_keep_local_cost_for_remote_candidates() {
    let placement = placement();
    let local_inputs = NativeInputBlobs::from([(ContentId::of(b"queued local"), 1000)]);
    let remote_inputs = NativeInputBlobs::from([(ContentId::of(b"new remote"), 500)]);
    let assigned = Assignments::from([(
        JobId(1),
        AssignedNative {
            #[cfg(feature = "scheduler-dashboard")]
            dashboard: None,
            packages: None,
            inputs: local_inputs.into(),
            class: None,
            cost: None,
            milestone: None,
            local_write_rate: Some(1000),
        },
    )]);
    let forecast = super::super::WorkerForecast {
        observed: None,
        capacity: 4.0,
        assigned: &assigned,
        placement: &placement,
        recent: &RecentResidency::default(),
        cost: ActionCost::baseline(&placement),
    };
    let rates = DeliveryRates {
        raw: 100,
        archive: 100,
        wire_per_mille: 1000,
        contention: 1.0,
        local: None,
    };
    let result = publication_forecast(forecast, &remote_inputs.into(), None, rates, None);
    assert_eq!(result.traffic.local_bytes, 1000);
    assert_eq!(result.traffic.local_time, Duration::from_secs(1));
    assert_eq!(result.traffic.wire_bytes, 500);
    assert_eq!(result.traffic.wire_time, Duration::from_secs(5));
}

#[test]
fn native_pipeline_forecasts_fifo_by_phase_arrival_not_assignment_order() {
    let inputs = NativeInputBlobs::new();
    for phase in [NativeJobPhase::Ready, NativeJobPhase::AwaitingPublication] {
        let mut placement = placement();
        // Two independent slots. In assignment order, jobs of 2s and 3s
        // run first, followed by the 8s job. In actual arrival order the
        // 8s job came first, so the two smaller jobs share the other slot.
        placement.queue.compiler_slots = 2;
        placement.queue.publication_slots = 2;
        let mut assigned = phase_assignments(
            &mut placement,
            &inputs,
            [(JobId(1), phase), (JobId(2), phase), (JobId(3), phase)],
        );
        for (id, seconds) in [(JobId(1), 2), (JobId(2), 3), (JobId(3), 8)] {
            let ns = seconds * 1_000_000_000;
            assigned.get_mut(&id).unwrap().cost = Some(ActionCost {
                phase: super::super::cost::PhaseCost {
                    publication: if phase == NativeJobPhase::AwaitingPublication {
                        ns
                    } else {
                        0
                    },
                    ..Default::default()
                },
                execution_nanoseconds: ns,
                result_bytes: 0,
            });
        }
        let candidate_execution = if phase == NativeJobPhase::Ready {
            1.0
        } else {
            0.0
        };
        assert_eq!(
            start(&placement, &assigned, &inputs, 2.0),
            3.0 + candidate_execution
        );
        placement
            .queue
            .jobs
            .get_mut(&JobId(3))
            .unwrap()
            .phase_nanoseconds = 2_000_000_000;
        placement
            .queue
            .jobs
            .get_mut(&JobId(1))
            .unwrap()
            .phase_nanoseconds = 1_000_000_000;
        assert_eq!(
            start(&placement, &assigned, &inputs, 2.0),
            5.0 + candidate_execution
        );
    }
}
