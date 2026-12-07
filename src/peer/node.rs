//! Foreground node supervision. The central scheduler is still a separate service.
use anyhow::{Context, Result};
#[cfg(feature = "dist-client")]
use sccache::{
    config::node::{NodeConfig, Submission},
    server::SocketAddr,
};
use sccache::{
    config::{Config, server},
    dist::http::{WorkerService, activation::ListenerActivation},
    server::SubmissionService,
};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

use super::{NativeDispatcher, worker_server};

mod notify;

type Worker = WorkerService<NativeDispatcher>;

#[cfg(feature = "dist-client")]
pub(super) unsafe fn run(command: super::cmdline::NodeCommand) -> Result<i32> {
    use super::cmdline::NodeCommand;
    match command {
        NodeCommand::Start(config, fds) => {
            // SAFETY: executable startup transfers exclusive ownership of listener FDs.
            let activation = unsafe { super::inherited_listeners(&fds)? };
            start(*config, activation)
        }
        NodeCommand::Compose {
            submission,
            socket,
            worker,
            trace_source,
            compiler_cgroup,
        } => compose_config(&submission, socket, &worker, trace_source, compiler_cgroup),
        NodeCommand::StoragePlan {
            reclaim_stopped_views,
            submission,
            worker,
            scheduler,
        } => storage_plan(
            &submission,
            &worker,
            scheduler.as_deref(),
            reclaim_stopped_views,
        ),
        NodeCommand::Validate { submission, worker } => {
            println!("submission={submission} worker={worker}");
            Ok(0)
        }
        NodeCommand::Status {
            config,
            maintenance,
            timeouts,
        } => {
            sccache::config::configure_timeouts(timeouts.as_deref())?;
            super::cluster_status_with_config(*config, maintenance)
        }
    }
}

#[cfg(feature = "dist-client")]
fn storage_plan(
    submission: &Path,
    worker: &Path,
    scheduler: Option<&Path>,
    reclaim_stopped_views: bool,
) -> Result<i32> {
    use sccache::config::{FileConfig, node::WorkerStoragePlan, server, try_read_config_file};
    let client: FileConfig =
        try_read_config_file(submission)?.context("missing submission config")?;
    let worker_config = server::from_path(worker)?.context("missing worker config")?;
    let scheduler_config = scheduler
        .map(|path| {
            sccache::config::scheduler::from_path(path)?.context("missing scheduler config")
        })
        .transpose()?;
    let paths = [Some(submission), Some(worker), scheduler]
        .into_iter()
        .flatten()
        .map(Path::to_path_buf)
        .collect::<Vec<_>>();
    let plan =
        WorkerStoragePlan::from_roles(&client, &worker_config, scheduler_config.as_ref(), &paths)?;
    if reclaim_stopped_views {
        sccache::build_runtime::NativeStore::detach_stopped_views(
            &worker_config.native_worker.directory,
        )?;
    }
    println!("{}", serde_json::to_string(&plan)?);
    Ok(0)
}

#[cfg(feature = "dist-client")]
fn compose_config(
    submission: &Path,
    socket: PathBuf,
    worker: &Path,
    trace_source: Option<sccache::config::node::TraceSource>,
    compiler_cgroup: Option<sccache::config::server::CompilerCgroupWeights>,
) -> Result<i32> {
    use sccache::config::{server, try_read_config_file};
    let mut worker = server::from_path(worker)?.context("missing worker config")?;
    if let Some(weights) = compiler_cgroup {
        let execution = worker
            .native_worker
            .execution
            .as_mut()
            .context("compiler cgroup requires compute capability")?;
        let configured = execution.compiler_cgroup.get_or_insert(weights);
        // Keep explicit CPU and I/O weights, but the selected controller
        // profile decides whether the I/O controller is used at all.
        configured.io = weights
            .io
            .and_then(|default| configured.io.or(Some(default)));
    }
    let config = NodeConfig::compose(
        Submission {
            socket,
            config: try_read_config_file(submission)?.context("missing submission config")?,
        },
        worker,
        trace_source,
    )?;
    println!("{}", toml::to_string_pretty(&config)?);
    Ok(0)
}

#[cfg(feature = "dist-client")]
fn start(config: NodeConfig, activation: ListenerActivation) -> Result<i32> {
    let NodeConfig {
        timeouts,
        submission,
        worker,
        cas_codec,
        traces,
    } = config;
    start_services(
        submission.map(Submission::into_config).transpose()?,
        worker,
        activation,
        timeouts.as_ref(),
        cas_codec.as_deref(),
        traces.as_ref(),
    )
}

pub(super) fn start_worker(
    mut worker: server::Config,
    activation: ListenerActivation,
) -> Result<i32> {
    let timeouts = worker.timeouts.take();
    let cas_codec = worker.cas_codec.take();
    let traces = worker.traces.take();
    start_services(
        None,
        Some(worker),
        activation,
        timeouts.as_ref(),
        cas_codec.as_deref(),
        traces.as_ref(),
    )
}

fn start_services(
    submission: Option<(PathBuf, Config)>,
    worker: Option<server::Config>,
    mut activation: ListenerActivation,
    timeouts: Option<&sccache_timing::Timeouts>,
    cas_codec: Option<&Path>,
    traces: Option<&sccache::latency_trace::TraceConfig>,
) -> Result<i32> {
    #[cfg(not(feature = "dist-client"))]
    anyhow::ensure!(
        submission.is_none(),
        "submission capability requires dist-client"
    );
    let worker_socket = worker
        .as_ref()
        .and_then(|config| activation.take_data(config.public_addr, config.bind_address));
    activation.finish()?;
    sccache::config::configure_timeouts(timeouts)?;
    sccache::config::configure_cas_codec(cas_codec)?;
    sccache::latency_trace::configure(traces)?;
    // The existing network runtime also drives the node listeners, worker
    // dispatch stages and submission brokers. Reserve the former separate
    // network and listener blocking budgets, without a second async reactor.
    let blocking = worker.as_ref().map_or(0, |_| {
        sccache::dist::http::Server::<NativeDispatcher>::required_blocking_threads()
    });
    let runtime = sccache::http_client::initialize_node_runtime(
        blocking.saturating_add(if submission.is_some() { 1024 } else { 512 }),
    )?;
    let stop = CancellationToken::new();
    let mut worker = worker
        .map(|config| worker_server(config)?.prepare(worker_socket, stop.clone()))
        .transpose()?;
    #[cfg(feature = "direct-metrics")]
    let _runtime_metrics = {
        use sccache::telemetry::{RuntimeRole, register_runtime};
        let role = match (submission.is_some(), worker.is_some()) {
            (true, true) => RuntimeRole::Node,
            (true, false) => RuntimeRole::Submission,
            (false, _) => RuntimeRole::Worker,
        };
        register_runtime(role, runtime.handle())
    };
    #[cfg(feature = "direct-metrics")]
    let _worker_metrics = if submission.is_none() {
        sccache::telemetry::spawn_runtime_only(runtime.handle())
    } else {
        None
    };
    #[cfg(feature = "dist-client")]
    let submission = submission
        .map(|(socket, config)| {
            sccache::server::prepare_managed_submission(
                &config,
                &SocketAddr::Unix(socket),
                &runtime,
                worker.as_ref().map(WorkerService::local_content),
            )
        })
        .transpose()?;
    #[cfg(not(feature = "dist-client"))]
    let submission: Option<SubmissionService> = None;
    if let Some(submission) = &submission {
        info!("Node submission listening on {}", submission.bound_addr());
    }
    let result = runtime.block_on(supervise(submission, worker.as_mut(), stop));
    // The process-wide runtime must remain alive while the worker's
    // synchronous destructor drains staging, compilers and publication.
    // The listener has joined admitted HTTP operations; also revoke local
    // content admission before dropping the final dispatcher owner.
    #[cfg(feature = "dist-client")]
    if let Some(worker) = &worker {
        worker.close_local_content();
    }
    drop(worker);
    drop(runtime);
    sccache::latency_trace::flush();
    result?;
    Ok(0)
}

async fn supervise(
    submission: Option<SubmissionService>,
    worker: Option<&mut Worker>,
    stop: CancellationToken,
) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let registration = worker.as_ref().map(|worker| worker.registration());
    let readiness = async {
        if let Some(mut registration) = registration {
            registration
                .wait_for(|registered| *registered)
                .await
                .context("worker stopped before registration")?;
        }
        notify::ready()?;
        stop.cancelled().await;
        Ok::<(), anyhow::Error>(())
    };
    let submission = async {
        if let Some(submission) = submission {
            submission.run(stop.clone()).await
        } else {
            stop.cancelled().await;
            Ok(())
        }
    };
    let worker = async {
        if let Some(worker) = worker {
            worker.run().await
        } else {
            stop.cancelled().await;
            Ok(())
        }
    };
    tokio::pin!(submission, worker, readiness);
    tokio::select! {
        result = &mut readiness => {
            stop.cancel();
            let (submission, worker) = tokio::join!(submission, worker);
            result.and(submission).and(worker)
        }
        result = &mut submission => {
            stop.cancel();
            result.and(worker.await)
        }
        result = &mut worker => {
            stop.cancel();
            result.and(submission.await)
        }
        _ = terminate.recv() => {
            stop.cancel();
            let (submission, worker) = tokio::join!(submission, worker);
            submission.and(worker)
        }
        _ = interrupt.recv() => {
            stop.cancel();
            let (submission, worker) = tokio::join!(submission, worker);
            submission.and(worker)
        }
    }
}
