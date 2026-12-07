//! Foreground node supervision. The central scheduler is still a separate service.
use anyhow::{Context, Result};
use sccache::{
    config::node::{NodeConfig, Submission},
    dist::http::{WorkerService, activation::ListenerActivation},
    server::{SocketAddr, SubmissionService},
};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

use super::{NativeDispatcher, worker_server};

mod notify;

type Worker = WorkerService<NativeDispatcher>;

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
        NodeCommand::Migrate { config } => {
            if let Some(replacement) = NodeConfig::migrate(&config)? {
                std::io::Write::write_all(&mut std::io::stdout().lock(), replacement.as_bytes())?;
            }
            Ok(0)
        }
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
            let peer = super::open_worker_peer(
                config.cluster,
                &config.scheduler_url,
                config.scheduler_auth,
            )?;
            super::cluster_status_with_peer(&peer, maintenance)
        }
    }
}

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

fn compose_config(
    submission: &Path,
    socket: PathBuf,
    worker: &Path,
    trace_source: Option<sccache::config::node::TraceSource>,
    compiler_cgroup: Option<sccache::config::server::CompilerCgroupWeights>,
) -> Result<i32> {
    use sccache::config::{server, try_read_config_file};
    let mut worker = server::from_path(worker)?.context("missing worker config")?;
    if let Some(weights) = compiler_cgroup
        && worker.native_worker.execution_cores() > 0
    {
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

fn start(config: NodeConfig, mut activation: ListenerActivation) -> Result<i32> {
    let NodeConfig {
        timeouts,
        submission,
        worker,
        cas_codec,
        traces,
    } = config;
    let (socket, submission_config) = submission.into_config()?;
    let worker_socket = activation.take_data(worker.public_addr, worker.bind_address);
    activation.finish()?;
    sccache::config::configure_timeouts(timeouts.as_ref())?;
    sccache::config::configure_cas_codec(cas_codec.as_deref())?;
    sccache::latency_trace::configure(traces.as_ref())?;
    let blocking = sccache::dist::http::Server::<NativeDispatcher>::required_blocking_threads();
    let runtime = sccache::http_client::initialize_node_runtime(
        std::cmp::max(20, 2 * sccache::util::num_cpus()),
        blocking.saturating_add(1024),
    )?;
    let stop = CancellationToken::new();
    let mut worker = worker_server(worker)?.prepare(worker_socket, stop.clone())?;
    #[cfg(feature = "direct-metrics")]
    let _runtime_metrics = sccache::telemetry::register_runtime(
        sccache::telemetry::RuntimeRole::Node,
        runtime.handle(),
    );
    let submission = sccache::server::prepare_managed_submission(
        &submission_config,
        &SocketAddr::Unix(socket),
        &runtime,
        worker.peer(),
        worker.local_content(),
    )?;
    info!("Node submission listening on {}", submission.bound_addr());
    let result = runtime.block_on(supervise(submission, &mut worker, stop));
    // The process-wide runtime must remain alive while the worker's
    // synchronous destructor drains staging, compilers and publication.
    // The listener has joined admitted HTTP operations; also revoke local
    // content admission before dropping the final dispatcher owner.
    worker.close_local_content();
    drop(worker);
    drop(runtime);
    sccache::latency_trace::flush();
    result?;
    Ok(0)
}

async fn supervise(
    submission: SubmissionService,
    worker: &mut Worker,
    stop: CancellationToken,
) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut registration = worker.registration();
    let readiness = async {
        registration
            .wait_for(|registered| *registered)
            .await
            .context("node stopped before registration")?;
        notify::ready()?;
        stop.cancelled().await;
        Ok::<(), anyhow::Error>(())
    };
    let submission = submission.run(stop.clone());
    let worker = worker.run();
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
