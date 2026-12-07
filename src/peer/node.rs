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
        } => compose_config(&submission, socket, &worker, trace_source),
        NodeCommand::Validate { submission, worker } => {
            println!("submission={submission} worker={worker}");
            Ok(0)
        }
        NodeCommand::Status(config, timeouts) => {
            sccache::config::configure_timeouts(timeouts.as_deref())?;
            super::cluster_status_with_config(*config)
        }
    }
}

fn compose_config(
    submission: &Path,
    socket: PathBuf,
    worker: &Path,
    trace_source: Option<sccache::config::node::TraceSource>,
) -> Result<i32> {
    use sccache::config::{server, try_read_config_file};
    let config = NodeConfig::compose(
        Submission {
            socket,
            config: try_read_config_file(submission)?.context("missing submission config")?,
        },
        server::from_path(worker)?.context("missing worker config")?,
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
    let submission = submission.map(Submission::into_config).transpose()?;
    let worker_socket = worker
        .as_ref()
        .and_then(|config| activation.take_data(config.public_addr, config.bind_address));
    activation.finish()?;
    sccache::config::configure_timeouts(timeouts.as_ref())?;
    sccache::config::configure_cas_codec(cas_codec.as_deref())?;
    sccache::latency_trace::configure(traces.as_ref())?;
    let stop = CancellationToken::new();
    let mut worker = worker
        .map(|config| worker_server(config)?.prepare(worker_socket, stop.clone()))
        .transpose()?;
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime
        .enable_all()
        .worker_threads(std::cmp::max(20, 2 * sccache::util::num_cpus()));
    if let Some(worker) = &worker {
        runtime.max_blocking_threads(worker.blocking_threads().saturating_add(512));
    }
    let runtime = runtime.build()?;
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
    if let Some(submission) = &submission {
        info!("Node submission listening on {}", submission.bound_addr());
    }
    let result = runtime.block_on(supervise(submission, worker.as_mut(), stop));
    // The dispatcher may have blocking HTTP handlers and synchronous teardown.
    // Keep its owner alive until the runtime and all such handlers are gone.
    drop(runtime);
    drop(worker);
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
    tokio::pin!(submission, worker);
    tokio::select! {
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
