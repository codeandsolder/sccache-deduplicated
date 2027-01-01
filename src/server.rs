// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::compiler::{
    CacheCompileContext, CacheControl, CompileResult, Compiler, CompilerArguments, CompilerHasher,
    CompilerKind, Language, get_compiler_info,
};
#[cfg(feature = "dist-client")]
use crate::config;
use crate::config::{CompilerAliases, Config};
use crate::dist;
use crate::jobserver::Client;
use crate::mock_command::{CommandCreatorSync, ProcessCommandCreator};
use crate::protocol::{
    Compile, CompileFinished, CompileOutputChunk, CompileResponse, NamespaceHandshakeInfo, Request,
    Response,
};
use crate::session::CompilationSession;
use crate::util;
use anyhow::Context as _;
use bytes::{Bytes, BytesMut};
#[cfg(windows)]
use fs_err as fs;
use futures::channel::mpsc;
use futures::future::FutureExt;
use futures::{Sink, SinkExt, StreamExt, TryFutureExt, future};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::{self, Write};
use std::marker::Unpin;
#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{ExitStatus, Output};
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    runtime::{Handle, Runtime},
    time,
};
use tokio_util::codec::{Decoder, Encoder, Framed, LengthDelimitedCodec, length_delimited};

use crate::errors::{Error, HttpClientError, ProcessError, Result, anyhow, bail};

mod stats_ingest;
use stats_ingest::{StatsAccumulator, StatsDelta};

type StartupRunner = Box<
    dyn FnOnce(tokio_util::sync::CancellationToken) -> future::BoxFuture<'static, io::Result<()>>
        + Send,
>;

const NONCACHEABLE_LOG_ENV: &str = "SCCACHE_NONCACHEABLE_LOG";

#[derive(Serialize)]
struct NonCacheableRecord {
    schema: u32,
    timestamp_unix_ms: u64,
    reason: String,
    extra_info: Option<String>,
    cwd: String,
    argv: Vec<String>,
}

fn append_noncacheable_record(
    reason: &str,
    extra_info: Option<&str>,
    cwd: &Path,
    cmd: &[OsString],
) {
    let Some(path) = env::var_os(NONCACHEABLE_LOG_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    else {
        return;
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let record = NonCacheableRecord {
        schema: 1,
        timestamp_unix_ms: u64::try_from(now.as_millis()).unwrap_or(u64::MAX),
        reason: reason.to_owned(),
        extra_info: extra_info.map(str::to_owned),
        cwd: cwd.to_string_lossy().into_owned(),
        argv: cmd
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect(),
    };

    let mut encoded = match serde_json::to_vec(&record) {
        Ok(encoded) => encoded,
        Err(error) => {
            warn!("failed to serialize non-cacheable compiler telemetry: {error}");
            return;
        }
    };
    encoded.push(b'\n');

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(error) = std::fs::create_dir_all(parent)
    {
        warn!(
            "failed to create non-cacheable compiler telemetry directory {}: {error}",
            parent.display()
        );
        return;
    }

    let result = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut file| {
            let written = file.write(&encoded)?;
            if written == encoded.len() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!(
                        "short non-cacheable telemetry append: {written}/{} bytes",
                        encoded.len()
                    ),
                ))
            }
        });

    if let Err(error) = result {
        warn!(
            "failed to append non-cacheable compiler telemetry {}: {error}",
            path.display()
        );
    }
}

/// Result of background server startup.
#[derive(Debug, Serialize, Deserialize)]
pub enum ServerStartup {
    /// Server started successfully on `addr`.
    Ok { addr: String },
    /// Server Addr already in suse
    AddrInUse,
    /// Timed out waiting for server startup.
    TimedOut,
    /// Server encountered an error.
    Err { reason: String },
}

/// Get the duration the server should idle for before shutting down.
fn get_idle_timeout() -> Duration {
    // A value of 0 disables idle shutdown entirely.
    env::var("SCCACHE_IDLE_TIMEOUT")
        .ok()
        .and_then(|s| s.parse().ok())
        .map_or_else(
            || sccache_timing::timeouts().daemon_idle(),
            Duration::from_secs,
        )
}

fn notify_server_startup_internal<W: Write>(mut w: W, status: ServerStartup) -> Result<()> {
    util::write_length_prefixed_metadata(&mut w, status)
}

#[cfg(unix)]
fn notify_server_startup(name: Option<&OsString>, status: ServerStartup) -> Result<()> {
    use std::os::unix::net::UnixStream;
    let Some(name) = name else { return Ok(()) };
    debug!("notify_server_startup({status:?})");
    let stream = UnixStream::connect(name)?;
    notify_server_startup_internal(stream, status)
}

#[cfg(windows)]
fn notify_server_startup(name: Option<&OsString>, status: ServerStartup) -> Result<()> {
    use fs::OpenOptions;

    let name = match name {
        Some(s) => s,
        None => return Ok(()),
    };
    let pipe = OpenOptions::new().write(true).read(true).open(name)?;
    notify_server_startup_internal(pipe, status)
}

#[cfg(unix)]
fn get_signal(status: ExitStatus) -> Option<i32> {
    use std::os::unix::prelude::*;
    status.signal()
}
#[cfg(windows)]
fn get_signal(_status: ExitStatus) -> Option<i32> {
    None
}

/// Optional native execution capability, shared directly through the compiler
/// client's Arc. Administrative and compiler-query services need no client.
#[derive(Clone, Default)]
pub struct NativeClient {
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    native: Option<Arc<crate::compiler::NativeCompilerClient>>,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    memo_broker: Option<Arc<shared::digests::Broker>>,
}

impl NativeClient {
    #[cfg(test)]
    fn from_config(config: &Config) -> Self {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if let Some(client) = Self::configured_compiler(config) {
            return Self::from_native(client);
        }
        let _ = config;
        Self::default()
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        any(feature = "dist-server", test)
    ))]
    fn configured_compiler(config: &Config) -> Option<crate::compiler::NativeCompilerClient> {
        let native = config.dist.native.as_ref()?;
        Some(
            crate::compiler::NativeCompilerClient::new(
                native.clone(),
                config.dist.scheduler_url.clone(),
                &config.dist.native_installation_catalogs,
                config.compiler_aliases.clone(),
            )
            .with_provenance_directory(config.dist.native_provenance_directory.clone()),
        )
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[must_use = "the returned client owns native compiler state"]
    pub(crate) fn from_native(client: crate::compiler::NativeCompilerClient) -> Self {
        Self {
            native: Some(Arc::new(client)),
            memo_broker: None,
        }
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(crate) const fn native(&self) -> Option<&Arc<crate::compiler::NativeCompilerClient>> {
        self.native.as_ref()
    }

    async fn status(&self) -> DistInfo {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if let Some(native) = self.native() {
            return native.status().await;
        }
        DistInfo::Disabled("native scheduler not configured".to_string())
    }
}

thread_local! {
    /// `catch_unwind` does not provide panic location, so we store that
    /// information via a panic hook to be used when `catch_unwind`
    /// catches a panic.
    static PANIC_LOCATION: Cell<Option<(String, u32, u32)>> = const { Cell::new(None) };
}

fn install_panic_location_hook() {
    let panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANIC_LOCATION.with(|location| {
            location.set(
                info.location()
                    .map(|loc| (loc.file().to_string(), loc.line(), loc.column())),
            );
        });
        panic_hook(info);
    }));
}

/// Report a startup failure before returning it to the process frontend.
pub(crate) fn report_startup_error<T>(result: Result<T>, notify: Option<&OsString>) -> Result<T> {
    result.inspect_err(|error| {
        if let Err(notification) = notify_server_startup(
            notify,
            ServerStartup::Err {
                reason: format!("{error:#}"),
            },
        ) {
            warn!("could not notify server startup failure: {notification:#}");
        }
    })
}

fn startup_runner<A: crate::net::Acceptor + Send + Sync + 'static>(
    server: SccacheServer<A>,
    bound_addr: SocketAddr,
) -> (SocketAddr, StartupRunner)
where
    A::Socket: 'static,
{
    (
        bound_addr,
        Box::new(move |stop| Box::pin(server.run(stop.cancelled_owned()))),
    )
}

// All submission listeners use the same service policy. Transport-specific
// binding and shared-executor authorization are handled separately.
#[derive(Default)]
pub(crate) struct ServiceSettings {
    compiler_aliases: CompilerAliases,
    compile_limits: CompileLimits,
    connection_limits: ConnectionLimits,
}

impl ServiceSettings {
    pub(crate) fn from_config(config: &Config) -> Self {
        Self {
            compiler_aliases: config.compiler_aliases.clone(),
            compile_limits: config.compile_limits,
            connection_limits: config.connection_limits,
        }
    }
}

fn bind_server(
    addr: &crate::net::SocketAddr,
    runtime: &Runtime,
    client: &Client,
    native_client: NativeClient,
    session: Arc<CompilationSession>,
    config: &Config,
    idle_timeout: Duration,
) -> io::Result<(crate::net::SocketAddr, StartupRunner)> {
    let settings = ServiceSettings::from_config(config);
    #[cfg(target_os = "linux")]
    let shared = shared::for_listener(
        config,
        client,
        addr,
        #[cfg(feature = "dist-client")]
        native_client.memo_broker.clone(),
    )?;

    match addr {
        crate::net::SocketAddr::Net(addr) => {
            trace!("binding TCP {addr}");
            let listener = runtime.block_on(tokio::net::TcpListener::bind(addr))?;
            let server = SccacheServer::<_>::with_listener(
                listener,
                runtime.handle().clone(),
                client,
                native_client,
                session,
                settings,
                idle_timeout,
            );
            let bound_addr = server.try_local_addr()?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "TCP listener has no local address",
                )
            })?;
            Ok(startup_runner(server, bound_addr))
        }
        #[cfg(unix)]
        crate::net::SocketAddr::Unix(path) => {
            trace!("binding unix socket {}", path.display());
            #[cfg(target_os = "linux")]
            if shared.is_some() {
                shared::prepare_listener(path).map_err(io::Error::other)?;
            } else {
                let _ = std::fs::remove_file(path);
            }
            #[cfg(not(target_os = "linux"))]
            let _ = std::fs::remove_file(path);
            let listener = {
                let _guard = runtime.enter();
                tokio::net::UnixListener::bind(path)?
            };
            let server = SccacheServer::<_>::with_listener(
                listener,
                runtime.handle().clone(),
                client,
                native_client,
                session,
                settings,
                idle_timeout,
            );
            #[cfg(target_os = "linux")]
            let server = {
                let mut server = server;
                if let Some(executor) = shared {
                    shared::secure_listener(path, &executor.policy)?;
                    server.connection_capacity = server
                        .service
                        .connection_limits
                        .capacity(executor.capacity());
                    server.shared = Some(executor);
                }
                server
            };
            let bound_addr = server.try_local_addr()?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "Unix listener has no local address",
                )
            })?;
            Ok(startup_runner(server, bound_addr))
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        crate::net::SocketAddr::UnixAbstract(path) => {
            trace!("binding abstract unix socket {}", path.escape_ascii());
            let abstract_addr = std::os::unix::net::SocketAddr::from_abstract_name(path)?;
            let listener = std::os::unix::net::UnixListener::bind_addr(&abstract_addr)?;
            listener.set_nonblocking(true)?;
            let listener = {
                let _guard = runtime.enter();
                tokio::net::UnixListener::from_std(listener)?
            };
            let server = SccacheServer::<_>::with_listener(
                listener,
                runtime.handle().clone(),
                client,
                native_client,
                session,
                settings,
                idle_timeout,
            );
            let bound_addr = server
                .try_local_addr()?
                .unwrap_or_else(|| crate::net::SocketAddr::UnixAbstract(path.clone()));
            Ok(startup_runner(server, bound_addr))
        }
    }
}

fn notify_server_bind_error(notify: Option<&OsString>, error: &io::Error) -> Result<()> {
    if io::ErrorKind::AddrInUse == error.kind() {
        notify_server_startup(notify, ServerStartup::AddrInUse)
    } else if cfg!(windows) && Some(10013) == error.raw_os_error() {
        // 10013 is WSAEACCES and can indicate a Windows port exclusion
        // allocated by winNAT, Hyper-V, or another system component.
        let help = "A Windows port exclusion is blocking use of the configured port.\nTry setting SCCACHE_SERVER_PORT to a new value.";
        notify_server_startup(
            notify,
            ServerStartup::Err {
                reason: format!("{help}\n{error}"),
            },
        )
    } else {
        notify_server_startup(
            notify,
            ServerStartup::Err {
                reason: error.to_string(),
            },
        )
    }
}

/// The address accepted by the in-process server API.
pub use crate::net::SocketAddr;

/// Prepared local submission service; the caller owns its runtime.
pub struct SubmissionService {
    bound_addr: SocketAddr,
    runner: StartupRunner,
}

impl SubmissionService {
    /// Address at which the prepared listener is bound.
    #[must_use = "the bound address identifies the submission endpoint"]
    pub const fn bound_addr(&self) -> &SocketAddr {
        &self.bound_addr
    }

    /// Run the listener and drain its active requests on shutdown.
    /// # Errors
    /// Listener failure or incomplete shutdown.
    pub async fn run(self, stop: tokio_util::sync::CancellationToken) -> Result<()> {
        (self.runner)(stop).await?;
        Ok(())
    }
}

fn prepare_submission(
    config: &Config,
    addr: &SocketAddr,
    runtime: &Runtime,
    idle_timeout: Duration,
    notify: Option<&OsString>,
    native_client: NativeClient,
) -> Result<SubmissionService> {
    install_panic_location_hook();
    let client = Client::new();
    let session = report_startup_error(CompilationSession::from_config(config), notify)?;
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    if let Some(native) = native_client.native() {
        report_startup_error(native.prepare_recovery(), notify)?;
    }
    match bind_server(
        addr,
        runtime,
        &client,
        native_client,
        session,
        config,
        idle_timeout,
    ) {
        Ok((bound_addr, runner)) => Ok(SubmissionService { bound_addr, runner }),
        Err(error) => {
            error!("failed to start server: {error}");
            notify_server_bind_error(notify, &error)?;
            Err(error.into())
        }
    }
}

/// Prepare a managed, persistent submission service for a node runtime.
/// The node must initialize process-wide codec and tracing first.
/// # Errors
/// Missing start authority, invalid configuration or listener setup failure.
#[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
pub fn prepare_managed_submission(
    config: &Config,
    addr: &SocketAddr,
    runtime: &Runtime,
    peer: Arc<sccache_cluster_identity::PeerCredentials>,
    local_content: crate::dist::native::LocalContent,
    observation_store: crate::build_runtime::NativeStore,
) -> Result<SubmissionService> {
    crate::commands::require_server_start_authority()?;
    let client = NativeClient::configured_compiler(config)
        .context("node requires native compiler client")?;
    let client = client.with_node(peer, local_content)?;
    let memo_broker = Arc::new(shared::digests::Broker::managed(
        config.dist.native_installation_catalogs.clone(),
        observation_store,
        &config.dist.native_installation_mounts,
    )?);
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let client = client.with_compiler_probes(Arc::new(
        crate::compiler::probe_memo::ProbeMemo::local_with_store(memo_broker.local_probes()),
    ));
    let mut native = NativeClient::from_native(client);
    native.memo_broker = Some(memo_broker);
    prepare_submission(config, addr, runtime, Duration::ZERO, None, native)
}

/// Start an sccache server, listening on `addr`.
///
/// Spins an event loop handling client connections until a client
/// requests a shutdown.
///
/// # Errors
///
/// Returns an error if session initialization, listener setup, or the
/// server runtime fails.
pub fn start_server(
    config: &Config,
    addr: &crate::net::SocketAddr,
    runtime: &Runtime,
) -> Result<()> {
    let notify = env::var_os("SCCACHE_STARTUP_NOTIFY");
    report_startup_error(
        (|| {
            anyhow::ensure!(
                config.dist.native.is_none() && config.dist.native_installation_mounts.is_empty(),
                "native submission and managed installations require a unified node (--peer node)"
            );
            info!("start_server: {addr}");
            crate::config::configure_cas_codec(config.dist.cas_codec.as_deref(), runtime.handle())?;
            crate::latency_trace::configure(config.traces.as_ref())?;
            Ok(())
        })(),
        notify.as_ref(),
    )?;

    #[cfg(feature = "direct-metrics")]
    let _runtime_metrics = crate::telemetry::register_runtime(
        crate::telemetry::RuntimeRole::Submission,
        runtime.handle(),
    );
    let service = prepare_submission(
        config,
        addr,
        runtime,
        get_idle_timeout(),
        notify.as_ref(),
        NativeClient::default(),
    )?;
    info!("server started, listening on {}", service.bound_addr());
    notify_server_startup(
        notify.as_ref(),
        ServerStartup::Ok {
            addr: service.bound_addr().to_string(),
        },
    )?;
    let result = runtime.block_on(service.run(tokio_util::sync::CancellationToken::new()));
    crate::latency_trace::flush();
    result
}

pub struct SccacheServer<A: crate::net::Acceptor, C: CommandCreatorSync = ProcessCommandCreator> {
    listener: A,
    rx: mpsc::Receiver<ServerMessage>,
    timeout: Duration,
    service: SccacheService<C>,
    wait: WaitUntilZero,
    connection_capacity: usize,
    #[cfg(target_os = "linux")]
    shared: Option<Arc<shared::SharedExecutor>>,
}

impl<C: CommandCreatorSync> SccacheServer<tokio::net::TcpListener, C> {
    /// Create a TCP sccache server bound to `port`.
    ///
    /// # Errors
    ///
    /// Returns an error if the address cannot be represented as a network address
    /// or the TCP listener cannot be bound.
    pub fn new(
        port: u16,
        runtime: &Runtime,
        client: &Client,
        native_client: NativeClient,
        session: Arc<CompilationSession>,
        compiler_aliases: CompilerAliases,
        compile_limits: CompileLimits,
    ) -> Result<Self> {
        let addr = crate::net::SocketAddr::with_port(port);
        let net_addr = addr
            .as_net()
            .ok_or_else(|| anyhow!("TCP server address unexpectedly was not a network address"))?;
        let listener = runtime.block_on(tokio::net::TcpListener::bind(net_addr))?;

        Ok(Self::with_listener(
            listener,
            runtime.handle().clone(),
            client,
            native_client,
            session,
            ServiceSettings {
                compiler_aliases,
                compile_limits,
                ..ServiceSettings::default()
            },
            get_idle_timeout(),
        ))
    }
}

impl<A: crate::net::Acceptor, C: CommandCreatorSync> SccacheServer<A, C> {
    fn with_listener(
        listener: A,
        pool: Handle,
        client: &Client,
        native_client: NativeClient,
        session: Arc<CompilationSession>,
        settings: ServiceSettings,
        idle_timeout: Duration,
    ) -> Self {
        // The policy is installed before accepting any connections.
        let (tx, rx) = mpsc::channel(1);
        let (wait, info) = WaitUntilZero::new();
        let connection_capacity = settings.connection_limits.capacity(client.capacity());
        let service = SccacheService::new(native_client, session, client, pool, tx, info, settings);

        Self {
            listener,
            rx,
            service,
            timeout: idle_timeout,
            wait,
            connection_capacity,
            #[cfg(target_os = "linux")]
            shared: None,
        }
    }

    /// Configures how long this server will be idle before shutting down.
    pub const fn set_idle_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Returns a reference to a thread pool to run work on
    pub const fn pool(&self) -> &tokio::runtime::Handle {
        &self.service.rt
    }

    /// Returns a reference to the command creator this server will use
    pub const fn command_creator(&self) -> &C {
        &self.service.creator
    }

    /// Returns the port that this server is bound to
    /// # Errors
    ///
    /// Returns an I/O error if the listener cannot report its local address.
    pub fn try_local_addr(&self) -> io::Result<Option<crate::net::SocketAddr>> {
        self.listener.local_addr()
    }

    /// Returns the address that this server is bound to, or `None` if the
    /// listener cannot report it.
    pub fn local_addr(&self) -> Option<crate::net::SocketAddr> {
        self.try_local_addr().ok().flatten()
    }

    /// Runs this server to completion.
    ///
    /// If the `shutdown` future resolves then the server will be shut down,
    /// otherwise the server may naturally shut down if it becomes idle for too
    /// long anyway.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the server listener or runtime loop fails.
    pub async fn run<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future + Send,
        C: Send,
        A: Send + Sync,
        A::Socket: 'static,
    {
        let Self {
            listener,
            rx,
            service,
            timeout,
            wait,
            connection_capacity,
            #[cfg(target_os = "linux")]
            shared,
        } = self;
        #[cfg(all(target_os = "linux", feature = "dist-client"))]
        let _recovery = service.native_client.native().map(|client| {
            tokio_util::task::AbortOnDropHandle::new(
                service.rt.spawn(Arc::clone(client).watch_scheduler()),
            )
        });
        #[cfg(all(target_os = "linux", feature = "dist-client"))]
        let _live_traces = crate::latency_trace::instance()
            .zip(service.native_client.native())
            .map(|(instance, client)| {
                tokio_util::task::AbortOnDropHandle::new(service.rt.spawn(
                    Arc::clone(&service.activities).report_live(Arc::clone(client), instance),
                ))
            });
        #[cfg(all(target_os = "linux", feature = "direct-metrics"))]
        let _admission_metrics = shared
            .as_ref()
            .and_then(|executor| executor.register_admission_metrics());
        #[cfg(feature = "direct-metrics")]
        let telemetry_task = crate::telemetry::spawn(&service.rt, service.clone());

        let mut connections = connection::Connections::new(connection_capacity);
        let connection_shutdown = service.connection_shutdown.clone();
        let active_requests = service.request_activity.subscribe();
        let server = connections.serve(listener, move |socket| {
            let service = service.clone();
            #[cfg(target_os = "linux")]
            let shared = shared.clone();
            async move {
                #[cfg(target_os = "linux")]
                if let Some(executor) = shared {
                    let unix = A::unix_stream(&socket)
                        .context("shared compiler service requires a Unix socket")?;
                    let peer = shared::Peer::capture(unix, &executor.policy.allowed_uids)?;
                    let role = ConnectionRole::SharedPublic {
                        executor,
                        peer: Arc::new(peer),
                    };
                    #[cfg(feature = "dist-client")]
                    {
                        let broker = service.native_client.memo_broker.clone();
                        return service
                            .bind_first_unix(socket, role, broker, A::unix_stream)
                            .await;
                    }
                    #[cfg(not(feature = "dist-client"))]
                    return service.bind_with_role(socket, role).await;
                }
                service.bind_accepted::<A>(socket).await
            }
        });

        // Right now there's a whole bunch of ways to shut down this server for
        // various purposes. These include:
        //
        // 1. The `shutdown` future above.
        // 2. An RPC indicating the server should shut down
        // 3. A period of inactivity (no requests serviced)
        //
        // These are all encapsulated with the future that we're creating below.
        // The idle-shutdown future indicates the RPC or the period of
        // inactivity, and this is then select'd with the `shutdown` future
        // passed to this function.

        let shutdown = shutdown.map(|_| {
            info!("shutting down due to explicit signal");
        });

        let shutdown_idle = async {
            connection::shutdown_or_inactive(rx, active_requests, timeout).await;
            info!("shutting down due to being idle or request");
        };

        let listener_result = futures::select! {
            server = server.fuse() => server,
            _res = shutdown.fuse() => Ok(()),
            _res = shutdown_idle.fuse() => Ok::<_, io::Error>(()),
        };
        connection_shutdown.cancel();

        #[cfg(feature = "direct-metrics")]
        if let Some(task) = telemetry_task {
            task.abort();
            let _ = task.await;
        }

        info!(
            "moving into the shutdown phase now, waiting at most {} seconds \
             for all client requests to complete",
            sccache_timing::timeouts().daemon_shutdown().as_secs()
        );

        // Once our server has shut down either due to inactivity or a manual
        // request we still need to give a bit of time for all active
        // connections to finish. This `wait` future will resolve once all
        // instances of `SccacheService` have been dropped.
        //
        // Note that we cap the amount of time this can take, however, as we
        // don't want to wait *too* long.
        let drained = time::timeout(sccache_timing::timeouts().daemon_shutdown(), async {
            connections.drain().await;
            wait.await;
        })
        .await;
        if drained.is_err() {
            connections.abort().await;
        }
        listener_result?;
        drained?;

        info!("ok, fully shutting down now");

        Ok(())
    }
}

/// Service implementation for sccache
#[derive(Clone)]
pub struct SccacheService<C>
where
    C: Send,
{
    activities: Arc<activity::Registry>,
    compile_limits: CompileLimits,
    connection_limits: ConnectionLimits,
    connection_shutdown: tokio_util::sync::CancellationToken,
    request_activity: connection::RequestActivity,

    /// Server statistics.
    stats: Arc<Mutex<StatsAccumulator>>,

    /// Native execution capability, absent for administrative-only services.
    native_client: NativeClient,

    /// Cache policy of this invocation, inherited by decomposed subcommands.
    cache_control: CacheControl,

    /// Native compilation session.
    session: Arc<CompilationSession>,

    /// Explicit transparent launcher mappings from the local configuration.
    compiler_aliases: Arc<CompilerAliases>,

    /// Task pool for blocking (used mostly for disk I/O-bound tasks) and
    // non-blocking tasks
    rt: tokio::runtime::Handle,

    /// An object for creating commands.
    ///
    /// This is mostly useful for unit testing, where we
    /// can mock this out.
    creator: C,

    /// Message channel used to learn about requests received by this server.
    ///
    /// Note that messages sent along this channel will keep the server alive
    /// (reset the idle timer) and this channel can also be used to shut down
    /// the entire server immediately via a message.
    tx: mpsc::Sender<ServerMessage>,

    /// Information tracking how many services (connected clients) are active.
    /// This field causes [`WaitUntilZero`] to wait until this struct drops.
    _info: ActiveInfo,
}

type SccacheRequest = Message<Request, Body<()>>;
type SccacheResponse = Message<Response, Pin<Box<dyn Future<Output = Result<Response>> + Send>>>;

struct CompilerJob<C: CommandCreatorSync> {
    service: SccacheService<C>,
    compiler: Box<dyn Compiler<C>>,
    hasher: Box<dyn CompilerHasher<C>>,
    command: Vec<OsString>,
    cwd: PathBuf,
    environment: Vec<(OsString, OsString)>,
    launcher_output: (Vec<u8>, Vec<u8>),
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    selected_driver: Option<crate::compiler::wrapper::SelectedDriver>,
    planned: Option<crate::build_runtime::CompilerPlanRequest>,
}

enum PreparedCompile<C: CommandCreatorSync> {
    Ready(Box<SccacheResponse>),
    Job(Box<CompilerJob<C>>),
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    Probe(Box<crate::compiler::DriverProbe>),
}

impl<C: CommandCreatorSync + Clone + Send + Sync + 'static> PreparedCompile<C> {
    fn requires_stdin(&self) -> bool {
        match self {
            Self::Ready(_) => false,
            Self::Job(job) => job.hasher.requires_stdin(),
            #[cfg(all(
                feature = "dist-client",
                target_os = "linux",
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            Self::Probe(probe) => probe.requires_stdin(),
        }
    }

    fn start(self, stdin: Option<Vec<u8>>) -> Result<SccacheResponse> {
        match self {
            Self::Ready(response) => {
                anyhow::ensure!(stdin.is_none(), "unexpected stdin for compiler response");
                Ok(*response)
            }
            #[cfg(all(
                feature = "dist-client",
                target_os = "linux",
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            Self::Probe(probe) => Ok(Message::WithBody(
                Response::Compile(CompileResponse::CompileStarted),
                async move { Ok(Response::CompileFinished(probe.run(stdin).await?)) }.boxed(),
            )),
            Self::Job(job) => {
                let CompilerJob {
                    service,
                    compiler,
                    mut hasher,
                    command,
                    cwd,
                    environment,
                    launcher_output,
                    #[cfg(all(
                        feature = "dist-client",
                        target_os = "linux",
                        target_env = "gnu",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ))]
                    selected_driver,
                    planned,
                } = *job;
                anyhow::ensure!(
                    stdin.is_some() == hasher.requires_stdin(),
                    "missing or unexpected compiler stdin"
                );
                hasher.set_stdin(stdin)?;
                let body = service
                    .start_compile_task(
                        compiler,
                        hasher,
                        command,
                        cwd,
                        environment,
                        planned,
                        #[cfg(all(
                            feature = "dist-client",
                            target_os = "linux",
                            target_env = "gnu",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        ))]
                        selected_driver,
                    )
                    .and_then(move |mut res| async move {
                        let (mut stdout, mut stderr) = launcher_output;
                        if !stdout.is_empty() {
                            stdout.append(&mut res.stdout);
                            res.stdout = stdout;
                        }
                        if !stderr.is_empty() {
                            stderr.append(&mut res.stderr);
                            res.stderr = stderr;
                        }
                        Ok(Response::CompileFinished(res))
                    })
                    .boxed();
                Ok(Message::WithBody(
                    Response::Compile(CompileResponse::CompileStarted),
                    body,
                ))
            }
        }
    }

    fn immediate(response: CompileResponse) -> Self {
        Self::Ready(Box::new(Message::WithoutBody(Response::Compile(response))))
    }
}

/// Messages sent from all services to the main event loop indicating activity.
///
/// Whenever a request is receive a `Request` message is sent which will reset
/// the idle shutdown timer, and otherwise a `Shutdown` message indicates that
/// a server shutdown was requested via an RPC.
#[derive(Debug)]
pub enum ServerMessage {
    /// A message sent whenever a request is received.
    Request,
    /// Message sent whenever a shutdown request is received.
    Shutdown,
}

pub mod activity;
mod connection;
use activity::{CompileLimits, Phase};
pub use connection::ConnectionLimits;
mod namespace;
use namespace::TransferSession;
#[cfg(target_os = "linux")]
pub(crate) mod shared;

enum ConnectionRole {
    Ordinary,
    #[cfg(target_os = "linux")]
    SharedPublic {
        executor: Arc<shared::SharedExecutor>,
        peer: Arc<shared::Peer>,
    },
    #[cfg(target_os = "linux")]
    PrivateExecutor {
        uid: u32,
        #[cfg(feature = "dist-client")]
        native_descriptors: Arc<crate::dist::native::broker::NativeDescriptors>,
    },
}

impl ConnectionRole {
    async fn receive_request(
        &self,
        requests: &mut tokio::sync::mpsc::Receiver<SccacheRequest>,
        limits: ConnectionLimits,
        shutdown: &tokio_util::sync::CancellationToken,
        owns_intermediate: bool,
    ) -> Result<Option<SccacheRequest>> {
        // Private connections are already admitted and owned by their parent
        // compile. They may legitimately be silent during long worker jobs.
        #[cfg(target_os = "linux")]
        if matches!(self, Self::PrivateExecutor { .. }) {
            return Ok(requests.recv().await);
        }
        if owns_intermediate {
            // The mount may spend the entire build using separate IPC
            // connections. Silence on the lease handle is not inactivity.
            return Ok(tokio::select! {
                biased;
                () = shutdown.cancelled() => None,
                request = requests.recv() => request,
            });
        }
        connection::receive_idle(requests, limits.idle_timeout(), shutdown).await
    }

    fn permits(&self, request: &Request) -> bool {
        match self {
            Self::Ordinary => true,
            #[cfg(target_os = "linux")]
            Self::SharedPublic { peer, .. } => match request {
                Request::Compile(_) | Request::GetStats | Request::DistStatus => true,
                #[cfg(feature = "dist-client")]
                Request::DeclaredAction(_) => true,
                Request::Transfer(request) if request.is_intermediate() => true,
                Request::ZeroStats
                | Request::Shutdown
                | Request::ActiveCompiles
                | Request::CancelCompile(_) => peer.uid() == 0,
                _ => false,
            },
            #[cfg(target_os = "linux")]
            Self::PrivateExecutor { .. } => matches!(
                request,
                Request::NamespaceHandshake
                    | Request::Transfer(_)
                    | Request::RecordStats(_)
                    | Request::DistStatus
            ),
        }
    }

    fn authenticate_compile(&self, compile: &mut Compile) {
        #[cfg(target_os = "linux")]
        if let Self::SharedPublic { peer, .. } = self {
            compile.client_pid = peer.pid();
        }
        let _ = compile;
    }
}

impl<C> SccacheService<C>
where
    C: CommandCreatorSync + Clone + Send + Sync + 'static,
{
    async fn dispatch(
        &self,
        req: SccacheRequest,
        transfers: &mut TransferSession,
    ) -> Result<SccacheResponse> {
        trace!("handle_client");
        drop(self.tx.clone().start_send(ServerMessage::Request));
        match req.into_inner() {
            Request::Compile(_)
            | Request::DeclaredAction(_)
            | Request::CompileStdinChunk(_)
            | Request::CompileStdinEnd => {
                bail!("compiler request outside its dedicated connection lifecycle")
            }
            Request::GetStats => {
                debug!("handle_client: get_stats");
                Ok(Message::WithoutBody(Response::Stats(Box::new(
                    self.get_info().await,
                ))))
            }
            Request::DistStatus => {
                debug!("handle_client: dist_status");
                Ok(Message::WithoutBody(Response::DistStatus(
                    self.get_dist_status().await,
                )))
            }
            Request::ZeroStats => {
                debug!("handle_client: zero_stats");
                self.zero_stats().await;
                Ok(Message::WithoutBody(Response::ZeroStats))
            }
            Request::Shutdown => {
                debug!("handle_client: shutdown");
                let info = self.get_info().await;
                let mut tx = self.tx.clone();
                if tx.send(ServerMessage::Shutdown).await.is_err() {
                    debug!("shutdown notification receiver dropped");
                }
                Ok(Message::WithoutBody(Response::ShuttingDown(Box::new(info))))
            }
            Request::NamespaceHandshake => {
                debug!("handle_client: namespace_handshake");
                let info = NamespaceHandshakeInfo {
                    namespace_protocol: crate::protocol::NAMESPACE_PROTOCOL_VERSION,
                    scheduler_endpoint: self.session.scheduler_endpoint().to_owned(),
                    basedirs: self.session.basedirs().to_vec(),
                    transfer_chunk_bytes: transfers.chunk_bytes(),
                    native: transfers.handshake(),
                    #[cfg(all(target_os = "linux", feature = "dist-client"))]
                    compiler_memos: self.native_client.memo_broker.is_some(),
                    #[cfg(not(all(target_os = "linux", feature = "dist-client")))]
                    compiler_memos: false,
                };
                Ok(Message::WithoutBody(Response::NamespaceHandshake(info)))
            }
            Request::Transfer(request) => {
                let result = transfers.handle(request).await;
                Ok(Message::WithoutBody(Response::Transfer(
                    result.map_err(|error| format!("{error:#}")),
                )))
            }
            Request::CompilerMemo { .. } | Request::RetainedDescriptor(_) => {
                bail!("compiler memo requires a dedicated authenticated Unix connection")
            }
            Request::ObserveCompile(_)
            | Request::ObservePhase(_)
            | Request::ObserveFinished(..) => {
                bail!("observation RPC requires a dedicated connection")
            }
            Request::CancelCompile(id) => Ok(Message::WithoutBody(
                Response::CompileCancellationRequested(self.activities.cancel(&id)),
            )),
            Request::ActiveCompiles => Ok(Message::WithoutBody(Response::ActiveCompiles(
                self.activities.snapshots(),
            ))),
            Request::RecordStats(delta) => {
                delta.validate_delta()?;
                self.merge_stats(*delta).await;
                Ok(Message::WithoutBody(Response::RecordStats))
            }
        }
    }
}

impl<C> SccacheService<C>
where
    C: CommandCreatorSync + Clone + Send + Sync + 'static,
{
    #[must_use = "the constructed service owns the compilation session"]
    pub(crate) fn new(
        native_client: NativeClient,
        session: Arc<CompilationSession>,
        client: &Client,
        rt: tokio::runtime::Handle,
        tx: mpsc::Sender<ServerMessage>,
        info: ActiveInfo,
        settings: ServiceSettings,
    ) -> Self {
        Self {
            activities: Arc::default(),
            compile_limits: settings.compile_limits,
            connection_limits: settings.connection_limits,
            connection_shutdown: tokio_util::sync::CancellationToken::new(),
            request_activity: connection::RequestActivity::default(),
            stats: Arc::default(),
            cache_control: CacheControl::Default,
            native_client,
            session,
            compiler_aliases: Arc::new(settings.compiler_aliases),
            rt,
            creator: C::new(client),
            tx,
            _info: info,
        }
    }

    #[must_use = "the constructed service owns the test session"]
    pub fn mock_with_session(session: Arc<CompilationSession>, rt: tokio::runtime::Handle) -> Self {
        let (tx, _) = mpsc::channel(1);
        let (_, info) = WaitUntilZero::new();
        let client = Client::new_num(1);
        Self::new(
            NativeClient::default(),
            session,
            &client,
            rt,
            tx,
            info,
            ServiceSettings::default(),
        )
    }

    async fn bind_accepted<A: crate::net::Acceptor>(self, socket: A::Socket) -> Result<()>
    where
        A::Socket: 'static,
    {
        #[cfg(all(target_os = "linux", feature = "dist-client"))]
        if A::unix_stream(&socket).is_some() {
            let broker = self.native_client.memo_broker.clone();
            return self
                .bind_first_unix(socket, ConnectionRole::Ordinary, broker, A::unix_stream)
                .await;
        }
        self.bind(socket).await
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    async fn bind_first_unix<T>(
        self,
        mut socket: T,
        role: ConnectionRole,
        broker: Option<Arc<shared::digests::Broker>>,
        unix: fn(&T) -> Option<&tokio::net::UnixStream>,
    ) -> Result<()>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        use std::os::fd::AsFd as _;
        use tokio::io::AsyncWriteExt as _;

        // Read exactly the first bounded frame. No buffered framing task
        // exists yet, so an admitted memo channel can take over this same
        // socket without racing a reader or losing ancillary descriptors.
        let first = tokio::select! {
            biased;
            () = self.connection_shutdown.cancelled() => return Ok(()),
            request = tokio::time::timeout(
                self.connection_limits.idle_timeout(),
                crate::ipc::read_async::<Request>(&mut socket),
            ) => request.context("idle request framing deadline exceeded")??,
        };
        let namespace_protocol = match first {
            Request::RetainedDescriptor(request) => {
                return self
                    .serve_retained_descriptor(socket, &role, request, unix)
                    .await;
            }
            Request::CompilerMemo { namespace_protocol }
                if matches!(
                    role,
                    ConnectionRole::Ordinary | ConnectionRole::SharedPublic { .. }
                ) =>
            {
                namespace_protocol
            }
            first => return self.bind_with_initial(socket, role, Some(first)).await,
        };
        let _active = self.request_activity.begin();
        let Some(broker) = broker else {
            socket
                .write_all(&crate::ipc::frame(&Response::CompilerMemoUnavailable)?)
                .await?;
            return Ok(());
        };
        let scope = if namespace_protocol == crate::protocol::NAMESPACE_PROTOCOL_VERSION {
            match &role {
                ConnectionRole::SharedPublic { peer, .. } => shared::digests::Scope::planner(peer),
                _ => shared::digests::Scope::ordinary(unix(&socket).context("missing Unix peer")?),
            }
        } else {
            Err(anyhow!("incompatible compiler memo protocol"))
        };
        let scope = match scope {
            Ok(scope) => scope,
            Err(error) => {
                debug!("compiler memo scope unavailable: {error:#}");
                socket
                    .write_all(&crate::ipc::frame(&Response::CompilerMemoUnavailable)?)
                    .await?;
                return Ok(());
            }
        };
        let stream = std::os::unix::net::UnixStream::from(
            unix(&socket)
                .context("missing Unix peer")?
                .as_fd()
                .try_clone_to_owned()?,
        );
        socket
            .write_all(&crate::ipc::frame(&Response::CompilerMemoReady)?)
            .await?;
        socket.flush().await?;
        drop(socket);
        stream.set_nonblocking(false)?;
        self.serve_ordinary_memo(broker, stream, scope).await
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    async fn serve_retained_descriptor<T>(
        &self,
        mut socket: T,
        role: &ConnectionRole,
        request: crate::protocol::TransferRequest,
        unix: fn(&T) -> Option<&tokio::net::UnixStream>,
    ) -> Result<()>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        use crate::build_runtime::descriptor_wire::{self, Mode};
        use crate::protocol::TransferReply;
        use tokio::io::AsyncWriteExt as _;
        let _active = self.request_activity.begin();
        let mut transfers = TransferSession::new(
            crate::protocol::TRANSFER_CHUNK_BYTES,
            &self.native_client,
            role,
        );
        let budget = self.compile_limits.budget(Phase::IdentifyToolchain);
        let work = async { time::timeout(budget, transfers.retained_descriptor(request)).await? };
        tokio::pin!(work);
        let interval = sccache_timing::timeouts().ipc_heartbeat();
        let mut ticker = time::interval_at(time::Instant::now() + interval, interval);
        let result = loop {
            tokio::select! {
                biased;
                () = self.connection_shutdown.cancelled() => return Ok(()),
                result = &mut work => break result,
                _ = ticker.tick() => {
                    time::timeout(sccache_timing::timeouts().ipc_inactivity(), socket.write_all(&crate::ipc::frame(&Response::Heartbeat)?)).await??;
                }
            }
        };
        let (reply, file) = match result {
            Ok(Some(file)) => (
                Ok(TransferReply::ReadStarted(Some(file.metadata()?.len()))),
                Some(file),
            ),
            Ok(None) => (Ok(TransferReply::ReadStarted(None)), None),
            Err(error) => (Err(format!("{error:#}")), None),
        };
        time::timeout(
            sccache_timing::timeouts().ipc_inactivity(),
            socket.write_all(&crate::ipc::frame(&Response::Transfer(reply))?),
        )
        .await??;
        if let Some(file) = file {
            let stream = unix(&socket).context("missing Unix descriptor transport")?;
            time::timeout(sccache_timing::timeouts().ipc_inactivity(), async {
                loop {
                    stream.writable().await?;
                    match stream.try_io(tokio::io::Interest::WRITABLE, || {
                        descriptor_wire::send(stream, &[1], &[&file], Mode::Nonblocking).map_err(
                            |error| {
                                error.downcast_ref::<rustix::io::Errno>().map_or_else(
                                    || std::io::Error::other(error.to_string()),
                                    |errno| std::io::Error::from_raw_os_error(errno.raw_os_error()),
                                )
                            },
                        )
                    }) {
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                        result => return result,
                    }
                }
            })
            .await??;
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    async fn serve_ordinary_memo(
        &self,
        broker: Arc<shared::digests::Broker>,
        stream: std::os::unix::net::UnixStream,
        scope: shared::digests::Scope,
    ) -> Result<()> {
        // A blocking descriptor exchange belongs to this accepted connection.
        // On cancellation/shutdown, close the socket to wake the broker;
        // aborting a spawn_blocking task alone would leak its lifetime.
        struct Disconnect(std::os::unix::net::UnixStream);
        impl Drop for Disconnect {
            fn drop(&mut self) {
                let _ = self.0.shutdown(std::net::Shutdown::Both);
            }
        }
        let _disconnect = Disconnect(stream.try_clone()?);
        let work = tokio::task::spawn_blocking(move || broker.serve(stream, scope));
        tokio::select! {
            biased;
            () = self.connection_shutdown.cancelled() => Ok(()),
            result = work => result.context("ordinary compiler memo broker task failed")?,
        }
    }

    async fn bind<T>(self, socket: T) -> Result<()>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.bind_with_role(socket, ConnectionRole::Ordinary).await
    }

    async fn bind_with_role<T>(self, socket: T, role: ConnectionRole) -> Result<()>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.bind_with_initial(socket, role, None).await
    }

    async fn bind_with_initial<T>(
        self,
        socket: T,
        role: ConnectionRole,
        initial: Option<Request>,
    ) -> Result<()>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let chunk_bytes = crate::protocol::TRANSFER_CHUNK_BYTES;
        let (mut sink, mut stream) = Framed::new(socket, MetadataCodec::new()).split();

        let (reqs_tx, mut reqs_rx) = tokio::sync::mpsc::channel(1);
        if let Some(request) = initial {
            reqs_tx
                .try_send(Message::WithoutBody(request))
                .map_err(|_| anyhow!("initial request queue unavailable"))?;
        }

        // Both halves own the framed socket. Observe the response task as
        // well as the reader: an errored or panicked writer must close the
        // connection even when the peer is still waiting for its response.
        // Conversely, a disconnected reader drops the abort-on-drop writer
        // and all of its pending compiler futures.
        let mut handler = util::spawn(async move {
            self.serve_connection(&role, &mut reqs_rx, &mut sink, chunk_bytes)
                .await
        });

        let reader = async {
            while let Some(req) = stream.next().await {
                reqs_tx
                    .send(req?)
                    .await
                    .map_err(|_| anyhow!("response handler terminated"))?;
            }
            Ok::<_, Error>(())
        };
        tokio::select! {
            biased;
            result = &mut handler => result.context("response handler task failed")?,
            result = reader => result,
        }
    }

    async fn serve_connection<S>(
        &self,
        role: &ConnectionRole,
        requests: &mut tokio::sync::mpsc::Receiver<SccacheRequest>,
        sink: &mut S,
        chunk_bytes: usize,
    ) -> Result<()>
    where
        S: Sink<Frame<Response, Response>, Error = Error> + Unpin,
    {
        let mut next = match role
            .receive_request(
                requests,
                self.connection_limits,
                &self.connection_shutdown,
                false,
            )
            .await?
        {
            Some(Message::WithoutBody(Request::ObserveCompile(identity)))
                if matches!(role, ConnectionRole::Ordinary) =>
            {
                let _active = self.request_activity.begin();
                return self.serve_observer(identity, requests, sink).await;
            }
            first => first,
        };
        // Keep the daemon-wide idle clock stopped for as long as the
        // connection owns a live build lease, including between RPCs.
        let mut retained_activity = None;
        let mut transfers = TransferSession::new(chunk_bytes, &self.native_client, role);
        while let Some(mut req) = next {
            let active = self.request_activity.begin();
            let Message::WithoutBody(request) = &mut req else {
                bail!("unexpected body in request");
            };
            anyhow::ensure!(
                role.permits(request),
                "request forbidden on shared daemon connection"
            );
            if matches!(request, Request::DeclaredAction(_)) {
                #[cfg(all(target_os = "linux", feature = "dist-client"))]
                {
                    let Message::WithoutBody(Request::DeclaredAction(action)) = req else {
                        unreachable!()
                    };
                    self.serve_declared_action(role, action, sink, requests, chunk_bytes)
                        .await?;
                }
                #[cfg(not(all(target_os = "linux", feature = "dist-client")))]
                bail!("declared commands require Linux native action support");
            } else if let Request::Compile(compile) = request {
                role.authenticate_compile(compile);
                let registration = self.activities.begin(compile);
                let Message::WithoutBody(Request::Compile(compile)) = req else {
                    unreachable!()
                };
                let work = self.prepare_connection_compile(role, compile);
                self.serve_compile(&registration.activity, work, sink, requests, chunk_bytes)
                    .await?;
            } else {
                let budget = transfers.control_budget(
                    request,
                    self.compile_limits.budget(Phase::IdentifyToolchain),
                );
                let Message::WithoutBody(message) =
                    Self::monitor_control(sink, self.dispatch(req, &mut transfers), budget).await?
                else {
                    bail!("unexpected compiler body outside a compile request");
                };
                send_ipc_frame(sink, Frame::Message { message }).await?;
            }
            if transfers.owns_intermediate() && retained_activity.is_none() {
                retained_activity = Some(active);
            } else {
                drop(active);
            }
            next = role
                .receive_request(
                    requests,
                    self.connection_limits,
                    &self.connection_shutdown,
                    retained_activity.is_some(),
                )
                .await?;
        }

        drop(transfers);
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    async fn serve_declared_action<S>(
        &self,
        role: &ConnectionRole,
        mut action: crate::protocol::DeclaredAction,
        sink: &mut S,
        requests: &mut tokio::sync::mpsc::Receiver<SccacheRequest>,
        chunk_bytes: usize,
    ) -> Result<()>
    where
        S: Sink<Frame<Response, Response>, Error = Error> + Unpin,
    {
        anyhow::ensure!(
            action.manifest.is_absolute(),
            "declared command manifest must be absolute"
        );
        match role {
            ConnectionRole::SharedPublic { executor, peer } => {
                drop(self.tx.clone().start_send(ServerMessage::Request));
                action.identity.client_pid = peer.pid();
                let registration = self
                    .activities
                    .register(&action.identity, activity::CompileOwner::Daemon);
                let prepared = PreparedCompile::Ready(Box::new(Arc::clone(executor).response(
                    self.clone(),
                    Arc::clone(peer),
                    shared::Operation::DeclaredAction(action),
                )));
                self.serve_compile(
                    &registration.activity,
                    async { Ok(prepared) },
                    sink,
                    requests,
                    chunk_bytes,
                )
                .await
            }
            ConnectionRole::Ordinary => {
                send_ipc_frame(
                    sink,
                    Frame::Message {
                        message: Response::DeclaredActionClient,
                    },
                )
                .await
            }
            ConnectionRole::PrivateExecutor { .. } => bail!("invalid declared action connection"),
        }
    }

    async fn serve_observer<S>(
        &self,
        identity: crate::protocol::CompileIdentity,
        requests: &mut tokio::sync::mpsc::Receiver<SccacheRequest>,
        sink: &mut S,
    ) -> Result<()>
    where
        S: Sink<Frame<Response, Response>, Error = Error> + Unpin,
    {
        drop(self.tx.clone().start_send(ServerMessage::Request));
        let registration = self
            .activities
            .register(&identity, activity::CompileOwner::Namespace);
        let activity = &registration.activity;
        send_ipc_frame(
            sink,
            Frame::Message {
                message: Response::CompileObserved(activity.snapshot().id),
            },
        )
        .await?;
        while let Some(request) =
            time::timeout(sccache_timing::timeouts().ipc_inactivity(), requests.recv()).await?
        {
            drop(self.tx.clone().start_send(ServerMessage::Request));
            let done = match request {
                Message::WithoutBody(Request::ObservePhase(sample)) => {
                    activity.observe(*sample)?;
                    false
                }
                Message::WithoutBody(Request::ObserveFinished(sample, terminal)) => {
                    activity.observe_finished(*sample, terminal)?;
                    true
                }
                _ => bail!("unexpected request on compile observation connection"),
            };
            if let Some(reason) = activity.snapshot().deadline_error(self.compile_limits) {
                activity.aborted(&reason);
                send_ipc_frame(
                    sink,
                    Frame::Message {
                        message: Response::RequestAborted(reason.clone()),
                    },
                )
                .await?;
                bail!("{reason}");
            }
            send_ipc_frame(
                sink,
                Frame::Message {
                    message: Response::ObservationAccepted,
                },
            )
            .await?;
            if done {
                return Ok(());
            }
        }
        Ok(())
    }

    async fn prepare_connection_compile(
        &self,
        role: &ConnectionRole,
        compile: Compile,
    ) -> Result<PreparedCompile<C>> {
        drop(self.tx.clone().start_send(ServerMessage::Request));
        self.merge_stats(ServerStats {
            compile_requests: 1,
            ..ServerStats::default()
        })
        .await;
        #[cfg(target_os = "linux")]
        if let ConnectionRole::SharedPublic { executor, peer } = role {
            return Ok(PreparedCompile::Ready(Box::new(
                Arc::clone(executor).response(
                    self.clone(),
                    Arc::clone(peer),
                    shared::Operation::Compile(compile),
                ),
            )));
        }
        let _ = role;
        self.prepare_compile(compile).await
    }

    async fn receive_compile_stdin<S>(
        &self,
        activity: &Arc<activity::Activity>,
        sink: &mut S,
        requests: &mut tokio::sync::mpsc::Receiver<SccacheRequest>,
        chunk_bytes: usize,
    ) -> Result<Vec<u8>>
    where
        S: Sink<Frame<Response, Response>, Error = Error> + Unpin,
    {
        anyhow::ensure!(chunk_bytes > 0, "compiler input frame limit is too small");
        send_ipc_frame(
            sink,
            Frame::Message {
                message: Response::Compile(CompileResponse::StdinRequired(u32::try_from(
                    chunk_bytes,
                )?)),
            },
        )
        .await?;
        let mut input = Vec::new();
        loop {
            let request = self
                .monitor_compile(activity, sink, async {
                    requests
                        .recv()
                        .await
                        .context("compiler stdin stream disconnected")
                })
                .await?;
            match request {
                Message::WithoutBody(Request::CompileStdinChunk(chunk)) => {
                    anyhow::ensure!(
                        !chunk.0.is_empty() && chunk.0.len() <= chunk_bytes,
                        "invalid compiler stdin chunk"
                    );
                    input.try_reserve(chunk.0.len())?;
                    input.extend_from_slice(&chunk.0);
                    send_ipc_frame(
                        sink,
                        Frame::Message {
                            message: Response::CompileStdinAck,
                        },
                    )
                    .await?;
                }
                Message::WithoutBody(Request::CompileStdinEnd) => return Ok(input),
                _ => bail!("unexpected request during compiler stdin transfer"),
            }
        }
    }

    async fn serve_compile<S>(
        &self,
        activity: &Arc<activity::Activity>,
        work: impl Future<Output = Result<PreparedCompile<C>>> + Send,
        sink: &mut S,
        requests: &mut tokio::sync::mpsc::Receiver<SccacheRequest>,
        chunk_bytes: usize,
    ) -> Result<()>
    where
        S: Sink<Frame<Response, Response>, Error = Error> + Unpin,
    {
        let result = async {
            let prepared = self
                .monitor_compile(activity, sink, activity::scope(activity, work))
                .await?;
            let stdin = if prepared.requires_stdin() {
                Some(
                    self.receive_compile_stdin(activity, sink, requests, chunk_bytes)
                        .await?,
                )
            } else {
                None
            };
            match activity::scope(activity, async { prepared.start(stdin) }).await? {
                Message::WithoutBody(message) => {
                    activity.outcome(activity::TraceOutcome::Uncacheable);
                    activity.phase(Phase::SendReply);
                    send_ipc_frame(sink, Frame::Message { message }).await?;
                }
                Message::WithBody(message, body) => {
                    send_ipc_frame(sink, Frame::Message { message }).await?;
                    let body = activity::scope(activity, async {
                        util::spawn(activity::inherit(body)).await?
                    });
                    let message = self.monitor_compile(activity, sink, body).await?;
                    let Response::CompileFinished(finished) = message else {
                        bail!("unexpected compiler body response");
                    };
                    activity.finished(&finished);
                    activity.phase(Phase::SendReply);
                    send_compile_output(sink, finished, chunk_bytes).await?;
                }
            }
            Ok::<_, Error>(())
        }
        .await;
        if let Err(error) = result {
            let reason = format!("{error:#}");
            activity.aborted(&reason);
            // The monitored future has been dropped. Some blocking I/O
            // may still finish, so the outcome is explicitly ambiguous.
            if !error.is::<IpcSendFailure>() {
                let _ = send_compile_abort(sink, &reason, chunk_bytes).await;
            }
            return Err(error);
        }
        Ok(())
    }

    async fn monitor_control<F, R, S>(sink: &mut S, work: F, budget: Duration) -> Result<R>
    where
        F: Future<Output = Result<R>> + Send,
        S: Sink<Frame<Response, Response>, Error = Error> + Unpin,
    {
        let mut ticker = time::interval_at(
            time::Instant::now() + sccache_timing::timeouts().ipc_heartbeat(),
            sccache_timing::timeouts().ipc_heartbeat(),
        );
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let deadline = time::sleep(budget);
        tokio::pin!(work, deadline);
        loop {
            tokio::select! {
                biased;
                result = &mut work => return result,
                () = &mut deadline => {
                    let reason = "IPC operation exceeded its deadline; session abandoned";
                    send_ipc_frame(sink, Frame::Message {
                        message: Response::RequestAborted(reason.into()),
                    }).await?;
                    bail!("{reason}");
                }
                _ = ticker.tick() => {
                    send_ipc_frame(sink, Frame::Message { message: Response::Heartbeat }).await?;
                }
            }
        }
    }

    async fn monitor_compile<F, R, S>(
        &self,
        activity: &Arc<activity::Activity>,
        sink: &mut S,
        work: F,
    ) -> Result<R>
    where
        F: Future<Output = Result<R>> + Send,
        S: Sink<Frame<Response, Response>, Error = Error> + Unpin,
    {
        let mut ticker = time::interval_at(
            time::Instant::now() + sccache_timing::timeouts().ipc_heartbeat(),
            sccache_timing::timeouts().ipc_heartbeat(),
        );
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                () = activity.cancellation.cancelled() => {
                    bail!("{}", activity.snapshot().deadline_error(self.compile_limits).unwrap_or_else(|| "compile cancelled".into()));
                }
                result = &mut work => return result,
                _ = ticker.tick() => {
                    let snapshot = activity.snapshot();
                    if let Some(reason) = snapshot.deadline_error(self.compile_limits) {
                        bail!("{reason}");
                    }
                    send_ipc_frame(sink, Frame::Message { message: Response::CompileProgress(Box::new(snapshot)) }).await?;
                }
            }
        }
    }

    /// Get dist status.
    pub(crate) async fn get_dist_status(&self) -> DistInfo {
        self.native_client.status().await
    }

    /// Borrow the native compiler capability without cloning its ownership.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(crate) const fn native_compiler(
        &self,
    ) -> Option<&Arc<crate::compiler::NativeCompilerClient>> {
        self.native_client.native()
    }

    pub(crate) async fn get_info(&self) -> ServerInfo {
        let stats = self.stats.lock().await.current.clone();
        ServerInfo::new(stats, &self.session)
    }

    #[cfg(feature = "direct-metrics")]
    pub(crate) async fn lifetime_info(&self) -> ServerInfo {
        let stats = self.stats.lock().await.lifetime.clone();
        ServerInfo::new(stats, &self.session)
    }

    /// Zero CLI stats without resetting the process lifetime counters.
    async fn zero_stats(&self) {
        self.stats.lock().await.current = ServerStats::default();
    }

    /// Snapshot and reset the current stats (used by client-side processes before exit).
    pub async fn take_stats(&self) -> ServerStats {
        let mut s = self.stats.lock().await;
        std::mem::take(&mut s.current)
    }

    async fn merge_stats(&self, delta: ServerStats) {
        let delta = StatsDelta::new(delta);
        self.stats.lock().await.apply(&delta);
    }

    /// Handle a compile request from a client.
    ///
    /// This will handle a compile request entirely, generating a response with
    /// the initial information and an optional body which will eventually
    /// contain the results of the compilation.
    async fn prepare_compile(&self, compile: Compile) -> Result<PreparedCompile<C>> {
        let exe = PathBuf::from(compile.exe);
        let cmd = compile.args;
        let cwd: PathBuf = compile.cwd.into();
        let mut env_vars = compile.env_vars;
        let planned = compile.planned.map(|plan| *plan);
        if let Some(plan) = &planned {
            plan.validate(&crate::build_runtime::BuildPath::new(
                cwd.as_os_str().as_encoded_bytes().to_vec(),
            )?)?;
        }
        let mut me = self.clone();
        me.cache_control = consume_cache_control(&mut env_vars);

        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if planned.is_none()
            && let Some(client) = me.native_compiler()
            && let Some(probe) = client
                .prepare_driver_probe(
                    exe.clone(),
                    cwd.clone(),
                    &cmd,
                    &env_vars,
                    None,
                    me.cache_control,
                    &me.rt,
                )
                .await?
        {
            return Ok(PreparedCompile::Probe(Box::new(probe)));
        }
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if planned.is_none() && me.native_compiler().is_some() {
            let selected = me.lower_launcher(&exe, &cmd, &cwd, &env_vars).await;
            match selected {
                Ok(Some(job)) => return Ok(PreparedCompile::Job(Box::new(job))),
                Ok(None) => {}
                Err(error) => debug!("compiler launcher remains opaque: {error:#}"),
            }
        }
        let info = me
            .compiler_info(exe.clone(), cwd.clone(), &cmd, &env_vars)
            .await;
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if planned.is_none()
            && let (Some(client), Ok(compiler)) = (me.native_compiler(), &info)
            && let CompilerKind::C(kind) = compiler.kind()
            && let Some(probe) = client
                .prepare_driver_probe(
                    exe,
                    cwd.clone(),
                    &cmd,
                    &env_vars,
                    Some(kind),
                    me.cache_control,
                    &me.rt,
                )
                .await?
        {
            return Ok(PreparedCompile::Probe(Box::new(probe)));
        }
        activity::phase(Phase::ParseArguments);
        Ok(me.check_compiler(info, cmd, cwd, env_vars, planned).await)
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    async fn lower_launcher(
        &self,
        executable: &Path,
        args: &[OsString],
        cwd: &Path,
        environment: &[(OsString, OsString)],
    ) -> Result<Option<CompilerJob<C>>> {
        // Explicit administrator-authorized aliases already have their own
        // contract. Do not execute them or reinterpret an alias on the
        // selected compiler after the actual kernel boundary.
        if self.compiler_aliases.resolve(executable.to_owned())? != executable {
            return Ok(None);
        }
        let client = self.native_compiler().context("missing native compiler")?;
        let Some(selected) = crate::compiler::preparation::limit_detection(
            client,
            crate::compiler::wrapper::select(
                executable.to_owned(),
                args.to_vec(),
                cwd.to_owned(),
                environment.to_vec(),
                &self.rt,
            ),
        )
        .await?
        else {
            return Ok(None);
        };
        let crate::compiler::wrapper::LoweredInvocation {
            driver,
            arguments,
            cwd,
            environment,
            output,
        } = selected;
        debug!(
            "guarded launcher selected compiler {}",
            driver.invoked.display()
        );
        let compiler = crate::compiler::wrapper::scope(
            Some(driver.clone()),
            self.compiler_info_resolved(driver.invoked.clone(), &cwd, &arguments, &environment),
        )
        .await?;
        driver.verify_live()?;
        activity::phase(Phase::ParseArguments);
        let CompilerArguments::Ok(hasher) =
            compiler.parse_arguments(&arguments, &cwd, &environment)
        else {
            return Ok(None);
        };
        if !hasher.supports_launcher_lowering() {
            return Ok(None);
        }
        activity::output(hasher.output_pretty().into_owned());
        Ok(Some(CompilerJob {
            service: self.clone(),
            compiler,
            hasher,
            command: arguments,
            cwd,
            environment,
            launcher_output: output,
            planned: None,
            selected_driver: Some(driver),
        }))
    }

    /// Run a compile entirely in the current process (used in client-side mode).
    ///
    /// Returns the `CompileResponse` variant and, when compilation started, the
    /// accompanying `CompileFinished` result.
    ///
    /// # Errors
    ///
    /// Returns an error if compilation handling fails, a body response cannot be
    /// read, or the in-process protocol produces an unexpected response variant.
    pub async fn compile_direct(
        &self,
        compile: Compile,
    ) -> Result<(CompileResponse, Option<CompileFinished>)> {
        self.session.validate_session()?;
        let prepared = self.prepare_compile(compile).await?;
        let stdin = if prepared.requires_stdin() {
            Some(
                tokio::task::spawn_blocking(|| {
                    use std::io::Read as _;
                    let mut bytes = Vec::new();
                    std::io::stdin().lock().read_to_end(&mut bytes)?;
                    Ok::<_, io::Error>(bytes)
                })
                .await??,
            )
        } else {
            None
        };
        let response = prepared.start(stdin)?;
        self.session.validate_session()?;
        match response {
            Message::WithBody(Response::Compile(resp), body) => {
                let Response::CompileFinished(finished) = body.await? else {
                    bail!("unexpected body response from compile_direct")
                };
                self.session.validate_session()?;
                activity::finished(&finished);
                Ok((resp, Some(finished)))
            }
            Message::WithoutBody(Response::Compile(resp)) => {
                activity::outcome(activity::TraceOutcome::Uncacheable);
                Ok((resp, None))
            }
            _ => bail!("unexpected response from handle_compile in compile_direct"),
        }
    }

    /// Determine the compiler in the current request context. Native probe
    /// results are reusable only with a validated filesystem witness; the
    /// resolved compiler and proxy are constructed anew for each request.
    /// # Errors
    /// Returns an error if alias resolution or compiler detection fails.
    pub async fn compiler_info(
        &self,
        path: PathBuf,
        cwd: PathBuf,
        args: &[OsString],
        env: &[(OsString, OsString)],
    ) -> Result<Box<dyn Compiler<C>>> {
        let path = self.compiler_aliases.resolve(path)?;
        self.compiler_info_resolved(path, &cwd, args, env).await
    }

    async fn compiler_info_resolved(
        &self,
        path: PathBuf,
        cwd: &Path,
        args: &[OsString],
        env: &[(OsString, OsString)],
    ) -> Result<Box<dyn Compiler<C>>> {
        // Compiler detection carries sizeable platform-specific async state.
        // Keep that future at a single heap-owned boundary: nested detection
        // admission and launcher selection must not copy it onto the stack.
        let detection = Box::pin(get_compiler_info::<C>(
            self.creator.clone(),
            &path,
            cwd,
            args,
            env,
            &self.rt,
            crate::compiler::CompilerDiscovery {
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                native_digests: self
                    .native_compiler()
                    .map(|client| client.toolchain_digests()),
                #[cfg(all(
                    feature = "dist-client",
                    target_os = "linux",
                    target_env = "gnu",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                native_probes: self
                    .native_compiler()
                    .map(|client| client.compiler_probes()),
            },
        ));
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let result = if let Some(client) = self.native_compiler() {
            crate::compiler::preparation::limit_detection(client, detection).await
        } else {
            detection.await
        };
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        let result = detection.await;
        let (compiler, _) = result?;
        Ok(compiler)
    }

    /// Check that we can handle and cache `cmd` when run with `compiler`.
    /// If so, run `start_compile_task` to execute it.
    async fn check_compiler(
        &self,
        compiler: Result<Box<dyn Compiler<C>>>,
        cmd: Vec<OsString>,
        cwd: PathBuf,
        env_vars: Vec<(OsString, OsString)>,
        planned: Option<crate::build_runtime::CompilerPlanRequest>,
    ) -> PreparedCompile<C> {
        match compiler {
            Err(e) => {
                debug!("check_compiler: Unsupported compiler: {e}");
                self.merge_stats(ServerStats {
                    requests_unsupported_compiler: 1,
                    ..ServerStats::default()
                })
                .await;
                return PreparedCompile::immediate(CompileResponse::UnsupportedCompiler(
                    OsString::from(e.to_string()),
                ));
            }
            Ok(c) => {
                debug!("check_compiler: Supported compiler");
                // Now check that we can handle this compiler with
                // the provided commandline.
                match c.parse_arguments(&cmd, &cwd, &env_vars) {
                    CompilerArguments::Ok(hasher) => {
                        if planned.is_some() && hasher.language() != crate::compiler::Language::Rust
                        {
                            return PreparedCompile::immediate(
                                CompileResponse::RejectedCompilation(
                                    "planned action requires Rust compiler".into(),
                                ),
                            );
                        }
                        debug!("parse_arguments: Ok ({} arguments)", cmd.len());
                        activity::output(hasher.output_pretty().into_owned());

                        return PreparedCompile::Job(Box::new(CompilerJob {
                            service: self.clone(),
                            compiler: c,
                            hasher,
                            command: cmd,
                            cwd,
                            environment: env_vars,
                            launcher_output: (Vec::new(), Vec::new()),
                            #[cfg(all(
                                feature = "dist-client",
                                target_os = "linux",
                                target_env = "gnu",
                                any(target_arch = "x86_64", target_arch = "aarch64")
                            ))]
                            selected_driver: None,
                            planned,
                        }));
                    }
                    CompilerArguments::CannotCache(why, extra_info) => {
                        append_noncacheable_record(why, extra_info.as_deref(), &cwd, &cmd);
                        debug!(
                            "parse_arguments: CannotCache({why}) ({} arguments)",
                            cmd.len()
                        );
                        let mut delta = ServerStats::default();
                        delta.record_not_cacheable(why, extra_info.as_deref());
                        self.merge_stats(delta).await;
                        return PreparedCompile::immediate(CompileResponse::RejectedCompilation(
                            extra_info
                                .map_or_else(|| why.to_string(), |extra| format!("{why}: {extra}")),
                        ));
                    }
                    CompilerArguments::NotCompilation => {
                        if planned.is_some() {
                            return PreparedCompile::immediate(
                                CompileResponse::RejectedCompilation(
                                    "planned compiler action cannot be a compiler query".into(),
                                ),
                            );
                        }
                        if !crate::compiler::is_compiler_query(&c.kind(), &cmd, &cwd) {
                            return PreparedCompile::immediate(
                                CompileResponse::RejectedCompilation(
                                    "compiler invocation has no remote action planner".into(),
                                ),
                            );
                        }
                        debug!("parse_arguments: NotCompilation ({} arguments)", cmd.len());
                        self.merge_stats(ServerStats {
                            requests_not_compile: 1,
                            ..ServerStats::default()
                        })
                        .await;
                    }
                }
            }
        }

        PreparedCompile::immediate(CompileResponse::CompilerQuery)
    }

    /// Given compiler arguments `arguments`, look up
    /// a compile result in the cache or execute the compilation and store
    /// the result in the cache.
    ///
    /// # Errors
    ///
    /// Returns an error when hashing/preprocessing, cache I/O, distributed
    /// compilation, or local compiler execution fails.
    #[expect(
        clippy::too_many_lines,
        reason = "compile lifecycle handling keeps result mapping, statistics lock scope, cache errors, and dist status in one ordered state machine"
    )]
    #[cfg_attr(
        all(
            feature = "dist-client",
            target_os = "linux",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        expect(
            clippy::too_many_arguments,
            reason = "transfer the compiler job and selected launcher state into its execution lifecycle"
        )
    )]
    async fn start_compile_task(
        self,
        compiler: Box<dyn Compiler<C>>,
        mut hasher: Box<dyn CompilerHasher<C>>,
        arguments: Vec<OsString>,
        cwd: PathBuf,
        env_vars: Vec<(OsString, OsString)>,
        planned: Option<crate::build_runtime::CompilerPlanRequest>,
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        selected_driver: Option<crate::compiler::wrapper::SelectedDriver>,
    ) -> Result<CompileFinished> {
        activity::phase(Phase::ResolveDistribution);
        self.merge_stats(ServerStats {
            requests_executed: 1,
            ..ServerStats::default()
        })
        .await;

        let cache_control = self.cache_control;

        let out_pretty = hasher.output_pretty().into_owned();
        let color_mode = hasher.color_mode();

        let (kind, lang) = {
            // HACK: See note in src/compiler/nvcc.rs
            if env_vars
                .iter()
                .any(|(k, _)| k == "__SCCACHE_THIS_IS_A_CUDA_COMPILATION__")
            {
                (
                    CompilerKind::C(crate::compiler::CCompilerKind::Nvcc),
                    Language::Cuda,
                )
            } else {
                (compiler.kind(), hasher.language())
            }
        };

        let me = self.clone();

        util::spawn_on(&self.rt, activity::inherit(async move {
            #[cfg(all(feature = "dist-client", target_os = "linux", target_env = "gnu", any(target_arch = "x86_64", target_arch = "aarch64")))]
            let selected = selected_driver.clone();
            let mut reports = Vec::new();
            let compile = hasher.get_cached_or_compile(
                CacheCompileContext {
                    service: &me,
                    creator: me.creator.clone(),
                    session: me.session.clone(),
                    arguments,
                    cwd,
                    env_vars,
                    planned,
                    cache_control,
                    pool: me.rt.clone(),
                    reports: &mut reports,
                    #[cfg(all(feature = "dist-client", target_os = "linux", target_env = "gnu", any(target_arch = "x86_64", target_arch = "aarch64")))]
                    selected_driver,
                },
            );
            #[cfg(all(feature = "dist-client", target_os = "linux", target_env = "gnu", any(target_arch = "x86_64", target_arch = "aarch64")))]
            let compile = crate::compiler::wrapper::scope(selected, compile);
            let result = std::panic::AssertUnwindSafe(compile)
                .catch_unwind()
                .await
                .map_err(|e| {
                    let panic = e
                        .downcast_ref::<&str>()
                        .map(|s| &**s)
                        .or_else(|| e.downcast_ref::<String>().map(|s| &**s))
                        .unwrap_or("An unknown panic was caught.");
                    let thread = std::thread::current();
                    let thread_name = thread.name().unwrap_or("unnamed");
                    if let Some((file, line, column)) = PANIC_LOCATION.with(std::cell::Cell::take) {
                        anyhow!(
                            "thread '{thread_name}' panicked at {file}:{line}:{column}: {panic}"
                        )
                    } else {
                        anyhow!("thread '{thread_name}' panicked: {panic}")
                    }
                })
                .and_then(std::convert::identity);

            activity::phase(Phase::RecordResult);
            let mut res = CompileFinished {
                color_mode,
                native: reports,
                ..Default::default()
            };

            let mut stats = ServerStats::default();
            stats.record_native_reports(&res.native, &kind, lang);

            match result {
                Ok((compile_result, out)) => {
                    match compile_result {
                        CompileResult::Error => {
                            stats.compile_fails = stats.compile_fails.saturating_add(1);
                        }
                        CompileResult::Native(duration) => {
                            debug!("[{out_pretty}]: native pipeline took {duration:?}");
                            if !out.status.success() {
                                stats.compile_fails = stats.compile_fails.saturating_add(1);
                                warn!("[{out_pretty}]: compiler exited {}: {}", out.status, String::from_utf8_lossy(&out.stderr));
                            }
                        }
                    }

                    // Publish the completed event before returning the result.
                    me.merge_stats(stats).await;

                    let Output {
                        status,
                        stdout,
                        stderr,
                    } = out;

                    trace!("CompileFinished retcode: {status}");

                    match status.code() {
                        Some(code) => res.retcode = Some(code),
                        None => {
                            if let Some(signal) = get_signal(status) {
                                res.signal = Some(signal);
                            } else {
                                error!("process exited without an exit code or signal");
                                res.retcode = Some(-2);
                            }
                        }
                    }

                    res.stdout = stdout;
                    res.stderr = stderr;
                }
                Err(err) => {
                    match err.downcast::<ProcessError>() {
                        Ok(ProcessError(output)) => {
                            warn!("[{out_pretty}]: compiler exited {}: {}", output.status, String::from_utf8_lossy(&output.stderr));
                            stats.compile_fails = stats.compile_fails.saturating_add(1);
                            // Publish the completed event before returning the result.
                            me.merge_stats(stats).await;

                            match output.status.code() {
                                Some(code) => res.retcode = Some(code),
                                None => {
                                    if let Some(signal) = get_signal(output.status) {
                                        res.signal = Some(signal);
                                    } else {
                                        error!(
                                            "failed process exited without an exit code or signal"
                                        );
                                        res.retcode = Some(-2);
                                    }
                                }
                            }
                            res.stdout = output.stdout;
                            res.stderr = output.stderr;
                        }
                        Err(err) => match err.downcast::<HttpClientError>() {
                            Ok(HttpClientError(msg)) => {
                                stats.dist_errors = stats.dist_errors.saturating_add(1);
                                // Publish the completed event before returning the result.
                                me.merge_stats(stats).await;
                                let errmsg = format!("[{out_pretty:?}] http error status: {msg}");
                                error!("{errmsg}");
                                res.retcode = Some(1);
                                res.stderr = errmsg.as_bytes().to_vec();
                            }
                            Err(err) => {
                                if err.is::<crate::errors::DistributedActionError>() {
                                    stats.dist_errors = stats.dist_errors.saturating_add(1);
                                }
                                stats.cache_errors.increment(&kind, lang);
                                // Publish the completed event before returning the result.
                                me.merge_stats(stats).await;

                                error!("[{out_pretty:?}] fatal error: {err}");

                                for cause in err.chain().skip(1) {
                                    error!("[{out_pretty:?}] \t{cause}");
                                }
                                res.retcode = Some(-2);
                                res.stderr = fatal_error_message(&err).into_bytes();
                            }
                        },
                    }
                }
            }

            Ok(res)
        }))
        .map_err(anyhow::Error::new)
        .await?
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PerLanguageCount {
    counts: HashMap<String, u64>,
    adv_counts: HashMap<String, u64>,
}

impl PerLanguageCount {
    fn increment(&mut self, kind: &CompilerKind, lang: Language) {
        let lang_comp_key = kind.lang_comp_kind(lang);
        let adv_count = self.adv_counts.entry(lang_comp_key).or_insert(0);
        *adv_count = adv_count.saturating_add(1);

        let lang_key = CompilerKind::lang_kind(lang);
        let count = self.counts.entry(lang_key).or_insert(0);
        *count = count.saturating_add(1);
    }

    #[must_use = "the total is returned without mutating the counters"]
    pub fn all(&self) -> u64 {
        self.counts.values().copied().fold(0, u64::saturating_add)
    }

    #[must_use = "inspect the returned counter to distinguish a missing key"]
    pub fn get(&self, key: &str) -> Option<&u64> {
        self.counts.get(key)
    }

    #[cfg(feature = "direct-metrics")]
    pub(crate) const fn counts(&self) -> &HashMap<String, u64> {
        &self.counts
    }

    #[cfg(feature = "direct-metrics")]
    pub(crate) const fn advanced_counts(&self) -> &HashMap<String, u64> {
        &self.adv_counts
    }

    #[must_use = "inspect the returned advanced counter to distinguish a missing key"]
    pub fn get_adv(&self, key: &str) -> Option<&u64> {
        self.adv_counts.get(key)
    }

    #[must_use = "the returned counter set must be stored to accumulate statistics"]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Statistics about the server.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ServerStats {
    /// The count of client compile requests.
    pub compile_requests: u64,
    /// The count of client requests that used an unsupported compiler.
    pub requests_unsupported_compiler: u64,
    /// The count of client requests that were not compilation.
    pub requests_not_compile: u64,
    /// The count of client requests that were not cacheable.
    pub requests_not_cacheable: u64,
    /// The count of client requests that were executed.
    pub requests_executed: u64,
    /// The count of errors handling compile requests (per language).
    pub cache_errors: PerLanguageCount,
    /// The count of cache hits for handled compile requests (per language).
    pub cache_hits: PerLanguageCount,
    /// The count of cache misses for handled compile requests (per language).
    pub cache_misses: PerLanguageCount,
    /// Object compilations completed by the static evaluator, not cache hits.
    pub static_probes: PerLanguageCount,
    /// The count of cache misses because the cache took too long to respond.
    pub cache_timeouts: u64,
    /// The count of errors reading cache entries.
    pub cache_read_errors: u64,
    /// The count of compilations which were successful but couldn't be cached.
    pub non_cacheable_compilations: u64,
    /// The count of compilations which forcibly ignored the cache.
    pub forced_recaches: u64,
    /// The count of errors writing to cache.
    pub cache_write_errors: u64,
    /// The number of successful cache writes.
    pub cache_writes: u64,
    /// The total time spent writing cache entries.
    pub cache_write_duration: Duration,
    /// The total time spent reading cache hits.
    pub cache_read_hit_duration: Duration,
    /// The number of compilations performed.
    pub compilations: u64,
    /// The total time spent compiling.
    pub compiler_write_duration: Duration,
    /// The count of compilation failures.
    pub compile_fails: u64,
    /// Counts of reasons why compiles were not cached.
    pub not_cached: HashMap<String, usize>,
    /// Counts of the specific Rust crate types behind the crate-type
    /// non-cacheable reason.
    #[serde(default)]
    pub not_cached_crate_types: HashMap<String, usize>,
    /// The count of compilations that were successfully distributed indexed
    /// by the server that ran those compilations.
    pub dist_compiles: HashMap<String, usize>,
    /// The count of distributed execution infrastructure failures
    pub dist_errors: u64,
}

/// Info and stats about the server.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ServerInfo {
    pub stats: ServerStats,
    pub scheduler_endpoint: String,
    pub version: String,
    pub basedirs: Vec<String>,
}

/// Status of the dist client.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum DistInfo {
    Disabled(String),
    #[cfg(feature = "dist-client")]
    NotConnected(Option<config::HTTPUrl>, String),
    #[cfg(feature = "dist-client")]
    SchedulerStatus(Option<config::HTTPUrl>, dist::SchedulerStatusResult),
}

impl Default for ServerStats {
    fn default() -> Self {
        Self {
            compile_requests: u64::default(),
            requests_unsupported_compiler: u64::default(),
            requests_not_compile: u64::default(),
            requests_not_cacheable: u64::default(),
            requests_executed: u64::default(),
            cache_errors: PerLanguageCount::new(),
            cache_hits: PerLanguageCount::new(),
            cache_misses: PerLanguageCount::new(),
            static_probes: PerLanguageCount::new(),
            cache_timeouts: u64::default(),
            cache_read_errors: u64::default(),
            non_cacheable_compilations: u64::default(),
            forced_recaches: u64::default(),
            cache_write_errors: u64::default(),
            cache_writes: u64::default(),
            cache_write_duration: Duration::new(0, 0),
            cache_read_hit_duration: Duration::new(0, 0),
            compilations: u64::default(),
            compiler_write_duration: Duration::new(0, 0),
            compile_fails: u64::default(),
            not_cached: HashMap::new(),
            not_cached_crate_types: HashMap::new(),
            dist_compiles: HashMap::new(),
            dist_errors: u64::default(),
        }
    }
}

pub trait ServerStatsWriter {
    fn write(&mut self, text: &str);
}

pub struct StdoutServerStatsWriter;

impl ServerStatsWriter for StdoutServerStatsWriter {
    fn write(&mut self, text: &str) {
        println!("{text}");
    }
}

type StatsRow = (String, String, usize);

fn push_stat(rows: &mut Vec<StatsRow>, value: u64, name: &str) {
    rows.push((name.to_string(), value.to_string(), 0));
}

fn push_language_stat(
    rows: &mut Vec<StatsRow>,
    counts: &PerLanguageCount,
    name: &str,
    advanced: bool,
) {
    rows.push((name.to_string(), counts.all().to_string(), 0));
    let mut sorted: Vec<_> = if advanced {
        counts.adv_counts.iter().collect()
    } else {
        counts.counts.iter().collect()
    };
    sorted.sort_by_key(|(label, _)| *label);
    for (label, count) in sorted {
        rows.push((format!("{name} ({label})"), count.to_string(), 0));
    }
}

fn push_duration_stat(rows: &mut Vec<StatsRow>, duration: Duration, samples: u64, name: &str) {
    let average = util::average_duration(duration, samples);
    rows.push((name.to_string(), util::fmt_duration_as_secs(&average), 2));
}

fn write_count_breakdown<T: ServerStatsWriter>(
    writer: &mut T,
    title: &str,
    counts: &HashMap<String, usize>,
    name_width: usize,
    stat_width: usize,
    indent: usize,
    trailing_blank: bool,
) {
    if counts.is_empty() {
        return;
    }
    writer.write(title);
    let mut sorted: Vec<_> = counts.iter().collect();
    sorted.sort_by(|(key_a, value_a), (key_b, value_b)| {
        value_b.cmp(value_a).then_with(|| key_a.cmp(key_b))
    });
    let label_width = name_width.saturating_sub(indent);
    let padding = " ".repeat(indent);
    for (label, count) in sorted {
        writer.write(&format!(
            "{padding}{label:<label_width$} {count:>stat_width$}"
        ));
    }
    if trailing_blank {
        writer.write("");
    }
}

impl ServerStats {
    /// Account for every completed stage, including work preceding a
    /// successful namespace replan or a later terminal failure.
    fn record_native_reports(
        &mut self,
        reports: &[crate::protocol::NativeCompileReport],
        kind: &CompilerKind,
        lang: Language,
    ) {
        use crate::protocol::NativeBuildSource;
        for report in reports {
            debug!(
                "native stage completed: {} {:?} {:?} {:?} successful={}",
                blake3::Hash::from_bytes(report.key.0).to_hex(),
                report.source,
                report.mode,
                report.stage,
                report.successful,
            );
            match report.source {
                NativeBuildSource::Static => self.static_probes.increment(kind, lang),
                NativeBuildSource::Hit => {
                    self.cache_hits.increment(kind, lang);
                    self.cache_read_hit_duration =
                        self.cache_read_hit_duration.saturating_add(report.duration);
                }
                NativeBuildSource::Worker(peer) => {
                    if report.mode == crate::build_runtime::ActionMode::Refresh {
                        self.forced_recaches = self.forced_recaches.saturating_add(1);
                    }
                    self.compilations = self.compilations.saturating_add(1);
                    self.cache_misses.increment(kind, lang);
                    self.compiler_write_duration =
                        self.compiler_write_duration.saturating_add(report.duration);
                    if report.successful {
                        self.cache_writes = self.cache_writes.saturating_add(1);
                    }
                    stats_ingest::record_peer(
                        &mut self.dist_compiles,
                        &activity::worker_name(peer),
                        1,
                    );
                }
            }
        }
    }

    fn record_not_cacheable(&mut self, why: &str, extra_info: Option<&str>) {
        self.requests_not_cacheable = self.requests_not_cacheable.saturating_add(1);
        stats_ingest::add_count(
            &mut self.not_cached,
            stats_ingest::reason(why),
            1,
            usize::saturating_add,
        );
        if why == "crate-type" {
            stats_ingest::add_count(
                &mut self.not_cached_crate_types,
                stats_ingest::crate_type(extra_info.unwrap_or("No crate-type passed")),
                1,
                usize::saturating_add,
            );
        }
    }

    fn stats_rows(&self, advanced: bool) -> Vec<StatsRow> {
        let mut rows = Vec::new();
        push_stat(&mut rows, self.compile_requests, "Compile requests");
        push_stat(
            &mut rows,
            self.requests_executed,
            "Compile requests executed",
        );
        push_language_stat(&mut rows, &self.cache_hits, "Cache hits", advanced);
        push_language_stat(&mut rows, &self.cache_misses, "Cache misses", advanced);
        push_language_stat(&mut rows, &self.static_probes, "Static probes", advanced);
        self.set_percentage_stats(&mut rows, advanced);
        push_stat(&mut rows, self.cache_timeouts, "Cache timeouts");
        push_stat(&mut rows, self.cache_read_errors, "Cache read errors");
        push_stat(&mut rows, self.forced_recaches, "Forced recaches");
        push_stat(&mut rows, self.cache_write_errors, "Cache write errors");
        push_language_stat(&mut rows, &self.cache_errors, "Cache errors", advanced);
        push_stat(&mut rows, self.compilations, "Compilations");
        push_stat(&mut rows, self.compile_fails, "Compilation failures");
        push_stat(
            &mut rows,
            self.non_cacheable_compilations,
            "Non-cacheable compilations",
        );
        push_stat(
            &mut rows,
            self.requests_not_cacheable,
            "Non-cacheable calls",
        );
        push_stat(
            &mut rows,
            self.requests_not_compile,
            "Non-compilation calls",
        );
        push_stat(
            &mut rows,
            self.requests_unsupported_compiler,
            "Unsupported compiler calls",
        );
        push_duration_stat(
            &mut rows,
            self.cache_write_duration,
            self.cache_writes,
            "Average cache write",
        );
        push_duration_stat(
            &mut rows,
            self.compiler_write_duration,
            self.compilations,
            "Average compiler",
        );
        push_duration_stat(
            &mut rows,
            self.cache_read_hit_duration,
            self.cache_hits.all(),
            "Average cache read hit",
        );
        push_stat(
            &mut rows,
            self.dist_errors,
            "Failed distributed compilations",
        );
        rows
    }

    /// Print stats in a human-readable format.
    ///
    /// Return the formatted width of each of the (name, value) columns.
    fn print<T: ServerStatsWriter>(&self, writer: &mut T, advanced: bool) -> (usize, usize) {
        let rows = self.stats_rows(advanced);
        let name_width = rows
            .iter()
            .map(|(name, _, _)| name.len())
            .max()
            .unwrap_or(0);
        let stat_width = rows
            .iter()
            .map(|(_, value, _)| value.len())
            .max()
            .unwrap_or(0);
        for (name, stat, suffix_len) in rows {
            writer.write(&format!(
                "{name:<name_width$} {stat:>stat_width$}",
                stat_width = stat_width + suffix_len
            ));
        }

        write_count_breakdown(
            writer,
            "\nSuccessful distributed compiles",
            &self.dist_compiles,
            name_width,
            stat_width,
            2,
            false,
        );
        write_count_breakdown(
            writer,
            "\nNon-cacheable reasons:",
            &self.not_cached,
            name_width,
            stat_width,
            0,
            true,
        );
        write_count_breakdown(
            writer,
            "Non-cacheable crate types:",
            &self.not_cached_crate_types,
            name_width,
            stat_width,
            0,
            true,
        );
        (name_width, stat_width)
    }

    fn set_percentage_stats(&self, stats_vec: &mut Vec<(String, String, usize)>, advanced: bool) {
        set_percentage_stat(
            stats_vec,
            self.cache_hits.all(),
            u128::from(self.cache_misses.all()) + u128::from(self.cache_hits.all()),
            "Cache hits rate",
        );

        let (stats_hits, stats_misses): (Vec<_>, Vec<_>) = if advanced {
            (
                self.cache_hits.adv_counts.iter().collect(),
                self.cache_misses.adv_counts.iter().collect(),
            )
        } else {
            (
                self.cache_hits.counts.iter().collect(),
                self.cache_misses.counts.iter().collect(),
            )
        };

        let mut all_languages: HashSet<&String> = HashSet::new();
        for (lang, _) in &stats_hits {
            all_languages.insert(lang);
        }
        for (lang, _) in &stats_misses {
            all_languages.insert(lang);
        }

        let mut all_languages: Vec<&String> = all_languages.into_iter().collect();
        all_languages.sort();

        for lang in all_languages {
            let count_hits = stats_hits
                .iter()
                .find(|&&(l, _)| l == lang)
                .map_or(0, |&(_, &count)| count);

            let count_misses = stats_misses
                .iter()
                .find(|&&(l, _)| l == lang)
                .map_or(0, |&(_, &count)| count);

            set_percentage_stat(
                stats_vec,
                count_hits,
                u128::from(count_hits) + u128::from(count_misses),
                &format!("Cache hits rate ({lang})"),
            );
        }
    }
}

fn set_percentage_stat(
    vec: &mut Vec<(String, String, usize)>,
    count_hits: u64,
    total: u128,
    name: &str,
) {
    // Hundredths of a percent, rounded to nearest. The widened denominator
    // and numerator also cover independently saturated hit and miss counts.
    let Some(hundredths) = (u128::from(count_hits) * 10_000 + total / 2).checked_div(total) else {
        vec.push((name.to_string(), "-".to_string(), 0));
        return;
    };
    let whole = hundredths / 100;
    let fraction = hundredths % 100;
    vec.push((name.to_string(), format!("{whole}.{fraction:02} %"), 2));
}

impl ServerInfo {
    /// Build a server-information snapshot.
    #[must_use = "the returned snapshot contains server statistics and session metadata"]
    pub fn new(stats: ServerStats, session: &CompilationSession) -> Self {
        Self {
            stats,
            scheduler_endpoint: session.scheduler_endpoint().to_owned(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            basedirs: session
                .basedirs()
                .iter()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect(),
        }
    }

    /// Print info to stdout in a human-readable format.
    pub fn print(&self, advanced: bool) {
        let (name_width, _) = self.stats.print(&mut StdoutServerStatsWriter, advanced);
        println!(
            "{:<name_width$} {}",
            "Scheduler endpoint", self.scheduler_endpoint
        );
        println!(
            "{:<name_width$} {}",
            "Base directories",
            if self.basedirs.is_empty() {
                "(none)".to_string()
            } else {
                self.basedirs.join(", ")
            }
        );
        println!("{:<name_width$} {}", "Version (client)", self.version);
    }
}

enum Frame<R, R1> {
    Body { chunk: R1 },
    Message { message: R },
}

#[derive(Debug)]
struct IpcSendFailure;

impl std::fmt::Display for IpcSendFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IPC response delivery failed")
    }
}

impl std::error::Error for IpcSendFailure {}

async fn send_ipc_frame<S>(sink: &mut S, frame: Frame<Response, Response>) -> Result<()>
where
    S: Sink<Frame<Response, Response>, Error = Error> + Unpin,
{
    time::timeout(
        sccache_timing::timeouts().ipc_inactivity(),
        sink.send(frame),
    )
    .await
    .context(IpcSendFailure)?
    .context(IpcSendFailure)
}

async fn send_compile_output<S>(
    sink: &mut S,
    result: CompileFinished,
    chunk_bytes: usize,
) -> Result<()>
where
    S: Sink<Frame<Response, Response>, Error = Error> + Unpin,
{
    anyhow::ensure!(chunk_bytes > 0, "compiler output frame limit is too small");
    for chunk in result.output_chunks(chunk_bytes) {
        send_ipc_frame(
            sink,
            Frame::Message {
                message: Response::CompileOutput(chunk),
            },
        )
        .await?;
    }
    send_ipc_frame(
        sink,
        Frame::Body {
            chunk: Response::CompileFinished(result.without_output()),
        },
    )
    .await
}

async fn send_compile_abort<S>(sink: &mut S, reason: &str, chunk_bytes: usize) -> Result<()>
where
    S: Sink<Frame<Response, Response>, Error = Error> + Unpin,
{
    anyhow::ensure!(chunk_bytes > 0, "compiler output frame limit is too small");
    for chunk in CompileOutputChunk::abort_chunks(reason, chunk_bytes) {
        send_ipc_frame(
            sink,
            Frame::Message {
                message: Response::CompileOutput(chunk),
            },
        )
        .await?;
    }
    send_ipc_frame(
        sink,
        Frame::Message {
            message: Response::CompileAborted,
        },
    )
    .await
}

struct Body<R> {
    receiver: mpsc::Receiver<Result<R>>,
}

impl<R> futures::Stream for Body<R> {
    type Item = Result<R>;
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        Pin::new(&mut self.receiver).poll_next(cx)
    }
}

enum Message<R, B> {
    WithBody(R, B),
    WithoutBody(R),
}

impl<R, B> Message<R, B> {
    fn into_inner(self) -> R {
        match self {
            Self::WithBody(r, _) | Self::WithoutBody(r) => r,
        }
    }
}

/// Local IPC uses one length-delimited frame per typed metadata message.
struct MetadataCodec(LengthDelimitedCodec);

impl MetadataCodec {
    fn new() -> Self {
        Self(
            length_delimited::Builder::new()
                .max_frame_length(crate::ipc::MAX_FRAME_BYTES)
                .new_codec(),
        )
    }

    fn request(frame: Option<BytesMut>) -> Result<Option<Message<Request, Body<()>>>> {
        frame
            .map(|body| crate::ipc::decode(&body).map(Message::WithoutBody))
            .transpose()
    }
}

impl Decoder for MetadataCodec {
    type Item = Message<Request, Body<()>>;
    type Error = Error;

    fn decode(&mut self, source: &mut BytesMut) -> Result<Option<Self::Item>> {
        Self::request(self.0.decode(source)?)
    }

    fn decode_eof(&mut self, source: &mut BytesMut) -> Result<Option<Self::Item>> {
        Self::request(self.0.decode_eof(source)?)
    }
}

impl Encoder<Frame<Response, Response>> for MetadataCodec {
    type Error = Error;

    fn encode(
        &mut self,
        frame: Frame<Response, Response>,
        destination: &mut BytesMut,
    ) -> Result<()> {
        let response = match frame {
            Frame::Message { message } => message,
            Frame::Body { chunk } => chunk,
        };
        let body = Bytes::from(crate::ipc::encode(&response)?);
        self.0.encode(body, destination)?;
        Ok(())
    }
}

#[test]
fn metadata_codec_preserves_framing_and_bounds() -> Result<()> {
    let mut codec = MetadataCodec::new();
    let first = crate::ipc::frame(&Request::ZeroStats)?;
    let second = crate::ipc::frame(&Request::ActiveCompiles)?;
    let mut input = BytesMut::new();
    for byte in &first[..first.len() - 1] {
        input.extend_from_slice(&[*byte]);
        assert!(codec.decode(&mut input)?.is_none());
    }
    input.extend_from_slice(&first[first.len() - 1..]);
    input.extend_from_slice(&second);
    assert!(matches!(
        codec.decode(&mut input)?,
        Some(Message::WithoutBody(Request::ZeroStats))
    ));
    assert!(matches!(
        codec.decode_eof(&mut input)?,
        Some(Message::WithoutBody(Request::ActiveCompiles))
    ));
    assert!(codec.decode_eof(&mut input)?.is_none());

    let mut output = BytesMut::new();
    codec.encode(
        Frame::Message {
            message: Response::ZeroStats,
        },
        &mut output,
    )?;
    assert_eq!(&output[..], &crate::ipc::frame(&Response::ZeroStats)?[..]);

    let mut truncated = BytesMut::from(&first[..first.len() - 1]);
    assert!(MetadataCodec::new().decode_eof(&mut truncated).is_err());
    let mut oversized = BytesMut::from(&u32::MAX.to_be_bytes()[..]);
    assert!(MetadataCodec::new().decode(&mut oversized).is_err());
    let mut invalid = BytesMut::from(&[0, 0, 0, 1, 0][..]);
    assert!(MetadataCodec::new().decode(&mut invalid).is_err());
    Ok(())
}

/// Helper future which tracks the `ActiveInfo` below. This future will resolve
/// once all instances of `ActiveInfo` have been dropped.
pub(crate) struct WaitUntilZero {
    info: std::sync::Weak<std::sync::Mutex<Info>>,
}

#[derive(Clone)]
pub struct ActiveInfo {
    _info: Arc<std::sync::Mutex<Info>>,
}

struct Info {
    waker: Option<Waker>,
}

impl Drop for Info {
    fn drop(&mut self) {
        if let Some(waker) = self.waker.as_ref() {
            waker.wake_by_ref();
        }
    }
}

impl WaitUntilZero {
    #[rustfmt::skip]
    pub(crate) fn new() -> (Self, ActiveInfo) {
        let info = Arc::new(std::sync::Mutex::new(Info { waker: None }));

        (Self { info: Arc::downgrade(&info) }, ActiveInfo { _info: info })
    }
}

impl std::future::Future for WaitUntilZero {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> std::task::Poll<Self::Output> {
        self.info
            .upgrade()
            .map_or(std::task::Poll::Ready(()), |arc| {
                let mut info = arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                info.waker = Some(cx.waker().clone());
                std::task::Poll::Pending
            })
    }
}

#[test]
fn waits_until_zero() {
    let (wait, _active) = WaitUntilZero::new();
    assert_eq!(wait.now_or_never(), None);

    let (wait, active) = WaitUntilZero::new();
    let _active2 = active.clone();
    drop(active);
    assert_eq!(wait.now_or_never(), None);

    let (wait, _) = WaitUntilZero::new();
    assert_eq!(wait.now_or_never(), Some(()));

    let (wait, active) = WaitUntilZero::new();
    let active2 = active.clone();
    drop(active);
    drop(active2);
    assert_eq!(wait.now_or_never(), Some(()));
}

/// Cache controls are consumed by sccache, not passed to the compiler.
fn consume_cache_control(env: &mut Vec<(OsString, OsString)>) -> CacheControl {
    let mut control = CacheControl::Default;
    env.retain(|(key, _)| {
        if key == "SCCACHE_NO_CACHE" {
            control = CacheControl::RejectUncached;
            false
        } else if key == "SCCACHE_RECACHE" {
            if control != CacheControl::RejectUncached {
                control = CacheControl::ForceRecache;
            }
            false
        } else {
            true
        }
    });
    control
}

fn fatal_error_message(err: &anyhow::Error) -> String {
    let mut message = String::from("sccache: encountered fatal error\n");
    message.push_str(&crate::frontend::error_message("sccache", "error: ", err));
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StringWriter {
        buffer: String,
    }

    impl StringWriter {
        fn new() -> Self {
            Self {
                buffer: String::new(),
            }
        }

        fn get_output(self) -> String {
            self.buffer
        }
    }

    impl ServerStatsWriter for StringWriter {
        fn write(&mut self, text: &str) {
            self.buffer.push_str(text);
            self.buffer.push('\n');
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn private_executor_idle_is_owned_by_parent_compile() -> Result<()> {
        let role = ConnectionRole::PrivateExecutor {
            uid: 1000,
            #[cfg(feature = "dist-client")]
            native_descriptors: {
                let (socket, _peer) = std::os::unix::net::UnixDatagram::pair()?;
                Arc::new(crate::dist::native::broker::NativeDescriptors::new(socket))
            },
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let limits = ConnectionLimits {
            idle_request_timeout_secs: std::num::NonZeroU64::MIN,
            ..ConnectionLimits::default()
        };
        let request = role.receive_request(&mut rx, limits, &shutdown, false);
        let parent = async {
            time::advance(Duration::from_secs(120)).await;
            shutdown.cancel();
            tx.send(Message::WithoutBody(Request::DistStatus))
                .await
                .map_err(|_| anyhow!("private connection prematurely closed"))
        };
        let (message, sent) = tokio::join!(request, parent);
        sent?;
        assert!(matches!(
            message?,
            Some(Message::WithoutBody(Request::DistStatus))
        ));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn public_idle_and_partial_frames_expire_without_peer_disconnect() -> Result<()> {
        use tokio::io::AsyncWriteExt;
        for partial in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let client = Client::new_num(1);
            let server = SccacheServer::<_, ProcessCommandCreator>::with_listener(
                listener,
                tokio::runtime::Handle::current(),
                &client,
                NativeClient::default(),
                CompilationSession::for_test(),
                ServiceSettings::from_config(&Config {
                    connection_limits: ConnectionLimits {
                        idle_request_timeout_secs: std::num::NonZeroU64::MIN,
                        ..ConnectionLimits::default()
                    },
                    ..Config::default()
                }),
                Duration::ZERO,
            );
            let service = server.service;
            let (mut client, socket) = tokio::io::duplex(4096);
            let task = util::spawn(service.bind(socket));
            if partial {
                client.write_all(&[0, 0, 0, 16, 1]).await?;
            }
            let error = task.await?.expect_err("idle request must expire");
            assert!(error.to_string().contains("idle request framing deadline"));
            drop(client);
        }
        Ok(())
    }

    #[tokio::test]
    async fn native_session_metadata_is_consistent_across_control_responses() -> Result<()> {
        let session = CompilationSession::new(
            "https://scheduler.example".into(),
            vec![b"/src".to_vec()],
            tokio_util::sync::CancellationToken::new(),
        );
        let service = SccacheService::<ProcessCommandCreator>::mock_with_session(
            session,
            tokio::runtime::Handle::current(),
        );
        let mut transfers = TransferSession::new(
            crate::protocol::TRANSFER_CHUNK_BYTES,
            &service.native_client,
            &ConnectionRole::Ordinary,
        );
        let Message::WithoutBody(Response::NamespaceHandshake(handshake)) = service
            .dispatch(
                Message::WithoutBody(Request::NamespaceHandshake),
                &mut transfers,
            )
            .await?
        else {
            bail!("missing namespace handshake");
        };
        let Message::WithoutBody(Response::Stats(info)) = service
            .dispatch(Message::WithoutBody(Request::GetStats), &mut transfers)
            .await?
        else {
            bail!("missing stats");
        };
        let handshake: NamespaceHandshakeInfo =
            crate::ipc::decode(&crate::ipc::encode(&handshake)?)?;
        let info: ServerInfo = crate::ipc::decode(&crate::ipc::encode(&info)?)?;
        assert_eq!(
            handshake.namespace_protocol,
            crate::protocol::NAMESPACE_PROTOCOL_VERSION
        );
        assert_eq!(handshake.scheduler_endpoint, info.scheduler_endpoint);
        assert_eq!(handshake.basedirs, vec![b"/src".to_vec()]);
        assert_eq!(info.basedirs, vec!["/src".to_owned()]);
        assert_eq!(
            handshake.transfer_chunk_bytes,
            crate::protocol::TRANSFER_CHUNK_BYTES
        );
        Ok(())
    }

    #[tokio::test]
    async fn active_compile_listing_and_cancellation() -> Result<()> {
        let session = CompilationSession::for_test();
        let service = SccacheService::<ProcessCommandCreator>::mock_with_session(
            session,
            tokio::runtime::Handle::current(),
        );
        let request = Compile {
            planned: None,
            client_pid: 123,
            exe: "rustc".into(),
            cwd: "/build".into(),
            args: vec![],
            env_vars: vec![],
        };
        let registration = service.activities.begin(&request);
        registration.activity.phase(Phase::WriteCache);
        let (client, server) = tokio::io::duplex(4096);
        let handler = util::spawn(service.clone().bind(server));
        let mut client = tokio_util::codec::Framed::new(client, LengthDelimitedCodec::new());
        client
            .send(Bytes::from(crate::ipc::encode(&Request::ActiveCompiles)?))
            .await?;
        let frame = time::timeout(Duration::from_secs(2), client.next())
            .await?
            .context("active list closed")??;
        let Response::ActiveCompiles(active) = crate::ipc::decode::<Response>(&frame)? else {
            bail!("not an activity listing");
        };
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].client_pid, 123);
        assert_eq!(active[0].phase, Phase::WriteCache);
        client
            .send(Bytes::from(crate::ipc::encode(&Request::CancelCompile(
                active[0].id.clone(),
            ))?))
            .await?;
        let frame = time::timeout(Duration::from_secs(2), client.next())
            .await?
            .context("cancel reply missing")??;
        assert!(matches!(
            crate::ipc::decode::<Response>(&frame)?,
            Response::CompileCancellationRequested(true)
        ));
        assert!(registration.activity.snapshot().cancellation_requested);

        drop(registration);
        drop(client);
        time::timeout(Duration::from_secs(2), handler).await???;
        Ok(())
    }

    fn watchdog_fixture(
        phase_timeout_secs: u64,
    ) -> (SccacheService<ProcessCommandCreator>, Compile) {
        let session = CompilationSession::for_test();
        let mut service =
            SccacheService::mock_with_session(session, tokio::runtime::Handle::current());
        service.compile_limits = CompileLimits {
            phase_timeout_secs,
            execution_timeout_secs: 120,
        };
        let request = Compile {
            planned: None,
            client_pid: std::process::id(),
            exe: "rustc".into(),
            cwd: "/build".into(),
            args: vec![],
            env_vars: vec![],
        };
        (service, request)
    }

    #[cfg(feature = "direct-metrics")]
    #[tokio::test]
    async fn cli_reset_and_executor_drain_do_not_reset_lifetime_metrics() -> Result<()> {
        let (service, _) = watchdog_fixture(31);
        let mut first = ServerStats {
            compile_requests: 3,
            cache_write_duration: Duration::from_secs(2),
            ..ServerStats::default()
        };
        first
            .cache_hits
            .increment(&CompilerKind::Rust, Language::Rust);
        first.record_not_cacheable("crate-type", Some("bin"));
        let peer = "cachyasus".to_owned();
        stats_ingest::record_peer(&mut first.dist_compiles, &peer, 1);
        first.validate_delta()?;
        service.merge_stats(first).await;
        service.zero_stats().await;
        assert_eq!(service.get_info().await.stats.compile_requests, 0);
        let mut next = ServerStats {
            compile_requests: 4,
            cache_write_duration: Duration::from_secs(3),
            ..ServerStats::default()
        };
        next.cache_hits.increment(
            &CompilerKind::C(crate::compiler::CCompilerKind::Gcc),
            Language::C,
        );
        next.record_not_cacheable("crate-type", Some("cdylib"));
        next.validate_delta()?;
        service.merge_stats(next).await;
        let old = service.take_stats().await;
        assert_eq!(old.compile_requests, 4);
        assert_eq!(old.cache_hits.get("Rust"), None);
        assert_eq!(service.get_info().await.stats.compile_requests, 0);
        let lifetime = service.lifetime_info().await.stats;
        assert_eq!(lifetime.compile_requests, 7);
        assert_eq!(lifetime.cache_hits.all(), 2);
        assert_eq!(lifetime.cache_hits.get("Rust"), Some(&1));
        assert_eq!(lifetime.cache_hits.get("C/C++"), Some(&1));
        assert_eq!(lifetime.cache_write_duration, Duration::from_secs(5));
        assert_eq!(lifetime.not_cached_crate_types.get("bin"), Some(&1));
        assert_eq!(lifetime.not_cached_crate_types.get("cdylib"), Some(&1));
        assert_eq!(lifetime.dist_compiles.get(&peer), Some(&1));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn namespace_observer_mirrors_phase_and_cancels_only_selected_caller() -> Result<()> {
        let (service, request) = watchdog_fixture(31);
        let other = service.activities.begin(&request);
        let identity = crate::protocol::CompileIdentity::from(&request);
        let (socket, peer) = tokio::io::duplex(4096);
        let handler = util::spawn(service.clone().bind(peer));
        let mut client = tokio_util::codec::Framed::new(socket, LengthDelimitedCodec::new());
        client
            .send(Bytes::from(crate::ipc::encode(&Request::ObserveCompile(
                identity.clone(),
            ))?))
            .await?;
        let frame = client
            .next()
            .await
            .context("observer registration missing")??;
        let Response::CompileObserved(id) = crate::ipc::decode::<Response>(&frame)? else {
            bail!("unexpected observer registration");
        };
        let local =
            activity::Activity::new(id.clone(), &identity, activity::CompileOwner::Namespace);
        local.phase(Phase::RunDistributed);
        time::advance(Duration::from_secs(15)).await;
        client
            .send(Bytes::from(crate::ipc::encode(&Request::ObservePhase(
                Box::new(local.snapshot()),
            ))?))
            .await?;
        let frame = client.next().await.context("observer update missing")??;
        assert!(matches!(
            crate::ipc::decode::<Response>(&frame)?,
            Response::ObservationAccepted
        ));
        let snapshot = service
            .activities
            .snapshots()
            .into_iter()
            .find(|sample| sample.id == id)
            .context("namespace request missing")?;
        assert_eq!(snapshot.owner, activity::CompileOwner::Namespace);
        assert_eq!(snapshot.phase, Phase::RunDistributed);
        assert_eq!(snapshot.phase_age_ms, 15000);
        assert!(service.activities.cancel(&id));
        client
            .send(Bytes::from(crate::ipc::encode(&Request::ObservePhase(
                Box::new(local.snapshot()),
            ))?))
            .await?;
        let frame = client
            .next()
            .await
            .context("observer cancel response missing")??;
        let Response::RequestAborted(reason) = crate::ipc::decode::<Response>(&frame)? else {
            bail!("observer cancellation did not abort");
        };
        assert!(reason.contains("cancellation requested"));
        assert!(handler.await?.is_err());
        assert!(!other.activity.snapshot().cancellation_requested);
        assert_eq!(service.activities.snapshots().len(), 1);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn namespace_observer_aborts_actual_caller_future() -> Result<()> {
        let (service, request) = watchdog_fixture(31);
        let identity = crate::protocol::CompileIdentity::from(&request);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = crate::net::SocketAddr::Net(listener.local_addr()?);
        let peer = service.clone();
        let server = util::spawn(async move {
            let (socket, _) = listener.accept().await?;
            peer.bind(socket).await
        });
        let observer = tokio::task::spawn_blocking(move || {
            crate::client::CompileObserver::connect(&addr, &identity)
        })
        .await??;
        let (held, dropped) = tokio::sync::oneshot::channel::<()>();
        let work = async move {
            activity::phase(Phase::RunDistributed);
            let _held = held;
            future::pending::<Result<()>>().await
        };
        let cancel = async {
            time::sleep(Duration::from_secs(16)).await;
            let active = service.activities.snapshots();
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].phase, Phase::RunDistributed);
            assert_eq!(active[0].owner, activity::CompileOwner::Namespace);
            assert!(service.activities.cancel(&active[0].id));
        };
        let (result, ()) = tokio::join!(observer.run(work), cancel);
        let error = result.expect_err("caller-side work must abort");
        assert!(format!("{error:#}").contains("cancellation requested"));
        assert!(dropped.await.is_err());
        assert!(server.await?.is_err());
        assert_eq!(
            service.activities.snapshots(),
            [] as [crate::server::activity::CompileActivity; 0]
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn control_rpc_heartbeats_do_not_extend_deadline() -> Result<()> {
        let heartbeat = sccache_timing::timeouts().ipc_heartbeat();
        let budget = heartbeat * 2 + heartbeat / 2;
        let started = time::Instant::now();
        let (tx, mut rx) = mpsc::unbounded();
        let mut sink = tx.sink_err_into::<Error>();
        let monitor = SccacheService::<ProcessCommandCreator>::monitor_control(
            &mut sink,
            future::pending::<Result<()>>(),
            budget,
        );
        tokio::pin!(monitor);
        let result = async {
            for tick in 1..=2 {
                assert!(matches!(
                    rx.next().await,
                    Some(Frame::Message {
                        message: Response::Heartbeat
                    })
                ));
                assert_eq!(started.elapsed(), heartbeat * tick);
            }
            assert!(matches!(
                rx.next().await,
                Some(Frame::Message {
                    message: Response::RequestAborted(_)
                })
            ));
            assert_eq!(started.elapsed(), budget);
            Ok::<_, Error>(())
        };
        let (error, received) = tokio::join!(monitor, result);
        received?;
        assert!(error.is_err());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_reports_age_without_resetting_phase_deadline() -> Result<()> {
        let (service, request) = watchdog_fixture(31);
        let heartbeat = sccache_timing::timeouts().ipc_heartbeat();
        let budget = service.compile_limits.budget(Phase::DetectCompiler);
        let registration = service.activities.begin(&request);
        let activity = Arc::clone(&registration.activity);
        let (tx, mut rx) = mpsc::unbounded();
        let mut sink = tx.sink_err_into::<Error>();
        let monitor =
            service.monitor_compile(&activity, &mut sink, future::pending::<Result<()>>());
        tokio::pin!(monitor);
        let mut elapsed = heartbeat;
        while elapsed < budget {
            let frame = tokio::select! {
                message = rx.next() => message.context("heartbeat channel closed")?,
                result = &mut monitor => bail!("premature watchdog completion: {result:?}"),
            };
            let Frame::Message {
                message: Response::CompileProgress(snapshot),
            } = frame
            else {
                bail!("not a progress notification");
            };
            assert_eq!(snapshot.phase, Phase::DetectCompiler);
            assert_eq!(Duration::from_millis(snapshot.phase_age_ms), elapsed);
            elapsed += heartbeat;
        }
        let error = monitor.await.expect_err("stranded phase must expire");
        assert!(error.to_string().contains("DetectCompiler phase deadline"));
        let age = Duration::from_millis(activity.snapshot().phase_age_ms);
        assert!(age >= budget && age < budget + heartbeat);
        drop(registration);
        assert_eq!(
            service.activities.snapshots(),
            [] as [crate::server::activity::CompileActivity; 0]
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn real_phase_transition_allows_long_compilation_and_completion() -> Result<()> {
        let (service, request) = watchdog_fixture(20);
        let heartbeat = sccache_timing::timeouts().ipc_heartbeat();
        let transition = Duration::from_secs(11);
        let execution = Duration::from_secs(60);
        let registration = service.activities.begin(&request);
        let activity = &registration.activity;
        let (tx, mut rx) = mpsc::unbounded();
        let mut sink = tx.sink_err_into::<Error>();
        let work = activity::scope(activity, async {
            time::sleep(transition).await;
            activity::phase(Phase::CompilerQuery);
            time::sleep(execution).await;
            Ok::<_, Error>(42)
        });
        let monitor = service.monitor_compile(activity, &mut sink, work);
        tokio::pin!(monitor);
        let mut elapsed = heartbeat;
        while elapsed < transition + execution {
            let frame = tokio::select! {
                message = rx.next() => message.context("heartbeat channel closed")?,
                result = &mut monitor => bail!("premature watchdog completion: {result:?}"),
            };
            let Frame::Message {
                message: Response::CompileProgress(snapshot),
            } = frame
            else {
                bail!("not a progress notification");
            };
            let (phase, age) = if elapsed < transition {
                (Phase::DetectCompiler, elapsed)
            } else {
                (
                    Phase::CompilerQuery,
                    elapsed
                        .checked_sub(transition)
                        .context("transition has not elapsed")?,
                )
            };
            assert_eq!(snapshot.phase, phase);
            assert_eq!(Duration::from_millis(snapshot.phase_age_ms), age);
            elapsed += heartbeat;
        }
        assert_eq!(monitor.await?, 42);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_aborts_only_the_selected_request() -> Result<()> {
        let (service, request) = watchdog_fixture(30);
        let selected = service.activities.begin(&request);
        let other = service.activities.begin(&request);
        let id = selected.activity.snapshot().id;
        assert!(!service.activities.cancel("unknown-request"));
        let (tx, _rx) = mpsc::unbounded();
        let mut sink = tx.sink_err_into::<Error>();
        let monitor = service.monitor_compile(
            &selected.activity,
            &mut sink,
            future::pending::<Result<()>>(),
        );
        let cancel = async {
            time::sleep(Duration::from_secs(1)).await;
            assert!(service.activities.cancel(&id));
        };
        let (result, ()) = tokio::join!(monitor, cancel);
        let error = result.expect_err("selected request must be cancelled");
        assert!(error.to_string().contains("cancellation requested"));
        assert!(!other.activity.snapshot().cancellation_requested);
        assert_eq!(selected.activity.snapshot().elapsed_ms, 1000);
        Ok(())
    }

    #[tokio::test]
    async fn failed_response_handler_closes_connection_without_waiting_for_peer() -> Result<()> {
        let session = CompilationSession::for_test();
        let service = SccacheService::<ProcessCommandCreator>::mock_with_session(
            session,
            tokio::runtime::Handle::current(),
        );
        let (client, server) = tokio::io::duplex(4096);
        let handler = util::spawn(service.clone().bind(server));
        let mut client = tokio_util::codec::Framed::new(client, LengthDelimitedCodec::new());
        client
            .send(Bytes::from(crate::ipc::encode(&Request::CompileStdinEnd)?))
            .await?;
        // Keep the client's write half alive while waiting for a reply.
        // Previously the server's reader retained the socket after its writer
        // returned an error, so this timed out instead of observing EOF.
        assert!(
            time::timeout(Duration::from_secs(2), client.next())
                .await?
                .is_none()
        );
        let error = handler
            .await?
            .expect_err("out-of-lifecycle input should fail");
        assert!(
            format!("{error:#}")
                .contains("compiler request outside its dedicated connection lifecycle")
        );

        // The failure is scoped to this connection, not the shared service.
        let (client, server) = tokio::io::duplex(4096);
        let handler = util::spawn(service.bind(server));
        let mut client = tokio_util::codec::Framed::new(client, LengthDelimitedCodec::new());
        client
            .send(Bytes::from(crate::ipc::encode(&Request::ZeroStats)?))
            .await?;
        let frame = time::timeout(Duration::from_secs(2), client.next())
            .await?
            .context("healthy connection closed")??;
        assert!(matches!(
            crate::ipc::decode::<Response>(&frame)?,
            Response::ZeroStats
        ));
        drop(client);
        time::timeout(Duration::from_secs(2), handler).await???;
        Ok(())
    }

    #[tokio::test]
    async fn missing_native_configuration_is_disabled() {
        let client = NativeClient::from_config(&Config::default());
        assert!(matches!(client.status().await, DistInfo::Disabled(_)));
        assert!(matches!(
            client.clone().status().await,
            DistInfo::Disabled(_)
        ));
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[tokio::test]
    async fn configured_native_client_requires_managed_node_authority() -> Result<()> {
        let endpoint = config::HTTPUrl::from_url(url::Url::parse("https://127.0.0.1:1")?);
        let mut config = Config::default();
        config.dist.native = Some(config::NativeClientConfig {
            endpoint,
            platform_contract: "ownership-test".into(),
            request_timeout_secs: 1,
            build_timeout_secs: 60,
            renewal_interval_secs: 1,
            scheduler_recovery_state: None,
            max_metadata_bytes: 64 * 1024 * 1024,
            max_result_bytes: 64 * 1024 * 1024,
        });
        let client = NativeClient::from_config(&config);
        let cloned = client.clone();
        drop(client);
        assert!(matches!(
            cloned.status().await,
            DistInfo::NotConnected(_, reason) if reason.contains("managed node")
        ));
        let error = tokio::task::spawn_blocking(move || {
            // Occupy the endpoint so a regression cannot leave a daemon running.
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let addr = crate::net::SocketAddr::with_port(listener.local_addr()?.port());
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            start_server(&config, &addr, &runtime)
        })
        .await?
        .expect_err("native standalone daemon must be rejected");
        assert!(error.to_string().contains("unified node"));
        Ok(())
    }

    #[test]
    fn test_print_cache_hits_rate_default_server_stats() {
        let stats = ServerStats::default();

        let mut writer = StringWriter::new();
        stats.print(&mut writer, false);

        let output = writer.get_output();

        assert!(output.contains("Cache hits rate                       -"));
    }

    #[test]
    fn test_print_cache_hits_rate_server_stats() {
        let mut cache_hits_counts = HashMap::new();
        cache_hits_counts.insert("Rust".to_string(), 100);
        cache_hits_counts.insert("C/C++".to_string(), 200);

        let mut cache_misses_counts = HashMap::new();
        cache_misses_counts.insert("Rust".to_string(), 50);
        cache_misses_counts.insert("Cuda".to_string(), 300);

        let stats = ServerStats {
            cache_hits: PerLanguageCount {
                counts: cache_hits_counts,
                ..Default::default()
            },
            cache_misses: PerLanguageCount {
                counts: cache_misses_counts,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut writer = StringWriter::new();
        stats.print(&mut writer, false);

        let output = writer.get_output();

        assert!(output.contains("Cache hits rate                    46.15 %"));
        assert!(output.contains("Cache hits rate (C/C++)           100.00 %"));
        assert!(output.contains("Cache hits rate (Cuda)              0.00 %"));
        assert!(output.contains("Cache hits rate (Rust)             66.67 %"));
    }

    #[test]
    fn test_print_cache_hits_rate_advanced_server_stats() {
        let mut cache_hits_counts = HashMap::new();
        cache_hits_counts.insert("rust".to_string(), 50);
        cache_hits_counts.insert("c/c++ [clang]".to_string(), 30);

        let mut cache_misses_counts = HashMap::new();
        cache_misses_counts.insert("rust".to_string(), 100);
        cache_misses_counts.insert("cuda".to_string(), 70);

        let stats = ServerStats {
            cache_hits: PerLanguageCount {
                adv_counts: cache_hits_counts,
                ..Default::default()
            },
            cache_misses: PerLanguageCount {
                adv_counts: cache_misses_counts,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut writer = StringWriter::new();
        stats.print(&mut writer, true);

        let output = writer.get_output();

        assert!(output.contains("Cache hits rate                        -"));
        assert!(output.contains("Cache hits rate (c/c++ [clang])   100.00 %"));
        assert!(output.contains("Cache hits rate (cuda)              0.00 %"));
        assert!(output.contains("Cache hits rate (rust)             33.33 %"));
    }

    // Test that 2 servers with the same hits will always be printed in the same order.
    // This test will **randomly** (not consistently) fail in case of a regression, due to HashMap iteration behaviour.
    #[test]
    fn test_print_deterministic_hits() {
        // Test a bunch of time to make the test fail often enough
        for _ in 0..5 {
            let mut stats = ServerStats::default();
            stats.dist_compiles.insert("server1".to_string(), 10);
            stats.dist_compiles.insert("server2".to_string(), 10);

            let mut writer = StringWriter::new();
            stats.print(&mut writer, false);

            // Check that the order is deterministic
            let output = writer.get_output();
            let lines: Vec<&str> = output.lines().collect();
            let find_s1 = lines
                .iter()
                .position(|line| line.contains("server1"))
                .unwrap();
            let find_s2 = lines
                .iter()
                .position(|line| line.contains("server2"))
                .unwrap();
            assert!(find_s1 < find_s2);
        }
    }

    #[test]
    fn test_print_non_cacheable_crate_type_details() {
        let mut stats = ServerStats::default();
        stats.record_not_cacheable("crate-type", Some("bin"));
        stats.record_not_cacheable("crate-type", Some("bin"));
        stats.record_not_cacheable("crate-type", Some("proc-macro"));
        stats.record_not_cacheable("crate-type", Some("No crate-type passed"));
        stats.record_not_cacheable("missing input", None);

        let mut writer = StringWriter::new();
        stats.print(&mut writer, false);

        let output = writer.get_output();
        assert_eq!(stats.requests_not_cacheable, 5);
        assert_eq!(stats.not_cached.get("crate-type"), Some(&4));
        assert_eq!(stats.not_cached_crate_types.get("bin"), Some(&2));
        assert!(output.contains("Non-cacheable reasons:"));
        assert!(output.contains("crate-type"));
        assert!(output.contains("missing input"));
        assert!(output.contains("Non-cacheable crate types:"));
        assert!(output.contains("bin"));
        assert!(output.contains("proc-macro"));
        assert!(output.contains("No crate-type passed"));
    }
    #[test]
    fn fatal_error_message_does_not_repeat_the_error() {
        let err = anyhow::anyhow!("inner").context("outer");
        assert_eq!(
            fatal_error_message(&err),
            "sccache: encountered fatal error\nsccache: error: outer\nsccache: caused by: inner\n"
        );
    }
}
