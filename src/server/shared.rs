//! Root-owned shared daemon; compiler work is delegated to a private child
//! which enters the peer's filesystem and irreversibly assumes its credentials.
mod bootstrap;
#[cfg(feature = "dist-client")]
pub mod digests;
mod executor;
#[cfg(feature = "dist-client")]
pub mod installations;
mod peer;
#[cfg(feature = "dist-client")]
pub mod probe_artifact;
#[cfg(feature = "dist-client")]
pub mod probe_store;
pub use peer::Peer;

use super::{Message, SccacheResponse, SccacheService, activity};
use crate::config::{CompilerAliases, Config, SharedDaemonConfig};
use crate::jobserver::Client;
use crate::mock_command::CommandCreatorSync;
use crate::protocol::{
    Compile, CompileFinished, CompileIdentity, CompileOutput, CompileOutputChunk, CompileResponse,
    DeclaredAction, Response,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, chown};
#[cfg(feature = "dist-client")]
use std::os::unix::net::UnixDatagram;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

const HELPER_ARG: &str = "--internal-shared-executor";
#[cfg(test)]
use crate::ipc::MAX_FRAME_BYTES as MAX_FRAME;
use crate::ipc::{frame, read_sync as read_sync_frame};

#[derive(Serialize, Deserialize)]
struct Credentials {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    umask: u32,
    join_mount: bool,
    join_pid: bool,
    parent_pid: u32,
}

#[derive(Serialize, Deserialize)]
struct Job {
    timeouts: sccache_timing::Timeouts,
    activity_id: String,
    operation: Operation,
    aliases: CompilerAliases,
}

#[derive(Serialize, Deserialize)]
pub(super) enum Operation {
    Compile(Compile),
    DeclaredAction(DeclaredAction),
}

impl Operation {
    fn identity(&self) -> CompileIdentity {
        match self {
            Self::Compile(compile) => CompileIdentity::from(compile),
            Self::DeclaredAction(action) => action.identity.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
enum ExecutorEvent {
    Progress(Box<activity::CompileActivity>),
    Output(CompileOutputChunk),
    Finished(CompileFinished),
    Aborted,
}

pub(super) struct SharedExecutor {
    pub(super) policy: SharedDaemonConfig,
    jobserver: Client,
    executors: Arc<tokio::sync::Semaphore>,
    #[cfg(all(
        feature = "dist-client",
        target_env = "gnu",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    inspection_facts: tokio::sync::Semaphore,
    #[cfg(feature = "direct-metrics")]
    admission_lanes: Vec<crate::telemetry::AdmissionLane>,
    #[cfg(feature = "dist-client")]
    preparations: Arc<tokio::sync::Semaphore>,
    aliases: CompilerAliases,
    result_byte_limit: u64,
    #[cfg(feature = "dist-client")]
    memo_broker: Arc<digests::Broker>,
}

fn root_owned(metadata: &fs::Metadata) -> bool {
    metadata.uid() == 0 && metadata.mode() & 0o022 == 0
}

pub(super) fn for_listener(
    config: &Config,
    client: &Client,
    addr: &crate::net::SocketAddr,
    #[cfg(feature = "dist-client")] memo_broker: Option<Arc<digests::Broker>>,
) -> io::Result<Option<Arc<SharedExecutor>>> {
    if let Some(policy) = config.shared_daemon.clone() {
        if !addr.is_unix_path() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shared daemon requires a pathname Unix socket",
            ));
        }
        Ok(Some(Arc::new(
            SharedExecutor::new(
                config,
                policy,
                client.clone(),
                #[cfg(feature = "dist-client")]
                memo_broker,
            )
            .map_err(io::Error::other)?,
        )))
    } else {
        Ok(None)
    }
}

pub(super) fn prepare_listener(path: &Path) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    ensure!(
        // SAFETY: these credential queries have no pointer arguments.
        unsafe { libc::geteuid() == 0 && libc::getuid() == 0 },
        "shared daemon must run as root"
    );
    let executable = fs::metadata("/proc/self/exe")?;
    ensure!(
        executable.is_file() && root_owned(&executable) && executable.mode() & 0o6000 == 0,
        "install a root-owned, non-writable sccache binary before enabling shared mode"
    );
    ensure!(
        path.is_absolute(),
        "shared daemon requires an absolute pathname socket"
    );
    let parent = path
        .parent()
        .context("shared socket has no parent")?
        .canonicalize()?;
    ensure!(
        path.parent() == Some(parent.as_path()),
        "shared socket parent must be canonical"
    );
    for ancestor in parent.ancestors() {
        let metadata = fs::metadata(ancestor)?;
        ensure!(
            metadata.is_dir() && root_owned(&metadata),
            "unsafe shared socket directory: {}",
            ancestor.display()
        );
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_socket() && metadata.uid() == 0,
                "refusing to remove an untrusted shared socket path"
            );
            match UnixStream::connect(path) {
                Ok(_) => return Err(io::Error::from(io::ErrorKind::AddrInUse).into()),
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(super) fn secure_listener(path: &Path, policy: &SharedDaemonConfig) -> io::Result<()> {
    chown(path, Some(0), Some(policy.socket_gid))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
}

/// Retry an individual interrupted, restartable descriptor operation. Never
/// retry an accepted compile or a protocol message with unknown completion.
fn retry_interrupted<T>(mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

async fn read_result(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    activity: &activity::Activity,
    result_byte_limit: u64,
) -> Result<CompileFinished> {
    let mut output = CompileOutput::default();
    loop {
        match crate::ipc::read_async(reader).await? {
            ExecutorEvent::Progress(sample) => activity.observe_executor(*sample)?,
            ExecutorEvent::Output(chunk) => output.push(chunk, result_byte_limit)?,
            ExecutorEvent::Finished(result) => return output.finish(result),
            ExecutorEvent::Aborted => return Err(anyhow::Error::msg(output.abort()?)),
        }
    }
}

// On cancellation, kill the private process group while the child PID is
// still owned by the caller. No root daemon threads change credentials.
struct GroupGuard(Option<i32>);
impl Drop for GroupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            // SAFETY: pid is the positive ID of our private process group;
            // a negative ID targets only that group.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
    }
}

#[cfg(all(
    feature = "dist-client",
    target_env = "gnu",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
fn select_lane<'a>(
    executors: &'a tokio::sync::Semaphore,
    facts: &'a tokio::sync::Semaphore,
    operation: &Operation,
) -> &'a tokio::sync::Semaphore {
    match operation {
        Operation::Compile(request) if crate::compiler::inspection_facts::eligible(request) => {
            facts
        }
        _ => executors,
    }
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_env = "gnu",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
#[test]
fn inspection_facts_remain_bounded_while_compile_admission_is_held() {
    let bulk = tokio::sync::Semaphore::new(1);
    let facts = tokio::sync::Semaphore::new(1);
    let compile = |arg: &str| {
        Operation::Compile(Compile {
            client_pid: 1,
            exe: "/release/bin/rustc".into(),
            cwd: "/".into(),
            args: vec![arg.into()],
            env_vars: vec![(
                crate::compiler::CARGO_INSPECTION_ROOT.into(),
                "/release".into(),
            )],
            planned: None,
        })
    };
    let _busy = select_lane(&bulk, &facts, &compile("input.rs"))
        .try_acquire()
        .unwrap();
    assert!(
        select_lane(&bulk, &facts, &compile("second.rs"))
            .try_acquire()
            .is_err()
    );
    let _info = select_lane(&bulk, &facts, &compile("-vV"))
        .try_acquire()
        .unwrap();
    assert!(
        select_lane(&bulk, &facts, &compile("-vV"))
            .try_acquire()
            .is_err()
    );
}

impl SharedExecutor {
    pub(super) fn new(
        config: &Config,
        policy: SharedDaemonConfig,
        jobserver: Client,
        #[cfg(feature = "dist-client")] memo_broker: Option<Arc<digests::Broker>>,
    ) -> Result<Self> {
        ensure!(
            !config.client_side_mode,
            "shared daemon requires credential-isolated execution"
        );
        let capacity = policy.max_executors.map_or_else(
            || jobserver.capacity().saturating_mul(6).max(1),
            std::num::NonZeroUsize::get,
        );
        ensure!(
            capacity <= tokio::sync::Semaphore::MAX_PERMITS,
            "shared executor limit exceeds semaphore capacity"
        );
        #[cfg(feature = "dist-client")]
        let preparations = {
            let limit = policy.max_preparations.map_or_else(
                || jobserver.capacity().max(1).min(capacity),
                std::num::NonZeroUsize::get,
            );
            ensure!(
                limit <= tokio::sync::Semaphore::MAX_PERMITS && limit <= capacity,
                "shared preparation limit exceeds outstanding executor capacity"
            );
            Arc::new(tokio::sync::Semaphore::new(limit))
        };
        let executors = Arc::new(tokio::sync::Semaphore::new(capacity));
        #[cfg(feature = "direct-metrics")]
        let admission_lanes = {
            use crate::telemetry::AdmissionLane;
            let lanes = std::iter::once(AdmissionLane {
                class: "executor",
                capacity,
                permits: Arc::clone(&executors),
            });
            // No permits have been handed out yet; capture the immutable
            // configured preparation capacity before publishing the service.
            #[cfg(feature = "dist-client")]
            let lanes = lanes.chain(std::iter::once(AdmissionLane {
                class: "preparation",
                capacity: preparations.available_permits(),
                permits: Arc::clone(&preparations),
            }));
            lanes.collect()
        };
        Ok(Self {
            policy,
            jobserver,
            #[cfg(feature = "dist-client")]
            preparations,
            executors,
            #[cfg(all(
                feature = "dist-client",
                target_env = "gnu",
                any(target_arch = "aarch64", target_arch = "x86_64")
            ))]
            inspection_facts: tokio::sync::Semaphore::new(1),
            #[cfg(feature = "direct-metrics")]
            admission_lanes,
            aliases: config.compiler_aliases.clone(),
            result_byte_limit: config
                .dist
                .native
                .as_ref()
                .context("shared daemon requires native result policy")?
                .max_result_bytes,
            #[cfg(feature = "dist-client")]
            memo_broker: memo_broker.unwrap_or_else(|| {
                Arc::new(digests::Broker::new(
                    config.dist.native_installation_catalogs.clone(),
                    None,
                ))
            }),
        })
    }

    #[cfg(feature = "direct-metrics")]
    pub(super) fn register_admission_metrics(&self) -> Option<crate::telemetry::Registration> {
        crate::telemetry::register_admission(
            crate::telemetry::RuntimeRole::Submission,
            self.admission_lanes.iter().cloned(),
        )
    }

    pub(super) fn capacity(&self) -> usize {
        self.executors.available_permits()
    }

    pub(super) fn response<C>(
        self: Arc<Self>,
        service: SccacheService<C>,
        peer: Arc<Peer>,
        operation: Operation,
    ) -> SccacheResponse
    where
        C: CommandCreatorSync + Clone + Send + Sync + 'static,
    {
        #[cfg(all(
            feature = "dist-client",
            target_env = "gnu",
            any(target_arch = "aarch64", target_arch = "x86_64")
        ))]
        if let Operation::Compile(request) = &operation
            && crate::compiler::inspection_facts::route(request)
                == crate::compiler::inspection_facts::Route::Reject
        {
            return Message::WithoutBody(Response::Compile(CompileResponse::RejectedCompilation(
                "read-only Cargo inspection refused a non-fact request".into(),
            )));
        }
        Message::WithBody(
            Response::Compile(CompileResponse::CompileStarted),
            Box::pin(async move {
                self.execute(service, peer, operation)
                    .await
                    .map(Response::CompileFinished)
            }),
        )
    }

    #[cfg(feature = "dist-client")]
    fn serve_memos(
        &self,
        peer: &Peer,
        digest_broker: UnixStream,
    ) -> Result<tokio::task::JoinHandle<Result<()>>> {
        let scope = digests::Scope::capture(&peer.context)?;
        let broker = Arc::clone(&self.memo_broker);
        Ok(tokio::task::spawn_blocking(move || {
            broker.serve(digest_broker, scope)
        }))
    }

    async fn admit(&self, operation: &Operation) -> Result<tokio::sync::SemaphorePermit<'_>> {
        let _waiting = activity::ChildActivity::waiting();
        let slots = self.executors.as_ref();
        #[cfg(all(
            feature = "dist-client",
            target_env = "gnu",
            any(target_arch = "aarch64", target_arch = "x86_64")
        ))]
        let slots = select_lane(slots, &self.inspection_facts, operation);
        #[cfg(not(all(
            feature = "dist-client",
            target_env = "gnu",
            any(target_arch = "aarch64", target_arch = "x86_64")
        )))]
        let _ = operation;
        Ok(slots.acquire().await?)
    }

    async fn execute<C>(
        &self,
        service: SccacheService<C>,
        peer: Arc<Peer>,
        operation: Operation,
    ) -> Result<CompileFinished>
    where
        C: CommandCreatorSync + Clone + Send + Sync + 'static,
    {
        // Bound outstanding executors separately from physical compiler work.
        let activity = activity::current().context("missing shared compile activity")?;
        let _slot = self.admit(&operation).await?;
        ensure!(
            peer::alive(peer.context.pidfd.as_fd())?,
            "compile requester exited"
        );
        let (broker, helper) = UnixStream::pair()?;
        let (permit_broker, permit_helper) = UnixStream::pair()?;
        #[cfg(feature = "dist-client")]
        let (digest_broker, digest_helper) = UnixStream::pair()?;
        #[cfg(feature = "dist-client")]
        let (preparation_broker, preparation_helper) = UnixStream::pair()?;
        #[cfg(feature = "dist-client")]
        let (result_broker, result_helper) = UnixDatagram::pair()?;
        let (bootstrap, executor_input) = UnixStream::pair()?;
        let mut child = spawn_executor(executor_input)?;
        let pid = i32::try_from(child.id().context("missing executor PID")?)?;
        let mut group = GroupGuard(Some(pid));
        bootstrap::Bootstrap {
            broker: helper.as_fd(),
            mount: peer.context.mount.as_fd(),
            root: peer.context.root.as_fd(),
            stdin: peer.stdin.as_fd(),
            permit: permit_helper.as_fd(),
            pid_namespace: peer.context.pid_namespace.as_fd(),
            #[cfg(feature = "dist-client")]
            digest: digest_helper.as_fd(),
            #[cfg(feature = "dist-client")]
            preparation: preparation_helper.as_fd(),
            #[cfg(feature = "dist-client")]
            native_descriptors: result_helper.as_fd(),
        }
        .send(&bootstrap)?;
        drop(helper);
        drop(permit_helper);
        let permit_task = crate::util::spawn(crate::jobserver::remote::serve(
            permit_broker,
            self.jobserver.clone(),
        ));
        #[cfg(feature = "dist-client")]
        let digest_task = {
            drop(digest_helper);
            self.serve_memos(&peer, digest_broker)?
        };
        #[cfg(feature = "dist-client")]
        let preparation_task = {
            drop(preparation_helper);
            crate::util::spawn(crate::jobserver::remote::serve_preparation(
                preparation_broker,
                Arc::clone(&self.preparations),
            ))
        };
        #[cfg(feature = "dist-client")]
        drop(result_helper);
        broker.set_nonblocking(true)?;
        let broker = tokio::net::UnixStream::from_std(broker)?;
        let broker_task = crate::util::spawn(service.bind_with_role(
            broker,
            super::ConnectionRole::PrivateExecutor {
                uid: peer.uid(),
                #[cfg(feature = "dist-client")]
                native_descriptors: Arc::new(crate::dist::native::broker::NativeDescriptors::new(
                    result_broker,
                )),
            },
        ));

        bootstrap.set_nonblocking(true)?;
        let mut input = tokio::net::UnixStream::from_std(bootstrap)?;
        let job = Job {
            timeouts: sccache_timing::timeouts().clone(),
            activity_id: activity.snapshot().id,
            operation,
            aliases: self.aliases.clone(),
        };
        input.write_all(&frame(&peer.context.credentials)?).await?;
        input.write_all(&frame(&job)?).await?;
        input.shutdown().await?;
        drop(input);
        let mut output = child.stdout.take().context("missing executor output")?;
        let result = read_result(&mut output, &activity, self.result_byte_limit).await?;
        let status = child.wait().await?;
        group.0 = None;
        // Wait until the private connection has closed, including pending stats.
        broker_task.await??;
        permit_task.await??;
        #[cfg(feature = "dist-client")]
        digest_task.await??;
        #[cfg(feature = "dist-client")]
        preparation_task.await??;
        ensure!(status.success(), "shared executor exited with {status}");
        Ok(result)
    }
}

fn spawn_executor(input: UnixStream) -> Result<tokio::process::Child> {
    let mut command = std::process::Command::new("/proc/self/exe");
    command
        .arg(HELPER_ARG)
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::from(OwnedFd::from(input)))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .process_group(0);
    // The operator's logging filter is the only inherited environment
    // setting. The executor initializes it after dropping credentials,
    // before installing the request's environment.
    if let Some(filter) = std::env::var_os(crate::LOGGING_ENV) {
        command.env(crate::LOGGING_ENV, filter);
    }
    // Private descriptors arrive after exec. The normal launch can use
    // posix_spawn rather than copying the daemon's large address space.
    // The publication writer guard may still need a child-side close hook.
    Ok(sccache_build::process_spawn::launch(|guard| {
        guard.prepare(&mut command);
        tokio::process::Command::from(command)
            .kill_on_drop(true)
            .spawn()
    })?)
}

pub fn run_if_requested() -> Option<Result<()>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|arg| arg == HELPER_ARG) {
        Some(executor::run())
    } else {
        None
    }
}

#[cfg(test)]
mod retry_tests {
    use super::*;

    fn test_activity() -> activity::Activity {
        activity::Activity::new(
            "large-result".into(),
            &crate::protocol::CompileIdentity {
                client_pid: 123,
                exe: "rustc".into(),
                cwd: "/build".into(),
            },
            activity::CompileOwner::Daemon,
        )
    }

    #[tokio::test]
    async fn private_executor_transfers_large_binary_output_and_status() -> Result<()> {
        let stdout = vec![0xff; MAX_FRAME + 1];
        let stderr = vec![0x80; MAX_FRAME + 3];
        let mut wire = Vec::new();
        executor::write_result(
            &mut wire,
            Ok(CompileFinished {
                retcode: Some(1),
                stdout: stdout.clone(),
                stderr: stderr.clone(),
                color_mode: crate::compiler::ColorMode::Off,
                ..Default::default()
            }),
        )?;
        let limit = (stdout.len() + stderr.len()) as u64;
        let result = read_result(&mut wire.as_slice(), &test_activity(), limit).await?;
        assert_eq!(result.retcode, Some(1));
        assert_eq!(result.color_mode, crate::compiler::ColorMode::Off);
        assert!(result.stdout == stdout && result.stderr == stderr);
        let error = read_result(&mut wire.as_slice(), &test_activity(), limit - 1)
            .await
            .expect_err("aggregate result budget must apply");
        assert!(error.to_string().contains("result byte budget"));
        assert!(
            read_result(&mut &wire[..wire.len() - 1], &test_activity(), limit)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn private_executor_preserves_large_abort_reason() -> Result<()> {
        let reason = "aborted ä".repeat(MAX_FRAME / 8 + 1);
        let mut wire = Vec::new();
        executor::write_result(&mut wire, Err(anyhow::Error::msg(reason.clone())))?;
        let error = read_result(&mut wire.as_slice(), &test_activity(), reason.len() as u64)
            .await
            .expect_err("abort must remain an error");
        ensure!(error.to_string() == reason, "abort diagnostic changed");
        Ok(())
    }

    #[test]
    fn interrupted_descriptor_operations_restart_but_other_errors_propagate() {
        let mut attempts = 0;
        let result = retry_interrupted(|| {
            attempts += 1;
            if attempts < 3 {
                Err(io::Error::from_raw_os_error(libc::EINTR))
            } else {
                Ok(42)
            }
        });
        assert_eq!(result.unwrap(), 42);
        assert_eq!(attempts, 3);

        let mut attempts = 0;
        let error = retry_interrupted(|| {
            attempts += 1;
            Err::<(), _>(io::Error::from_raw_os_error(libc::EBADF))
        })
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
        assert_eq!(attempts, 1);
    }
}
