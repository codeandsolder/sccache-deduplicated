//! The single-threaded trusted entry point drops privileges before decoding
//! the user's compile request or running any compiler-related code.
use super::{
    Credentials, ExecutorEvent, Job, Operation, bootstrap::Bootstrap, frame, read_sync_frame,
    retry_interrupted,
};
use crate::client::{ServerConnection, connection_task};
use crate::jobserver::Client;
use crate::mock_command::ProcessCommandCreator;
use crate::protocol::{CompileFinished, CompileResponse, Request};
use crate::server::{SccacheService, ServiceSettings, WaitUntilZero, activity};
use crate::session::IpcSession;
use anyhow::{Context, Result, bail, ensure};
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
#[cfg(feature = "dist-client")]
use std::os::unix::net::UnixDatagram;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::sync::Arc;
use std::time::Duration;

fn checked(result: libc::c_int) -> io::Result<()> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn open_pidfd(pid: libc::pid_t) -> Result<OwnedFd> {
    retry_interrupted(|| {
        // SAFETY: pid identifies the current process or its verified parent.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::c_int::try_from(fd).map_err(io::Error::other)?;
        // SAFETY: pidfd_open returned a new owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    })
    .context("open supervisor pidfd")
}

// The private launcher is still single-threaded. setns(CLONE_NEWPID)
// changes only the namespace of subsequently created children.
fn enter_pid_namespace(credentials: &Credentials, namespace: &OwnedFd) -> Result<OwnedFd> {
    let daemon_pid = i32::try_from(credentials.parent_pid)?;
    // SAFETY: only process-local queries and parent-death signal setup.
    unsafe {
        checked(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
        ensure!(libc::getppid() == daemon_pid, "shared daemon disappeared");
    }
    if !credentials.join_pid {
        return open_pidfd(daemon_pid);
    }
    // SAFETY: this is the current process, prior to fork.
    let supervisor = open_pidfd(unsafe { libc::getpid() })?;
    // SAFETY: a verified peer PID namespace, before any threads or runtime.
    let child = unsafe {
        checked(libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWPID))
            .context("enter requester PID namespace")?;
        libc::fork()
    };
    if child < 0 {
        return Err(io::Error::last_os_error()).context("fork namespace executor");
    }
    if child > 0 {
        supervise_child(child);
    }
    Ok(supervisor)
}

fn supervise_child(child: libc::pid_t) -> ! {
    // SAFETY: the single-threaded supervisor owns this child. Close every
    // inherited pipe/socket copy so only the executor can hold them open.
    // No Rust destructors or stdio operations run in this supervisor.
    unsafe {
        if libc::syscall(libc::SYS_close_range, 0_u32, u32::MAX, 0_u32) < 0 {
            libc::_exit(1);
        }
        let mut status = 0;
        loop {
            if libc::waitpid(child, &raw mut status, 0) == child {
                libc::_exit(if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    128 + libc::WTERMSIG(status)
                });
            }
            if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                libc::_exit(1);
            }
        }
    }
}

fn assume(
    credentials: &Credentials,
    mount: &OwnedFd,
    root: &OwnedFd,
    supervisor: &OwnedFd,
) -> Result<()> {
    // SAFETY: this entry point executes before constructing runtimes or
    // spawning threads. Both namespace descriptors come from the authenticated
    // peer, opened by the root daemon, not from user-controlled pathname data.
    unsafe {
        if credentials.join_mount {
            checked(libc::setns(mount.as_raw_fd(), libc::CLONE_NEWNS))
                .context("enter requester mount namespace")?;
        }
        checked(libc::fchdir(root.as_raw_fd()))?;
        checked(libc::chroot(c".".as_ptr()))?;
        checked(libc::chdir(c"/".as_ptr()))?;
        libc::umask(credentials.umask);
        checked(libc::setgroups(
            credentials.groups.len(),
            credentials.groups.as_ptr(),
        ))?;
        checked(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        if credentials.uid != 0 {
            const NO_SETUID_FIXUP: libc::c_int = 1 << 2;
            // Do not inherit a service configuration that preserves root
            // capabilities across the UID transition.
            checked(libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0))?;
            let securebits = libc::prctl(libc::PR_GET_SECUREBITS, 0, 0, 0, 0);
            checked(securebits)?;
            ensure!(
                securebits & NO_SETUID_FIXUP == 0,
                "unsafe inherited securebits"
            );
            checked(libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            ))?;
        }
        checked(libc::setresgid(
            credentials.gid,
            credentials.gid,
            credentials.gid,
        ))?;
        checked(libc::setresuid(
            credentials.uid,
            credentials.uid,
            credentials.uid,
        ))?;
        checked(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0))?;
        // Credential changes clear PDEATHSIG; arm it after dropping them.
        checked(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
        ensure!(
            super::peer::alive(supervisor.as_fd())?,
            "shared executor supervisor disappeared"
        );
    }
    Ok(())
}

fn rejected_compile(reason: &str) -> CompileFinished {
    CompileFinished {
        // This is a declared planner rejection, not a compiler diagnostic.
        retcode: Some(-2),
        stderr: format!("sccache: {reason}\n").into_bytes(),
        ..CompileFinished::default()
    }
}

#[test]
fn explicit_rejection_is_a_terminal_result() {
    let rejected = rejected_compile("Remote compilation rejected: unsupported invocation");
    assert_eq!(rejected.retcode, Some(-2));
    assert_eq!(
        rejected.stderr,
        b"sccache: Remote compilation rejected: unsupported invocation\n"
    );
}

async fn execute_job(
    job: Job,
    broker: UnixStream,
    permit: UnixStream,
    #[cfg(feature = "dist-client")] memos: super::digests::MemoTransport,
    #[cfg(feature = "dist-client")] preparation: UnixStream,
    #[cfg(feature = "dist-client")] native_descriptors: UnixDatagram,
) -> Result<CompileFinished> {
    let session = IpcSession::connect(ServerConnection::new(Box::new(broker))?).await?;
    #[cfg(all(
        feature = "dist-client",
        target_env = "gnu",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    if let Operation::Compile(request) = &job.operation
        && crate::compiler::inspection_facts::route(request)
            != crate::compiler::inspection_facts::Route::Ordinary
    {
        use crate::compiler::inspection_facts::{Route, route};
        // Never hand a marked request to the ordinary compile pipeline. A
        // caller-dependent query keeps the existing physical admission and is
        // never memoized. The isolated fact slot can only run a closed query.
        activity::phase(activity::Phase::CompilerQuery);
        let _physical = match route(request) {
            Route::Facts => None,
            Route::CallerDependent => Some(Client::with_remote(permit)?.acquire().await?),
            Route::Ordinary | Route::Reject => bail!("invalid read-only Cargo compiler request"),
        };
        let request = request.clone();
        let memo = crate::compiler::probe_memo::ProbeMemo::shared(memos);
        return crate::compiler::preparation::blocking(
            &tokio::runtime::Handle::current(),
            move || crate::compiler::inspection_facts::answer(&request, &memo),
        )
        .await?;
    }
    match job.operation {
        Operation::Compile(compile_request) => {
            compile(
                compile_request,
                job.aliases,
                session,
                permit,
                #[cfg(feature = "dist-client")]
                memos,
                #[cfg(feature = "dist-client")]
                preparation,
                #[cfg(feature = "dist-client")]
                native_descriptors,
            )
            .await
        }
        Operation::DeclaredAction(action) => {
            #[cfg(feature = "dist-client")]
            {
                crate::action_cli::execute(
                    action.manifest,
                    &session,
                    Some(crate::jobserver::remote::RemoteClient::new(preparation)?),
                    Some(Arc::new(
                        crate::dist::native::broker::NativeDescriptors::new(native_descriptors),
                    )),
                    Some(memos),
                    &tokio::runtime::Handle::current(),
                )
                .await
            }
            #[cfg(not(feature = "dist-client"))]
            {
                let _ = action;
                bail!("declared commands require native action support");
            }
        }
    }
}

async fn compile(
    mut compile: crate::protocol::Compile,
    aliases: crate::config::CompilerAliases,
    session: IpcSession,
    permit: UnixStream,
    #[cfg(feature = "dist-client")] memos: super::digests::MemoTransport,
    #[cfg(feature = "dist-client")] preparation: UnixStream,
    #[cfg(feature = "dist-client")] native_descriptors: UnixDatagram,
) -> Result<CompileFinished> {
    // Use the attested real executable for both cacheable work and the
    // daemon-owned compiler query; a strict launcher must not resubmit the job.
    compile.exe = aliases.resolve(compile.exe.into())?.into_os_string();
    let conn = session.conn();
    #[cfg(feature = "dist-client")]
    let native_client = session.native_client(
        &[],
        None,
        aliases.clone(),
        Some(memos),
        Some(crate::jobserver::remote::RemoteClient::new(preparation)?),
        Some(Arc::new(
            crate::dist::native::broker::NativeDescriptors::new(native_descriptors),
        )),
    );
    #[cfg(not(feature = "dist-client"))]
    let native_client = crate::server::NativeClient::default();
    let jobserver = Client::with_remote(permit)?;
    let (tx, _rx) = futures::channel::mpsc::channel(1);
    let (_, info) = WaitUntilZero::new();
    let service = SccacheService::<ProcessCommandCreator>::new(
        native_client,
        session.into_session(),
        &jobserver,
        tokio::runtime::Handle::current(),
        tx,
        info,
        ServiceSettings {
            compiler_aliases: aliases,
            ..ServiceSettings::default()
        },
    );

    let (response, finished) = service.compile_direct(compile.clone()).await?;
    let result = match response {
        CompileResponse::CompileStarted => finished.context("accepted compile has no result"),
        CompileResponse::UnsupportedCompiler(exe) => Ok(rejected_compile(&format!(
            "Compiler not supported: {}",
            exe.to_string_lossy()
        ))),
        CompileResponse::RejectedCompilation(reason) => Ok(rejected_compile(&format!(
            "Remote compilation rejected: {reason}"
        ))),
        CompileResponse::StdinRequired(_) => bail!("unexpected shared compiler stdin request"),
        CompileResponse::CompilerQuery => {
            // Compiler queries run with the request's credentials and paths.
            activity::phase(activity::Phase::CompilerQuery);
            let mut child = activity::ChildActivity::waiting();
            let _token = jobserver.acquire().await?;
            child.started();
            let mut command = tokio::process::Command::new(&compile.exe);
            command
                .args(&compile.args)
                .env_clear()
                .envs(compile.env_vars)
                .current_dir(&compile.cwd)
                .stdin(std::process::Stdio::inherit())
                .kill_on_drop(true)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let output = sccache_build::process_spawn::launch(|guard| {
                guard.prepare(command.as_std_mut());
                command.spawn()
            })?
            .wait_with_output()
            .await?;
            Ok(CompileFinished {
                retcode: output.status.code(),
                signal: output.status.signal(),
                stdout: output.stdout,
                stderr: output.stderr,
                ..CompileFinished::default()
            })
        }
    };
    let stats = service.take_stats().await;
    connection_task(conn, move |conn| {
        conn.request(Request::RecordStats(Box::new(stats)))
    })
    .await?;
    result
}

pub(super) fn run() -> Result<()> {
    // SAFETY: geteuid has no preconditions; direct invocation by ordinary users
    // cannot turn this entry point into a privileged process.
    ensure!(
        // SAFETY: these credential queries have no pointer arguments.
        unsafe { libc::geteuid() == 0 && libc::getuid() == 0 },
        "shared executor must be launched by root daemon"
    );
    let input = io::stdin();
    let Bootstrap {
        broker,
        mount,
        root,
        stdin,
        permit,
        pid_namespace,
        #[cfg(feature = "dist-client")]
        digest,
        #[cfg(feature = "dist-client")]
        preparation,
        #[cfg(feature = "dist-client")]
        native_descriptors,
    } = Bootstrap::receive(&input)?;
    let mut input = input.lock();
    let credentials: Credentials = read_sync_frame(&mut input)?;
    let supervisor = enter_pid_namespace(&credentials, &pid_namespace)?;
    drop(pid_namespace);
    assume(&credentials, &mount, &root, &supervisor)?;
    drop(supervisor);
    crate::init_logging();
    crate::util::initialize_shared_umask(credentials.umask)?;
    drop(mount);
    drop(root);
    // Only now is the user-provided compiler request decoded.
    let job: Job = read_sync_frame(&mut input)?;
    crate::config::configure_timeouts(Some(&job.timeouts))?;
    drop(input);
    // SAFETY: stdin is a live descriptor duplicated from the authenticated peer.
    checked(unsafe { libc::dup2(stdin.as_raw_fd(), libc::STDIN_FILENO) })?;
    drop(stdin);
    if let Operation::Compile(compile) = &job.operation {
        std::env::set_current_dir(&compile.cwd)?;
        for (key, value) in &compile.env_vars {
            // SAFETY: still single threaded, before constructing the runtime and
            // after irreversible privilege drop. Compiler discovery observes the
            // same environment as the requesting user.
            unsafe { std::env::set_var(key, value) };
        }
    }
    let runtime = crate::util::new_client_runtime()?;
    runtime.block_on(report_compile(
        job,
        UnixStream::from(broker),
        UnixStream::from(permit),
        &mut io::stdout().lock(),
        #[cfg(feature = "dist-client")]
        super::digests::MemoTransport::new(UnixStream::from(digest)),
        #[cfg(feature = "dist-client")]
        UnixStream::from(preparation),
        #[cfg(feature = "dist-client")]
        UnixDatagram::from(native_descriptors),
    ))
}

pub(super) fn write_result(output: &mut impl Write, result: Result<CompileFinished>) -> Result<()> {
    use crate::protocol::{CompileOutputChunk, TRANSFER_CHUNK_BYTES};
    let terminal = match result {
        Ok(finished) => {
            for chunk in finished.output_chunks(TRANSFER_CHUNK_BYTES) {
                output.write_all(&frame(&ExecutorEvent::Output(chunk))?)?;
            }
            ExecutorEvent::Finished(finished.without_output())
        }
        Err(error) => {
            for chunk in
                CompileOutputChunk::abort_chunks(&format!("{error:#}"), TRANSFER_CHUNK_BYTES)
            {
                output.write_all(&frame(&ExecutorEvent::Output(chunk))?)?;
            }
            ExecutorEvent::Aborted
        }
    };
    output.write_all(&frame(&terminal)?)?;
    Ok(())
}

async fn report_compile(
    job: Job,
    broker: UnixStream,
    permit: UnixStream,
    output: &mut impl Write,
    #[cfg(feature = "dist-client")] memos: super::digests::MemoTransport,
    #[cfg(feature = "dist-client")] preparation: UnixStream,
    #[cfg(feature = "dist-client")] native_descriptors: UnixDatagram,
) -> Result<()> {
    let activity = Arc::new(activity::Activity::new(
        job.activity_id.clone(),
        &job.operation.identity(),
        activity::CompileOwner::Daemon,
    ));
    let work = activity::scope(
        &activity,
        execute_job(
            job,
            broker,
            permit,
            #[cfg(feature = "dist-client")]
            memos,
            #[cfg(feature = "dist-client")]
            preparation,
            #[cfg(feature = "dist-client")]
            native_descriptors,
        ),
    );
    tokio::pin!(work);
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            result = &mut work => {
                output.write_all(&frame(&ExecutorEvent::Progress(Box::new(activity.snapshot())))?)?;
                write_result(output, result)?;
                output.flush()?;
                return Ok(());
            }
            _ = ticker.tick() => {
                output.write_all(&frame(&ExecutorEvent::Progress(Box::new(activity.snapshot())))?)?;
                output.flush()?;
            }
        }
    }
}
