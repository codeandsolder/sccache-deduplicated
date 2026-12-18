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

use crate::client::{ServerConnection, connect_to_server, connect_with_retry};
use crate::cmdline::{Command, StatsFormat};
use crate::compiler::ColorMode;
use crate::config::Config;
use crate::jobserver::Client;
use crate::mock_command::{CommandChild, CommandCreatorSync, ProcessCommandCreator, RunCommand};
use crate::protocol::{Compile, CompileFinished, CompileResponse, Request, Response};
use crate::server::{self, DistInfo, ServerInfo, ServerStartup, ServerStats};
use crate::session::IpcSession;
use crate::util::{daemonize, new_client_runtime};
use fs::{File, OpenOptions};
use fs_err as fs;
use log::Level::Trace;
use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, IsTerminal, Write};
#[cfg(not(windows))]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process;
use std::time::Duration;
use strip_ansi_escapes::Writer;
use tokio::io::AsyncReadExt;
use tokio::runtime::{Builder, Runtime};
use which::which_in;

use crate::errors::{Context, Result, anyhow, bail};

/// The default sccache server port.
pub const DEFAULT_PORT: u16 = 4226;

/// The number of milliseconds to wait for server startup.
const SERVER_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(target_os = "linux")]
const REQUIRE_ROOT_MANAGED_SERVER_START: &str = "/etc/sccache/require-root-managed-server-start";

#[cfg(target_os = "linux")]
fn root_managed_sccache_service_cgroup(cgroups: &str) -> bool {
    cgroups.lines().any(|line| {
        let Some((_, path)) = line.rsplit_once(':') else {
            return false;
        };

        // A user can create arbitrary delegated cgroups below user.slice, so a
        // service-looking component there is not proof that the system manager
        // started the process. Cgroups outside user.slice are not delegated to
        // an ordinary login session.
        if path == "/user.slice" || path.starts_with("/user.slice/") {
            return false;
        }

        path.split('/').any(|component| {
            component
                .strip_prefix("sccache-")
                .is_some_and(|name| name.ends_with(".service") && name.len() > ".service".len())
        })
    })
}

#[cfg(target_os = "linux")]
pub fn require_server_start_authority() -> Result<()> {
    match fs::metadata(REQUIRE_ROOT_MANAGED_SERVER_START) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| {
                format!("failed to inspect server-start policy {REQUIRE_ROOT_MANAGED_SERVER_START}")
            });
        }
    }

    // SAFETY: geteuid has no preconditions and only reads process credentials.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(());
    }

    let cgroups = fs::read_to_string("/proc/self/cgroup")
        .context("failed to inspect process cgroup for sccache server-start authorization")?;
    if root_managed_sccache_service_cgroup(&cgroups) {
        return Ok(());
    }

    bail!(
        "sccache server startup is restricted by {REQUIRE_ROOT_MANAGED_SERVER_START}; start it as root or through a root-managed sccache systemd service"
    )
}

#[cfg(not(target_os = "linux"))]
pub fn require_server_start_authority() -> Result<()> {
    Ok(())
}

/// Get the port on which the server should listen.
pub fn get_addr() -> crate::net::SocketAddr {
    #[cfg(unix)]
    if let Ok(addr) = env::var("SCCACHE_SERVER_UDS")
        && let Ok(uds) = crate::net::SocketAddr::parse_uds(&addr)
    {
        return uds;
    }
    let port = env::var("SCCACHE_SERVER_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    crate::net::SocketAddr::with_port(port)
}

async fn read_server_startup_status<R: AsyncReadExt + Unpin>(
    mut server: R,
) -> Result<ServerStartup> {
    crate::ipc::read_async(&mut server).await
}

/// Re-execute the current executable as a background server, and wait
/// for it to start up.
#[cfg(not(windows))]
fn run_server_process(startup_timeout: Option<Duration>) -> Result<ServerStartup> {
    trace!("run_server_process");
    require_server_start_authority()?;
    let tempdir = tempfile::Builder::new().prefix("sccache").tempdir()?;
    let socket_path = tempdir.path().join("sock");
    let runtime = new_client_runtime()?;
    let exe_path = env::current_exe()?;
    let workdir = exe_path.parent().ok_or_else(|| {
        anyhow!(
            "current executable path has no parent: {}",
            exe_path.display()
        )
    })?;

    // Spawn a blocking task to bind the Unix socket. Note that the socket
    // must be bound before spawning `_child` below to avoid a race between
    // the parent binding the socket and the child connecting to it.
    let listener = {
        let _guard = runtime.enter();
        tokio::net::UnixListener::bind(&socket_path)?
    };

    let _child = process::Command::new(&exe_path)
        .current_dir(workdir)
        .env("SCCACHE_START_SERVER", "1")
        .env("SCCACHE_STARTUP_NOTIFY", &socket_path)
        .env("RUST_BACKTRACE", "1")
        // The daemon is always a native session broker; it never runs in client-side
        // mode itself.  Strip the variable so an inherited value cannot
        // accidentally influence daemon behaviour in the future.
        .env_remove("SCCACHE_CLIENT_SIDE")
        .spawn()?;

    let startup = async move {
        let (socket, _) = listener.accept().await?;

        read_server_startup_status(socket).await
    };

    let timeout = startup_timeout.unwrap_or(SERVER_STARTUP_TIMEOUT);
    runtime.block_on(async move {
        match tokio::time::timeout(timeout, startup).await {
            Ok(result) => result,
            Err(_elapsed) => Ok(ServerStartup::TimedOut),
        }
    })
}

#[cfg(not(windows))]
fn redirect_stderr(f: File) -> io::Result<()> {
    use libc::dup2;
    use std::os::fd::AsRawFd;

    // SAFETY: `f` owns a valid descriptor for the duration of the call, and
    // descriptor 2 is the conventional process stderr target for `dup2`.
    if unsafe { dup2(f.as_raw_fd(), 2) } == -1 {
        return Err(io::Error::last_os_error());
    }
    drop(f);
    Ok(())
}

#[cfg(windows)]
fn redirect_stderr(f: File) -> io::Result<()> {
    use std::os::windows::io::{AsRawHandle, IntoRawHandle};
    use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};

    // SAFETY: `f` owns a valid OS handle while SetStdHandle reads it. The
    // handle is kept alive for the process lifetime on success below.
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, f.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }

    // SetStdHandle stores rather than duplicates the handle, so ownership must
    // outlive this function. The process standard-handle table owns its use now.
    let _ = f.into_raw_handle();
    Ok(())
}

/// Create the log file and return an error if cannot be created
fn create_error_log() -> Result<File> {
    trace!("Create the log file");
    let name = match env::var("SCCACHE_ERROR_LOG") {
        Ok(filename) if !filename.is_empty() => filename,
        _ => {
            bail!("Cannot read variable 'SCCACHE_ERROR_LOG'");
        }
    };

    let Ok(f) = OpenOptions::new().create(true).append(true).open(&name) else {
        bail!("Cannot open/write log file '{name}'");
    };
    Ok(f)
}

/// If `SCCACHE_ERROR_LOG` is set, redirect stderr to it.
fn redirect_error_log(f: File) -> Result<()> {
    debug!("redirecting stderr into {f:?}");
    redirect_stderr(f).context("failed to redirect stderr")
}

/// Re-execute the current executable as a background server.
#[cfg(windows)]
fn run_server_process(startup_timeout: Option<Duration>) -> Result<ServerStartup> {
    use std::mem;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use tokio::net::windows::named_pipe;
    use uuid::Uuid;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        PROCESS_INFORMATION, STARTUPINFOW,
    };

    trace!("run_server_process");

    // Create a mini event loop and register our named pipe server
    let runtime = new_client_runtime()?;
    let pipe_name = &format!(r"\\.\pipe\{}", Uuid::new_v4().as_simple());
    let pipe = {
        let _guard = runtime.enter();
        named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .access_inbound(true)
            .access_outbound(true)
            .in_buffer_size(65536)
            .out_buffer_size(65536)
            .create(pipe_name)?
    };

    // Spawn a server which should come back and connect to us
    let exe_path = env::current_exe()?;
    let mut exe = OsStr::new(&exe_path)
        .encode_wide()
        .chain(Some(0u16))
        .collect::<Vec<u16>>();
    let mut envp = {
        let mut v = vec![];
        let extra_vars = vec![
            (OsString::from("SCCACHE_START_SERVER"), OsString::from("1")),
            (
                OsString::from("SCCACHE_STARTUP_NOTIFY"),
                OsString::from(&pipe_name),
            ),
            (OsString::from("RUST_BACKTRACE"), OsString::from("1")),
        ];
        for (key, val) in env::vars_os()
            .filter(|(k, _)| k != "SCCACHE_CLIENT_SIDE")
            .chain(extra_vars)
        {
            v.extend(
                key.encode_wide()
                    .chain(Some('=' as u16))
                    .chain(val.encode_wide())
                    .chain(Some(0)),
            );
        }
        v.push(0);
        v
    };
    let workdir = exe_path
        .parent()
        .ok_or_else(|| {
            anyhow!(
                "current executable path has no parent: {}",
                exe_path.display()
            )
        })?
        .as_os_str()
        .encode_wide()
        .chain(Some(0u16))
        .collect::<Vec<u16>>();

    // TODO: Expose `bInheritHandles` argument of `CreateProcessW` through the
    //       standard library's `Command` type and then use that instead.
    let mut pi = PROCESS_INFORMATION {
        hProcess: std::ptr::null_mut(),
        hThread: std::ptr::null_mut(),
        dwProcessId: 0,
        dwThreadId: 0,
    };
    // SAFETY: STARTUPINFOW is a plain Win32 data structure for which all-zero
    // initialization is valid; `cb` is set to the required structure size immediately below.
    let mut si: STARTUPINFOW = unsafe { mem::zeroed() };
    si.cb = mem::size_of::<STARTUPINFOW>() as _;
    // SAFETY: all UTF-16/environment buffers stay alive for the call, the output
    // structure is writable, and no security-attribute pointers are supplied.
    if unsafe {
        CreateProcessW(
            exe.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
            envp.as_mut_ptr().cast(),
            workdir.as_ptr(),
            &si,
            &mut pi,
        ) != 0
    } {
        // SAFETY: a successful CreateProcessW call initialized both owned handles;
        // neither handle is used after it is closed here.
        unsafe {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    } else {
        return Err(io::Error::last_os_error().into());
    }

    let startup = async move {
        pipe.connect().await?;
        read_server_startup_status(pipe).await
    };

    let timeout = startup_timeout.unwrap_or(SERVER_STARTUP_TIMEOUT);
    runtime.block_on(async move {
        match tokio::time::timeout(timeout, startup).await {
            Ok(result) => result,
            Err(_elapsed) => Ok(ServerStartup::TimedOut),
        }
    })
}

fn auto_start_server_enabled() -> bool {
    env::var_os("SCCACHE_NO_AUTO_START_SERVER").as_deref() != Some(OsStr::new("1"))
}

/// Attempt to connect to an sccache server listening on `addr`, or start one if no server is running.
fn connect_or_start_server(
    addr: &crate::net::SocketAddr,
    startup_timeout: Option<Duration>,
    auto_start: bool,
) -> Result<ServerConnection> {
    trace!("connect_or_start_server({addr})");
    match connect_to_server(addr) {
        Ok(server) => Ok(server),
        Err(ref e)
            if e.kind() == io::ErrorKind::ConnectionRefused
                || (e.kind() == io::ErrorKind::NotFound && addr.is_unix_path()) =>
        {
            if !auto_start {
                return Err(anyhow::anyhow!(
                    "managed sccache endpoint {addr} is unavailable; automatic server startup is disabled: {e}"
                ));
            }
            // If the connection was refused we probably need to start
            // the server.
            match run_server_process(startup_timeout)? {
                ServerStartup::Ok { addr: actual_addr } => {
                    if addr.to_string() != actual_addr {
                        // bail as the next connect_with_retry will fail
                        bail!("sccache: Listening on address {actual_addr} instead of {addr}");
                    }
                }
                ServerStartup::AddrInUse => {
                    debug!("AddrInUse: possible parallel server bootstraps, retrying..");
                }
                ServerStartup::TimedOut => bail!(
                    "Timed out waiting for server startup. Maybe the remote service is unreachable?\nRun with SCCACHE_LOG=debug SCCACHE_NO_DAEMON=1 to get more information"
                ),
                ServerStartup::Err { reason } => bail!(
                    "Server startup failed: {reason}\nRun with SCCACHE_LOG=debug SCCACHE_NO_DAEMON=1 to get more information"
                ),
            }
            let server = connect_with_retry(addr)?;
            Ok(server)
        }
        Err(e) => Err(e.into()),
    }
}

/// Send a `ZeroStats` request to the server, and return the `ServerInfo` request if successful.
pub fn request_zero_stats(mut conn: ServerConnection) -> Result<()> {
    debug!("request_stats");
    let response = conn.request(Request::ZeroStats).context(
        "failed to send zero statistics command to server or failed to receive response",
    )?;
    if matches!(response, Response::ZeroStats) {
        Ok(())
    } else {
        bail!("Unexpected server response!")
    }
}

/// Send a `GetStats` request to the server, and return the `ServerInfo` request if successful.
pub fn request_stats(mut conn: ServerConnection) -> Result<ServerInfo> {
    debug!("request_stats");
    let response = conn.request(Request::GetStats).context(
        "Failed to send data to or receive data from server. Mismatch of client/server versions?",
    )?;
    if let Response::Stats(stats) = response {
        Ok(*stats)
    } else {
        bail!("Unexpected server response!")
    }
}

/// Send a `DistStatus` request to the server, and return `DistStatus` if successful.
pub fn request_dist_status(mut conn: ServerConnection) -> Result<DistInfo> {
    debug!("request_dist_status");
    let response = conn
        .request(Request::DistStatus)
        .context("Failed to send data to or receive data from server")?;
    if let Response::DistStatus(info) = response {
        Ok(info)
    } else {
        bail!("Unexpected server response!")
    }
}

/// Send a `Shutdown` request to the server, and return the `ServerInfo` contained within the response if successful.
pub fn request_shutdown(mut conn: ServerConnection) -> Result<ServerInfo> {
    debug!("request_shutdown");
    //TODO: better error mapping
    let response = conn
        .request(Request::Shutdown)
        .context("Failed to send data to or receive data from server")?;
    if let Response::ShuttingDown(stats) = response {
        Ok(*stats)
    } else {
        bail!("Unexpected server response!")
    }
}

/// Send a `Compile` request to the server, and return the server response if successful.
fn request_compile<W, X, Y>(
    conn: &mut ServerConnection,
    exe: W,
    args: &[X],
    cwd: Y,
    env_vars: Vec<(OsString, OsString)>,
    planned: Option<crate::build_runtime::CompilerPlanRequest>,
) -> Result<CompileResponse>
where
    W: AsRef<Path>,
    X: AsRef<OsStr>,
    Y: AsRef<Path>,
{
    let req = Request::Compile(Compile {
        client_pid: std::process::id(),
        exe: exe.as_ref().to_owned().into(),
        cwd: cwd.as_ref().to_owned().into(),
        args: args.iter().map(|a| a.as_ref().to_owned()).collect(),
        env_vars,
        planned: planned.map(Box::new),
    });
    trace!("request_compile: {req:?}");
    let mut response = conn
        .request(req)
        .context("Failed to send data to or receive data from server")?;
    if let Response::Compile(CompileResponse::StdinRequired(chunk_bytes)) = response {
        response = upload_compile_stdin(conn, std::io::stdin().lock(), chunk_bytes)?;
    }
    if let Response::Compile(response) = response {
        Ok(response)
    } else {
        bail!("Unexpected response from server")
    }
}

/// Execute a source-free managed planner query through the ordinary compiler
/// request path. Its synthetic stdin is empty, never the frontend's stdin.
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn capture_planner_query(
    executable: &Path,
    cwd: &Path,
    arguments: &[OsString],
    environment: Vec<(OsString, OsString)>,
) -> Result<process::Output> {
    use std::os::unix::process::ExitStatusExt as _;
    let mut conn = connect_to_server(&get_addr())?;
    let mut response = conn.request(Request::Compile(Compile {
        client_pid: std::process::id(),
        exe: executable.to_owned().into(),
        cwd: cwd.to_owned().into(),
        args: arguments.to_vec(),
        env_vars: environment,
        planned: None,
    }))?;
    if let Response::Compile(CompileResponse::StdinRequired(chunk_bytes)) = response {
        response = upload_compile_stdin(&mut conn, std::io::empty(), chunk_bytes)?;
    }
    anyhow::ensure!(
        matches!(response, Response::Compile(CompileResponse::CompileStarted)),
        "managed planner query was not admitted: {response:?}"
    );
    let Response::CompileFinished(finished) = conn.read_one_response()? else {
        bail!("managed planner query missing terminal result");
    };
    Ok(process::Output {
        status: process::ExitStatus::from_raw(
            finished
                .signal
                .unwrap_or_else(|| finished.retcode.unwrap_or(1) << 8),
        ),
        stdout: finished.stdout,
        stderr: finished.stderr,
    })
}

/// Upload the typed source stream only after the compiler frontend requests it.
fn upload_compile_stdin(
    conn: &mut ServerConnection,
    mut input: impl io::Read,
    chunk_bytes: u32,
) -> Result<Response> {
    let chunk_bytes = usize::try_from(chunk_bytes)?;
    anyhow::ensure!(
        (1..=crate::protocol::TRANSFER_CHUNK_BYTES).contains(&chunk_bytes),
        "invalid compiler stdin transfer limit"
    );
    let mut buffer = vec![0; chunk_bytes];
    loop {
        let count = match input.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            return conn.request(Request::CompileStdinEnd);
        }
        let reply = conn.request(Request::CompileStdinChunk(
            crate::protocol::CompileStdinChunk(buffer[..count].to_vec()),
        ))?;
        anyhow::ensure!(
            matches!(reply, Response::CompileStdinAck),
            "unexpected compiler stdin acknowledgment"
        );
    }
}

/// Return the signal that caused a process to exit from `status`.
#[cfg(unix)]
fn status_signal(status: process::ExitStatus) -> Option<i32> {
    status.signal()
}

/// Not implemented for non-Unix.
#[cfg(not(unix))]
fn status_signal(_status: process::ExitStatus) -> Option<i32> {
    None
}

/// Handle `response`, the output from running a compile on the server.
/// Return the compiler exit status.
fn handle_compile_finished(
    response: &CompileFinished,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32> {
    fn write_output(
        stream: &impl IsTerminal,
        writer: &mut dyn Write,
        data: &[u8],
        color_mode: ColorMode,
    ) -> Result<()> {
        // rustc uses the `termcolor` crate which explicitly checks for TERM=="dumb", so
        // match that behavior here.
        let dumb_term = env::var("TERM").is_ok_and(|v| v == "dumb");
        // If the compiler options explicitly requested color output, or if this output stream
        // is a terminal and the compiler options didn't explicitly request non-color output,
        // then write the compiler output directly.
        if color_mode == ColorMode::On
            || (!dumb_term && stream.is_terminal() && color_mode != ColorMode::Off)
        {
            writer.write_all(data)?;
        } else {
            // Remove escape codes (and thus colors) while writing.
            let mut writer = Writer::new(writer);
            writer.write_all(data)?;
        }
        Ok(())
    }

    trace!("handle_compile_finished");
    for report in &response.native {
        use crate::protocol::NativeBuildSource;
        let source = match report.source {
            NativeBuildSource::Hit => "hit",
            NativeBuildSource::Static => "static",
            NativeBuildSource::Worker(_) => "worker",
        };
        let mode = match report.mode {
            crate::build_runtime::ActionMode::Reuse => "reuse",
            crate::build_runtime::ActionMode::Refresh => "refresh",
        };
        log::info!(target: "sccache::native_action", "native_action {} {source} {mode} {:?} {}",
            blake3::Hash::from_bytes(report.key.0).to_hex(), report.stage,
            if report.successful { "success" } else { "failed" });
    }
    // It might be nice if the server sent stdout/stderr as the process
    // ran, but then it would have to also save them in the cache as
    // interleaved streams to really make it work.
    // Compiler stdout is an artifact stream, not necessarily text (e.g.
    // rustc --emit=metadata=-). Never filter its bytes as ANSI diagnostics.
    stdout.write_all(&response.stdout)?;
    write_output(
        &std::io::stderr(),
        stderr,
        &response.stderr,
        response.color_mode,
    )?;

    response.retcode.map_or_else(
        || {
            response.signal.map_or_else(
                || {
                    println!("sccache: Missing compiler exit status!");
                    Ok(-3)
                },
                |signal| {
                    println!("sccache: Compiler killed by signal {signal}");
                    Ok(-2)
                },
            )
        },
        |ret| {
            trace!("compiler exited with status {ret}");
            Ok(ret)
        },
    )
}

pub struct CompileInvocation<'a> {
    pub planned: Option<crate::build_runtime::CompilerPlanRequest>,
    pub exe: &'a Path,
    pub cmdline: Vec<OsString>,
    pub cwd: &'a Path,
    pub env_vars: Vec<(OsString, OsString)>,
}

/// Handle `response`, the response from sending a `Compile` request to the server.
///
/// If the server returned `CompileStarted`, read its terminal result.
/// An ambiguous disconnect must not launch another compiler against the
/// same outputs. Only a verified compiler query permits local execution.
fn handle_compile_response<T>(
    creator: T,
    runtime: &Runtime,
    conn: &mut ServerConnection,
    response: CompileResponse,
    invocation: &CompileInvocation<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32>
where
    T: CommandCreatorSync,
{
    let result = match &response {
        CompileResponse::CompileStarted => {
            debug!("Server sent CompileStarted");
            match conn.read_one_response().context(
                "accepted compile lost its terminal response; outcome unknown, refusing duplicate local compilation",
            )? {
                Response::CompileFinished(result) => Some(result),
                _ => bail!("unexpected response after compiler request was accepted"),
            }
        }
        _ => None,
    };

    runtime
        .block_on(resolve_compile_result(
            creator, response, result, invocation,
        ))?
        .finish(stdout, stderr)
}

enum CompileOutcome {
    Captured(CompileFinished),
    Inherited(process::ExitStatus),
}

impl CompileOutcome {
    fn finish(self, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<i32> {
        match self {
            Self::Captured(finished) => handle_compile_finished(&finished, stdout, stderr),
            Self::Inherited(status) => Ok(status.code().unwrap_or_else(|| {
                if let Some(sig) = status_signal(status) {
                    println!("sccache: Compile terminated by signal {sig}");
                }
                2
            })),
        }
    }
}

/// Dispatch the outcome of a compile, whether received from the daemon over IPC
/// or produced by a local `SccacheService` in client-side mode.
async fn resolve_compile_result<T>(
    mut creator: T,
    response: CompileResponse,
    finished: Option<CompileFinished>,
    invocation: &CompileInvocation<'_>,
) -> Result<CompileOutcome>
where
    T: CommandCreatorSync,
{
    match response {
        CompileResponse::CompileStarted => {
            return Ok(CompileOutcome::Captured(
                finished.context("accepted compile has no terminal result")?,
            ));
        }
        CompileResponse::UnsupportedCompiler(s) => {
            debug!(
                "Server sent UnsupportedCompiler: {}",
                crate::util::debug_display(&s)
            );
            bail!("Compiler not supported: {}", crate::util::debug_display(&s));
        }
        CompileResponse::RejectedCompilation(reason) => {
            bail!("Remote compilation rejected: {reason}")
        }
        CompileResponse::StdinRequired(_) => bail!("unexpected compiler stdin request"),
        CompileResponse::CompilerQuery => {
            debug!("Server accepted compiler query");
        }
    }

    // Only a verified compiler query reaches this point. Preserve the
    // original path and environment rather than inventing a canonical layout.
    let mut cmd = creator.new_command_sync(invocation.exe);
    cmd.args(&invocation.cmdline)
        .env_clear()
        .envs(invocation.env_vars.clone())
        .current_dir(invocation.cwd);
    if log_enabled!(Trace) {
        trace!("running command: {cmd:?}");
    }

    server::activity::phase(server::activity::Phase::CompilerQuery);
    let status = cmd
        .spawn()
        .await?
        .wait()
        .await
        .context("failed to wait for a child")?;

    Ok(CompileOutcome::Inherited(status))
}

/// Send a `Compile` request to the sccache server `conn`, and handle the response.
///
/// The first entry in `cmdline` will be looked up in `path` if it is not
/// an absolute path.
/// See `request_compile` and `handle_compile_response`.
pub fn do_compile<T>(
    creator: T,
    runtime: &Runtime,
    mut conn: ServerConnection,
    invocation: CompileInvocation<'_>,
    path: Option<OsString>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32>
where
    T: CommandCreatorSync,
{
    trace!("do_compile");
    let exe_path = which_in(invocation.exe, path, invocation.cwd)?;
    let res = request_compile(
        &mut conn,
        &exe_path,
        &invocation.cmdline,
        invocation.cwd,
        invocation.env_vars.clone(),
        invocation.planned.clone(),
    )?;
    let CompileInvocation {
        planned,
        cmdline,
        cwd,
        env_vars,
        ..
    } = invocation;
    let invocation = CompileInvocation {
        planned,
        exe: &exe_path,
        cmdline,
        cwd,
        env_vars,
    };
    handle_compile_response(
        creator,
        runtime,
        &mut conn,
        res,
        &invocation,
        stdout,
        stderr,
    )
}

/// Run a compile in client-side mode: the compile pipeline executes in this
/// process, and only cache I/O is forwarded to the daemon via `conn`.
///
/// Shares `resolve_compile_result` with the daemon-IPC path so compiler query
/// execution has a single policy.
pub fn do_compile_client_side<C>(
    jobserver: &Client,
    runtime: &Runtime,
    conn: ServerConnection,
    invocation: CompileInvocation<'_>,
    config: &Config,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32>
where
    C: CommandCreatorSync + Clone + Send + Sync + 'static,
{
    trace!("do_compile_client_side");
    let exe_path = which_in(invocation.exe, env::var_os("PATH"), invocation.cwd)?;
    let compile = Compile {
        client_pid: std::process::id(),
        exe: exe_path.as_os_str().to_owned(),
        cwd: invocation.cwd.as_os_str().to_owned(),
        args: invocation.cmdline.clone(),
        env_vars: invocation.env_vars.clone(),
        planned: invocation.planned.clone().map(Box::new),
    };
    let observer = crate::client::CompileObserver::connect(&get_addr(), &(&compile).into())?;
    let creator = C::new(jobserver);
    let invocation = CompileInvocation {
        exe: &exe_path,
        ..invocation
    };
    runtime
        .block_on(observer.run(async {
            server::activity::phase(server::activity::Phase::ResolveDistribution);
            let session = IpcSession::connect(conn).await?;
            let conn_arc = session.conn();
            let (tx, _rx) = futures::channel::mpsc::channel(1);
            let (_, info) = server::WaitUntilZero::new();
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            let native_client = session.native_client(
                &config.dist.native_installation_catalogs,
                config.dist.native_provenance_directory.clone(),
                config.compiler_aliases.clone(),
                session.compiler_memos().await,
                None,
                None,
            );
            #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
            let native_client = server::NativeClient::default();
            let service = server::SccacheService::<C>::new(
                native_client,
                session.into_session(),
                jobserver,
                runtime.handle().clone(),
                tx,
                info,
                server::ServiceSettings::from_config(config),
            );
            server::activity::phase(server::activity::Phase::DetectCompiler);
            let (compile_resp, finished) = service.compile_direct(compile).await?;
            let outcome =
                resolve_compile_result(creator, compile_resp, finished, &invocation).await?;
            // Ship accumulated stats back to the daemon (best-effort; don't fail the build on error).
            server::activity::phase(server::activity::Phase::RecordResult);
            let delta: ServerStats = service.take_stats().await;
            let _ = crate::client::connection_task(conn_arc, move |conn| {
                conn.request(Request::RecordStats(Box::new(delta)))
            })
            .await;
            Ok(outcome)
        }))?
        .finish(stdout, stderr)
}

fn show_active_compiles() -> Result<()> {
    let mut conn = connect_to_server(&get_addr()).context("could not connect to managed daemon")?;
    let Response::ActiveCompiles(active) = conn.request(Request::ActiveCompiles)? else {
        bail!("unexpected active compile response");
    };
    serde_json::to_writer_pretty(std::io::stdout().lock(), &active)?;
    println!();
    Ok(())
}

fn cancel_compile(id: String) -> Result<()> {
    let mut conn = connect_to_server(&get_addr()).context("could not connect to managed daemon")?;
    match conn.request(Request::CancelCompile(id))? {
        Response::CompileCancellationRequested(true) => println!("Cancellation requested."),
        Response::CompileCancellationRequested(false) => {
            bail!("request is no longer active on this daemon")
        }
        _ => bail!("unexpected cancel compile response"),
    }
    Ok(())
}

fn show_stats(_config: &Config, fmt: StatsFormat, advanced: bool) -> Result<()> {
    trace!("Command::ShowStats({fmt:?})");
    let stats =
        request_stats(connect_to_server(&get_addr()).context("native daemon unavailable")?)?;
    match fmt {
        StatsFormat::Text => stats.print(advanced),
        StatsFormat::Json => serde_json::to_writer(&mut io::stdout(), &stats)?,
    }
    Ok(())
}

unsafe fn start_internal_server(config: &Config) -> Result<()> {
    trace!("Command::InternalStartServer");
    // Report failures even before the runtime or listener exists. The
    // spawning client otherwise waits for its entire startup deadline.
    let runtime = server::report_startup_error(
        (|| -> Result<Runtime> {
            // Check again in the re-executed server process. This prevents callers from
            // bypassing the public command path by invoking the managed ELF directly
            // with SCCACHE_START_SERVER=1.
            require_server_start_authority()?;
            if env::var("SCCACHE_ERROR_LOG").is_ok() {
                let file = create_error_log()?;
                #[cfg(not(windows))]
                let preserve = [file.as_raw_fd()];
                #[cfg(windows)]
                let preserve = [file.as_raw_handle()];
                // SAFETY: startup has no runtime yet, and the error log is preserved.
                unsafe { daemonize(&preserve) }?;
                redirect_error_log(file)?;
            } else {
                // SAFETY: startup has no runtime or owned nonstandard descriptors.
                unsafe { daemonize(&[]) }?;
            }
            #[cfg(any(feature = "dist-server", feature = "dist-client"))]
            let runtime = crate::http_client::initialize_node_runtime(1024)?;
            #[cfg(not(any(feature = "dist-server", feature = "dist-client")))]
            let runtime = Builder::new_multi_thread()
                .worker_threads(std::cmp::max(20, 2 * crate::util::num_cpus()))
                .enable_all()
                .build()?;
            Ok(runtime)
        })(),
        env::var_os("SCCACHE_STARTUP_NOTIFY").as_ref(),
    )?;
    server::start_server(config, &get_addr(), &runtime)
}

fn start_server_command(startup_timeout: Option<Duration>) -> Result<()> {
    trace!("Command::StartServer");
    println!("sccache: Starting the server...");
    match run_server_process(startup_timeout).context("failed to start server process")? {
        ServerStartup::Ok { addr } => println!("sccache: Listening on address {addr}"),
        ServerStartup::TimedOut => bail!("Timed out waiting for server startup"),
        ServerStartup::AddrInUse => bail!("Server startup failed: Address in use"),
        ServerStartup::Err { reason } => bail!("Server startup failed: {reason}"),
    }
    Ok(())
}

#[cfg(feature = "dist-client")]
fn authenticate_dist(config: &Config) -> Result<()> {
    use crate::config;
    use crate::dist;
    use url::Url;

    let save_token = |token: String| -> Result<()> {
        config
            .dist
            .auth
            .save_enrollment_token(token)
            .context("Unable to save auth token")?;
        println!("Saved token");
        Ok(())
    };

    match &config.dist.auth {
        config::DistAuth::Token { .. } => info!("No authentication needed for type 'token'"),
        config::DistAuth::Oauth2CodeGrantPKCE {
            client_id,
            auth_url,
            token_url,
        } => {
            let parsed =
                Url::parse(auth_url).map_err(|_| anyhow!("Failed to parse URL {auth_url}"))?;
            let token =
                dist::client_auth::get_token_oauth2_code_grant_pkce(client_id, parsed, token_url)?;
            save_token(token)?;
        }
        config::DistAuth::Oauth2Implicit {
            client_id,
            auth_url,
        } => {
            let parsed =
                Url::parse(auth_url).map_err(|_| anyhow!("Failed to parse URL {auth_url}"))?;
            let token = dist::client_auth::get_token_oauth2_implicit(client_id, parsed)?;
            save_token(token)?;
        }
    }
    Ok(())
}

fn show_dist_status(startup_timeout: Option<Duration>) -> Result<()> {
    trace!("Command::DistStatus");
    let server =
        connect_or_start_server(&get_addr(), startup_timeout, auto_start_server_enabled())?;
    let status = request_dist_status(server).context("failed to get dist-status from server")?;
    serde_json::to_writer(&mut io::stdout(), &status)?;
    println!();
    Ok(())
}

fn run_compile_command(
    config: &Config,
    exe: &Path,
    cmdline: Vec<OsString>,
    cwd: &Path,
    env_vars: Vec<(OsString, OsString)>,
) -> Result<i32> {
    CompileSession::new(config, false)?.execute(
        CompileInvocation {
            planned: None,
            exe,
            cmdline,
            cwd,
            env_vars,
        },
        &mut io::stdout(),
        &mut io::stderr(),
    )
}

/// Share the client runtime and local process jobserver between all compiler
/// requests in one frontend invocation. Remote worker admission remains owned
/// by the existing daemon and distributed scheduler.
pub struct CompileSession<'a> {
    config: &'a Config,
    runtime: Runtime,
    jobserver: Client,
    existing_only: bool,
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    lease: Option<&'a crate::build_namespace::ScratchLease>,
}

impl<'a> CompileSession<'a> {
    pub(crate) fn new(config: &'a Config, concurrent: bool) -> Result<Self> {
        let runtime = if concurrent || config.client_side_mode {
            Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?
        } else {
            new_client_runtime()?
        };
        Ok(Self {
            config,
            runtime,
            jobserver: Client::new(),
            existing_only: concurrent,
            #[cfg(all(target_os = "linux", feature = "dist-client"))]
            lease: None,
        })
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(crate) const fn with_lease(
        mut self,
        lease: &'a crate::build_namespace::ScratchLease,
    ) -> Self {
        self.lease = Some(lease);
        self
    }

    pub(crate) fn execute(
        &self,
        invocation: CompileInvocation<'_>,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<i32> {
        trace!(
            "Command::Compile {{ {}, {:?}, {} }}",
            crate::util::debug_display(&invocation.exe),
            invocation.cmdline,
            crate::util::debug_display(&invocation.cwd)
        );

        let conn = if self.existing_only || self.config.client_side_mode {
            connect_to_server(&get_addr())
                .context("build session requires an existing managed daemon")?
        } else {
            connect_or_start_server(
                &get_addr(),
                self.config.server_startup_timeout,
                auto_start_server_enabled(),
            )?
        };
        if self.config.client_side_mode {
            return do_compile_client_side::<ProcessCommandCreator>(
                &self.jobserver,
                &self.runtime,
                conn,
                invocation,
                self.config,
                stdout,
                stderr,
            )
            .context("failed to execute compile");
        }

        let path = invocation
            .env_vars
            .iter()
            .find_map(|(name, value)| (name == "PATH").then(|| value.clone()));
        do_compile(
            ProcessCommandCreator::new(&self.jobserver),
            &self.runtime,
            conn,
            invocation,
            path,
            stdout,
            stderr,
        )
        .context("failed to execute compile")
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(crate) fn build_dispatch_capacity(&self) -> usize {
        let local = self.jobserver.capacity();
        let execution_capacity = self.config.shared_daemon.as_ref().map_or(local, |shared| {
            shared.max_executors.map_or_else(
                || local.saturating_mul(6).max(1),
                std::num::NonZeroUsize::get,
            )
        });
        // A caller-owned compile uses a separate observation connection.
        // Leave one public slot for control requests.
        let connections_per_action = if self.config.client_side_mode { 2 } else { 1 };
        (self
            .config
            .connection_limits
            .capacity(execution_capacity)
            .saturating_sub(1)
            / connections_per_action)
            .max(1)
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(crate) const fn script_timeout_secs(&self) -> u64 {
        self.config.compile_limits.execution_timeout_secs
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(crate) fn execute_process(
        &self,
        mut command: process::Command,
    ) -> Result<process::ExitStatus> {
        // Only local, non-compiler actions acquire a local process slot here.
        // Compiler requests go through their normal admission/placement path.
        let _token = self.runtime.block_on(self.jobserver.acquire())?;
        self.jobserver.configure(&mut command);
        if let Some(lease) = self.lease {
            lease
                .spawn(command)?
                .wait()
                .context("wait for leased local build action")
        } else {
            sccache_build::process_spawn::spawn(command)?
                .wait()
                .context("execute local build action")
        }
    }
}

/// Run `cmd` and return the process exit status.
///
/// # Safety
/// Internal server startup requires the single-threaded executable entry
/// point, with no owned descriptors other than standard I/O.
pub unsafe fn run_command(cmd: Command) -> Result<i32> {
    if matches!(&cmd, Command::Capabilities) {
        for capability in crate::BUILD_CAPABILITIES {
            println!("{capability}");
        }
        return Ok(0);
    }

    let load = || -> Result<Config> {
        let config = Config::load()?;
        crate::config::configure_timeouts(config.timeouts.as_ref())?;
        Ok(config)
    };
    let config = &if matches!(&cmd, Command::InternalStartServer) {
        server::report_startup_error(load(), env::var_os("SCCACHE_STARTUP_NOTIFY").as_ref())?
    } else {
        load()?
    };
    let startup_timeout = config.server_startup_timeout;

    match cmd {
        Command::Capabilities => unreachable!("capabilities returned before config loading"),
        Command::ShowStats(fmt, advanced) => show_stats(config, fmt, advanced)?,
        Command::ActiveCompiles => show_active_compiles()?,
        Command::CancelCompile(id) => cancel_compile(id)?,
        // SAFETY: executable startup is required by the caller's contract.
        Command::InternalStartServer => unsafe { start_internal_server(config) }?,
        Command::StartServer => start_server_command(startup_timeout)?,
        Command::StopServer => {
            trace!("Command::StopServer");
            println!("Stopping sccache server...");
            let server = connect_to_server(&get_addr()).context("couldn't connect to server")?;
            request_shutdown(server)?.print(false);
        }
        Command::ZeroStats => {
            trace!("Command::ZeroStats");
            let conn =
                connect_or_start_server(&get_addr(), startup_timeout, auto_start_server_enabled())?;
            request_zero_stats(conn).context("couldn't zero stats on server")?;
            eprintln!("Statistics zeroed.");
        }
        #[cfg(feature = "dist-client")]
        Command::DistAuth => authenticate_dist(config)?,
        #[cfg(not(feature = "dist-client"))]
        Command::DistAuth => bail!(
            "Distributed compilation not compiled in, please rebuild with the dist-client feature"
        ),
        Command::DistStatus => show_dist_status(startup_timeout)?,
        Command::Compile {
            exe,
            cmdline,
            cwd,
            env_vars,
        } => {
            return run_compile_command(config, Path::new(&exe), cmdline, &cwd, env_vars);
        }
    }

    Ok(0)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::jobserver::Client;
    use crate::mock_command::{CommandCreator, MockCommandCreator};
    use crate::net::Connection;
    use std::sync::{Arc, Mutex};

    #[test]
    fn compiler_stdout_is_binary_safe() -> Result<()> {
        let response = CompileFinished {
            retcode: Some(0),
            stdout: b"\x00\xff\x1b[31m\x1b[0m".to_vec(),
            stderr: b"\x1b[31merror\x1b[0m".to_vec(),
            color_mode: ColorMode::Off,
            ..Default::default()
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            handle_compile_finished(&response, &mut stdout, &mut stderr)?,
            0
        );
        assert_eq!(stdout, response.stdout);
        assert_eq!(stderr, b"error");
        Ok(())
    }

    fn make_runtime() -> Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    #[cfg(unix)]
    fn unavailable_managed_endpoint_does_not_autostart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let addr = crate::net::SocketAddr::Unix(dir.path().join("unbound.sock"));
        let Err(error) = connect_or_start_server(&addr, None, false) else {
            anyhow::bail!("unexpected connection");
        };
        assert!(
            error
                .to_string()
                .contains("automatic server startup is disabled")
        );
        assert!(!dir.path().join("unbound.sock").exists());
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn root_managed_sccache_cgroup_accepts_system_services() {
        assert!(root_managed_sccache_service_cgroup(
            "0::/system.slice/sccache-local.service\n"
        ));
        assert!(root_managed_sccache_service_cgroup(
            "0::/system.slice/build.slice/sccache-strict-local.service/client\n"
        ));
        assert!(root_managed_sccache_service_cgroup(
            "8:cpu:/sccachebg.slice/sccache-native-root.service\n"
        ));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn root_managed_sccache_cgroup_rejects_user_and_unrelated_cgroups() {
        assert!(!root_managed_sccache_service_cgroup(
            "0::/user.slice/user-1000.slice/session-42.scope\n"
        ));
        assert!(!root_managed_sccache_service_cgroup(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/sccache-fake.service\n"
        ));
        assert!(!root_managed_sccache_service_cgroup(
            "0::/system.slice/ssh.service\n"
        ));
        assert!(!root_managed_sccache_service_cgroup("malformed\n"));
    }

    /// A `Connection` that immediately returns EOF on reads and discards writes.
    /// Used to simulate a server that disconnects before sending `CompileFinished`.
    struct DisconnectedConnection;

    impl io::Read for DisconnectedConnection {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl io::Write for DisconnectedConnection {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Connection for DisconnectedConnection {
        fn try_clone(&self) -> io::Result<Box<dyn Connection>> {
            Ok(Box::new(Self))
        }
        fn set_io_timeout(&self, _timeout: Duration) -> io::Result<()> {
            Ok(())
        }
        fn shutdown(&self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_rejected_compilation_never_starts_local_compiler() {
        let runtime = make_runtime();
        let client = Client::new_num(1);
        let creator = Arc::new(Mutex::new(MockCommandCreator::new(&client)));
        let invocation = CompileInvocation {
            planned: None,
            exe: Path::new("/rust/bin/rustc"),
            cmdline: vec!["build.rs".into(), "--emit=link".into()],
            cwd: Path::new("/work/project"),
            env_vars: vec![],
        };
        let result = runtime.block_on(resolve_compile_result(
            creator,
            CompileResponse::RejectedCompilation("unsupported invocation".into()),
            None,
            &invocation,
        ));
        assert!(result.is_err());
    }

    #[test]
    fn test_handle_compile_response_disconnect_rejects_duplicate_local_compile() -> Result<()> {
        let runtime = make_runtime();
        let client = Client::new_num(1);
        // No mock process is queued: attempting any local compilation is
        // itself a test failure, even if the compiler would have succeeded.
        let creator = Arc::new(Mutex::new(MockCommandCreator::new(&client)));
        let mut conn = ServerConnection::new(Box::new(DisconnectedConnection))?;
        let invocation = CompileInvocation {
            planned: None,
            exe: Path::new("cc"),
            cmdline: vec![OsString::from("foo.c")],
            cwd: Path::new("/"),
            env_vars: vec![],
        };
        let error = handle_compile_response(
            creator,
            &runtime,
            &mut conn,
            CompileResponse::CompileStarted,
            &invocation,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect_err("ambiguous compiler result must be terminal");
        assert!(format!("{error:#}").contains("refusing duplicate local compilation"));
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::UnexpectedEof)
        );
        Ok(())
    }
}
