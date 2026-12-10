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

use crate::errors::{Context, Result, anyhow, bail};
use crate::net::Connection;
use crate::protocol::{CompileOutput, Request, Response, TransferReply, TransferRequest};
use crate::util;
use anyhow::ensure;
use std::io::{self, BufReader, BufWriter, Read};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

/// A connection to an sccache server.
pub struct ServerConnection {
    /// A reader for the socket connected to the server.
    reader: BufReader<Box<dyn Connection>>,
    /// A writer for the socket connected to the server.
    writer: BufWriter<Box<dyn Connection>>,
    closed: CancellationToken,
}

impl ServerConnection {
    /// Create a new connection using `stream`.
    pub fn new(conn: Box<dyn Connection>) -> io::Result<Self> {
        conn.set_io_timeout(sccache_timing::timeouts().ipc_inactivity())?;
        let write_conn = conn.try_clone()?;
        Ok(Self {
            reader: BufReader::new(conn),
            writer: BufWriter::new(write_conn),
            closed: CancellationToken::new(),
        })
    }

    /// Send `request` to the server, read and return a `Response`.
    pub fn request(&mut self, request: Request) -> Result<Response> {
        trace!("ServerConnection::request");
        ensure!(!self.closed.is_cancelled(), IpcTransportFailure);
        if let Err(error) = util::write_length_prefixed_metadata(&mut self.writer, request) {
            return self.invalidate(Err(error));
        }
        trace!("ServerConnection::request: sent request");
        self.read_one_response()
    }

    pub(crate) fn transfer(&mut self, request: TransferRequest) -> Result<TransferReply> {
        match self.request(Request::Transfer(request))? {
            Response::Transfer(reply) => reply.map_err(|error| anyhow!("{error}")),
            other => self.invalidate(Err(anyhow!("unexpected transfer response: {other:?}"))),
        }
    }

    pub(crate) fn session_health(&self) -> CancellationToken {
        self.closed.clone()
    }

    fn invalidate<T>(&self, result: Result<T>) -> Result<T> {
        result.map_err(|error| {
            self.closed.cancel();
            let _ = self.reader.get_ref().shutdown();
            error.context(IpcTransportFailure)
        })
    }

    /// Read the next terminal response, consuming liveness notifications.
    pub fn read_one_response(&mut self) -> Result<Response> {
        ensure!(!self.closed.is_cancelled(), IpcTransportFailure);
        let mut output = CompileOutput::default();
        loop {
            let frame = self.read_frame();
            match self.invalidate(frame)? {
                Response::CompileProgress(activity) => {
                    debug!(
                        "compile request {} {:?}, phase age {} ms, job {:?}, worker {:?}",
                        activity.id,
                        activity.phase,
                        activity.phase_age_ms,
                        activity.distributed_job,
                        activity.worker
                    );
                }
                Response::Heartbeat => {}
                Response::CompileOutput(chunk) => self.invalidate(output.push(chunk, u64::MAX))?,
                Response::CompileFinished(finished) => {
                    return self.invalidate(output.finish(finished).map(Response::CompileFinished));
                }
                Response::CompileAborted => {
                    let reason = self.invalidate(output.abort())?;
                    return self.invalidate(Err(anyhow!("server abandoned request: {reason}")));
                }
                Response::RequestAborted(reason) => {
                    return self.invalidate(Err(anyhow!("server abandoned request: {reason}")));
                }
                other => {
                    return self.invalidate(if output.is_empty() {
                        Ok(other)
                    } else {
                        Err(anyhow!("compiler output missing terminal response"))
                    });
                }
            }
        }
    }

    /// Read a single `Response` from the server.
    fn read_frame(&mut self) -> Result<Response> {
        trace!("ServerConnection::read_one_response");
        let mut bytes = [0; 4];
        self.reader.read_exact(&mut bytes).map_err(|e| {
            let context = if e.kind() == io::ErrorKind::UnexpectedEof {
                "the sccache server closed the connection without replying; \
                 it may have crashed, check its log (SCCACHE_ERROR_LOG)"
            } else {
                "Failed to read response header"
            };
            anyhow::Error::new(e).context(context)
        })?;
        let mut data = crate::ipc::allocate_body(bytes)?;
        self.reader.read_exact(&mut data)?;
        crate::ipc::decode(&data)
    }
}

/// IPC failures invalidate the session rather than masquerading as a cache
/// miss or a safe distributed retry.
#[derive(Debug)]
pub struct IpcTransportFailure;

impl std::fmt::Display for IpcTransportFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("managed IPC session is no longer usable")
    }
}

impl std::error::Error for IpcTransportFailure {}

pub type SharedConnection = Arc<Mutex<ServerConnection>>;

struct AbortTransfer {
    socket: Box<dyn Connection>,
    closed: CancellationToken,
    armed: bool,
}

impl Drop for AbortTransfer {
    fn drop(&mut self) {
        if self.armed {
            self.closed.cancel();
            let _ = self.socket.shutdown();
        }
    }
}

pub async fn connection_task<T: Send + 'static>(
    connection: SharedConnection,
    task: impl FnOnce(&mut ServerConnection) -> Result<T> + Send + 'static,
) -> Result<T> {
    // Waiting for the lock is itself cancellable and occupies no blocking
    // thread. Only the owner of a transaction may invalidate its socket.
    let (mut abort, worker) = {
        let connection = connection.lock_owned().await;
        ensure!(!connection.closed.is_cancelled(), IpcTransportFailure);
        let abort = AbortTransfer {
            socket: connection
                .invalidate(connection.reader.get_ref().try_clone().map_err(Into::into))?,
            closed: connection.closed.clone(),
            armed: true,
        };
        (abort, spawn_transaction(connection, task))
    };
    let (guard, result) = worker.await.context(IpcTransportFailure)?;
    // Keep exclusive ownership until the cancellation guard is disarmed.
    // No next transaction may start in the completion/cancellation race.
    abort.armed = false;
    drop(guard);
    result
}

fn spawn_transaction<T: Send + 'static>(
    mut connection: tokio::sync::OwnedMutexGuard<ServerConnection>,
    task: impl FnOnce(&mut ServerConnection) -> Result<T> + Send + 'static,
) -> tokio::task::JoinHandle<(tokio::sync::OwnedMutexGuard<ServerConnection>, Result<T>)> {
    tokio::task::spawn_blocking(move || {
        let result = if connection.closed.is_cancelled() {
            Err(IpcTransportFailure.into())
        } else {
            task(&mut connection)
        };
        (connection, result)
    })
}

/// Dedicated control link, independent of a long-running data transfer.
pub struct CompileObserver {
    connection: SharedConnection,
    activity: Arc<crate::server::activity::Activity>,
}

impl CompileObserver {
    pub fn connect(
        address: &crate::net::SocketAddr,
        identity: &crate::protocol::CompileIdentity,
    ) -> Result<Self> {
        let mut connection = connect_to_server(address)?;
        let Response::CompileObserved(id) =
            connection.request(Request::ObserveCompile(identity.clone()))?
        else {
            bail!("unexpected namespace observation registration reply");
        };
        let activity = Arc::new(crate::server::activity::Activity::new(
            id,
            identity,
            crate::server::activity::CompileOwner::Namespace,
        ));
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            activity,
        })
    }

    pub async fn run<T>(self, work: impl std::future::Future<Output = Result<T>>) -> Result<T> {
        let (finish, finished) = tokio::sync::oneshot::channel();
        let mut report = std::pin::pin!(self.report(finished));
        tokio::select! {
            biased;
            result = &mut report => result.and_then(|()| Err(anyhow!("namespace observation ended prematurely"))),
            result = crate::server::activity::scope(&self.activity, work) => {
                // Short invocations finish before the first heartbeat. Send
                // the complete timeline, not just its last observed phase.
                if let Err(error) = &result {
                    self.activity.failed(&format!("{error:#}"));
                }
                let _ = finish.send(());
                if !matches!(tokio::time::timeout(sccache_timing::timeouts().ipc_observer_report(), report).await, Ok(Ok(()))) {
                    log::warn!("final namespace compile observation unavailable");
                }
                result
            },
        }
    }

    async fn report(&self, mut finished: tokio::sync::oneshot::Receiver<()>) -> Result<()> {
        let interval = sccache_timing::timeouts().ipc_heartbeat();
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let done = tokio::select! {
                _ = ticker.tick() => false,
                _ = &mut finished => true,
            };
            let observation = Box::new(self.activity.snapshot());
            let request = if done {
                Request::ObserveFinished(observation, self.activity.terminal())
            } else {
                Request::ObservePhase(observation)
            };
            let response = connection_task(Arc::clone(&self.connection), move |connection| {
                connection.request(request)
            })
            .await?;
            ensure!(
                matches!(response, Response::ObservationAccepted),
                "unexpected namespace compile observation reply"
            );
            if done {
                return Ok(());
            }
        }
    }
}

// Keep the previous five-second retry budget, now including connection time.

/// Establish a bounded connection to an sccache server.
/// # Errors
/// The server could not be contacted or the connection could not be initialized.
pub fn connect_to_server(addr: &crate::net::SocketAddr) -> io::Result<ServerConnection> {
    trace!("connect_to_server({addr})");
    connect_with_timeout(addr, sccache_timing::timeouts().ipc_connect())
}

fn connect_with_timeout(
    addr: &crate::net::SocketAddr,
    timeout: Duration,
) -> io::Result<ServerConnection> {
    ServerConnection::new(crate::net::connect(addr, timeout)?)
}

/// Retry a startup race without resetting the connection budget.
/// # Errors
/// The server was not ready before the deadline, or a terminal error occurred.
pub fn connect_with_retry(addr: &crate::net::SocketAddr) -> io::Result<ServerConnection> {
    trace!("connect_with_retry({addr})");
    let deadline = Instant::now() + sccache_timing::timeouts().ipc_connect();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match connect_with_timeout(addr, remaining) {
            Ok(connection) => return Ok(connection),
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionRefused
                    || (error.kind() == io::ErrorKind::NotFound && addr.is_unix_path()) =>
            {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, error));
                }
                std::thread::sleep(remaining.min(Duration::from_millis(500)));
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn invalid_response_frame_closes_session() -> Result<()> {
        use std::io::Write as _;
        for body in [
            None,
            Some(vec![0xff]),
            Some({
                let mut body = sccache_binary_codec::encoding().encode(&Response::ZeroStats)?;
                body.push(0);
                body
            }),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let stream = TcpStream::connect(listener.local_addr()?)?;
            let (mut server, _) = listener.accept()?;
            let len = body
                .as_ref()
                .map_or(Ok(u32::MAX), |bytes| u32::try_from(bytes.len()))?;
            server.write_all(&len.to_be_bytes())?;
            if let Some(body) = &body {
                server.write_all(body)?;
            }
            let mut conn = ServerConnection::new(Box::new(stream))?;
            let err = conn.read_one_response().expect_err("invalid frame");
            assert!(err.is::<IpcTransportFailure>());
            if body.is_none() {
                assert!(err.root_cause().to_string().contains("exceeds"));
            }
            assert!(conn.session_health().is_cancelled());
            assert!(conn.request(Request::ZeroStats).is_err());
        }
        Ok(())
    }

    #[test]
    fn heartbeat_frames_do_not_replace_terminal_response() -> Result<()> {
        use crate::server::activity::{CompileActivity, Phase};
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let stream = TcpStream::connect(listener.local_addr()?)?;
        let (mut server, _) = listener.accept()?;
        let progress = CompileActivity {
            id: "generation-7".into(),
            client_pid: 123,
            owner: crate::server::activity::CompileOwner::Daemon,
            output: Some("crate".into()),
            compiler: "rustc".into(),
            cwd: "/build".into(),
            phase: Phase::RunDistributed,
            phase_sequence: 3,
            observation_age_ms: None,
            cancellation_requested: false,
            elapsed_ms: 15000,
            phase_age_ms: 15000,
            waiting_for_jobserver: 0,
            compiler_children: 0,
            distributed_job: Some(42),
            worker: Some("worker".into()),
            worker_id: None,
            trace: crate::server::activity::TraceHistory::new(),
        };
        util::write_length_prefixed_metadata(
            &mut server,
            Response::CompileProgress(Box::new(progress.clone())),
        )?;
        util::write_length_prefixed_metadata(
            &mut server,
            Response::CompileProgress(Box::new(progress)),
        )?;
        util::write_length_prefixed_metadata(&mut server, Response::Heartbeat)?;
        util::write_length_prefixed_metadata(
            &mut server,
            Response::CompileFinished(crate::protocol::CompileFinished {
                retcode: Some(0),
                ..Default::default()
            }),
        )?;
        let mut conn = ServerConnection::new(Box::new(stream))?;
        let Response::CompileFinished(finished) = conn.read_one_response()? else {
            bail!("heartbeat replaced terminal response");
        };
        assert_eq!(finished.retcode, Some(0));
        Ok(())
    }

    #[test]
    fn large_compiler_output_requires_terminal_result() -> Result<()> {
        use crate::protocol::{CompileFinished, TRANSFER_CHUNK_BYTES};
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let stream = TcpStream::connect(listener.local_addr()?)?;
        let (mut server, _) = listener.accept()?;
        let writer = std::thread::spawn(move || -> Result<()> {
            let finished = CompileFinished {
                retcode: Some(7),
                stdout: vec![0xff; 9 * TRANSFER_CHUNK_BYTES + 17],
                stderr: vec![0x80; 2 * TRANSFER_CHUNK_BYTES + 3],
                ..Default::default()
            };
            for chunk in finished.output_chunks(TRANSFER_CHUNK_BYTES) {
                util::write_length_prefixed_metadata(&mut server, Response::CompileOutput(chunk))?;
            }
            util::write_length_prefixed_metadata(
                &mut server,
                Response::CompileFinished(finished.without_output()),
            )?;
            util::write_length_prefixed_metadata(
                &mut server,
                Response::CompileOutput(crate::protocol::CompileOutputChunk::Stdout(vec![1])),
            )?;
            Ok(())
        });
        let mut conn = ServerConnection::new(Box::new(stream))?;
        let Response::CompileFinished(result) = conn.read_one_response()? else {
            bail!("missing terminal compile result");
        };
        assert_eq!(result.retcode, Some(7));
        assert_eq!(result.stdout.len(), 9 * TRANSFER_CHUNK_BYTES + 17);
        assert!(result.stdout.iter().all(|&byte| byte == 0xff));
        assert_eq!(result.stderr.len(), 2 * TRANSFER_CHUNK_BYTES + 3);
        assert!(result.stderr.iter().all(|&byte| byte == 0x80));
        writer.join().expect("server writer panicked")?;
        assert!(conn.read_one_response().is_err());
        assert!(conn.session_health().is_cancelled());
        Ok(())
    }

    #[test]
    fn large_compile_abort_invalidates_session_with_complete_reason() -> Result<()> {
        use crate::protocol::{CompileOutputChunk, TRANSFER_CHUNK_BYTES};
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let stream = TcpStream::connect(listener.local_addr()?)?;
        let (mut server, _) = listener.accept()?;
        let reason = "failure ä".repeat(TRANSFER_CHUNK_BYTES);
        let expected = reason.clone();
        let writer = std::thread::spawn(move || -> Result<()> {
            for chunk in CompileOutputChunk::abort_chunks(&reason, TRANSFER_CHUNK_BYTES) {
                util::write_length_prefixed_metadata(&mut server, Response::CompileOutput(chunk))?;
            }
            util::write_length_prefixed_metadata(&mut server, Response::CompileAborted)?;
            Ok(())
        });
        let mut conn = ServerConnection::new(Box::new(stream))?;
        let error = conn
            .read_one_response()
            .expect_err("abort must be a failure");
        writer.join().expect("server writer panicked")?;
        assert!(error.is::<IpcTransportFailure>());
        ensure!(
            error.root_cause().to_string() == format!("server abandoned request: {expected}"),
            "abort diagnostic changed"
        );
        assert!(conn.session_health().is_cancelled());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_transaction_closes_socket_and_releases_lock() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let stream = TcpStream::connect(listener.local_addr()?)?;
        let (peer, _) = listener.accept().await?;
        let connection = Arc::new(Mutex::new(ServerConnection::new(Box::new(stream))?));
        let closed = connection.lock().await.session_health();
        let (started, running) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(connection_task(Arc::clone(&connection), move |conn| {
            let _ = started.send(());
            conn.read_one_response()
        }));
        running.await?;
        task.abort();
        assert!(
            task.await
                .expect_err("transaction must be cancelled")
                .is_cancelled()
        );
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            connection_task(connection, |conn| conn.request(Request::GetStats)),
        )
        .await?;
        assert!(
            next.expect_err("closed session must not be reused")
                .is::<IpcTransportFailure>()
        );
        assert!(closed.is_cancelled());
        peer.readable().await?;
        assert_eq!(peer.try_read(&mut [0; 1])?, 0);
        Ok(())
    }

    #[test]
    fn silent_open_connection_has_bounded_read() -> Result<()> {
        use std::time::Duration;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let stream = TcpStream::connect(listener.local_addr()?)?;
        let (_server, _) = listener.accept()?;
        let mut conn = ServerConnection::new(Box::new(stream))?;
        conn.reader
            .get_ref()
            .set_io_timeout(Duration::from_millis(100))?;
        let error = conn
            .read_one_response()
            .expect_err("silent open socket must time out");
        assert!(matches!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        ));
        Ok(())
    }

    #[test]
    fn test_read_one_response_server_hung_up() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let stream = TcpStream::connect(listener.local_addr()?)?;
        drop(listener.accept()?);
        let mut conn = ServerConnection::new(Box::new(stream))?;
        let err = conn.read_one_response().unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::UnexpectedEof)
        );
        assert!(
            format!("{err:#}")
                .contains("the sccache server closed the connection without replying"),
            "{err:#}"
        );
        Ok(())
    }
}
