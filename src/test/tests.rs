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

use crate::client::connect_to_server;
use crate::commands::{CompileInvocation, do_compile, request_shutdown, request_stats};
use crate::jobserver::Client;
use crate::mock_command::*;
use crate::server::{NativeClient, SccacheServer, ServerMessage};
use crate::session::CompilationSession;
use crate::test::utils::*;
use futures::channel::oneshot::{self, Sender};
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;

/// Options for running the server in tests.
#[derive(Default)]
struct ServerOptions {
    /// The server's idle shutdown timeout.
    idle_timeout: Option<u64>,
}

/// Run a server on a background thread, and return a tuple of useful things.
///
/// * The port on which the server is listening.
/// * A `Sender` which can be used to send messages to the server.
///   (Most usefully, `ServerMessage::Shutdown`.)
/// * An `Arc`-and-`Mutex`-wrapped `MockCommandCreator` which the server will
///   use for all process creation.
/// * The `JoinHandle` for the server thread.
fn run_server_thread<T>(
    _cache_dir: &Path,
    options: T,
) -> (
    crate::net::SocketAddr,
    Sender<ServerMessage>,
    Arc<Mutex<MockCommandCreator>>,
    thread::JoinHandle<()>,
)
where
    T: Into<Option<ServerOptions>> + Send + 'static,
{
    let options = options.into();
    // Create a server on a background thread, get some useful bits from it.
    let (tx, rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let handle = thread::spawn(move || {
        let runtime = Runtime::new().unwrap();
        let native_client = NativeClient::default();
        let session = CompilationSession::for_test();

        let client = Client::new();
        let srv = SccacheServer::new(
            0,
            &runtime,
            &client,
            native_client,
            session,
            crate::config::CompilerAliases::default(),
            crate::server::activity::CompileLimits::default(),
        )
        .unwrap();
        let mut srv: SccacheServer<_, Arc<Mutex<MockCommandCreator>>> = srv;
        let addr = srv.local_addr().unwrap();
        assert!(matches!(addr, crate::net::SocketAddr::Net(a) if a.port() > 0));
        if let Some(options) = options
            && let Some(timeout) = options.idle_timeout
        {
            srv.set_idle_timeout(Duration::from_millis(timeout));
        }
        let creator = srv.command_creator().clone();
        tx.send((addr, creator)).unwrap();
        runtime.block_on(srv.run(shutdown_rx)).unwrap();
    });
    let (addr, creator) = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("server failed to start");
    (addr, shutdown_tx, creator, handle)
}

// A broken shutdown must fail the test, not strand the entire test runner.
fn join_server(child: thread::JoinHandle<()>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !child.is_finished() {
        assert!(Instant::now() < deadline, "server failed to shut down");
        thread::sleep(Duration::from_millis(5));
    }
    child.join().unwrap();
}

#[test]
fn test_server_shutdown() {
    let f = TestFixture::new();
    let (addr, _sender, _storage, child) = run_server_thread(f.tempdir.path(), None);
    // Connect to the server.
    let conn = connect_to_server(&addr).unwrap();
    // Ask it to shut down
    request_shutdown(conn).unwrap();
    // Ensure that it shuts down.
    join_server(child);
}

// A submission listener must coexist with other services on a single runtime.
// Closing one listener must not shut down the runtime or its other services.
#[test]
fn submission_services_share_runtime_and_shutdown_independently() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let client = Client::new();
    let make_server = || {
        let mut server = SccacheServer::<_, Arc<Mutex<MockCommandCreator>>>::new(
            0,
            &runtime,
            &client,
            NativeClient::default(),
            CompilationSession::for_test(),
            crate::config::CompilerAliases::default(),
            crate::server::activity::CompileLimits::default(),
        )
        .unwrap();
        server.set_idle_timeout(Duration::ZERO);
        server
    };
    let first = make_server();
    let second = make_server();
    let first_addr = first.local_addr().unwrap();
    let second_addr = second.local_addr().unwrap();
    let (first_done, first_finished) = oneshot::channel();
    let (stop_second, second_stop) = oneshot::channel();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            let first_service = async {
                first.run(std::future::pending::<()>()).await.unwrap();
                first_done.send(()).unwrap();
            };
            let second_service = second.run(second_stop);
            let requests = async {
                let addr = tokio::task::spawn_blocking(move || {
                    let info = request_stats(connect_to_server(&first_addr).unwrap()).unwrap();
                    assert_eq!(0, info.stats.compile_requests);
                    let info = request_stats(connect_to_server(&second_addr).unwrap()).unwrap();
                    assert_eq!(0, info.stats.compile_requests);
                    request_shutdown(connect_to_server(&first_addr).unwrap()).unwrap();
                    second_addr
                })
                .await
                .unwrap();
                first_finished.await.unwrap();
                tokio::task::spawn_blocking(move || {
                    let info = request_stats(connect_to_server(&addr).unwrap()).unwrap();
                    assert_eq!(0, info.stats.compile_requests);
                })
                .await
                .unwrap();
                stop_second.send(()).unwrap();
            };
            let ((), second_result, ()) = tokio::join!(first_service, second_service, requests);
            second_result.unwrap();
        })
        .await
        .expect("both submission services must finish");
    });
}

/// The server will shutdown when requested when the idle timeout is disabled.
#[test]
fn test_server_shutdown_no_idle() {
    let f = TestFixture::new();
    // Zero disables automatic idle shutdown.
    let (addr, _sender, _storage, child) = run_server_thread(
        f.tempdir.path(),
        ServerOptions {
            idle_timeout: Some(0),
        },
    );

    let conn = connect_to_server(&addr).unwrap();
    request_shutdown(conn).unwrap();
    join_server(child);
}

#[test]
fn test_server_idle_timeout() {
    let f = TestFixture::new();
    // Set a ridiculously low idle timeout.
    let (_port, _sender, _storage, child) = run_server_thread(
        f.tempdir.path(),
        ServerOptions {
            idle_timeout: Some(1),
        },
    );
    // Don't connect to it.
    // Ensure that it shuts down.
    join_server(child);
}

#[test]
fn test_server_stats() {
    let f = TestFixture::new();
    let (addr, sender, _storage, child) = run_server_thread(f.tempdir.path(), None);
    // Connect to the server.
    let conn = connect_to_server(&addr).unwrap();
    // Ask it for stats.
    let info = request_stats(conn).unwrap();
    assert_eq!(0, info.stats.compile_requests);
    // Include sccache ver (cli) to validate.
    assert_eq!(env!("CARGO_PKG_VERSION"), info.version);
    // Now signal it to shut down.
    sender.send(ServerMessage::Shutdown).ok().unwrap();
    // Ensure that it shuts down.
    join_server(child);
}

#[test]
fn test_server_unsupported_compiler() {
    let f = TestFixture::new();
    let (addr, sender, server_creator, child) = run_server_thread(f.tempdir.path(), None);
    // Connect to the server.
    let conn = connect_to_server(&addr).unwrap();
    {
        let mut c = server_creator.lock().unwrap();
        // fail rust driver check
        c.next_command_spawns(Ok(MockChild::new(exit_status(1), "hello", "error")));
        // The server will check the compiler, so pretend to be an unsupported
        // compiler.
        c.next_command_spawns(Ok(MockChild::new(exit_status(0), "hello", "error")));
    }
    // Ask the server to compile something.
    //TODO: MockCommand should validate these!
    let exe = &f.bins[0];
    let cmdline = vec!["-c".into(), "file.c".into(), "-o".into(), "file.o".into()];
    let cwd = f.tempdir.path();
    // This creator shouldn't create any processes. It will assert if
    // it tries to.
    let client_creator = new_creator();
    let mut stdout = Cursor::new(Vec::new());
    let mut stderr = Cursor::new(Vec::new());
    let path = Some(f.paths);
    let runtime = Runtime::new().unwrap();
    let invocation = CompileInvocation {
        planned: None,
        exe,
        cmdline,
        cwd,
        env_vars: vec![],
    };
    let res = do_compile(
        client_creator,
        &runtime,
        conn,
        invocation,
        path,
        &mut stdout,
        &mut stderr,
    );
    match res {
        Ok(_) => panic!("do_compile should have failed!"),
        Err(e) => assert_eq!("Compiler not supported: \"error\"", e.to_string()),
    }
    // Make sure we ran the mock processes.
    assert_eq!(0, server_creator.lock().unwrap().children.len());
    // Shut down the server.
    sender.send(ServerMessage::Shutdown).ok().unwrap();
    // Ensure that it shuts down.
    join_server(child);
}

#[test]
fn test_server_rejects_compilation_without_native_scheduler() {
    let fixture = TestFixture::new();
    let gcc = fixture.mk_bin("gcc").unwrap();
    let (addr, sender, server_creator, child) = run_server_thread(fixture.tempdir.path(), None);
    let conn = connect_to_server(&addr).unwrap();
    {
        let mut creator = server_creator.lock().unwrap();
        creator.next_command_spawns(Ok(MockChild::new(exit_status(0), "compiler_id=gcc", "")));
        creator.next_command_spawns(Ok(MockChild::new(
            exit_status(0),
            "GNU assembler (GNU Binutils) 2.42",
            "",
        )));
        creator.next_command_spawns(Ok(MockChild::new(exit_status(0), "as", "")));
    }
    let args = vec!["-c".into(), "file.c".into(), "-o".into(), "file.o".into()];
    let runtime = Runtime::new().unwrap();
    let invocation = CompileInvocation {
        planned: None,
        exe: &gcc,
        cmdline: args,
        cwd: fixture.tempdir.path(),
        env_vars: vec![],
    };
    let result = do_compile(
        new_creator(),
        &runtime,
        conn,
        invocation,
        Some(fixture.paths),
        &mut Vec::new(),
        &mut Vec::new(),
    );
    assert!(!matches!(result, Ok(0)));
    assert!(!fixture.tempdir.path().join("file.o").exists());
    sender.send(ServerMessage::Shutdown).unwrap();
    join_server(child);
}
