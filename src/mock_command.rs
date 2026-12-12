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

//! Traits and types for mocking process execution.
//!
//! This module provides a set of traits and types that can be used
//! to write code that expects to execute processes using `std::process::Command`
//! in a way that can be mocked for tests.
//!
//! Instead of using `Command::new()`, make your code generic using
//! `CommandCreator` as a trait bound, and use its `new_command` method.
//! `new_command` returns an object implementing `CommandChild`, which
//! mirrors the methods of `Command`.
//!
//! For production use, you can then instantiate your code with
//! `ProcessCommandCreator`, which simply returns `Command::new()` from
//! its `new_command` method.
//!
//! For testing, you can instantiate your code with `MockCommandCreator`,
//! which creates `MockCommand` objects which in turn spawn `MockChild`
//! objects. You can use `MockCommand::next_command_spawns` to provide
//! the result of `spawn` from the next `MockCommand` that it creates.
//! `MockCommandCreator::new_command` will fail an `assert` if it attempts
//! to create a command and does not have any pending `MockChild` objects
//! to hand out, so your tests must provide enough outputs for all
//! expected process executions in the test.
//!
//! If your code under test needs to spawn processes across threads, you
//! can use `CommandCreatorSync` as a trait bound, which is implemented for
//! `ProcessCommandCreator` (since it has no state), and also for
//! `Arc<Mutex<CommandCreator>>`. `CommandCreatorSync` provides a
//! `new_command_sync` method which your code can call to create new
//! objects implementing `CommandChild` in a thread-safe way. Your tests can
//! then create an `Arc<Mutex<MockCommandCreator>>` and safely provide
//! `MockChild` outputs.

#[cfg(test)]
use crate::errors::anyhow;
use crate::errors::{Context, Result, bail};
use crate::jobserver::{Acquired, Client};
use std::ffi::OsStr;
#[cfg(test)]
use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::io;
use std::path::Path;
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

/// A trait that provides a subset of the methods of `std::process::Child`.
pub trait CommandChild: Send {
    /// The type of the process' standard input.
    type I: AsyncWrite + Unpin + Sync + Send + 'static;
    /// The type of the process' standard output.
    type O: AsyncRead + Unpin + Sync + Send + 'static;
    /// The type of the process' standard error.
    type E: AsyncRead + Unpin + Sync + Send + 'static;

    /// Take the stdin object from the process, if available.
    fn take_stdin(&mut self) -> Option<Self::I>;
    /// Take the stdout object from the process, if available.
    fn take_stdout(&mut self) -> Option<Self::O>;
    /// Take the stderr object from the process, if available.
    fn take_stderr(&mut self) -> Option<Self::E>;
    /// Wait for the process to complete and return its exit status.
    fn wait(self) -> impl Future<Output = io::Result<ExitStatus>> + Send;
    /// Wait for the process to complete and return its output.
    fn wait_with_output(self) -> impl Future<Output = io::Result<Output>> + Send;
}

/// A trait that provides a subset of the methods of `std::process::Command`.
pub trait RunCommand: fmt::Debug + Send {
    /// The type returned by `spawn`.
    type C: CommandChild + 'static;

    /// Append `arg` to the process commandline.
    fn arg<S: AsRef<OsStr>>(&mut self, arg: S) -> &mut Self;
    /// Append `args` to the process commandline.
    fn args<S: AsRef<OsStr>>(&mut self, args: &[S]) -> &mut Self;
    /// Insert or update an environment variable mapping.
    fn env<K, V>(&mut self, key: K, val: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>;
    /// Add or update multiple environment variable mappings.
    fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>;
    /// Clears the entire environment map for the child process.
    fn env_clear(&mut self) -> &mut Self;
    /// Set the working directory of the process to `dir`.
    fn current_dir<P: AsRef<Path>>(&mut self, dir: P) -> &mut Self;
    /// Set the process' stdin from `cfg`.
    fn stdin(&mut self, cfg: Stdio) -> &mut Self;
    /// Set the process' stdout from `cfg`.
    fn stdout(&mut self, cfg: Stdio) -> &mut Self;
    /// Set the process' stderr from `cfg`.
    fn stderr(&mut self, cfg: Stdio) -> &mut Self;
    /// Hand sccache's jobserver down to this child.
    ///
    /// Only worth doing for a child that implements the protocol -- in
    /// practice `rustc`, which reads `CARGO_MAKEFLAGS`. It is not free: see
    /// [`AsyncCommand::spawn`] for why sharing costs a `fork` instead of a
    /// `posix_spawn`.
    fn share_jobserver(&mut self) -> &mut Self {
        self
    }
    /// Execute the process and return a process object.
    fn spawn(&mut self) -> impl Future<Output = Result<Self::C>> + Send;
}

/// A trait that provides a means to create objects implementing `RunCommand`.
///
/// This is provided so that `MockCommandCreator` can have state for testing.
/// For the non-testing scenario, `ProcessCommandCreator` is simply a unit
/// struct with a trivial implementation of this.
pub trait CommandCreator {
    /// The type returned by `new_command`.
    type Cmd: RunCommand;

    /// Create a new instance of this type.
    fn new(client: &Client) -> Self;
    /// Create a new object that implements `RunCommand` that can be used
    /// to create a new process.
    fn new_command<S: AsRef<OsStr>>(&mut self, program: S) -> Self::Cmd;
}

/// A trait for simplifying the normal case while still allowing the mock case requiring mutability.
pub trait CommandCreatorSync: Clone + Send + Sync + 'static {
    type Cmd: RunCommand;

    fn new(client: &Client) -> Self;

    fn new_command_sync<S: AsRef<OsStr>>(&mut self, program: S) -> Self::Cmd;
}

pub struct Child {
    inner: tokio::process::Child,
    token: Acquired,
    _activity: crate::server::activity::ChildActivity,
}

/// Trivial implementation of `CommandChild` for `std::process::Child`.
impl CommandChild for Child {
    type I = ChildStdin;
    type O = ChildStdout;
    type E = ChildStderr;

    fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.inner.stdin.take()
    }
    fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.inner.stdout.take()
    }
    fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.inner.stderr.take()
    }

    async fn wait(self) -> io::Result<ExitStatus> {
        let Self {
            mut inner,
            token,
            _activity,
        } = self;
        inner.wait().await.inspect(|_ret| {
            drop(token);
        })
    }

    async fn wait_with_output(self) -> io::Result<Output> {
        let Self {
            inner,
            token,
            _activity,
        } = self;
        inner.wait_with_output().await.inspect(|_ret| {
            drop(token);
        })
    }
}

pub struct AsyncCommand {
    inner: Command,
    jobserver: Client,
    share_jobserver: bool,
    spawned: bool,
}

impl AsyncCommand {
    pub fn new<S: AsRef<OsStr>>(program: S, jobserver: Client) -> Self {
        Self {
            inner: crate::compiler::process_command(program),
            jobserver,
            share_jobserver: false,
            spawned: false,
        }
    }

    const fn inner(&mut self) -> &mut Command {
        &mut self.inner
    }
}

/// Trivial implementation of `RunCommand` for `std::process::Command`.
impl RunCommand for AsyncCommand {
    type C = Child;

    fn arg<S: AsRef<OsStr>>(&mut self, arg: S) -> &mut Self {
        self.inner().arg(arg);
        self
    }
    fn args<S: AsRef<OsStr>>(&mut self, args: &[S]) -> &mut Self {
        self.inner().args(args);
        self
    }
    fn env<K, V>(&mut self, key: K, val: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.inner().env(key, val);
        self
    }
    fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.inner().envs(vars);
        self
    }
    fn env_clear(&mut self) -> &mut Self {
        self.inner().env_clear();
        self
    }
    fn current_dir<P: AsRef<Path>>(&mut self, dir: P) -> &mut Self {
        self.inner().current_dir(dir);
        self
    }

    fn stdin(&mut self, cfg: Stdio) -> &mut Self {
        self.inner().stdin(cfg);
        self
    }
    fn stdout(&mut self, cfg: Stdio) -> &mut Self {
        self.inner().stdout(cfg);
        self
    }
    fn stderr(&mut self, cfg: Stdio) -> &mut Self {
        self.inner().stderr(cfg);
        self
    }
    fn share_jobserver(&mut self) -> &mut Self {
        self.share_jobserver = true;
        self
    }
    async fn spawn(&mut self) -> Result<Child> {
        if self.spawned {
            bail!("can't reuse commands");
        }
        self.spawned = true;
        let mut inner = std::mem::replace(&mut self.inner, Command::new(""));
        for name in sccache_build::JOBSERVER_ENV {
            inner.env_remove(name);
        }
        // `configure` registers a `pre_exec` closure to clear `CLOEXEC` on the
        // jobserver's file descriptors, and any `pre_exec` makes `std` fall
        // back from `posix_spawn` to `fork`+`exec`. Almost nothing sccache
        // spawns can use a jobserver -- preprocessors, version probes and
        // C/C++ compilers all ignore it -- so the default is not to share,
        // and the callers that spawn `rustc` ask for it.
        if self.share_jobserver {
            self.jobserver.configure(&mut inner);
        }

        // The token is acquired either way: it rate-limits how many children
        // *we* run, which is separate from whether the child can acquire
        // tokens of its own.
        let mut activity = crate::server::activity::ChildActivity::waiting();
        let token = self.jobserver.acquire().await?;
        let mut inner = tokio::process::Command::from(inner);
        #[cfg(unix)]
        let child = sccache_build::process_spawn::launch(|guard| {
            guard.prepare(inner.as_std_mut());
            inner.kill_on_drop(true).spawn()
        });
        #[cfg(not(unix))]
        let child = inner.kill_on_drop(true).spawn();
        let child = child.with_context(|| {
            format!(
                "failed to spawn {}",
                crate::util::debug_display(inner.as_std().get_program())
            )
        })?;

        activity.started();
        Ok(Child {
            inner: child,
            token,
            _activity: activity,
        })
    }
}

impl fmt::Debug for AsyncCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncCommand")
            .field("program", &self.inner.get_program())
            .field("cwd", &self.inner.get_current_dir())
            .field("argument_count", &self.inner.get_args().len())
            .field("environment_override_count", &self.inner.get_envs().count())
            .finish_non_exhaustive()
    }
}

/// Struct to use `RunCommand` with `std::process::Command`.
#[derive(Clone)]
pub struct ProcessCommandCreator {
    jobserver: Client,
}

/// Trivial implementation of `CommandCreator` for `ProcessCommandCreator`.
impl CommandCreator for ProcessCommandCreator {
    type Cmd = AsyncCommand;

    fn new(client: &Client) -> Self {
        Self {
            jobserver: client.clone(),
        }
    }

    fn new_command<S: AsRef<OsStr>>(&mut self, program: S) -> AsyncCommand {
        AsyncCommand::new(program, self.jobserver.clone())
    }
}

/// Trivial implementation of `CommandCreatorSync` for `ProcessCommandCreator`.
impl CommandCreatorSync for ProcessCommandCreator {
    type Cmd = AsyncCommand;

    fn new(client: &Client) -> Self {
        CommandCreator::new(client)
    }

    fn new_command_sync<S: AsRef<OsStr>>(&mut self, program: S) -> AsyncCommand {
        // This doesn't actually use any mutable state.
        self.new_command(program)
    }
}

#[cfg(all(test, unix))]
use std::os::unix::process::ExitStatusExt;
#[cfg(all(test, windows))]
use std::os::windows::process::ExitStatusExt;

#[cfg(all(test, unix))]
pub type ExitStatusValue = i32;
#[cfg(all(test, windows))]
pub type ExitStatusValue = u32;

#[cfg(test)]
pub fn exit_status(v: ExitStatusValue) -> ExitStatus {
    ExitStatus::from_raw(v)
}

/// A shareable test stdin that can simulate a partial write and broken pipe.
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub struct MockInput {
    written: Arc<Mutex<Vec<u8>>>,
    limit: Option<usize>,
}

#[cfg(test)]
impl MockInput {
    pub fn with_limit(limit: usize) -> Self {
        Self {
            limit: Some(limit),
            ..Self::default()
        }
    }

    pub fn written(&self) -> io::Result<Vec<u8>> {
        self.written
            .lock()
            .map(|bytes| bytes.clone())
            .map_err(|_| io::Error::other("mock stdin poisoned"))
    }
}

#[cfg(test)]
impl AsyncWrite for MockInput {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::task::Poll;
        let Ok(mut written) = self.written.lock() else {
            return Poll::Ready(Err(io::Error::other("mock stdin poisoned")));
        };
        let count = self.limit.map_or(bytes.len(), |limit| {
            limit.saturating_sub(written.len()).min(bytes.len())
        });
        if count == 0 && !bytes.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mock child closed stdin",
            )));
        }
        written.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// A struct that mocks `std::process::Child`.
#[cfg(test)]
#[derive(Debug)]
pub struct MockChild {
    /// Optional mock stdin.
    pub stdin: Option<MockInput>,
    /// Records whether the child was reaped.
    pub waited: Arc<std::sync::atomic::AtomicBool>,
    /// A `Cursor` to hand out as stdout.
    pub stdout: Option<io::Cursor<Vec<u8>>>,
    /// A `Cursor` to hand out as stderr.
    pub stderr: Option<io::Cursor<Vec<u8>>>,
    /// The `Result` to be handed out when `wait` is called.
    pub wait_result: io::Result<ExitStatus>,
}

/// A mocked child process that simply returns stored values for its status and output.
#[cfg(test)]
impl MockChild {
    /// Create a `MockChild` that will return the specified `status`, `stdout`, and `stderr` when waited upon.
    pub fn new<T: AsRef<[u8]>, U: AsRef<[u8]>>(status: ExitStatus, stdout: T, stderr: U) -> Self {
        Self {
            stdin: Some(MockInput::default()),
            waited: Arc::default(),
            stdout: Some(io::Cursor::new(stdout.as_ref().to_vec())),
            stderr: Some(io::Cursor::new(stderr.as_ref().to_vec())),
            wait_result: Ok(status),
        }
    }

    /// Create a `MockChild` that will return the specified `err` when waited upon.
    pub fn with_error(err: io::Error) -> Self {
        Self {
            stdin: None,
            waited: Arc::default(),
            stdout: None,
            stderr: None,
            wait_result: Err(err),
        }
    }
}

#[cfg(test)]
impl CommandChild for MockChild {
    type I = MockInput;
    type O = io::Cursor<Vec<u8>>;
    type E = io::Cursor<Vec<u8>>;

    fn take_stdin(&mut self) -> Option<MockInput> {
        self.stdin.take()
    }
    fn take_stdout(&mut self) -> Option<io::Cursor<Vec<u8>>> {
        self.stdout.take()
    }
    fn take_stderr(&mut self) -> Option<io::Cursor<Vec<u8>>> {
        self.stderr.take()
    }

    fn wait(self) -> impl Future<Output = io::Result<ExitStatus>> + Send {
        self.waited
            .store(true, std::sync::atomic::Ordering::Relaxed);
        std::future::ready(self.wait_result)
    }

    fn wait_with_output(self) -> impl Future<Output = io::Result<Output>> + Send {
        self.waited
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let Self {
            stdout,
            stderr,
            wait_result,
            ..
        } = self;

        std::future::ready(wait_result.map(|status| Output {
            status,
            stdout: stdout.map_or_else(Vec::new, std::io::Cursor::into_inner),
            stderr: stderr.map_or_else(Vec::new, std::io::Cursor::into_inner),
        }))
    }
}

#[cfg(test)]
pub type MockChildFactory = Box<dyn Fn(&[OsString]) -> Result<MockChild> + Send>;

#[cfg(test)]
pub enum ChildOrCall {
    Child(Result<MockChild>),
    Call(MockChildFactory),
}

#[cfg(test)]
impl fmt::Debug for ChildOrCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Child(ref r) => write!(f, "ChildOrCall::Child({r:?}"),
            Self::Call(_) => write!(f, "ChildOrCall::Call(...)"),
        }
    }
}

/// A mocked command that simply returns its `child` from `spawn`.
#[cfg(test)]
#[derive(Debug)]
pub struct MockCommand {
    pub child: Option<ChildOrCall>,
    pub args: Vec<OsString>,
}

#[cfg(test)]
impl RunCommand for MockCommand {
    type C = MockChild;

    fn arg<S: AsRef<OsStr>>(&mut self, arg: S) -> &mut Self {
        self.args.push(arg.as_ref().to_owned());
        self
    }
    fn args<S: AsRef<OsStr>>(&mut self, args: &[S]) -> &mut Self {
        self.args.extend(args.iter().map(|a| a.as_ref().to_owned()));
        self
    }
    fn env<K, V>(&mut self, _key: K, _val: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self
    }
    fn envs<I, K, V>(&mut self, _vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self
    }
    fn env_clear(&mut self) -> &mut Self {
        self
    }
    fn current_dir<P: AsRef<Path>>(&mut self, _dir: P) -> &mut Self {
        //TODO: assert value of dir
        self
    }
    fn stdin(&mut self, _cfg: Stdio) -> &mut Self {
        self
    }
    fn stdout(&mut self, _cfg: Stdio) -> &mut Self {
        self
    }
    fn stderr(&mut self, _cfg: Stdio) -> &mut Self {
        self
    }
    fn spawn(&mut self) -> impl Future<Output = Result<MockChild>> + Send {
        std::future::ready(
            self.child
                .take()
                .context("mock command was already spawned")
                .and_then(|child| match child {
                    ChildOrCall::Child(c) => c,
                    ChildOrCall::Call(f) => f(&self.args),
                }),
        )
    }
}

/// `MockCommandCreator` allows mocking out process creation by providing `MockChild` instances to be used in advance.
#[cfg(test)]
pub struct MockCommandCreator {
    /// Data to be used as the return value of `MockCommand::spawn`.
    pub children: Vec<ChildOrCall>,
}

#[cfg(test)]
impl MockCommandCreator {
    /// The next `MockCommand` created will return `child` from `RunCommand::spawn`.
    pub fn next_command_spawns(&mut self, child: Result<MockChild>) {
        self.children.push(ChildOrCall::Child(child));
    }

    /// The next `MockCommand` created will call `call` with the command-line
    /// arguments passed to the command.
    pub fn next_command_calls<C>(&mut self, call: C)
    where
        C: Fn(&[OsString]) -> Result<MockChild> + Send + 'static,
    {
        self.children.push(ChildOrCall::Call(Box::new(call)));
    }
}

#[cfg(test)]
impl CommandCreator for MockCommandCreator {
    type Cmd = MockCommand;

    fn new(_client: &Client) -> Self {
        Self {
            children: Vec::new(),
        }
    }

    fn new_command<S: AsRef<OsStr>>(&mut self, _program: S) -> MockCommand {
        assert!(
            !self.children.is_empty(),
            "Too many calls to MockCommandCreator::new_command, or not enough to MockCommandCreator::new_command_spawns!"
        );
        //TODO: assert value of program
        MockCommand {
            child: Some(self.children.remove(0)),
            args: vec![],
        }
    }
}

/// To simplify life for using a `CommandCreator` across multiple threads.
impl<T: CommandCreator + 'static + Send> CommandCreatorSync for Arc<Mutex<T>> {
    type Cmd = T::Cmd;

    fn new(client: &Client) -> Self {
        Self::new(Mutex::new(T::new(client)))
    }

    fn new_command_sync<S: AsRef<OsStr>>(&mut self, program: S) -> T::Cmd {
        match self.lock() {
            Ok(mut creator) => creator.new_command(program),
            Err(poisoned) => poisoned.into_inner().new_command(program),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::jobserver::Client;
    use crate::test::utils::*;
    use std::ffi::OsStr;
    use std::io;
    use std::process::{ExitStatus, Output};
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[tokio::test]
    async fn command_diagnostics_exclude_raw_arguments_and_environment() -> Result<()> {
        let mut command =
            AsyncCommand::new("/nonexistent-sccache-test-compiler", Client::new_num(1));
        command
            .arg("argument-sentinel")
            .env("variable-sentinel", "value-sentinel");
        let diagnostic = format!("{command:?}");
        assert!(!diagnostic.contains("sentinel"));
        let error = command
            .spawn()
            .await
            .err()
            .context("missing spawn failure")?;
        assert!(!format!("{error:#}").contains("sentinel"));
        Ok(())
    }

    fn spawn_command<T: CommandCreator, S: AsRef<OsStr>>(
        creator: &mut T,
        program: S,
    ) -> Result<<<T as CommandCreator>::Cmd as RunCommand>::C> {
        creator.new_command(program).spawn().wait()
    }

    fn spawn_wait_command<T: CommandCreator, S: AsRef<OsStr>>(
        creator: &mut T,
        program: S,
    ) -> Result<ExitStatus> {
        Ok(spawn_command(creator, program)?.wait().wait()?)
    }

    fn spawn_output_command<T: CommandCreator, S: AsRef<OsStr>>(
        creator: &mut T,
        program: S,
    ) -> Result<Output> {
        Ok(spawn_command(creator, program)?.wait_with_output().wait()?)
    }

    fn spawn_on_thread<T: CommandCreatorSync + Send + 'static>(
        mut t: T,
        really: bool,
    ) -> ExitStatus {
        thread::spawn(move || {
            if really {
                t.new_command_sync("foo")
                    .spawn()
                    .wait()
                    .unwrap()
                    .wait()
                    .wait()
                    .unwrap()
            } else {
                exit_status(1)
            }
        })
        .join()
        .unwrap()
    }

    #[test]
    fn test_mock_command_wait() {
        let client = Client::new_num(1);
        let mut creator = MockCommandCreator::new(&client);
        creator.next_command_spawns(Ok(MockChild::new(exit_status(0), "hello", "error")));
        assert_eq!(
            0,
            spawn_wait_command(&mut creator, "foo")
                .unwrap()
                .code()
                .unwrap()
        );
    }

    #[test]
    #[should_panic(expected = "Too many calls to MockCommandCreator::new_command")]
    fn test_unexpected_new_command() {
        // If next_command_spawns hasn't been called enough times,
        // new_command should panic.
        let client = Client::new_num(1);
        let mut creator = MockCommandCreator::new(&client);
        creator.new_command("foo").spawn().wait().unwrap();
    }

    #[test]
    fn mock_command_returns_configured_output_and_calls_observer() {
        let client = Client::new_num(1);
        let mut creator = MockCommandCreator::new(&client);
        creator.next_command_spawns(Ok(MockChild::new(exit_status(0), "hello", "error")));
        creator.next_command_calls(|args| {
            assert_eq!(args, [OsString::from("marker")]);
            Ok(MockChild::new(exit_status(1), "different", "failure"))
        });
        let output = spawn_output_command(&mut creator, "foo").unwrap();
        assert_eq!(0, output.status.code().unwrap());
        assert_eq!(b"hello".to_vec(), output.stdout);
        assert_eq!(b"error".to_vec(), output.stderr);
        let output = creator
            .new_command("foo")
            .arg("marker")
            .spawn()
            .wait()
            .unwrap()
            .wait_with_output()
            .wait()
            .unwrap();
        assert_eq!(exit_status(1), output.status);
        assert_eq!(b"different".to_vec(), output.stdout);
        assert_eq!(b"failure".to_vec(), output.stderr);
    }

    #[test]
    fn test_mock_spawn_error() {
        let client = Client::new_num(1);
        let mut creator = MockCommandCreator::new(&client);
        creator.next_command_spawns(Err(anyhow!("error")));
        let e = spawn_command(&mut creator, "foo").err().unwrap();
        assert_eq!("error", e.to_string());
    }

    #[test]
    fn test_mock_wait_error() {
        let client = Client::new_num(1);
        let mut creator = MockCommandCreator::new(&client);
        creator.next_command_spawns(Ok(MockChild::with_error(io::Error::other("error"))));
        let e = spawn_wait_command(&mut creator, "foo").err().unwrap();
        assert_eq!("error", e.to_string());
    }

    #[test]
    fn test_mock_command_sync() {
        let client = Client::new_num(1);
        let creator = Arc::new(Mutex::new(MockCommandCreator::new(&client)));
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), "hello", "error")),
        );
        assert_eq!(exit_status(0), spawn_on_thread(creator, true));
    }

    // Explicitly inject caller values into the command, not the test
    // process environment. The actual child must see neither transport
    // when sharing is off, and only the local transport when sharing is on.
    #[cfg(unix)]
    fn child_jobserver_environment(share: bool) -> Result<String> {
        let client = Client::new_num(1);
        let mut creator = <ProcessCommandCreator as CommandCreator>::new(&client);
        let runtime = tokio::runtime::Runtime::new()?;
        let mut cmd = creator.new_command("/bin/sh");
        cmd.env_clear();
        for name in sccache_build::JOBSERVER_ENV {
            cmd.env(name, "--jobserver-auth=fifo:/caller/stale");
        }
        cmd.args(&[
            "-c",
            r#"printf '%s|%s|%s|%s' "$CARGO_MAKEFLAGS" "$MAKEFLAGS" "$MFLAGS" "$GNUMAKEFLAGS""#,
        ]);
        if share {
            cmd.share_jobserver();
        }
        let output = runtime.block_on(crate::util::run_input_output(cmd, None))?;
        Ok(String::from_utf8(output.stdout)?)
    }

    #[test]
    #[cfg(unix)]
    fn jobserver_is_withheld_by_default() -> Result<()> {
        assert_eq!(child_jobserver_environment(false)?, "|||");
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn share_jobserver_hands_it_over() -> Result<()> {
        let environment = child_jobserver_environment(true)?;
        let mut values = environment.split('|');
        let flags = values.next().context("missing Cargo jobserver")?;
        assert!(flags.contains("--jobserver-auth="));
        assert_eq!(values.next(), Some(""));
        assert_eq!(values.next(), Some(""));
        assert_eq!(values.next(), Some(""));
        assert!(!environment.contains("/caller/stale"));
        Ok(())
    }
}
