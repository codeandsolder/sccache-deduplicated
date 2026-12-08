//! One execution and observation contract for Rust compiler queries.
use std::{ffi::OsString, path::Path, process::Output};

use crate::errors::Result;
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::util::run_input_output;

pub(super) struct RustQuery<'a> {
    pub executable: &'a Path,
    pub cwd: &'a Path,
    pub environment: &'a [(OsString, OsString)],
    pub pool: &'a tokio::runtime::Handle,
}

impl RustQuery<'_> {
    pub(super) async fn run<T: CommandCreatorSync>(
        &self,
        mut creator: T,
        arguments: Vec<OsString>,
        stdin: Option<Vec<u8>>,
        host_sensitive: bool,
    ) -> Result<Output> {
        #[cfg(all(
            feature = "dist-client",
            target_os = "linux",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(memo) = super::preparation::probe_memo() {
            use super::probe_memo::{Invocation, ProbeInput};
            let invocation = Invocation::new(
                self.executable,
                self.cwd,
                self.environment,
                arguments,
                stdin.map(ProbeInput::Stdin),
            )
            .host_sensitive(host_sensitive);
            let output = memo.run(invocation, self.pool).await?;
            if !output.status.success() {
                return Err(crate::errors::ProcessError(output).into());
            }
            return Ok(output);
        }
        let _ = (self.pool, host_sensitive);
        let mut command = creator.new_command_sync(self.executable);
        command
            .args(&arguments)
            .env_clear()
            .envs(self.environment.to_vec())
            .current_dir(self.cwd);
        run_input_output(command, stdin).await
    }
}

// Link planning is already admitted on a blocking executor. It uses the
// same witnessed compiler-query memo, without starting another blocking
// task or giving up cancellation and output bounds when the memo is absent.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn run_native_sync(
    executable: &Path,
    cwd: &Path,
    environment: &[(OsString, OsString)],
    arguments: Vec<OsString>,
) -> anyhow::Result<Output> {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if let Some(memo) = super::preparation::probe_memo() {
        return memo.run_sync(&super::probe_memo::Invocation::new(
            executable,
            cwd,
            environment,
            arguments,
            None,
        ));
    }
    let mut command = std::process::Command::new(executable);
    command
        .current_dir(cwd)
        .env_clear()
        .envs(environment.iter().cloned())
        .args(arguments);
    super::preparation::with_discovery_control(|control| {
        crate::build_runtime::capture_command(command, control)
    })
}
