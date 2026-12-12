//! Native tool information queries share one exact invocation, observation,
//! cancellation and output-bound policy. Callers select whether a successful
//! observation may be retained; opaque extensions must execute each time.
use std::{
    path::Path,
    process::{Command, Output},
};

use crate::errors::Result;
#[cfg(feature = "dist-client")]
use {
    crate::mock_command::{CommandCreatorSync, RunCommand},
    crate::util::run_input_output,
    std::ffi::OsString,
};

#[cfg(feature = "dist-client")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Reuse {
    Verified,
    CaptureOnly,
}

#[cfg(feature = "dist-client")]
pub(super) fn run_sync(
    executable: &Path,
    cwd: &Path,
    environment: impl IntoIterator<Item = (OsString, OsString)>,
    arguments: Vec<OsString>,
    reuse: Reuse,
) -> Result<Output> {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        if reuse == Reuse::Verified
            && let Some(memo) = super::preparation::probe_memo()
        {
            return memo.run_sync(&super::probe_memo::Invocation::from_environment(
                executable,
                cwd,
                environment.into_iter().collect(),
                arguments,
                None,
            ));
        }
    }
    let mut command = crate::compiler::process_command(executable);
    command
        .current_dir(cwd)
        .env_clear()
        .envs(environment)
        .args(arguments);
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        capture(command, cwd)
    }
    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = reuse;
        super::preparation::with_discovery_control(|control| {
            crate::build_runtime::capture_command(command, control)
        })
    }
}

/// Run under the current admission when this is a native request. The
/// ordinary command creator remains the non-native/mock execution backend.
#[cfg(feature = "dist-client")]
pub(super) async fn run<T: CommandCreatorSync>(
    creator: &T,
    executable: &Path,
    cwd: &Path,
    environment: &[(OsString, OsString)],
    arguments: Vec<OsString>,
    pool: &tokio::runtime::Handle,
    reuse: Reuse,
) -> Result<Output> {
    if super::preparation::is_active() {
        let executable = executable.to_owned();
        let cwd = cwd.to_owned();
        let environment = environment.to_vec();
        return super::preparation::blocking(pool, move || {
            run_sync(&executable, &cwd, environment, arguments, reuse)
        })
        .await?;
    }
    let mut command = creator.clone().new_command_sync(executable);
    command
        .args(&arguments)
        .current_dir(cwd)
        .env_clear()
        .envs(environment.to_vec());
    run_input_output(command, None).await
}

/// Capture a query with an explicitly constructed command (including argv0).
/// The tracer owns the lifetime of every descendant.
pub(super) fn capture(command: Command, cwd: &Path) -> Result<Output> {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let (output, _) = super::probe::run(
            command,
            cwd,
            &std::collections::BTreeSet::new(),
            None,
            crate::build_runtime::DiscoveryMode::CaptureOnly,
        )?;
        Ok(output)
    }
    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = (command, cwd);
        anyhow::bail!("unsupported native query host ABI")
    }
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use super::*;
    use crate::{build_runtime::ContentId, protocol::NativeNamespacePolicy};

    #[tokio::test]
    #[ignore = "requires Linux ptrace and seccomp support"]
    async fn queries_without_memo_preserve_status_and_enforce_admitted_output_limit() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let pool = tokio::runtime::Handle::current();
        let policy = NativeNamespacePolicy {
            platform: ContentId::of(b"query-test"),
            build_timeout_secs: 5,
            renewal_interval_secs: 1,
            max_metadata_bytes: 4096,
            max_result_bytes: 16,
        };
        let admission = super::super::preparation::Admission::new(None, &policy);
        let cwd = root.path().to_owned();
        admission
            .scope(super::super::preparation::blocking(
                &pool,
                move || -> Result<()> {
                    for reuse in [Reuse::Verified, Reuse::CaptureOnly] {
                        let output = run_sync(
                            Path::new("/bin/sh"),
                            &cwd,
                            [("VALUE".into(), "argument".into())],
                            [
                                "-c".into(),
                                "printf '%s' \"$VALUE\"; printf error >&2; exit 7".into(),
                            ]
                            .to_vec(),
                            reuse,
                        )?;
                        assert_eq!(output.status.code(), Some(7));
                        assert_eq!(output.stdout, b"argument");
                        assert_eq!(output.stderr, b"error");
                        let error = run_sync(
                            Path::new("/bin/sh"),
                            &cwd,
                            [],
                            ["-c".into(), "printf 12345678901234567".into()].to_vec(),
                            reuse,
                        )
                        .err()
                        .ok_or_else(|| anyhow::anyhow!("query exceeded output budget"))?;
                        assert!(format!("{error:#}").contains("output"), "{error:#}");
                    }
                    Ok(())
                },
            ))
            .await??;
        Ok(())
    }
}
