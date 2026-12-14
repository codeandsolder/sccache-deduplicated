//! Native tool information queries share one exact invocation, observation,
//! cancellation and output-bound policy. Callers select whether a successful
//! observation may be retained; opaque extensions must execute each time.
#[cfg(target_os = "linux")]
use std::process::Command;
use std::{ffi::OsString, path::Path, process::Output, sync::Arc};

use crate::{
    errors::Result,
    mock_command::{CommandCreatorSync, RunCommand},
    util::{capture_input_output, successful_output},
};

/// Whether the query's result may be reused from a verified witness.
/// Opaque invocations always execute. Hardware capabilities are stable within
/// the host-local memo lifetime.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Reuse {
    Verified,
    /// Synthetic C driver facts, with native target state kept on the client.
    DriverInformation,
    /// A synthetic query of an already identified compiler on this host.
    Immutable(crate::build_runtime::ContentId),
    /// A synthetic information query of an installed immutable tool.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    InstalledInformation,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    VerifiedTokenlessSyntax,
    CaptureOnly,
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
impl Reuse {
    const fn interval(self) -> Option<crate::server::activity::IntervalKind> {
        match self {
            Self::VerifiedTokenlessSyntax => {
                Some(crate::server::activity::IntervalKind::CTokenlessPreprocessor)
            }
            _ => None,
        }
    }
}

// The argument owner travels with the actual invocation, not the async
// waiter. A cancelled waiter must not unlink a response file before a
// blocking compiler query has stopped.
pub(super) struct QueryArguments {
    pub args: Vec<OsString>,
    pub scratch: Vec<Arc<tempfile::TempDir>>,
}

impl From<Vec<OsString>> for QueryArguments {
    fn from(args: Vec<OsString>) -> Self {
        Self {
            args,
            scratch: Vec::new(),
        }
    }
}

impl QueryArguments {
    pub(super) fn retain(&mut self, scratch: Arc<tempfile::TempDir>) {
        self.scratch.push(scratch);
    }
}

pub(super) struct CompilerQuery<'a> {
    pub executable: &'a Path,
    pub cwd: &'a Path,
    pub environment: &'a [(OsString, OsString)],
    pub pool: &'a tokio::runtime::Handle,
}

impl CompilerQuery<'_> {
    /// Native admission governs capture even if no memo is installed.
    /// Both native and ordinary/mock capture preserve the actual exit status.
    pub(super) async fn run<T: CommandCreatorSync>(
        &self,
        creator: &T,
        arguments: impl Into<QueryArguments> + Send,
        stdin: Option<Vec<u8>>,
        reuse: Reuse,
    ) -> Result<Output> {
        let QueryArguments { args, scratch } = arguments.into();
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if super::preparation::is_active() {
            let executable = self.executable.to_owned();
            let cwd = self.cwd.to_owned();
            let environment = self.environment.to_vec();
            return super::preparation::blocking(self.pool, move || {
                let result = run_sync(&executable, &cwd, environment, args, stdin, reuse);
                drop(scratch);
                result
            })
            .await?;
        }
        let _ = (self.pool, reuse);
        let mut command = creator.clone().new_command_sync(self.executable);
        command
            .args(&args)
            .current_dir(self.cwd)
            .env_clear()
            .envs(self.environment.iter().cloned());
        let result = capture_input_output(command, stdin).await;
        drop(scratch);
        result
    }

    pub(super) async fn run_checked<T: CommandCreatorSync>(
        &self,
        creator: &T,
        arguments: impl Into<QueryArguments> + Send,
        stdin: Option<Vec<u8>>,
        reuse: Reuse,
    ) -> Result<Output> {
        successful_output(self.run(creator, arguments, stdin, reuse).await?)
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn run_sync(
    executable: &Path,
    cwd: &Path,
    environment: impl IntoIterator<Item = (OsString, OsString)>,
    arguments: Vec<OsString>,
    stdin: Option<Vec<u8>>,
    reuse: Reuse,
) -> Result<Output> {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        if let Some(memo) = super::preparation::probe_memo() {
            let mut environment: std::collections::BTreeMap<OsString, OsString> =
                environment.into_iter().collect();
            let reuse = match reuse {
                Reuse::InstalledInformation => {
                    installed_information_reuse(&memo, executable, &mut environment)?
                }
                Reuse::DriverInformation => {
                    if let Some(client) = super::preparation::native_client()
                        && let Some(output) = client.installed_driver_fact(
                            executable,
                            cwd,
                            &arguments,
                            &environment,
                            stdin.as_deref(),
                        )?
                    {
                        return Ok(output);
                    }
                    let identity = super::native::driver_fact_environment(
                        &memo,
                        executable,
                        &arguments,
                        &mut environment,
                    )?;
                    identity.map_or(Reuse::Verified, Reuse::Immutable)
                }
                _ => reuse,
            };
            let closed_loader = !environment.iter().any(|(name, value)| {
                !value.is_empty()
                    && (name.as_encoded_bytes().starts_with(b"LD_") || name == "GLIBC_TUNABLES")
            });
            let invocation = super::probe_memo::Invocation::from_environment(
                executable,
                cwd,
                environment,
                arguments,
                stdin.map(super::probe_memo::ProbeInput::Stdin),
            )
            .capture_only(reuse == Reuse::CaptureOnly)
            .interval(reuse.interval());
            return match reuse {
                Reuse::Immutable(identity) => {
                    // A legacy or loader-overridden query keeps the original
                    // filesystem scope. Admitted release/base pairs share
                    // their synthetic facts across build containers.
                    if closed_loader
                        && let Some(managed) = memo.managed_fact_identity(executable)?
                    {
                        let key = crate::build_runtime::ContentId(
                            sccache_binary_codec::encoding()
                                .digest(b"managed-synthetic-query-v1", &(identity, managed))?,
                        );
                        memo.host_facts().run_immutable(&invocation, key)
                    } else {
                        memo.run_immutable(&invocation, identity)
                    }
                }
                _ => memo.run_sync(&invocation),
            };
        }
    }
    let mut command = crate::compiler::process_command(executable);
    command
        .current_dir(cwd)
        .env_clear()
        .envs(environment)
        .args(arguments);
    let _interval = reuse
        .interval()
        .map(crate::server::activity::TraceInterval::new);
    capture_bounded(command, cwd, stdin.as_deref())
}

/// The environment generation already identifies the executable and its
/// standard loader dependencies. Explicit loader overrides can select
/// mutable libraries, so use the ordinary memo for those invocations.
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn installed_information_reuse(
    memo: &super::probe_memo::ProbeMemo,
    executable: &Path,
    environment: &mut std::collections::BTreeMap<OsString, OsString>,
) -> Result<Reuse> {
    let custom_loader = environment.iter().any(|(name, value)| {
        !value.is_empty()
            && (name.as_encoded_bytes().starts_with(b"LD_") || name == "GLIBC_TUNABLES")
    });
    if !custom_loader
        && let Some(selected) = memo.managed_environment()?
        && selected.file(executable)?.is_some()
    {
        // These callers pass only synthetic, input-independent operands.
        // Keep BFD's effective default emulation and target, not caller
        // working-directory or orchestration state.
        let mut effective = super::dynamic_dependencies::loader_probe_environment(environment);
        for name in ["GNUTARGET", "LDEMULATION"] {
            if let Some(value) = environment.get(std::ffi::OsStr::new(name)) {
                effective.insert(name.into(), value.clone());
            }
        }
        *environment = effective;
        return Ok(Reuse::Immutable(crate::build_runtime::ContentId(
            selected.id().0,
        )));
    }
    Ok(Reuse::Verified)
}

/// Bounded capture for an explicitly constructed command which needs no
/// reusable filesystem witness. Keep the traced ABI's descendant ownership,
/// and use direct capture on other Linux ABIs.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn capture_bounded(
    command: Command,
    cwd: &Path,
    stdin: Option<&[u8]>,
) -> Result<Output> {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        // The caller's cwd need not be writable. Synthetic stdin belongs
        // to private scratch storage, not to the source tree.
        let private = if stdin.is_some() {
            Some(tempfile::tempdir()?)
        } else {
            None
        };
        capture(
            command,
            private.as_ref().map_or(cwd, tempfile::TempDir::path),
            stdin,
        )
    }
    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = cwd;
        super::preparation::with_discovery_control(|control| {
            crate::build_runtime::capture_command(command, stdin, control)
        })
    }
}

/// Capture a query with an explicitly constructed command (including argv0).
/// The tracer owns the lifetime of every descendant.
#[cfg(target_os = "linux")]
pub(super) fn capture(command: Command, private: &Path, stdin: Option<&[u8]>) -> Result<Output> {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let (output, _) = super::probe::run(
            command,
            private,
            &std::collections::BTreeSet::new(),
            stdin,
            crate::build_runtime::DiscoveryMode::CaptureOnly,
        )?;
        Ok(output)
    }
    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = (command, private, stdin);
        anyhow::bail!("unsupported native query host ABI")
    }
}

#[cfg(test)]
mod ordinary_tests {
    use super::*;
    use crate::errors::ProcessError;
    use crate::mock_command::{MockChild, exit_status};
    use crate::test::utils::{
        new_creator, next_command, next_command_calls, single_threaded_runtime,
    };

    #[test]
    fn ordinary_query_retains_argument_files_and_reports_process_errors() -> Result<()> {
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("args");
        std::fs::write(&path, "argument contents")?;
        let expected = path.clone();
        let mut arguments = QueryArguments::from(vec![path.into_os_string()]);
        arguments.retain(Arc::new(directory));
        let query = CompilerQuery {
            executable: Path::new("compiler"),
            cwd: Path::new("."),
            environment: &[],
            pool: runtime.handle(),
        };
        let observed = expected.clone();
        next_command_calls(&creator, move |args| {
            assert_eq!(args, [observed.as_os_str()]);
            assert_eq!(std::fs::read_to_string(&observed)?, "argument contents");
            Ok(MockChild::new(exit_status(0), "output", ""))
        });
        let output =
            runtime.block_on(query.run_checked(&creator, arguments, None, Reuse::CaptureOnly))?;
        assert_eq!(output.stdout, b"output");
        assert!(!expected.exists());
        next_command(
            &creator,
            Ok(MockChild::new(
                crate::util::exit_status_from_code(7),
                "stdout",
                "stderr",
            )),
        );
        let raw = runtime.block_on(query.run(&creator, Vec::new(), None, Reuse::Verified))?;
        assert_eq!(raw.status.code(), Some(7));
        assert_eq!(raw.stdout, b"stdout");
        assert_eq!(raw.stderr, b"stderr");
        next_command(
            &creator,
            Ok(MockChild::new(
                crate::util::exit_status_from_code(7),
                "stdout",
                "stderr",
            )),
        );
        let error = runtime
            .block_on(query.run_checked(&creator, Vec::new(), None, Reuse::Verified))
            .err()
            .ok_or_else(|| anyhow::anyhow!("query accepted failing status"))?;
        let ProcessError(output) = error.downcast::<ProcessError>()?;
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"stdout");
        assert_eq!(output.stderr, b"stderr");
        Ok(())
    }
}

#[cfg(all(
    test,
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use super::*;
    use crate::errors::ProcessError;
    use crate::{build_runtime::ContentId, protocol::NativeNamespacePolicy};

    #[tokio::test]
    #[ignore = "requires Linux ptrace and seccomp support"]
    async fn admitted_queries_enforce_input_status_and_output_budget_with_or_without_memo()
    -> Result<()> {
        use crate::test::utils::new_creator;
        let root = tempfile::tempdir()?;
        let pool = tokio::runtime::Handle::current();
        let policy = NativeNamespacePolicy {
            platform: ContentId::of(b"query-test"),
            build_timeout_secs: 5,
            renewal_interval_secs: 1,
            max_metadata_bytes: 4096,
            max_result_bytes: 16,
        };
        let creator = new_creator();
        let query = CompilerQuery {
            executable: Path::new("/bin/sh"),
            cwd: root.path(),
            environment: &[],
            pool: &pool,
        };
        for memo in [false, true] {
            let admission = super::super::preparation::Admission::new(None, &policy);
            let admission = if memo {
                admission.with_probes(Arc::new(super::super::probe_memo::ProbeMemo::default()))
            } else {
                admission
            };
            for reuse in [Reuse::Verified, Reuse::CaptureOnly] {
                admission
                    .scope(async {
                        // There is deliberately no mock response: falling back to
                        // the ordinary command path cannot pass this regression.
                        let arguments =
                            vec!["-c".into(), "/bin/cat; printf err >&2; exit 7".into()];
                        let output = query
                            .run(&creator, arguments.clone(), Some(b"input".to_vec()), reuse)
                            .await?;
                        assert_eq!(output.status.code(), Some(7));
                        assert_eq!(output.stdout, b"input");
                        assert_eq!(output.stderr, b"err");
                        let error = query
                            .run_checked(&creator, arguments, Some(b"input".to_vec()), reuse)
                            .await
                            .err()
                            .ok_or_else(|| anyhow::anyhow!("nonzero status was accepted"))?;
                        assert!(error.downcast_ref::<ProcessError>().is_some());
                        let error = query
                            .run_checked(
                                &creator,
                                vec!["-c".into(), "/bin/cat; printf err >&2".into()],
                                Some(vec![b'x'; 14]),
                                reuse,
                            )
                            .await
                            .err()
                            .ok_or_else(|| anyhow::anyhow!("query exceeded output budget"))?;
                        assert!(format!("{error:#}").contains("output"), "{error:#}");
                        Ok::<_, anyhow::Error>(())
                    })
                    .await?;
            }
        }
        Ok(())
    }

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
                            None,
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
                            None,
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
