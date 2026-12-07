use crate::harness;
use anyhow::{Context, Result};
use assert_cmd::assert::OutputAssertExt;
use chrono::Local;
use fs_err as fs;
use log::trace;
use std::convert::Infallible;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

pub static CRATE_DIR: LazyLock<PathBuf> = LazyLock::new(|| PathBuf::from("tests/test-crate"));
pub static CARGO: LazyLock<OsString> = LazyLock::new(|| std::env::var_os("CARGO").unwrap());

/// Use the test-owned server endpoint, not an inherited CI compiler-cache daemon.
///
/// The canonical CI compiler cache can use a separate TCP port or Unix socket.
/// System tests deliberately start and stop their own daemon and must never
/// accidentally stop that externally managed compiler cache.
#[must_use = "the returned command must be executed to invoke the test client"]
pub fn test_sccache_command() -> Command {
    harness::sccache_command()
}

/// Test Cargo invocations compile through the test-built sccache binary,
/// not an inherited CI compiler-cache endpoint.
#[must_use = "the returned command must be executed to invoke Cargo"]
pub fn test_cargo_command() -> Command {
    harness::fixture_cargo_command(Command::new(CARGO.as_os_str()))
}

/// Ensures the logger is only initialized once. Panics if initialization fails.
static LOGGER: LazyLock<Result<(), Infallible>> = LazyLock::new(|| {
    env_logger::Builder::new()
        .format(|f, record| {
            writeln!(
                f,
                "{} [{}] - {}",
                Local::now().format("%Y-%m-%dT%H:%M:%S%.3f"),
                record.level(),
                record.args()
            )
        })
        .parse_env("RUST_LOG")
        .init();
    Ok(())
});

/// A Cargo stage using a fresh client on a retained distributed fleet.
pub struct SccacheTest<'a> {
    case: harness::WarmDistCase<'a>,
    pub env: Vec<(&'static str, OsString)>,
}

impl<'a> SccacheTest<'a> {
    /// Construct and start the isolated client session.
    /// # Errors
    /// Returns an error if fixture directories cannot be created.
    /// # Panics
    /// Panics if logger initialization or daemon startup fails.
    pub fn new(fleet: &'a mut harness::WarmDistFixture) -> Result<Self> {
        assert!(LOGGER.is_ok());
        let case = fleet.case()?;
        let cargo_dir = case.root.path().join("cargo");
        fs::create_dir(&cargo_dir)?;
        let env = vec![
            ("CARGO_TARGET_DIR", cargo_dir.into_os_string()),
            ("RUSTC_WRAPPER", harness::sccache_path().into_os_string()),
            ("CARGO_INCREMENTAL", OsString::from("0")),
            ("TEST_ENV_VAR", OsString::from("1")),
        ];
        Ok(Self { case, env })
    }

    /// The private output root for this stage.
    #[must_use = "the path identifies the stage output root"]
    pub fn path(&self) -> &Path {
        self.case.root.path()
    }

    /// Read statistics from this fixture while it is alive.
    ///
    /// # Errors
    /// Returns an error if the statistics command fails.
    pub fn show_stats(&self) -> Result<assert_cmd::assert::Assert> {
        trace!("sccache --show-stats");

        self.stats_command()
            .args(["--show-stats", "--stats-format=json"])
            .assert()
            .try_success()
            .map_err(Into::into)
    }

    /// Read textual statistics from this fixture.
    ///
    /// # Errors
    /// Returns an error if the statistics command fails.
    pub fn show_text_stats(&self, advanced: bool) -> Result<assert_cmd::assert::Assert> {
        let cmd = if advanced {
            "--show-adv-stats"
        } else {
            "--show-stats"
        };

        trace!("sccache {cmd}");

        self.stats_command()
            .args([cmd, "--stats-format=text"])
            .assert()
            .try_success()
            .map_err(Into::into)
    }

    fn stats_command(&self) -> Command {
        let mut command = test_sccache_command();
        command.current_dir(self.path());
        command
    }
}

/// Stop the fixture daemon.
///
/// # Errors
/// Returns an error if the shutdown command cannot be executed.
pub fn stop_sccache() -> Result<()> {
    trace!("sccache --stop-server");

    test_sccache_command()
        .arg("--stop-server")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("Failed to stop sccache server")?;
    Ok(())
}

/// Clean the isolated fixture Cargo target.
///
/// # Errors
/// Returns an error if Cargo exits unsuccessfully.
pub fn cargo_clean(test_info: &SccacheTest) -> Result<()> {
    test_cargo_command()
        .args(["clean"])
        .envs(test_info.env.iter().cloned())
        .current_dir(CRATE_DIR.as_os_str())
        .assert()
        .try_success()?;
    Ok(())
}
