//! Run Nextest once, preserving its actual exit status and streaming its
//! structured terminal events into the native shadow observer.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use crate::build_runtime::{
    ContentId,
    test_runtime::{
        TestInventory,
        nextest::{NextestInventory, NextestObservation, NextestObserver},
    },
};

#[derive(Serialize)]
pub struct NextestRun {
    pub listing: ContentId,
    pub status: Option<i32>,
    pub signal: Option<i32>,
    pub observation: Option<NextestObservation>,
    pub observation_error: Option<String>,
}

impl NextestRun {
    #[must_use = "preserve the authoritative Nextest process status"]
    pub fn exit_code(&self) -> i32 {
        self.status
            .unwrap_or_else(|| 128 + self.signal.unwrap_or(1))
    }
}

/// Run the provided Nextest command with its existing environment and profile.
///
/// The command must use the same build and selection inputs as the
/// supplied listing. Nextest remains responsible for scheduling, wrappers,
/// retries, timeouts, process groups and final status.
///
/// # Errors
/// Invalid bounds or process-launch/wait failures prevent execution. An
/// observation failure is retained in the report without changing status.
pub fn observe_nextest(
    listing: &[u8],
    inventory: Option<&TestInventory>,
    command: &mut Command,
    output: &mut impl Write,
    max_event_bytes: usize,
) -> Result<NextestRun> {
    ensure!(
        max_event_bytes > 0 && max_event_bytes < usize::MAX,
        "invalid Nextest event bound"
    );
    let parsed = NextestInventory::parse(listing);
    let observer = parsed
        .as_ref()
        .map_err(|error| anyhow::anyhow!("{error:#}"))
        .and_then(|listing| {
            inventory.map_or_else(
                || NextestObserver::new(listing),
                |inventory| NextestObserver::bound(listing, inventory),
            )
        });
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("launch authoritative Nextest run")?;
    let stdout = child
        .stdout
        .take()
        .context("missing Nextest event stream")?;
    let observer = consume(BufReader::new(stdout), output, observer, max_event_bytes);
    let status = child.wait().context("wait for Nextest")?;
    let outcome = observer.and_then(|observer| observer.finish(status.success()));
    let (observation, observation_error) = match outcome {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(format!("{error:#}"))),
    };
    Ok(report(listing, status, observation, observation_error))
}

fn consume<'a>(
    mut reader: impl BufRead,
    output: &mut impl Write,
    mut observer: Result<NextestObserver<'a>>,
    max_event_bytes: usize,
) -> Result<NextestObserver<'a>> {
    let mut line = Vec::new();
    let mut forward = true;
    loop {
        line.clear();
        // Keep the memory bound even when a test emits a huge diagnostic.
        let count = (&mut reader)
            .take(u64::try_from(max_event_bytes)? + 1)
            .read_until(b'\n', &mut line)?;
        if count == 0 {
            break;
        }
        if forward && let Err(error) = output.write_all(&line) {
            observer = Err(error.into());
            forward = false;
        }
        if let Ok(current) = &mut observer {
            let result = if count > max_event_bytes {
                Err(anyhow::anyhow!("Nextest event exceeds metadata budget"))
            } else if line.last() != Some(&b'\n') {
                Err(anyhow::anyhow!("truncated Nextest event"))
            } else {
                current.ingest(&line)
            };
            if let Err(error) = result {
                observer = Err(error);
            }
        }
        // Once observation is invalid, continue draining and forwarding
        // the authoritative process output instead of cancelling its tests.
    }
    observer
}

fn report(
    listing: &[u8],
    status: ExitStatus,
    observation: Option<NextestObservation>,
    observation_error: Option<String>,
) -> NextestRun {
    NextestRun {
        listing: ContentId::of(listing),
        status: status.code(),
        signal: status.signal(),
        observation,
        observation_error,
    }
}

/// Explicit command-line entry point for the observation phase.
pub fn run_if_requested() -> Option<Result<i32>> {
    let mut args = std::env::args_os().skip(1);
    if args.next()? != "--native-nextest-observe" {
        return None;
    }
    Some(run_cli(&args.collect::<Vec<_>>()))
}

/// The observer is a runner, not a second build frontend. Require
/// complete prebuilt inventories before allowing any Nextest execution.
fn prebuilt_command(metadata: &OsStr, binaries: &OsStr, rest: &[OsString]) -> Command {
    let mut command = Command::new("cargo-nextest");
    command
        .args(["nextest", "run", "--cargo-metadata"])
        .arg(metadata)
        .arg("--binaries-metadata")
        .arg(binaries)
        .args([
            "--message-format",
            "libtest-json-plus",
            "--message-format-version",
            "0.1",
        ])
        .env("NEXTEST_EXPERIMENTAL_LIBTEST_JSON", "1")
        .args(rest);
    command
}

fn run_cli(args: &[OsString]) -> Result<i32> {
    let [
        listing,
        destination,
        budget,
        metadata,
        binaries,
        separator,
        rest @ ..,
    ] = args
    else {
        anyhow::bail!(
            "usage: sccache --native-nextest-observe LISTING REPORT MAX_METADATA_BYTES CARGO_METADATA BINARIES_METADATA -- [Nextest run arguments]"
        );
    };
    ensure!(separator == "--", "missing Nextest argument separator");
    ensure!(
        !metadata.is_empty() && !binaries.is_empty(),
        "Nextest observation requires both prebuilt metadata files"
    );
    let budget: usize = budget
        .to_str()
        .context("invalid metadata budget")?
        .parse()?;
    ensure!(budget > 0 && budget < usize::MAX, "invalid metadata budget");
    let destination = PathBuf::from(destination);
    ensure!(
        !destination.exists(),
        "Nextest report already exists; use a fresh path"
    );
    let bytes = sccache_bounded_io::read_file(File::open(listing)?, u64::try_from(budget)?)
        .context("read Nextest listing")?;
    for path in [metadata, binaries] {
        ensure!(
            Path::new(path).is_file(),
            "missing Nextest prebuilt inventory: {}",
            Path::new(path).display()
        );
    }
    let mut command = prebuilt_command(metadata, binaries, rest);
    let report = observe_nextest(&bytes, None, &mut command, &mut io::stdout().lock(), budget)?;
    let code = report.exit_code();
    if let Some(error) = &report.observation_error {
        eprintln!("native Nextest observation unavailable: {error}");
    }
    if let Err(error) = save_report(&destination, &report) {
        eprintln!("native Nextest report not published: {error:#}");
    }
    Ok(code)
}

fn save_report(destination: &Path, report: &NextestRun) -> Result<()> {
    sccache_atomic_file::create_new(
        destination,
        sccache_atomic_file::Durability::Atomic,
        |file| {
            let mut writer = BufWriter::new(file.as_file_mut());
            serde_json::to_writer(&mut writer, report)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
            Ok(())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn listing() -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&json!({
            "rust-build-meta": {"target-directory":"/fixture/target"},
            "test-count":1,
            "rust-suites":{
                "fixture":{
                    "binary-id":"fixture","package-name":"fixture","binary-name":"fixture",
                    "kind":"lib","binary-path":"/fixture/target/test",
                    "package-id":"fixture","cwd":"/fixture","build-platform":"target",
                    "status":"listed","testcases":{"test":{"kind":"test","ignored":false,"filter-match":{"status":"matches"}}}
                }
            }
        }))?)
    }

    #[test]
    fn observer_requires_both_prebuilt_inventories() -> Result<()> {
        let root = tempfile::tempdir()?;
        let listing = root.path().join("listing.json");
        std::fs::write(&listing, b"{}")?;
        let report = root.path().join("report.json");
        let metadata = root.path().join("metadata.json");
        let binaries = root.path().join("binaries.json");
        let args = [
            listing.into_os_string(),
            report.clone().into_os_string(),
            "4096".into(),
            metadata.clone().into_os_string(),
            binaries.into_os_string(),
            "--".into(),
        ];
        assert!(run_cli(&args[..3]).is_err());
        let error = run_cli(&args)
            .err()
            .context("missing inventory was accepted")?;
        assert!(
            error
                .to_string()
                .contains("missing Nextest prebuilt inventory")
        );
        std::fs::write(metadata, b"{}")?;
        let error = run_cli(&args)
            .err()
            .context("missing inventory was accepted")?;
        assert!(
            error
                .to_string()
                .contains("missing Nextest prebuilt inventory")
        );
        assert!(!report.exists());
        Ok(())
    }

    #[test]
    fn process_status_is_authoritative_even_when_observation_fails() -> Result<()> {
        let listing = listing()?;
        let mut output = Vec::new();
        let mut command = Command::new("sh");
        command.args(["-c", "printf '%s\\n' '{\"type\":\"test\",\"event\":\"started\",\"name\":\"fixture::fixture$test\"}' '{\"type\":\"test\",\"event\":\"failed\",\"name\":\"fixture::fixture$test#2\",\"exec_time\":0.1}'; exit 100"]);
        let observed = observe_nextest(&listing, None, &mut command, &mut output, 4096)?;
        assert_eq!(observed.exit_code(), 100);
        assert!(observed.observation_error.is_none());
        let tests = observed
            .observation
            .context("missing terminal observation")?
            .tests;
        assert_eq!(tests.len(), 1);
        assert_eq!(tests[0].attempts, 2);
        assert_eq!(tests[0].id.binary, "fixture");

        let mut command = Command::new("sh");
        command.args(["-c", "printf '%s\\n' 'invalid'; exit 0"]);
        let observed = observe_nextest(&listing, None, &mut command, &mut io::sink(), 4096)?;
        assert_eq!(observed.exit_code(), 0);
        assert!(observed.observation.is_none());
        assert!(observed.observation_error.is_some());
        Ok(())
    }

    #[test]
    fn invalid_or_oversized_stream_is_drained_without_changing_status() -> Result<()> {
        let listing = listing()?;
        let mut output = Vec::new();
        let mut command = Command::new("sh");
        command.args(["-c", "printf '12345678901234567890\\nlast\\n'; exit 42"]);
        let observed = observe_nextest(&listing, None, &mut command, &mut output, 8)?;
        assert_eq!(observed.exit_code(), 42);
        assert!(observed.observation_error.is_some());
        assert_eq!(output, b"12345678901234567890\nlast\n");
        Ok(())
    }
}
