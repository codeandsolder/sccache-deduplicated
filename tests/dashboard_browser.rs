#![cfg(all(target_os = "linux", feature = "scheduler-dashboard"))]

#[path = "fixtures/dashboard_browser.rs"]
pub mod fixture;

#[path = "harness/executable.rs"]
mod executable;

use anyhow::{Context, Result, ensure};
use std::{path::PathBuf, process::Command};

#[test]
#[ignore = "subprocess fixture for the dashboard browser test"]
fn dashboard_fixture_process() -> Result<()> {
    fixture::serve(&std::env::current_dir()?)
}

#[test]
#[ignore = "requires prebuilt dashboard assets and a disposable browser runner"]
fn dashboard_package_and_browser() -> Result<()> {
    let source = std::env::current_dir()?;
    let assets =
        PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").context("missing CI target directory")?)
            .join("scheduler-dashboard/pkg");
    let scheduler = executable::test_binary!("sccache-dist");
    let test_binary = std::env::current_exe()?;
    for (script, extra) in [
        ("test-scheduler-dashboard-package.sh", None),
        (
            "test-scheduler-dashboard-browser.sh",
            Some(test_binary.as_path()),
        ),
    ] {
        let mut command = Command::new("bash");
        command
            .arg(source.join("scripts").join(script))
            .arg(scheduler)
            .arg(&assets);
        if let Some(extra) = extra {
            command.arg(extra);
        }
        ensure!(
            command.current_dir(&source).status()?.success(),
            "{script} failed"
        );
    }
    Ok(())
}
