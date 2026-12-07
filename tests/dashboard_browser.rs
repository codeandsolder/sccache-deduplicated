#![cfg(all(target_os = "linux", feature = "scheduler-dashboard"))]

#[path = "fixtures/dashboard_browser.rs"]
pub mod fixture;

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
    let bundle =
        PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").context("missing CI target directory")?)
            .join("scheduler-dashboard");
    let scheduler = bundle.join("sccache");
    let assets = bundle.join("pkg");
    let test_binary = std::env::current_exe()?;
    for (script, args) in [
        (
            "test-scheduler-dashboard-package.sh",
            vec![bundle.as_path()],
        ),
        (
            "test-scheduler-dashboard-browser.sh",
            vec![scheduler.as_path(), assets.as_path(), test_binary.as_path()],
        ),
    ] {
        let start = std::time::Instant::now();
        let status = Command::new("bash")
            .arg(source.join("scripts").join(script))
            .args(args)
            .current_dir(&source)
            .status()?;
        eprintln!("{script}: {:.2?}", start.elapsed());
        ensure!(status.success(), "{script} failed");
    }
    Ok(())
}
