#![cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
pub mod harness;
pub mod helpers;

use anyhow::Result;
use assert_cmd::assert::OutputAssertExt;
use helpers::{CRATE_DIR, SccacheTest, cargo_clean, test_cargo_command};
use predicates::{boolean::PredicateBooleanExt, str::PredicateStrExt};
use serial_test::serial;

// Keep the cold/warm contract at five successful native actions, not
// merely a nonzero hit count. Two libraries compile once, and the executable
// has three stages. Verbose action reports identify a drifting stage.
fn exercise_cache_hit_rate(advanced: bool) -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    let run = |subcommand: &str, color: &str| {
        let mut command = test_cargo_command();
        command
            .args([subcommand, color, "-vv"])
            .envs(test_info.env.iter().cloned())
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .env("RUST_LOG_STYLE", "never")
            .current_dir(CRATE_DIR.as_os_str());
        command
    };
    let cold = run("build", "--color=never")
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8().not())?
        .try_success()?;
    let language = if advanced { "rust" } else { "Rust" };
    test_info
        .show_text_stats(advanced)?
        .try_stdout(predicates::str::is_match(r"Cache hits rate\s+0\.00\s%")?.from_utf8())?
        .try_stdout(
            predicates::str::is_match(format!(r"Cache hits rate \({language}\)\s+0\.00\s%"))?
                .from_utf8(),
        )?
        .try_success()?;

    cargo_clean(&test_info)?;
    let warm = run("run", "--color=always")
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8())?
        .try_success()?;

    // Capture the compiler's typed reports on failure, not just aggregate
    // counters. Cargo's verbose output includes the real rustc invocations.
    let stats = test_info.show_text_stats(advanced)?;
    let report = || {
        format!(
            "cold:\n{}\nwarm:\n{}\nstats:\n{}",
            String::from_utf8_lossy(&cold.get_output().stderr),
            String::from_utf8_lossy(&warm.get_output().stderr),
            String::from_utf8_lossy(&stats.get_output().stdout),
        )
    };
    let result = test_info.show_stats()?;
    let data: serde_json::Value = serde_json::from_slice(&result.get_output().stdout)?;
    assert_eq!(
        data["stats"]["cache_hits"]["counts"]["Rust"],
        5,
        "{}",
        report()
    );
    assert_eq!(
        data["stats"]["cache_misses"]["counts"]["Rust"],
        5,
        "{}",
        report()
    );
    stats
        .try_stdout(predicates::str::is_match(r"Cache hits rate\s+50\.00\s%")?.from_utf8())?
        .try_stdout(
            predicates::str::is_match(format!(r"Cache hits rate \({language}\)\s+50\.00\s%"))?
                .from_utf8(),
        )?
        .try_success()?;
    Ok(())
}

#[test]
#[serial]
fn test_cache_hit_rate() -> Result<()> {
    exercise_cache_hit_rate(false)
}

#[test]
#[serial]
fn test_adv_cache_hit_rate() -> Result<()> {
    exercise_cache_hit_rate(true)
}
