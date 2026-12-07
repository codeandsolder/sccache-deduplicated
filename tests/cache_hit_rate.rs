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
#[test]
#[serial]
fn test_cache_hit_rate() -> Result<()> {
    let mut fleet = harness::WarmDistFixture::new(&[])?;
    let test_info = SccacheTest::new(&mut fleet)?;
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
    verify_text_stats(&test_info, "0\\.00")?;

    cargo_clean(&test_info)?;
    let warm = run("run", "--color=always")
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8())?
        .try_success()?;

    // Capture the compiler's typed reports on failure, not just aggregate
    // counters. Cargo's verbose output includes the real rustc invocations.
    let stats = test_info.show_text_stats(false)?;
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
    verify_text_stats(&test_info, "50\\.00")
}

fn verify_text_stats(test_info: &SccacheTest<'_>, percentage: &str) -> Result<()> {
    for (advanced, language) in [(false, "Rust"), (true, "rust")] {
        test_info
            .show_text_stats(advanced)?
            .try_stdout(
                predicates::str::is_match(format!(r"Cache hits rate\s+{percentage}\s%"))?
                    .from_utf8(),
            )?
            .try_stdout(
                predicates::str::is_match(format!(
                    r"Cache hits rate \({language}\)\s+{percentage}\s%"
                ))?
                .from_utf8(),
            )?
            .try_success()?;
    }
    Ok(())
}
