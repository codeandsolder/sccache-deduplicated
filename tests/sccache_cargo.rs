#![cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
//! System tests for compiling Rust code with cargo.
//!
//! Any copyright is dedicated to the Public Domain.
//! <http://creativecommons.org/publicdomain/zero/1.0>/

pub mod harness;
pub mod helpers;

use anyhow::{Context, Result, bail};
use harness::{WarmDistFixture, run_warm_regressions};
use helpers::{CRATE_DIR, cargo_clean, stop_sccache};

use assert_cmd::prelude::*;
use fs_err as fs;
use helpers::SccacheTest;
use predicates::prelude::*;
use serial_test::serial;
use std::path::{Path, PathBuf};

#[macro_use]
extern crate log;

// The initial client invocation uses one @file argument, while the expanded
// dependency scan and real compile exceed CreateProcessW's 32767-unit limit.
fn rust_response_file_long_command(fleet: &mut WarmDistFixture) -> Result<()> {
    let test = SccacheTest::new(fleet)?;
    let root = test.path().join("żółć quoted folder");
    let target = root.join("output directory");
    fs::create_dir_all(&target)?;
    let source = root.join("source file.rs");
    fs::write(
        &source,
        r#"
#[cfg(not(all(message = "quotes and spaces", final_flag)))]
compile_error!("response arguments lost");
pub fn value() -> u32 { 42 }
"#,
    )?;
    let mut args = (0..600)
        .map(|index| format!("--cfg=very_long_flag_{index}_{}", "x".repeat(80)))
        .collect::<Vec<_>>();
    args.extend([
        "--cfg=message=\"quotes and spaces\"".into(),
        "--cfg=final_flag".into(),
        "--crate-name=long_response_probe".into(),
        "--crate-type=rlib".into(),
        "--edition=2024".into(),
        "--emit=link,dep-info".into(),
        "--out-dir".into(),
        target.to_str().context("non-UTF8 output directory")?.into(),
        source.to_str().context("non-UTF8 source path")?.into(),
    ]);
    let response = root.join("compiler arguments.txt");
    let mut at = std::ffi::OsString::from("@");
    at.push(&response);
    let mut contents = args.join("\n");
    contents.push('\n');
    assert!(contents.encode_utf16().count() > 32_767);
    fs::write(&response, contents)?;
    let compile = || -> Result<()> {
        helpers::test_sccache_command()
            .arg("rustc")
            .arg(&at)
            .current_dir(&root)
            .assert()
            .try_success()?;
        Ok(())
    };
    compile()?;
    let output = target.join("liblong_response_probe.rlib");
    let deps = target.join("long_response_probe.d");
    let artifact = fs::read(&output)?;
    let dependency_file = fs::read(&deps)?;
    assert_ne!(artifact, [] as [u8; 0]);
    fs::remove_file(&output)?;
    fs::remove_file(&deps)?;
    compile()?;
    assert_eq!(fs::read(&output)?, artifact);
    assert_eq!(fs::read(&deps)?, dependency_file);
    test.show_stats()?
        .try_stdout(predicates::str::contains(
            r#""cache_hits":{"counts":{"Rust":1},"adv_counts":{"rust":1}}"#,
        ))?
        .try_success()?;
    Ok(())
}

#[test]
#[serial]
#[cfg(unix)]
fn test_run_log_no_perm() -> Result<()> {
    trace!("sccache with log");
    stop_sccache()?;
    let mut cmd = helpers::test_sccache_command();
    cmd.arg("gcc")
        .env("SCCACHE_ERROR_LOG", "/no-perm.log") // Should not work
        .env("SCCACHE_LOG", "debug");

    cmd.assert().failure().stderr(predicate::str::contains(
        "Cannot open/write log file '/no-perm.log'",
    ));
    Ok(())
}

#[test]
#[serial]
fn test_run_log() -> Result<()> {
    trace!("sccache with log");
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_test_rust_cargo")
        .tempdir()
        .context("Failed to create tempdir")?;
    let mut system = harness::DistSystem::new_cold(&harness::sccache_path(), tempdir.path());
    system.add_scheduler();
    let mut cfg = harness::sccache_client_cfg();
    system.configure_client(&mut cfg);
    let config = tempdir.path().join("sccache-cfg.json");
    harness::write_json_cfg(tempdir.path(), "sccache-cfg.json", &cfg);
    harness::start_local_daemon(&config, &tempdir.path().join("cached-config"));
    helpers::test_sccache_command()
        .arg("--show-stats")
        .assert()
        .try_success()?;
    assert!(harness::stop_local_daemon());
    let log = fs::read_to_string(config.with_extension("log"))?;
    assert!(log.contains("Node submission listening on"), "{log}");
    Ok(())
}

fn profile_fixture(fleet: &mut WarmDistFixture) -> Result<SccacheTest<'_>> {
    let mut test = SccacheTest::new(fleet)?;
    // Keep every generated profile inside the fixture, including profiles
    // produced by compiler-side execution. The runtime below writes its own
    // explicit destination rather than depending on the working directory.
    let profile = test.path().join("compiler-%p-%m.profraw");
    test.env.extend([
        ("RUSTFLAGS", "-Cprofile-generate=.".into()),
        ("LLVM_PROFILE_FILE", profile.into_os_string()),
    ]);
    Ok(test)
}

fn rust_cargo_check_profile_generate(fleet: &mut WarmDistFixture) -> Result<()> {
    test_rust_cargo_cmd("check", &profile_fixture(fleet)?)
}

fn rust_cargo_build_profile_generate(fleet: &mut WarmDistFixture) -> Result<()> {
    let test = profile_fixture(fleet)?;
    test_rust_cargo_cmd("build", &test)?;
    // The second build is entirely cached. Verify that the replayed binary
    // still contains working instrumentation, not merely the expected stage
    // counts. A fresh explicit runtime path avoids mistaking compiler-side
    // profiles for instrumentation in the delivered executable.
    let raw = test.path().join("runtime.profraw");
    assert!(!raw.exists());
    std::process::Command::new(test.path().join("cargo/debug/mybin"))
        .current_dir(test.path())
        .env("LLVM_PROFILE_FILE", &raw)
        .assert()
        .try_success()?;
    assert!(raw.metadata()?.len() > 0);
    Ok(())
}

fn cargo_stats(test: &SccacheTest<'_>) -> Result<sccache::server::ServerStats> {
    let result = test.show_stats()?;
    let info: sccache::server::ServerInfo = serde_json::from_slice(&result.get_output().stdout)?;
    Ok(info.stats)
}

/// Native statistics count execution stages, not rustc invocations. Check
/// both misses and hits so accidental stage loss cannot satisfy the oracle.
fn assert_rust_stages(hits: u64, misses: u64) {
    harness::get_stats(move |info| {
        let stats = info.stats;
        assert_eq!(stats.cache_hits.all(), hits);
        assert_eq!(stats.cache_misses.all(), misses);
        assert_eq!(
            u64::try_from(stats.dist_compiles.values().sum::<usize>()).unwrap(),
            misses
        );
        assert_eq!(stats.dist_errors, 0);
    });
}

/// Test that building a simple Rust crate with cargo using sccache results in a cache hit
/// when built a second time.
fn test_rust_cargo_cmd(cmd: &str, test_info: &SccacheTest) -> Result<()> {
    // SccacheTest owns a new, empty target directory.
    // Now build the crate with cargo.
    harness::cargo_command()
        .args([cmd, "--color=never"])
        .envs(test_info.env.iter().cloned())
        .current_dir(CRATE_DIR.as_os_str())
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8().not())?
        .try_success()?;
    let first = cargo_stats(test_info)?;
    assert!(
        first.cache_misses.all() > 0,
        "first {cmd} must perform work: {first:?}"
    );
    assert!(first.dist_compiles.values().sum::<usize>() > 0);
    assert_eq!(first.dist_errors, 0);
    // Clean it so we can build it again.
    cargo_clean(test_info)?;
    harness::cargo_command()
        .args([cmd, "--color=always"])
        .envs(test_info.env.iter().cloned())
        .current_dir(CRATE_DIR.as_os_str())
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8())?
        .try_success()?;

    let replay = cargo_stats(test_info)?;
    assert!(replay.cache_hits.all() > first.cache_hits.all());
    assert_eq!(replay.cache_misses.all(), first.cache_misses.all());
    assert_eq!(replay.dist_compiles, first.dist_compiles);
    assert_eq!(replay.dist_errors, 0);

    Ok(())
}

/// One cold build, one replay, and one environment mutation exercise the
/// Cargo build, CLI color, stage accounting, artifact replay and invalidation
/// contracts together. The target directory is fresh; the worker must be cold.
fn rust_cargo_build_cache_contract(fleet: &mut WarmDistFixture) -> Result<()> {
    let test = SccacheTest::new(fleet)?;
    let run = |subcommand: &str, color: &str, value: &str| {
        let mut command = harness::cargo_command();
        command
            .args([subcommand, color, "-vv"])
            .envs(test.env.iter().cloned())
            .env("TEST_ENV_VAR", value)
            .env("SCCACHE_LOG", "sccache::native_action=info")
            .env("RUST_LOG_STYLE", "never")
            .current_dir(CRATE_DIR.as_os_str());
        command
    };
    let cold = run("build", "--color=never", "1")
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8().not())?
        .try_success()?;
    std::process::Command::new(test.path().join("cargo/debug/mybin"))
        .current_dir(test.path())
        .assert()
        .try_stdout(predicates::str::contains("Env var: 1"))?
        .try_success()?;
    let first = cargo_stats(&test)?;
    assert_eq!(first.cache_hits.all(), 0, "{first:?}");
    assert_eq!(first.cache_misses.get("Rust"), Some(&4), "{first:?}");
    assert_eq!(first.dist_compiles.values().sum::<usize>(), 4);
    assert_eq!(first.dist_errors, 0);
    verify_text_stats(&test, "0\\.00")?;

    cargo_clean(&test)?;
    let warm = run("run", "--color=always", "1")
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8())?
        .try_stdout(predicates::str::contains("Env var: 1"))?
        .try_success()?;
    let replay = cargo_stats(&test)?;
    let report = || {
        format!(
            "cold:\n{}\nwarm:\n{}\nstats: {replay:?}",
            String::from_utf8_lossy(&cold.get_output().stderr),
            String::from_utf8_lossy(&warm.get_output().stderr),
        )
    };
    assert_eq!(replay.cache_hits.get("Rust"), Some(&4), "{}", report());
    assert_eq!(replay.cache_misses.get("Rust"), Some(&4), "{}", report());
    assert_eq!(replay.dist_compiles, first.dist_compiles, "{}", report());
    assert_eq!(replay.dist_errors, 0);
    verify_text_stats(&test, "50\\.00")?;

    // Change only the caller's environment: unchanged dependencies replay,
    // but the affected executable must run with the new compile-time value.
    cargo_clean(&test)?;
    run("run", "--color=always", "OTHER_VALUE")
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8())?
        .try_stdout(predicates::str::contains("Env var: OTHER_VALUE"))?
        .try_success()?;
    let changed = cargo_stats(&test)?;
    assert!(changed.cache_hits.all() > replay.cache_hits.all());
    assert!(changed.cache_misses.all() > replay.cache_misses.all());
    assert!(
        changed.dist_compiles.values().sum::<usize>()
            > replay.dist_compiles.values().sum::<usize>()
    );
    assert_eq!(changed.dist_errors, 0);
    Ok(())
}

fn verify_text_stats(test: &SccacheTest<'_>, percentage: &str) -> Result<()> {
    for (advanced, language) in [(false, "Rust"), (true, "rust")] {
        test.show_text_stats(advanced)?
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

/// Copy the test crate to `name` under the test tempdir
/// and build it there with its own target directory.
///
/// Returns the checkout's target directory.
fn build_checkout(test_info: &SccacheTest, name: &str) -> Result<PathBuf> {
    let checkout = test_info.path().join(name);
    fs::create_dir_all(checkout.join("src"))?;
    for file in ["Cargo.toml", "Cargo.lock", "src/lib.rs", "src/bin.rs"] {
        fs::copy(CRATE_DIR.join(file), checkout.join(file))?;
    }

    let target_dir = checkout.join("target");
    harness::cargo_command()
        // `--target-dir` rather than `CARGO_TARGET_DIR`,
        // since cargo forwards `CARGO_*` to rustc and sccache hashes them.
        .args(["build", "--color=never", "--target-dir"])
        .arg(&target_dir)
        // Our Cargo fork normally moves intermediates to an ephemeral build root.
        // Keep them for this test so the dep-info file remains inspectable;
        // upstream Cargo ignores this unknown environment variable.
        .env("CARGO_BUILD_EPHEMERAL_INTERMEDIATES", "false")
        .envs(test_info.env.iter().cloned())
        .current_dir(&checkout)
        .assert()
        .try_success()?;
    Ok(target_dir)
}

/// Read the dep-info file cargo keeps for the `itoa` dependency under `target_dir`.
fn read_itoa_dep_info(target_dir: &Path) -> Result<String> {
    /// Search rather than assume `target/debug/deps`,
    /// since cargo changed the build-dir layout in rust-lang/cargo#15010.
    fn collect(dir: &Path, found: &mut Vec<PathBuf>) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                collect(&path, found)?;
            } else if path.extension().is_some_and(|e| e == "d")
                && path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("itoa-"))
            {
                found.push(path);
            }
        }
        Ok(())
    }

    let mut found = Vec::new();
    collect(target_dir, &mut found)?;
    found.sort();

    // One profile and no `--target`, so `itoa` is built exactly once.
    match found.as_slice() {
        [dep_info] => Ok(fs::read_to_string(dep_info)?),
        [] => bail!("no itoa dep-info file under {}", target_dir.display()),
        _ => bail!(
            "several itoa dep-info files under {}: {found:?}",
            target_dir.display()
        ),
    }
}

/// Rebuild generated Rust sources in different Cargo build-dir roots while
/// keeping final targets separate. This exercises the real compiler protocol,
/// canonical sandbox mounts, source/extern hashing, and restored output files,
/// not just the in-memory path mapper.
fn rust_cargo_generated_out_dir_reuses_cache_across_build_dirs(
    fleet: &mut WarmDistFixture,
) -> Result<()> {
    let test_info = SccacheTest::new(fleet)?;
    let project = test_info.path().join("generated-source");
    fs::create_dir_all(project.join("src"))?;
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"generated-source\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nstable-dep = { path = \"stable-dep\" }\n",
    )?;
    let stable_dep = project.join("stable-dep");
    fs::create_dir_all(stable_dep.join("src"))?;
    fs::write(
        stable_dep.join("Cargo.toml"),
        "[package]\nname = \"stable-dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        stable_dep.join("src/lib.rs"),
        "pub fn value() -> u32 { 2 }\n",
    )?;
    fs::write(
        project.join("build.rs"),
        "fn main() { std::fs::write(std::path::Path::new(&std::env::var(\"OUT_DIR\").unwrap()).join(\"generated.rs\"), \"pub const ANSWER: u32 = 42;\\n\").unwrap(); }\n",
    )?;
    fs::write(
        project.join("src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\npub fn answer() -> u32 { stable_dep::value() + ANSWER }\n",
    )?;

    let mut hit_counts = Vec::new();
    for name in ["first", "second"] {
        let target = test_info.path().join(name).join("target");
        let intermediate = test_info.path().join(name).join("intermediate");
        let build_dir_config = format!("build.build-dir='{}'", intermediate.display());
        harness::cargo_command()
            .args(["build", "--offline", "--color=never", "--config"])
            .arg(&build_dir_config)
            .arg("--target-dir")
            .arg(&target)
            .envs(test_info.env.iter().cloned())
            .env("CARGO_TARGET_DIR", &target)
            .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
            .env("SCCACHE_CANONICAL_TARGET_ROOT", &target)
            .env("CARGO_BUILD_EPHEMERAL_INTERMEDIATES", "false")
            .current_dir(&project)
            .assert()
            .try_success()?;

        let stats = helpers::test_sccache_command()
            .args(["--show-stats", "--stats-format=json"])
            .output()?;
        assert!(stats.status.success(), "sccache stats failed: {stats:?}");
        let stats: serde_json::Value = serde_json::from_slice(&stats.stdout)?;
        let hits = stats["stats"]["cache_hits"]["counts"]["Rust"]
            .as_u64()
            .unwrap_or(0);
        hit_counts.push(hits);
    }

    assert_eq!(hit_counts.len(), 2, "expected two independent Cargo builds");
    assert!(
        hit_counts[1] > hit_counts[0],
        "the stable dependency did not hit across build roots: {hit_counts:?}; the generated-source crate may legitimately miss because env!(OUT_DIR) exposes the physical directory"
    );
    Ok(())
}

/// The same dependency built from two checkouts, the second one being a cache hit.
/// Whose paths does the second checkout's dep-info name? (mozilla/sccache#984)
fn rust_cargo_dep_info_from_other_checkout(fleet: &mut WarmDistFixture) -> Result<()> {
    let test_info = SccacheTest::new(fleet)?;

    let target_a = build_checkout(&test_info, "a")?;
    assert_rust_stages(0, 4);
    let target_b = build_checkout(&test_info, "b")?;

    // Both rlib actions are shared: the native compiler remaps the source
    // cwd and identifies dependencies by content. The binary's split
    // output contract differs between physical checkout destinations.
    assert_rust_stages(2, 6);

    let dep_info = read_itoa_dep_info(&target_b)?;
    assert!(
        !dep_info.contains(target_a.to_str().unwrap()),
        "dep-info names checkout a:\n{dep_info}"
    );
    assert!(
        dep_info.contains(target_b.to_str().unwrap()),
        "dep-info does not name checkout b:\n{dep_info}"
    );
    Ok(())
}

#[test]
#[serial]
fn test_rust_cargo_staged_build_contracts() -> Result<()> {
    run_warm_regressions(&[
        (
            "Cargo build, replay and environment mutation",
            rust_cargo_build_cache_contract,
        ),
        ("Cargo check and replay", |fleet| {
            let mut test = SccacheTest::new(fleet)?;
            // A build may already have published reusable metadata; ensure
            // this case exercises a fresh check and its own subsequent hit.
            test.env.retain(|(name, _)| *name != "TEST_ENV_VAR");
            test.env.push(("TEST_ENV_VAR", "CHECK_VALUE".into()));
            test_rust_cargo_cmd("check", &test)
        }),
    ])
}

#[test]
#[serial]
fn test_rust_cargo_staged_profile_contracts() -> Result<()> {
    run_warm_regressions(&[
        ("profiled Cargo check", rust_cargo_check_profile_generate),
        (
            "profiled Cargo build and instrumented execution",
            rust_cargo_build_profile_generate,
        ),
    ])
}

#[test]
#[serial]
fn test_rust_cargo_staged_artifact_contracts() -> Result<()> {
    run_warm_regressions(&[
        ("long response file", rust_response_file_long_command),
        (
            "generated OUT_DIR relocation",
            rust_cargo_generated_out_dir_reuses_cache_across_build_dirs,
        ),
        (
            "dependency file checkout relocation",
            rust_cargo_dep_info_from_other_checkout,
        ),
    ])
}
