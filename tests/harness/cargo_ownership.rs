//! Exercise real Cargo and Nextest publication and execution lifetimes.
use super::{
    Fleet, LocalService, Process, cargo_fixture_service, configure_cargo_fixture_command,
    executable,
};
use anyhow::{Context, Result, ensure};
use sccache::server::ConnectionLimits;
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

const PACKAGE: &str = "retention-execution-witness";

struct Fixture<'a> {
    root: &'a Path,
    service: &'a LocalService,
    workspace: PathBuf,
    public: PathBuf,
    alternate: PathBuf,
}

impl<'a> Fixture<'a> {
    fn new(root: &'a Path, service: &'a LocalService) -> Result<Self> {
        let workspace = root.join("a");
        for (tree, value) in [(&workspace, "a"), (&root.join("b"), "b")] {
            fs::create_dir_all(tree.join("src"))?;
            fs::write(
                tree.join("Cargo.toml"),
                format!(
                    "[package]\nname={PACKAGE:?}\nversion='0.1.0'\nedition='2024'\n[workspace]\n"
                ),
            )?;
            fs::write(
                tree.join("src/main.rs"),
                format!("fn main() {{ println!({value:?}); }}"),
            )?;
        }
        fs::create_dir(workspace.join("tests"))?;
        fs::write(
            workspace.join("tests/witness.rs"),
            r#"#[test]
fn child_is_ours() {
    use std::{fs, path::Path, thread, time::{Duration, Instant}};
    let binary = env!("CARGO_BIN_EXE_retention-execution-witness");
    fs::write("ready.tmp", binary).unwrap();
    fs::rename("ready.tmp", "ready").unwrap();
    let start = Instant::now();
    while !Path::new("release").exists() {
        assert!(start.elapsed() < Duration::from_secs(120));
        thread::sleep(Duration::from_millis(50));
    }
    let output = std::process::Command::new(binary).output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"a\n");
}
"#,
        )?;
        fs::write(
            workspace.join("tests/archive.rs"),
            "#[test] fn archived_test_runs() { assert_eq!(2 + 2, 4); }",
        )?;
        Ok(Self {
            root,
            service,
            workspace,
            public: root.join("public"),
            alternate: root.join("alternate"),
        })
    }

    fn command(&self, tree: &Path, args: &[&str], target: Option<&Path>) -> Result<Command> {
        let mut command = self.service.command(executable::sccache());
        command
            .current_dir(tree)
            .args(["--cargo-final", "--"])
            .args(args)
            .env("SCCACHE_CONF", self.root.join("direct.toml"))
            .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
            .env("RUSTC_WRAPPER", executable::sccache())
            .env("CARGO_BUILD_BUILD_DIR", self.root.join("retained"))
            .env("TMPDIR", self.root);
        if let Some(target) = target {
            command
                .env("CARGO_TARGET_DIR", target)
                .arg("--target-dir")
                .arg(target);
        }
        configure_cargo_fixture_command(&mut command, self.root)?;
        Ok(command)
    }

    fn build(&self, tree: &Path, args: &[&str], target: &Path) -> Result<Output> {
        let output = self.command(tree, args, Some(target))?.output()?;
        ensure!(
            output.status.success(),
            "fixture build {args:?}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(output)
    }

    fn export(&self, target: &Path, explicit_retention: bool) -> Result<PathBuf> {
        let mut command = self.command(
            &self.workspace,
            &[
                "test",
                "--no-run",
                "--test",
                "witness",
                "--offline",
                "--message-format=json",
            ],
            Some(target),
        )?;
        if !explicit_retention {
            command.env_remove("CARGO_BUILD_BUILD_DIR");
        }
        let output = command.output()?;
        ensure!(
            output.status.success(),
            "export failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let executable = String::from_utf8(output.stdout)?
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find_map(|value| {
                (value["reason"] == "compiler-artifact" && value["target"]["name"] == "witness")
                    .then(|| value["executable"].as_str().map(PathBuf::from))
                    .flatten()
            })
            .context("missing integration-test executable")?;
        ensure!(
            executable.is_file(),
            "reported test executable did not survive launcher exit: {executable:?}"
        );
        Ok(executable)
    }

    fn nextest_inventory(&self, target: &Path) -> Result<PathBuf> {
        let output = self
            .command(
                &self.workspace,
                &[
                    "nextest",
                    "list",
                    "--list-type",
                    "binaries-only",
                    "--message-format",
                    "json",
                    "--test",
                    "witness",
                    "--offline",
                ],
                Some(target),
            )?
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .output()?;
        ensure!(
            output.status.success(),
            "Nextest inventory failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let inventory: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let binaries = inventory["rust-binaries"]
            .as_object()
            .context("missing Nextest binaries")?;
        ensure!(!binaries.is_empty(), "empty Nextest binary inventory");
        for binary in binaries.values() {
            let path = Path::new(
                binary["binary-path"]
                    .as_str()
                    .context("missing binary path")?,
            );
            ensure!(
                path.is_file(),
                "Nextest reported a deleted test binary: {path:?}"
            );
        }
        let metadata = self.root.join("binaries.json");
        fs::write(&metadata, output.stdout)?;
        Ok(metadata)
    }

    fn binary(target: &Path) -> PathBuf {
        target.join("debug").join(PACKAGE)
    }

    fn publish_other(&self) -> Result<()> {
        self.build(&self.root.join("b"), &["build", "--offline"], &self.public)?;
        let output = Command::new(Self::binary(&self.public)).output()?;
        ensure!(
            output.status.success() && output.stdout == b"b\n",
            "other workspace did not publish its binary"
        );
        Ok(())
    }

    fn race(&self, label: &str, command: Command, expected: Option<&Path>) -> Result<()> {
        self.race_with_publication(label, command, expected, || self.publish_other())
    }

    fn race_with_publication(
        &self,
        label: &str,
        mut command: Command,
        expected: Option<&Path>,
        publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let ready = self.workspace.join("ready");
        let release = self.workspace.join("release");
        for path in [&ready, &release] {
            if path.exists() {
                fs::remove_file(path)?;
            }
        }
        let log = self.root.join(format!("{label}.log"));
        let output = File::create(&log)?;
        let mut process = Process {
            child: command.stdout(output.try_clone()?).stderr(output).spawn()?,
            log,
        };
        let observed = (|| -> Result<PathBuf> {
            let start = Instant::now();
            let path = loop {
                process.check()?;
                if let Ok(path) = fs::read_to_string(&ready) {
                    break PathBuf::from(path);
                }
                ensure!(
                    start.elapsed() < Duration::from_secs(120),
                    "test never reached barrier"
                );
                thread::sleep(Duration::from_millis(50));
            };
            if let Some(expected) = expected {
                ensure!(
                    path == expected,
                    "wrong publication path: {path:?}, expected {expected:?}"
                );
            } else {
                ensure!(
                    path.starts_with(self.root)
                        && path != Self::binary(&self.public)
                        && path != Self::binary(&self.alternate),
                    "execution used non-private path: {path:?}"
                );
            }
            publish()?;
            Ok(path)
        })();
        // Always release the running test even when the publication fails.
        fs::write(release, b"")?;
        let status = process.child.wait()?;
        let observed = observed?;
        ensure!(
            status.success(),
            "{label}: {}",
            fs::read_to_string(&process.log)?
        );
        if expected.is_none() {
            assert!(!observed.exists(), "execution target was not reclaimed");
        }
        Ok(())
    }
}

#[test]
#[ignore = "requires stock Cargo, Nextest and an isolated distributed test fleet"]
fn retained_cargo_execution_owns_final_target_and_fingerprints() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-cargo-ownership-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service =
        cargo_fixture_service(&root, &fleet, None, ConnectionLimits::default(), None)?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let fixture = Fixture::new(&root, &service)?;

    // Warm a real integration-test fingerprint with an embedded PUBLIC
    // path. Changing only the final target must invalidate that fingerprint.
    fixture.export(&fixture.public, true)?;
    let alternate = fixture.export(&fixture.alternate, true)?;
    let mut prebuilt = Command::new(alternate);
    prebuilt
        .current_dir(&fixture.workspace)
        .args(["--exact", "child_is_ours"]);
    fixture.race(
        "alternate-publication",
        prebuilt,
        Some(&Fixture::binary(&fixture.alternate)),
    )?;

    for (label, args) in [
        ("cargo", vec!["test", "--test", "witness", "--offline"]),
        (
            "nextest",
            vec!["nextest", "run", "--test", "witness", "--offline"],
        ),
    ] {
        fixture.race(
            label,
            fixture.command(&fixture.workspace, &args, Some(&fixture.public))?,
            None,
        )?;
    }
    // Exports without an explicit retained directory must survive, too.
    // Nextest consumes its actual exported inventory in a later invocation.
    let exported_target = root.join("exported");
    let exported = fixture.export(&exported_target, false)?;
    let mut prebuilt = Command::new(exported);
    prebuilt
        .current_dir(&fixture.workspace)
        .args(["--exact", "child_is_ours"]);
    fixture.race(
        "cargo-export",
        prebuilt,
        Some(&Fixture::binary(&exported_target)),
    )?;
    let inventory = fixture.nextest_inventory(&exported_target)?;
    let mut prebuilt = fixture.command(&fixture.workspace, &["nextest", "run"], None)?;
    // Nextest rejects compilation options alongside reused binaries metadata.
    prebuilt
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .arg("--binaries-metadata")
        .arg(inventory);
    fixture.race(
        "nextest-export",
        prebuilt,
        Some(&Fixture::binary(&exported_target)),
    )?;
    // Archive creation consumes fresh artifacts, but publishes only its
    // self-contained archive. It must not replace the other workspace's
    // durable public binary, and a later archive-only run must succeed.
    let archive = root.join("tests.tar.zst");
    let output = fixture
        .command(
            &fixture.workspace,
            &["nextest", "archive", "--test", "archive", "--offline"],
            Some(&fixture.public),
        )?
        .arg("--archive-file")
        .arg(&archive)
        .output()?;
    ensure!(
        output.status.success() && archive.is_file(),
        "archive failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let public = Command::new(Fixture::binary(&fixture.public)).output()?;
    assert!(public.status.success());
    assert_eq!(public.stdout, b"b\n");
    let output = fixture
        .command(&fixture.workspace, &["nextest", "run"], None)?
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .arg("--archive-file")
        .arg(archive)
        .output()?;
    ensure!(
        output.status.success(),
        "archive execution failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("archived_test_runs"));
    assert_eq!(service.stats()?.dist_errors, 0);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

/// Execute a native test while a different workspace publishes to the same
/// caller-selected target. The test must retain its own executable, not block
/// the publication or observe the new executable through an embedded path.
#[test]
#[ignore = "requires Linux FUSE and an isolated distributed test fleet"]
fn native_execution_owns_private_publications() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-execution-ownership-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service =
        cargo_fixture_service(&root, &fleet, None, ConnectionLimits::default(), None)?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let fixture = Fixture::new(&root, &service)?;
    let command = |workspace: &Path, args: &[&str]| -> Result<Command> {
        let mut command = super::native_fixture_command(&service, workspace, &root)?;
        command
            .args(["--native-rust", "--"])
            .args(args)
            .arg("--offline")
            .arg("--target-dir")
            .arg(&fixture.public);
        Ok(command)
    };
    let publish = |workspace: &Path, value: &[u8]| -> Result<()> {
        let result = command(workspace, &["build"])?.output()?;
        ensure!(
            result.status.success(),
            "native publication failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let output = Command::new(Fixture::binary(&fixture.public)).output()?;
        ensure!(
            output.status.success() && output.stdout == value,
            "wrong publication"
        );
        Ok(())
    };
    publish(&fixture.workspace, b"a\n")?;
    fixture.race_with_publication(
        "native-private-test",
        command(
            &fixture.workspace,
            &["test", "--test", "witness", "--no-doc"],
        )?,
        None,
        || publish(&root.join("b"), b"b\n"),
    )?;
    let output = Command::new(Fixture::binary(&fixture.public)).output()?;
    assert!(output.status.success());
    assert_eq!(output.stdout, b"b\n");
    assert_eq!(service.stats()?.dist_errors, 0);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

/// Equal source bytes at different publication coordinates must still use
/// the same distributed compiler result, including a build-dir inside target.
fn verify_relocated_publication(fixture: &Fixture<'_>) -> Result<()> {
    let second = fixture.root.join("b");
    fs::copy(
        fixture.workspace.join("src/main.rs"),
        second.join("src/main.rs"),
    )?;
    fixture.build(&fixture.workspace, &["build", "--offline"], &fixture.public)?;
    let before = fixture.service.stats()?;
    let output = fixture
        .command(&second, &["build", "--offline"], Some(&fixture.public))?
        .env("CARGO_BUILD_BUILD_DIR", &fixture.public)
        .output()?;
    ensure!(
        output.status.success(),
        "relocated publication failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result = Command::new(Fixture::binary(&fixture.public)).output()?;
    assert!(result.status.success());
    assert_eq!(result.stdout, b"a\n");
    let after = fixture.service.stats()?;
    assert_eq!(after.dist_compiles, before.dist_compiles);
    assert!(after.cache_hits.all() > before.cache_hits.all());
    Ok(())
}

/// A retained publication path must not make Cargo's mtime freshness the
/// authority for a new build transaction.
fn prepare_freshness_inputs(workspace: &Path) -> Result<()> {
    fs::create_dir(workspace.join("inputs"))?;
    fs::write(workspace.join("inputs/value"), "x")?;
    fs::write(
        workspace.join("build.rs"),
        r#"
use std::{env, fs, path::PathBuf};
fn main() {
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut paths: Vec<_> = fs::read_dir("inputs").unwrap()
        .map(|entry| entry.unwrap().path()).collect();
    paths.sort_unstable();
    let mut value = String::new();
    for path in paths {
        value.push_str(&fs::read_to_string(path).unwrap());
    }
    value.push_str(&env::var("PUBLICATION_WITNESS_ENV").unwrap_or_default());
    fs::write(output.join("generated.rs"), format!("const VALUE: &str = {value:?};")).unwrap();
    println!("cargo:rerun-if-changed=inputs");
    println!("cargo:rerun-if-env-changed=PUBLICATION_WITNESS_ENV");
}
"#,
    )?;
    fs::write(
        workspace.join("src/main.rs"),
        r#"include!(concat!(env!("OUT_DIR"), "/generated.rs"));
fn main() { println!("a:{VALUE}"); println!("{}", env!("OUT_DIR")); }
"#,
    )?;
    Ok(())
}

fn fresh_publication(
    fixture: &Fixture<'_>,
    expected: &str,
    environment: Option<&str>,
) -> Result<PathBuf> {
    let mut command = fixture.command(
        &fixture.workspace,
        &["build", "--offline"],
        Some(&fixture.public),
    )?;
    if let Some(value) = environment {
        command.env("PUBLICATION_WITNESS_ENV", value);
    } else {
        command.env_remove("PUBLICATION_WITNESS_ENV");
    }
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "publication build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = Command::new(Fixture::binary(&fixture.public)).output()?;
    ensure!(output.status.success(), "published binary failed");
    let stdout = String::from_utf8(output.stdout)?;
    let mut lines = stdout.lines();
    assert_eq!(lines.next(), Some(expected));
    let out = PathBuf::from(lines.next().context("missing literal OUT_DIR")?);
    ensure!(
        out.starts_with(fixture.root.join("retained")) && out.join("generated.rs").is_file(),
        "published OUT_DIR did not survive launcher exit: {out:?}"
    );
    Ok(out)
}

fn replace_preserving_mtime(path: &Path, contents: &[u8]) -> Result<()> {
    let mtime = fs::metadata(path)?.modified()?;
    fs::write(path, contents)?;
    File::open(path)?.set_times(fs::FileTimes::new().set_modified(mtime))?;
    Ok(())
}

#[test]
#[ignore = "requires stock Cargo and an isolated distributed test fleet"]
fn retained_publication_revalidates_inputs_at_stable_coordinates() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-cargo-freshness-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service =
        cargo_fixture_service(&root, &fleet, None, ConnectionLimits::default(), None)?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let fixture = Fixture::new(&root, &service)?;
    verify_relocated_publication(&fixture)?;
    prepare_freshness_inputs(&fixture.workspace)?;
    let inputs = fixture.workspace.join("inputs");
    let value = inputs.join("value");
    let directory_time = fs::metadata(&inputs)?.modified()?;

    let out = fresh_publication(&fixture, "a:x", None)?;
    let before = service.stats()?;
    assert_eq!(fresh_publication(&fixture, "a:x", None)?, out);
    let unchanged = service.stats()?;
    assert_eq!(unchanged.dist_compiles, before.dist_compiles);
    assert!(unchanged.cache_hits.all() > before.cache_hits.all());

    replace_preserving_mtime(&value, b"y")?;
    assert_eq!(fresh_publication(&fixture, "a:y", None)?, out);
    replace_preserving_mtime(&value, b"x")?;
    let before_revert = service.stats()?;
    assert_eq!(fresh_publication(&fixture, "a:x", None)?, out);
    let reverted = service.stats()?;
    assert_eq!(reverted.dist_compiles, before_revert.dist_compiles);
    assert!(reverted.cache_hits.all() > before_revert.cache_hits.all());

    let extra = inputs.join("zz-extra");
    fs::write(&extra, "q")?;
    File::open(&inputs)?.set_times(fs::FileTimes::new().set_modified(directory_time))?;
    assert_eq!(fresh_publication(&fixture, "a:xq", None)?, out);
    fs::remove_file(extra)?;
    File::open(&inputs)?.set_times(fs::FileTimes::new().set_modified(directory_time))?;
    assert_eq!(fresh_publication(&fixture, "a:x", None)?, out);
    assert_eq!(fresh_publication(&fixture, "a:x!", Some("!"))?, out);
    assert_eq!(fresh_publication(&fixture, "a:x", None)?, out);

    let source = fixture.workspace.join("src/main.rs");
    let changed = fs::read_to_string(&source)?.replace("a:{VALUE}", "b:{VALUE}");
    replace_preserving_mtime(&source, changed.as_bytes())?;
    assert_eq!(fresh_publication(&fixture, "b:x", None)?, out);
    assert_eq!(service.stats()?.dist_errors, 0);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}
