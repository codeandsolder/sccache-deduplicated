//! Exercise native publication and execution lifetimes.
use super::{
    FixtureFrontend, Fleet, LocalService, Process, cargo_fixture_service, native_fixture_command,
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
        Ok(Self {
            root,
            service,
            workspace,
            public: root.join("public"),
            alternate: root.join("alternate"),
        })
    }

    fn command(&self, tree: &Path, args: &[&str], target: Option<&Path>) -> Result<Command> {
        let mut command =
            native_fixture_command(self.service, tree, self.root, FixtureFrontend::Build)?;
        command.args(args);
        if let Some(target) = target {
            command.arg("--target-dir").arg(target);
        }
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

    fn export(&self, target: &Path) -> Result<PathBuf> {
        self.build(
            &self.workspace,
            &["test", "--no-run", "--test", "witness", "--offline"],
            target,
        )?;
        let paths = fs::read_dir(target.join("debug/tests"))?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        let [path] = paths.as_slice() else {
            anyhow::bail!("expected one published witness harness: {paths:?}");
        };
        ensure!(path.is_file(), "missing durable test harness");
        Ok(path.clone())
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
#[ignore = "requires Linux FUSE and an isolated distributed test fleet"]
fn native_compile_only_publication_owns_export_coordinates() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-export-ownership-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let fleet = Fleet::start_warm(&root, 120)?;
    let mut service =
        cargo_fixture_service(&root, &fleet, None, ConnectionLimits::default(), None)?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let fixture = Fixture::new(&root, &service)?;
    fixture.export(&fixture.public)?;
    let alternate = fixture.export(&fixture.alternate)?;
    let mut prebuilt = Command::new(alternate);
    prebuilt
        .current_dir(&fixture.workspace)
        .args(["--exact", "child_is_ours"]);
    fixture.race(
        "alternate-publication",
        prebuilt,
        Some(&Fixture::binary(&fixture.alternate)),
    )?;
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
        let mut command =
            super::native_fixture_command(&service, workspace, &root, FixtureFrontend::Build)?;
        command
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
/// the same distributed compiler result.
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

/// A retained publication path cannot make stale timestamps authoritative.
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
fn main() { assert!(std::path::Path::new(env!("OUT_DIR")).join("generated.rs").is_file()); println!("a:{VALUE}"); println!("{}", env!("OUT_DIR")); }
"#,
    )?;
    Ok(())
}

fn fresh_publication(
    fixture: &Fixture<'_>,
    expected: &str,
    environment: Option<&str>,
) -> Result<()> {
    let mut command = fixture.command(
        &fixture.workspace,
        &["run", "--offline"],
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
        "native execution failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?;
    let mut lines = stdout.lines();
    assert_eq!(lines.next(), Some(expected));
    let out = PathBuf::from(lines.next().context("missing literal OUT_DIR")?);
    ensure!(
        out.starts_with(fixture.root) && !out.exists(),
        "execution namespace was not reclaimed: {out:?}"
    );
    Ok(())
}

fn replace_preserving_mtime(path: &Path, contents: &[u8]) -> Result<()> {
    let mtime = fs::metadata(path)?.modified()?;
    fs::write(path, contents)?;
    File::open(path)?.set_times(fs::FileTimes::new().set_modified(mtime))?;
    Ok(())
}

#[test]
#[ignore = "requires Linux FUSE and an isolated distributed test fleet"]
fn native_publication_revalidates_inputs_despite_unchanged_timestamps() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-freshness-")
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

    fresh_publication(&fixture, "a:x", None)?;
    fresh_publication(&fixture, "a:x", None)?;
    replace_preserving_mtime(&value, b"y")?;
    fresh_publication(&fixture, "a:y", None)?;
    replace_preserving_mtime(&value, b"x")?;
    fresh_publication(&fixture, "a:x", None)?;

    let extra = inputs.join("zz-extra");
    fs::write(&extra, "q")?;
    File::open(&inputs)?.set_times(fs::FileTimes::new().set_modified(directory_time))?;
    fresh_publication(&fixture, "a:xq", None)?;
    fs::remove_file(extra)?;
    File::open(&inputs)?.set_times(fs::FileTimes::new().set_modified(directory_time))?;
    fresh_publication(&fixture, "a:x", None)?;
    fresh_publication(&fixture, "a:x!", Some("!"))?;
    fresh_publication(&fixture, "a:x", None)?;

    let source = fixture.workspace.join("src/main.rs");
    let changed = fs::read_to_string(&source)?.replace("a:{VALUE}", "b:{VALUE}");
    replace_preserving_mtime(&source, changed.as_bytes())?;
    fresh_publication(&fixture, "b:x", None)?;
    assert_eq!(service.stats()?.dist_errors, 0);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}
