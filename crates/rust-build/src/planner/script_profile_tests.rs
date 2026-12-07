//! Effective profile vs. target probe projection, qualified against Cargo.
use super::{
    test_support::{complete_script_fixture, fixture_graph},
    *,
};
use crate::PlanFlag;
use std::fs;

fn fixture(root: &Path) -> Result<()> {
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(root.join("dep/src"))?;
    fs::write(
        root.join("Cargo.toml"),
        r#"
[package]
name = "profile-env"
version = "0.1.0"
edition = "2024"
[dependencies]
dep = { path = "dep" }
[build-dependencies]
dep = { path = "dep" }
[profile.release]
debug-assertions = true
panic = "abort"
overflow-checks = false
[profile.release.package.dep]
debug-assertions = false
"#,
    )?;
    fs::write(
        root.join("dep/Cargo.toml"),
        "[package]\nname='dep'\nversion='0.1.0'\nedition='2024'\n",
    )?;
    for (path, text) in [
        ("src/main.rs", "fn main() {}"),
        ("build.rs", "fn main() {}"),
        ("dep/src/lib.rs", ""),
        ("dep/build.rs", "fn main() {}"),
    ] {
        fs::write(root.join(path), text)?;
    }
    Ok(())
}

fn assert_scripts(
    planner: &Planner<'_>,
    mut ready: BuildGraph,
    host: &str,
    target: &str,
    flags: bool,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    while let Some(index) = ready.take_ready() {
        let node = planner.prepare(index)?;
        node.validate()?;
        if let PlanAction::BuildScript { command, outputs } = &node.action {
            let value = |key: &str| command.environment.get(key.as_bytes()).map(Vec::as_slice);
            let name = std::str::from_utf8(value("CARGO_PKG_NAME").context("missing package")?)?;
            let triple = std::str::from_utf8(value("TARGET").context("missing target")?)?;
            assert!(seen.insert((name.to_owned(), triple.to_owned())));
            assert_eq!(value("HOST"), Some(host.as_bytes()));
            assert_eq!(value("PROFILE"), Some(b"release".as_slice()));
            assert_eq!(value("DEBUG"), Some(b"false".as_slice()));
            assert_eq!(
                value("OPT_LEVEL"),
                Some(if triple == host {
                    b"0".as_slice()
                } else {
                    b"3".as_slice()
                })
            );
            assert_eq!(
                value("CARGO_CFG_DEBUG_ASSERTIONS"),
                (name == "profile-env").then_some(b"".as_slice())
            );
            assert_eq!(
                value("CARGO_CFG_OVERFLOW_CHECKS"),
                (!(flags && triple == target)).then_some(b"".as_slice())
            );
            assert_eq!(value("CARGO_CFG_PANIC"), Some(b"unwind".as_slice()));
            let encoded = if flags && triple == target {
                b"-Cdebug-assertions=no\x1f-Coverflow-checks=no\x1f-Cpanic=unwind".as_slice()
            } else {
                b"".as_slice()
            };
            assert_eq!(value("CARGO_ENCODED_RUSTFLAGS"), Some(encoded));
            complete_script_fixture(planner, index, outputs, b"")?;
        } else {
            planner.complete(index, PlanCompletion::Finished)?;
        }
        ready.complete(index)?;
    }
    assert!(ready.is_complete());
    assert_eq!(
        seen,
        BTreeSet::from([
            ("profile-env".into(), target.into()),
            ("dep".into(), host.into()),
            ("dep".into(), target.into()),
        ])
    );
    Ok(())
}

#[test]
fn build_script_cfg_uses_effective_profile_not_compiler_debug_flag() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    fixture(&root)?;
    let mut settings = Settings::default();
    let host = crate::CompilerIdentity::discover(&root, None, None)?
        .platforms(None, &settings)?
        .host
        .triple;
    let target = if host == "x86_64-unknown-linux-musl" {
        "x86_64-unknown-linux-gnu"
    } else {
        "x86_64-unknown-linux-musl"
    };
    let home = root.join("oracle-home");
    fs::create_dir(&home)?;
    let result = crate::test_support::cargo_oracle(&root, &home)?
        .args(["generate-lockfile", "--offline"])
        .output()?;
    ensure!(
        result.status.success(),
        "Cargo lockfile oracle: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
    let options = PlanOptions {
        mode: Mode::Check,
        flags: BTreeSet::from([PlanFlag::Release]),
        ..PlanOptions::default()
    };
    for flags in [false, true] {
        settings.document = if flags {
            toml::from_str(&format!(
                "[target.{target}]\nrustflags=['-Cdebug-assertions=no','-Coverflow-checks=no','-Cpanic=unwind']"
            ))?
        } else {
            toml::Table::new()
        };
        let toolchain = crate::CompilerIdentity::discover(&root, None, None)?
            .platforms(Some(OsStr::new(target)), &settings)?;
        let graph = fixture_graph(&root, &workspace, &toolchain)?;
        let (planner, ready) = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &options,
            root.join(format!("intermediate-{flags}")),
            root.join("target"),
        )?
        .lower()?;
        assert_scripts(&planner, ready, &host, target, flags)?;
    }
    Ok(())
}
