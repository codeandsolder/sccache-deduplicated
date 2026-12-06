//! Differential checks of the native metadata model against the pinned Cargo
//! oracle. Cargo is executed only in tests, not in the native reader.
use anyhow::{Context, Result, ensure};
use sccache_rust_build::{Registries, WorkspaceSnapshot, workspace_metadata};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn cargo() -> Result<PathBuf> {
    let output = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()?;
    ensure!(output.status.success(), "locate pinned Cargo oracle");
    let bin = PathBuf::from(std::str::from_utf8(&output.stdout)?.trim()).join("bin");
    let real = bin.join(format!("cargo.real{}", std::env::consts::EXE_SUFFIX));
    Ok(if real.is_file() {
        real
    } else {
        bin.join(format!("cargo{}", std::env::consts::EXE_SUFFIX))
    })
}

fn package(root: &Path, name: &str, body: &str) -> Result<()> {
    fs::create_dir_all(root.join("src"))?;
    fs::write(root.join("src/lib.rs"), "")?;
    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[package]\nname={name:?}\nversion.workspace=true\nedition.workspace=true\n{body}\n"
        ),
    )?;
    Ok(())
}

fn fixture(root: &Path) -> Result<()> {
    fs::write(
        root.join("Cargo.toml"),
        r"
[package]
name='root'
version='1.0.0'
edition='2024'
[workspace]
members=['members/z','members/a']
default-members=['members/a']
resolver='3'
[workspace.package]
version='1.0.0'
edition='2024'
readme='README.txt'
license-file='LICENSE'
authors=['A: B','C']
keywords=['two','one']
categories=['development-tools']
publish=false
[workspace.dependencies]
leaf={path='leaf'}
",
    )?;
    fs::create_dir(root.join("src"))?;
    fs::write(root.join("src/lib.rs"), "")?;
    fs::write(root.join("README.txt"), "readme")?;
    fs::write(root.join("LICENSE"), "license")?;
    package(
        &root.join("members/z"),
        "z",
        r"
readme.workspace=true
license-file.workspace=true
authors.workspace=true
keywords.workspace=true
categories.workspace=true
publish.workspace=true
[dependencies]
leaf.workspace=true
root={path='../..'}
branch-dep={git='https://example.invalid/repo',branch='feature/branch'}
optional-dep={package='a',path='../a',optional=true}
hidden={package='a',path='../a',optional=true}
[features]
use-it=['optional-dep']
activate=['dep:hidden']
[lib]
crate-type=['cdylib','rlib']
",
    )?;
    package(&root.join("members/a"), "a", "")?;
    package(&root.join("leaf"), "leaf", "")?;
    fs::write(
        root.join("leaf/Cargo.toml"),
        "[package]\nname=\"leaf\"\nedition=\"2024\"\n",
    )?;
    fs::write(root.join("members/a/README.md"), "automatic")?;
    fs::create_dir_all(root.join("members/z/examples"))?;
    fs::write(root.join("members/z/examples/sample.rs"), "fn main() {}")?;
    fs::write(root.join("members/z/build.rs"), "fn main() {}")?;
    Ok(())
}

fn normalize(value: &mut Value) -> Result<()> {
    let packages = value
        .get_mut("packages")
        .and_then(Value::as_array_mut)
        .context("packages")?;
    let mut ids = BTreeMap::new();
    for package in packages {
        let id = package["id"].as_str().context("id")?.to_owned();
        let name = package["name"].as_str().context("name")?.to_owned();
        // Local IDs are opaque to Clippy; the native form always spells out
        // package names, while Cargo abbreviates matching directory names.
        ids.insert(id, name.clone());
        package["id"] = Value::String(name);
        let object = package.as_object_mut().context("package object")?;
        object.remove("source_path");
        object.remove("checksum");
        for dependency in package["dependencies"]
            .as_array_mut()
            .context("dependencies")?
        {
            let object = dependency.as_object_mut().context("dependency object")?;
            object.remove("source_path");
            object.remove("git_reference");
            if object.get("path").is_some_and(Value::is_null) {
                object.remove("path");
            }
            if let Some(features) = object.get_mut("features").and_then(Value::as_array_mut) {
                features.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
        }
        for target in package["targets"].as_array_mut().context("targets")? {
            let object = target.as_object_mut().context("target object")?;
            object.remove("source_path");
            object.remove("harness");
            if let Some(features) = object
                .get_mut("required-features")
                .and_then(Value::as_array_mut)
            {
                features.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
            if object
                .get("required-features")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
            {
                object.remove("required-features");
            }
        }
    }
    for key in ["workspace_members", "workspace_default_members"] {
        for member in value[key].as_array_mut().context("members")? {
            *member = Value::String(
                ids.get(member.as_str().context("member id")?)
                    .context("known member id")?
                    .clone(),
            );
        }
    }
    Ok(())
}

fn oracle(cwd: &Path, home: &Path) -> Result<Value> {
    let output = Command::new(cargo()?)
        .current_dir(cwd)
        .env_clear()
        .env("HOME", home)
        .env("CARGO_HOME", home)
        .args([
            "metadata",
            "--offline",
            "--no-deps",
            "--format-version",
            "1",
        ])
        .output()?;
    ensure!(
        output.status.success(),
        "Cargo oracle: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn native_metadata_matches_pinned_workspace_oracle() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let home = root.join("home");
    fs::create_dir(&home)?;
    fixture(&root)?;
    for cwd in [root.clone(), root.join("members/a"), root.join("members/z")] {
        let snapshot = WorkspaceSnapshot::discover(None, &cwd, Some(&home), BTreeMap::new())?;
        let mut native = workspace_metadata(
            &snapshot.workspace,
            &root.join("target"),
            &Registries::default(),
            None,
        )?;
        let mut expected = oracle(&cwd, &home)?;
        normalize(&mut native)?;
        normalize(&mut expected)?;
        assert_eq!(native, expected, "{}", cwd.display());
        let files = snapshot.inputs.presence_files().collect::<BTreeSet<_>>();
        assert!(
            files.contains(root.join("README.txt").as_path())
                || files.iter().any(|path| path.ends_with("README.txt"))
        );
    }
    Ok(())
}
