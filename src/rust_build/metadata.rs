//! Package-manager-independent workspace inspection and source formatting.
use super::RustBuildArgs;
use anyhow::{Context, Result};
use sccache_rust_build::{Manifest, Workspace, WorkspaceMetadata, settings};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

pub(super) fn write(value: &WorkspaceMetadata) -> Result<i32> {
    serde_json::to_writer(io::stdout().lock(), value)?;
    println!();
    Ok(0)
}

pub(super) fn write_project_location(
    args: &RustBuildArgs,
    cwd: &Path,
    mut output: impl Write,
) -> Result<i32> {
    let path =
        sccache_rust_build::locate_project(args.manifest_path.as_deref(), cwd, args.workspace)?;
    let root = path
        .to_str()
        .context("project manifest path is not representable in Unicode")?;
    if args
        .message_format
        .as_deref()
        .is_some_and(|format| format.eq_ignore_ascii_case("plain"))
    {
        writeln!(output, "{root}")?;
    } else {
        serde_json::to_writer(&mut output, &serde_json::json!({"root": root}))?;
        writeln!(output)?;
    }
    Ok(0)
}

/// `cargo fmt --all` also visits workspace members of external path dependencies.
/// Resolve manifests only, never registry packages or build graphs.
fn format_packages(
    workspace: &Workspace,
    selected: &[PathBuf],
    recursive: bool,
) -> Result<BTreeMap<PathBuf, Arc<Manifest>>> {
    let mut packages = BTreeMap::new();
    let mut pending = BTreeSet::new();
    let add = |workspace: &Workspace,
               roots: &[PathBuf],
               packages: &mut BTreeMap<_, _>,
               pending: &mut BTreeSet<PathBuf>|
     -> Result<()> {
        for root in roots {
            let manifest = workspace.package(root)?;
            if recursive {
                pending.extend(
                    manifest
                        .dependencies
                        .iter()
                        .filter_map(|dep| dep.path.clone()),
                );
            }
            packages.insert(root.clone(), manifest);
        }
        Ok(())
    };
    add(workspace, selected, &mut packages, &mut pending)?;
    while let Some(path) = pending.pop_first() {
        if packages.contains_key(&path) {
            continue;
        }
        let manifest = path.join("Cargo.toml");
        if !manifest.try_exists()? {
            continue;
        }
        let root = path.canonicalize()?;
        if packages.contains_key(&root) {
            continue;
        }
        let external = Workspace::discover(&manifest)?;
        add(&external, &external.members, &mut packages, &mut pending)?;
    }
    Ok(packages)
}

pub(super) fn format_sources(
    workspace: &Workspace,
    selected: &[PathBuf],
    args: &RustBuildArgs,
    installation: Option<&Path>,
) -> Result<i32> {
    let root = installation.context("formatting requires a managed Rust installation")?;
    let executable = settings::installation_tool(&root.canonicalize()?, "rustfmt")?;
    let mut formatted = BTreeSet::new();
    let mut code = 0;
    for manifest in format_packages(workspace, selected, args.format_all)?.into_values() {
        let paths = manifest
            .targets
            .iter()
            .filter_map(|target| {
                formatted
                    .insert(target.source.clone())
                    .then_some(&target.source)
            })
            .collect::<Vec<_>>();
        if paths.is_empty() {
            continue;
        }
        let status = Command::new(&executable)
            .current_dir(&manifest.root)
            .arg("--edition")
            .arg(&manifest.package.edition)
            .args(args.format_check.then_some("--check"))
            .args(&args.trailing)
            .args(paths)
            .status()?;
        if code == 0 && !status.success() {
            use std::os::unix::process::ExitStatusExt as _;
            code = status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(1));
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::ensure;
    use std::{ffi::OsString, fs};

    fn parse(words: &[&str]) -> Result<RustBuildArgs> {
        Ok(RustBuildArgs::parse_native(
            words.iter().map(OsString::from).collect(),
        )?)
    }

    #[test]
    fn locate_project_uses_native_manifest_query_and_cargo_output_formats() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let member = root.join("member");
        fs::create_dir_all(member.join("src"))?;
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers=['member']\nresolver='3'\n",
        )?;
        fs::write(
            member.join("Cargo.toml"),
            "[package]\nname='member'\nversion='1.0.0'\nedition='2024'\n",
        )?;
        fs::write(member.join("src/lib.rs"), "")?;

        let run = |words: &[&str], cwd: &Path| -> Result<Vec<u8>> {
            let args = parse(words)?;
            let mut output = Vec::new();
            assert_eq!(write_project_location(&args, cwd, &mut output)?, 0);
            Ok(output)
        };
        let args = [
            "cargo",
            "+nightly-2026-12-24",
            "locate-project",
            "--workspace",
            "--message-format",
            "plain",
        ];
        assert_eq!(
            parse(&args)?.toolchain.as_deref(),
            Some("nightly-2026-12-24")
        );
        assert_eq!(
            run(&args, &member.join("src"))?,
            format!("{}\n", root.join("Cargo.toml").display()).as_bytes()
        );
        let explicit = [
            "cargo",
            "locate-project",
            "--manifest-path=member/Cargo.toml",
            "--message-format=JSON",
        ];
        let json: serde_json::Value = serde_json::from_slice(&run(&explicit, &root)?)?;
        assert_eq!(json, serde_json::json!({"root": member.join("Cargo.toml")}));
        let json: serde_json::Value =
            serde_json::from_slice(&run(&["cargo", "locate-project"], &member)?)?;
        assert_eq!(json, serde_json::json!({"root": member.join("Cargo.toml")}));
        assert!(!root.join("Cargo.lock").exists());
        assert!(!root.join("target").exists());
        for command in [
            &["cargo", "locate-project", "--message-format=cryptic"][..],
            &[
                "cargo",
                "locate-project",
                "--message-format=json-render-diagnostics",
            ],
            &["cargo", "locate-project", "--features=bad"],
            &["cargo", "locate-project", "--", "build"],
            &["cargo", "build", "--message-format=plain"],
        ] {
            assert!(parse(command).is_err(), "{command:?}");
        }
        Ok(())
    }

    #[test]
    fn native_fmt_check_selection_and_passthrough() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        for (dir, dependency) in [
            ("a", ""),
            ("b", "[dependencies]\nc = {path = '../../outside/c'}"),
            ("../outside/c", "[workspace]"),
        ] {
            let path = root.join("ws").join(dir);
            fs::create_dir_all(path.join("src"))?;
            let name = path
                .file_name()
                .context("missing crate name")?
                .to_string_lossy();
            fs::write(
                path.join("Cargo.toml"),
                format!(
                    "[package]\nname='{name}'\nversion='0.1.0'\nedition='2024'\n{dependency}\n"
                ),
            )?;
            fs::write(path.join("src/lib.rs"), "pub fn example() {}\n")?;
        }
        let manifest = root.join("ws/Cargo.toml");
        fs::write(
            &manifest,
            "[workspace]\nmembers=['a','b']\ndefault-members=['a']\nresolver='3'\n",
        )?;
        let workspace = Workspace::discover(&manifest)?;
        let names = |args: &RustBuildArgs| -> Result<BTreeSet<String>> {
            Ok(
                format_packages(&workspace, &args.selected(&workspace)?, args.format_all)?
                    .values()
                    .map(|m| m.package.name.clone())
                    .collect(),
            )
        };
        let args = parse(&["cargo", "+nightly-2026-12-17", "fmt", "--all", "--check"])?;
        assert_eq!(
            names(&args)?,
            BTreeSet::from(["a".into(), "b".into(), "c".into()])
        );
        assert!(args.format_check);
        assert_eq!(args.trailing, Vec::<OsString>::new());
        let ordinary = parse(&["cargo", "fmt"])?;
        assert_eq!(names(&ordinary)?, BTreeSet::from(["a".into()]));
        assert!(!ordinary.format_check);
        let explicit = parse(&["cargo", "fmt", "-p", "b", "--", "--check"])?;
        assert_eq!(names(&explicit)?, BTreeSet::from(["b".into()]));
        assert_eq!(explicit.trailing, [OsString::from("--check")]);
        assert!(!explicit.format_check);
        assert!(parse(&["cargo", "build", "--check"]).is_err());
        assert!(parse(&["cargo", "test", "--all"]).is_err());
        // Use the real Rustfmt from the test toolchain, not a command recorder.
        let locate = Command::new("rustup").args(["which", "rustfmt"]).output()?;
        ensure!(
            locate.status.success(),
            "test toolchain must have rustfmt installed: {}",
            String::from_utf8_lossy(&locate.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(locate.stdout)?.trim());
        let installation = executable
            .parent()
            .and_then(Path::parent)
            .context("rustfmt installation root")?;
        let format = |options: &RustBuildArgs| {
            format_sources(
                &workspace,
                &options.selected(&workspace)?,
                options,
                Some(installation),
            )
        };
        let dirty = root.join("ws/b/src/lib.rs");
        let external = root.join("outside/c/src/lib.rs");
        let bad = "pub fn example( ) {  }\n";
        fs::write(&dirty, bad)?;
        assert_eq!(format(&args)?, 1);
        assert_eq!(fs::read_to_string(&dirty)?, bad);
        assert_eq!(format(&explicit)?, 1);
        assert_eq!(fs::read_to_string(&dirty)?, bad);
        assert_eq!(format(&ordinary)?, 0);
        assert_eq!(fs::read_to_string(&dirty)?, bad);
        assert_eq!(format(&parse(&["cargo", "fmt", "-p", "b"])?)?, 0);
        fs::write(&external, bad)?;
        assert_eq!(format(&args)?, 1);
        assert_eq!(fs::read_to_string(&external)?, bad);
        assert_eq!(format(&parse(&["cargo", "fmt", "--all"])?)?, 0);
        assert_eq!(fs::read_to_string(&dirty)?, "pub fn example() {}\n");
        assert_eq!(fs::read_to_string(&external)?, "pub fn example() {}\n");
        assert_eq!(format(&args)?, 0);
        Ok(())
    }
}
