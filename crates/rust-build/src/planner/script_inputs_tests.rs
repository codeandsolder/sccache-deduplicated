//! Native-link ordering and metadata precedence, qualified against pinned
//! Cargo 39eba940b -vv on both host-only and explicit musl target builds.
//! Aliases deliberately reverse the package order, and the dependency
//! diamond deliberately repeats one script and one search directive.
use super::{test_support::fixture_graph, *};
use std::{fmt::Write as _, fs};

fn write(root: &Path, path: &str, data: impl AsRef<[u8]>) -> Result<()> {
    let path = root.join(path);
    fs::create_dir_all(path.parent().context("missing fixture parent")?)?;
    fs::write(path, data)?;
    Ok(())
}

fn fixture(root: &Path) -> Result<()> {
    write(
        root,
        "Cargo.toml",
        r#"
[package]
name = "link-domain"
version = "0.1.0"
edition = "2024"
[dependencies]
aa_alias = {package="z",path="z"}
zz_alias = {package="a",path="a"}
macro-dep = {path="macro"}
targetlib = {path="targetlib"}
shared = {path="shared"}
plain = {path="plain"}
[build-dependencies]
shared = {path="shared"}
"#,
    )?;
    write(root, "src/main.rs", "fn main() {}")?;
    write(
        root,
        "build.rs",
        "fn main() { println!(\"cargo::rustc-link-search=native=/own-root\"); }",
    )?;
    write(
        root,
        "macro/Cargo.toml",
        r#"
[package]
name = "macro-dep"
version = "0.1.0"
edition = "2024"
[lib]
proc-macro = true
[dependencies]
hostlib = {path="../hostlib"}
"#,
    )?;
    write(
        root,
        "macro/src/lib.rs",
        "extern crate proc_macro; #[proc_macro] pub fn empty(_: proc_macro::TokenStream)->proc_macro::TokenStream { proc_macro::TokenStream::new() }",
    )?;
    for (name, links, extra) in [
        (
            "a",
            "afixture",
            "\n[dependencies]\nshared={path='../shared'}\n",
        ),
        (
            "z",
            "zfixture",
            "\n[dependencies]\nshared={path='../shared'}\n",
        ),
        (
            "targetlib",
            "targetfixture",
            "\n[dependencies]\nshared={path='../shared'}\n",
        ),
        ("shared", "sharedfixture", ""),
        ("hostlib", "hostfixture", ""),
        ("plain", "", ""),
    ] {
        let link = if links.is_empty() {
            String::new()
        } else {
            format!("links={links:?}\n")
        };
        write(
            root,
            &format!("{name}/Cargo.toml"),
            format!("[package]\nname={name:?}\nversion='0.1.0'\nedition='2024'\n{link}{extra}"),
        )?;
        write(root, &format!("{name}/src/lib.rs"), "pub fn f() {}")?;
        write(root, &format!("{name}/build.rs"), "fn main() {}")?;
    }
    Ok(())
}

fn configuration(host: &str, target: &str) -> Result<String> {
    let common = |triple: &str| {
        format!(
            r#"
[target.{triple}.afixture]
rustc-link-search=["native=/a-first","native=/a-first","native=/a-second"]
[target.{triple}.zfixture]
rustc-link-search=["native=/z-first"]
[target.{triple}.targetfixture]
rustc-link-search=["native=/target-only"]
token="NORMAL"
"#
        )
    };
    let mut result = format!(
        r#"
[target.{host}.hostfixture]
rustc-link-search=["native=/host-only"]
[target.{host}.sharedfixture]
rustc-link-search=["native=/shared-host"]
token="HOST"
hostonly="HOST-ONLY"
{}"#,
        common(host)
    );
    if host != target {
        write!(
            result,
            r#"
[target.{target}.sharedfixture]
rustc-link-search=["native=/shared-target"]
token="TARGET"
targetonly="TARGET-ONLY"
{}"#,
            common(target)
        )?;
    }
    Ok(result)
}

fn assert_native_paths(command: &CommandSpec, expected: &[&str]) {
    let paths = command
        .arguments
        .windows(2)
        .filter(|pair| pair[0] == b"-L" && pair[1].starts_with(b"native="))
        .map(|pair| &pair[1][7..])
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        expected
            .iter()
            .map(|path| path.as_bytes())
            .collect::<Vec<_>>()
    );
}

fn package_name(command: &CommandSpec) -> Result<&str> {
    Ok(std::str::from_utf8(
        command
            .environment
            .get(b"CARGO_PKG_NAME".as_slice())
            .context("missing package name")?,
    )?)
}

fn assert_compiler(command: &CommandSpec, cross: bool) -> Result<()> {
    let package = package_name(command)?;
    let script = command
        .arguments
        .windows(2)
        .any(|pair| pair[0] == b"--crate-name" && pair[1] == b"build_script_build");
    let shared = if cross && command.arguments.iter().any(|arg| arg == b"--target") {
        "/shared-target"
    } else {
        "/shared-host"
    };
    match (package, script) {
        ("link-domain", true) => assert_native_paths(command, &["/shared-host"]),
        ("link-domain", false) => assert_native_paths(
            command,
            &[
                "/own-root",
                "/a-first",
                "/a-first",
                "/a-second",
                shared,
                "/target-only",
                "/z-first",
            ],
        ),
        ("hostlib" | "macro-dep", false) => assert_native_paths(command, &["/host-only"]),
        ("shared", false) => assert_native_paths(command, &[shared]),
        ("a", false) => {
            assert_native_paths(command, &["/a-first", "/a-first", "/a-second", shared]);
        }
        ("targetlib", false) => assert_native_paths(command, &["/target-only", shared]),
        ("z", false) => assert_native_paths(command, &["/z-first", shared]),
        ("plain", _) => assert_native_paths(command, &[]),
        _ => bail!("unexpected compiler for {package}"),
    }
    Ok(())
}

fn complete_script(
    planner: &Planner<'_>,
    index: usize,
    command: &CommandSpec,
    outputs: &ScriptOutputs,
    cross: bool,
) -> Result<()> {
    let name = package_name(command)?;
    let directives: &[u8] = if name == "link-domain" {
        let value = |key: &str| command.environment.get(key.as_bytes()).map(Vec::as_slice);
        assert_eq!(
            value("DEP_SHAREDFIXTURE_TOKEN"),
            Some(if cross {
                b"TARGET".as_slice()
            } else {
                b"HOST".as_slice()
            })
        );
        assert_eq!(value("DEP_TARGETFIXTURE_TOKEN"), Some(b"NORMAL".as_slice()));
        assert_eq!(value("DEP_HOSTFIXTURE_TOKEN"), None);
        assert_eq!(
            value("DEP_SHAREDFIXTURE_HOSTONLY"),
            (!cross).then_some(b"HOST-ONLY".as_slice())
        );
        assert_eq!(
            value("DEP_SHAREDFIXTURE_TARGETONLY"),
            cross.then_some(b"TARGET-ONLY".as_slice())
        );
        b"cargo::rustc-link-search=native=/own-root\n"
    } else {
        assert_eq!(name, "plain");
        b""
    };
    fs::create_dir_all(outputs.tree.as_path())?;
    fs::write(outputs.stdout.as_path(), directives)?;
    fs::write(outputs.stderr.as_path(), b"")?;
    planner.complete(
        index,
        PlanCompletion::BuildScript(sccache_build::ScriptCompletion {
            tree: fs::File::open(outputs.tree.as_path())?,
            stdout: fs::File::open(outputs.stdout.as_path())?,
            stderr: fs::File::open(outputs.stderr.as_path())?,
        }),
    )
}

fn assert_execution(planner: &Planner<'_>, mut ready: BuildGraph, cross: bool) -> Result<()> {
    // Withhold the unrelated script's completion until the root script
    // executes. The root script must not depend on its result.
    let mut held = None;
    let mut root_script_ran = false;
    let mut root_compiled = false;
    while let Some(index) = ready.take_ready() {
        let node = planner.prepare(index)?;
        node.validate()?;
        match &node.action {
            PlanAction::Compile { command } => {
                assert_compiler(command, cross)?;
                root_compiled |= command
                    .arguments
                    .windows(2)
                    .any(|pair| pair[0] == b"--crate-name" && pair[1] == b"link_domain");
                planner.complete(index, PlanCompletion::Finished)?;
            }
            PlanAction::BuildScript { command, outputs } => {
                if package_name(command)? == "plain" && !root_script_ran {
                    held = Some((index, node));
                    continue;
                }
                complete_script(planner, index, command, outputs, cross)?;
                if package_name(command)? == "link-domain" {
                    root_script_ran = true;
                    if let Some((held_index, held_node)) = held.take() {
                        let PlanAction::BuildScript { command, outputs } = held_node.action else {
                            bail!("held non-script action");
                        };
                        complete_script(planner, held_index, &command, &outputs, cross)?;
                        ready.complete(held_index)?;
                    }
                }
            }
            _ => planner.complete(index, PlanCompletion::Finished)?,
        }
        ready.complete(index)?;
    }
    assert!(
        root_script_ran,
        "unrelated script prevented root script execution"
    );
    assert!(root_compiled);
    assert!(ready.is_complete());
    Ok(())
}

#[test]
fn link_directives_follow_cargo_dependency_domains_and_order() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    fixture(&root)?;
    let mut settings = Settings::default();
    let host = crate::CompilerIdentity::discover(&root, None, None)?
        .platforms(None, &settings)?
        .host
        .triple;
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
    let alternate = if host == "x86_64-unknown-linux-musl" {
        "wasm32-unknown-unknown"
    } else {
        "x86_64-unknown-linux-musl"
    };
    for target in [None, Some(OsStr::new(alternate))] {
        let cross = target.is_some();
        let config = configuration(&host, if cross { alternate } else { &host })?;
        settings.document = toml::from_str(&config)?;
        let toolchain =
            crate::CompilerIdentity::discover(&root, None, None)?.platforms(target, &settings)?;
        let graph = fixture_graph(&root, &workspace, &toolchain)?;
        let options = PlanOptions {
            mode: Mode::Check,
            ..PlanOptions::default()
        };
        let intermediate = root.join(if cross { "cross" } else { "native" });
        let (planner, readiness) = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &options,
            intermediate,
            root.join("target"),
        )?
        .lower()?;
        assert_execution(&planner, readiness, cross)?;
    }
    Ok(())
}
