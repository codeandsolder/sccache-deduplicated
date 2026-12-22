//! Cargo command aliases expand to argument vectors, never shell commands.
use super::{Mode, RustBuildArgs, cargo_inspect};
use anyhow::{Context, Result, bail, ensure};
use clap::ValueEnum as _;
use sccache_rust_build::Settings;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    os::unix::process::ExitStatusExt as _,
    path::{Path, PathBuf},
};
use toml::Value;

fn command_index(args: &[OsString]) -> Option<usize> {
    let mut i = 1;
    if args.get(i)?.to_str()?.starts_with('+') {
        i += 1;
    }
    while let Some(arg) = args.get(i)?.to_str() {
        if !arg.starts_with('-') {
            return Some(i);
        }
        if arg == "--" {
            return None;
        }
        // Values of the launcher's selectors are not subcommands. Leave
        // unsupported options to the normal CLI error path.
        i += match arg {
            "-Z"
            | "--managed-installation"
            | "--toolchain"
            | "--toolchain-root"
            | "--import-root"
            | "--manifest-path"
            | "--destination-artifacts"
            | "--target-dir"
            | "--target"
            | "--profile"
            | "--rustc"
            | "--color"
            | "-j"
            | "--jobs" => 2,
            _ => 1,
        };
    }
    None
}

fn reserved(name: &str) -> bool {
    Mode::from_str(name, false).is_ok()
        || matches!(
            name,
            "add"
                | "bench"
                | "config"
                | "fetch"
                | "git-checkout"
                | "help"
                | "info"
                | "init"
                | "install"
                | "locate-project"
                | "login"
                | "logout"
                | "new"
                | "owner"
                | "package"
                | "pkgid"
                | "publish"
                | "read-manifest"
                | "remove"
                | "report"
                | "rustc"
                | "rustdoc"
                | "search"
                | "tree"
                | "uninstall"
                | "vendor"
                | "verify-project"
                | "version"
                | "yank"
        )
}

fn alias(
    settings: &Settings,
    name: &str,
    getenv: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<Vec<OsString>>> {
    let key = format!("CARGO_ALIAS_{}", name.replace('-', "_").to_uppercase());
    let value_os = getenv(&key);
    let env = value_os
        .as_deref()
        .map(|s| s.to_str().context("non-UTF-8 Cargo alias"))
        .transpose()?;
    let value = settings
        .document
        .get("alias")
        .and_then(Value::as_table)
        .and_then(|a| a.get(name));
    let words = |s: &str| s.split_whitespace().map(OsString::from).collect::<Vec<_>>();
    let replacement = match (value, env) {
        (Some(Value::Array(items)), env) => {
            let mut list = items
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(OsString::from)
                        .context("Cargo alias array requires strings")
                })
                .collect::<Result<Vec<_>>>()?;
            if let Some(extra) = env {
                list.extend(words(extra));
            }
            list
        }
        (None | Some(Value::String(_)), Some(s)) => words(s),
        (Some(Value::String(s)), None) => words(s),
        (Some(_), _) => bail!("invalid Cargo alias {name}"),
        (None, None) => {
            let target = match name {
                "b" => "build",
                "c" => "check",
                "d" => "doc",
                "r" => "run",
                "t" => "test",
                "rm" => "remove",
                _ => return Ok(None),
            };
            vec![target.into()]
        }
    };
    ensure!(!replacement.is_empty(), "empty Cargo alias {name}");
    Ok(Some(replacement))
}

fn expand(
    args: &mut Vec<OsString>,
    load: impl FnOnce() -> Result<Settings>,
    getenv: impl Fn(&str) -> Option<OsString>,
) -> Result<()> {
    let Some(mut i) = command_index(args) else {
        return Ok(());
    };
    let Some(name) = args[i].to_str() else {
        return Ok(());
    };
    if reserved(name) {
        return Ok(());
    }
    let settings = load()?;
    let mut visited = BTreeSet::new();
    loop {
        let name = args[i].to_str().context("non-UTF-8 Cargo alias name")?;
        if reserved(name) {
            break;
        }
        let Some(replacement) = alias(&settings, name, &getenv)? else {
            break;
        };
        ensure!(
            visited.insert(name.to_owned()),
            "recursive Cargo alias {name}"
        );
        let mut expansion = vec![args[0].clone()];
        expansion.extend(replacement);
        ensure!(
            !expansion[1].to_str().is_some_and(|s| s.starts_with('+')),
            "toolchain selection is not a Cargo alias option"
        );
        for word in expansion.iter().skip(1).take_while(|w| *w != "--") {
            let option = word.to_str().unwrap_or("").split('=').next().unwrap_or("");
            ensure!(
                !matches!(
                    option,
                    "--rustc"
                        | "--toolchain-root"
                        | "--managed-installation"
                        | "--import-root"
                        | "--destination-artifacts"
                        | "--toolchain"
                ),
                "native launcher selector is not a Cargo alias option: {option}"
            );
        }
        let next = command_index(&expansion).context("Cargo alias requires a subcommand")?;
        args.splice(i..=i, expansion.into_iter().skip(1));
        i += next - 1;
    }
    Ok(())
}

pub(super) fn expand_invocation(args: &mut Vec<OsString>) -> Result<()> {
    expand(
        args,
        || {
            let cwd = std::env::current_dir()?;
            let home = std::env::var_os("CARGO_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".cargo")));
            Settings::load(&cwd, home.as_deref())
        },
        |key| std::env::var_os(key),
    )
}

pub(super) fn config_get(args: &mut Vec<OsString>) -> Result<bool> {
    let Some(i) = command_index(args) else {
        return Ok(false);
    };
    if args[i] != "config" {
        return Ok(false);
    }
    let suffix = &args[i + 1..];
    ensure!(
        suffix == ["get", "--format=json"] || suffix == ["get", "--format", "json"],
        "only read-only config get --format=json is supported"
    );
    let mut cursor = 1;
    let mut unstable = None;
    while cursor < i {
        match args[cursor].to_str() {
            Some("-Z")
                if args
                    .get(cursor + 1)
                    .is_some_and(|v| v == "unstable-options") =>
            {
                unstable = Some(cursor..cursor + 2);
                cursor += 2;
            }
            Some("-Zunstable-options") => {
                unstable = Some(cursor..cursor + 1);
                cursor += 1;
            }
            Some("--managed-installation" | "--toolchain" | "--import-root") => cursor += 2,
            Some("--offline" | "--frozen") => cursor += 1,
            Some(s) if cursor == 1 && s.starts_with('+') => cursor += 1,
            _ => bail!("unsupported option for read-only Cargo configuration"),
        }
    }
    let range = unstable.context("Cargo config get requires -Z unstable-options")?;
    args.truncate(i + 1);
    args.drain(range);
    Ok(true)
}

pub(super) fn inspect(args: &RustBuildArgs, cwd: &Path, import: Option<&Path>) -> Result<i32> {
    let installation = cargo_inspect::installation(args, cwd, import)?;
    let mut cmd = cargo_inspect::command(installation.root())?;
    if let Some(home) = import {
        cmd.env("CARGO_HOME", home);
    }
    // Preserve Cargo's own redaction and exit status; do not capture or log its output.
    let status = cmd
        .args(["-Z", "unstable-options", "config", "get", "--format=json"])
        .status()?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::ffi::OsStringExt as _};

    fn argv(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn hierarchical_aliases_preserve_real_program_arguments() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let home = root.join("cargo-home");
        let project = root.join("project");
        fs::create_dir(&home)?;
        fs::create_dir_all(project.join(".cargo"))?;
        fs::write(
            home.join("config.toml"),
            "[alias]\nxtask = 'wrong'\nchain = ['run']\n",
        )?;
        fs::write(
            project.join(".cargo/config"),
            r#"
[alias]
xtask = "run --package xtask --"
qa = "xtask golden"
chain = ["--", "two words", "$(no shell)", ""]
quoting = 'run -- "two words"'
"#,
        )?;
        fs::write(project.join(".cargo/config.toml"), "[alias]\nxtask='bad'\n")?;
        let run = |words: &[&str], env: &[(&str, &str)]| -> Result<Vec<OsString>> {
            let mut args = argv(words);
            expand(
                &mut args,
                || Settings::load(&project, Some(&home)),
                |name| {
                    env.iter()
                        .find(|(k, _)| *k == name)
                        .map(|(_, v)| OsString::from(v))
                },
            )?;
            Ok(args)
        };
        assert_eq!(
            run(&["cargo", "+nightly", "--offline", "qa", "verify"], &[])?,
            argv(&[
                "cargo",
                "+nightly",
                "--offline",
                "run",
                "--package",
                "xtask",
                "--",
                "golden",
                "verify"
            ])
        );
        assert_eq!(
            run(
                &["cargo", "chain", "final"],
                &[("CARGO_ALIAS_CHAIN", "env words")]
            )?,
            argv(&[
                "cargo",
                "run",
                "--",
                "two words",
                "$(no shell)",
                "",
                "env",
                "words",
                "final"
            ])
        );
        assert_eq!(
            run(
                &["cargo", "xtask"],
                &[("CARGO_ALIAS_XTASK", "check --locked")]
            )?,
            argv(&["cargo", "check", "--locked"])
        );
        assert_eq!(
            run(&["cargo", "quoting"], &[])?,
            argv(&["cargo", "run", "--", "\"two", "words\""])
        );
        assert_eq!(run(&["cargo", "c"], &[])?, argv(&["cargo", "check"]));
        let raw = OsString::from_vec(vec![0xff, b'a']);
        let mut bytes = argv(&["cargo", "xtask"]);
        bytes.push(raw.clone());
        expand(
            &mut bytes,
            || Settings::load(&project, Some(&home)),
            |_| None,
        )?;
        assert_eq!(bytes.last(), Some(&raw));
        Ok(())
    }

    #[test]
    fn builtins_do_not_load_aliases_and_cycles_do_not_dispatch() -> Result<()> {
        for name in ["check", "run", "publish", "config", "tree"] {
            let mut args = argv(&["cargo", name]);
            expand(
                &mut args,
                || bail!("should not read aliases for a built-in"),
                |_| None,
            )?;
            assert_eq!(args, argv(&["cargo", name]));
        }
        let temp = tempfile::tempdir()?;
        let dot = temp.path().join(".cargo");
        fs::create_dir(&dot)?;
        fs::write(
            dot.join("config.toml"),
            r#"
[alias]
a = "b2"
b2 = "a"
bad = "check --rustc=local"
empty = []
"#,
        )?;
        for (command, error) in [("a", "recursive"), ("bad", "selector"), ("empty", "empty")] {
            let mut args = argv(&["cargo", command]);
            let result = expand(&mut args, || Settings::load(temp.path(), None), |_| None);
            assert!(result.unwrap_err().to_string().contains(error));
        }
        Ok(())
    }

    #[test]
    fn config_inspection_accepts_only_the_read_only_query() -> Result<()> {
        let mut args = argv(&[
            "cargo",
            "+nightly",
            "--offline",
            "--managed-installation",
            "/leased",
            "-Z",
            "unstable-options",
            "config",
            "get",
            "--format=json",
        ]);
        config_get(&mut args)?;
        assert_eq!(
            args,
            argv(&[
                "cargo",
                "+nightly",
                "--offline",
                "--managed-installation",
                "/leased",
                "config"
            ])
        );
        for tail in [
            vec!["config", "get", "--format=json"],
            vec!["-Zsomething", "config", "get", "--format=json"],
            vec!["-Zunstable-options", "config", "set", "foo", "bar"],
            vec![
                "-Zunstable-options",
                "config",
                "get",
                "--format=json",
                "--show-origin",
            ],
        ] {
            let mut args = argv(&["cargo"]);
            args.extend(argv(&tail));
            assert!(config_get(&mut args).is_err());
        }
        let mut program = argv(&[
            "cargo",
            "run",
            "--",
            "-Z",
            "unstable-options",
            "config",
            "get",
            "--format=json",
        ]);
        let unchanged = program.clone();
        config_get(&mut program)?;
        assert_eq!(program, unchanged);
        Ok(())
    }
}
