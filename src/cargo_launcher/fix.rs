//! Cargo's fix proxy mutates source on the submitting host, but each
//! compiler invocation must still pass through the managed action cache.
use super::command_index;
use anyhow::{Context, Result};
use std::{ffi::OsString, path::Path, process::Command};

const RUSTC_WRAPPER: &str = "/usr/local/libexec/sccache-client";
const FIX_RUSTC: &str = "/usr/local/libexec/sccache-fix-rustc";
const FIX_CLIPPY: &str = "/usr/local/libexec/sccache-fix-clippy";
const CLIPPY_SEPARATOR: &str = "__CLIPPY_HACKERY__";

pub(super) struct FixInvocation {
    pub(super) cargo: Vec<OsString>,
    command: usize,
    clippy: Option<String>,
}

impl FixInvocation {
    /// Stock cargo-clippy implements --fix by selecting cargo fix, setting
    /// the workspace driver, and passing lint flags via CLIPPY_ARGS.
    /// Keep Cargo's own fix proxy, not a local imitation of rustfix.
    pub(super) fn parse(args: &[OsString]) -> Result<Option<Self>> {
        let Some(command) = command_index(args) else {
            return Ok(None);
        };
        let suffix = &args[command + 1..];
        let options = suffix.iter().take_while(|arg| *arg != "--");
        if options.clone().any(|arg| {
            matches!(
                arg.to_str(),
                Some(
                    "-h" | "--help" | "-V" | "--version" | "--list" | "--explain" | "--unit-graph"
                )
            )
        }) {
            return Ok(None);
        }
        match args[command].to_str() {
            Some("fix") => Ok(Some(Self {
                cargo: args.to_vec(),
                command,
                clippy: None,
            })),
            Some("clippy") if options.clone().any(|arg| arg == "--fix") => {
                let mut cargo = args[..command].to_vec();
                cargo.push("fix".into());
                let mut clippy = String::new();
                let mut no_deps = false;
                let mut lint_args = false;
                for arg in suffix {
                    if lint_args {
                        let arg = arg.to_str().context("non-UTF-8 Clippy lint argument")?;
                        no_deps |= arg == "--no-deps";
                        clippy.push_str(arg);
                        clippy.push_str(CLIPPY_SEPARATOR);
                    } else {
                        match arg.to_str() {
                            Some("--") => lint_args = true,
                            Some("--fix") => {}
                            Some("--no-deps") => {
                                no_deps = true;
                                clippy.push_str("--no-deps");
                                clippy.push_str(CLIPPY_SEPARATOR);
                            }
                            _ => cargo.push(arg.clone()),
                        }
                    }
                }
                if !no_deps {
                    clippy.push_str("--no-deps");
                    clippy.push_str(CLIPPY_SEPARATOR);
                }
                Ok(Some(Self {
                    cargo,
                    command,
                    clippy: Some(clippy),
                }))
            }
            _ => Ok(None),
        }
    }

    /// The pinned Cargo implements fix with the Check intent and the same
    /// compilation selectors as check. Edition migration alone expands the
    /// default target filter to all targets. Never run fix for discovery:
    /// even manifest migration can edit the source before compilation.
    pub(super) fn graph_args(&self) -> Vec<OsString> {
        let mut graph = Vec::with_capacity(self.cargo.len() + 1);
        let mut edition = false;
        let mut explicit_target = false;
        let mut args = self.cargo.iter().enumerate().peekable();
        while let Some((index, arg)) = args.next() {
            if index == self.command {
                graph.push("check".into());
                continue;
            }
            // Cargo fix deliberately ignores -Zavoid-dev-deps when opening
            // the workspace. Its check projection must ignore it as well,
            // including the split and clustered short-option spellings.
            if let Some(shorts) = arg.to_str().and_then(|v| v.strip_prefix('-'))
                && !shorts.starts_with('-')
                && let Some((offset, 'Z')) =
                    shorts.char_indices().find(|(_, c)| matches!(c, 'C' | 'Z'))
            {
                let (prefix, option) = shorts.split_at(offset);
                let option = &option[1..];
                let separate = option.is_empty();
                let avoid = if separate {
                    args.peek()
                        .is_some_and(|(_, next)| *next == "avoid-dev-deps")
                } else {
                    option == "avoid-dev-deps"
                };
                if avoid {
                    if separate {
                        args.next();
                    }
                    if !prefix.is_empty() {
                        graph.push(format!("-{prefix}").into());
                    }
                    continue;
                }
            }
            match arg.to_str() {
                Some("--edition" | "--edition-idioms") => edition = true,
                Some("--broken-code" | "--allow-no-vcs" | "--allow-dirty" | "--allow-staged") => {}
                _ => {
                    let flag = arg.to_str().and_then(|arg| arg.split('=').next());
                    explicit_target |= matches!(
                        flag,
                        Some(
                            "--lib"
                                | "--bins"
                                | "--bin"
                                | "--examples"
                                | "--example"
                                | "--tests"
                                | "--test"
                                | "--benches"
                                | "--bench"
                                | "--all-targets"
                        )
                    );
                    graph.push(arg.clone());
                }
            }
        }
        if edition && !explicit_target {
            graph.push("--all-targets".into());
        }
        graph
    }

    /// Cargo's primary-unit fix proxy does not use RUSTC_WRAPPER. It
    /// invokes RUSTC_WORKSPACE_WRAPPER itself, so that entrypoint must route
    /// to the same daemon. Non-primary units retain the outer wrapper.
    pub(super) fn configure(&self, command: &mut Command) -> Result<()> {
        let workspace = if self.clippy.is_some() {
            FIX_CLIPPY
        } else {
            FIX_RUSTC
        };
        for path in [RUSTC_WRAPPER, workspace] {
            anyhow::ensure!(
                Path::new(path).is_file(),
                "missing managed Cargo fix compiler router {path}"
            );
        }
        command
            .env("RUSTC_WRAPPER", RUSTC_WRAPPER)
            .env("RUSTC_WORKSPACE_WRAPPER", workspace);
        if let Some(clippy) = &self.clippy {
            command.env("CLIPPY_ARGS", clippy);
        } else {
            command.env_remove("CLIPPY_ARGS");
        }
        Ok(())
    }
}
