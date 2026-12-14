//! Legacy stock Cargo invocation policy. Build ownership lives in `build_namespace`.

#[cfg(feature = "dist-client")]
use crate::build_namespace::with_build_namespace;
use crate::build_namespace::{ProcessLease, ScratchLayout, ScratchLease, scratch_base};
use anyhow::{Context, Result, ensure};
use std::{
    env,
    ffi::{OsStr, OsString},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        process::{CommandExt, ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

mod fix;
mod publication;
mod retained;

mod destination;
pub mod runtime_profile;

impl ScratchLease {
    #[cfg(any(feature = "dist-client", test))]
    fn configure_build_directory(
        &self,
        command: &mut Command,
        args: &mut Vec<OsString>,
    ) -> Result<()> {
        let intermediates = self.root().join("intermediates");
        match self.layout {
            ScratchLayout::Unique => {
                command.env(
                    "CARGO_BUILD_BUILD_DIR",
                    intermediates.join("{workspace-path-hash}"),
                );
            }
            ScratchLayout::RuntimePrimary => {
                // Cargo's CLI config wins over its environment for this
                // invocation only. Stock recursive Cargo and external Cargo
                // subcommands inherit the workspace-partitioned template.
                // No ancestor-directory config is installed in the runtime.
                command.env(
                    "CARGO_BUILD_BUILD_DIR",
                    primary_nested_directory(&intermediates),
                );
                let primary = primary_build_directory(&intermediates);
                let primary = primary
                    .to_str()
                    .context("non-Unicode primary Cargo directory")?;
                let end = runtime_profile::config_argument_end(args)?;
                runtime_profile::insert_config(
                    args,
                    end,
                    format!("build.build-dir={}", toml::Value::String(primary.into())).into(),
                    runtime_profile::ConfigPriority::Default,
                );
            }
        }
        Ok(())
    }
}

fn rustup_output(args: &[&OsStr]) -> Result<Vec<u8>> {
    let output = Command::new("rustup").args(args).output()?;
    ensure!(
        output.status.success(),
        "rustup {} failed: {}",
        args.first()
            .copied()
            .unwrap_or_else(|| OsStr::new(""))
            .to_string_lossy(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn toolchain(args: &mut Vec<OsString>) -> Result<OsString> {
    if let Some(first) = args.first()
        && let Some(name) = first.as_bytes().strip_prefix(b"+")
    {
        ensure!(!name.is_empty(), "empty Rust toolchain selection");
        let name = OsString::from_vec(name.to_vec());
        args.remove(0);
        return Ok(name);
    }
    let output = rustup_output(&[OsStr::new("show"), OsStr::new("active-toolchain")])?;
    let name = output
        .split(u8::is_ascii_whitespace)
        .next()
        .filter(|name| !name.is_empty())
        .context("rustup did not report an active toolchain")?;
    Ok(OsString::from_vec(name.to_vec()))
}

fn cargo_command(mut args: Vec<OsString>, scratch: Option<&ScratchLease>) -> Result<Command> {
    let toolchain = toolchain(&mut args)?;
    let path = rustup_output(&[
        OsStr::new("which"),
        OsStr::new("--toolchain"),
        &toolchain,
        OsStr::new("cargo"),
    ])?;
    let path = PathBuf::from(OsString::from_vec(
        path.strip_suffix(b"\n").unwrap_or(&path).to_vec(),
    ));
    ensure!(
        path.is_absolute(),
        "rustup returned a nonabsolute Cargo path"
    );
    // The site rustup launcher intercepts only the literal "cargo" command.
    // Passing rustup's resolved binary path both avoids recursion and lets
    // rustup establish the correct toolchain for rustc and nested commands.
    let mut command = Command::new("rustup");
    command.arg("run").arg(toolchain).arg(path);
    #[cfg(any(feature = "dist-client", test))]
    if let Some(scratch) = scratch {
        scratch.configure_build_directory(&mut command, &mut args)?;
    }
    #[cfg(not(any(feature = "dist-client", test)))]
    let _ = scratch;
    command.args(args);
    Ok(command)
}

/// Locate a command after Cargo's global options (including their operands).
fn command_index(args: &[OsString]) -> Option<usize> {
    command_index_with_directory(args, |_| {})
}

/// Share the global-option scan with callers that need Cargo's effective cwd.
fn command_index_with_directory(
    args: &[OsString],
    mut directory: impl FnMut(&OsStr),
) -> Option<usize> {
    let mut index = usize::from(
        args.first()
            .and_then(|a| a.to_str())
            .is_some_and(|a| a.starts_with('+')),
    );
    while let Some(value) = args.get(index)?.to_str() {
        if value == "--" {
            return None;
        }
        if !value.starts_with('-') {
            return Some(index);
        }
        if matches!(value, "--config" | "--color") {
            index += 1;
        } else if let Some(shorts) = value.strip_prefix('-').filter(|s| !s.starts_with('-')) {
            // In a short-option cluster, -C/-Z consume the remainder or the
            // next argv element; a value must not be mistaken for a command.
            if let Some((offset, flag)) =
                shorts.char_indices().find(|(_, c)| matches!(c, 'C' | 'Z'))
            {
                let inline = &shorts[offset + flag.len_utf8()..];
                let operand = if inline.is_empty() {
                    index += 1;
                    args.get(index)?.as_os_str()
                } else {
                    OsStr::new(inline)
                };
                if flag == 'C' {
                    directory(operand);
                }
            }
        }
        index += 1;
    }
    None
}

/// Final outputs and mutable compiler state belong to the same execution
/// transaction. A unique physical target must never leave a retained scope
/// that can only be reused by an invocation that has already exited.
struct ExecutionRoots {
    target: PathBuf,
    build: PathBuf,
    nested: PathBuf,
}

fn primary_build_directory(intermediates: &Path) -> PathBuf {
    intermediates.join("primary")
}

fn primary_nested_directory(intermediates: &Path) -> PathBuf {
    intermediates.join("nested/{workspace-path-hash}")
}

impl ScratchLease {
    fn execution_roots(&self) -> ExecutionRoots {
        let intermediates = self.root().join("intermediates");
        let (build, nested) = match self.layout {
            // The complete lease and its private /tmp already belong to this
            // invocation. A workspace hash would change literal OUT_DIR and
            // generated source identities on relocation, and a separate build
            // root would prevent reuse between build and run/test/bench.
            ScratchLayout::RuntimePrimary => (
                primary_build_directory(&intermediates),
                primary_nested_directory(&intermediates),
            ),
            ScratchLayout::Unique => {
                let execution = intermediates.join("execution");
                (
                    execution.join("{workspace-path-hash}"),
                    execution.join("nested/{workspace-path-hash}"),
                )
            }
        };
        ExecutionRoots {
            target: intermediates.join("final"),
            build,
            nested,
        }
    }
}

struct PreparedCommand {
    command: Command,
    publication: Option<publication::Operation>,
}

impl PreparedCommand {
    fn execute(mut self, scratch: Option<&ScratchLease>) -> Result<i32> {
        if let Some(operation) = self.publication {
            return operation.execute(self.command);
        }
        if let Some(scratch) = scratch {
            return execute_leased(scratch, self.command);
        }
        Err(self.command.exec()).context("execute upstream Cargo")
    }
}

fn execution_command(
    mut args: Vec<OsString>,
    scratch: Option<&ScratchLease>,
    execution: Option<&ExecutionRoots>,
) -> Result<PreparedCommand> {
    let inherited = env::var_os("CARGO_BUILD_BUILD_DIR");
    let directory = retained::prepare(
        &mut args,
        scratch.is_some(),
        inherited.as_deref(),
        execution,
    )?;
    if let Some(roots) = execution {
        runtime_profile::ExecutionTarget::select(&args)?
            .context("lost Cargo execution target selection")?
            .rewrite(&mut args, &roots.target);
    }
    let mut command = if let Some(fix) = fix::FixInvocation::parse(&args)? {
        let mut command = cargo_command(fix.cargo.clone(), scratch)?;
        fix.configure(&mut command)?;
        command
    } else {
        cargo_command(args, scratch)?
    };
    directory.configure(&mut command);
    if execution.is_some() {
        // --target-dir owns the current invocation. An inherited environment
        // selector is not authoritative and must not expose the shared final
        // alias to the program or bind a nested Cargo to our private target.
        command.env_remove("CARGO_TARGET_DIR");
        command.env_remove("SCCACHE_CANONICAL_TARGET_ROOT");
    }
    Ok(PreparedCommand {
        command,
        publication: directory.publication,
    })
}

fn exit_code(status: ExitStatus) -> Result<i32> {
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .context("Cargo returned an unknown exit status")
}

/// Retained compile state does not imply shared execution-time final names.
/// Keep an ordinary private filesystem target alive until the runner and all
/// descendants exit, without mounting an intermediate filesystem for callers
/// that deliberately retain their compiler outputs.
fn run_retained(args: Vec<OsString>, executing: bool, layout: ScratchLayout) -> Result<i32> {
    if !executing {
        return execution_command(args, None, None)?.execute(None);
    }
    let mut scratch = ScratchLease::create(&scratch_base(layout)?, layout)?;
    let roots = scratch.execution_roots();
    let result = execution_command(args, None, Some(&roots))?.execute(Some(&scratch));
    scratch.wait_for_descendants()?;
    result
}

fn execute_leased(scratch: &ScratchLease, command: Command) -> Result<i32> {
    exit_code(
        scratch
            .spawn(command)?
            .wait()
            .context("wait for upstream Cargo")?,
    )
}

fn run(layout: Option<ScratchLayout>, args: Vec<OsString>) -> Result<i32> {
    let executing = runtime_profile::ExecutionTarget::select(&args)?.is_some();
    let Some(layout) = layout else {
        return run_retained(args, executing, ScratchLayout::Unique);
    };
    #[cfg(feature = "dist-client")]
    {
        if matches!(layout, ScratchLayout::RuntimePrimary) {
            ensure!(
                Path::new("/run/sccache-runtime-session").is_file(),
                "primary Cargo launcher requires an exclusive managed runtime"
            );
        }
        if env::var_os("CARGO_BUILD_BUILD_DIR").is_some()
            || runtime_profile::uses_persistent_paths(&args)
        {
            // Caller-owned retention and exported inventories use durable
            // publication scopes. Execution always owns its complete lease.
            return run_retained(args, executing, layout);
        }
        with_build_namespace(layout, |namespace| {
            namespace.content()?;
            let scratch = namespace.lease();
            let roots = executing.then(|| scratch.execution_roots());
            execution_command(args, Some(scratch), roots.as_ref())?.execute(Some(scratch))
        })
    }
    #[cfg(not(feature = "dist-client"))]
    {
        let _ = (layout, args);
        anyhow::bail!("Cargo final-only mode requires native distributed compilation")
    }
}

/// The launcher is selected explicitly, before compiler argument parsing.
/// The remainder is opaque Cargo syntax, not a second partial Cargo parser.
pub fn run_if_requested() -> Option<Result<i32>> {
    let mut args = env::args_os().skip(1);
    let flag = args.next()?;
    if matches!(
        flag.to_str(),
        Some(
            "--cargo-destination-record" | "--cargo-destination-list" | "--cargo-destination-exec"
        )
    ) {
        return destination::dispatch(&flag, &args.collect::<Vec<_>>());
    }
    if flag == "--cargo-project-directory" {
        if args.next().as_deref() != Some(OsStr::new("--")) {
            return Some(Err(anyhow::anyhow!(
                "usage: sccache --cargo-project-directory -- [Cargo arguments]"
            )));
        }
        return Some(runtime_profile::project_directory(
            &args.collect::<Vec<_>>(),
        ));
    }
    if flag == "--cargo-runtime-packages" {
        if args.next().as_deref() != Some(OsStr::new("--")) {
            return Some(Err(anyhow::anyhow!(
                "usage: sccache --cargo-runtime-packages -- [Cargo arguments]"
            )));
        }
        return Some(runtime_profile::run(&args.collect::<Vec<_>>()));
    }
    let layout = match flag.to_str()? {
        "--cargo-final" => Some(ScratchLayout::Unique),
        "--cargo-primary" => Some(ScratchLayout::RuntimePrimary),
        "--cargo-all" => None,
        _ => return None,
    };
    if args.next().as_deref() != Some(OsStr::new("--")) {
        return Some(Err(anyhow::anyhow!(
            "usage: sccache {} -- [Cargo arguments]",
            flag.to_string_lossy()
        )));
    }
    Some(run(layout, args.collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn query_build_directory(
        workspace: &Path,
        scratch: Option<&ScratchLease>,
        inherited: Option<&Path>,
        extra: &[OsString],
    ) -> Result<PathBuf> {
        let mut args = vec![
            "metadata".into(),
            "--offline".into(),
            "--no-deps".into(),
            "--format-version".into(),
            "1".into(),
        ];
        args.extend_from_slice(extra);
        let mut command = cargo_command(args, scratch)?;
        command.current_dir(workspace);
        if let Some(inherited) = inherited {
            command.env("CARGO_BUILD_BUILD_DIR", inherited);
        }
        let output = command.output()?;
        ensure!(
            output.status.success(),
            "stock Cargo metadata: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        Ok(PathBuf::from(
            metadata["build_directory"]
                .as_str()
                .context("missing Cargo build directory")?,
        ))
    }

    #[test]
    #[ignore = "requires the pinned stock Cargo and Rustup installation"]
    fn primary_cargo_configuration_is_invocation_scoped() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir()?;
        let primary = ScratchLease::create(root.path(), ScratchLayout::RuntimePrimary)?;
        let independent = ScratchLease::create(root.path(), ScratchLayout::Unique)?;
        let template = primary
            .root()
            .join("intermediates/nested/{workspace-path-hash}");
        let mut directories = Vec::new();
        for name in ["first", "relocated"] {
            let workspace = root.path().join(name);
            fs::create_dir_all(workspace.join("src"))?;
            fs::write(
                workspace.join("Cargo.toml"),
                "[package]\nname = \"lease-oracle\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace]\n",
            )?;
            fs::write(workspace.join("src/lib.rs"), "pub fn example() {}")?;
            directories.push(workspace);
        }
        let mut nested_dirs = Vec::new();
        for workspace in &directories {
            assert_eq!(
                query_build_directory(workspace, Some(&primary), None, &[])?,
                primary.root().join("intermediates/primary")
            );
            let nested = query_build_directory(workspace, None, Some(&template), &[])?;
            assert!(nested.starts_with(primary.root().join("intermediates/nested")));
            nested_dirs.push(nested);
            assert!(
                query_build_directory(workspace, Some(&independent), None, &[])?
                    .starts_with(independent.root().join("intermediates"))
            );
            let explicit = root.path().join("caller-owned");
            let config = format!(
                "build.build-dir={}",
                toml::Value::String(explicit.to_str().context("explicit path")?.into())
            );
            assert_eq!(
                query_build_directory(
                    workspace,
                    Some(&primary),
                    None,
                    &["--config".into(), config.into()]
                )?,
                explicit
            );
        }
        assert_ne!(nested_dirs[0], nested_dirs[1]);

        // Cargo's external-command path does not propagate its own CLI
        // config. The inherited template must still select this lease.
        let bin = root.path().join("bin");
        fs::create_dir(&bin)?;
        let probe = bin.join("cargo-lease-probe");
        fs::write(
            &probe,
            b"#!/bin/sh\nprintf '%s' \"$CARGO_BUILD_BUILD_DIR\"\n",
        )?;
        fs::set_permissions(probe, fs::Permissions::from_mode(0o755))?;
        let paths = env::join_paths(
            std::iter::once(bin).chain(env::split_paths(&env::var_os("PATH").unwrap_or_default())),
        )?;
        let output = cargo_command(vec!["lease-probe".into()], Some(&primary))?
            .env("PATH", paths)
            .current_dir(&directories[0])
            .output()?;
        ensure!(
            output.status.success(),
            "external Cargo subcommand: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, template.as_os_str().as_bytes());
        Ok(())
    }
}
