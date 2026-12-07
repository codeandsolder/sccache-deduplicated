//! Rustc incremental sessions are advisory execution inputs. Their contents
//! never participate in exact result identity or the delivered output manifest.
use crate::{ContentId, ExecutionSpec, identity::typed_digest};
use anyhow::{Context, Result, ensure};

/// Private, worker-owned namespace used for rustc's incremental session root.
pub const RUST_INCREMENTAL_DIRECTORY: &str = "/tmp/sccache-rust-incremental";
/// The frontend selects the private session with an ordinary rustc option.
pub const RUST_INCREMENTAL_ARGUMENT: &str = "-Cincremental=/tmp/sccache-rust-incremental";

impl ExecutionSpec {
    pub(crate) fn rust_incremental_enabled(&self) -> bool {
        self.command
            .arguments
            .first()
            .is_some_and(|arg| arg == RUST_INCREMENTAL_ARGUMENT.as_bytes())
    }

    /// Identify compatible Rust incremental sessions, without identifying
    /// the current source, dependency bytes or candidate snapshot.
    ///
    /// # Errors
    /// The reserved session argument conflicts with a declared path or the
    /// command has no complete compiler toolchain layer.
    pub fn rust_incremental_family(&self) -> Result<Option<ContentId>> {
        if !self.rust_incremental_enabled() {
            return Ok(None);
        }
        let command = &self.command;
        let mut arguments = command.arguments.iter().skip(1).map(Vec::as_slice);
        let mut stable = Vec::with_capacity(command.arguments.len());
        while let Some(argument) = arguments.next() {
            if argument == RUST_INCREMENTAL_ARGUMENT.as_bytes() {
                anyhow::bail!("duplicate native incremental session");
            }
            // External artifact filenames may change with their contents.
            // Rustc validates the current crate metadata against the seed.
            // Retain the binding name and modifiers, not the physical file.
            let external = if argument == b"--extern" {
                arguments.next()
            } else {
                argument.strip_prefix(b"--extern=")
            };
            if let Some(external) = external {
                stable.push(b"--extern".as_slice());
                stable.push(
                    external
                        .split(|&byte| byte == b'=')
                        .next()
                        .unwrap_or(external),
                );
            } else {
                stable.push(argument);
            }
        }
        let executable = command.executable.as_bytes();
        let driver = executable
            .rsplit(|&byte| byte == b'/')
            .next()
            .unwrap_or(executable);
        ensure!(
            matches!(driver, b"rustc" | b"clippy-driver"),
            "private incremental session requires a Rust compiler"
        );
        let directory = RUST_INCREMENTAL_DIRECTORY.as_bytes();
        let overlaps = |path: &crate::BuildPath| {
            path.within(directory)
                || directory
                    .strip_prefix(path.as_bytes())
                    .is_some_and(|suffix| suffix.starts_with(b"/"))
        };
        ensure!(
            !self.outputs.values().any(|output| overlaps(&output.path))
                && !self.scratch.iter().any(overlaps)
                && !self.mounts.keys().any(overlaps),
            "private incremental session conflicts with declared filesystem paths"
        );
        let toolchain = self
            .root
            .recipe
            .layers
            .first()
            .filter(|layer| layer.source.is_none() && layer.destination.is_none())
            .context("incremental session requires a complete toolchain layer")?;
        Ok(Some(ContentId(typed_digest(
            b"sccache-rust-incremental-family-v1\0",
            &(
                self.platform,
                toolchain.tree,
                &command.executable,
                &command.cwd,
                command.umask,
                stable,
                &command.environment,
            ),
        )?)))
    }
}
