//! Cargo tree is inspection, not a local build. Let the selected Cargo
//! implement dependency selection, repeated nodes, formatting and license data.
use super::RustBuildArgs;
use clap::Args;
use std::process::Command;

#[derive(Args, Debug, Default, PartialEq, Eq)]
pub(super) struct TreeOptions {
    /// Dependency kinds to display, as accepted by the selected Cargo.
    #[arg(short = 'e', long)]
    edges: Vec<String>,
    #[arg(long)]
    prefix: Option<String>,
    #[arg(short = 'f', long)]
    format: Option<String>,
    #[arg(long)]
    depth: Option<String>,
    #[arg(long)]
    charset: Option<String>,
    #[arg(long)]
    prune: Vec<String>,
    #[arg(short = 'i', long, num_args = 0..=1, default_missing_value = "")]
    invert: Vec<String>,
    #[arg(short = 'd', long)]
    duplicates: bool,
    #[arg(long)]
    no_dedupe: bool,
}

impl TreeOptions {
    pub(super) fn append(&self, cmd: &mut Command, args: &RustBuildArgs) {
        for (flag, values) in [
            ("--edges", &self.edges),
            ("--prune", &self.prune),
            ("--package", &args.packages),
            ("--exclude", &args.exclude),
        ] {
            for value in values {
                cmd.arg(flag).arg(value);
            }
        }
        for (flag, value) in [
            ("--prefix", self.prefix.as_deref()),
            ("--format", self.format.as_deref()),
            ("--depth", self.depth.as_deref()),
            ("--charset", self.charset.as_deref()),
        ] {
            if let Some(value) = value {
                cmd.arg(flag).arg(value);
            }
        }
        for value in &self.invert {
            cmd.arg("--invert");
            if !value.is_empty() {
                cmd.arg(value);
            }
        }
        for (enabled, flag) in [
            (args.workspace, "--workspace"),
            (self.no_dedupe, "--no-dedupe"),
            (self.duplicates, "--duplicates"),
        ] {
            if enabled {
                cmd.arg(flag);
            }
        }
        if let Some(target) = &args.target {
            cmd.arg("--target").arg(target);
        }
    }
}
