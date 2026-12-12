//! Use the selected Nextest itself to forward Cargo's exact unit graph.
//! In particular, do not reconstruct its package selection or recorded rerun
//! scope from a partial copy of `CargoBuildScopeOptions`.
use super::{
    Discovery, Graph, Inspection, Selectors, nextest_builds, nextest_command_index, query_output,
    selector_value,
};
use anyhow::{Context, Result};
use std::{ffi::OsString, os::unix::ffi::OsStrExt};

/// Turn a Nextest command into a graph-only query. A unit graph has no test
/// binaries, so no-run prevents test execution and run-record publication.
/// Archive creation has the same Cargo test build as list; use list to avoid
/// creating an empty archive as a side effect of discovery.
fn graph_args(args: &[OsString], command: usize, selected: &Selectors) -> Result<Vec<OsString>> {
    let subcommand = nextest_command_index(args, command).context("missing Nextest subcommand")?;
    let archive = args[subcommand] == "archive";
    let list = archive || args[subcommand] == "list";
    let mut query = Vec::new();
    let mut remaining = args.iter().enumerate();
    while let Some((index, arg)) = remaining.next() {
        if arg == "--" {
            // Test arguments cannot affect the compilation graph.
            break;
        }
        if index == subcommand && archive {
            query.push("list".into());
            continue;
        }
        // Consume complete options using the same selector grammar as the
        // directory adapter. An operand named --no-fail-fast is not a switch.
        let operand = match selector_value(arg) {
            Some((_, None)) => Some(
                remaining
                    .next()
                    .context("missing Nextest option operand")?
                    .1,
            ),
            _ => None,
        };
        let name = arg
            .as_bytes()
            .split(|byte| *byte == b'=')
            .next()
            .unwrap_or_default();
        let omit = index > command
            && if archive {
                matches!(
                    name,
                    b"--archive-file" | b"--archive-format" | b"--zstd-level" | b"--zstd-long"
                )
            } else if !list {
                // Nextest rejects these runner-only options with --no-run.
                matches!(
                    name,
                    b"--fail-fast"
                        | b"--ff"
                        | b"--no-fail-fast"
                        | b"--nff"
                        | b"--max-fail"
                        | b"--debugger"
                        | b"--tracer"
                )
            } else {
                false
            };
        if !omit {
            query.push(arg.clone());
            query.extend(operand.cloned());
        }
    }
    if archive {
        query.extend(["--list-type".into(), "binaries-only".into()]);
    } else if !list && !selected.no_run {
        query.push("--no-run".into());
    }
    query.extend([
        "-Zunstable-options".into(),
        "--unit-graph".into(),
        "--cargo-message-format=json".into(),
    ]);
    Ok(query)
}

pub(super) fn plan(args: &[OsString], command: usize) -> Result<Option<Discovery>> {
    let Some(mut selected) =
        Selectors::scan(args).filter(|selected| selected.inspection != Inspection::Informational)
    else {
        return Ok(None);
    };
    if !nextest_builds(args, command, &selected) {
        return Ok(None);
    }
    selected.anchor_nextest_metadata()?;
    let graph = graph_args(args, command, &selected)?;
    let (metadata, config) = selected.queries(std::ffi::OsStr::new("nextest"));
    Ok(Some(Discovery {
        graph,
        metadata,
        config,
        features: selected.features,
    }))
}

pub(super) fn graph(args: Vec<OsString>) -> Result<Graph> {
    // Nextest forwards Cargo's unit graph before any of its own output.
    // list may append a separate JSON inventory or a human-readable report.
    // Decode the first complete Cargo JSON value, not the inventory.
    let output = query_output(args)?;
    serde_json::Deserializer::from_slice(&output)
        .into_iter::<Graph>()
        .next()
        .context("Nextest did not forward a Cargo unit graph")?
        .context("decode forwarded Nextest Cargo unit graph")
}
