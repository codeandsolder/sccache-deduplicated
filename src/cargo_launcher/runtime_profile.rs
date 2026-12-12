//! Stock Cargo unit-graph adapter for runtime package discovery.
mod nextest;
mod run;
#[cfg(test)]
mod test_support;

use super::{cargo_command, command_index, fix::FixInvocation};
#[cfg(test)]
use crate::runtime_requirements::DECLARATION;
use crate::runtime_requirements::{
    Requirements, RuntimeConfiguration, active_packages, repository_root,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    io::{self, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct Graph {
    version: u32,
    units: Vec<Unit>,
    roots: Vec<usize>,
}

#[derive(Deserialize)]
struct Unit {
    pkg_id: String,
    features: Vec<String>,
    platform: Option<String>,
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    version: String,
    source: Option<String>,
    manifest_path: PathBuf,
    metadata: serde_json::Value,
}

fn query_output(args: Vec<OsString>) -> Result<Vec<u8>> {
    let output = cargo_command(args, None)?.output()?;
    ensure!(
        output.status.success(),
        "Cargo runtime dependency discovery failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

fn json<T: serde::de::DeserializeOwned>(args: Vec<OsString>) -> Result<T> {
    serde_json::from_slice(&query_output(args)?).context("decode Cargo dependency discovery output")
}

fn graph(args: Vec<OsString>) -> Result<Graph> {
    if command_index(&args).is_some_and(|index| args[index] == "nextest") {
        nextest::graph(args)
    } else {
        json(args)
    }
}

/// Preserve Cargo's actual build selectors for the unit graph. For metadata
/// only retain options which affect the workspace, sources and lock policy;
/// its broader package inventory is joined against the exact unit IDs.
struct Discovery {
    graph: Vec<OsString>,
    metadata: Vec<OsString>,
    config: Vec<OsString>,
    features: Vec<OsString>,
}

// Ask the selected Cargo itself to merge configuration files and CLI
// overrides. Both queries use the same invocation directory and options.
fn queries(
    prefix: Vec<OsString>,
    common: &[OsString],
    manifest: Vec<OsString>,
) -> (Vec<OsString>, Vec<OsString>) {
    let mut metadata = prefix.clone();
    metadata.extend(["metadata".into(), "--format-version=1".into()]);
    metadata.extend(manifest);
    metadata.extend_from_slice(common);
    let mut config = prefix;
    config.extend([
        "config".into(),
        "get".into(),
        "--format=json-value".into(),
        "-Zunstable-options".into(),
    ]);
    config.extend_from_slice(common);
    (metadata, config)
}

#[derive(Deserialize)]
struct CargoConfiguration {
    #[serde(rename = "sccache-runtime")]
    runtime: Option<RuntimeConfiguration>,
}

fn configuration(args: Vec<OsString>) -> Result<Option<RuntimeConfiguration>> {
    Ok(json::<CargoConfiguration>(args)?.runtime)
}

// Keep one selector scan for dependency discovery and project-directory
// selection. Short value-taking options consume the rest of their cluster,
// or the next argument. Do not reinterpret their operands as other flags.
#[derive(Clone, Copy)]
enum SelectorValue {
    Directory,
    Manifest,
    Features,
    TargetDirectory,
    ReuseBuild,
    CargoMetadata,
    Config,
    Unstable,
    Other,
}

fn selector_value(arg: &OsStr) -> Option<(SelectorValue, Option<&OsStr>)> {
    let bytes = arg.as_bytes();
    if let Some(long) = bytes.strip_prefix(b"--") {
        let split = long.iter().position(|&byte| byte == b'=');
        let name = split.map_or(long, |index| &long[..index]);
        let flag = match name {
            b"manifest-path" => SelectorValue::Manifest,
            b"config" => SelectorValue::Config,
            b"features" => SelectorValue::Features,
            b"target-dir" => SelectorValue::TargetDirectory,
            b"archive-file" | b"binaries-metadata" => SelectorValue::ReuseBuild,
            b"cargo-metadata" => SelectorValue::CargoMetadata,
            b"color" | b"jobs" | b"profile" | b"message-format" | b"artifact-dir" | b"out-dir"
            | b"exclude" | b"package" | b"bin" | b"test" | b"bench" | b"example" | b"target"
            // Nextest's own global and run/bench options. They are operands,
            // not Cargo command or target-directory selectors.
            | b"config-file" | b"user-config-file" | b"tool-config-file"
            | b"build-jobs" | b"cargo-profile" | b"cargo-message-format"
            | b"rerun" | b"run-id" | b"run-ignored" | b"partition"
            | b"platform-filter" | b"filterset" | b"test-threads" | b"retries"
            | b"flaky-result" | b"max-fail" | b"debugger" | b"tracer" | b"no-tests"
            | b"stress-count" | b"stress-duration" | b"failure-output" | b"success-output"
            | b"status-level" | b"final-status-level" | b"show-progress" | b"max-progress-running"
            | b"message-format-version" | b"archive-format" | b"extract-to"
            | b"workspace-remap" | b"target-dir-remap" | b"build-dir-remap"
            | b"list-type" | b"zstd-level" => SelectorValue::Other,
            _ => return None,
        };
        return Some((
            flag,
            split.map(|index| OsStr::from_bytes(&long[index + 1..])),
        ));
    }
    let short = bytes.strip_prefix(b"-")?;
    let index = short
        .iter()
        .position(|&byte| !matches!(byte, b'v' | b'q' | b'r' | b'n'))?;
    let flag = match short[index] {
        b'C' => SelectorValue::Directory,
        b'Z' => SelectorValue::Unstable,
        b'F' => SelectorValue::Features,
        b'm' => SelectorValue::Manifest,
        b'j' | b'p' | b'P' | b'R' | b'E' | b'T' => SelectorValue::Other,
        _ => return None,
    };
    let rest = &short[index + 1..];
    let inline = (!rest.is_empty()).then(|| {
        // Cargo handles -C itself before Clap parses the other short
        // options. The latter accept an optional equals separator.
        let rest = if matches!(flag, SelectorValue::Directory) {
            rest
        } else {
            rest.strip_prefix(b"=").unwrap_or(rest)
        };
        OsStr::from_bytes(rest)
    });
    Some((flag, inline))
}

fn push_selector(args: &mut Vec<OsString>, name: &str, value: &OsStr, joined: bool) {
    if joined && name.starts_with("--") {
        let mut arg = OsString::from(name);
        arg.push("=");
        arg.push(value);
        args.push(arg);
    } else {
        args.extend([name.into(), value.to_owned()]);
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Inspection {
    #[default]
    None,
    DryRun,
    Informational,
}

#[derive(Default)]
struct Selectors {
    toolchain: Option<OsString>,
    directories: Vec<OsString>,
    manifest: Option<PathBuf>,
    common: Vec<OsString>,
    features: Vec<OsString>,
    inspection: Inspection,
    target_dir: Option<OsString>,
    target_span: Option<std::ops::Range<usize>>,
    no_run: bool,
    reused_binaries: Option<PathBuf>,
    cargo_metadata: Option<PathBuf>,
    outer_config: Vec<OsString>,
    inner_config: Vec<OsString>,
    inner_config_span: Option<std::ops::Range<usize>>,
    end: usize,
}

impl Selectors {
    fn scan(args: &[OsString]) -> Option<Self> {
        let mut selected = Self::default();
        let command = command_index(args);
        let mut remaining = args.iter().enumerate().peekable();
        if remaining
            .peek()
            .is_some_and(|(_, arg)| arg.as_bytes().starts_with(b"+"))
        {
            selected.toolchain = remaining.next().map(|(_, arg)| arg.clone());
        }
        selected.end = args.len();
        while let Some((index, arg)) = remaining.next() {
            if arg == "--" {
                selected.end = index;
                break;
            }
            // The clean dry-run flag can occur inside a short cluster, but
            // an option operand (including a -Z value) is not another flag.
            if selected.inspection != Inspection::Informational
                && (arg == "--dry-run"
                    || arg.as_bytes().strip_prefix(b"-").is_some_and(|short| {
                        short
                            .iter()
                            .take_while(|&&byte| matches!(byte, b'v' | b'q' | b'r' | b'n'))
                            .any(|&byte| byte == b'n')
                    }))
            {
                selected.inspection = Inspection::DryRun;
            }
            if let Some((flag, inline)) = selector_value(arg) {
                let value = inline.or_else(|| remaining.next().map(|(_, arg)| arg.as_os_str()))?;
                match flag {
                    SelectorValue::Directory => selected.directories.push(value.to_owned()),
                    SelectorValue::Manifest => selected.manifest = Some(PathBuf::from(value)),
                    SelectorValue::Features => push_selector(
                        &mut selected.features,
                        "--features",
                        value,
                        inline.is_some(),
                    ),
                    SelectorValue::TargetDirectory => {
                        selected.target_dir = Some(value.to_owned());
                        selected.target_span =
                            Some(index..index + if inline.is_some() { 1 } else { 2 });
                    }
                    SelectorValue::ReuseBuild => selected.reused_binaries = Some(value.into()),
                    SelectorValue::CargoMetadata => selected.cargo_metadata = Some(value.into()),
                    SelectorValue::Config => {
                        if command.is_some_and(|command| index > command) {
                            selected.inner_config.push(value.to_owned());
                            let end = index + if inline.is_some() { 1 } else { 2 };
                            selected.inner_config_span = Some(
                                selected.inner_config_span.map_or(index, |span| span.start)..end,
                            );
                        } else {
                            selected.outer_config.push(value.to_owned());
                        }
                    }
                    SelectorValue::Unstable => {
                        push_selector(&mut selected.common, "-Z", value, inline.is_some());
                    }
                    SelectorValue::Other => {}
                }
                continue;
            }
            match arg.as_bytes() {
                b"--help" | b"-h" | b"--version" | b"-V" | b"--list" | b"--unit-graph"
                | b"--explain" => selected.inspection = Inspection::Informational,
                b"--all-features" | b"--no-default-features" => selected.features.push(arg.clone()),
                b"--no-run" => selected.no_run = true,
                b"--locked" | b"--offline" | b"--frozen" => selected.common.push(arg.clone()),
                _ => {}
            }
        }
        Some(selected)
    }

    const fn cli_config(&self) -> bool {
        !self.outer_config.is_empty() || !self.inner_config.is_empty()
    }

    fn config_values(&self, command: &OsStr) -> impl Iterator<Item = &OsString> {
        let outer = if builtin_config_scope(command) && !self.inner_config.is_empty() {
            &[][..]
        } else {
            &self.outer_config
        };
        outer.iter().chain(&self.inner_config)
    }

    fn queries(&self, command: &OsStr) -> (Vec<OsString>, Vec<OsString>) {
        let mut prefix = self.toolchain.iter().cloned().collect::<Vec<_>>();
        for directory in &self.directories {
            prefix.extend(["-C".into(), directory.clone()]);
        }
        let manifest = self.manifest.as_ref().map_or_else(Vec::new, |path| {
            let mut args = Vec::new();
            push_selector(&mut args, "--manifest-path", path.as_os_str(), true);
            args
        });
        let mut common = self.common.clone();
        for value in self.config_values(command) {
            common.extend(["--config".into(), value.clone()]);
        }
        queries(prefix, &common, manifest)
    }

    fn directory(&self) -> Result<PathBuf> {
        resolve_project_directory(&self.directories, self.manifest.as_deref())
    }
}

// Clap's global `--config` is an append option within one command scope,
// but the subcommand's values replace the entire outer list when present.
// External subcommands own the forwarding grammar of their own options.
fn builtin_config_scope(command: &OsStr) -> bool {
    matches!(
        command.to_str(),
        Some(
            "build"
                | "b"
                | "check"
                | "c"
                | "test"
                | "t"
                | "bench"
                | "doc"
                | "rustdoc"
                | "rustc"
                | "fix"
                | "clean"
                | "metadata"
                | "run"
                | "r"
                | "config"
        )
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfigPriority {
    Default,
    Override,
}

/// Insert a launcher configuration in Cargo's effective option scope.
/// Defaults precede caller values; mandatory output selections follow them.
pub(super) fn insert_config(
    args: &mut Vec<OsString>,
    end: usize,
    config: OsString,
    priority: ConfigPriority,
) {
    let default = priority == ConfigPriority::Default;
    let command = command_index(args);
    let mut index = if default { 0 } else { end };
    if let Some(command) = command.filter(|&command| builtin_config_scope(&args[command]))
        && let Some(selected) = Selectors::scan(&args[..end])
    {
        if let Some(span) = selected.inner_config_span {
            // Do not create another option scope after a nested subcommand.
            index = if default { span.start } else { span.end };
        } else if !default && !selected.outer_config.is_empty() {
            index = command;
        }
    }
    if default
        && index == 0
        && args
            .first()
            .is_some_and(|arg| arg.as_bytes().starts_with(b"+"))
    {
        index = 1;
    }
    args.splice(index..index, ["--config".into(), config]);
}

pub(super) fn config_argument_end(args: &[OsString]) -> Result<usize> {
    if let Some(command) = command_index(args)
        && matches!(args[command].to_str(), Some("run" | "r"))
    {
        return run::argument_end(args, command);
    }
    Ok(Selectors::scan(args).map_or(args.len(), |selected| selected.end))
}

pub(super) struct DirectoryQueries {
    pub(super) metadata: Vec<OsString>,
    pub(super) config: Vec<OsString>,
    pub(super) target_dir: Option<OsString>,
    pub(super) end: usize,
    pub(super) cli_config: bool,
    pub(super) dry_run: bool,
}

/// Nextest global options can precede its subcommand. Resolve the first
/// positional after consuming real operands, never a path named "run".
fn nextest_command_index(args: &[OsString], command: usize) -> Option<usize> {
    let mut remaining = args.iter().enumerate().skip(command + 1);
    while let Some((index, arg)) = remaining.next() {
        if arg == "--" {
            return None;
        }
        if let Some((_, inline)) = selector_value(arg) {
            if inline.is_none() {
                remaining.next()?;
            }
        } else if !arg.as_bytes().starts_with(b"-") {
            return Some(index);
        }
    }
    None
}

fn nextest_command(args: &[OsString], command: usize) -> Option<&str> {
    args.get(nextest_command_index(args, command)?)?.to_str()
}

fn nextest_builds(args: &[OsString], command: usize, selected: &Selectors) -> bool {
    match nextest_command(args, command) {
        // Here --archive-file names the output, not reused inputs.
        Some("archive") => true,
        Some("run" | "r" | "bench" | "b" | "list") => selected.reused_binaries.is_none(),
        _ => false,
    }
}

impl Selectors {
    /// With supplied Cargo metadata, Nextest anchors a fresh build to the
    /// metadata's workspace rather than the invocation directory. The scope
    /// query needs the same workspace, but not its default-member selection.
    fn anchor_nextest_metadata(&mut self) -> Result<()> {
        if let Some(path) = self.cargo_metadata.as_ref() {
            #[derive(serde::Deserialize)]
            struct WorkspaceRoot {
                workspace_root: PathBuf,
            }
            let cwd = resolve_project_directory(&self.directories, None)?;
            let metadata: WorkspaceRoot = serde_json::from_reader(fs::File::open(cwd.join(path))?)?;
            self.manifest = Some(metadata.workspace_root.join("Cargo.toml"));
        }
        Ok(())
    }
}

pub(super) fn directory_queries(args: &[OsString]) -> Result<Option<DirectoryQueries>> {
    let Some(command) = command_index(args) else {
        return Ok(None);
    };
    if matches!(args[command].to_str(), Some("run" | "r")) {
        return run::directory_queries(args, command);
    }
    let Some(mut selected) =
        Selectors::scan(args).filter(|selected| selected.inspection != Inspection::Informational)
    else {
        return Ok(None);
    };
    match args[command].to_str() {
        Some(
            "build" | "b" | "check" | "c" | "test" | "t" | "bench" | "clippy" | "doc" | "rustdoc"
            | "rustc" | "fix" | "clean" | "metadata",
        ) => {}
        Some("nextest") if nextest_builds(args, command, &selected) => {
            selected.anchor_nextest_metadata()?;
        }
        _ => return Ok(None),
    }
    let (metadata, config) = selected.queries(&args[command]);
    let cli_config = selected.cli_config();
    Ok(Some(DirectoryQueries {
        metadata,
        config,
        target_dir: selected.target_dir,
        end: selected.end,
        cli_config,
        dry_run: selected.inspection == Inspection::DryRun,
    }))
}

/// Compile-only test commands publish executable paths in build-dir.
/// Prebuilt Nextest commands consume caller-owned paths without compiling.
/// Neither should create a disposable intermediate lease.
#[cfg(feature = "dist-client")]
pub(super) fn uses_persistent_paths(args: &[OsString]) -> bool {
    let Some(command) = command_index(args) else {
        return false;
    };
    let Some(selected) =
        Selectors::scan(args).filter(|selected| selected.inspection != Inspection::Informational)
    else {
        return false;
    };
    match args[command].to_str() {
        Some("test" | "t" | "bench") => selected.no_run,
        Some("nextest") => match nextest_command(args, command) {
            Some("list") => true,
            Some("run" | "r" | "bench" | "b") => {
                selected.no_run || selected.reused_binaries.is_some()
            }
            _ => false,
        },
        _ => false,
    }
}

/// A supported command that will build and consume its compiled artifacts.
/// Cargo run
/// permits implicit trailing application arguments; use its actual grammar
/// to determine where the build selectors end.
pub(super) struct ExecutionTarget {
    end: usize,
    target_span: Option<std::ops::Range<usize>>,
}

impl ExecutionTarget {
    pub(super) fn select(args: &[OsString]) -> Result<Option<Self>> {
        let Some(command) = command_index(args) else {
            return Ok(None);
        };
        let end = match args[command].to_str() {
            Some("run" | "r") => {
                let Some(queries) = run::directory_queries(args, command)? else {
                    return Ok(None);
                };
                queries.end
            }
            Some("test" | "t" | "bench") => args.len(),
            Some("nextest")
                if matches!(
                    nextest_command(args, command),
                    Some("run" | "r" | "bench" | "b" | "archive")
                ) =>
            {
                args.len()
            }
            _ => return Ok(None),
        };
        let archive =
            args[command] == "nextest" && nextest_command(args, command) == Some("archive");
        Ok(Selectors::scan(&args[..end])
            .filter(|selected| {
                selected.inspection != Inspection::Informational
                    && !selected.no_run
                    && (archive || selected.reused_binaries.is_none())
            })
            .map(|selected| Self {
                end: selected.end,
                target_span: selected.target_span,
            }))
    }

    pub(super) fn rewrite(self, args: &mut Vec<OsString>, target: &Path) {
        // Cargo rejects repeated --target-dir rather than taking the last.
        // Replace the real selector, never an application/test argument or
        // another option's operand.
        let span = self.target_span.unwrap_or(self.end..self.end);
        args.splice(span, ["--target-dir".into(), target.as_os_str().to_owned()]);
    }
}

fn discovery_args(args: &[OsString]) -> Option<Discovery> {
    let command = args.get(command_index(args)?)?;
    let name = command.to_str()?;
    let selected = Selectors::scan(args)?;
    if selected.inspection == Inspection::Informational {
        return None;
    }
    if !matches!(
        name,
        "build"
            | "b"
            | "check"
            | "c"
            | "test"
            | "t"
            | "bench"
            | "clippy"
            | "doc"
            | "rustdoc"
            | "rustc"
    ) {
        return None;
    }
    let mut graph: Vec<_> = args
        .iter()
        .take_while(|arg| *arg != "--")
        .cloned()
        .collect();
    graph.extend(["-Zunstable-options".into(), "--unit-graph".into()]);
    let (metadata, config) = selected.queries(command);
    Some(Discovery {
        graph,
        metadata,
        config,
        features: selected.features,
    })
}

fn collect(
    graph: &Graph,
    metadata: &Metadata,
    config: Option<&RuntimeConfiguration>,
) -> Result<BTreeSet<String>> {
    ensure!(graph.version == 1, "unsupported Cargo unit graph version");
    let packages: BTreeMap<_, _> = metadata.packages.iter().map(|p| (&p.id, p)).collect();
    let mut requirements = Requirements::default();
    requirements.add_configuration(config)?;
    let active = active_packages(graph.units.iter().map(|unit| {
        (
            &unit.pkg_id,
            unit.features.iter().any(|feature| feature == "dlopen"),
        )
    }));
    let force_dlopen = std::env::var_os("RUST_FONTCONFIG_DLOPEN").is_some();
    for (id, dlopen) in active {
        let package = packages
            .get(id)
            .with_context(|| format!("missing Cargo metadata for {id}"))?;
        let directory = package
            .manifest_path
            .parent()
            .context("missing package directory")?;
        let source = package.source.as_deref();
        // Registry packages must not inherit an unrelated repository around CARGO_HOME.
        let repository = if source.is_none_or(|source| source.starts_with("git+")) {
            repository_root(directory)?
        } else {
            None
        };
        requirements.add_paths(directory, repository.as_deref());
        if let Some(value) = package.metadata.get("sccache-runtime") {
            let entries = value
                .get("packages")
                .and_then(serde_json::Value::as_array)
                .context("package.metadata.sccache-runtime.packages must be an array")?;
            requirements.add_metadata(entries.iter().map(serde_json::Value::as_str))?;
        }
        requirements.add_fontconfig(
            &package.name,
            source,
            semver::Version::parse(&package.version)?.major,
            force_dlopen || dlopen,
        );
    }
    requirements.finish()
}

fn host_platform(args: &[OsString]) -> Result<String> {
    let mut query = Vec::new();
    if let Some(first) = args
        .first()
        .filter(|arg| arg.to_str().is_some_and(|s| s.starts_with('+')))
    {
        query.push(first.clone());
    }
    query.push("-vV".into());
    let output = cargo_command(query, None)?.output()?;
    ensure!(
        output.status.success(),
        "query selected Cargo host platform"
    );
    let version = String::from_utf8(output.stdout)?;
    version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
        .context("Cargo did not report its host platform")
}

fn inventory(
    graph: &Graph,
    mut metadata: Vec<OsString>,
    features: &[OsString],
    host: &str,
) -> Result<Metadata> {
    let platforms: BTreeSet<_> = graph
        .units
        .iter()
        .map(|unit| unit.platform.as_deref().unwrap_or(host))
        .collect();
    for platform in platforms {
        metadata.extend(["--filter-platform".into(), platform.into()]);
    }
    let complete = |inventory: &Metadata| {
        let ids: BTreeSet<_> = inventory
            .packages
            .iter()
            .map(|package| &package.id)
            .collect();
        graph.units.iter().all(|unit| ids.contains(&unit.pkg_id))
    };
    let mut selected = metadata.clone();
    selected.extend_from_slice(features);
    // Cargo metadata has no -p selector. Usually the invocation's feature
    // switches resolve every active unit directly. Only broaden the feature
    // inventory when a different workspace member's graph requires it.
    if let Ok(inventory) = json::<Metadata>(selected)
        && complete(&inventory)
    {
        return Ok(inventory);
    }
    metadata.push("--all-features".into());
    let inventory = json(metadata)?;
    ensure!(
        complete(&inventory),
        "Cargo metadata does not contain all active compilation units"
    );
    Ok(inventory)
}

fn resolve_project_directory(directories: &[OsString], manifest: Option<&Path>) -> Result<PathBuf> {
    let mut directory = std::env::current_dir()?;
    for next in directories {
        directory = fs::canonicalize(directory.join(next))?;
        ensure!(directory.is_dir(), "Cargo -C does not name a directory");
    }
    if let Some(manifest) = manifest {
        let manifest = fs::canonicalize(directory.join(manifest))?;
        ensure!(manifest.is_file(), "Cargo manifest does not name a file");
        directory = manifest
            .parent()
            .context("Cargo manifest has no parent directory")?
            .to_path_buf();
    }
    Ok(directory)
}

/// The managed runtime and graph discovery must agree on directory selection.
/// Run arguments after the first positional operand are application arguments,
/// even without an explicit `--` delimiter.
pub(super) fn project_directory(args: &[OsString]) -> Result<i32> {
    let directory = if let Some(index) = command_index(args)
        && matches!(args[index].to_str(), Some("run" | "r"))
    {
        run::project_directory(args, index)?
    } else {
        let mut selected = Selectors::scan(args).context("missing Cargo option operand")?;
        if let Some(command) = command_index(args)
            && args[command] == "nextest"
            && nextest_builds(args, command, &selected)
        {
            selected.anchor_nextest_metadata()?;
        }
        selected.directory()?
    };
    let mut output = io::stdout().lock();
    output.write_all(directory.as_os_str().as_bytes())?;
    output.write_all(b"\n")?;
    Ok(0)
}

fn plan(args: &[OsString], run_index: Option<usize>) -> Result<Option<Discovery>> {
    if let Some(index) = run_index {
        run::plan(args, index)
    } else if let Some(index) = command_index(args).filter(|&index| args[index] == "nextest") {
        nextest::plan(args, index)
    } else if let Some(fix) = FixInvocation::parse(args)? {
        Ok(discovery_args(&fix.graph_args()))
    } else {
        Ok(discovery_args(args))
    }
}

pub(super) fn run(args: &[OsString]) -> Result<i32> {
    let run_index =
        command_index(args).filter(|&index| matches!(args[index].to_str(), Some("run" | "r")));
    if let Some(discovery) = plan(args, run_index)? {
        let graph = graph(discovery.graph)?;
        if run_index.is_some() {
            ensure!(
                graph.roots.len() == 1,
                "cargo run requires a single executable build root"
            );
        }
        let host = host_platform(args)?;
        let metadata = inventory(&graph, discovery.metadata, &discovery.features, &host)?;
        let declarations = collect(&graph, &metadata, configuration(discovery.config)?.as_ref())?;
        let mut output = io::stdout().lock();
        for declaration in declarations {
            writeln!(output, "{declaration}")?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn launcher_config_preserves_stock_cargo_option_scopes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let external = root.join("explicit config.toml");
        fs::write(&external, "[build]\nrustflags=['--cfg=file']\n")?;
        let query = |args: Vec<OsString>| -> Result<serde_json::Value> {
            let mut command = cargo_command(args, None)?;
            let output = command.current_dir(&root).output()?;
            ensure!(
                output.status.success(),
                "Cargo config: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(serde_json::from_slice(&output.stdout)?)
        };
        for (outer, inner) in [(true, false), (false, true), (true, true), (false, false)] {
            let mut args = vec![test_support::repository_toolchain()?];
            if outer {
                args.extend([
                    "--config".into(),
                    external.clone().into_os_string(),
                    "--config=build.rustflags=['--cfg=outer']".into(),
                ]);
            }
            args.push("config".into());
            if inner {
                args.extend([
                    "--config".into(),
                    "build.rustflags=['--cfg=inner']".into(),
                    "--config=target.'cfg(unix)'.rustflags=['--cfg=target']".into(),
                ]);
            }
            args.extend(["get", "-Zunstable-options", "--format=json-value"].map(OsString::from));
            let original = query(args.clone())?;
            for priority in [ConfigPriority::Default, ConfigPriority::Override] {
                let mut adjusted = args.clone();
                let end = adjusted.len();
                insert_config(
                    &mut adjusted,
                    end,
                    "build.build-dir='/managed'".into(),
                    priority,
                );
                let actual = query(adjusted)?;
                assert_eq!(actual["build"]["rustflags"], original["build"]["rustflags"]);
                assert_eq!(actual["target"], original["target"]);
                assert_eq!(actual["build"]["build-dir"], "/managed");
            }
            // Graph/profile queries relocate selectors to one command scope.
            let selected = Selectors::scan(&args).context("config selectors")?;
            let (_, config) = selected.queries(OsStr::new("config"));
            let actual = query(config)?;
            assert_eq!(actual["build"]["rustflags"], original["build"]["rustflags"]);
            assert_eq!(actual["target"], original["target"]);
        }
        Ok(())
    }

    #[test]
    fn exact_graph_excludes_inactive_dependencies() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in ["active", "inactive"] {
            fs::create_dir(root.join(name))?;
            fs::write(
                root.join(name).join(DECLARATION),
                format!("lib{name}-dev\n"),
            )?;
        }
        let package = |name: &str| Package {
            id: name.to_owned(),
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            source: Some("registry+fixture".to_owned()),
            manifest_path: root.join(name).join("Cargo.toml"),
            metadata: serde_json::json!({"sccache-runtime":{"packages":["pkg-config"]}}),
        };
        let declarations = collect(
            &Graph {
                version: 1,
                roots: vec![0],
                units: vec![Unit {
                    pkg_id: "active".to_owned(),
                    features: Vec::new(),
                    platform: None,
                }],
            },
            &Metadata {
                packages: vec![package("active"), package("inactive")],
            },
            None,
        )?;
        assert_eq!(
            declarations,
            BTreeSet::from(["libactive-dev".to_owned(), "pkg-config".to_owned()])
        );
        Ok(())
    }

    #[test]
    fn actual_cargo_graph_inherits_transitive_repository_declaration() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for (name, dependencies) in [
            (
                "app",
                "[dependencies]\nbridge = { path = \"../bridge\" }\nunused = { path = \"../unused\", optional = true }",
            ),
            (
                "bridge",
                "[dependencies]\nleaf = { path = \"../native/leaf\" }",
            ),
            ("native/leaf", ""),
            ("unused", ""),
        ] {
            let path = root.join(name);
            fs::create_dir_all(path.join("src"))?;
            fs::write(path.join("src/lib.rs"), "")?;
            let name = path
                .file_name()
                .context("missing fixture name")?
                .to_string_lossy();
            fs::write(
                path.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{dependencies}\n"
                ),
            )?;
        }
        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(root.join("native"))
            .status()?;
        ensure!(status.success(), "initialize dependency repository");
        fs::write(root.join("native").join(DECLARATION), "libfontconfig-dev\n")?;
        fs::write(root.join("unused").join(DECLARATION), "libunused-dev\n")?;
        fs::create_dir(root.join("app/.cargo"))?;
        fs::write(
            root.join("app/.cargo/config.toml"),
            "[sccache-runtime]\npackages = ['qemu-user']\n",
        )?;
        let args = vec![
            "-qZunstable-options".into(),
            "-C".into(),
            root.join("app").into_os_string(),
            "--config".into(),
            "sccache-runtime.packages=['ripgrep','ripgrep']".into(),
            "check".into(),
            "--offline".into(),
            "--manifest-path".into(),
            root.join("app/Cargo.toml").into_os_string(),
        ];
        let selected = Selectors::scan(&args).context("expected Cargo selectors")?;
        assert_eq!(selected.directory()?, root.join("app").canonicalize()?);
        assert!(
            selected
                .common
                .windows(2)
                .any(|pair| pair == ["-Z", "unstable-options"])
        );
        let discovery = discovery_args(&args).context("expected check plan")?;
        let graph: Graph = json(discovery.graph)?;
        let metadata = inventory(
            &graph,
            discovery.metadata,
            &discovery.features,
            &host_platform(&args)?,
        )?;
        assert_eq!(
            collect(&graph, &metadata, configuration(discovery.config)?.as_ref())?,
            ["libfontconfig-dev", "qemu-user", "ripgrep"]
                .map(str::to_owned)
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
        Ok(())
    }

    #[test]
    fn nextest_discovery_uses_actual_build_graph_without_execution() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        test_support::fixture(root)?;
        fs::create_dir_all(root.join(".config"))?;
        fs::write(
            root.join(".config/nextest.toml"),
            "experimental = ['benchmarks']",
        )?;
        fs::create_dir_all(root.join("app/benches"))?;
        fs::write(
            root.join("app/benches/sample.rs"),
            r#"fn main() { panic!("must not execute"); }"#,
        )?;
        let archive = root.join("tests.tar.zst");
        let archive_arg = archive.to_str().context("non-Unicode fixture archive")?;
        for (command, options, expected) in [
            (
                "run",
                vec!["--no-fail-fast", "--test-threads", "2"],
                vec!["libdev-dev"],
            ),
            (
                "r",
                vec![
                    "--features",
                    "extra",
                    "--max-fail",
                    "2",
                    "--config",
                    "sccache-runtime.packages=['ripgrep']",
                    "--",
                    "--nocapture",
                ],
                vec!["libdev-dev", "liboptional-dev", "ripgrep"],
            ),
            (
                "bench",
                vec!["--bench", "sample", "--no-run"],
                vec!["libdev-dev"],
            ),
            (
                "list",
                vec![
                    "--list-type",
                    "binaries-only",
                    "--message-format",
                    "json",
                    "-p",
                    "single",
                ],
                vec![],
            ),
            (
                "archive",
                vec![
                    "--archive-file",
                    archive_arg,
                    "--zstd-level",
                    "1",
                    "--features=extra",
                ],
                vec!["libdev-dev", "liboptional-dev"],
            ),
        ] {
            let mut args = test_support::request(root, "nextest", &[])?;
            let index = command_index(&args).context("missing fixture command")?;
            args.insert(index + 1, command.into());
            args.extend(["--profile".into(), "default".into()]);
            args.extend(options.iter().map(OsString::from));
            let discovery = plan(&args, None)?.context("missing Nextest discovery plan")?;
            let graph = graph(discovery.graph)?;
            let metadata = inventory(
                &graph,
                discovery.metadata,
                &discovery.features,
                &host_platform(&args)?,
            )?;
            assert_eq!(
                collect(&graph, &metadata, configuration(discovery.config)?.as_ref())?,
                expected
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<BTreeSet<_>>(),
                "{command} {options:?}",
            );
            assert!(!archive.exists(), "graph query created archive");
        }
        Ok(())
    }

    #[test]
    fn fix_discovery_preserves_dependencies_without_editing_sources() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        test_support::fixture(root)?;
        let manifest = root.join("app/Cargo.toml");
        let body = fs::read_to_string(&manifest)?.replace("2024", "2021");
        fs::write(&manifest, &body)?;
        let source = root.join("app/src/main.rs");
        let original = "fn main() { let mut value = 1; }";
        fs::write(&source, original)?;
        for (command, options, expected) in [
            ("fix", vec!["--bin=app", "--allow-dirty"], vec![]),
            (
                "fix",
                vec!["--edition", "--allow-dirty"],
                vec!["libdev-dev"],
            ),
            ("fix", vec!["--edition", "--bin=app"], vec![]),
            (
                "fix",
                vec!["--all-targets", "-Zavoid-dev-deps"],
                vec!["libdev-dev"],
            ),
            (
                "clippy",
                vec![
                    "--fix",
                    "--workspace",
                    "--all-targets",
                    "--all-features",
                    "--allow-dirty",
                    "--no-deps",
                    "--",
                    "-Wclippy::let_and_return",
                ],
                vec!["libdev-dev", "liboptional-dev"],
            ),
        ] {
            let args = test_support::request(root, command, &options)?;
            let discovery = plan(&args, None)?.context("expected fix discovery plan")?;
            let graph: Graph = json(discovery.graph)?;
            let metadata = inventory(
                &graph,
                discovery.metadata,
                &discovery.features,
                &host_platform(&args)?,
            )?;
            assert_eq!(
                collect(&graph, &metadata, configuration(discovery.config)?.as_ref())?,
                expected
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<BTreeSet<_>>(),
                "{command} {options:?}",
            );
            assert_eq!(fs::read_to_string(&manifest)?, body);
            assert_eq!(fs::read_to_string(&source)?, original);
        }
        Ok(())
    }

    #[test]
    fn clustered_features_and_global_options_preserve_actual_cargo_inventory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        test_support::fixture(&root)?;
        let args = vec![
            test_support::repository_toolchain()?,
            "-vZunstable-options".into(),
            "-C".into(),
            root.join("app").into_os_string(),
            "check".into(),
            "--manifest-path=Cargo.toml".into(),
            "-Fextra".into(),
            "--offline".into(),
            "--config=sccache-runtime.packages=['ripgrep']".into(),
        ];
        let selectors = Selectors::scan(&args).context("missing selectors")?;
        assert_eq!(selectors.directory()?, root.join("app"));
        let discovery = discovery_args(&args).context("missing discovery")?;
        let graph: Graph = json(discovery.graph)?;
        let inventory = inventory(
            &graph,
            discovery.metadata,
            &discovery.features,
            &host_platform(&args)?,
        )?;
        assert_eq!(
            collect(
                &graph,
                &inventory,
                configuration(discovery.config)?.as_ref()
            )?,
            BTreeSet::from(["liboptional-dev".to_owned(), "ripgrep".to_owned()])
        );
        Ok(())
    }

    fn assert_execution_rewrites(
        cases: impl IntoIterator<Item = (Vec<&'static str>, Vec<&'static str>)>,
    ) -> Result<()> {
        let target = Path::new("/private target");
        for (original, expected) in cases {
            let mut args: Vec<OsString> = original.into_iter().map(OsString::from).collect();
            ExecutionTarget::select(&args)?
                .context("missing execution target")?
                .rewrite(&mut args, target);
            assert_eq!(
                args,
                expected.into_iter().map(OsString::from).collect::<Vec<_>>()
            );
        }
        Ok(())
    }

    #[test]
    fn execution_target_rewrite_preserves_application_and_test_arguments() -> Result<()> {
        assert_execution_rewrites([
            (
                vec![
                    "run",
                    "--target-dir=shared",
                    "payload",
                    "--target-dir=argument",
                ],
                vec![
                    "run",
                    "--target-dir",
                    "/private target",
                    "payload",
                    "--target-dir=argument",
                ],
            ),
            (
                vec!["r", "--", "--target-dir", "argument"],
                vec![
                    "r",
                    "--target-dir",
                    "/private target",
                    "--",
                    "--target-dir",
                    "argument",
                ],
            ),
            (
                vec!["test", "--target-dir", "shared", "filter", "--", "--no-run"],
                vec![
                    "test",
                    "--target-dir",
                    "/private target",
                    "filter",
                    "--",
                    "--no-run",
                ],
            ),
            (
                vec!["bench", "--", "--target-dir=argument"],
                vec![
                    "bench",
                    "--target-dir",
                    "/private target",
                    "--",
                    "--target-dir=argument",
                ],
            ),
        ])
    }

    #[test]
    fn nextest_execution_rewrite_preserves_subcommand_and_filter_arguments() -> Result<()> {
        assert_execution_rewrites([
            (
                vec![
                    "nextest",
                    "--config-file",
                    "run",
                    "r",
                    "--target-dir=shared",
                    "--",
                    "--target-dir=filter",
                ],
                vec![
                    "nextest",
                    "--config-file",
                    "run",
                    "r",
                    "--target-dir",
                    "/private target",
                    "--",
                    "--target-dir=filter",
                ],
            ),
            (
                vec!["nextest", "-Pci", "bench", "--build-jobs", "2"],
                vec![
                    "nextest",
                    "-Pci",
                    "bench",
                    "--build-jobs",
                    "2",
                    "--target-dir",
                    "/private target",
                ],
            ),
            (
                vec![
                    "nextest",
                    "archive",
                    "--archive-file",
                    "archive.tar.zst",
                    "--target-dir",
                    "shared",
                ],
                vec![
                    "nextest",
                    "archive",
                    "--archive-file",
                    "archive.tar.zst",
                    "--target-dir",
                    "/private target",
                ],
            ),
        ])
    }

    #[test]
    fn compile_only_and_prebuilt_commands_keep_publication_targets() -> Result<()> {
        for args in [
            vec!["build", "--target-dir", "shared"],
            vec!["test", "--no-run"],
            vec!["bench", "--no-run"],
            vec!["run", "--help"],
            vec!["test", "--unit-graph"],
            vec!["metadata"],
            vec!["nextest", "list", "--list-type", "binaries-only"],
            vec!["nextest", "run", "--archive-file", "archive.tar.zst"],
            vec!["nextest", "r", "--binaries-metadata=metadata.json"],
            vec!["nextest", "run", "--no-run"],
            vec!["nextest", "--config-file", "run", "show-config"],
        ] {
            let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
            assert!(ExecutionTarget::select(&args)?.is_none(), "{args:?}");
        }
        Ok(())
    }

    #[test]
    fn graph_preserves_build_selection_and_excludes_application_arguments() -> Result<()> {
        let args = [
            "+nightly",
            "test",
            "--locked",
            "-p",
            "foo",
            "--features",
            "a",
            "--target",
            "x",
            "--",
            "--help",
        ]
        .map(OsString::from);
        let discovery = discovery_args(&args).context("expected discovery arguments")?;
        assert_eq!(
            discovery.graph,
            [
                "+nightly",
                "test",
                "--locked",
                "-p",
                "foo",
                "--features",
                "a",
                "--target",
                "x",
                "-Zunstable-options",
                "--unit-graph"
            ]
            .map(OsString::from)
        );
        assert_eq!(
            discovery.metadata,
            ["+nightly", "metadata", "--format-version=1", "--locked"].map(OsString::from)
        );
        assert_eq!(discovery.features, ["--features", "a"].map(OsString::from));
        assert!(discovery_args(&["metadata".into()]).is_none());
        Ok(())
    }
}
