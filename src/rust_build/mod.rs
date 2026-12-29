//! The native Rust build frontend is linked into sccache itself. It resolves
//! the workspace, holds one artifact lease and submits actual rustc requests.
//! Ordinary builds use no external Cargo process, job queue or fingerprint database.
//! Public resolved metadata, dependency trees, and effective configuration use the exact managed Cargo.
mod cargo_commands;
mod cargo_inspect;
mod clippy_metadata;
mod destination;
mod fix;
mod managed_toolchain;
#[cfg(all(
    feature = "dist-tests",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use managed_toolchain::qualify_leased_planner;
mod metadata;
mod nextest;
mod tree;

use crate::{build_plan, commands::CompileSession, config::Config};
use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use sccache_rust_build::{
    BuildMode, CompilerIdentity, GitHandoff, Graph, Lockfile, PlanFlag, PlanOptions, Planner,
    ResolutionSnapshot, ResolveOptions, Settings, Sources, TargetKind, TargetSelection, Toolchain,
    Workspace, WorkspaceInputs, WorkspaceSnapshot,
};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs, io,
    io::{Read as _, Write as _},
    num::NonZeroUsize,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Mode {
    Build,
    Check,
    Fix,
    Test,
    Clippy,
    Run,
    Doc,
    Metadata,
    /// Locate the selected manifest or its workspace root without building.
    LocateProject,
    /// Display the selected Cargo release's dependency tree without updating Cargo.lock.
    Tree,
    Config,
    GenerateLockfile,
    Update,
    Fmt,
    Clean,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CargoColor {
    Auto,
    Always,
    Never,
}

impl CargoColor {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

#[derive(Debug, Parser)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent CLI switches parsed at the boundary and normalized into PlanOptions"
)]
#[command(
    name = "sccache",
    about = "Native Rust workspace build using the managed content-addressed executor"
)]
pub struct RustBuildArgs {
    #[arg(value_enum)]
    pub mode: Mode,
    #[command(flatten)]
    tree: tree::TreeOptions,
    #[arg(long)]
    toolchain: Option<String>,
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    verbose: u8,
    #[arg(short = 'm', long)]
    manifest_path: Option<PathBuf>,
    /// Coloring for Cargo terminal output.
    #[arg(long, value_enum)]
    color: Option<CargoColor>,
    #[arg(long)]
    no_deps: bool,
    /// Apply complete machine-applicable Clippy suggestions.
    #[arg(long)]
    fix: bool,
    #[arg(long, default_value = "1")]
    format_version: u32,
    #[arg(long)]
    frozen: bool,
    #[arg(long)]
    exclude: Vec<String>,
    #[arg(long)]
    doc: bool,
    #[arg(long)]
    no_doc: bool,
    #[arg(short = 'p', long = "package")]
    packages: Vec<String>,
    #[arg(long)]
    workspace: bool,
    /// Format every workspace member and its local path dependencies.
    #[arg(long = "all")]
    format_all: bool,
    /// Check formatting without modifying any sources.
    #[arg(long = "check")]
    format_check: bool,
    #[arg(long)]
    release: bool,
    #[arg(long, conflicts_with = "release")]
    profile: Option<String>,
    #[arg(short = 'F', long, value_delimiter = ',')]
    features: Vec<String>,
    #[arg(long)]
    no_default_features: bool,
    #[arg(long)]
    all_features: bool,
    #[arg(long)]
    lib: bool,
    #[arg(long)]
    bin: Vec<String>,
    #[arg(long)]
    bins: bool,
    #[arg(long)]
    all_targets: bool,
    #[arg(long)]
    example: Vec<String>,
    #[arg(long)]
    examples: bool,
    #[arg(long = "test")]
    test_targets: Vec<String>,
    #[arg(long)]
    tests: bool,
    #[arg(long)]
    bench: Vec<String>,
    #[arg(long)]
    benches: bool,
    #[arg(long)]
    pub no_run: bool,
    #[arg(long, value_parser = ["json-render-diagnostics", "json", "plain"], ignore_case = true)]
    message_format: Option<String>,
    #[arg(long)]
    target: Option<OsString>,
    /// Limit public metadata to dependencies active on a given target platform.
    #[arg(long)]
    filter_platform: Vec<OsString>,
    #[arg(long)]
    target_dir: Option<PathBuf>,
    /// Retain the exact executable and generated-data paths for host execution.
    #[arg(long, conflicts_with = "target_dir")]
    destination_artifacts: Option<PathBuf>,
    #[arg(long)]
    rustc: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["rustc", "toolchain"])]
    toolchain_root: Option<PathBuf>,
    #[arg(long, hide = true)]
    managed_installation: Option<PathBuf>,
    #[arg(long)]
    import_root: Option<PathBuf>,
    #[arg(long)]
    offline: bool,
    #[arg(long)]
    locked: bool,
    /// Ignored: the managed executor admits all ready work according to its capacity.
    #[arg(short = 'j', long = "jobs", allow_hyphen_values = true)]
    _jobs: Option<OsString>,
    /// Wait for complete libraries instead of pipelining immutable metadata.
    #[arg(long)]
    no_metadata_pipelining: bool,
    /// Ignored: source acquisition concurrency is selected locally.
    #[arg(long = "source-jobs", allow_hyphen_values = true)]
    _source_jobs: Option<OsString>,
    #[arg(last = true)]
    pub trailing: Vec<OsString>,
}

impl RustBuildArgs {
    fn validate_metadata_selection(&self) -> Result<()> {
        ensure!(
            self.format_version == 1,
            "unsupported metadata format version"
        );
        ensure!(
            !self.inspects_with_cargo() || (self.packages.is_empty() && self.exclude.is_empty()),
            "cargo metadata does not support package selection"
        );
        ensure!(
            self.no_deps || self.rustc.is_none() || self.filter_platform.is_empty(),
            "--filter-platform requires a Cargo release, not explicit --rustc"
        );
        Ok(())
    }

    const fn inspects_with_cargo(&self) -> bool {
        // --rustc is an explicit native extension, not a Cargo metadata option.
        // Its compiler alone never implies a sibling Cargo or a daemon lease.
        matches!(self.mode, Mode::Tree | Mode::Config)
            || (matches!(self.mode, Mode::Metadata) && !self.no_deps && self.rustc.is_none())
    }

    fn parse_native(mut args: Vec<OsString>) -> Result<Self, clap::Error> {
        use clap::{CommandFactory as _, FromArgMatches as _, parser::ValueSource};
        let config_query = cargo_commands::expand_invocation(&mut args)
            .and_then(|()| cargo_commands::config_get(&mut args))
            .map_err(|error| {
                Self::command().error(clap::error::ErrorKind::InvalidValue, format!("{error:#}"))
            })?;
        let matches = Self::command().try_get_matches_from(normalize_toolchain_prefix(args))?;
        let parsed = Self::from_arg_matches(&matches)?;
        if parsed.mode == Mode::LocateProject
            && let Some(id) = matches.ids().find(|id| {
                matches.value_source(id.as_str()) == Some(ValueSource::CommandLine)
                    && !matches!(
                        id.as_str(),
                        "mode"
                            | "toolchain"
                            | "toolchain_root"
                            | "managed_installation"
                            | "manifest_path"
                            | "workspace"
                            | "message_format"
                            | "verbose"
                            | "color"
                            | "offline"
                            | "locked"
                            | "frozen"
                    )
            })
        {
            return Err(Self::command().error(
                clap::error::ErrorKind::ArgumentConflict,
                format!("locate-project does not support {id}"),
            ));
        }
        if let Some(format) = &parsed.message_format {
            let valid = if parsed.mode == Mode::LocateProject {
                format.eq_ignore_ascii_case("json") || format.eq_ignore_ascii_case("plain")
            } else {
                format == "json-render-diagnostics"
            };
            if !valid {
                return Err(Self::command().error(
                    clap::error::ErrorKind::InvalidValue,
                    format!("unsupported message format {format}"),
                ));
            }
        }
        if parsed.mode == Mode::Config && !config_query {
            return Err(Self::command().error(
                clap::error::ErrorKind::InvalidValue,
                "only read-only config get --format=json is supported",
            ));
        }
        if parsed.mode != Mode::Fmt && (parsed.format_all || parsed.format_check) {
            return Err(Self::command().error(
                clap::error::ErrorKind::ArgumentConflict,
                "--all and --check are formatter options",
            ));
        }
        if parsed.mode != Mode::Metadata && !parsed.filter_platform.is_empty() {
            return Err(Self::command().error(
                clap::error::ErrorKind::ArgumentConflict,
                "--filter-platform requires metadata",
            ));
        }
        if parsed.mode != Mode::Tree && parsed.tree != tree::TreeOptions::default() {
            return Err(Self::command().error(
                clap::error::ErrorKind::ArgumentConflict,
                "tree display options require cargo tree",
            ));
        }
        Ok(parsed)
    }

    fn configure_destination(&mut self, purpose: Purpose) -> Result<()> {
        let Some(root) = self.destination_artifacts.as_ref() else {
            return Ok(());
        };
        ensure!(
            matches!(self.mode, Mode::Build | Mode::Test) && self.trailing.is_empty(),
            "destination requires build or test without executable arguments"
        );
        ensure!(!self.doc, "destination cannot retain documentation tests");
        if purpose != Purpose::RuntimePackages {
            ensure!(
                purpose == Purpose::ExecutePrimary,
                "destination requires an outer managed runtime"
            );
            destination::validate_root(root)?;
        }
        self.no_run |= self.mode == Mode::Test;
        self.target_dir = Some(root.join("target"));
        Ok(())
    }

    pub fn profile_name(&self) -> &str {
        sccache_rust_build::effective_profile(
            self.profile.as_deref(),
            self.release,
            self.mode == Mode::Test,
        )
    }

    fn plan_options(&self) -> Result<PlanOptions> {
        let mode = match self.mode {
            Mode::Build => BuildMode::Build,
            Mode::Check | Mode::Fix => BuildMode::Check,
            Mode::Test => BuildMode::Test,
            Mode::Clippy => BuildMode::Clippy,
            Mode::Run => BuildMode::Run,
            Mode::Doc => BuildMode::Doc,
            _ => anyhow::bail!("command does not produce a build graph"),
        };
        let flags = [
            (self.release, PlanFlag::Release),
            (self.all_targets, PlanFlag::AllTargets),
            (self.no_run, PlanFlag::NoRun),
            (self.message_format.is_some(), PlanFlag::NextestInventory),
            (self.doc, PlanFlag::DocOnly),
            (self.no_doc, PlanFlag::NoDoc),
            (self.no_deps, PlanFlag::NoDependencies),
            (self.no_metadata_pipelining, PlanFlag::NoMetadataPipelining),
        ]
        .into_iter()
        .filter_map(|(enabled, flag)| enabled.then_some(flag))
        .collect();
        let targets = [
            (TargetKind::Library, self.lib, &[][..]),
            (TargetKind::Binary, self.bins, self.bin.as_slice()),
            (TargetKind::Example, self.examples, self.example.as_slice()),
            (TargetKind::Test, self.tests, self.test_targets.as_slice()),
            (TargetKind::Bench, self.benches, self.bench.as_slice()),
        ]
        .into_iter()
        .filter_map(|(kind, all, names)| {
            if all {
                Some((kind, TargetSelection::All))
            } else if names.is_empty() {
                None
            } else {
                Some((
                    kind,
                    TargetSelection::Named(names.iter().cloned().collect()),
                ))
            }
        })
        .collect();
        Ok(PlanOptions {
            mode,
            umask: crate::util::current_umask().context("read native plan process umask")?,
            flags,
            profile: self.profile.clone(),
            targets,
            trailing: self.trailing.clone(),
        })
    }

    fn resolve_options(&self, selected: Vec<PathBuf>, toolchain: &Toolchain) -> ResolveOptions {
        ResolveOptions {
            selected,
            features: self
                .features
                .iter()
                .flat_map(|f| f.split_whitespace())
                .map(str::to_owned)
                .collect(),
            default_features: !self.no_default_features,
            all_features: self.all_features,
            dev_dependencies: self.dev_dependencies() || self.mode == Mode::Metadata,
            host: toolchain.host.clone(),
            target: toolchain.target.clone(),
            source_jobs: std::thread::available_parallelism()
                .unwrap_or(NonZeroUsize::MIN)
                .max(NonZeroUsize::MIN.saturating_add(15)),
        }
    }

    /// Executed binaries and their compile-time paths belong to this
    /// invocation, not to the public compile-only target directory.
    const fn executes_programs(&self) -> bool {
        matches!(self.mode, Mode::Run) || (matches!(self.mode, Mode::Test) && !self.no_run)
    }

    const fn fixes_sources(&self) -> bool {
        matches!(self.mode, Mode::Fix) || self.fix
    }

    fn normalize_fix(&mut self) -> Result<()> {
        ensure!(
            !self.fix || self.mode == Mode::Clippy,
            "--fix is a Clippy option"
        );
        if self.fixes_sources() && self.plan_options()?.targets.is_empty() {
            self.all_targets = true;
        }
        Ok(())
    }

    fn dev_dependencies(&self) -> bool {
        self.mode == Mode::Test
            || self.all_targets
            || self.examples
            || !self.example.is_empty()
            || self.tests
            || !self.test_targets.is_empty()
            || self.benches
            || !self.bench.is_empty()
    }

    pub fn validate_targets(&self, graph: &Graph) -> Result<()> {
        for (kind, names) in [
            (TargetKind::Binary, &self.bin),
            (TargetKind::Example, &self.example),
            (TargetKind::Test, &self.test_targets),
            (TargetKind::Bench, &self.bench),
        ] {
            for name in names {
                ensure!(
                    graph.roots.iter().any(|unit| graph
                        .manifest(*unit)
                        .targets
                        .iter()
                        .any(|target| target.kind == kind && &target.name == name)),
                    "unknown selected target {name:?}"
                );
            }
        }
        Ok(())
    }

    fn selected(&self, workspace: &Workspace) -> Result<Vec<PathBuf>> {
        if self.format_all {
            return Ok(workspace.members.clone());
        }
        let mut selected = BTreeSet::new();
        if self.workspace {
            selected.extend(workspace.members.iter().cloned());
        }
        if self.packages.is_empty() && !self.workspace {
            selected.extend(workspace.defaults.iter().cloned());
        }
        for name in &self.packages {
            let mut found = Vec::new();
            for member in &workspace.members {
                let manifest = workspace.package(member)?;
                if manifest.package.name == *name {
                    found.push(member.clone());
                }
            }
            ensure!(
                found.len() == 1,
                "package selection {name:?} is missing or ambiguous"
            );
            selected.extend(found);
        }
        for name in &self.exclude {
            ensure!(self.workspace, "--exclude requires --workspace");
            let mut found = false;
            for member in &workspace.members {
                if workspace.package(member)?.package.name == *name {
                    selected.remove(member);
                    found = true;
                }
            }
            ensure!(found, "unknown excluded package {name:?}");
        }
        Ok(selected.into_iter().collect())
    }
}

fn download(address: &str) -> Result<Vec<u8>> {
    // Only registry index metadata uses this path. Package archives are
    // acquired by workers through the verified package-source protocol.
    const INDEX_LIMIT: usize = 64 * 1024 * 1024;
    let url = url::Url::parse(address)?;
    if url.scheme() == "file" {
        let path = url
            .to_file_path()
            .map_err(|()| anyhow::anyhow!("invalid local index URL"))?;
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(sccache_rust_build::IndexNotFound.into());
            }
            Err(error) => return Err(error.into()),
        };
        return sccache_bounded_io::read_file(file, INDEX_LIMIT as u64)
            .context("read registry index entry");
    }
    crate::http_client::io_runtime()?.block_on(async {
        let response = crate::http_client::new_http_client_builder()
            .build()?
            .get(url.as_str())
            .timeout(sccache_timing::timeouts().registry_index_request())
            .send()
            .await?;
        if response.status() == http::StatusCode::NOT_FOUND {
            return Err(sccache_rust_build::IndexNotFound.into());
        }
        crate::http_client::read_bounded_bytes_async(response.error_for_status()?, INDEX_LIMIT)
            .await
    })
}

const OUTPUT_MARKER: &str = "CACHEDIR.TAG";
const OUTPUT_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55\n";
const OUTPUT_TAG: &[u8] =
    b"Signature: 8a477f597d28d172789f06886806bc55\n# Managed Rust build outputs.\n";

/// Keep the directory inode stable even when clean empties its contents.
/// A waiter on the directory lock must never proceed on a deleted inode.
struct LockedOutputRoot {
    path: PathBuf,
    lock: fs::File,
}

impl LockedOutputRoot {
    fn open(path: PathBuf) -> Result<Self> {
        let lock = fs::File::open(&path)?;
        lock.lock()?;
        Ok(Self { path, lock })
    }

    /// Only a genuinely empty directory can become a managed output root.
    /// A legacy inventory or caller-owned metadata does not grant ownership
    /// of its parent. All callers hold the same root lock.
    fn mark_if_empty(&self) -> Result<bool> {
        if fs::read_dir(&self.path)?.next().transpose()?.is_some() {
            return Ok(false);
        }
        fs::File::create_new(self.path.join(OUTPUT_MARKER))?.write_all(OUTPUT_TAG)?;
        Ok(true)
    }
}

/// A persistent build may write or clean only an explicitly marked root.
/// Nextest may instead retain just the lock while owning its private child.
struct OutputDirectory {
    root: LockedOutputRoot,
}

impl OutputDirectory {
    fn open(path: &Path, workspace: &Workspace, create: bool) -> Result<Option<Self>> {
        if create {
            fs::create_dir_all(path)?;
        } else if !path.try_exists()? {
            return Ok(None);
        }
        let path = path.canonicalize()?;
        ensure!(
            !workspace.root.starts_with(&path),
            "output directory cannot contain the workspace root"
        );
        let root = LockedOutputRoot::open(path)?;
        let marker = root.path.join(OUTPUT_MARKER);
        if create && !marker.try_exists()? {
            ensure!(
                root.mark_if_empty()?,
                "refusing to claim a nonempty unmarked output directory"
            );
        }
        let mut signature = [0; OUTPUT_SIGNATURE.len()];
        fs::File::open(marker)?.read_exact(&mut signature)?;
        ensure!(
            signature == OUTPUT_SIGNATURE,
            "not a marked build output directory"
        );
        Ok(Some(Self { root }))
    }

    fn clean(&self) -> Result<()> {
        for entry in fs::read_dir(&self.root.path)? {
            let entry = entry?;
            if entry.file_name() == OUTPUT_MARKER {
                continue;
            }
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(entry.path())?;
            } else {
                fs::remove_file(entry.path())?;
            }
        }
        self.root.lock.sync_all()?;
        Ok(())
    }
}

impl Drop for LockedOutputRoot {
    fn drop(&mut self) {
        // This guard owns the directory lock, not the lifetime of every
        // transient CLOEXEC copy inherited by unrelated concurrent forks.
        if let Err(error) = self.lock.unlock() {
            log::warn!(
                "release native output directory lock {}: {error}",
                self.path.display()
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Execute,
    ExecutePrimary,
    RuntimePackages,
    ProjectDirectory,
}

impl Purpose {
    const fn layout(self) -> crate::build_namespace::ScratchLayout {
        use crate::build_namespace::ScratchLayout;
        match self {
            Self::ExecutePrimary => ScratchLayout::RuntimePrimary,
            Self::Execute | Self::RuntimePackages | Self::ProjectDirectory => ScratchLayout::Unique,
        }
    }
}

fn import_root(
    args: &RustBuildArgs,
    cwd: &Path,
    environment: &std::collections::BTreeMap<OsString, OsString>,
) -> Option<PathBuf> {
    args.import_root
        .clone()
        .or_else(|| environment.get(OsStr::new("CARGO_HOME")).map(PathBuf::from))
        .or_else(|| {
            environment
                .get(OsStr::new("HOME"))
                .map(|p| PathBuf::from(p).join(".cargo"))
        })
        .map(|path| cwd.join(path))
}

fn project_directory(args: &RustBuildArgs, cwd: &Path) -> Result<PathBuf> {
    if let Some(manifest) = &args.manifest_path {
        let path = cwd.join(manifest).canonicalize()?;
        Ok(path
            .parent()
            .context("manifest has no parent directory")?
            .to_path_buf())
    } else {
        Ok(cwd.to_owned())
    }
}

/// The planner exports its physical intermediate root to build scripts and
/// test processes. Recursive native invocations own a new namespace; their
/// publication target must not be inherited from the parent compiler lease.
fn frontend_environment(
    mut environment: std::collections::BTreeMap<OsString, OsString>,
) -> std::collections::BTreeMap<OsString, OsString> {
    if let Some(root) = environment.remove(OsStr::new("SCCACHE_CANONICAL_TARGET_ROOT")) {
        for name in ["CARGO_TARGET_DIR", "CARGO_BUILD_BUILD_DIR"] {
            if environment.get(OsStr::new(name)) == Some(&root) {
                environment.remove(OsStr::new(name));
            }
        }
    }
    environment.remove(OsStr::new("SCCACHE_CANONICAL_BUILD_ROOT"));
    environment
}

fn execute(mut args: RustBuildArgs, purpose: Purpose, handoff: Option<PathBuf>) -> Result<i32> {
    if args.mode == Mode::LocateProject {
        // A manifest query has no native package requirements or build plan.
        if purpose == Purpose::RuntimePackages {
            return Ok(0);
        }
        return metadata::write_project_location(
            &args,
            &std::env::current_dir()?,
            io::stdout().lock(),
        );
    }
    args.normalize_fix()?;
    if args.message_format.is_some() {
        nextest::validate_build(&args)?;
    }
    if args.frozen {
        args.locked = true;
        args.offline = true;
    }
    if args.fixes_sources() && purpose != Purpose::RuntimePackages {
        return fix::run(|fixes| execute_once(&args, purpose, handoff.clone(), Some(fixes)));
    }
    execute_once(&args, purpose, handoff, None)
}

fn execute_once(
    args: &RustBuildArgs,
    purpose: Purpose,
    handoff: Option<PathBuf>,
    fixes: Option<&fix::Fixes>,
) -> Result<i32> {
    let timeout_config = Config::load()?;
    crate::config::configure_timeouts(timeout_config.timeouts.as_ref())?;
    if purpose == Purpose::RuntimePackages && args.plan_options().is_err() {
        return Ok(0);
    }

    let cwd = std::env::current_dir()?;
    let environment = frontend_environment(std::env::vars_os().collect());
    let import = import_root(args, &cwd, &environment);
    if args.mode == Mode::Config {
        return cargo_commands::inspect(args, &cwd, import.as_deref());
    }
    if args.mode == Mode::Metadata {
        args.validate_metadata_selection()?;
    }
    if args.inspects_with_cargo() {
        let installation = cargo_inspect::installation(args, &cwd, import.as_deref())?;
        return cargo_inspect::inspect(args, installation.root(), import.as_deref());
    }
    let WorkspaceSnapshot {
        workspace,
        mut settings,
        inputs,
    } = WorkspaceSnapshot::discover(
        args.manifest_path.as_deref(),
        &cwd,
        import.as_deref(),
        environment,
    )?;
    let registries = sccache_rust_build::Registries::from_settings(&settings.document)?;
    let selected =
        if args.mode == Mode::Metadata && args.packages.is_empty() && args.exclude.is_empty() {
            workspace.members.clone()
        } else {
            args.selected(&workspace)?
        };
    let default_target = workspace.root.join("target");
    let target_root = args
        .target_dir
        .as_deref()
        .or_else(|| settings.target_dir())
        .unwrap_or(&default_target)
        .to_owned();
    if args.mode == Mode::Metadata && args.no_deps {
        return metadata::write(&sccache_rust_build::workspace_metadata(
            &workspace,
            &cwd.join(&target_root),
            &registries,
            None,
        )?);
    }
    if args.mode == Mode::Clean {
        if let Some(output) = OutputDirectory::open(&cwd.join(&target_root), &workspace, false)? {
            output.clean()?;
        }
        return Ok(0);
    }
    let managed = managed_toolchain::select(args, &cwd, &settings, args.offline)?;
    let installation = managed.as_ref().map(managed_toolchain::Installation::root);
    if args.mode == Mode::Fmt {
        return metadata::format_sources(
            &workspace,
            &selected,
            args,
            installation.map(|path| cwd.join(path)).as_deref(),
        );
    }
    let compiler = selected_compiler(args, &cwd, installation)?;
    if matches!(args.mode, Mode::GenerateLockfile | Mode::Update) {
        return generate_lockfile(
            args,
            &workspace,
            inputs,
            compiler.release(),
            registries,
            import,
        );
    }
    if let Some(root) = installation {
        managed_toolchain::configure_queries(&mut settings, root)?;
    }
    let target = args
        .target
        .as_deref()
        .or_else(|| settings.target().map(OsStr::new));
    let toolchain = compiler.platforms(target, &settings)?;
    let request = BuildRequest {
        args,
        workspace: &workspace,
        inputs,
        settings: &settings,
        toolchain: &toolchain,
        registries,
        selected,
        import,
        target_root: cwd.join(&target_root),
        purpose,
        handoff,
        fixes,
    };
    request.resolve_and_execute()
}

fn selected_compiler(
    args: &RustBuildArgs,
    cwd: &Path,
    installation: Option<&Path>,
) -> Result<CompilerIdentity> {
    if let Some(root) = installation {
        CompilerIdentity::from_root(cwd, root)
    } else {
        let explicit = args
            .rustc
            .as_deref()
            .context("managed Rust installation required")?;
        CompilerIdentity::from_executable(cwd, explicit)
    }
}

const RESOLUTION_FILE: &str = "resolution";

/// A private resolution directory is created exclusively for capture. Its
/// topology marker is published only on successful preflight; restoration
/// borrows a read-only mount and always owns a separate execution lease.
enum ResolutionHandoff {
    None,
    Capture { path: PathBuf, published: bool },
    Restore(PathBuf),
}

impl ResolutionHandoff {
    fn prepare(purpose: Purpose, path: Option<PathBuf>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::None);
        };
        if purpose == Purpose::RuntimePackages {
            fs::create_dir(&path)?;
            Ok(Self::Capture {
                path,
                published: false,
            })
        } else {
            Ok(Self::Restore(path))
        }
    }

    fn git_objects(&self) -> Option<GitHandoff> {
        match self {
            Self::None => None,
            Self::Capture { path, .. } => Some(GitHandoff::Capture(path.clone())),
            Self::Restore(path) => Some(GitHandoff::Restore(path.clone())),
        }
    }

    fn restore_path(&self) -> Option<PathBuf> {
        if let Self::Restore(path) = self {
            Some(path.join(RESOLUTION_FILE))
        } else {
            None
        }
    }

    fn publish(
        &mut self,
        graph: &Graph,
        sources: &Sources<'_>,
        options: &ResolveOptions,
        compiler_version: &str,
        inputs: WorkspaceInputs,
    ) -> Result<()> {
        if let Self::Capture { path, published } = self {
            write_handoff(
                &path.join(RESOLUTION_FILE),
                graph,
                sources,
                options,
                compiler_version,
                inputs,
            )?;
            *published = true;
        }
        Ok(())
    }
}

impl Drop for ResolutionHandoff {
    fn drop(&mut self) {
        if let Self::Capture {
            path,
            published: false,
        } = self
        {
            let _ = fs::remove_dir_all(path);
        }
    }
}

struct BuildRequest<'a> {
    args: &'a RustBuildArgs,
    workspace: &'a Workspace,
    inputs: WorkspaceInputs,
    settings: &'a Settings,
    toolchain: &'a Toolchain,
    registries: sccache_rust_build::Registries,
    selected: Vec<PathBuf>,
    import: Option<PathBuf>,
    target_root: PathBuf,
    purpose: Purpose,
    handoff: Option<PathBuf>,
    fixes: Option<&'a fix::Fixes>,
}

fn generate_lockfile(
    args: &RustBuildArgs,
    workspace: &Workspace,
    mut inputs: WorkspaceInputs,
    release: &semver::Version,
    registries: sccache_rust_build::Registries,
    import: Option<PathBuf>,
) -> Result<i32> {
    ensure!(
        !args.locked,
        "lockfile generation requires permission to change the lock"
    );
    let scratch = tempfile::Builder::new()
        .prefix("native-resolution-")
        .tempdir()?;
    let lock_path = workspace.root.join("Cargo.lock");
    let previous = Lockfile::load(&lock_path)?;
    let lock = if args.mode == Mode::Update {
        Lockfile::default()
    } else {
        previous.clone()
    };
    let mut sources = Sources::new(workspace, lock, import, scratch.path().to_path_buf());
    sources.set_registries(registries);
    if !args.offline {
        sources.download = Some(&download);
    }
    let lock = sources.resolve_lock(release)?;
    validate_resolution_inputs(&mut inputs, &mut sources)?;
    lock.commit(&lock_path, &previous)?;
    Ok(0)
}

impl BuildRequest<'_> {
    fn resolve_and_execute(self) -> Result<i32> {
        let output = if self.args.mode == Mode::Metadata
            || self.purpose == Purpose::RuntimePackages
            || self.args.executes_programs()
        {
            None
        } else {
            OutputDirectory::open(&self.target_root, self.workspace, true)?
        };
        let target_root = output.as_ref().map_or_else(
            || self.target_root.clone(),
            |output| output.root.path.clone(),
        );
        let lock_path = self.workspace.root.join("Cargo.lock");
        let lock = Lockfile::load(&lock_path)?;
        ensure!(
            !self.args.locked || lock.version.is_some(),
            "--locked requires an existing lockfile"
        );
        let result =
            crate::build_namespace::with_build_namespace(self.purpose.layout(), |namespace| {
                let execution_target;
                let target_root = if self.args.executes_programs() {
                    execution_target = namespace.lease().root().join("final");
                    execution_target.as_path()
                } else {
                    target_root.as_path()
                };
                self.leased_build(namespace, lock, target_root)
            });
        drop(output);
        result
    }

    fn final_root(&self, target_root: &Path) -> PathBuf {
        let mut final_root = target_root.to_path_buf();
        if self.toolchain.explicit_target.is_some() {
            final_root.push(&self.toolchain.target.triple);
        }
        final_root.push(match self.args.profile_name() {
            "dev" | "test" => "debug",
            "bench" => "release",
            name => name,
        });
        final_root
    }

    fn leased_build(
        self,
        namespace: &crate::build_namespace::BuildNamespace,
        lock: Lockfile,
        target_root: &Path,
    ) -> Result<i32> {
        let final_root = self.final_root(target_root);
        let Self {
            args,
            workspace,
            mut inputs,
            settings,
            toolchain,
            registries,
            selected,
            import,
            purpose,
            handoff,
            fixes,
            ..
        } = self;
        let lock_path = workspace.root.join("Cargo.lock");
        let retained = args
            .destination_artifacts
            .as_ref()
            .map(|root| root.join("build"));
        let intermediate = retained
            .as_deref()
            .unwrap_or_else(|| namespace.intermediate());
        let lease = namespace.lease();
        let sources_root = lease.root().join("sources");
        fs::create_dir_all(&sources_root)?;
        let package_tree = |request: &sccache_rust_build::RegistryRequest| {
            let (content, registry) = namespace.registry()?;
            project_package(&content, &registry, args.offline, request)
        };
        let mut handoff = ResolutionHandoff::prepare(purpose, handoff)?;
        let mut sources = Sources::new(workspace, lock, import, sources_root);
        sources.git_handoff = handoff.git_objects();
        sources.set_registries(registries);
        sources.package_tree = Some(&package_tree);
        if !args.offline {
            sources.download = Some(&download);
        }
        let options = args.resolve_options(selected, toolchain);
        let graph = resolve_graph(
            &mut sources,
            &mut inputs,
            &options,
            toolchain,
            args.locked,
            &lock_path,
            handoff.restore_path().as_deref(),
        )?;
        if args.mode == Mode::Metadata {
            return metadata::write(&sccache_rust_build::workspace_metadata(
                workspace,
                target_root,
                sources.registries(),
                Some((&graph, &sources)),
            )?);
        }
        args.validate_targets(&graph)?;
        let plan_options = args.plan_options()?;
        let mut selected_plan = Planner::select(
            &graph,
            workspace,
            settings,
            toolchain,
            &plan_options,
            intermediate.to_path_buf(),
            final_root,
        )?;
        if runtime_request(purpose, &graph, &selected_plan, settings, &workspace.root)? {
            handoff.publish(&graph, &sources, &options, &toolchain.version, inputs)?;
            return Ok(0);
        }
        if args.mode == Mode::Clippy {
            selected_plan.set_cargo_metadata(clippy_metadata::prepare(
                workspace,
                settings,
                toolchain,
                args.offline,
            )?);
        }
        // Lowering writes compiler inputs and outputs into the retained
        // namespace. A planning-only request has already returned above.
        namespace.content()?;
        let (planner, readiness) = selected_plan.lower()?;
        let copier = namespace.publication_copier()?;
        let status = execute_plan(&planner, readiness, &graph, args, lease, fixes, &copier)?;
        if args.message_format.is_some() && status == 0 {
            let (libraries, messages) = planner.nextest_inventory()?;
            build_plan::publish(&libraries, Some(&copier))?;
            let mut out = io::stdout().lock();
            for message in messages {
                serde_json::to_writer(&mut out, &message)?;
                out.write_all(b"\n")?;
            }
        }
        if let Some(root) = &args.destination_artifacts {
            return destination::record(root, &planner, &toolchain.version);
        }
        Ok(status)
    }
}

fn runtime_request(
    purpose: Purpose,
    graph: &Graph,
    selected_plan: &sccache_rust_build::SelectedPlan<'_>,
    settings: &Settings,
    workspace_root: &Path,
) -> Result<bool> {
    use crate::runtime_requirements::{
        native_request,
        profile::{ProfileRequest, SESSION},
    };
    let requested = || {
        native_request(
            graph,
            selected_plan.active_units(),
            settings,
            workspace_root,
        )
    };
    if purpose == Purpose::RuntimePackages {
        let mut output = io::stdout().lock();
        for declaration in requested()?.declarations() {
            writeln!(output, "{declaration}")?;
        }
        return Ok(true);
    }
    if let Some(provisioned) = ProfileRequest::load_session(Path::new(SESSION))? {
        provisioned.require(&requested()?)?;
    }
    Ok(false)
}

fn validate_resolution_inputs(
    inputs: &mut WorkspaceInputs,
    sources: &mut Sources<'_>,
) -> Result<()> {
    inputs.merge(sources.local_inputs()?)?;
    ensure!(
        inputs.validate()?,
        "workspace, configuration or local dependency inputs changed during native resolution"
    );
    Ok(())
}

fn resolve_graph(
    sources: &mut Sources<'_>,
    inputs: &mut WorkspaceInputs,
    options: &ResolveOptions,
    toolchain: &Toolchain,
    locked: bool,
    lock_path: &Path,
    handoff: Option<&Path>,
) -> Result<Graph> {
    let started = std::time::Instant::now();
    if let Some(path) = handoff {
        let snapshot = ResolutionSnapshot::read(fs::File::open(path)?)?;
        if let Some((graph, observations)) =
            snapshot.restore(sources, options, &toolchain.version, inputs)?
        {
            ensure!(
                Lockfile::load(lock_path)? == *sources.lock(),
                "workspace lockfile changed during native resolution handoff"
            );
            *inputs = observations;
            log::debug!(
                "Reused native resolution snapshot: packages={} units={} elapsed_us={}",
                graph.packages.len(),
                graph.units.len(),
                started.elapsed().as_micros()
            );
            return Ok(graph);
        }
        log::debug!("Native resolution snapshot invalidated; resolving current inputs");
    }
    let previous = sources.lock().clone();
    let mut changed = sources.lock().version.is_none();
    if changed {
        let lock = sources.resolve_lock(&toolchain.release)?;
        sources.replace_lock(lock);
    }
    let graph = match Graph::resolve(sources, options.clone()) {
        Ok(graph) => graph,
        Err(error)
            if !locked
                && error
                    .downcast_ref::<sccache_rust_build::LockMismatch>()
                    .is_some() =>
        {
            let lock = sources.resolve_lock(&toolchain.release)?;
            sources.replace_lock(lock);
            changed = true;
            Graph::resolve(sources, options.clone())?
        }
        Err(error) => return Err(error),
    };
    validate_resolution_inputs(inputs, sources)?;
    if changed {
        sources.lock().commit(lock_path, &previous)?;
    } else {
        ensure!(
            Lockfile::load(lock_path)? == *sources.lock(),
            "workspace lockfile changed during native resolution"
        );
    }
    log::debug!(
        "Resolved native dependency graph: packages={} units={} elapsed_us={}",
        graph.packages.len(),
        graph.units.len(),
        started.elapsed().as_micros()
    );
    Ok(graph)
}

fn write_handoff(
    path: &Path,
    graph: &Graph,
    sources: &Sources<'_>,
    options: &ResolveOptions,
    compiler_version: &str,
    inputs: WorkspaceInputs,
) -> Result<()> {
    sccache_atomic_file::create_new(path, sccache_atomic_file::Durability::Atomic, |file| {
        ResolutionSnapshot::capture(graph, sources, options, compiler_version, inputs)?.write(file)
    })
}

fn project_package(
    content: &crate::dist::native::intermediate::Content,
    registry: &crate::build_runtime::intermediate_fs::RegistryPublisher,
    offline: bool,
    request: &sccache_rust_build::RegistryRequest,
) -> Result<crate::build_runtime::RegistryProjection> {
    let archive = request.archive();
    let destination = archive.destination(registry.root());
    let origin = request.origin();
    let locator = crate::dist::native::PackageLocator {
        identity: archive.identity(),
        expected_size: None,
        upstream: origin.upstream.clone(),
        path: origin.path.clone(),
    };
    let stem = archive.stem();
    content
        .project_package(&locator, offline, &destination, stem, registry)?
        .with_context(|| format!("registry package {stem} not present in the worker CAS"))
}

fn execute_plan(
    planner: &Planner<'_>,
    readiness: crate::build_runtime::BuildGraph,
    graph: &Graph,
    args: &RustBuildArgs,
    lease: &crate::build_namespace::ScratchLease,
    fixes: Option<&fix::Fixes>,
    copier: &crate::build_runtime::intermediate_fs::PublicationCopier,
) -> Result<i32> {
    let config = Config::load()?;
    let session = CompileSession::new(&config, true)?.with_lease(lease);
    eprintln!(
        "native build: {} packages, {} actions",
        graph.packages.len(),
        planner.len()
    );
    build_plan::dispatch(
        readiness,
        session.build_dispatch_capacity(),
        |index, artifact_ready| {
            let node = planner
                .prepare(index)
                .with_context(|| format!("prepare build node {index}"))?;
            if args.verbose > 0 {
                eprintln!("{}", node.label);
            }
            let completion = build_plan::execute_node(
                &session,
                &node,
                artifact_ready,
                copier,
                |command, diagnostic| {
                    fixes.map_or(Ok(()), |fixes| fixes.observe(command, diagnostic))
                },
            )
            .with_context(|| node.label.clone())?;
            planner.complete(index, completion)
        },
    )?;
    Ok(0)
}

fn normalize_toolchain_prefix(mut args: Vec<OsString>) -> Vec<OsString> {
    if let Some(toolchain) = args
        .get(1)
        .and_then(|arg| arg.to_str())
        .and_then(|arg| arg.strip_prefix('+'))
        .map(str::to_owned)
    {
        args.remove(1);
        args.splice(
            1..1,
            [OsString::from("--toolchain"), OsString::from(toolchain)],
        );
    }
    args
}

fn parse(args: Vec<OsString>, purpose: Purpose, handoff: Option<PathBuf>) -> Result<i32> {
    if nextest::requested(&args[1..]) {
        ensure!(
            purpose == Purpose::Execute,
            "run Nextest inside the managed runtime with leased intermediates"
        );
        return nextest::run(&args[1..]);
    }
    // Cargo accepts options both before and after the command. Clap handles
    // these identically; toolchain insertion must precede application args.
    match RustBuildArgs::parse_native(args) {
        Ok(args) if purpose == Purpose::ProjectDirectory => {
            use std::os::unix::ffi::OsStrExt as _;
            let directory = project_directory(&args, &std::env::current_dir()?)?;
            let mut output = io::stdout().lock();
            output.write_all(directory.as_os_str().as_bytes())?;
            output.write_all(b"\n")?;
            Ok(0)
        }
        Ok(mut args) => {
            args.configure_destination(purpose)?;
            execute(args, purpose, handoff)
        }
        Err(error)
            if purpose == Purpose::RuntimePackages
                && matches!(
                    error.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ) =>
        {
            Ok(0)
        }
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            error.print()?;
            Ok(0)
        }
        Err(error) => Err(error.into()),
    }
}

pub fn run_if_requested() -> Option<Result<i32>> {
    if let Some(result) = destination::run_if_requested() {
        return Some(result);
    }
    let mut args: Vec<_> = std::env::args_os().collect();
    let first = args.get(1)?.to_str()?;
    let channel = first.strip_prefix('+');
    let index = if channel.is_some() { 2 } else { 1 };
    if let Some(tool @ ("rustc" | "clippy-driver")) = args.get(index).and_then(|arg| arg.to_str()) {
        return Some(managed_toolchain::run_tool(
            channel,
            tool,
            &args[index + 1..],
        ));
    }
    let purpose = match first {
        "--native-toolchain-run" => return Some(managed_toolchain::run_runtime(&args[2..])),
        "--native-repository-roots" => {
            return Some(
                crate::runtime_requirements::write_runtime_roots(&args[2..], io::stdout().lock())
                    .map(|()| 0),
            );
        }
        "--native-project-directory" => Purpose::ProjectDirectory,
        "--native-runtime-packages" => Purpose::RuntimePackages,
        "--native-rust" => Purpose::Execute,
        "--native-rust-primary" => {
            if !Path::new(crate::runtime_requirements::profile::SESSION).is_file() {
                return Some(Err(anyhow::anyhow!(
                    "primary native Rust frontend requires an exclusive managed runtime"
                )));
            }
            Purpose::ExecutePrimary
        }
        _ => {
            let mode = args
                .get(if first.starts_with('+') { 2 } else { 1 })?
                .to_str()?;
            if Mode::from_str(mode, false).is_err() {
                return None;
            }
            return Some(parse(args, Purpose::Execute, None));
        }
    };
    args.remove(1);
    let handoff = if args.get(1).map(OsString::as_os_str) == Some(OsStr::new("--snapshot")) {
        if args.len() < 4 || args[2].is_empty() || args[2] == "--" {
            return Some(Err(anyhow::anyhow!("expected a resolution snapshot path")));
        }
        args.remove(1);
        Some(PathBuf::from(args.remove(1)))
    } else {
        None
    };
    if args.get(1).map(OsString::as_os_str) != Some(OsStr::new("--")) {
        return Some(Err(anyhow::anyhow!(
            "expected -- before native Rust arguments"
        )));
    }
    args.remove(1);
    Some(parse(args, purpose, handoff))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn nested_frontend_ignores_only_inherited_compiler_coordinates() {
        let input = |target: &str| {
            std::collections::BTreeMap::from([
                ("SCCACHE_CANONICAL_BUILD_ROOT".into(), "/project".into()),
                (
                    "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                    "/lease/intermediates".into(),
                ),
                (
                    "CARGO_BUILD_BUILD_DIR".into(),
                    "/lease/intermediates".into(),
                ),
                ("CARGO_TARGET_DIR".into(), target.into()),
                ("CARGO_HOME".into(), "/registry".into()),
            ])
        };
        let inherited = frontend_environment(input("/lease/intermediates"));
        assert_eq!(
            inherited,
            std::collections::BTreeMap::from([("CARGO_HOME".into(), "/registry".into())])
        );
        let explicit = frontend_environment(input("/explicit"));
        assert_eq!(
            explicit.get(OsStr::new("CARGO_TARGET_DIR")),
            Some(&OsString::from("/explicit"))
        );
    }

    #[test]
    fn caller_job_options_do_not_change_build_selection() -> Result<()> {
        for options in [
            vec!["-j1", "--source-jobs=1"],
            vec!["--jobs=-1", "--source-jobs=128"],
            vec!["--jobs", "0"],
        ] {
            let args = RustBuildArgs::try_parse_from(
                ["sccache", "build", "--lib"].into_iter().chain(options),
            )?;
            let targets = args.plan_options()?.targets;
            assert_eq!(targets.len(), 1);
            assert!(matches!(
                targets.get(&TargetKind::Library),
                Some(TargetSelection::All)
            ));
        }
        Ok(())
    }

    #[test]
    fn project_directory_uses_only_frontend_manifest_selection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path().canonicalize()?;
        let project = cwd.join("other project");
        fs::create_dir(&project)?;
        fs::write(project.join("Cargo.toml"), "")?;
        let args = RustBuildArgs::try_parse_from([
            "sccache",
            "run",
            "--manifest-path=other project/Cargo.toml",
            "--",
            "--manifest-path",
            "missing.toml",
        ])?;
        assert_eq!(project_directory(&args, &cwd)?, project);
        let args = RustBuildArgs::try_parse_from([
            "sccache",
            "run",
            "--",
            "--manifest-path",
            "missing.toml",
        ])?;
        assert_eq!(project_directory(&args, &cwd)?, cwd);
        Ok(())
    }

    #[test]
    fn retained_build_preflight_uses_the_execution_selection() -> Result<()> {
        let mut args = RustBuildArgs::try_parse_from([
            "sccache",
            "--destination-artifacts",
            "/destination",
            "test",
            "--test",
            "integration",
        ])?;
        args.configure_destination(Purpose::RuntimePackages)?;
        assert!(args.no_run);
        assert!(args.plan_options()?.has(PlanFlag::NoRun));
        assert_eq!(
            args.target_dir.as_deref(),
            Some(Path::new("/destination/target"))
        );
        for command in ["run", "metadata", "check", "clean"] {
            let mut args = RustBuildArgs::try_parse_from([
                "sccache",
                "--destination-artifacts",
                "/destination",
                command,
            ])?;
            assert!(
                args.configure_destination(Purpose::RuntimePackages)
                    .is_err()
            );
        }
        let mut args = RustBuildArgs::try_parse_from([
            "sccache",
            "--destination-artifacts",
            "/destination",
            "build",
        ])?;
        assert!(args.configure_destination(Purpose::Execute).is_err());
        assert!(
            RustBuildArgs::try_parse_from([
                "sccache",
                "--destination-artifacts",
                "/destination",
                "build",
                "--target-dir",
                "/elsewhere",
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn profile_selection_agrees_with_build_planning() -> Result<()> {
        for (command, switches, expected) in [
            ("build", &[][..], "dev"),
            ("test", &[][..], "test"),
            ("test", &["--release"][..], "release"),
            ("build", &["--profile", "custom"][..], "custom"),
        ] {
            let args = RustBuildArgs::try_parse_from(
                ["sccache", command]
                    .into_iter()
                    .chain(switches.iter().copied()),
            )?;
            assert_eq!(args.profile_name(), expected);
            assert_eq!(args.plan_options()?.profile_name(), expected);
        }
        Ok(())
    }

    #[test]
    fn failed_handoff_capture_reclaims_only_its_owned_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("handoff");
        let capture = ResolutionHandoff::prepare(Purpose::RuntimePackages, Some(path.clone()))?;
        fs::write(path.join("partial"), b"objects")?;
        assert!(ResolutionHandoff::prepare(Purpose::RuntimePackages, Some(path.clone())).is_err());
        assert!(path.join("partial").is_file());
        drop(capture);
        assert!(!path.exists());
        fs::create_dir(&path)?;
        fs::write(path.join(RESOLUTION_FILE), b"snapshot")?;
        let restore = ResolutionHandoff::prepare(Purpose::Execute, Some(path.clone()))?;
        assert_eq!(restore.restore_path(), Some(path.join(RESOLUTION_FILE)));
        drop(restore);
        assert!(path.join(RESOLUTION_FILE).is_file());
        Ok(())
    }

    #[test]
    fn local_sparse_index_read_preserves_absence() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("entry");
        let address =
            url::Url::from_file_path(&path).map_err(|()| anyhow::anyhow!("fixture URL"))?;
        let error = download(address.as_str())
            .err()
            .context("missing index entry unexpectedly exists")?;
        assert!(error.is::<sccache_rust_build::IndexNotFound>());
        fs::write(path, b"index record")?;
        assert_eq!(download(address.as_str())?, b"index record");
        Ok(())
    }

    #[test]
    fn lock_commands_need_only_compiler_release_not_execution_platform() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        fs::create_dir(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        let manifest = root.join("Cargo.toml");
        fs::write(
            &manifest,
            "[package]\nname='fixture'\nversion='1.0.0'\nedition='2024'\n",
        )?;
        let rustc = root.join("rustc");
        fs::write(
            &rustc,
            "#!/bin/sh\n[ \"$*\" = '-vV' ] || exit 42\nprintf 'release: 1.100.0-nightly\\n'\n",
        )?;
        fs::set_permissions(&rustc, fs::Permissions::from_mode(0o700))?;
        for mode in ["generate-lockfile", "update"] {
            let args = RustBuildArgs::try_parse_from([
                OsStr::new("sccache"),
                OsStr::new(mode),
                OsStr::new("--manifest-path"),
                manifest.as_os_str(),
                OsStr::new("--rustc"),
                rustc.as_os_str(),
                OsStr::new("--target"),
                root.join("missing-target.json").as_os_str(),
                OsStr::new("--offline"),
            ])?;
            assert_eq!(execute(args, Purpose::Execute, None)?, 0);
            let lock = Lockfile::load(&root.join("Cargo.lock"))?;
            assert_eq!(lock.packages.len(), 1);
            assert_eq!(lock.packages[0].name, "fixture");
            assert!(!root.join("target").exists());
        }
        Ok(())
    }

    #[test]
    fn clean_preserves_output_lock_inode_and_marker() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("workspace");
        fs::create_dir_all(root.join("src"))?;
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='workspace'\nversion='0.1.0'\n",
        )?;
        fs::write(root.join("src/lib.rs"), "")?;
        let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
        let target = workspace.root.join("target");
        let output = OutputDirectory::open(&target, &workspace, true)?
            .context("missing output directory")?;
        let before = fs::metadata(&target)?.ino();
        fs::create_dir(target.join("debug"))?;
        fs::write(target.join("debug/result"), b"result")?;
        output.clean()?;
        let waiter = fs::File::open(&target)?;
        assert!(matches!(
            waiter.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        assert_eq!(fs::metadata(&target)?.ino(), before);
        assert!(target.join(OUTPUT_MARKER).is_file());
        assert_eq!(fs::read_dir(&target)?.count(), 1);
        // Model a transient descriptor inherited during an unrelated fork.
        // Explicit owner unlock must release the lock despite that copy.
        let inherited = output.root.lock.try_clone()?;
        drop(output);
        waiter.try_lock()?;
        drop(inherited);
        Ok(())
    }
}
