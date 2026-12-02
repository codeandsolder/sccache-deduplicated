//! The native Rust build frontend is linked into sccache itself. It resolves
//! the workspace, holds one artifact lease and submits actual rustc requests.
//! No external Cargo process, Cargo job queue or Cargo fingerprint database.
mod metadata;

use crate::{build_plan, commands::CompileSession, config::Config};
use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use sccache_rust_build::{
    BuildMode, Graph, Lockfile, PlanFlag, PlanOptions, Planner, ResolveOptions, Settings, Sources,
    TargetKind, TargetSelection, Toolchain, Workspace,
};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs, io,
    io::Write as _,
    num::NonZeroUsize,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Mode {
    Build,
    Check,
    Test,
    Clippy,
    Run,
    Doc,
    Metadata,
    GenerateLockfile,
    Update,
    Fmt,
    Clean,
}

#[derive(Debug, Parser)]
#[command(
    name = "sccache",
    about = "Native Rust workspace build using the managed content-addressed executor"
)]
pub struct RustBuildArgs {
    #[arg(value_enum)]
    pub mode: Mode,
    #[arg(long)]
    toolchain: Option<String>,
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    verbose: u8,
    #[arg(long)]
    manifest_path: Option<PathBuf>,
    #[arg(long)]
    no_deps: bool,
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
    #[arg(long)]
    release: bool,
    #[arg(long, conflicts_with = "release")]
    profile: Option<String>,
    #[arg(long, value_delimiter = ',')]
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
    #[arg(long)]
    target: Option<OsString>,
    #[arg(long)]
    target_dir: Option<PathBuf>,
    #[arg(long)]
    rustc: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["rustc", "toolchain"])]
    toolchain_root: Option<PathBuf>,
    #[arg(long)]
    import_root: Option<PathBuf>,
    #[arg(long)]
    offline: bool,
    #[arg(long)]
    locked: bool,
    #[arg(short = 'j', long = "jobs", default_value = "64")]
    max_in_flight: NonZeroUsize,
    #[arg(long, default_value = "16")]
    source_jobs: NonZeroUsize,
    #[arg(last = true)]
    pub trailing: Vec<OsString>,
}

impl RustBuildArgs {
    pub fn profile_name(&self) -> &str {
        self.profile.as_deref().unwrap_or(if self.release {
            "release"
        } else if self.mode == Mode::Test {
            "test"
        } else {
            "dev"
        })
    }

    fn plan_options(&self) -> Result<PlanOptions> {
        let mode = match self.mode {
            Mode::Build => BuildMode::Build,
            Mode::Check => BuildMode::Check,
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
            (self.doc, PlanFlag::DocOnly),
            (self.no_doc, PlanFlag::NoDoc),
            (self.no_deps, PlanFlag::NoDependencies),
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
            flags,
            profile: self.profile.clone(),
            targets,
            trailing: self.trailing.clone(),
        })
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

fn download(url: &str, file: &mut fs::File) -> Result<()> {
    // Only registry index metadata uses this path. Package archives are
    // acquired by workers through the verified package-source protocol.
    const INDEX_LIMIT: usize = 64 * 1024 * 1024;
    let bytes = crate::http_client::io_runtime()?.block_on(async {
        let response = crate::http_client::new_http_client_builder()
            .build()?
            .get(url)
            .timeout(std::time::Duration::from_secs(60))
            .send()
            .await?;
        if response.status() == http::StatusCode::NOT_FOUND {
            return Err(sccache_rust_build::IndexNotFound.into());
        }
        crate::http_client::read_bounded_bytes_async(response.error_for_status()?, INDEX_LIMIT)
            .await
    })?;
    file.write_all(&bytes)?;
    Ok(())
}

fn absolute(path: &Path, cwd: &Path) -> Result<PathBuf> {
    // Canonicalize the parent when the output directory does not yet exist.
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    fs::create_dir_all(&path)?;
    Ok(path.canonicalize()?)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Execute,
    RuntimePackages,
}

fn execute(mut args: RustBuildArgs, purpose: Purpose) -> Result<i32> {
    if purpose == Purpose::RuntimePackages && args.plan_options().is_err() {
        return Ok(0);
    }

    let cwd = std::env::current_dir()?;
    if args.frozen {
        args.locked = true;
        args.offline = true;
    }
    let manifest = args.manifest_path.clone().map_or_else(
        || {
            cwd.ancestors()
                .map(|directory| directory.join("Cargo.toml"))
                .find(|path| path.is_file())
                .context("no Rust manifest found")
        },
        Ok,
    )?;
    let workspace = Workspace::discover(&manifest)?;
    let import = args
        .import_root
        .clone()
        .or_else(|| std::env::var_os("CARGO_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".cargo")));
    let settings = Settings::load(&cwd, import.as_deref())?;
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
        .unwrap_or(&default_target);
    if args.mode == Mode::Metadata {
        ensure!(
            args.format_version == 1,
            "unsupported metadata format version"
        );
        if args.no_deps {
            return metadata::write(&sccache_rust_build::workspace_metadata(
                &workspace,
                &cwd.join(target_root),
                &registries,
                None,
            )?);
        }
    }
    if args.mode == Mode::Clean {
        let path = if target_root.is_absolute() {
            target_root.to_path_buf()
        } else {
            cwd.join(target_root)
        };
        if path.exists() {
            ensure!(
                path.canonicalize()? != workspace.root,
                "refusing to clean the workspace root"
            );
            ensure!(
                path.join("CACHEDIR.TAG").is_file(),
                "not a marked build output directory"
            );
            let directory = fs::File::open(&path)?;
            directory.lock()?;
            fs::remove_dir_all(&path)?;
        }
        return Ok(0);
    }
    let installation = args.toolchain_root.as_deref().or_else(|| {
        if args.rustc.is_none() && args.toolchain.is_none() {
            settings.toolchain_root()
        } else {
            None
        }
    });
    if args.mode == Mode::Fmt {
        return metadata::format_sources(
            &workspace,
            &selected,
            &args,
            installation.map(|path| cwd.join(path)).as_deref(),
        );
    }
    let target = args
        .target
        .as_deref()
        .or_else(|| settings.target().map(OsStr::new));
    let needs_docs =
        args.mode == Mode::Doc || (args.mode == Mode::Test && !args.no_run && !args.no_doc);
    let toolchain = if let Some(root) = installation {
        Toolchain::from_root(&cwd, root, target, args.mode == Mode::Clippy, needs_docs)?
    } else {
        Toolchain::discover(
            &cwd,
            args.rustc.as_deref(),
            args.toolchain.as_deref(),
            target,
            args.mode == Mode::Clippy,
            needs_docs,
        )?
    };
    if matches!(args.mode, Mode::GenerateLockfile | Mode::Update) {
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
        let mut sources = Sources::new(&workspace, lock, import, scratch.path().to_path_buf());
        sources.registries = registries;
        if !args.offline {
            sources.download = Some(&download);
        }
        let lock = sources.resolve_lock(&toolchain.version)?;
        lock.commit(&lock_path, &previous)?;
        return Ok(0);
    }
    // Metadata does not publish artifacts or create an output directory.
    let (target_lock, target_root) =
        if args.mode == Mode::Metadata || purpose == Purpose::RuntimePackages {
            (None, cwd.join(target_root))
        } else {
            let target_root = absolute(target_root, &cwd)?;
            ensure!(
                target_root != workspace.root,
                "output directory cannot be the workspace root"
            );
            let lock = fs::File::open(&target_root)?;
            lock.lock()?;
            let marker = target_root.join("CACHEDIR.TAG");
            if !marker.exists() {
                fs::write(
                    &marker,
                    b"Signature: 8a477f597d28d172789f06886806bc55\n# Managed Rust build outputs.\n",
                )?;
            }
            (Some(lock), target_root)
        };
    let mut final_root = target_root.clone();
    if target.is_some() {
        final_root.push(&toolchain.target.triple);
    }
    final_root.push(match args.profile_name() {
        "dev" | "test" => "debug",
        "bench" => "release",
        name => name,
    });
    let lock_path = workspace.root.join("Cargo.lock");
    let lock = Lockfile::load(&lock_path)?;
    let previous = lock.clone();
    ensure!(
        !args.locked || lock.version.is_some(),
        "--locked requires an existing lockfile"
    );
    crate::cargo_launcher::with_build_intermediates(|lease, intermediate, content| {
        let sources_root = lease.root().join("sources");
        fs::create_dir_all(&sources_root)?;
        let package_tree = |package: &sccache_rust_build::LockedPackage,
                            registry: &sccache_rust_build::Registry,
                            key: &str,
                            stem: &str| {
            let checksum = package
                .checksum
                .as_deref()
                .context("missing package checksum")?;
            let identity = crate::build_runtime::PackageIdentity::from_sha256_hex(
                checksum,
                crate::build_runtime::PackageCompression::Gzip,
            )?;
            let path =
                registry.archive_path(&package.name, &package.version.to_string(), checksum)?;
            let destination = intermediate
                .join("package-sources")
                .join(blake3::hash(key.as_bytes()).to_hex().as_str());
            let locator = crate::dist::native::PackageLocator {
                identity,
                expected_size: None,
                upstream: registry.upstream.clone(),
                path,
            };
            ensure!(
                content.project_package(&locator, args.offline, &destination, stem)?,
                "registry package {stem} not present in the worker CAS"
            );
            Ok(destination.join(stem))
        };
        let mut sources = Sources::new(&workspace, lock, import, sources_root);
        sources.registries = registries;
        sources.package_tree = Some(&package_tree);
        if !args.offline {
            sources.download = Some(&download);
        }
        let options = ResolveOptions {
            selected,
            features: args
                .features
                .iter()
                .flat_map(|f| f.split_whitespace())
                .map(str::to_owned)
                .collect(),
            default_features: !args.no_default_features,
            all_features: args.all_features,
            dev_dependencies: args.dev_dependencies() || args.mode == Mode::Metadata,
            host: toolchain.host.clone(),
            target: toolchain.target.clone(),
            source_jobs: args.source_jobs,
        };
        let mut changed = sources.lock().version.is_none();
        if changed {
            let lock = sources.resolve_lock(&toolchain.version)?;
            sources.replace_lock(lock);
        }
        let graph = match Graph::resolve(&mut sources, options.clone()) {
            Ok(graph) => graph,
            Err(error)
                if !args.locked
                    && error
                        .downcast_ref::<sccache_rust_build::LockMismatch>()
                        .is_some() =>
            {
                let lock = sources.resolve_lock(&toolchain.version)?;
                sources.replace_lock(lock);
                changed = true;
                Graph::resolve(&mut sources, options)?
            }
            Err(error) => return Err(error),
        };
        if changed {
            sources.lock().commit(&lock_path, &previous)?;
        }
        if args.mode == Mode::Metadata {
            return metadata::write(&sccache_rust_build::workspace_metadata(
                &workspace,
                &target_root,
                &sources.registries,
                Some((&graph, &sources)),
            )?);
        }
        // Keep the output lock alive across dispatch.
        let _target_lock = target_lock;
        args.validate_targets(&graph)?;
        let plan_options = args.plan_options()?;
        let planner = Planner::new(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &plan_options,
            intermediate.to_path_buf(),
            final_root,
        )?;
        if purpose == Purpose::RuntimePackages {
            let declarations =
                crate::cargo_launcher::runtime_profile::native_declarations(&graph, &planner)?;
            let mut output = io::stdout().lock();
            for declaration in declarations {
                writeln!(output, "{declaration}")?;
            }
            return Ok(0);
        }
        let config = Config::load()?;
        let session = CompileSession::new(&config, true)?.with_lease(lease);
        eprintln!(
            "native build: {} packages, {} actions",
            graph.packages.len(),
            planner.len()
        );
        build_plan::dispatch(planner.graph()?, args.max_in_flight, |index| {
            let node = planner
                .prepare(index)
                .with_context(|| format!("prepare build node {index}"))?;
            if args.verbose > 0 {
                eprintln!("{}", node.label);
            }
            build_plan::execute_node(&session, &node, &node.action)
                .with_context(|| node.label.clone())?;
            planner.complete(index)
        })?;
        Ok(0)
    })
}

fn parse(mut args: Vec<OsString>, purpose: Purpose) -> Result<i32> {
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
    // Cargo accepts options both before and after the command. Clap handles
    // these identically; toolchain insertion must precede application args.
    match RustBuildArgs::try_parse_from(args) {
        Ok(args) => execute(args, purpose),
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

pub(crate) fn run_if_requested() -> Option<Result<i32>> {
    let mut args: Vec<_> = std::env::args_os().collect();
    let first = args.get(1)?.to_str()?;
    let purpose = match first {
        "--native-runtime-packages" => Purpose::RuntimePackages,
        "--native-rust" => Purpose::Execute,
        _ => {
            let mode = args
                .get(if first.starts_with('+') { 2 } else { 1 })?
                .to_str()?;
            if !matches!(
                mode,
                "build"
                    | "check"
                    | "test"
                    | "clippy"
                    | "run"
                    | "doc"
                    | "metadata"
                    | "generate-lockfile"
                    | "update"
                    | "fmt"
                    | "clean"
            ) {
                return None;
            }
            return Some(parse(args, Purpose::Execute));
        }
    };
    args.remove(1);
    if args.get(1).map(OsString::as_os_str) != Some(OsStr::new("--")) {
        return Some(Err(anyhow::anyhow!(
            "expected -- before native Rust arguments"
        )));
    }
    args.remove(1);
    Some(parse(args, purpose))
}
