//! Translate the resolved unit graph into compiler, build-script and final
//! publication actions. The common runtime owns readiness and cache admission.
use crate::{
    BuildDomain, Graph, LinkDirective, LinkScope, Manifest, Profile, ScriptOutput, Target,
    TargetKind, Workspace,
};
use crate::{
    BuildMode as Mode, PlanOptions, Settings, Toolchain,
    filenames::{FilenamePattern, validate_compiler_flags, validate_target_name},
    profile::ProfileResolver,
};
use anyhow::{Context, Result, bail, ensure};
use sccache_build::{
    ArtifactPublication, BuildGraph, BuildPath, CommandSpec, CompilerInputs, JOBSERVER_ENV,
    PlanAction, PlanCompletion, PlanNode, ScriptOutputs,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

mod nextest;
mod script_inputs;
use script_inputs::{DependencySet, ScriptInputs, dependency_set};

#[derive(Debug)]
enum Action {
    Compile {
        unit: usize,
        target: usize,
        test: bool,
        metadata: bool,
        script: bool,
    },
    Script {
        unit: usize,
        execution: ScriptExecution,
    },
    Publish {
        compiler: usize,
    },
    Run {
        unit: usize,
        compiler: usize,
        publication: Option<usize>,
    },
    Rustdoc {
        unit: usize,
        target: usize,
        test: bool,
    },
}

#[derive(Debug)]
enum ScriptExecution {
    Process {
        compiler: usize,
    },
    Configured {
        target: usize,
        output: Arc<ScriptOutput>,
    },
}

/// Rust libraries must satisfy the union of every consumer's linking needs.
/// Only final link actions perform LTO; library dependencies provide bitcode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum LtoPolicy {
    #[default]
    Object,
    Bitcode,
    Both,
    Off,
    Run(String),
}
impl LtoPolicy {
    const fn demand(&self) -> u8 {
        match self {
            Self::Object | Self::Off => 1,
            Self::Bitcode | Self::Run(_) => 2,
            Self::Both => 3,
        }
    }
    fn arguments(&self) -> Vec<OsString> {
        let flags = match self {
            Self::Object => vec!["embed-bitcode=no".to_owned()],
            Self::Bitcode => vec!["linker-plugin-lto".to_owned()],
            Self::Both => Vec::new(),
            Self::Off => vec!["lto=off".to_owned(), "embed-bitcode=no".to_owned()],
            Self::Run(mode) => vec![format!("lto={mode}")],
        };
        flags
            .into_iter()
            .flat_map(|flag| [OsString::from("-C"), OsString::from(flag)])
            .collect()
    }
}

fn choose_lto(
    profile: &Profile,
    host: bool,
    test: bool,
    types: &[String],
    demand: u8,
) -> LtoPolicy {
    if host {
        return LtoPolicy::Object;
    }
    let requested = profile.options.get("lto").map_or("false", String::as_str);
    let enabled = !matches!(requested, "false" | "off");
    if requested == "off" {
        return LtoPolicy::Off;
    }
    if test
        || types
            .iter()
            .all(|kind| matches!(kind.as_str(), "bin" | "cdylib" | "staticlib"))
    {
        return if enabled {
            LtoPolicy::Run(
                if requested == "true" {
                    "fat"
                } else {
                    requested
                }
                .to_owned(),
            )
        } else {
            LtoPolicy::Object
        };
    }
    if types.iter().all(|kind| kind == "dylib") {
        return LtoPolicy::Object;
    }
    let mut need = if demand == 0 {
        if enabled { 2 } else { 1 }
    } else {
        demand
    };
    if types
        .iter()
        .any(|kind| !matches!(kind.as_str(), "lib" | "rlib"))
    {
        need |= 1;
    }
    match need {
        1 => LtoPolicy::Object,
        2 => LtoPolicy::Bitcode,
        _ => LtoPolicy::Both,
    }
}

#[derive(Debug)]
struct Node {
    action: Action,
    deps: BTreeSet<usize>,
    outputs: Vec<PathBuf>,
    label: String,
}

type SelectedTarget = (usize, usize, usize, bool);

/// Concrete execution state belongs only to actions in the selected closure.
struct ScriptState {
    out: PathBuf,
    capture: Option<ScriptCapture>,
}

struct ScriptCapture {
    stdout: PathBuf,
    stderr: PathBuf,
    result: OnceLock<Box<ScriptOutput>>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct FilenameSignature {
    host: bool,
    harness: bool,
    crate_types: Vec<String>,
}

/// A runnable publication and its exact native runtime search paths.
#[derive(Debug)]
pub struct RetainedExecutable {
    pub package: String,
    pub name: String,
    pub kind: Vec<String>,
    pub test: bool,
    pub path: PathBuf,
    pub cwd: PathBuf,
    pub library_dirs: Vec<PathBuf>,
}

pub struct Planner<'a> {
    graph: &'a Graph,
    workspace: &'a Workspace,
    settings: &'a Settings,
    toolchain: &'a Toolchain,
    options: &'a PlanOptions,
    profiles: ProfileResolver,
    effective_profiles: BTreeMap<(usize, bool), Profile>,
    compiler_tags: BTreeMap<usize, String>,
    early_producers: BTreeSet<usize>,
    script_states: BTreeMap<usize, ScriptState>,
    script_inputs: ScriptInputs,
    intermediate: PathBuf,
    final_root: PathBuf,
    nodes: Vec<Node>,
    requested: BTreeSet<usize>,
    active_count: usize,
    active_units: BTreeSet<usize>,
    lto: Vec<LtoPolicy>,
    libraries: Vec<Option<usize>>,
    scripts: Vec<Option<usize>>,
    binaries: Vec<BTreeMap<String, usize>>,
    binary_publications: Vec<Vec<usize>>,
    file_names: BTreeMap<FilenameSignature, Vec<FilenamePattern>>,
    clippy: Option<(PathBuf, PathBuf)>,
    cargo_metadata: Option<sccache_build::CargoMetadataInputs>,
    rustdoc: Option<PathBuf>,
}

/// A validated logical selection. Only lowering may produce an executable planner.
pub struct SelectedPlan<'a> {
    planner: Planner<'a>,
    readiness: BuildGraph,
}

impl<'a> SelectedPlan<'a> {
    /// Units selected by the actual dependency closure, without compiler output probes.
    pub fn active_units(&self) -> impl Iterator<Item = usize> + '_ {
        self.planner.active_units.iter().copied()
    }

    /// Supply the workspace-level Cargo metadata inputs for all Clippy actions.
    pub fn set_cargo_metadata(&mut self, metadata: sccache_build::CargoMetadataInputs) {
        self.planner.cargo_metadata = Some(metadata);
    }

    /// Lower selected actions to concrete compiler and publication outputs.
    ///
    /// # Errors
    /// Failed compiler output queries or conflicting destinations.
    pub fn lower(mut self) -> Result<(Planner<'a>, BuildGraph)> {
        self.planner.prepare_link_inputs(&self.readiness)?;
        self.planner.resolve_companions(&self.readiness)?;
        self.planner.select_early_producers(&self.readiness);
        self.planner.lower_outputs(&self.readiness)?;
        self.planner.resolve_lto(&self.readiness)?;
        let readiness = self.planner.build_graph()?;
        Ok((self.planner, readiness))
    }
}

fn bytes(value: &OsStr) -> Vec<u8> {
    value.as_encoded_bytes().to_vec()
}
fn path(value: &Path) -> Result<BuildPath> {
    BuildPath::new(bytes(value.as_os_str()))
}
fn crate_name(name: &str) -> String {
    name.replace('-', "_")
}
fn target_arguments(
    manifest: &Manifest,
    target: &Target,
    source: &Path,
    test: bool,
) -> Vec<OsString> {
    vec![
        "--crate-name".into(),
        crate_name(&target.name).into(),
        "--edition".into(),
        target
            .edition
            .as_ref()
            .unwrap_or(&manifest.package.edition)
            .clone()
            .into(),
        source.as_os_str().to_owned(),
        "--crate-type".into(),
        if test {
            "bin".into()
        } else {
            target.crate_types.join(",").into()
        },
    ]
}

fn envify(value: &str) -> String {
    value.replace('-', "_").to_uppercase()
}

impl<'a> Planner<'a> {
    fn command(
        &self,
        exe: &Path,
        cwd: &Path,
        args: Vec<OsString>,
        env: BTreeMap<OsString, OsString>,
    ) -> Result<CommandSpec> {
        Ok(CommandSpec {
            address_space: sccache_build::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: self.options.umask,
            stdin: None,
            executable: path(exe)?,
            cwd: path(cwd)?,
            arguments: args.into_iter().map(OsString::into_encoded_bytes).collect(),
            environment: env
                .into_iter()
                .filter(|(name, _)| !JOBSERVER_ENV.iter().any(|key| name == OsStr::new(key)))
                .map(|(name, value)| (name.into_encoded_bytes(), value.into_encoded_bytes()))
                .collect(),
        })
    }

    /// Select logical actions and validate the dependency closure, without compiler filename queries.
    ///
    /// # Errors
    /// Invalid target selection, profile or dependency graph.
    pub fn select(
        graph: &'a Graph,
        workspace: &'a Workspace,
        settings: &'a Settings,
        toolchain: &'a Toolchain,
        options: &'a PlanOptions,
        intermediate: PathBuf,
        final_root: PathBuf,
    ) -> Result<SelectedPlan<'a>> {
        ensure!(options.umask <= 0o777, "invalid plan command umask");
        if options.mode == Mode::Clippy {
            validate_compiler_flags(&options.trailing)?;
        }
        let mut planner = Self {
            graph,
            workspace,
            settings,
            toolchain,
            options,
            profiles: ProfileResolver::new(&workspace.document, settings, options.profile_name())?,
            effective_profiles: BTreeMap::new(),
            compiler_tags: BTreeMap::new(),
            early_producers: BTreeSet::new(),
            script_states: BTreeMap::new(),
            script_inputs: ScriptInputs::default(),
            intermediate,
            final_root,
            nodes: Vec::new(),
            requested: BTreeSet::new(),
            active_count: 0,
            active_units: BTreeSet::new(),
            lto: Vec::new(),
            libraries: vec![None; graph.units.len()],
            scripts: vec![None; graph.units.len()],
            binaries: vec![BTreeMap::new(); graph.units.len()],
            binary_publications: vec![Vec::new(); graph.units.len()],
            file_names: BTreeMap::new(),
            clippy: None,
            cargo_metadata: None,
            rustdoc: None,
        };
        planner.allocate()?;
        planner.dependencies()?;
        let readiness = planner.build_graph()?;
        planner.validate_selected_closure(&readiness)?;
        Ok(SelectedPlan { planner, readiness })
    }

    fn uses_clippy(&self, unit: usize, script: bool) -> bool {
        self.options.mode == Mode::Clippy && self.graph.units[unit].root && !script
    }

    // Select companions only after the actual reachable action closure is known.
    // Provisioning and logical selection never need to execute Clippy or rustdoc.
    fn resolve_companions(&mut self, readiness: &BuildGraph) -> Result<()> {
        let mut clippy = false;
        let mut docs = false;
        for index in readiness.reverse_topological() {
            match self.nodes[index].action {
                Action::Compile { unit, script, .. } if self.uses_clippy(unit, script) => {
                    clippy = true;
                }
                Action::Rustdoc { .. } => docs = true,
                _ => {}
            }
        }
        if docs {
            self.rustdoc = Some(self.toolchain.rustdoc()?);
        }
        if clippy {
            self.clippy = Some(self.toolchain.clippy()?);
        }
        Ok(())
    }

    fn unit_manifest(&self, unit: usize) -> &Manifest {
        self.graph.manifest(unit)
    }

    fn target(&self, unit: usize, index: usize) -> &Target {
        &self.unit_manifest(unit).targets[index]
    }

    fn host(&self, unit: usize, script: bool) -> bool {
        script || self.graph.units[unit].domain == BuildDomain::Host
    }

    fn output_dir(&self, host: bool) -> PathBuf {
        self.intermediate
            .join(if host { "host" } else { "target" })
            .join("deps")
    }

    fn profile_key(&self, unit: usize, script: bool) -> (usize, bool) {
        (self.graph.units[unit].package, self.host(unit, script))
    }

    fn profile(&self, unit: usize, script: bool) -> Result<&Profile> {
        self.effective_profiles
            .get(&self.profile_key(unit, script))
            .context("missing effective profile for selected action")
    }

    fn cache_profile(&mut self, unit: usize, script: bool) -> Result<()> {
        let key = self.profile_key(unit, script);
        if !self.effective_profiles.contains_key(&key) {
            let profile = self.resolve_profile(unit, script)?;
            self.effective_profiles.insert(key, profile);
        }
        Ok(())
    }

    fn resolve_profile(&self, unit: usize, script: bool) -> Result<Profile> {
        let manifest = self.unit_manifest(unit);
        let mut profile = self.profiles.resolve(
            manifest,
            self.graph.sources[self.graph.units[unit].package].as_deref(),
            self.host(unit, script),
            !self.workspace.members.contains(&manifest.root),
        )?;
        // Test harnesses link dependencies built with unwinding enabled.
        if self.options.mode == Mode::Test {
            profile.options.remove("panic");
        }
        Ok(profile)
    }

    fn compile_tag(
        &self,
        unit: usize,
        target_spec: &Target,
        test: bool,
        metadata: bool,
        host: bool,
        profile: &Profile,
    ) -> Result<String> {
        let manifest = self.unit_manifest(unit);
        let package = self.graph.units[unit].package;
        let identity = self.graph.sources[package].as_ref().map_or_else(
            || {
                manifest
                    .root
                    .strip_prefix(&self.workspace.root)
                    .unwrap_or(&manifest.root)
                    .to_string_lossy()
                    .into_owned()
            },
            Clone::clone,
        );
        // This is a namespace for rustc's crate disambiguator, not a result
        // fingerprint. The actual compiler cache hashes inputs and arguments.
        let key = serde_json::to_vec(&(
            &manifest.package.name,
            // Local packages are identified by their source coordinate:
            // a version bump must not change rustc's StableCrateId. Registry
            // and Git versions can coexist in one graph and retain their
            // version-qualified disambiguators.
            self.graph.sources[package]
                .as_ref()
                .map(|_| manifest.package.version.to_string()),
            identity,
            (
                &target_spec.name,
                format!("{:?}", target_spec.kind),
                target_spec
                    .source
                    .strip_prefix(&manifest.root)
                    .unwrap_or(&target_spec.source),
                target_spec
                    .edition
                    .as_deref()
                    .unwrap_or(&manifest.package.edition),
                &target_spec.crate_types,
            ),
            &self.graph.units[unit].features,
            host,
            format!("{:?}", self.graph.units[unit].domain),
            test,
            metadata,
            &profile.options,
            if host {
                &self.toolchain.host.triple
            } else {
                &self.toolchain.target.triple
            },
            &self.toolchain.version,
        ))?;
        Ok(blake3::hash(&key).to_hex()[..24].to_owned())
    }

    fn compile(&mut self, unit: usize, target: usize, test: bool, script: bool) -> usize {
        let manifest = self.unit_manifest(unit);
        let target_spec = &manifest.targets[target];
        let host = self.host(unit, script);
        let metadata = !host && matches!(self.options.mode, Mode::Check | Mode::Clippy);
        let label = format!(
            "{} {} ({})",
            manifest.package.name,
            target_spec.name,
            if script {
                "build script"
            } else if test {
                "test"
            } else if metadata {
                "check"
            } else {
                "compile"
            }
        );
        let index = self.nodes.len();
        self.nodes.push(Node {
            action: Action::Compile {
                unit,
                target,
                test,
                metadata,
                script,
            },
            deps: BTreeSet::new(),
            outputs: Vec::new(),
            label,
        });
        index
    }

    fn naming_signature(
        &self,
        unit: usize,
        target: usize,
        test: bool,
        script: bool,
    ) -> FilenameSignature {
        let spec = self.target(unit, target);
        FilenameSignature {
            host: self.host(unit, script),
            harness: test && spec.tests.harness,
            crate_types: if test {
                vec!["bin".to_owned()]
            } else {
                spec.crate_types.clone()
            },
        }
    }

    fn pure_rlib(&self, index: usize) -> bool {
        let Action::Compile {
            unit,
            target,
            test: false,
            script: false,
            ..
        } = self.nodes[index].action
        else {
            return false;
        };
        let types = &self.target(unit, target).crate_types;
        !types.is_empty()
            && types
                .iter()
                .all(|kind| matches!(kind.as_str(), "lib" | "rlib"))
    }

    fn metadata_consumer(&self, index: usize) -> bool {
        matches!(
            self.nodes[index].action,
            Action::Compile { metadata: true, .. }
        ) || self.pure_rlib(index)
    }

    fn select_early_producers(&mut self, readiness: &BuildGraph) {
        if self.options.has(crate::PlanFlag::NoMetadataPipelining) {
            return;
        }
        self.early_producers = readiness
            .reverse_topological()
            .filter(|&consumer| self.metadata_consumer(consumer))
            .flat_map(|consumer| self.nodes[consumer].deps.iter().copied())
            .filter(|&producer| {
                self.pure_rlib(producer)
                    && matches!(
                        self.nodes[producer].action,
                        Action::Compile {
                            metadata: false,
                            ..
                        }
                    )
            })
            .collect();
    }

    fn early_path(&self, producer: usize) -> Option<&Path> {
        self.early_producers
            .contains(&producer)
            .then_some(self.nodes[producer].outputs.last())
            .flatten()
            .filter(|path| path.extension().is_some_and(|ext| ext == "rmeta"))
            .map(PathBuf::as_path)
    }

    fn compiler_outputs(&mut self, index: usize, tag: &str) -> Result<Vec<PathBuf>> {
        let Action::Compile {
            unit,
            target,
            test,
            metadata,
            script,
        } = self.nodes[index].action
        else {
            bail!("not a compile action");
        };
        let name = crate_name(&self.target(unit, target).name);
        let signature = self.naming_signature(unit, target, test, script);
        let directory = self.output_dir(signature.host);
        if metadata {
            return Ok(vec![directory.join(format!("lib{name}-{tag}.rmeta"))]);
        }
        let patterns = match self.file_names.entry(signature) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let signature = entry.key();
                let patterns = self.toolchain.filenames(
                    &signature.crate_types,
                    signature.host,
                    signature.harness,
                    self.settings,
                )?;
                ensure!(
                    !patterns.is_empty(),
                    "compiler reported no output filenames"
                );
                entry.insert(patterns)
            }
        };
        let mut outputs = patterns
            .iter()
            .map(|pattern| directory.join(pattern.render(&name, Some(tag))))
            .collect::<Vec<_>>();
        if self.early_producers.contains(&index) {
            outputs.push(directory.join(format!("lib{name}-{tag}.rmeta")));
        }
        Ok(outputs)
    }

    fn allocate(&mut self) -> Result<()> {
        self.allocate_dependency_units()?;
        if self.options.mode == Mode::Doc {
            return self.allocate_rustdoc(false);
        }
        let explicit = self.options.explicit_targets();
        ensure!(
            self.options.mode != Mode::Test
                || !self.options.has(crate::PlanFlag::DocOnly)
                || !explicit,
            "--doc cannot be mixed with other target selection options"
        );
        let roots = self.allocate_selected_targets()?;
        // Default tests add a separate doctest unit. Explicit targets, including
        // --lib and --all-targets, only request ordinary test units.
        let doctests = self.options.mode == Mode::Test
            && !self.options.has(crate::PlanFlag::NoRun)
            && !self.options.has(crate::PlanFlag::NoDoc)
            && !explicit;
        ensure!(
            self.options.mode != Mode::Run || roots.len() == 1,
            "run requires exactly one binary"
        );
        self.allocate_publications(roots)?;
        if doctests {
            self.allocate_rustdoc(true)?;
        }
        ensure!(
            !self.requested.is_empty(),
            "no selected targets have their required features"
        );
        Ok(())
    }

    fn allocate_dependency_units(&mut self) -> Result<()> {
        let host_overrides = self.settings.script_overrides(&self.toolchain.host)?;
        let distinct_target = (self.toolchain.target.triple != self.toolchain.host.triple)
            .then(|| self.settings.script_overrides(&self.toolchain.target))
            .transpose()?;
        let target_overrides = distinct_target.as_ref().unwrap_or(&host_overrides);
        for unit in 0..self.graph.units.len() {
            let manifest = self.unit_manifest(unit);
            let library = manifest
                .targets
                .iter()
                .position(|t| t.kind == TargetKind::Library);
            let script = manifest
                .targets
                .iter()
                .position(|t| t.kind == TargetKind::BuildScript);
            if let Some(target) = library {
                self.libraries[unit] = Some(self.compile(unit, target, false, false));
            }
            if let Some(target) = script {
                let overrides = if self.host(unit, false) {
                    &host_overrides
                } else {
                    target_overrides
                };
                let configured = self
                    .unit_manifest(unit)
                    .package
                    .links
                    .as_ref()
                    .and_then(|links| overrides.get(links))
                    .map(Arc::clone);
                let (execution, deps) = configured.map_or_else(
                    || {
                        let compiler = self.compile(unit, target, false, true);
                        (
                            ScriptExecution::Process { compiler },
                            BTreeSet::from([compiler]),
                        )
                    },
                    |output| {
                        (
                            ScriptExecution::Configured { target, output },
                            BTreeSet::new(),
                        )
                    },
                );
                let index = self.nodes.len();
                let label = format!(
                    "{} {}",
                    self.unit_manifest(unit).package.name,
                    if matches!(&execution, ScriptExecution::Configured { .. }) {
                        "configured build script"
                    } else {
                        "build script run"
                    }
                );
                self.nodes.push(Node {
                    action: Action::Script { unit, execution },
                    deps,
                    outputs: Vec::new(),
                    label,
                });
                self.scripts[unit] = Some(index);
            }
        }
        Ok(())
    }

    fn selects(&self, unit: usize, target: &Target) -> bool {
        if self.options.mode == Mode::Run {
            if !matches!(target.kind, TargetKind::Binary | TargetKind::Example)
                || !target.crate_types.iter().any(|kind| kind == "bin")
            {
                return false;
            }
            if self.options.targets.is_empty()
                && let Some(name) = &self.unit_manifest(unit).package.default_run
            {
                return target.kind == TargetKind::Binary && target.name == *name;
            }
        }
        self.options.selects(target)
    }

    fn allocate_binaries(
        &mut self,
        unit: usize,
        needs_integration_binaries: bool,
        roots: &mut Vec<SelectedTarget>,
    ) -> Result<()> {
        let graph = self.graph;
        let features = &graph.units[unit].features;
        // Build actual binaries for integration tests, not the unit-test
        // harnesses. The executable paths must remain usable at test time.
        for (index, target) in graph.manifest(unit).targets.iter().enumerate() {
            if target.kind != TargetKind::Binary || !target.required_features.is_subset(features) {
                continue;
            }
            let selected = self.selects(unit, target);
            if (selected && self.options.mode != Mode::Test) || needs_integration_binaries {
                let compiled = self.compile(unit, index, false, false);
                let Action::Compile { metadata, .. } = self.nodes[compiled].action else {
                    bail!("invalid binary compile action")
                };
                self.binaries[unit].insert(target.name.clone(), compiled);
                if needs_integration_binaries
                    && !(selected && self.options.mode != Mode::Test)
                    && !metadata
                {
                    roots.push((unit, index, compiled, false));
                }
            }
        }
        Ok(())
    }

    fn allocate_selected_targets(&mut self) -> Result<Vec<SelectedTarget>> {
        let mut roots = Vec::new();
        let graph = self.graph;
        for &unit in &graph.roots {
            let targets = &graph.manifest(unit).targets;
            let features = &graph.units[unit].features;
            let available = |target: &Target| target.required_features.is_subset(features);
            let needs_integration_binaries = targets.iter().any(|target| {
                target.kind == TargetKind::Test && self.selects(unit, target) && available(target)
            });
            self.allocate_binaries(unit, needs_integration_binaries, &mut roots)?;
            for (index, target) in targets.iter().enumerate() {
                if target.kind == TargetKind::BuildScript || !self.selects(unit, target) {
                    continue;
                }
                if !available(target) {
                    let explicit = self.options.targets.get(&target.kind).is_some_and(|selection| {
                        matches!(selection, crate::TargetSelection::Named(names) if names.contains(&target.name))
                    });
                    ensure!(
                        !explicit,
                        "target {} requires features {:?}",
                        target.name,
                        target.required_features
                    );
                    continue;
                }
                if self.options.mode == Mode::Test && self.options.has(crate::PlanFlag::DocOnly) {
                    continue;
                }
                let harness_target = matches!(target.kind, TargetKind::Test | TargetKind::Bench);
                let test_mode = self.options.mode == Mode::Test || harness_target;
                let explicit_lib =
                    target.kind == TargetKind::Library && self.options.explicit_targets();
                if self.options.mode != Mode::Test
                    || target.tests.enabled
                    || harness_target
                    || explicit_lib
                {
                    let compiled = if target.kind == TargetKind::Library && !test_mode {
                        self.libraries[unit].context("missing library node")?
                    } else if target.kind == TargetKind::Binary && !test_mode {
                        self.binaries[unit][&target.name]
                    } else {
                        self.compile(unit, index, test_mode, false)
                    };
                    roots.push((unit, index, compiled, test_mode));
                }
                if self.options.has(crate::PlanFlag::AllTargets)
                    && self.options.mode != Mode::Test
                    && target.tests.enabled
                    && !harness_target
                    && matches!(target.kind, TargetKind::Library | TargetKind::Binary)
                {
                    let compiled = self.compile(unit, index, true, false);
                    roots.push((unit, index, compiled, true));
                }
            }
        }
        Ok(roots)
    }

    fn allocate_publications(&mut self, roots: Vec<SelectedTarget>) -> Result<()> {
        for (unit, target, compiled, test) in roots {
            let spec = self.target(unit, target).clone();
            let Action::Compile { metadata, .. } = self.nodes[compiled].action else {
                bail!("invalid root action")
            };
            if metadata {
                self.requested.insert(compiled);
                continue;
            }
            if self.options.mode == Mode::Test && test && !self.options.has(crate::PlanFlag::NoRun)
            {
                self.requested.insert(self.nodes.len());
                self.nodes.push(Node {
                    action: Action::Run {
                        unit,
                        compiler: compiled,
                        publication: None,
                    },
                    deps: BTreeSet::from([compiled]),
                    outputs: vec![],
                    label: format!("run {}", spec.name),
                });
                continue;
            }
            let publication = self.nodes.len();
            self.nodes.push(Node {
                action: Action::Publish { compiler: compiled },
                deps: BTreeSet::from([compiled]),
                outputs: Vec::new(),
                label: format!("publish {}", spec.name),
            });
            if spec.kind == TargetKind::Binary && !test {
                self.binary_publications[unit].push(publication);
            }
            self.requested.insert(publication);
            if self.options.mode == Mode::Run {
                self.requested.insert(self.nodes.len());
                self.nodes.push(Node {
                    action: Action::Run {
                        unit,
                        compiler: compiled,
                        publication: Some(publication),
                    },
                    deps: BTreeSet::from([publication]),
                    outputs: vec![],
                    label: format!("run {}", spec.name),
                });
            }
        }
        Ok(())
    }

    fn publication_destination(&self, compiler: usize, ordinal: usize) -> Result<PathBuf> {
        let Action::Compile {
            unit,
            target,
            test,
            script,
            metadata,
        } = self.nodes[compiler].action
        else {
            bail!("publication requires a compiler action");
        };
        ensure!(!metadata, "metadata-only action cannot publish artifacts");
        let tag = self.compiler_tag(compiler)?;
        let spec = self.target(unit, target);
        let directory = if test {
            self.final_root
                .join(if self.options.has(crate::PlanFlag::NextestInventory) {
                    "deps"
                } else {
                    "tests"
                })
        } else if spec.kind == TargetKind::Example {
            self.final_root.join("examples")
        } else {
            self.final_root.clone()
        };
        let pattern = self
            .file_names
            .get(&self.naming_signature(unit, target, test, script))
            .and_then(|patterns| patterns.get(ordinal))
            .context("missing compiler filename pattern")?;
        let name = if !test && matches!(spec.kind, TargetKind::Binary | TargetKind::Example) {
            spec.name.clone()
        } else {
            crate_name(&spec.name)
        };
        Ok(directory.join(pattern.render(&name, test.then_some(tag))))
    }

    fn binary_destination(&self, compiler: usize) -> Result<PathBuf> {
        let Action::Compile {
            unit,
            target,
            metadata,
            ..
        } = self.nodes[compiler].action
        else {
            bail!("invalid binary compile action");
        };
        if metadata {
            return Ok(self.final_root.join(&self.target(unit, target).name));
        }
        self.publication_destination(compiler, 0)
    }

    /// A test's scratch and `CARGO_BIN_EXE` paths use the same publication
    /// root: invocation-owned for execution, durable for compile-only exports.
    fn test_directory(&self) -> PathBuf {
        self.final_root.join("test-tmp")
    }

    fn docs_directory(&self) -> PathBuf {
        self.final_root
            .parent()
            .unwrap_or(&self.final_root)
            .join("doc")
    }

    fn allocate_rustdoc(&mut self, test: bool) -> Result<()> {
        // Documentation includes dependency libraries, while doctests only
        // run for explicitly selected roots. Preserve each traversal order.
        let graph = self.graph;
        let (roots, others) = if test {
            (graph.roots.as_slice(), 0..0)
        } else {
            (&[][..], 0..graph.units.len())
        };
        let first = self.nodes.len();
        let mut previous = None;
        for unit in roots.iter().copied().chain(others) {
            let resolved = &graph.units[unit];
            if !resolved.root && self.options.has(crate::PlanFlag::NoDependencies) {
                continue;
            }
            let targets = &graph.manifest(unit).targets;
            // Cargo's default docs select the library over a same-crate-name
            // binary in this package. Explicit selectors still name the writer.
            let library_name = if resolved.root && !test && !self.options.explicit_targets() {
                targets
                    .iter()
                    .find(|t| t.kind == TargetKind::Library)
                    .map(|t| crate_name(&t.name))
            } else {
                None
            };
            for (target, spec) in targets.iter().enumerate() {
                if !spec.required_features.is_subset(&resolved.features) {
                    continue;
                }
                let selected = if test {
                    self.options.selects_doctest(spec)
                } else if resolved.root {
                    self.selects(unit, spec)
                        && !(spec.kind == TargetKind::Binary
                            && library_name
                                .as_ref()
                                .is_some_and(|lib| *lib == crate_name(&spec.name)))
                } else {
                    spec.doc && spec.kind == TargetKind::Library
                };
                if !selected {
                    continue;
                }
                let (deps, outputs, label) = if test {
                    (
                        BTreeSet::new(),
                        Vec::new(),
                        format!("doctest {}", spec.name),
                    )
                } else {
                    // Rustdoc writes shared search index and static resources.
                    // Serialize writers, not their compilation prerequisites.
                    let deps = previous.into_iter().collect();
                    previous = Some(self.nodes.len());
                    (
                        deps,
                        vec![
                            self.docs_directory()
                                .join(crate_name(&spec.name))
                                .join("index.html"),
                        ],
                        format!("document {}", spec.name),
                    )
                };
                self.requested.insert(self.nodes.len());
                self.nodes.push(Node {
                    action: Action::Rustdoc { unit, target, test },
                    deps,
                    outputs,
                    label,
                });
            }
        }
        let allocated = self.nodes.len() > first;
        if test {
            ensure!(
                !self.options.has(crate::PlanFlag::DocOnly) || allocated,
                "no selected documentation tests"
            );
        } else {
            ensure!(allocated, "no documentation targets selected");
        }
        Ok(())
    }

    fn dependencies(&mut self) -> Result<()> {
        for index in 0..self.nodes.len() {
            let mut deps = self.nodes[index].deps.clone();
            match self.nodes[index].action {
                Action::Compile {
                    unit,
                    target,
                    script,
                    test,
                    ..
                } => {
                    for edge in &self.graph.units[unit].edges {
                        let required = dependency_set(self.target(unit, target), script, test)
                            .contains(edge.kind);
                        if required {
                            deps.insert(
                                self.libraries[edge.unit].context("dependency has no library")?,
                            );
                        }
                    }
                    if !script {
                        if self.target(unit, target).kind == TargetKind::Test {
                            deps.extend(self.binary_publications[unit].iter().copied());
                        }
                        if let Some(script) = self.scripts[unit] {
                            deps.insert(script);
                        }
                        if self.target(unit, target).kind != TargetKind::Library
                            && let Some(lib) = self.libraries[unit]
                        {
                            deps.insert(lib);
                        }
                    }
                }
                Action::Script {
                    unit,
                    execution: ScriptExecution::Process { .. },
                } => {
                    let metadata = self.metadata_units(unit);
                    deps.extend(metadata.iter().filter_map(|&dep| self.scripts[dep]));
                    self.script_inputs.metadata.insert(unit, metadata);
                }
                Action::Rustdoc { unit, target, test } => {
                    for edge in &self.graph.units[unit].edges {
                        if dependency_set(self.target(unit, target), false, test)
                            .contains(edge.kind)
                        {
                            deps.insert(
                                self.libraries[edge.unit].context("missing rustdoc dependency")?,
                            );
                        }
                    }
                    if let Some(script) = self.scripts[unit] {
                        deps.insert(script);
                    }
                    if (test || self.target(unit, target).kind != TargetKind::Library)
                        && let Some(lib) = self.libraries[unit]
                    {
                        deps.insert(lib);
                    }
                }
                Action::Script {
                    execution: ScriptExecution::Configured { .. },
                    ..
                }
                | Action::Publish { .. }
                | Action::Run { .. } => {}
            }
            self.nodes[index].deps = deps;
        }
        Ok(())
    }

    fn validate_selected_closure(&mut self, readiness: &BuildGraph) -> Result<()> {
        // Use the exact closure already validated by the execution graph.
        for index in readiness.reverse_topological() {
            let node = &self.nodes[index];
            match node.action {
                Action::Compile { unit, .. }
                | Action::Rustdoc { unit, .. }
                | Action::Script { unit, .. }
                | Action::Run { unit, .. } => {
                    self.active_units.insert(unit);
                }
                Action::Publish { .. } => {}
            }
            if let Action::Compile { unit, target, .. } | Action::Rustdoc { unit, target, .. } =
                node.action
            {
                let target = self.target(unit, target);
                validate_target_name(&target.name)?;
                let source = &target.source;
                ensure!(
                    source.is_file(),
                    "missing selected target source {}",
                    source.display()
                );
            }
        }
        for &index in &self.active_units {
            let unit = &self.graph.units[index];
            // Cargo suppresses package-owned lint policy when consuming a
            // non-path dependency. Do not silently discard policy belonging
            // to a selected package or an active mutable path dependency.
            if unit.root || self.graph.sources[unit.package].is_none() {
                let manifest = self.unit_manifest(index);
                ensure!(
                    manifest.cargo_lint_requirements.is_empty(),
                    "native Cargo package-level lint evaluation is unsupported for {}: {}",
                    manifest.package.name,
                    manifest.cargo_lint_requirements.join(", ")
                );
            }
        }
        self.active_count = readiness.reverse_topological().len();
        Ok(())
    }

    fn compiler_tag(&self, index: usize) -> Result<&str> {
        self.compiler_tags
            .get(&index)
            .map(String::as_str)
            .context("compiler action has not been lowered")
    }

    fn lower_compiler(&mut self, index: usize) -> Result<Vec<PathBuf>> {
        let Action::Compile {
            unit,
            target,
            test,
            metadata,
            script,
        } = self.nodes[index].action
        else {
            bail!("not a compile action");
        };
        self.cache_profile(unit, script)?;
        let tag = self.compile_tag(
            unit,
            self.target(unit, target),
            test,
            metadata,
            self.host(unit, script),
            self.profile(unit, script)?,
        )?;
        let outputs = self.compiler_outputs(index, &tag)?;
        self.compiler_tags.insert(index, tag);
        Ok(outputs)
    }

    fn lower_script(&mut self, index: usize) -> Result<Vec<PathBuf>> {
        let Action::Script { unit, .. } = self.nodes[index].action else {
            bail!("not a script action");
        };
        self.cache_profile(unit, false)?;
        let Action::Script { ref execution, .. } = self.nodes[index].action else {
            bail!("not a script action");
        };
        let (tag, process) = match execution {
            ScriptExecution::Process { compiler } => {
                (self.compiler_tag(*compiler)?.to_owned(), true)
            }
            ScriptExecution::Configured { target, .. } => (
                self.compile_tag(
                    unit,
                    self.target(unit, *target),
                    false,
                    false,
                    self.host(unit, false),
                    self.profile(unit, false)?,
                )?,
                false,
            ),
        };
        let directory = self.intermediate.join("scripts").join(&tag);
        // Nextest runs the already-built harness in a later process. Keep only
        // generated data, not compiler intermediates or captured diagnostics.
        let out = if self.options.has(crate::PlanFlag::NextestInventory) {
            self.final_root.join("build").join(tag).join("out")
        } else {
            directory.join("out")
        };
        let mut outputs = vec![out.clone()];
        let capture = process.then(|| {
            let capture = ScriptCapture {
                stdout: directory.join("stdout"),
                stderr: directory.join("stderr"),
                result: OnceLock::new(),
            };
            outputs.extend([capture.stdout.clone(), capture.stderr.clone()]);
            capture
        });
        let state = ScriptState { out, capture };
        ensure!(
            self.script_states.insert(unit, state).is_none(),
            "duplicate script action for unit {unit}"
        );
        Ok(outputs)
    }

    fn lower_outputs(&mut self, readiness: &BuildGraph) -> Result<()> {
        // Predecessors before consumers; only selected compiler actions query names.
        for index in readiness.reverse_topological().rev() {
            let outputs = match self.nodes[index].action {
                Action::Compile { .. } => self.lower_compiler(index)?,
                Action::Script { .. } => self.lower_script(index)?,
                Action::Publish { compiler } => (0..self.nodes[compiler].outputs.len()
                    - usize::from(self.early_producers.contains(&compiler)))
                    .map(|ordinal| self.publication_destination(compiler, ordinal))
                    .collect::<Result<_>>()?,
                _ => continue,
            };
            self.nodes[index].outputs = outputs;
        }
        let mut paths = BTreeSet::new();
        for index in readiness.reverse_topological() {
            for path in &self.nodes[index].outputs {
                ensure!(
                    paths.insert(path),
                    "multiple build actions produce {}",
                    path.display()
                );
            }
        }
        Ok(())
    }

    fn resolve_lto(&mut self, readiness: &BuildGraph) -> Result<()> {
        let mut demand = vec![0_u8; self.nodes.len()];
        let mut policies = vec![LtoPolicy::Object; self.nodes.len()];
        for index in readiness.reverse_topological() {
            let node = &self.nodes[index];
            if let Action::Compile {
                unit,
                target,
                test,
                script,
                ..
            } = &node.action
            {
                let types = &self.target(*unit, *target).crate_types;
                let policy = choose_lto(
                    self.profile(*unit, *script)?,
                    self.host(*unit, *script),
                    *test,
                    types,
                    demand[index],
                );
                for &dependency in &node.deps {
                    if matches!(self.nodes[dependency].action, Action::Compile { .. }) {
                        demand[dependency] |= policy.demand();
                    }
                }
                policies[index] = policy;
            } else if matches!(node.action, Action::Rustdoc { .. }) {
                // Documentation tests can perform an ordinary native link.
                for &dependency in &node.deps {
                    if matches!(self.nodes[dependency].action, Action::Compile { .. }) {
                        demand[dependency] |= 1;
                    }
                }
            }
        }
        self.lto = policies;
        Ok(())
    }

    fn build_graph(&self) -> Result<BuildGraph> {
        let deps = self
            .nodes
            .iter()
            .enumerate()
            .map(|(index, node)| {
                node.deps
                    .iter()
                    .map(|&producer| {
                        if self.metadata_consumer(index)
                            && let Some(metadata) = self.early_path(producer)
                        {
                            return Ok(sccache_build::BuildDependency::Artifact {
                                producer,
                                path: path(metadata)?,
                            });
                        }
                        Ok(sccache_build::BuildDependency::Complete(producer))
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        let costs = self
            .nodes
            .iter()
            .map(|node| match node.action {
                Action::Compile { .. } => 10,
                Action::Script {
                    execution: ScriptExecution::Process { .. },
                    ..
                } => 5,
                _ => 1,
            })
            .collect::<Vec<_>>();
        BuildGraph::new_reachable(&deps, &costs, self.requested.iter().copied())
    }

    /// Return the number of selected actions.
    #[must_use = "use the selected action count"]
    pub const fn len(&self) -> usize {
        self.active_count
    }

    /// Test whether there are any selected actions.
    #[must_use = "use the selected action state"]
    pub const fn is_empty(&self) -> bool {
        self.active_count == 0
    }

    fn script_state(&self, unit: usize) -> Result<&ScriptState> {
        self.script_states
            .get(&unit)
            .context("build script action has not been lowered")
    }

    fn script_out(&self, unit: usize) -> Option<&Path> {
        self.script_states
            .get(&unit)
            .map(|state| state.out.as_path())
    }

    fn script_capture(&self, unit: usize) -> Result<&ScriptCapture> {
        self.script_state(unit)?
            .capture
            .as_ref()
            .context("configured script has no process capture")
    }

    fn script_result(&self, unit: usize) -> Result<Option<&ScriptOutput>> {
        let Some(index) = self.scripts[unit] else {
            return Ok(None);
        };
        let Action::Script { execution, .. } = &self.nodes[index].action else {
            bail!("invalid script action");
        };
        match execution {
            ScriptExecution::Configured { output, .. } => Ok(Some(output)),
            ScriptExecution::Process { .. } => Ok(Some(
                self.script_capture(unit)?
                    .result
                    .get()
                    .map(Box::as_ref)
                    .with_context(|| {
                        format!(
                            "build script for {} has not completed",
                            self.unit_manifest(unit).package.name
                        )
                    })?,
            )),
        }
    }

    fn clear_cargo_env(env: &mut BTreeMap<OsString, OsString>) {
        env.retain(|name, _| {
            let name = name.as_encoded_bytes();
            ![
                b"CARGO_PKG_".as_slice(),
                b"CARGO_CFG_",
                b"CARGO_FEATURE_",
                b"CARGO_BIN_EXE_",
                b"DEP_",
            ]
            .iter()
            .any(|prefix| name.starts_with(prefix))
                && ![
                    b"CARGO_PRIMARY_PACKAGE".as_slice(),
                    b"CARGO_BIN_NAME",
                    b"CARGO_CRATE_NAME",
                    b"CARGO_TARGET_TMPDIR",
                    b"OUT_DIR",
                    b"HOST",
                    b"TARGET",
                    b"PROFILE",
                    b"OPT_LEVEL",
                    b"DEBUG",
                    b"NUM_JOBS",
                ]
                .contains(&name)
        });
        env.remove(OsStr::new("CARGO"));
    }

    fn env(&self, unit: usize, target: &Target) -> BTreeMap<OsString, OsString> {
        let manifest = self.unit_manifest(unit);
        let mut env = self.settings.environment.clone();
        Self::clear_cargo_env(&mut env);
        let package = &manifest.package;
        let mut set = |key: &str, value: OsString| {
            env.insert(key.into(), value);
        };
        set("CARGO_MANIFEST_DIR", manifest.root.clone().into_os_string());
        set(
            "CARGO_MANIFEST_PATH",
            manifest.root.join("Cargo.toml").into_os_string(),
        );
        set("CARGO_PKG_NAME", package.name.clone().into());
        set("CARGO_PKG_VERSION", package.version.to_string().into());
        for (name, value) in [
            ("MAJOR", package.version.major),
            ("MINOR", package.version.minor),
            ("PATCH", package.version.patch),
        ] {
            set(
                &format!("CARGO_PKG_VERSION_{name}"),
                value.to_string().into(),
            );
        }
        set(
            "CARGO_PKG_VERSION_PRE",
            package.version.pre.to_string().into(),
        );
        for name in [
            "description",
            "homepage",
            "repository",
            "license",
            "license-file",
            "rust-version",
            "readme",
            "authors",
        ] {
            set(
                &format!("CARGO_PKG_{}", envify(name)),
                package
                    .metadata
                    .get(name)
                    .cloned()
                    .unwrap_or_default()
                    .into(),
            );
        }
        if matches!(target.kind, TargetKind::Test | TargetKind::Bench) {
            set(
                "CARGO_TARGET_TMPDIR",
                self.test_directory().into_os_string(),
            );
        }
        set("CARGO_CRATE_NAME", crate_name(&target.name).into());
        if target.kind == TargetKind::Binary {
            set("CARGO_BIN_NAME", target.name.clone().into());
        }
        if self.graph.units[unit].root {
            set("CARGO_PRIMARY_PACKAGE", "1".into());
        }
        if target.kind != TargetKind::BuildScript
            && let Some(out) = self.script_out(unit)
        {
            set("OUT_DIR", out.as_os_str().to_owned());
        }
        // A Git checkout may contain several sibling crates and shared
        // generated source paths. Canonicalize the complete source root, not
        // the transient location of each individual package.
        let build_root = self.graph.source_roots[self.graph.units[unit].package].path();
        set("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1".into());
        set(
            "SCCACHE_CANONICAL_BUILD_ROOT",
            build_root.as_os_str().to_owned(),
        );
        set(
            "SCCACHE_CANONICAL_TARGET_ROOT",
            self.intermediate.as_os_str().to_owned(),
        );
        set("CARGO_TARGET_DIR", self.intermediate.as_os_str().to_owned());
        set(
            "CARGO_BUILD_BUILD_DIR",
            self.intermediate.as_os_str().to_owned(),
        );
        set("RUSTC", self.toolchain.rustc.as_os_str().to_owned());
        if let Some(rustdoc) = &self.rustdoc {
            set("RUSTDOC", rustdoc.as_os_str().to_owned());
        }
        env
    }

    fn extern_path(&self, index: usize, prefer_metadata: bool) -> Result<&Path> {
        if prefer_metadata && let Some(path) = self.early_path(index) {
            return Ok(path);
        }
        self.nodes[index]
            .outputs
            .iter()
            .filter_map(|path| {
                let rank = match path.extension()?.to_str()? {
                    "rlib" => 0,
                    "rmeta" => 1,
                    "so" | "dll" | "dylib" => 2,
                    _ => return None,
                };
                Some((rank, path))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, path)| path.as_path())
            .context("dependency has no Rust-linkable artifact")
    }

    fn extern_arg(
        &self,
        args: &mut Vec<OsString>,
        alias: &str,
        index: usize,
        prefer_metadata: bool,
    ) -> Result<()> {
        let mut extern_arg = OsString::from(format!("{}=", crate_name(alias)));
        extern_arg.push(self.extern_path(index, prefer_metadata)?);
        args.extend(["--extern".into(), extern_arg]);
        Ok(())
    }

    // Cargo compiles path sources inside the invoking workspace with a
    // workspace-relative source and working directory. Sources outside
    // that workspace (and immutable registry/Git sources) retain their
    // package directory. The working directory is part of the command
    // semantics, including relative search paths and linker arguments.
    fn compiler_source<'b>(&'b self, unit: usize, target: &'b Target) -> (&'b Path, &'b Path) {
        if self.graph.sources[self.graph.units[unit].package].is_none()
            && let Ok(source) = target.source.strip_prefix(&self.workspace.root)
        {
            return (source, &self.workspace.root);
        }
        (&target.source, &self.unit_manifest(unit).root)
    }

    fn set_compiler_root(&self, unit: usize, cwd: &Path, env: &mut BTreeMap<OsString, OsString>) {
        let source_root = self.graph.source_roots[self.graph.units[unit].package].path();
        // Preserve the full verified source root when it already contains
        // the compiler directory. A nested local package compiled from
        // the invoking workspace needs the enclosing root instead.
        let root = if cwd.starts_with(source_root) {
            source_root
        } else {
            cwd
        };
        env.insert(
            "SCCACHE_CANONICAL_BUILD_ROOT".into(),
            root.as_os_str().to_owned(),
        );
    }

    fn emit_kinds(&self, index: usize, metadata: bool) -> &'static str {
        if metadata {
            "dep-info,metadata"
        } else if self.early_producers.contains(&index) {
            "dep-info,metadata,link"
        } else {
            "dep-info,link"
        }
    }

    fn compiler_environment_inputs(&self, unit: usize, script: bool) -> Result<BTreeSet<Vec<u8>>> {
        let mut environment_inputs = self
            .settings
            .document
            .get("env")
            .and_then(toml::Value::as_table)
            .into_iter()
            .flat_map(|table| table.keys())
            .map(|name| name.as_bytes().to_vec())
            .collect::<BTreeSet<_>>();
        if !script && let Some(output) = self.script_result(unit)? {
            environment_inputs.extend(output.env.keys().map(|name| name.as_bytes().to_vec()));
        }
        if let Some(names) = self
            .unit_manifest(unit)
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("sccache"))
            .and_then(|metadata| metadata.get("environment"))
            .and_then(toml::Value::as_array)
        {
            environment_inputs.extend(
                names
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .map(|name| name.as_bytes().to_vec()),
            );
        }
        Ok(environment_inputs)
    }

    /// Follow the compiler dependency graph, not the contents of the shared
    /// output directories. A procedural macro must be available as executable
    /// code even when its caller only needs metadata. Its own prerequisite
    /// libraries therefore use the full-artifact closure.
    fn compile_inputs(
        &self,
        index: usize,
        unit: usize,
        target: &Target,
        tag: &str,
        script: bool,
    ) -> Result<CompilerInputs> {
        let mut artifacts = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut pending = vec![(index, self.metadata_consumer(index))];
        while let Some((consumer, prefer_metadata)) = pending.pop() {
            for &producer in &self.nodes[consumer].deps {
                // Script execution, test binaries and publications are not
                // Rust library dependencies. Their effects are independent
                // inputs, not an excuse to traverse their compiler graphs.
                let Action::Compile {
                    unit,
                    target,
                    test: false,
                    script: false,
                    ..
                } = self.nodes[producer].action
                else {
                    continue;
                };
                if self.target(unit, target).kind != TargetKind::Library {
                    continue;
                }
                if !visited.insert((producer, prefer_metadata)) {
                    continue;
                }
                if prefer_metadata && let Some(metadata) = self.early_path(producer) {
                    artifacts.insert(path(metadata)?);
                } else {
                    for output in &self.nodes[producer].outputs {
                        if matches!(
                            output.extension().and_then(OsStr::to_str),
                            Some("rlib" | "rmeta" | "so" | "dll" | "dylib")
                        ) {
                            artifacts.insert(path(output)?);
                        }
                    }
                }
                pending.push((
                    producer,
                    prefer_metadata && self.metadata_consumer(producer),
                ));
            }
        }
        let host = self.host(unit, script);
        let mut artifact_directories = BTreeSet::from([path(&self.output_dir(host))?]);
        if !host {
            artifact_directories.insert(path(&self.output_dir(true))?);
        }
        let environment_inputs = self.compiler_environment_inputs(unit, script)?;
        let source = self.graph.source_roots[self.graph.units[unit].package].clone();
        Ok(CompilerInputs {
            environment_inputs,
            cargo_metadata: if self.uses_clippy(unit, script) {
                self.cargo_metadata.clone()
            } else {
                None
            },
            artifact_directories,
            source,
            artifacts,
            dep_info: Some(path(
                &self
                    .output_dir(self.host(unit, script))
                    .join(format!("{}-{tag}.d", crate_name(&target.name))),
            )?),
            generated: if script {
                None
            } else {
                self.script_out(unit).map(path).transpose()?
            },
        })
    }

    /// Cargo exposes the package's runnable binaries both to rustc compiling
    /// an integration test and to the launched test process. Both must point
    /// into the same publication root, never at an inherited caller alias.
    fn executable_target_env(
        &self,
        unit: usize,
        target: &Target,
    ) -> Result<BTreeMap<OsString, OsString>> {
        let mut env = self.env(unit, target);
        if target.kind == TargetKind::Test {
            for (name, &compiler) in &self.binaries[unit] {
                env.insert(
                    format!("CARGO_BIN_EXE_{name}").into(),
                    self.binary_destination(compiler)?.into_os_string(),
                );
            }
        }
        Ok(env)
    }

    fn compile_action(&self, index: usize) -> Result<PlanAction> {
        let Action::Compile {
            unit,
            target: target_index,
            test,
            metadata,
            script,
        } = &self.nodes[index].action
        else {
            bail!("expected compiler action");
        };
        let (unit, target_index, test, metadata, script) =
            (*unit, *target_index, *test, *metadata, *script);
        let manifest = self.unit_manifest(unit);
        let target = self.target(unit, target_index);
        let host = self.host(unit, script);
        let tag = self.compiler_tag(index)?;
        let profile = self.profile(unit, script)?;
        let platform = if host {
            &self.toolchain.host
        } else {
            &self.toolchain.target
        };
        let mut env = self.executable_target_env(unit, target)?;
        let (source, cwd) = self.compiler_source(unit, target);
        let mut args = target_arguments(manifest, target, source, test);
        if test && target.tests.harness {
            args.push("--test".into());
        }
        args.extend([
            "--emit".into(),
            self.emit_kinds(index, metadata).into(),
            "--error-format=json".into(),
            "--json=diagnostic-rendered-ansi,artifacts".into(),
            "-C".into(),
            format!("metadata={tag}").into(),
            "-C".into(),
            format!("extra-filename=-{tag}").into(),
            "--out-dir".into(),
            self.output_dir(host).into_os_string(),
        ]);
        if !host && let Some(target) = &self.toolchain.explicit_target {
            args.extend(["--target".into(), target.clone()]);
        }
        self.codegen_arguments(index, profile, test, metadata, &mut args);
        if let Some(linker) = self.settings.linker(platform)? {
            let mut arg = OsString::from("linker=");
            arg.push(linker);
            args.extend(["-C".into(), arg]);
        }
        self.dependency_arguments(
            unit,
            target,
            (script, test, self.metadata_consumer(index)),
            &mut args,
            &mut env,
        )?;
        args.extend_from_slice(self.toolchain.rustflags(host));
        args.extend(manifest.lint_arguments.iter().map(OsString::from));
        if self.uses_clippy(unit, script) {
            args.extend(self.options.trailing.iter().cloned());
        }
        if !self.graph.units[unit].root {
            args.extend(["--cap-lints".into(), "allow".into()]);
        }
        let exe = if self.uses_clippy(unit, script) {
            let (driver, cargo) = self.clippy.as_ref().context("Clippy tools unavailable")?;
            // Stock Clippy owns the metadata query and lint semantics.
            env.insert("CARGO".into(), cargo.as_os_str().to_owned());
            let metadata = self
                .cargo_metadata
                .as_ref()
                .context("missing Cargo metadata inputs for Clippy")?;
            env.insert(
                "CARGO_HOME".into(),
                metadata.cargo_home.as_path().as_os_str().to_owned(),
            );
            // Metadata resolution already happened on the caller. The worker
            // only consumes the admitted cache files; it must not fetch again.
            env.insert("CARGO_NET_OFFLINE".into(), "true".into());
            driver
        } else {
            &self.toolchain.rustc
        };
        // Canonical path policy is frontend-owned, even after script directives.
        env.insert("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into());
        self.set_compiler_root(unit, cwd, &mut env);
        Ok(PlanAction::Compile {
            command: self.command(exe, cwd, args, env)?,
            inputs: self.compile_inputs(index, unit, target, tag, script)?,
        })
    }

    fn codegen_arguments(
        &self,
        index: usize,
        profile: &Profile,
        test: bool,
        metadata: bool,
        args: &mut Vec<OsString>,
    ) {
        args.extend(profile.arguments(test).into_iter().map(OsString::from));
        if profile.incremental()
            && (metadata || matches!(self.lto[index], LtoPolicy::Object | LtoPolicy::Off))
        {
            args.push(sccache_build::RUST_INCREMENTAL_ARGUMENT.into());
        }
        if !metadata {
            args.extend(self.lto[index].arguments());
        }
    }

    fn dependency_arguments(
        &self,
        unit: usize,
        target: &Target,
        (script, test, prefer_metadata): (bool, bool, bool),
        args: &mut Vec<OsString>,
        env: &mut BTreeMap<OsString, OsString>,
    ) -> Result<()> {
        let host = self.host(unit, script);
        let manifest = self.unit_manifest(unit);
        // rustc does not place proc_macro in the extern prelude merely
        // because the crate type is proc-macro.
        if target.crate_types.iter().any(|kind| kind == "proc-macro") {
            args.extend(["--extern".into(), "proc_macro".into()]);
        }
        for feature in &self.graph.units[unit].features {
            args.extend(["--cfg".into(), format!("feature={feature:?}").into()]);
        }
        let cfg_features = manifest
            .effective_features()
            .keys()
            .map(|f| format!("{f:?}"))
            .collect::<Vec<_>>();
        args.extend([
            "--check-cfg".into(),
            "cfg(docsrs,test)".into(),
            "--check-cfg".into(),
            format!("cfg(feature, values({}))", cfg_features.join(", ")).into(),
        ]);
        let mut dependency_dir = OsString::from("dependency=");
        dependency_dir.push(self.output_dir(host));
        args.extend(["-L".into(), dependency_dir]);
        if !host {
            let mut dir = OsString::from("dependency=");
            dir.push(self.output_dir(true));
            args.extend(["-L".into(), dir]);
        }
        let mut aliases = BTreeMap::new();
        for edge in &self.graph.units[unit].edges {
            if dependency_set(target, script, test).contains(edge.kind) {
                let library = self.libraries[edge.unit].context("missing extern library")?;
                if let Some(previous) = aliases.insert(crate_name(&edge.alias), library) {
                    ensure!(
                        previous == library,
                        "conflicting extern alias {} for selected target",
                        edge.alias
                    );
                }
            }
        }
        for (alias, library) in aliases {
            self.extern_arg(args, &alias, library, prefer_metadata)?;
        }
        if !script
            && target.kind != TargetKind::Library
            && let Some(lib) = self.libraries[unit]
        {
            self.extern_arg(args, &self.graph.library(unit)?.name, lib, prefer_metadata)?;
        }
        if !script {
            self.apply_script_output(unit, target, test, args, env)?;
        }
        self.visit_dependency_links(unit, dependency_set(target, script, test), |directive| {
            match directive {
                LinkDirective::Search(value) => args.extend(["-L".into(), value.into()]),
                LinkDirective::Argument(LinkScope::Cdylib, value)
                    if !script && LinkScope::Cdylib.applies_to(target, test) =>
                {
                    args.extend(["-C".into(), format!("link-arg={value}").into()]);
                }
                _ => {}
            }
        })?;
        Ok(())
    }

    fn apply_script_output(
        &self,
        unit: usize,
        target: &Target,
        test: bool,
        args: &mut Vec<OsString>,
        env: &mut BTreeMap<OsString, OsString>,
    ) -> Result<()> {
        if let Some(output) = self.script_result(unit)? {
            env.extend(output.env.iter().map(|(k, v)| (k.into(), v.into())));
            for cfg in &output.cfg {
                args.extend(["--cfg".into(), cfg.into()]);
            }
            for cfg in &output.check_cfg {
                args.extend(["--check-cfg".into(), cfg.into()]);
            }
            let has_lib = self.libraries[unit].is_some();
            for directive in &output.links {
                match directive {
                    LinkDirective::Search(value) => args.extend(["-L".into(), value.into()]),
                    LinkDirective::Library(value)
                        if !has_lib || target.kind == TargetKind::Library =>
                    {
                        args.extend(["-l".into(), value.into()]);
                    }
                    LinkDirective::Argument(scope, value) if scope.applies_to(target, test) => {
                        args.extend(["-C".into(), format!("link-arg={value}").into()]);
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn rustdoc_action(&self, unit: usize, target_index: usize, test: bool) -> Result<PlanAction> {
        let manifest = self.unit_manifest(unit);
        let target = self.target(unit, target_index);
        let host = self.host(unit, false);
        let mut env = self.env(unit, target);
        let (source, cwd) = self.compiler_source(unit, target);
        let mut args = target_arguments(manifest, target, source, false);
        if !host && let Some(target) = &self.toolchain.explicit_target {
            args.extend(["--target".into(), target.clone()]);
        }
        self.dependency_arguments(unit, target, (false, test, false), &mut args, &mut env)?;
        let platform = if host {
            &self.toolchain.host
        } else {
            &self.toolchain.target
        };
        if let Some(linker) = self.settings.linker(platform)? {
            let mut flag = OsString::from("linker=");
            flag.push(linker);
            args.extend(["-C".into(), flag]);
        }
        if test {
            // Doctest rustc invocations enter the same managed compiler path.
            args.extend([
                "--test".into(),
                "-Z".into(),
                "unstable-options".into(),
                "--test-builder".into(),
                self.toolchain.rustc.clone().into_os_string(),
                "--test-builder-wrapper".into(),
                std::env::current_exe()?.into_os_string(),
                "--test-run-directory".into(),
                manifest.root.clone().into_os_string(),
            ]);
            if let Some(lib) = self.libraries[unit] {
                self.extern_arg(&mut args, &target.name, lib, false)?;
            }
            for argument in &self.options.trailing {
                args.extend(["--test-args".into(), argument.clone()]);
            }
        } else {
            args.extend(["--out-dir".into(), self.docs_directory().into_os_string()]);
            args.extend(self.options.trailing.iter().cloned());
        }
        self.runtime_libraries(unit, host, dependency_set(target, false, test), &mut env)?;
        args.extend(manifest.lint_arguments.iter().map(OsString::from));
        let platform = if host {
            &self.toolchain.host
        } else {
            &self.toolchain.target
        };
        args.extend(self.settings.rustdocflags(
            platform,
            host,
            self.toolchain.explicit_target.is_some(),
        )?);
        self.set_compiler_root(unit, cwd, &mut env);
        Ok(PlanAction::Process {
            command: self.command(
                self.rustdoc.as_deref().context("missing rustdoc")?,
                cwd,
                args,
                env,
            )?,
            inherit_stdin: false,
        })
    }

    fn runtime_library_dirs(
        &self,
        unit: usize,
        host: bool,
        dependencies: DependencySet,
    ) -> Result<Vec<PathBuf>> {
        let mut directories = vec![self.output_dir(host)];
        let mut add_search = |search: &str| {
            let path = PathBuf::from(search.split_once('=').map_or(search, |(_, p)| p));
            if path.starts_with(&self.intermediate) {
                directories.push(path);
            }
        };
        if dependencies != DependencySet::Build {
            self.visit_script_searches(unit, &mut add_search)?;
        }
        self.visit_dependency_searches(unit, dependencies, add_search)?;
        if let Some(sysroot) = self.toolchain.rustc.parent().and_then(Path::parent) {
            directories.push(sysroot.join("lib"));
            let platform = if host {
                &self.toolchain.host
            } else {
                &self.toolchain.target
            };
            directories.push(
                sysroot
                    .join("lib/rustlib")
                    .join(&platform.triple)
                    .join("lib"),
            );
        }
        Ok(directories)
    }

    fn runtime_libraries(
        &self,
        unit: usize,
        host: bool,
        dependencies: DependencySet,
        env: &mut BTreeMap<OsString, OsString>,
    ) -> Result<()> {
        let mut directories = self.runtime_library_dirs(unit, host, dependencies)?;
        let variable = if cfg!(target_os = "macos") {
            "DYLD_FALLBACK_LIBRARY_PATH"
        } else if cfg!(windows) {
            "PATH"
        } else {
            "LD_LIBRARY_PATH"
        };
        if let Some(existing) = env.get(OsStr::new(variable)) {
            directories.extend(std::env::split_paths(existing));
        }
        env.insert(variable.into(), std::env::join_paths(directories)?);
        Ok(())
    }

    fn script_dependency_metadata(
        &self,
        unit: usize,
        env: &mut BTreeMap<OsString, OsString>,
    ) -> Result<()> {
        let units = self
            .script_inputs
            .metadata
            .get(&unit)
            .context("missing build script metadata dependencies")?;
        for &dep in units {
            let links = self
                .unit_manifest(dep)
                .package
                .links
                .as_deref()
                .context("missing metadata links name")?;
            let output = self
                .script_result(dep)?
                .context("missing dependency script result")?;
            for (name, value) in &output.metadata {
                env.insert(
                    format!("DEP_{}_{}", envify(links), envify(name)).into(),
                    value.into(),
                );
            }
        }
        Ok(())
    }

    fn script_features(&self, unit: usize, env: &mut BTreeMap<OsString, OsString>) {
        // Cargo exports the feature cfg even for an empty feature set.
        env.insert(
            "CARGO_CFG_FEATURE".into(),
            self.graph.units[unit]
                .features
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(",")
                .into(),
        );
        for feature in &self.graph.units[unit].features {
            env.insert(
                format!("CARGO_FEATURE_{}", envify(feature)).into(),
                "1".into(),
            );
        }
    }

    fn script_action(&self, unit: usize, compiler: usize) -> Result<PlanAction> {
        let state = self.script_state(unit)?;
        let out = &state.out;
        let ScriptCapture { stdout, stderr, .. } = self.script_capture(unit)?;
        let manifest = self.unit_manifest(unit);
        let target = manifest
            .targets
            .iter()
            .find(|t| t.kind == TargetKind::BuildScript)
            .context("missing script target")?;
        let mut env = self.env(unit, target);
        env.remove(OsStr::new("RUSTFLAGS"));
        let host = self.graph.units[unit].domain == BuildDomain::Host;
        let platform = if host {
            &self.toolchain.host
        } else {
            &self.toolchain.target
        };
        let profile = self.profile(unit, false)?;
        env.extend(
            platform
                .script_environment(profile.script_debug_assertions())
                .map(|(k, v)| (k.into(), v.into())),
        );
        self.script_features(unit, &mut env);
        for (name, value) in [
            ("HOST", self.toolchain.host.triple.clone()),
            ("TARGET", platform.triple.clone()),
            ("PROFILE", profile.script_profile().into()),
            (
                "OPT_LEVEL",
                profile
                    .options
                    .get("opt-level")
                    .cloned()
                    .unwrap_or_else(|| "0".into()),
            ),
            (
                "DEBUG",
                (profile
                    .options
                    .get("debug")
                    .is_some_and(|v| !matches!(v.as_str(), "0" | "false" | "none")))
                .to_string(),
            ),
            (
                "NUM_JOBS",
                std::thread::available_parallelism()
                    .map_or(1, std::num::NonZeroUsize::get)
                    .to_string(),
            ),
        ] {
            env.insert(name.into(), value.into());
        }
        env.insert("OUT_DIR".into(), out.as_os_str().to_owned());
        env.insert(
            "CARGO_ENCODED_RUSTFLAGS".into(),
            self.toolchain.encoded_rustflags(host).to_owned(),
        );
        self.script_dependency_metadata(unit, &mut env)?;
        env.insert("CARGO".into(), std::env::current_exe()?.into_os_string());
        self.runtime_libraries(unit, true, DependencySet::Build, &mut env)?;
        let executable = self.nodes[compiler]
            .outputs
            .first()
            .context("build script has no executable")?;
        Ok(PlanAction::BuildScript {
            command: self.command(executable, &manifest.root, vec![], env)?,
            outputs: ScriptOutputs {
                tree: path(out)?,
                stdout: path(stdout)?,
                stderr: path(stderr)?,
            },
        })
    }

    fn run_action(
        &self,
        unit: usize,
        compiler: usize,
        publication: Option<usize>,
    ) -> Result<PlanAction> {
        let executable = self.nodes[publication.unwrap_or(compiler)]
            .outputs
            .first()
            .context("missing executable")?;
        let Action::Compile { target, test, .. } = self.nodes[compiler].action else {
            bail!("invalid test compiler")
        };
        let target = self.target(unit, target);
        let mut env = self.executable_target_env(unit, target)?;
        if let Some(output) = self.script_result(unit)? {
            env.extend(output.env.iter().map(|(k, v)| (k.into(), v.into())));
        }
        env.insert("CARGO".into(), std::env::current_exe()?.into_os_string());
        let host = self.host(unit, false);
        self.runtime_libraries(unit, host, dependency_set(target, false, test), &mut env)?;
        let platform = if host {
            &self.toolchain.host
        } else {
            &self.toolchain.target
        };
        let cwd = &self.unit_manifest(unit).root;
        let (executable, arguments) =
            if let Some((runner, mut arguments)) = self.settings.runner(platform, cwd)? {
                arguments.push(executable.as_os_str().to_owned());
                arguments.extend(self.options.trailing.iter().cloned());
                (runner, arguments)
            } else {
                (executable.clone(), self.options.trailing.clone())
            };
        Ok(PlanAction::Process {
            command: self.command(&executable, cwd, arguments, env)?,
            inherit_stdin: self.options.mode == Mode::Run,
        })
    }

    /// Enumerate runnable final publications after execution, using the
    /// resolved target identities rather than scanning filenames or logs.
    ///
    /// # Errors
    /// Missing publication, package identity, or build-script output.
    pub fn retained_executables(&self) -> Result<Vec<RetainedExecutable>> {
        let mut artifacts = Vec::new();
        for node in &self.nodes {
            let Action::Publish { compiler } = node.action else {
                continue;
            };
            let Some(path) = node.outputs.first() else {
                continue;
            };
            let Action::Compile {
                unit, target, test, ..
            } = self.nodes[compiler].action
            else {
                bail!("publication must have a compiler action");
            };
            let target = self.target(unit, target);
            if !test && !target.crate_types.iter().any(|kind| kind == "bin") {
                continue;
            }
            let manifest = self.unit_manifest(unit);
            let package = crate::metadata::package_id(
                &manifest.package.name,
                &manifest.package.version,
                self.graph.sources[self.graph.units[unit].package].as_deref(),
                &manifest.root,
            )?;
            let kind = crate::metadata::target_kind(target);
            let library_dirs = self.runtime_library_dirs(
                unit,
                self.host(unit, false),
                dependency_set(target, false, test),
            )?;
            artifacts.push(RetainedExecutable {
                package,
                name: target.name.clone(),
                kind,
                test,
                path: path.clone(),
                cwd: manifest.root.clone(),
                library_dirs,
            });
        }
        Ok(artifacts)
    }

    /// The completed plan owns the generated runtime data directories.
    #[must_use = "use the generated runtime data directories"]
    pub fn retained_generated_directories(&self) -> BTreeSet<PathBuf> {
        self.script_states
            .values()
            .map(|state| state.out.clone())
            .collect()
    }

    /// Materialize a ready action using its completed prerequisite outputs.
    ///
    /// # Errors
    /// Invalid action ID, malformed build-script directives or unavailable inputs.
    pub fn prepare(&self, index: usize) -> Result<PlanNode> {
        let node = self.nodes.get(index).context("unknown build action")?;
        let action = match &node.action {
            Action::Compile { .. } => self.compile_action(index)?,
            Action::Script {
                unit,
                execution: ScriptExecution::Process { compiler },
            } => self.script_action(*unit, *compiler)?,
            Action::Script {
                unit,
                execution: ScriptExecution::Configured { .. },
            } => PlanAction::CreateDirectory {
                path: path(&self.script_state(*unit)?.out)?,
            },
            Action::Publish { compiler } => PlanAction::Publish {
                artifacts: self.nodes[*compiler]
                    .outputs
                    .iter()
                    .zip(&node.outputs)
                    .map(|(source, destination)| {
                        Ok(ArtifactPublication {
                            source: path(source)?,
                            destination: path(destination)?,
                        })
                    })
                    .collect::<Result<_>>()?,
            },
            Action::Rustdoc { unit, target, test } => self.rustdoc_action(*unit, *target, *test)?,
            Action::Run {
                unit,
                compiler,
                publication,
            } => self.run_action(*unit, *compiler, *publication)?,
        };
        let mut directories = node
            .outputs
            .iter()
            .filter_map(|path| path.parent())
            .map(path)
            .collect::<Result<Vec<_>>>()?;
        if let PlanAction::Compile { inputs, .. } = &action {
            directories.extend(inputs.artifact_directories.iter().cloned());
            directories.sort();
            directories.dedup();
        }
        if let Action::Compile { unit, target, .. } = node.action
            && matches!(
                self.target(unit, target).kind,
                TargetKind::Test | TargetKind::Bench
            )
        {
            directories.push(path(&self.test_directory())?);
        }
        Ok(PlanNode {
            label: node.label.clone(),
            dependencies: node.deps.iter().copied().collect(),
            estimated_cost: 1,
            directories,
            early_outputs: self
                .early_path(index)
                .map(path)
                .transpose()?
                .into_iter()
                .collect(),
            required_outputs: node
                .outputs
                .iter()
                .map(|p| path(p))
                .collect::<Result<_>>()?,
            action,
        })
    }

    /// Consume completed action diagnostics before releasing dependents.
    ///
    /// # Errors
    /// Invalid action ID or unreadable or malformed build-script output.
    pub fn complete(&self, index: usize, completion: PlanCompletion) -> Result<()> {
        let node = self.nodes.get(index).context("unknown build action")?;
        match (&node.action, completion) {
            (
                Action::Script {
                    unit,
                    execution: ScriptExecution::Process { .. },
                },
                PlanCompletion::BuildScript(completed),
            ) => {
                let result = &self.script_capture(*unit)?.result;
                ensure!(
                    result.get().is_none(),
                    "build script completed twice: {}",
                    node.label
                );
                let manifest = self.unit_manifest(*unit);
                let policy = crate::ScriptPolicy::for_package(
                    manifest,
                    &self.toolchain.release,
                    self.settings.invocation_variable("RUSTC_BOOTSTRAP"),
                )?;
                let mut output = completed
                    .read_stdout(|reader| ScriptOutput::read(reader, policy))
                    .with_context(|| format!("parse completed {}", node.label))?;
                output
                    .validate_link_targets(&manifest.targets)
                    .with_context(|| format!("validate completed {}", node.label))?;
                let mut failed = false;
                for diagnostic in &output.diagnostics {
                    match diagnostic {
                        crate::ScriptDiagnostic::Warning(message) => {
                            eprintln!("warning: {}: {message}", node.label);
                        }
                        crate::ScriptDiagnostic::Error(message) => {
                            eprintln!("error: {}: {message}", node.label);
                            failed = true;
                        }
                    }
                }
                ensure!(!failed, "build script reported errors: {}", node.label);
                result
                    .set(Box::new(output))
                    .map_err(|_| anyhow::anyhow!("build script completed twice: {}", node.label))?;
            }
            (
                Action::Script {
                    execution: ScriptExecution::Process { .. },
                    ..
                },
                PlanCompletion::Finished,
            )
            | (_, PlanCompletion::BuildScript(_)) => {
                bail!("completion does not match {}", node.label)
            }
            (_, PlanCompletion::Finished) => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod configured_scripts_tests;
#[cfg(test)]
mod script_inputs_tests;
#[cfg(test)]
mod script_profile_tests;
#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Lockfile, ResolveOptions, Sources};
    use std::fs;

    fn lint_package(root: &Path, name: &str, body: &str) -> Result<()> {
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            format!("[package]\nname={name:?}\nversion='1.0.0'\nedition='2024'\n{body}"),
        )?;
        Ok(())
    }

    fn lint_graph(
        sources: &Sources<'_>,
        workspace: &Workspace,
        toolchain: &Toolchain,
    ) -> Result<Graph> {
        Graph::resolve(
            sources,
            ResolveOptions {
                selected: workspace.defaults.clone(),
                features: BTreeSet::new(),
                default_features: true,
                all_features: false,
                dev_dependencies: false,
                host: toolchain.host.clone(),
                target: toolchain.target.clone(),
                source_jobs: std::num::NonZeroUsize::MIN,
            },
        )
    }

    fn assert_lint_pair(arguments: &[Vec<u8>], flag: &[u8], lint: &[u8]) {
        assert!(
            arguments
                .windows(2)
                .any(|pair| pair[0] == flag && pair[1] == lint),
            "missing compiler lint {:?}",
            String::from_utf8_lossy(lint)
        );
    }

    fn assert_lint_plan(
        graph: &Graph,
        workspace: &Workspace,
        settings: &Settings,
        toolchain: &Toolchain,
        root: &Path,
    ) -> Result<()> {
        let options = PlanOptions {
            mode: Mode::Check,
            ..PlanOptions::default()
        };
        let (planner, ready) = Planner::select(
            graph,
            workspace,
            settings,
            toolchain,
            &options,
            root.join("intermediate"),
            root.join("target"),
        )?
        .lower()?;
        for index in ready.reverse_topological() {
            let Action::Compile { unit, .. } = planner.nodes[index].action else {
                continue;
            };
            let PlanAction::Compile { command, .. } = planner.prepare(index)?.action else {
                bail!("expected compiler");
            };
            let args = &command.arguments;
            assert!(args.iter().all(|arg| !arg.starts_with(b"cargo::")));
            if graph.units[unit].root {
                assert_lint_pair(args, b"-D", b"unsafe_code");
                assert_lint_pair(args, b"-W", b"clippy::pedantic");
            } else {
                assert_lint_pair(args, b"-D", b"unused");
                assert_lint_pair(args, b"-A", b"dead_code");
                assert_lint_pair(args, b"-D", b"rustdoc::broken_intra_doc_links");
                assert_lint_pair(args, b"--check-cfg", b"cfg(native_build)");
                assert_lint_pair(args, b"--cap-lints", b"allow");
                let unused = args
                    .iter()
                    .position(|arg| arg == b"unused")
                    .context("missing lint")?;
                let dead = args
                    .iter()
                    .position(|arg| arg == b"dead_code")
                    .context("missing lint")?;
                assert!(unused < dead, "specific override must follow group");
            }
        }
        Ok(())
    }

    fn assert_local_cargo_policy_rejected(
        graph: &Graph,
        workspace: &Workspace,
        settings: &Settings,
        toolchain: &Toolchain,
        root: &Path,
        package: &str,
    ) -> Result<()> {
        let error = Planner::select(
            graph,
            workspace,
            settings,
            toolchain,
            &PlanOptions::default(),
            root.join("intermediate"),
            root.join("target"),
        )
        .err()
        .context("local Cargo policy was silently discarded")?;
        assert!(
            format!("{error:#}").contains(&format!(
                "native Cargo package-level lint evaluation is unsupported for {package}: cargo::"
            )),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn cargo_lints_are_separate_for_registry_dependencies_and_selected_packages() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let app = root.join("consumer");
        let dependency = root.join("leased-source-1.0.0");
        lint_package(
            &app,
            "consumer",
            r#"
[dependencies]
leased-source = "=1.0.0"
[lints.rust]
unsafe_code = "deny"
[lints.clippy]
pedantic = "warn"
[lints.cargo]
unknown_lints = "allow"
"#,
        )?;
        lint_package(
            &dependency,
            "leased-source",
            r#"
[lints.cargo]
non_kebab_case_features = "deny"
unknown_lints = "deny"
unused_dependencies = "deny"
[lints.rust]
unused = { level = "deny", priority = -1 }
dead_code = "allow"
unexpected_cfgs = { level = "warn", check-cfg = ["cfg(native_build)"] }
[lints.rustdoc]
broken_intra_doc_links = "deny"
"#,
        )?;
        let workspace = Workspace::discover(&app.join("Cargo.toml"))?;
        let settings = Settings::default();
        let toolchain =
            crate::CompilerIdentity::test_toolchain(&app)?.platforms(None, &settings)?;
        let lock = Lockfile {
            version: Some(4),
            packages: vec![
                crate::LockedPackage {
                    name: "consumer".into(),
                    version: "1.0.0".parse()?,
                    source: None,
                    checksum: None,
                    dependencies: vec!["leased-source".into()],
                },
                crate::LockedPackage {
                    name: "leased-source".into(),
                    version: "1.0.0".parse()?,
                    source: Some(crate::registry::CRATES_IO.into()),
                    checksum: Some("12".repeat(32)),
                    dependencies: Vec::new(),
                },
            ],
        };
        let provider = |request: &crate::RegistryRequest| {
            crate::test_support::registry_projection(&dependency, request)
        };
        let mut sources = Sources::new(&workspace, lock, None, root.join("sources"));
        sources.package_tree = Some(&provider);
        let mut graph = lint_graph(&sources, &workspace, &toolchain)?;
        assert_lint_plan(&graph, &workspace, &settings, &toolchain, root)?;
        let dep = graph
            .units
            .iter()
            .position(|unit| graph.packages[unit.package].package.name == "leased-source")
            .context("registry dependency missing")?;
        assert!(graph.sources[graph.units[dep].package].is_some());
        // The normal CLI selects workspace paths. Explicitly model a
        // selected registry package too, so source origin alone cannot
        // suppress a package's own affirmative policy.
        for unit in &mut graph.units {
            unit.root = false;
        }
        graph.units[dep].root = true;
        graph.roots = vec![dep];
        assert_local_cargo_policy_rejected(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            root,
            "leased-source",
        )?;
        Ok(())
    }

    #[test]
    fn cargo_lints_reject_unsupported_active_path_and_inherited_consumer_policy() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let settings = Settings::default();
        let dependency = root.join("path-dep");
        lint_package(
            &dependency,
            "path-dep",
            "[lints.cargo]\nunused_dependencies='deny'\n",
        )?;
        for (name, body, rejected) in [
            (
                "path-consumer",
                "[dependencies]\npath-dep={path='../path-dep'}\n",
                "path-dep",
            ),
            (
                "inherited-consumer",
                "[workspace]\n[workspace.lints.cargo]\nunknown_lints='deny'\n[lints]\nworkspace=true\n",
                "inherited-consumer",
            ),
        ] {
            let app = root.join(name);
            lint_package(&app, name, body)?;
            let workspace = Workspace::discover(&app.join("Cargo.toml"))?;
            let toolchain =
                crate::CompilerIdentity::test_toolchain(&app)?.platforms(None, &settings)?;
            let sources = Sources::new(
                &workspace,
                Lockfile::default(),
                None,
                root.join(name).join("sources"),
            );
            let graph = lint_graph(&sources, &workspace, &toolchain)?;
            assert_local_cargo_policy_rejected(
                &graph, &workspace, &settings, &toolchain, root, rejected,
            )?;
        }
        Ok(())
    }

    fn extern_name_fixture(root: &Path) -> Result<()> {
        fs::create_dir(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            r#"
[package]
name = "extern-fixture"
version = "1.0.0"
edition = "2024"
[workspace]
resolver = "3"
[workspace.dependencies]
Inflector = {path="inflector"}
[dependencies]
Inflector = {workspace=true, optional=true}
wire-thing = {path="wire"}
ordinary = {path="normal"}
renamed-alias = {package="a-package", path="alias"}
ExplicitCase = {package="ExplicitCase", path="explicit"}
MixedCase = {path="custom"}
[features]
default = ["dep:Inflector", "Inflector/feature-a"]
"#,
        )?;
        for (dir, package, library, version, extra) in [
            (
                "inflector",
                "Inflector",
                "[lib]\nname='inflector'\n",
                "0.11.4",
                "[features]\nfeature-a=[]\n",
            ),
            ("wire", "wire-thing", "", "1.0.0", ""),
            ("normal", "ordinary", "", "1.0.0", ""),
            (
                "alias",
                "a-package",
                "[lib]\nname='OriginalCase'\n",
                "1.0.0",
                "",
            ),
            (
                "explicit",
                "ExplicitCase",
                "[lib]\nname='different_name'\n",
                "1.0.0",
                "",
            ),
            (
                "custom",
                "MixedCase",
                "[lib]\nname='CustomCase'\n",
                "1.0.0",
                "",
            ),
        ] {
            let path = root.join(dir);
            fs::create_dir_all(path.join("src"))?;
            fs::write(path.join("src/lib.rs"), "")?;
            fs::write(
                path.join("Cargo.toml"),
                format!(
                    "[package]\nname={package:?}\nversion={version:?}\nedition='2024'\n{library}{extra}"
                ),
            )?;
        }
        Ok(())
    }

    fn assert_extern_name_metadata(
        workspace: &Workspace,
        graph: &Graph,
        sources: &Sources<'_>,
        expected: &BTreeSet<&str>,
    ) -> Result<()> {
        let metadata = crate::workspace_metadata(
            workspace,
            &workspace.root.join("target"),
            &crate::Registries::default(),
            Some((graph, sources)),
        )?;
        let root = metadata
            .packages
            .iter()
            .find(|package| package.name == "extern-fixture")
            .context("missing root package")?;
        for (package, alias) in [
            ("Inflector", None),
            ("a-package", Some("renamed-alias")),
            ("ExplicitCase", Some("ExplicitCase")),
            ("MixedCase", None),
        ] {
            let dependency = root
                .dependencies
                .iter()
                .find(|dependency| dependency.name == package)
                .context("missing dependency declaration")?;
            assert_eq!(dependency.rename.as_deref(), alias);
        }
        let resolved = metadata.resolve.context("missing resolved metadata")?;
        let root = resolved
            .units
            .iter()
            .find(|unit| unit.root)
            .context("missing resolved root")?;
        assert_eq!(
            root.dependencies
                .iter()
                .map(|edge| edge.alias.as_str())
                .collect::<BTreeSet<_>>(),
            *expected
        );
        Ok(())
    }

    #[test]
    fn resolved_extern_names_preserve_library_targets_and_explicit_aliases() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        extern_name_fixture(&root)?;
        let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
        let settings = Settings::default();
        let toolchain =
            crate::CompilerIdentity::test_toolchain(&root)?.platforms(None, &settings)?;
        let sources = Sources::new(&workspace, Lockfile::default(), None, root.join("sources"));
        let graph = Graph::resolve(
            &sources,
            ResolveOptions {
                selected: workspace.defaults.clone(),
                features: BTreeSet::new(),
                default_features: true,
                all_features: false,
                dev_dependencies: false,
                host: toolchain.host.clone(),
                target: toolchain.target.clone(),
                source_jobs: std::num::NonZeroUsize::MIN,
            },
        )?;
        let [root_unit] = graph.roots.as_slice() else {
            bail!("expected one root");
        };
        let inflector = graph.units[*root_unit]
            .edges
            .iter()
            .find(|edge| graph.manifest(edge.unit).package.name == "Inflector")
            .context("missing Inflector dependency")?;
        // Workspace inheritance and the optional feature keep the manifest
        // key `Inflector`, even though the Rust extern is `inflector`.
        assert_eq!(inflector.alias, "inflector");
        assert!(graph.units[inflector.unit].features.contains("feature-a"));
        let expected = BTreeSet::from([
            "inflector",
            "wire_thing",
            "ordinary",
            "renamed_alias",
            "ExplicitCase",
            "CustomCase",
        ]);
        assert_extern_name_metadata(&workspace, &graph, &sources, &expected)?;

        let options = PlanOptions::default();
        let (planner, _) = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &options,
            root.join("intermediate"),
            root.join("target"),
        )?
        .lower()?;
        let index = planner
            .nodes
            .iter()
            .position(|node| {
                matches!(
                    node.action, Action::Compile { unit, script: false, .. } if unit == *root_unit
                )
            })
            .context("missing root compiler action")?;
        let PlanAction::Compile { command, .. } = planner.prepare(index)?.action else {
            bail!("expected compiler");
        };
        let actual = command
            .arguments
            .windows(2)
            .filter(|pair| pair[0] == b"--extern")
            .map(|pair| {
                let value = std::str::from_utf8(&pair[1])?;
                Ok(value.split_once('=').context("missing extern file")?.0)
            })
            .collect::<Result<BTreeSet<_>>>()?;
        assert_eq!(actual, expected);
        Ok(())
    }

    #[test]
    fn lto_policy_distinguishes_final_links_and_library_consumers() {
        let profile = Profile {
            name: "release".into(),
            release: true,
            options: BTreeMap::from([("lto".into(), "thin".into())]),
        };
        let lib = ["rlib".to_owned()];
        let bin = ["bin".to_owned()];
        let mixed = ["rlib".to_owned(), "cdylib".to_owned()];
        assert_eq!(
            choose_lto(&profile, false, false, &bin, 0),
            LtoPolicy::Run("thin".into())
        );
        assert_eq!(
            choose_lto(&profile, false, false, &lib, 2),
            LtoPolicy::Bitcode
        );
        assert_eq!(choose_lto(&profile, false, false, &lib, 3), LtoPolicy::Both);
        assert_eq!(
            choose_lto(&profile, false, false, &mixed, 2),
            LtoPolicy::Both
        );
        assert_eq!(
            choose_lto(&profile, true, false, &lib, 2),
            LtoPolicy::Object
        );
    }

    #[cfg(unix)]
    #[test]
    fn companion_selection_follows_reachable_actions_not_invocation_mode() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let installation = root.join("installation");
        fs::create_dir_all(installation.join("bin"))?;
        let compiler = installation.join("bin/rustc");
        fs::write(
            &compiler,
            format!(
                "#!/bin/sh\ncase \"$*\" in\n--print=sysroot) printf '%s\\n' '{}' ;;\n-vV) printf 'rustc fixture\\nhost: x86_64-unknown-linux-gnu\\nrelease: 1.100.0-nightly\\n' ;;\n'--print cfg') printf 'unix\\n' ;;\n*) exit 42 ;;\nesac\n",
                installation.display()
            ),
        )?;
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o700))?;
        sccache_build::write_compiler_descriptors(
            fs::File::create(installation.join(sccache_build::COMPILER_METADATA_PATH))?,
            &BTreeMap::from([(
                sccache_build::TreePath::new(b"bin/rustc".to_vec())?,
                sccache_build::CompilerDriver::Rust {
                    verbose_version:
                        "rustc fixture\nhost: x86_64-unknown-linux-gnu\nrelease: 1.100.0-nightly\n"
                            .into(),
                },
            )]),
        )?;
        fs::create_dir(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='fixture'\nversion='1.0.0'\nedition='2024'\n[lib]\ndoctest=false\n",
        )?;
        let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
        let settings = Settings::default();
        let toolchain =
            crate::CompilerIdentity::from_root(&root, &installation)?.platforms(None, &settings)?;
        let sources = Sources::new(&workspace, Lockfile::default(), None, root.join("sources"));
        let graph = Graph::resolve(
            &sources,
            ResolveOptions {
                selected: workspace.defaults.clone(),
                features: BTreeSet::new(),
                default_features: true,
                all_features: false,
                dev_dependencies: true,
                host: toolchain.host.clone(),
                target: toolchain.target.clone(),
                source_jobs: std::num::NonZeroUsize::MIN,
            },
        )?;
        for mode in [Mode::Build, Mode::Test, Mode::Doc, Mode::Clippy] {
            let options = PlanOptions {
                mode,
                ..PlanOptions::default()
            };
            let mut selected = Planner::select(
                &graph,
                &workspace,
                &settings,
                &toolchain,
                &options,
                root.join("intermediate"),
                root.join("target"),
            )?;
            assert_eq!(selected.active_units().collect::<Vec<_>>(), [0]);
            assert!(selected.planner.clippy.is_none());
            assert!(selected.planner.rustdoc.is_none());
            match mode {
                Mode::Build | Mode::Test => {
                    selected.planner.resolve_companions(&selected.readiness)?;
                }
                Mode::Doc | Mode::Clippy => {
                    let error = selected
                        .planner
                        .resolve_companions(&selected.readiness)
                        .err()
                        .context("missing execution companion accepted")?;
                    let expected = if mode == Mode::Doc {
                        "rustdoc"
                    } else {
                        "clippy-driver"
                    };
                    assert!(format!("{error:#}").contains(expected));
                }
                _ => bail!("unexpected fixture mode"),
            }
        }
        Ok(())
    }

    #[test]
    fn incremental_local_package_versions_and_worktrees_share_compiler_tag() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        fs::create_dir_all(first.join("src"))?;
        fs::write(
            first.join("src/lib.rs"),
            r#"pub fn version() -> &'static str { env!("CARGO_PKG_VERSION") }"#,
        )?;
        let write_manifest = |root: &Path, version: &str| {
            fs::write(
                root.join("Cargo.toml"),
                format!("[package]\nname='fixture'\nversion='{version}'\nedition='2024'\n"),
            )
        };
        write_manifest(&first, "1.0.0")?;
        crate::test_support::git_at(&first, &["init", "--quiet"])?;
        crate::test_support::commit_all(&first)?;
        crate::test_support::git_at(
            &first,
            &[
                "worktree",
                "add",
                "--detach",
                second.to_str().context("worktree path")?,
            ],
        )?;
        write_manifest(&second, "1.1.0")?;
        let settings = Settings::default();
        let toolchain =
            crate::CompilerIdentity::test_toolchain(temp.path())?.platforms(None, &settings)?;
        let options = PlanOptions::default();
        let tag = |root: &Path, version: &str| -> Result<String> {
            let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
            let graph = test_support::fixture_graph(root, &workspace, &toolchain)?;
            let (planner, mut readiness) = Planner::select(
                &graph,
                &workspace,
                &settings,
                &toolchain,
                &options,
                root.join("intermediate"),
                root.join("target"),
            )?
            .lower()?;
            let compiler = readiness.take_ready().context("missing compiler action")?;
            let prepared = planner.prepare(compiler)?;
            let PlanAction::Compile { command, .. } = prepared.action else {
                bail!("expected compiler");
            };
            assert_eq!(
                command
                    .environment
                    .get(b"CARGO_PKG_VERSION".as_slice())
                    .map(Vec::as_slice),
                Some(version.as_bytes()),
            );
            Ok(planner.compiler_tag(compiler)?.to_owned())
        };
        assert_eq!(tag(&first, "1.0.0")?, tag(&second, "1.1.0")?);
        Ok(())
    }

    #[test]
    fn selection_is_independent_of_filename_probes_and_publication_cardinality() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        fs::create_dir(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "sccache-tag"
version = "0.1.0"
edition = "2024"
[lib]
crate-type = ["rlib", "staticlib"]
"#,
        )?;
        let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
        let settings = Settings::default();
        let mut toolchain =
            crate::CompilerIdentity::test_toolchain(&root)?.platforms(None, &settings)?;
        let sources = Sources::new(&workspace, Lockfile::default(), None, root.join("sources"));
        let graph = Graph::resolve(
            &sources,
            ResolveOptions {
                selected: workspace.defaults.clone(),
                features: BTreeSet::new(),
                default_features: true,
                all_features: false,
                dev_dependencies: false,
                host: toolchain.host.clone(),
                target: toolchain.target.clone(),
                source_jobs: std::num::NonZeroUsize::MIN,
            },
        )?;
        let options = PlanOptions::default();
        let rustc = std::mem::replace(&mut toolchain.rustc, root.join("nonexistent-rustc"));
        let selected = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &options,
            root.join("intermediate"),
            root.join("target"),
        )?;
        assert_eq!(selected.active_units().collect::<Vec<_>>(), [0]);
        assert_eq!(selected.readiness.reverse_topological().len(), 2);
        assert!(selected.planner.file_names.is_empty());
        assert!(selected.lower().is_err());
        toolchain.rustc = rustc;
        let (planner, mut readiness) = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &options,
            root.join("intermediate"),
            root.join("target"),
        )?
        .lower()?;
        let compiler = readiness.take_ready().context("missing compile action")?;
        readiness.complete(compiler)?;
        let publication = readiness.take_ready().context("missing publication")?;
        let prepared = planner.prepare(publication)?;
        let PlanAction::Publish { artifacts } = &prepared.action else {
            bail!("expected publication");
        };
        assert_eq!(artifacts.len(), 2);
        for artifact in artifacts {
            assert!(
                artifact
                    .source
                    .as_bytes()
                    .windows(b"sccache_tag-".len())
                    .any(|name| name == b"sccache_tag-")
            );
            assert!(
                artifact
                    .destination
                    .as_bytes()
                    .windows(b"sccache_tag.".len())
                    .any(|name| name == b"sccache_tag.")
            );
        }
        prepared.validate()?;
        readiness.complete(publication)?;
        assert!(readiness.is_complete());
        Ok(())
    }

    fn assert_retained_shared(planner: &Planner<'_>, final_root: &Path) -> Result<()> {
        let inventory = planner.retained_executables()?;
        let shared = inventory
            .iter()
            .filter(|artifact| artifact.name == "shared" && !artifact.test);
        let published: BTreeSet<_> = shared
            .map(|artifact| (artifact.kind.clone(), artifact.path.clone()))
            .collect();
        assert_eq!(
            published,
            BTreeSet::from([
                (
                    vec!["bin".to_owned()],
                    final_root.join(format!("shared{}", std::env::consts::EXE_SUFFIX))
                ),
                (
                    vec!["example".to_owned()],
                    final_root
                        .join("examples")
                        .join(format!("shared{}", std::env::consts::EXE_SUFFIX))
                ),
            ])
        );
        Ok(())
    }

    #[test]
    fn same_named_binary_and_example_have_distinct_actions_and_default_run() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("workspace");
        for directory in ["src/bin", "examples"] {
            fs::create_dir_all(root.join(directory))?;
        }
        fs::write(
            root.join("Cargo.toml"),
            r#"
[package]
name = "app"
version = "1.0.0"
edition = "2024"
default-run = "shared"
"#,
        )?;
        for source in [
            "src/bin/shared.rs",
            "src/bin/other.rs",
            "examples/shared.rs",
        ] {
            fs::write(root.join(source), "fn main() {}")?;
        }
        let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
        let settings = Settings::default();
        let toolchain =
            crate::CompilerIdentity::test_toolchain(&root)?.platforms(None, &settings)?;
        let sources = Sources::new(
            &workspace,
            Lockfile::default(),
            None,
            temp.path().join("sources"),
        );
        let graph = Graph::resolve(
            &sources,
            ResolveOptions {
                selected: workspace.defaults.clone(),
                features: BTreeSet::new(),
                default_features: true,
                all_features: false,
                dev_dependencies: false,
                host: toolchain.host.clone(),
                target: toolchain.target.clone(),
                source_jobs: std::num::NonZeroUsize::MIN,
            },
        )?;
        let intermediate = temp.path().join("intermediate");
        let final_root = root.join("target/debug");
        let all = PlanOptions {
            flags: BTreeSet::from([crate::PlanFlag::AllTargets]),
            ..PlanOptions::default()
        };
        let (planner, _) = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &all,
            intermediate.clone(),
            final_root.clone(),
        )?
        .lower()?;
        let outputs = planner
            .nodes
            .iter()
            .filter_map(|node| match &node.action {
                Action::Compile {
                    unit,
                    target,
                    test: false,
                    ..
                } if planner.target(*unit, *target).name == "shared" => node.outputs.first(),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(outputs.len(), 2);
        assert_retained_shared(&planner, &final_root)?;
        let run = PlanOptions {
            mode: Mode::Run,
            ..PlanOptions::default()
        };
        let (planner, _) = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &run,
            intermediate,
            final_root,
        )?
        .lower()?;
        let runs = planner
            .nodes
            .iter()
            .filter(|node| matches!(node.action, Action::Run { .. }))
            .collect::<Vec<_>>();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].label, "run shared");
        Ok(())
    }

    fn assert_thin_lto(planner: &Planner<'_>, ready: &BuildGraph) {
        let policy = |package: &str, kind: TargetKind| {
            ready.reverse_topological().find_map(|index| {
                if let Action::Compile { unit, target, .. } = planner.nodes[index].action
                    && planner.unit_manifest(unit).package.name == package
                    && planner.target(unit, target).kind == kind
                {
                    Some(&planner.lto[index])
                } else {
                    None
                }
            })
        };
        assert_eq!(
            policy("native-plan-fixture", TargetKind::Binary),
            Some(&LtoPolicy::Run("thin".into()))
        );
        assert_eq!(
            policy("native-lib", TargetKind::Library),
            Some(&LtoPolicy::Bitcode)
        );
        assert_eq!(
            policy("fixture-derive", TargetKind::Library),
            Some(&LtoPolicy::Object)
        );
    }

    fn assert_script_completion(planner: &Planner<'_>, index: usize) -> Result<()> {
        let Action::Script { unit, .. } = &planner.nodes[index].action else {
            bail!("not a script action");
        };
        let state = planner.script_state(*unit)?;
        let capture = planner.script_capture(*unit)?;
        let stdout = &capture.stdout;
        fs::create_dir_all(&state.out)?;
        fs::write(&capture.stderr, b"")?;
        let completion = || -> Result<PlanCompletion> {
            Ok(PlanCompletion::BuildScript(
                sccache_build::ScriptCompletion {
                    tree: fs::File::open(&state.out)?,
                    stdout: fs::File::open(stdout)?,
                    stderr: fs::File::open(&capture.stderr)?,
                },
            ))
        };
        assert!(planner.script_result(*unit).is_err());
        fs::write(stdout, b"cargo::warning=first\ncargo::error=broken\ncargo::rustc-env=TEST_VALUE=wrong\ncargo::error=another failure\n")?;
        assert!(planner.complete(index, PlanCompletion::Finished).is_err());
        assert!(planner.complete(index, completion()?).is_err());
        assert!(planner.script_result(*unit).is_err());
        fs::write(
            stdout,
            b"cargo::rustc-link-arg-bin=nonexistent-target=-lm\n",
        )?;
        assert!(planner.complete(index, completion()?).is_err());
        assert!(planner.script_result(*unit).is_err());
        fs::write(stdout, b"cargo::rustc-env=TEST_VALUE=123\ncargo::rustc-env=SCCACHE_EXPERIMENTAL_CANONICAL_RUST=0\ncargo::rustc-env=CARGO_MAKEFLAGS=stale\ncargo::rustc-env=MAKEFLAGS=stale\ncargo::rustc-env=MFLAGS=stale\ncargo::rustc-env=GNUMAKEFLAGS=stale\ncargo::rustc-link-search=native=/a\ncargo::rustc-link-search=native=/b\n")?;
        let completed = completion()?;
        let duplicate = completion()?;
        fs::remove_file(stdout)?;
        planner.complete(index, completed)?;
        let output = planner.script_result(*unit)?.context("missing result")?;
        assert_eq!(output.env["TEST_VALUE"], "123");
        assert!(planner.complete(index, duplicate).is_err());
        let output = planner
            .script_result(*unit)?
            .context("result disappeared")?;
        assert_eq!(output.env["TEST_VALUE"], "123");
        assert!(
            matches!(output.links.as_slice(), [LinkDirective::Search(a),LinkDirective::Search(b)] if a == "native=/a" && b == "native=/b")
        );
        Ok(())
    }

    fn assert_script_consumer(
        planner: &Planner<'_>,
        index: usize,
        command: &CommandSpec,
    ) -> Result<()> {
        let Action::Compile {
            unit,
            script: false,
            ..
        } = planner.nodes[index].action
        else {
            return Ok(());
        };
        if planner.script_result(unit)?.is_some() {
            assert_eq!(
                command
                    .environment
                    .get(b"TEST_VALUE".as_slice())
                    .map(Vec::as_slice),
                Some(b"123".as_slice())
            );
            assert_eq!(
                command
                    .environment
                    .get(b"SCCACHE_EXPERIMENTAL_CANONICAL_RUST".as_slice())
                    .map(Vec::as_slice),
                Some(b"1".as_slice())
            );
            for name in JOBSERVER_ENV {
                assert!(!command.environment.contains_key(name.as_bytes()), "{name}");
            }
            let searches = command
                .arguments
                .windows(2)
                .filter_map(|pair| {
                    (pair[0] == b"-L" && matches!(pair[1].as_slice(), b"native=/a" | b"native=/b"))
                        .then_some(pair[1].as_slice())
                })
                .collect::<Vec<_>>();
            assert!(
                searches
                    .windows(2)
                    .any(|pair| pair == [b"native=/a", b"native=/b"])
            );
        }
        Ok(())
    }

    fn assert_dispatch(
        planner: &Planner<'_>,
        mut ready: BuildGraph,
        active: &BTreeSet<usize>,
    ) -> Result<()> {
        let mut seen = BTreeSet::new();
        while let Some(index) = ready.take_ready() {
            let node = &planner.nodes[index];
            assert!(node.deps.iter().all(|dep| seen.contains(dep)));
            if let Action::Script {
                unit,
                execution: ScriptExecution::Process { .. },
            } = node.action
            {
                let stdout = &planner.script_capture(unit)?.stdout;
                fs::create_dir_all(stdout.parent().context("missing stdout parent")?)?;
                fs::write(stdout, b"cargo::rustc-env=TEST_VALUE=123\n")?;
            }
            let prepared = planner.prepare(index)?;
            prepared.validate()?;
            if let PlanAction::Compile { command, .. }
            | PlanAction::BuildScript { command, .. }
            | PlanAction::Process { command, .. } = &prepared.action
            {
                assert_eq!(command.umask, planner.options.umask);
                assert!(command.stdin.is_none());
            }
            if let PlanAction::Compile { command, .. } = &prepared.action {
                assert_script_consumer(planner, index, command)?;
                assert!(
                    command
                        .arguments
                        .windows(2)
                        .any(|pair| pair[0] == b"--check-cfg" && pair[1] == b"cfg(docsrs,test)")
                );
            }
            assert_eq!(
                prepared.dependencies,
                node.deps.iter().copied().collect::<Vec<_>>()
            );
            if let Action::Compile { unit, target, .. } = &node.action
                && planner.target(*unit, *target).kind == TargetKind::Test
            {
                assert!(
                    planner.binary_publications[*unit]
                        .iter()
                        .all(|p| seen.contains(p))
                );
            }
            if matches!(
                node.action,
                Action::Script {
                    execution: ScriptExecution::Process { .. },
                    ..
                }
            ) {
                assert_script_completion(planner, index)?;
            } else {
                planner.complete(index, PlanCompletion::Finished)?;
            }
            seen.insert(index);
            ready.complete(index)?;
        }
        assert!(ready.is_complete());
        assert_eq!(&seen, active);
        Ok(())
    }

    fn assert_lowered_state(planner: &Planner<'_>, active: &BTreeSet<usize>) -> Result<()> {
        let mut profiles = BTreeSet::new();
        let mut scripts = BTreeSet::new();
        let mut compilers = BTreeSet::new();
        for &index in active {
            match planner.nodes[index].action {
                Action::Compile {
                    unit,
                    target,
                    test,
                    metadata,
                    script,
                } => {
                    compilers.insert(index);
                    profiles.insert(planner.profile_key(unit, script));
                    // Independently resolve the same effective profile rather than consulting the cache.
                    let expected = planner.resolve_profile(unit, script)?;
                    let actual = planner.profile(unit, script)?;
                    assert_eq!(actual.options, expected.options);
                    assert_eq!(actual.name, expected.name);
                    assert_eq!(actual.release, expected.release);
                    assert_eq!(
                        planner.compiler_tag(index)?,
                        planner.compile_tag(
                            unit,
                            planner.target(unit, target),
                            test,
                            metadata,
                            planner.host(unit, script),
                            &expected
                        )?
                    );
                }
                Action::Script {
                    unit,
                    execution: ScriptExecution::Process { compiler },
                } => {
                    profiles.insert(planner.profile_key(unit, false));
                    scripts.insert(unit);
                    let expected = planner
                        .intermediate
                        .join("scripts")
                        .join(planner.compiler_tag(compiler)?);
                    assert_eq!(planner.script_state(unit)?.out, expected.join("out"));
                }
                _ => {}
            }
        }
        assert_eq!(
            planner
                .compiler_tags
                .keys()
                .copied()
                .collect::<BTreeSet<_>>(),
            compilers
        );
        assert_eq!(
            planner
                .script_states
                .keys()
                .copied()
                .collect::<BTreeSet<_>>(),
            scripts
        );
        assert_eq!(
            planner
                .effective_profiles
                .keys()
                .copied()
                .collect::<BTreeSet<_>>(),
            profiles
        );
        Ok(())
    }

    fn write_pipeline_workspace(root: &Path) -> Result<()> {
        for (dir, manifest, source, body) in [
            (
                "",
                "[workspace]\nmembers=['leaf','middle']\ndefault-members=['.']\nresolver='3'\n[package]\nname='pipeline-bin'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nmiddle={path='middle'}\n",
                "main.rs",
                "fn main() { assert_eq!(middle::value(), 42); }",
            ),
            (
                "leaf",
                "[package]\nname='leaf'\nversion='0.1.0'\nedition='2024'\n",
                "lib.rs",
                "pub fn value() -> u32 { 42 }",
            ),
            (
                "middle",
                "[package]\nname='middle'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nleaf={path='../leaf'}\n",
                "lib.rs",
                "pub fn value() -> u32 { leaf::value() }",
            ),
        ] {
            let directory = root.join(dir);
            fs::create_dir_all(directory.join("src"))?;
            fs::write(directory.join("Cargo.toml"), manifest)?;
            fs::write(directory.join("src").join(source), body)?;
        }
        Ok(())
    }

    fn assert_documentation_writers(planner: &Planner<'_>, root: &Path, expected: &BTreeSet<&str>) {
        let mut observed = BTreeSet::new();
        let mut previous = None;
        for (index, node) in planner.nodes.iter().enumerate() {
            let Action::Rustdoc { unit, target, test } = node.action else {
                continue;
            };
            assert!(!test);
            let name = &planner.target(unit, target).name;
            observed.insert(name.as_str());
            assert!(planner.requested.contains(&index));
            assert_eq!(
                node.outputs,
                [root
                    .join("target/doc")
                    .join(crate_name(name))
                    .join("index.html")]
            );
            assert_eq!(
                node.deps
                    .iter()
                    .copied()
                    .filter(|&dependency| matches!(
                        planner.nodes[dependency].action,
                        Action::Rustdoc { .. }
                    ))
                    .collect::<Vec<_>>(),
                previous.into_iter().collect::<Vec<_>>()
            );
            previous = Some(index);
        }
        assert_eq!(&observed, expected);
    }

    #[test]
    fn library_test_and_doctest_roots_match_cargo_target_filters() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        let settings = Settings::default();
        let toolchain =
            crate::CompilerIdentity::test_toolchain(root)?.platforms(None, &settings)?;
        let manifest = root.join("Cargo.toml");
        let unit = &["test"][..];
        let docs = &["doctest"][..];
        for (lib_options, defaults) in [
            ("", &["test", "doctest"][..]),
            ("test = false", docs),
            ("doctest = false", unit),
        ] {
            fs::write(
                &manifest,
                format!(
                    "[package]\nname='fixture'\nversion='1.0.0'\nedition='2024'\n[lib]\n{lib_options}\n"
                ),
            )?;
            let workspace = Workspace::discover(&manifest)?;
            let graph = test_support::fixture_graph(root, &workspace, &toolchain)?;
            for (name, flag, lib, expected) in [
                ("default", None, false, defaults),
                ("--lib", None, true, unit),
                (
                    "--all-targets",
                    Some(crate::PlanFlag::AllTargets),
                    false,
                    unit,
                ),
                ("--doc", Some(crate::PlanFlag::DocOnly), false, docs),
            ] {
                let options = PlanOptions {
                    mode: Mode::Test,
                    flags: flag.into_iter().collect(),
                    targets: lib
                        .then_some((TargetKind::Library, crate::TargetSelection::All))
                        .into_iter()
                        .collect(),
                    // Test names are libtest filters, never Cargo target selectors.
                    trailing: vec!["library_unit".into()],
                    ..PlanOptions::default()
                };
                let selected = Planner::select(
                    &graph,
                    &workspace,
                    &settings,
                    &toolchain,
                    &options,
                    root.join("intermediate"),
                    root.join("target/debug"),
                )?;
                let actions = &selected.planner;
                let mut actual = Vec::new();
                for &index in &actions.requested {
                    actual.push(match actions.nodes[index].action {
                        Action::Run { .. } => "test",
                        Action::Rustdoc { test: true, .. } => "doctest",
                        _ => bail!("unexpected root for {name} with {lib_options}"),
                    });
                }
                assert_eq!(actual, expected, "{name} with {lib_options}");
            }
        }
        Ok(())
    }

    #[test]
    fn workspace_doc_prefers_same_name_library_only_for_implicit_targets() -> Result<()> {
        use crate::TargetSelection::{All, Named};
        use TargetKind::{Binary, Library};
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        write_pipeline_workspace(root)?;
        fs::write(
            root.join("src/lib.rs"),
            "//! Document the library, not the binary.",
        )?;
        fs::create_dir(root.join("src/bin"))?;
        fs::write(root.join("src/bin/cli.rs"), "fn main() {}")?;
        fs::write(root.join("src/bin/private.rs"), "fn main() {}")?;
        fs::write(root.join("src/bin/gated.rs"), "fn main() {}")?;
        let manifest = root.join("Cargo.toml");
        let mut contents = fs::read_to_string(&manifest)?;
        contents.push_str("\n[features]\nextra=[]\n[[bin]]\nname='gated'\nrequired-features=['extra']\n[[bin]]\nname='private'\ndoc=false\n");
        fs::write(&manifest, contents)?;
        let mut workspace = Workspace::discover(&manifest)?;
        workspace.defaults.clone_from(&workspace.members);
        let settings = Settings::default();
        let toolchain =
            crate::CompilerIdentity::test_toolchain(Path::new("."))?.platforms(None, &settings)?;
        let graph = test_support::fixture_graph(root, &workspace, &toolchain)?;
        for (targets, expected) in [
            (
                BTreeMap::new(),
                vec![
                    (Library, "leaf"),
                    (Library, "middle"),
                    (Library, "pipeline_bin"),
                    (Binary, "cli"),
                ],
            ),
            (
                BTreeMap::from([(Binary, All)]),
                vec![
                    (Binary, "cli"),
                    (Binary, "pipeline-bin"),
                    (Binary, "private"),
                ],
            ),
            (
                BTreeMap::from([(Binary, Named(BTreeSet::from(["pipeline-bin".into()])))]),
                vec![(Binary, "pipeline-bin")],
            ),
            (
                BTreeMap::from([(Library, All)]),
                vec![
                    (Library, "leaf"),
                    (Library, "middle"),
                    (Library, "pipeline_bin"),
                ],
            ),
        ] {
            let options = PlanOptions {
                mode: Mode::Doc,
                flags: BTreeSet::from([crate::PlanFlag::NoDependencies]),
                targets,
                ..PlanOptions::default()
            };
            let (planner, _) = Planner::select(
                &graph,
                &workspace,
                &settings,
                &toolchain,
                &options,
                root.join("intermediate"),
                root.join("target/debug"),
            )?
            .lower()?;
            let mut observed = Vec::new();
            for &index in &planner.requested {
                let Action::Rustdoc {
                    unit,
                    target,
                    test: false,
                } = planner.nodes[index].action
                else {
                    bail!("unexpected documentation root");
                };
                let spec = planner.target(unit, target);
                observed.push((spec.kind, spec.name.as_str()));
                assert_eq!(
                    planner.nodes[index].outputs,
                    [root
                        .join("target/doc")
                        .join(crate_name(&spec.name))
                        .join("index.html")]
                );
            }
            observed.sort_unstable();
            assert_eq!(observed, expected);
        }
        Ok(())
    }

    #[test]
    fn rustdoc_selection_serializes_writers_but_not_doctests() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        write_pipeline_workspace(root)?;
        fs::write(root.join("src/lib.rs"), "pub fn documented() {}")?;
        fs::write(root.join("src/gated.rs"), "fn main() {}")?;
        fs::write(root.join("middle/src/main.rs"), "fn main() {}")?;
        let manifest = root.join("Cargo.toml");
        let mut document = fs::read_to_string(&manifest)?;
        document.push_str("\n[lib]\nname='pipeline_lib'\n[features]\nextra=[]\n[[bin]]\nname='gated'\npath='src/gated.rs'\nrequired-features=['extra']\n");
        fs::write(&manifest, document)?;
        let leaf_manifest = root.join("leaf/Cargo.toml");
        let mut document = fs::read_to_string(&leaf_manifest)?;
        document.push_str("\n[lib]\ndoc=false\n");
        fs::write(leaf_manifest, document)?;
        let mut workspace = Workspace::discover(&manifest)?;
        let settings = Settings::default();
        let toolchain =
            crate::CompilerIdentity::test_toolchain(Path::new("."))?.platforms(None, &settings)?;
        let graph = test_support::fixture_graph(root, &workspace, &toolchain)?;
        for (flags, expected) in [
            (
                BTreeSet::new(),
                BTreeSet::from(["middle", "pipeline_lib", "pipeline-bin"]),
            ),
            (
                BTreeSet::from([crate::PlanFlag::NoDependencies]),
                BTreeSet::from(["pipeline_lib", "pipeline-bin"]),
            ),
        ] {
            let options = PlanOptions {
                mode: Mode::Doc,
                flags,
                ..PlanOptions::default()
            };
            let selected = Planner::select(
                &graph,
                &workspace,
                &settings,
                &toolchain,
                &options,
                root.join("intermediate"),
                root.join("target/debug"),
            )?;
            assert_documentation_writers(&selected.planner, root, &expected);
        }
        // Select another workspace root explicitly. Each root's doctest
        // depends on its compiled inputs, never another rustdoc writer.
        workspace.defaults.push(root.join("middle").canonicalize()?);
        let graph = test_support::fixture_graph(root, &workspace, &toolchain)?;
        let options = PlanOptions {
            mode: Mode::Test,
            flags: BTreeSet::from([crate::PlanFlag::DocOnly]),
            ..PlanOptions::default()
        };
        let selected = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &options,
            root.join("intermediate"),
            root.join("target/debug"),
        )?;
        let planner = selected.planner;
        let mut observed = BTreeSet::new();
        for index in &planner.requested {
            let node = &planner.nodes[*index];
            let Action::Rustdoc {
                unit,
                target,
                test: true,
            } = node.action
            else {
                bail!("doc-only selected non-doctest action");
            };
            observed.insert(planner.target(unit, target).name.as_str());
            assert_eq!(node.outputs, [] as [PathBuf; 0]);
            assert!(node.deps.iter().all(|&dependency| !matches!(
                planner.nodes[dependency].action,
                Action::Rustdoc { .. }
            )));
        }
        assert_eq!(observed, BTreeSet::from(["middle", "pipeline_lib"]));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercise the complete early metadata and transitive final-link lifecycle"
    )]
    fn library_pipeline_releases_metadata_consumers_but_not_final_links() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        write_pipeline_workspace(root)?;
        let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
        let settings = Settings::default();
        let toolchain =
            crate::CompilerIdentity::test_toolchain(Path::new("."))?.platforms(None, &settings)?;
        let sources = Sources::new(&workspace, Lockfile::default(), None, root.join("sources"));
        let graph = Graph::resolve(
            &sources,
            ResolveOptions {
                selected: workspace.defaults.clone(),
                features: BTreeSet::new(),
                default_features: true,
                all_features: false,
                dev_dependencies: false,
                host: toolchain.host.clone(),
                target: toolchain.target.clone(),
                source_jobs: std::num::NonZeroUsize::MIN,
            },
        )?;
        let options = PlanOptions::default();
        let (planner, mut ready) = Planner::select(
            &graph,
            &workspace,
            &settings,
            &toolchain,
            &options,
            root.join("intermediate"),
            root.join("target"),
        )?
        .lower()?;
        let leaf = ready.take_ready().context("missing leaf")?;
        let leaf = (leaf, planner.prepare(leaf)?);
        assert!(leaf.1.label.starts_with("leaf "));
        let [metadata] = leaf.1.early_outputs.as_slice() else {
            bail!("leaf has no early metadata");
        };
        let PlanAction::Compile { command, inputs } = &leaf.1.action else {
            bail!("expected leaf compile");
        };
        assert!(
            command
                .arguments
                .iter()
                .any(|arg| arg == b"dep-info,metadata,link")
        );
        assert!(inputs.artifacts.is_empty());
        // Both compiler search directories are owned by the graph even
        // before any dependency artifact is published.
        assert_eq!(inputs.artifact_directories.len(), 2);
        for directory in &inputs.artifact_directories {
            assert!(leaf.1.directories.contains(directory));
            assert!(
                command
                    .arguments
                    .iter()
                    .any(|arg| { arg.strip_prefix(b"dependency=") == Some(directory.as_bytes()) })
            );
        }
        assert!(ready.take_ready().is_none());
        ready.artifact_ready(leaf.0, metadata)?;
        let middle = ready
            .take_ready()
            .context("metadata did not release consumer")?;
        let node = planner.prepare(middle)?;
        assert!(node.label.starts_with("middle "));
        let PlanAction::Compile { command, inputs } = &node.action else {
            bail!("expected middle compile");
        };
        let mut extern_arg = b"leaf=".to_vec();
        extern_arg.extend_from_slice(metadata.as_bytes());
        assert!(command.arguments.iter().any(|arg| arg == &extern_arg));
        assert_eq!(inputs.artifacts, BTreeSet::from([metadata.clone()]));
        ready.complete(middle)?;
        assert!(
            ready.take_ready().is_none(),
            "linked consumer released before transitive success"
        );
        ready.complete(leaf.0)?;
        let bin = ready.take_ready().context("missing final link")?;
        let node = planner.prepare(bin)?;
        let PlanAction::Compile { command, inputs } = &node.action else {
            bail!("expected final link");
        };
        assert!(
            command
                .arguments
                .iter()
                .any(|arg| arg.starts_with(b"middle=") && arg.ends_with(b".rlib"))
        );
        let libraries = inputs
            .artifacts
            .iter()
            .filter(|artifact| {
                artifact
                    .as_path()
                    .extension()
                    .is_some_and(|extension| extension == "rlib")
            })
            .collect::<Vec<_>>();
        assert_eq!(libraries.len(), 2);
        assert!(libraries.iter().any(|artifact| {
            artifact
                .as_path()
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b"libleaf-"))
        }));
        assert!(libraries.iter().any(|artifact| {
            artifact
                .as_path()
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b"libmiddle-"))
        }));
        ready.complete(bin)?;
        let publication = ready.take_ready().context("missing final publication")?;
        assert!(matches!(
            planner.prepare(publication)?.action,
            PlanAction::Publish { .. }
        ));
        ready.complete(publication)?;
        assert!(ready.is_complete());
        Ok(())
    }

    #[test]
    fn build_and_test_graphs_publish_declared_names_and_order_prerequisites() -> Result<()> {
        let fixture = Path::new(".")
            .join("../../tests/fixtures/native-plan")
            .canonicalize()?;
        let temp = tempfile::tempdir()?;
        let workspace = Workspace::discover(&fixture.join("Cargo.toml"))?;
        let mut settings = Settings::default();
        settings.document = toml::from_str("[profile.dev]\nlto = \"thin\"\n")?;
        let toolchain =
            crate::CompilerIdentity::test_toolchain(&fixture)?.platforms(None, &settings)?;
        let sources = Sources::new(
            &workspace,
            Lockfile::load(&fixture.join("Cargo.lock"))?,
            None,
            temp.path().join("sources"),
        );
        let graph = Graph::resolve(
            &sources,
            ResolveOptions {
                selected: workspace.defaults.clone(),
                features: BTreeSet::new(),
                default_features: true,
                all_features: false,
                dev_dependencies: true,
                host: toolchain.host.clone(),
                target: toolchain.target.clone(),
                source_jobs: std::num::NonZeroUsize::MIN.saturating_add(3),
            },
        )?;
        for mode in [Mode::Build, Mode::Check, Mode::Test, Mode::Run] {
            let final_root = temp.path().join("target");
            let options = PlanOptions {
                mode,
                umask: 0o027,
                flags: if mode == Mode::Check {
                    BTreeSet::from([crate::PlanFlag::NoDoc, crate::PlanFlag::AllTargets])
                } else {
                    BTreeSet::from([crate::PlanFlag::NoDoc])
                },
                targets: if mode == Mode::Test {
                    BTreeMap::from([(
                        TargetKind::Test,
                        crate::TargetSelection::Named(BTreeSet::from(["executable".into()])),
                    )])
                } else {
                    BTreeMap::new()
                },
                ..PlanOptions::default()
            };
            let selected = Planner::select(
                &graph,
                &workspace,
                &settings,
                &toolchain,
                &options,
                temp.path().join("intermediate"),
                final_root.clone(),
            )?;
            assert!(selected.planner.effective_profiles.is_empty());
            assert!(selected.planner.compiler_tags.is_empty());
            assert!(selected.planner.script_states.is_empty());
            let (planner, ready) = selected.lower()?;
            let active = ready.reverse_topological().collect::<BTreeSet<_>>();
            assert_eq!(active.len(), planner.len());
            assert_lowered_state(&planner, &active)?;
            if mode == Mode::Build {
                assert_thin_lto(&planner, &ready);
            }
            assert_dispatch(&planner, ready, &active)?;
            if mode != Mode::Check {
                assert!(planner.nodes.iter().any(|node| {
                    matches!(node.action, Action::Publish { .. })
                        && node
                            .outputs
                            .contains(&final_root.join("native-plan-fixture"))
                }));
            }
        }
        Ok(())
    }
}
