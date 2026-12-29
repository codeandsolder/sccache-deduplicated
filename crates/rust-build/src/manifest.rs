use crate::{
    TargetSelector,
    toml_fields::{optional_string as text, optional_table},
    workspace_io::{Reader, relative_path},
};
use anyhow::{Context, Result, bail, ensure};
use sccache_build::lexical_path;
use semver::{Version, VersionReq};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};
use toml::{Table, Value};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum DependencyKind {
    Normal,
    Build,
    Dev,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Dependency {
    pub alias: String,
    /// Whether the dependency declaration explicitly sets `package`.
    /// Even a same-name explicit rename overrides the library target name.
    pub renamed: bool,
    pub name: String,
    pub requirement: VersionReq,
    #[serde(serialize_with = "crate::workspace_io::serialize_optional_path")]
    pub path: Option<PathBuf>,
    pub git: Option<String>,
    pub git_reference: Option<(String, String)>,
    pub registry: Option<String>,
    pub optional: bool,
    pub default_features: bool,
    pub features: BTreeSet<String>,
    pub kind: DependencyKind,
    pub platform: Option<TargetSelector>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum TargetKind {
    Library,
    Binary,
    Example,
    Test,
    Bench,
    BuildScript,
}

#[derive(Debug, Clone)]
pub struct TargetTests {
    pub enabled: bool,
    pub harness: bool,
    pub doctest: bool,
}

#[derive(Debug, Clone)]
pub struct Target {
    pub name: String,
    pub source: PathBuf,
    pub kind: TargetKind,
    pub crate_types: Vec<String>,
    pub required_features: BTreeSet<String>,
    pub tests: TargetTests,
    pub doc: bool,
    pub edition: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Package {
    pub name: String,
    pub version: Version,
    pub edition: String,
    pub default_run: Option<String>,
    pub links: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub publication: Publication,
}

/// Publication fields are retained with their original list semantics, not
/// flattened into the environment strings used by build scripts.
#[derive(Debug, Clone, Default)]
pub struct Publication {
    pub authors: Vec<String>,
    pub categories: Vec<String>,
    pub keywords: Vec<String>,
    pub registries: Option<Vec<String>>,
}

#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
pub struct Manifest {
    pub root: PathBuf,
    pub package: Package,
    pub dependencies: Vec<Dependency>,
    pub features: BTreeMap<String, Vec<String>>,
    pub targets: Vec<Target>,
    pub lint_arguments: Vec<String>,
    /// Affirmative policy owned by Cargo itself, not a rustc lint namespace.
    pub(crate) cargo_lint_requirements: Vec<String>,
    pub metadata: Option<Value>,
}

#[derive(Debug)]
pub struct Workspace {
    pub root: PathBuf,
    pub members: Vec<PathBuf>,
    pub defaults: Vec<PathBuf>,
    pub document: Table,
    packages: BTreeMap<PathBuf, Arc<Manifest>>,
    excluded: BTreeSet<PathBuf>,
}

fn strings(value: Option<&Value>) -> Result<Vec<String>> {
    value.map_or_else(
        || Ok(Vec::new()),
        |value| {
            value
                .as_array()
                .context("expected string array")?
                .iter()
                .map(|v| Ok(v.as_str().context("expected string")?.to_owned()))
                .collect()
        },
    )
}

fn boolean(table: &Table, key: &str, default: bool) -> Result<bool> {
    table.get(key).map_or(Ok(default), |v| {
        v.as_bool()
            .with_context(|| format!("{key} must be boolean"))
    })
}

fn expand(
    reader: &mut Reader,
    root: &Path,
    pattern: &str,
    output: &mut Vec<PathBuf>,
) -> Result<()> {
    for path in reader.glob(root, pattern)? {
        output.push(reader.canonicalize(&path)?);
    }
    Ok(())
}

impl Workspace {
    fn standalone(reader: &mut Reader, root: PathBuf, document: Table) -> Result<Self> {
        ensure!(
            document.contains_key("package"),
            "manifest has no package or workspace"
        );
        let package = Manifest::load_with(reader, &root, None)?;
        Ok(Self {
            root: root.clone(),
            members: vec![root.clone()],
            defaults: vec![root.clone()],
            document,
            packages: BTreeMap::from([(root, Arc::new(package))]),
            excluded: BTreeSet::new(),
        })
    }

    fn from_root(reader: &mut Reader, root: PathBuf, document: Table) -> Result<Self> {
        let ws = optional_table(document.get("workspace"), "workspace")?
            .context("missing [workspace]")?;
        let mut members = Vec::new();
        let mut excluded = Vec::new();
        let mut defaults = Vec::new();
        for pattern in strings(ws.get("exclude"))? {
            expand(reader, &root, &pattern, &mut excluded)?;
        }
        let excluded: BTreeSet<_> = excluded.into_iter().collect();
        for pattern in strings(ws.get("members"))? {
            let before = members.len();
            expand(reader, &root, &pattern, &mut members)?;
            ensure!(
                members.len() != before,
                "workspace member pattern {pattern:?} matched no manifests"
            );
        }
        if document.contains_key("package") {
            members.push(root.clone());
        }
        members.retain(|p| !excluded.contains(p));
        for pattern in strings(ws.get("default-members"))? {
            expand(reader, &root, &pattern, &mut defaults)?;
        }
        let mut workspace = Self {
            root: root.clone(),
            members: Vec::new(),
            defaults: Vec::new(),
            document,
            packages: BTreeMap::new(),
            excluded: BTreeSet::new(),
        };
        // Explicit members are visited in declaration/glob order. Follow
        // implicit members depth first, before advancing to the next root.
        workspace.collect_members(reader, members, &excluded)?;
        ensure!(!workspace.members.is_empty(), "workspace has no packages");
        if defaults.is_empty() {
            if workspace.document.contains_key("package") {
                defaults.push(root);
            } else {
                defaults.clone_from(&workspace.members);
            }
        }
        ensure!(
            defaults
                .iter()
                .all(|member| workspace.packages.contains_key(member)),
            "default member is not a workspace member"
        );
        let mut seen = BTreeSet::new();
        defaults.retain(|path| seen.insert(path.clone()));
        workspace.defaults = defaults;
        workspace.excluded = excluded;
        Ok(workspace)
    }

    fn collect_members(
        &mut self,
        reader: &mut Reader,
        members: Vec<PathBuf>,
        excluded: &BTreeSet<PathBuf>,
    ) -> Result<()> {
        let mut pending = members.into_iter().rev().collect::<Vec<_>>();
        while let Some(member) = pending.pop() {
            if self.packages.contains_key(&member) {
                continue;
            }
            let manifest = Manifest::load_with(reader, &member, Some(self))?;
            let mut children = Vec::new();
            for dependency in &manifest.dependencies {
                let Some(path) = dependency.path.as_ref() else {
                    continue;
                };
                // No-dependency metadata need not acquire an external path
                // dependency. Internal paths must resolve as members.
                if !reader.exists(path)? && !path.starts_with(&self.root) {
                    continue;
                }
                let path = reader.canonicalize(path).with_context(|| {
                    format!(
                        "resolve path dependency {} of {}",
                        dependency.alias, manifest.package.name
                    )
                })?;
                if !path.starts_with(&self.root)
                    || excluded.contains(&path)
                    || self.packages.contains_key(&path)
                {
                    continue;
                }
                let candidate = reader.document(&path.join("Cargo.toml"))?;
                if path != self.root && candidate.contains_key("workspace") {
                    continue;
                }
                let explicit = optional_table(candidate.get("package"), "package")?
                    .and_then(|p| p.get("workspace"))
                    .and_then(Value::as_str);
                if let Some(explicit) = explicit
                    && reader.canonicalize(&lexical_path(&path.join(explicit)))? != self.root
                {
                    continue;
                }
                children.push(path);
            }
            self.members.push(member.clone());
            self.packages.insert(member, Arc::new(manifest));
            pending.extend(children.into_iter().rev());
        }
        Ok(())
    }

    /// Discover the workspace and its selected default members.
    ///
    /// # Errors
    /// Invalid manifests, workspace membership or filesystem paths.
    pub fn discover(manifest: &Path) -> Result<Self> {
        Self::discover_with(&mut Reader::default(), manifest)
    }

    pub(crate) fn discover_with(reader: &mut Reader, manifest: &Path) -> Result<Self> {
        let location = WorkspaceLocation::discover(reader, manifest)?;
        if location.root.is_some() {
            let mut workspace = location.load_root(reader)?;
            if location.is_member(&workspace)? {
                // A manifest selected from a member is not a request to build
                // the workspace's root default-members as well.
                if location.member != workspace.root {
                    workspace.defaults = vec![location.member];
                }
                return Ok(workspace);
            }
        }
        location.load_standalone(reader)
    }

    /// Borrow an already-discovered member without cloning a manifest or
    /// consulting the filesystem again. Membership is owned by the snapshot.
    pub(crate) fn member_manifest(&self, root: &Path) -> Result<&Manifest> {
        self.packages
            .get(root)
            .map(Arc::as_ref)
            .context("workspace member missing")
    }

    /// Load a workspace package with its inherited settings.
    ///
    /// # Errors
    /// Missing or invalid package manifest.
    pub fn package(&self, root: &Path) -> Result<Arc<Manifest>> {
        if let Some(package) = self.packages.get(root) {
            return Ok(Arc::clone(package));
        }
        let root = root.canonicalize()?;
        if let Some(package) = self.packages.get(&root) {
            return Ok(Arc::clone(package));
        }
        bail!(
            "{} is not a package in workspace {}",
            root.display(),
            self.root.display()
        )
    }
}

/// Locating a workspace is separate from loading its complete member set.
/// Source inventories can reuse the latter for every member without losing
/// the exact explicit/implicit/excluded membership semantics.
pub struct WorkspaceLocation {
    pub member: PathBuf,
    pub root: Option<PathBuf>,
    local: Table,
    explicit: bool,
}

impl WorkspaceLocation {
    pub fn discover(reader: &mut Reader, manifest: &Path) -> Result<Self> {
        let manifest = reader.canonicalize(manifest)?;
        let local = reader.document(&manifest)?;
        let member = manifest
            .parent()
            .context("manifest has no parent")?
            .to_path_buf();
        if local.contains_key("workspace") {
            return Ok(Self {
                root: Some(member.clone()),
                member,
                local,
                explicit: false,
            });
        }
        let explicit = optional_table(local.get("package"), "package")?
            .and_then(|p| p.get("workspace"))
            .and_then(Value::as_str);
        let root = if let Some(path) = explicit {
            Some(reader.canonicalize(&member.join(path))?)
        } else {
            let mut root = None;
            for parent in member.ancestors().skip(1) {
                let candidate = parent.join("Cargo.toml");
                if reader.is_file(&candidate)?
                    && reader.document(&candidate)?.contains_key("workspace")
                {
                    root = Some(parent.to_path_buf());
                    break;
                }
            }
            root
        };
        Ok(Self {
            member,
            root,
            explicit: explicit.is_some(),
            local,
        })
    }

    pub fn load_root(&self, reader: &mut Reader) -> Result<Workspace> {
        let root = self.root.as_ref().context("missing workspace root")?;
        let document = reader.document(&root.join("Cargo.toml"))?;
        Workspace::from_root(reader, root.clone(), document)
    }

    pub fn is_member(&self, workspace: &Workspace) -> Result<bool> {
        ensure!(
            self.root.as_deref() == Some(workspace.root.as_path()),
            "wrong discovered workspace"
        );
        if self.member == workspace.root || workspace.members.contains(&self.member) {
            return Ok(true);
        }
        ensure!(
            !self.explicit,
            "package.workspace does not include the package"
        );
        if workspace.excluded.contains(&self.member) {
            return Ok(false);
        }
        bail!(
            "package {} is inside but not a member of workspace {}",
            self.member.display(),
            workspace.root.display()
        )
    }

    pub fn load_standalone(self, reader: &mut Reader) -> Result<Workspace> {
        Workspace::standalone(reader, self.member, self.local)
    }
}

pub fn dependency(
    alias: &str,
    value: &Value,
    kind: DependencyKind,
    platform: Option<&TargetSelector>,
    root: &Path,
    workspace: Option<&Workspace>,
) -> Result<Dependency> {
    let mut spec = match value {
        Value::String(version) => {
            Table::from_iter([("version".into(), Value::String(version.clone()))])
        }
        Value::Table(spec) => spec.clone(),
        _ => bail!("invalid dependency {alias}"),
    };
    let base = if boolean(&spec, "workspace", false)? {
        let ws = workspace.context("workspace dependency without workspace")?;
        let shared = ws
            .document
            .get("workspace")
            .and_then(Value::as_table)
            .and_then(|t| t.get("dependencies"))
            .and_then(Value::as_table)
            .and_then(|t| t.get(alias))
            .with_context(|| format!("missing workspace dependency {alias}"))?;
        let mut inherited = match shared {
            Value::String(v) => Table::from_iter([("version".into(), Value::String(v.clone()))]),
            Value::Table(t) => t.clone(),
            _ => bail!("invalid inherited dependency {alias}"),
        };
        let mut features = strings(inherited.get("features"))?;
        features.extend(strings(spec.get("features"))?);
        for (key, value) in spec {
            match key.as_str() {
                "workspace" | "features" => {}
                "optional" | "default-features" => {
                    inherited.insert(key, value);
                }
                _ => bail!("unsupported override of workspace dependency {alias}: {key}"),
            }
        }
        inherited.insert(
            "features".into(),
            Value::Array(features.into_iter().map(Value::String).collect()),
        );
        spec = inherited;
        &ws.root
    } else {
        root
    };
    ensure!(
        !spec.contains_key("artifact"),
        "artifact dependency {alias} requires explicit target planning"
    );
    let package = text(&spec, "package")?;
    let renamed = package.is_some();
    let name = package.unwrap_or(alias).to_owned();
    let mut git_reference = None;
    for key in ["rev", "tag", "branch"] {
        if let Some(value) = text(&spec, key)? {
            ensure!(
                git_reference.is_none(),
                "multiple git references on {alias}"
            );
            ensure!(spec.contains_key("git"), "{key} requires a git source");
            git_reference = Some((key.to_owned(), value.to_owned()));
        }
    }
    let path = text(&spec, "path")?.map(|p| lexical_path(&base.join(p)));
    let git = text(&spec, "git")?.map(str::to_owned);
    let registry = text(&spec, "registry")?
        .or(text(&spec, "registry-index")?)
        .map(str::to_owned);
    ensure!(
        path.is_none() || git.is_none(),
        "dependency {alias} has both path and git"
    );
    ensure!(
        git.is_none() || registry.is_none(),
        "dependency {alias} has both git and registry"
    );
    Ok(Dependency {
        alias: alias.to_owned(),
        renamed,
        name,
        requirement: VersionReq::parse(text(&spec, "version")?.unwrap_or("*"))?,
        path,
        git,
        git_reference,
        registry,
        optional: boolean(&spec, "optional", false)?,
        default_features: boolean(&spec, "default-features", true)?,
        features: strings(spec.get("features"))?.into_iter().collect(),
        kind,
        platform: platform.cloned(),
    })
}

fn dependencies(
    document: &Table,
    platform: Option<&TargetSelector>,
    root: &Path,
    workspace: Option<&Workspace>,
    out: &mut Vec<Dependency>,
) -> Result<()> {
    for (key, kind) in [
        ("dependencies", DependencyKind::Normal),
        ("build-dependencies", DependencyKind::Build),
        ("dev-dependencies", DependencyKind::Dev),
    ] {
        if let Some(deps) = optional_table(document.get(key), key)? {
            for (alias, value) in deps {
                out.push(dependency(alias, value, kind, platform, root, workspace)?);
            }
        }
    }
    Ok(())
}

fn target(
    root: &Path,
    spec: &Table,
    name: &str,
    path: PathBuf,
    kind: TargetKind,
) -> Result<Target> {
    let name = text(spec, "name")?.unwrap_or(name).to_owned();
    let source = text(spec, "path")?.map_or(path, |path| lexical_path(&root.join(path)));
    // Published dependencies may omit auxiliary test/example sources.
    // Validate source existence when an action is actually requested.
    let declared_types = strings(spec.get("crate-type"))?;
    let mut crate_types = if boolean(spec, "proc-macro", false)? {
        vec!["proc-macro".into()]
    } else {
        declared_types
    };
    if crate_types.is_empty() {
        crate_types.push(
            if kind == TargetKind::Library {
                "lib"
            } else {
                "bin"
            }
            .into(),
        );
    }
    Ok(Target {
        name,
        source,
        kind,
        crate_types,
        required_features: strings(spec.get("required-features"))?
            .into_iter()
            .collect(),
        tests: TargetTests {
            enabled: boolean(
                spec,
                "test",
                !matches!(
                    kind,
                    TargetKind::Example | TargetKind::Bench | TargetKind::BuildScript
                ),
            )?,
            harness: boolean(spec, "harness", true)?,
            doctest: boolean(spec, "doctest", kind == TargetKind::Library)?,
        },
        doc: boolean(
            spec,
            "doc",
            matches!(kind, TargetKind::Library | TargetKind::Binary),
        )?,
        edition: text(spec, "edition")?.map(str::to_owned),
    })
}

#[derive(Default)]
struct LintConfiguration {
    compiler_arguments: Vec<String>,
    cargo_requirements: Vec<String>,
}

fn lint_configuration(
    document: &Table,
    workspace: Option<&Workspace>,
) -> Result<LintConfiguration> {
    let Some(local) = optional_table(document.get("lints"), "lints")? else {
        return Ok(LintConfiguration::default());
    };
    let lints = if boolean(local, "workspace", false)? {
        ensure!(
            local.len() == 1,
            "cannot override inherited workspace lints"
        );
        workspace
            .context("workspace lints requested without workspace")?
            .document
            .get("workspace")
            .and_then(Value::as_table)
            .and_then(|t| t.get("lints"))
            .and_then(Value::as_table)
            .context("missing workspace.lints")?
    } else {
        local
    };
    let mut entries = Vec::new();
    let mut configuration = LintConfiguration::default();
    for (tool, values) in lints {
        if tool == "workspace" {
            continue;
        }
        let values = values
            .as_table()
            .context("lint namespace must be a table")?;
        for (name, value) in values {
            let (level, priority, check_cfg) = match value {
                Value::String(level) => (level.as_str(), 0, Vec::new()),
                Value::Table(spec) => (
                    text(spec, "level")?.context("lint level missing")?,
                    spec.get("priority").map_or(Ok(0), |value| {
                        value.as_integer().context("invalid lint priority")
                    })?,
                    strings(spec.get("check-cfg"))?,
                ),
                _ => bail!("invalid lint setting {name}"),
            };
            let flag = match level {
                "allow" => "-A",
                "warn" => "-W",
                "deny" => "-D",
                "forbid" => "-F",
                "expect" => "--expect",
                _ => bail!("invalid lint level {level}"),
            };
            let name = if tool == "rust" {
                name.clone()
            } else {
                format!("{tool}::{name}")
            };
            if tool == "cargo" {
                // These lints inspect Cargo's package/graph, not compiler
                // diagnostics. Never forward them (or their configuration)
                // to rustc, Clippy or rustdoc. Keep affirmative declarations
                // for source-aware validation of the selected plan.
                if level != "allow" || !check_cfg.is_empty() {
                    configuration
                        .cargo_requirements
                        .push(format!("{name}={level}"));
                }
            } else {
                entries.push((priority, name, flag, check_cfg));
            }
        }
    }
    // Lower priority first: specific lint overrides must follow groups.
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, name, flag, check_cfg) in entries {
        configuration
            .compiler_arguments
            .extend([flag.to_owned(), name]);
        for cfg in check_cfg {
            configuration
                .compiler_arguments
                .extend(["--check-cfg".to_owned(), cfg]);
        }
    }
    Ok(configuration)
}

/// Collect candidates independently of explicit declarations so that a
/// missing explicit path cannot silently choose one of several files.
fn inferred_targets(
    reader: &mut Reader,
    root: &Path,
    directory: &str,
    package_name: &str,
    kind: TargetKind,
) -> Result<Vec<(String, PathBuf)>> {
    let mut candidates = Vec::new();
    if kind == TargetKind::Binary && reader.is_file(&root.join("src/main.rs"))? {
        candidates.push((package_name.to_owned(), root.join("src/main.rs")));
    }
    let directory = root.join(directory);
    if reader.is_dir(&directory)? {
        for path in reader.entries(&directory)? {
            if path
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."))
            {
                continue;
            }
            let (name, source) =
                if reader.is_file(&path)? && path.extension().is_some_and(|ext| ext == "rs") {
                    (path.file_stem(), path.clone())
                } else if reader.is_dir(&path)? && reader.is_file(&path.join("main.rs"))? {
                    (path.file_name(), path.join("main.rs"))
                } else {
                    continue;
                };
            let name = name
                .and_then(|name| name.to_str())
                .context("target name is not UTF-8")?;
            candidates.push((name.to_owned(), source));
        }
    }
    candidates.sort_unstable();
    Ok(candidates)
}

fn discover_target_kind(
    root: &Path,
    specs: &[Value],
    candidates: Vec<(String, PathBuf)>,
    auto: bool,
    kind: TargetKind,
    targets: &mut Vec<Target>,
) -> Result<()> {
    let mut explicit_names = BTreeSet::new();
    let mut explicit_paths = BTreeSet::new();
    for spec in specs {
        let spec = spec.as_table().context("invalid target")?;
        let name = text(spec, "name")?.context("explicit target requires a name")?;
        ensure!(
            explicit_names.insert(name.to_owned()),
            "duplicate {kind:?} target {name}"
        );
        let source = if let Some(path) = text(spec, "path")? {
            lexical_path(&root.join(path))
        } else {
            let mut matching = candidates.iter().filter(|(candidate, _)| candidate == name);
            let (_, source) = matching
                .next()
                .with_context(|| format!("cannot infer source for {kind:?} target {name}"))?;
            ensure!(
                matching.next().is_none(),
                "ambiguous inferred source for {kind:?} target {name}"
            );
            source.clone()
        };
        explicit_paths.insert(source.clone());
        targets.push(target(root, spec, name, source, kind)?);
    }
    if auto {
        let empty = Table::new();
        let mut inferred_names = BTreeSet::new();
        for (name, source) in candidates {
            // Cargo suppresses automatic discovery by explicit name OR
            // explicit source path. It permits intentional aliases between
            // explicitly declared targets with different names.
            if explicit_names.contains(&name) || explicit_paths.contains(&source) {
                continue;
            }
            ensure!(
                inferred_names.insert(name.clone()),
                "duplicate inferred {kind:?} target {name}"
            );
            targets.push(target(root, &empty, &name, source, kind)?);
        }
    }
    Ok(())
}

fn discover_targets(
    reader: &mut Reader,
    root: &Path,
    document: &Table,
    package: &Table,
    name: &str,
) -> Result<Vec<Target>> {
    let mut targets = Vec::new();
    let empty = Table::new();
    if document.contains_key("lib")
        || (boolean(package, "autolib", true)? && reader.is_file(&root.join("src/lib.rs"))?)
    {
        targets.push(target(
            root,
            optional_table(document.get("lib"), "lib")?.unwrap_or(&empty),
            &name.replace('-', "_"),
            root.join("src/lib.rs"),
            TargetKind::Library,
        )?);
    }
    for (key, dir, auto, kind) in [
        ("bin", "src/bin", "autobins", TargetKind::Binary),
        ("example", "examples", "autoexamples", TargetKind::Example),
        ("test", "tests", "autotests", TargetKind::Test),
        ("bench", "benches", "autobenches", TargetKind::Bench),
    ] {
        let specs = document
            .get(key)
            .map(|value| value.as_array().context("invalid target array"))
            .transpose()?
            .map_or(&[][..], Vec::as_slice);
        // In edition 2015 an explicit target list disables inference for
        // that kind by default; newer editions infer unless opted out.
        let auto = boolean(
            package,
            auto,
            specs.is_empty() || text(package, "edition")?.unwrap_or("2015") != "2015",
        )?;
        let candidates = if auto || specs.iter().any(|spec| spec.get("path").is_none()) {
            inferred_targets(reader, root, dir, name, kind)?
        } else {
            Vec::new()
        };
        discover_target_kind(root, specs, candidates, auto, kind, &mut targets)?;
    }
    let build = match package.get("build") {
        Some(Value::Boolean(false)) => None,
        Some(Value::String(path)) => Some(lexical_path(&root.join(path))),
        Some(Value::Boolean(true)) => Some(root.join("build.rs")),
        None => reader
            .is_file(&root.join("build.rs"))?
            .then(|| root.join("build.rs")),
        _ => bail!("invalid package.build"),
    };
    if let Some(build) = build {
        targets.push(target(
            root,
            &empty,
            "build-script-build",
            build,
            TargetKind::BuildScript,
        )?);
    }
    targets.sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));
    ensure!(!targets.is_empty(), "package {name} has no targets");
    Ok(targets)
}

fn inherited_package(
    root: &Path,
    document: &Table,
    workspace: Option<&Workspace>,
) -> Result<Table> {
    let mut package = optional_table(document.get("package"), "package")?
        .context("missing [package]")?
        .clone();
    for (key, value) in &mut package {
        if value
            .as_table()
            .and_then(|t| t.get("workspace"))
            .and_then(Value::as_bool)
            != Some(true)
        {
            continue;
        }
        let workspace = workspace.context("workspace package field without workspace")?;
        *value = workspace
            .document
            .get("workspace")
            .and_then(Value::as_table)
            .and_then(|t| t.get("package"))
            .and_then(Value::as_table)
            .and_then(|t| t.get(key))
            .with_context(|| format!("missing workspace package field {key}"))?
            .clone();
        if matches!(key.as_str(), "readme" | "license-file") {
            let inherited = match value {
                Value::String(path) => Some(PathBuf::from(path.as_str())),
                Value::Boolean(true) if key == "readme" => Some(PathBuf::from("README.md")),
                _ => None,
            };
            if let Some(inherited) = inherited {
                *value = Value::String(
                    relative_path(root, &lexical_path(&workspace.root.join(&inherited)))
                        .into_os_string()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("non-UTF8 inherited package path"))?,
                );
            }
        }
    }
    Ok(package)
}

fn readme(reader: &mut Reader, root: &Path, value: Option<&Value>) -> Result<Option<String>> {
    let selected = match value {
        Some(Value::String(path)) => Some(path.clone()),
        Some(Value::Boolean(true)) => Some("README.md".into()),
        Some(Value::Boolean(false)) => None,
        None => {
            let mut selected = None;
            for candidate in ["README.md", "README.txt", "README"] {
                if reader.is_file(&root.join(candidate))? {
                    selected = Some(candidate.to_owned());
                    break;
                }
            }
            selected
        }
        _ => bail!("invalid package.readme"),
    };
    if let Some(path) = &selected {
        reader.is_file(&root.join(path))?;
    }
    Ok(selected)
}

fn package_fields(reader: &mut Reader, root: &Path, package: &Table) -> Result<Package> {
    let mut metadata = BTreeMap::new();
    for key in [
        "description",
        "homepage",
        "repository",
        "documentation",
        "license",
        "license-file",
        "rust-version",
    ] {
        if let Some(value) = text(package, key)? {
            metadata.insert(key.to_owned(), value.to_owned());
        }
    }
    if let Some(path) = metadata.get("license-file") {
        reader.is_file(&root.join(path))?;
    }
    if let Some(readme) = readme(reader, root, package.get("readme"))? {
        metadata.insert("readme".into(), readme);
    }
    let publication = Publication {
        authors: strings(package.get("authors"))?,
        categories: strings(package.get("categories"))?,
        keywords: strings(package.get("keywords"))?,
        registries: match package.get("publish") {
            None if !package.contains_key("version") => Some(Vec::new()),
            None | Some(Value::Boolean(true)) => None,
            Some(Value::Boolean(false)) => Some(Vec::new()),
            value => Some(strings(value)?),
        },
    };
    metadata.insert("authors".into(), publication.authors.join(":"));
    Ok(Package {
        name: text(package, "name")?
            .context("missing package name")?
            .to_owned(),
        version: Version::parse(text(package, "version")?.unwrap_or("0.0.0"))?,
        edition: text(package, "edition")?.unwrap_or("2015").to_owned(),
        default_run: text(package, "default-run")?.map(str::to_owned),
        links: text(package, "links")?.map(str::to_owned),
        metadata,
        publication,
    })
}

/// Implicit optional dependency features are part of the effective manifest.
/// Explicit dep: references suppress the implicit name even when another
/// feature references it with dependency feature forwarding.
fn complete_features(features: &mut BTreeMap<String, Vec<String>>, dependencies: &[Dependency]) {
    let hidden: BTreeSet<_> = features
        .values()
        .flatten()
        .filter_map(|value| value.strip_prefix("dep:").map(str::to_owned))
        .collect();
    for dependency in dependencies {
        if dependency.optional && !hidden.contains(&dependency.alias) {
            features
                .entry(dependency.alias.clone())
                .or_insert_with(|| vec![format!("dep:{}", dependency.alias)]);
        }
    }
}

impl Manifest {
    /// Effective feature declarations include the implicit optional features
    /// that Cargo's metadata consumers and rustc check-cfg can observe.
    #[must_use = "use the effective feature declarations"]
    pub fn effective_features(&self) -> BTreeMap<String, Vec<String>> {
        let mut features = self.features.clone();
        complete_features(&mut features, &self.dependencies);
        features
    }

    /// Load the package, targets and dependency declarations.
    ///
    /// # Errors
    /// Invalid manifest values, unsupported declarations or filesystem errors.
    pub fn load(root: &Path, workspace: Option<&Workspace>) -> Result<Self> {
        Self::load_with(&mut Reader::default(), root, workspace)
    }

    pub(crate) fn load_with(
        reader: &mut Reader,
        root: &Path,
        workspace: Option<&Workspace>,
    ) -> Result<Self> {
        let root = reader.canonicalize(root)?;
        let document = reader.document(&root.join("Cargo.toml"))?;
        let package = inherited_package(&root, &document, workspace)?;
        let fields = package_fields(reader, &root, &package)?;
        let mut deps = Vec::new();
        dependencies(&document, None, &root, workspace, &mut deps)?;
        if let Some(platforms) = optional_table(document.get("target"), "target")? {
            for (platform, value) in platforms {
                dependencies(
                    value
                        .as_table()
                        .context("invalid target dependency table")?,
                    Some(&TargetSelector::parse(platform)?),
                    &root,
                    workspace,
                    &mut deps,
                )?;
            }
        }
        let mut features = BTreeMap::new();
        if let Some(values) = optional_table(document.get("features"), "features")? {
            for (name, value) in values {
                features.insert(name.clone(), strings(Some(value))?);
            }
        }
        let targets = discover_targets(reader, &root, &document, &package, &fields.name)?;
        for target in &targets {
            reader.is_file(&target.source)?;
        }
        let lints = lint_configuration(&document, workspace)?;
        Ok(Self {
            root,
            package: fields,
            dependencies: deps,
            features,
            targets,
            lint_arguments: lints.compiler_arguments,
            cargo_lint_requirements: lints.cargo_requirements,
            metadata: package.get("metadata").cloned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_package(root: &Path, name: &str, extra: &str) -> Result<()> {
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            format!("[package]\nname={name:?}\nversion=\"1.0.0\"\nedition=\"2024\"\n{extra}"),
        )?;
        Ok(())
    }

    #[test]
    fn implicit_members_exclusions_and_member_default_selection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::write(
            root.join("Cargo.toml"),
            r#"
[workspace]
members = ["crates/[ab]"]
default-members = ["crates/a"]
exclude = ["excluded"]
[workspace.dependencies]
implicit = { path = "implicit" }
[workspace.lints.rust]
warnings = { level = "deny", priority = -1 }
dead_code = "allow"
unexpected_cfgs = { level = "warn", check-cfg = ["cfg(native_build)"] }
[workspace.lints.clippy]
all = { level = "warn", priority = -2 }
[workspace.lints.cargo]
unknown_lints = "deny"
unused_dependencies = "allow"
non_kebab_case_features = { level = "warn", priority = -1 }
"#,
        )?;
        write_package(
            &root.join("crates/a"),
            "a",
            r#"
[dependencies]
implicit = { workspace = true }
excluded = { path = "../../excluded" }
[lints]
workspace = true
[lib]
edition = "2021"
"#,
        )?;
        write_package(&root.join("crates/b"), "b", "")?;
        write_package(
            &root.join("implicit"),
            "implicit",
            "[dependencies]\nleaf={path=\"../leaf\"}\n",
        )?;
        write_package(&root.join("leaf"), "leaf", "")?;
        write_package(&root.join("excluded"), "excluded", "")?;
        let ws = Workspace::discover(&root.join("Cargo.toml"))?;
        assert_eq!(ws.members.len(), 4);
        assert!(ws.members.contains(&root.join("implicit")));
        assert!(ws.members.contains(&root.join("leaf")));
        assert!(!ws.members.contains(&root.join("excluded")));
        assert_eq!(ws.defaults, vec![root.join("crates/a")]);
        let member = Workspace::discover(&root.join("crates/b/Cargo.toml"))?;
        assert_eq!(member.defaults, vec![root.join("crates/b")]);
        let excluded = Workspace::discover(&root.join("excluded/Cargo.toml"))?;
        assert_eq!(excluded.root, root.join("excluded"));
        let a = ws.package(&root.join("crates/a"))?;
        assert_eq!(a.targets[0].edition.as_deref(), Some("2021"));
        assert_eq!(
            a.lint_arguments,
            [
                "-W",
                "clippy::all",
                "-D",
                "warnings",
                "-A",
                "dead_code",
                "-W",
                "unexpected_cfgs",
                "--check-cfg",
                "cfg(native_build)"
            ]
        );
        assert_eq!(
            a.cargo_lint_requirements,
            [
                "cargo::non_kebab_case_features=warn",
                "cargo::unknown_lints=deny"
            ]
        );
        Ok(())
    }

    // Expected cases were checked independently with the pinned stock Cargo
    // metadata command on real temporary package trees.
    fn target_fixture(
        edition: &str,
        extra: &str,
        files: &[&str],
        kind: TargetKind,
        expected: Option<&[(&str, &str)]>,
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            format!("[package]\nname=\"p\"\nversion=\"1.0.0\"\nedition={edition:?}\n{extra}\n"),
        )?;
        for file in files {
            let file = root.join(file);
            fs::create_dir_all(file.parent().context("missing target parent")?)?;
            fs::write(file, "")?;
        }
        let manifest = Manifest::load(root, None);
        if let Some(expected) = expected {
            let root = root.canonicalize()?;
            let manifest = manifest?;
            let actual = manifest
                .targets
                .iter()
                .filter(|target| target.kind == kind)
                .map(|target| {
                    Ok((
                        target.name.as_str(),
                        target
                            .source
                            .strip_prefix(&root)?
                            .to_str()
                            .context("target path not UTF-8")?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            assert_eq!(actual, expected, "{extra}");
        } else {
            assert!(manifest.is_err(), "{extra}");
        }
        Ok(())
    }

    #[test]
    fn explicit_targets_suppress_inference_by_name_or_path() -> Result<()> {
        for (table, dir, auto, kind) in [
            ("bin", "src/bin", "autobins", TargetKind::Binary),
            ("example", "examples", "autoexamples", TargetKind::Example),
            ("test", "tests", "autotests", TargetKind::Test),
            ("bench", "benches", "autobenches", TargetKind::Bench),
        ] {
            let file = format!("{dir}/foo.rs");
            let nested = format!("{dir}/foo/main.rs");
            let hidden = format!("{dir}/.hidden.rs");
            let explicit = |name, path| format!("[[{table}]]\nname={name:?}\npath={path:?}\n");
            let files = [file.as_str(), nested.as_str(), hidden.as_str()];
            target_fixture("2024", "", &files, kind, None)?;
            target_fixture(
                "2024",
                &explicit("other", &file),
                &[&file, &hidden],
                kind,
                Some(&[("other", &file)]),
            )?;
            target_fixture(
                "2024",
                &explicit("foo", &nested),
                &files,
                kind,
                Some(&[("foo", &nested)]),
            )?;
            target_fixture(
                "2024",
                &format!("[[{table}]]\nname=\"foo\""),
                &files,
                kind,
                None,
            )?;
            target_fixture(
                "2024",
                &format!("{}{}", explicit("one", &file), explicit("two", &file)),
                &[&file],
                kind,
                Some(&[("one", &file), ("two", &file)]),
            )?;
            target_fixture(
                "2024",
                &format!("{}{}", explicit("foo", &file), explicit("foo", &nested)),
                &files,
                kind,
                None,
            )?;
            target_fixture(
                "2024",
                &format!("{auto}=false\n[[{table}]]\nname=\"foo\""),
                &[&file],
                kind,
                Some(&[("foo", &file)]),
            )?;
            target_fixture("2024", &format!("{auto}=false"), &files, kind, Some(&[]))?;
        }
        Ok(())
    }

    #[test]
    fn main_binary_and_edition_specific_auto_discovery() -> Result<()> {
        let kind = TargetKind::Binary;
        let files = ["src/main.rs", "src/bin/p.rs"];
        target_fixture("2024", "", &files, kind, None)?;
        target_fixture("2024", "[[bin]]\nname=\"p\"", &files, kind, None)?;
        target_fixture(
            "2024",
            "[[bin]]\nname=\"other\"\npath=\"src/main.rs\"",
            &files,
            kind,
            Some(&[("other", "src/main.rs"), ("p", "src/bin/p.rs")]),
        )?;
        let files = ["src/main.rs", "src/bin/foo.rs"];
        let renamed = "[[bin]]\nname=\"other\"\npath=\"src/bin/foo.rs\"";
        target_fixture(
            "2015",
            renamed,
            &files,
            kind,
            Some(&[("other", "src/bin/foo.rs")]),
        )?;
        target_fixture(
            "2015",
            &format!("autobins=true\n{renamed}"),
            &files,
            kind,
            Some(&[("other", "src/bin/foo.rs"), ("p", "src/main.rs")]),
        )?;
        target_fixture(
            "2015",
            "",
            &files,
            kind,
            Some(&[("foo", "src/bin/foo.rs"), ("p", "src/main.rs")]),
        )?;
        Ok(())
    }

    #[test]
    fn malformed_inactive_target_sections_are_not_silently_ignored() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for selector in ["cfg(unix", "cfg(1)", "cfg (unix)", "cfg(unknown(unix))"] {
            write_package(
                temp.path(),
                "p",
                &format!("[target.'{selector}'.dependencies]\n"),
            )?;
            assert!(Manifest::load(temp.path(), None).is_err(), "{selector}");
        }
        Ok(())
    }
}
