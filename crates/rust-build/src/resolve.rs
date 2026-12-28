use crate::{DependencyKind, Manifest, Platform, Sources, TargetKind};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::{
    num::NonZeroUsize,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

/// Features for host dependencies and target dependencies are unified
/// separately, as required by the modern Rust workspace resolver.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum BuildDomain {
    Host,
    Target,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Edge {
    /// Effective Rust extern identifier, distinct from the feature/declaration alias.
    pub alias: String,
    pub unit: usize,
    pub kind: DependencyKind,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Unit {
    pub package: usize,
    pub domain: BuildDomain,
    pub features: BTreeSet<String>,
    pub edges: Vec<Edge>,
    pub root: bool,
}

#[derive(Debug)]
pub struct Graph {
    pub packages: Vec<Arc<Manifest>>,
    pub sources: Vec<Option<String>>,
    pub source_roots: Vec<sccache_build::CompilerSource>,
    pub units: Vec<Unit>,
    pub roots: Vec<usize>,
}

#[derive(Clone)]
pub struct ResolveOptions {
    pub selected: Vec<PathBuf>,
    pub features: BTreeSet<String>,
    pub default_features: bool,
    pub all_features: bool,
    pub dev_dependencies: bool,
    pub host: Platform,
    pub target: Platform,
    pub source_jobs: NonZeroUsize,
}

#[derive(Default)]
pub struct FeatureRequest {
    pub names: BTreeSet<String>,
    pub optional: BTreeSet<String>,
    pub forwards: BTreeMap<String, BTreeSet<String>>,
}

pub fn feature_request(package: &Manifest, requested: &BTreeSet<String>) -> Result<FeatureRequest> {
    let optional: BTreeSet<_> = package
        .dependencies
        .iter()
        .filter(|d| d.optional)
        .map(|d| d.alias.as_str())
        .collect();
    let aliases: BTreeSet<_> = package
        .dependencies
        .iter()
        .map(|d| d.alias.as_str())
        .collect();
    let hidden: BTreeSet<_> = package
        .features
        .values()
        .flatten()
        .filter_map(|s| s.strip_prefix("dep:"))
        .collect();
    let mut pending = requested.iter().cloned().collect::<VecDeque<_>>();
    let mut state = FeatureRequest::default();
    let mut weak = Vec::new();
    while let Some(name) = pending.pop_front() {
        if let Some(alias) = name.strip_prefix("dep:") {
            ensure!(
                optional.contains(alias),
                "unknown optional dependency {alias} in {}",
                package.package.name
            );
            state.optional.insert(alias.to_owned());
        } else if let Some((alias, feature)) = name.split_once('/') {
            let weak_alias = alias.strip_suffix('?');
            let alias = weak_alias.unwrap_or(alias);
            ensure!(
                aliases.contains(alias) && !feature.is_empty(),
                "invalid dependency feature {name}"
            );
            if weak_alias.is_some() {
                ensure!(
                    optional.contains(alias),
                    "weak feature requires optional dependency {alias}"
                );
                weak.push((alias.to_owned(), feature.to_owned()));
            } else {
                if optional.contains(alias) {
                    state.optional.insert(alias.to_owned());
                    if !hidden.contains(alias) {
                        pending.push_back(alias.to_owned());
                    }
                }
                state
                    .forwards
                    .entry(alias.to_owned())
                    .or_default()
                    .insert(feature.to_owned());
            }
        } else if state.names.insert(name.clone()) {
            if let Some(entries) = package.features.get(&name) {
                pending.extend(entries.iter().cloned());
            } else if optional.contains(name.as_str()) && !hidden.contains(name.as_str()) {
                state.optional.insert(name);
            } else {
                anyhow::bail!("unknown feature {name} in {}", package.package.name);
            }
        }
    }
    for (alias, feature) in weak {
        if state.optional.contains(&alias) {
            state.forwards.entry(alias).or_default().insert(feature);
        }
    }
    Ok(state)
}

pub fn default_feature(manifest: &Manifest, enabled: bool, names: &mut BTreeSet<String>) {
    if enabled && manifest.features.contains_key("default") {
        names.insert("default".to_owned());
    }
}

pub fn all_features(manifest: &Manifest, names: &mut BTreeSet<String>) {
    names.extend(manifest.features.keys().cloned());
    let hidden: BTreeSet<_> = manifest
        .features
        .values()
        .flatten()
        .filter_map(|v| v.strip_prefix("dep:"))
        .collect();
    names.extend(
        manifest
            .dependencies
            .iter()
            .filter(|d| d.optional && !hidden.contains(d.alias.as_str()))
            .map(|d| d.alias.clone()),
    );
}

pub fn is_proc_macro(manifest: &Manifest) -> bool {
    manifest.targets.iter().any(|target| {
        target.kind == TargetKind::Library
            && target.crate_types.iter().any(|kind| kind == "proc-macro")
    })
}

struct Resolver<'a, 'b> {
    sources: &'a Sources<'b>,
    options: ResolveOptions,
    graph: Graph,
    packages: BTreeMap<(PathBuf, Option<String>), usize>,
    units: BTreeMap<(usize, BuildDomain), usize>,
    progress: Vec<UnitProgress>,
    work: BTreeSet<usize>,
    resolved_edges: BTreeMap<(usize, usize), usize>,
    waiting: BTreeMap<(usize, usize), BTreeSet<usize>>,
}

/// Feature requests grow monotonically. An acquisition reply can connect its
/// own edge immediately using the most recently expanded forwarding set.
/// Only a genuinely new feature request or root activation requires a rescan.
#[derive(Default)]
struct UnitProgress {
    requested: BTreeSet<String>,
    forwards: BTreeMap<String, BTreeSet<String>>,
    // Retain the earliest declaration index for deterministic edge ordering,
    // even when different platform declarations share an alias.
    edges: BTreeMap<(DependencyKind, String), (usize, Edge)>,
}

impl UnitProgress {
    fn connect(
        &mut self,
        kind: DependencyKind,
        alias: &str,
        declaration: usize,
        child: usize,
        extern_name: String,
    ) -> Result<()> {
        match self.edges.entry((kind, alias.to_owned())) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert((
                    declaration,
                    Edge {
                        alias: extern_name,
                        unit: child,
                        kind,
                    },
                ));
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let (index, previous) = slot.get_mut();
                ensure!(
                    previous.unit == child && previous.alias == extern_name,
                    "conflicting active dependency alias {alias}"
                );
                *index = (*index).min(declaration);
            }
        }
        Ok(())
    }

    fn finish(self) -> Vec<Edge> {
        let mut edges = self.edges.into_values().collect::<Vec<_>>();
        edges.sort_unstable_by_key(|(index, _)| *index);
        edges.into_iter().map(|(_, edge)| edge).collect()
    }
}

struct Acquisition {
    parent: Arc<Manifest>,
    source: Option<String>,
    key: (usize, usize),
}

struct Acquired {
    key: (usize, usize),
    result: Result<(Arc<Manifest>, Option<String>)>,
}

impl<'a, 'b> Resolver<'a, 'b> {
    const fn new(sources: &'a Sources<'b>, options: ResolveOptions) -> Self {
        Self {
            sources,
            options,
            graph: Graph {
                packages: Vec::new(),
                sources: Vec::new(),
                source_roots: Vec::new(),
                units: Vec::new(),
                roots: Vec::new(),
            },
            packages: BTreeMap::new(),
            units: BTreeMap::new(),
            progress: Vec::new(),
            work: BTreeSet::new(),
            resolved_edges: BTreeMap::new(),
            waiting: BTreeMap::new(),
        }
    }

    fn package(&mut self, manifest: Arc<Manifest>, source: Option<String>) -> usize {
        let key = (manifest.root.clone(), source.clone());
        if let Some(index) = self.packages.get(&key) {
            return *index;
        }
        let index = self.graph.packages.len();
        self.graph.packages.push(manifest);
        self.graph.sources.push(source);
        self.packages.insert(key, index);
        index
    }

    fn unit(
        &mut self,
        package: usize,
        domain: BuildDomain,
        requested: BTreeSet<String>,
        root: bool,
    ) -> usize {
        if let Some(&index) = self.units.get(&(package, domain)) {
            let previous = self.progress[index].requested.len();
            self.progress[index].requested.extend(requested);
            if previous != self.progress[index].requested.len()
                || (root && !self.graph.units[index].root)
            {
                self.work.insert(index);
            }
            self.graph.units[index].root |= root;
            return index;
        }
        let index = self.graph.units.len();
        self.units.insert((package, domain), index);
        self.graph.units.push(Unit {
            package,
            domain,
            features: BTreeSet::new(),
            edges: Vec::new(),
            root,
        });
        self.progress.push(UnitProgress {
            requested,
            ..UnitProgress::default()
        });
        self.work.insert(index);
        index
    }

    fn dependency(
        &mut self,
        unit: usize,
        package: usize,
        dep_index: usize,
        sender: &mpsc::Sender<Acquisition>,
    ) -> Result<Option<usize>> {
        let key = (package, dep_index);
        if let Some(&result) = self.resolved_edges.get(&key) {
            return Ok(Some(result));
        }
        let waiters = self.waiting.entry(key).or_default();
        if waiters.is_empty() {
            sender
                .send(Acquisition {
                    parent: Arc::clone(&self.graph.packages[package]),
                    source: self.graph.sources[package].clone(),
                    key,
                })
                .context("source acquisition pool stopped")?;
        }
        waiters.insert(unit);
        Ok(None)
    }

    fn acquired(&mut self, message: Acquired) -> Result<()> {
        let (manifest, source) = message.result?;
        let package = self.package(manifest, source);
        self.resolved_edges.insert(message.key, package);
        let waiters = self
            .waiting
            .remove(&message.key)
            .context("unexpected acquisition reply")?;
        for unit in waiters {
            self.connect(unit, message.key.1, package)?;
        }
        Ok(())
    }

    fn connect(&mut self, index: usize, declaration: usize, package: usize) -> Result<()> {
        let unit = &self.graph.units[index];
        let manifest = Arc::clone(&self.graph.packages[unit.package]);
        let dependency = &manifest.dependencies[declaration];
        let child_manifest = &self.graph.packages[package];
        let domain = if unit.domain == BuildDomain::Host
            || dependency.kind == DependencyKind::Build
            || is_proc_macro(child_manifest)
        {
            BuildDomain::Host
        } else {
            BuildDomain::Target
        };
        let mut requested = dependency.features.clone();
        default_feature(child_manifest, dependency.default_features, &mut requested);
        if let Some(forwards) = self.progress[index].forwards.get(&dependency.alias) {
            requested.extend(forwards.iter().cloned());
        }
        let library = child_manifest
            .targets
            .iter()
            .find(|target| target.kind == TargetKind::Library)
            .with_context(|| format!("dependency {} has no library target", dependency.alias))?;
        let extern_name = if dependency.renamed {
            &dependency.alias
        } else {
            &library.name
        };
        let extern_name = extern_name.replace('-', "_");
        let child = self.unit(package, domain, requested, false);
        self.progress[index].connect(
            dependency.kind,
            &dependency.alias,
            declaration,
            child,
            extern_name,
        )
    }

    fn expand(&mut self, index: usize, sender: &mpsc::Sender<Acquisition>) -> Result<()> {
        let unit = &self.graph.units[index];
        let package = unit.package;
        let domain = unit.domain;
        let root = unit.root;
        let manifest = Arc::clone(&self.graph.packages[package]);
        let features = feature_request(&manifest, &self.progress[index].requested)?;
        self.progress[index].forwards = features.forwards;
        self.graph.units[index].features = features.names;
        let has_script = manifest
            .targets
            .iter()
            .any(|target| target.kind == TargetKind::BuildScript);
        for (dep_index, dep) in manifest.dependencies.iter().enumerate() {
            if dep.optional && !features.optional.contains(&dep.alias) {
                continue;
            }
            if dep.kind == DependencyKind::Dev && !(root && self.options.dev_dependencies) {
                continue;
            }
            if dep.kind == DependencyKind::Build && !has_script {
                continue;
            }
            let platform = if domain == BuildDomain::Host || dep.kind == DependencyKind::Build {
                &self.options.host
            } else {
                &self.options.target
            };
            if let Some(selector) = &dep.platform
                && !selector.matches(platform)
            {
                continue;
            }
            if let Some(child) = self.dependency(index, package, dep_index, sender)? {
                self.connect(index, dep_index, child)?;
            }
        }
        Ok(())
    }

    fn finish_edges(&mut self) {
        for (unit, progress) in self
            .graph
            .units
            .iter_mut()
            .zip(std::mem::take(&mut self.progress))
        {
            unit.edges = progress.finish();
        }
    }

    fn resolve_all(&mut self) -> Result<()> {
        let (requests, receive) = mpsc::channel::<Acquisition>();
        let (replies, results) = mpsc::channel::<Acquired>();
        let receive = Mutex::new(receive);
        let cancelled = AtomicBool::new(false);
        let sources = self.sources;
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for _ in 0..self.options.source_jobs.get() {
                let replies = replies.clone();
                let receive = &receive;
                let cancelled = &cancelled;
                let worker =
                    std::thread::Builder::new().spawn_scoped(scope, move || -> Result<()> {
                        acquire_sources(sources, receive, &replies, cancelled)
                    });
                match worker {
                    Ok(worker) => workers.push(worker),
                    Err(error) => {
                        cancelled.store(true, Ordering::Release);
                        drop(requests);
                        for worker in workers {
                            let _ = worker.join();
                        }
                        return Err(error.into());
                    }
                }
            }
            drop(replies);
            let resolution = (|| {
                loop {
                    // Drain already completed acquisitions first, coalescing
                    // feature invalidations. No breadth-level barrier.
                    while let Ok(message) = results.try_recv() {
                        self.acquired(message)?;
                    }
                    while let Some(index) = self.work.pop_first() {
                        self.expand(index, &requests)?;
                    }
                    if self.waiting.is_empty() {
                        break;
                    }
                    self.acquired(
                        results
                            .recv()
                            .context("source acquisition pool ended prematurely")?,
                    )?;
                }
                Ok(())
            })();
            cancelled.store(true, Ordering::Release);
            drop(requests);
            drop(results);
            let mut failure = resolution;
            for worker in workers {
                match worker.join() {
                    Ok(Err(error)) if failure.is_ok() => failure = Err(error),
                    Err(_) if failure.is_ok() => {
                        failure = Err(anyhow::anyhow!("source worker panicked"));
                    }
                    _ => {}
                }
            }
            failure
        })
    }
}

fn acquire_sources(
    sources: &Sources<'_>,
    receive: &Mutex<mpsc::Receiver<Acquisition>>,
    replies: &mpsc::Sender<Acquired>,
    cancelled: &AtomicBool,
) -> Result<()> {
    loop {
        let request = receive
            .lock()
            .map_err(|_| anyhow::anyhow!("source queue poisoned"))?
            .recv();
        let Ok(request) = request else {
            break;
        };
        if cancelled.load(Ordering::Acquire) {
            break;
        }
        let dependency = &request.parent.dependencies[request.key.1];
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sources.dependency(&request.parent, request.source.as_deref(), dependency)
        }))
        .unwrap_or_else(|_| Err(anyhow::anyhow!("source acquisition panicked")))
        .with_context(|| {
            format!(
                "resolve {} dependency {}",
                request.parent.package.name, dependency.alias
            )
        });
        if replies
            .send(Acquired {
                key: request.key,
                result,
            })
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

/// A qualified workspace selector takes precedence over a dependency alias.
fn selected_features(
    selected: &[Arc<Manifest>],
    requested: &BTreeSet<String>,
) -> Result<Vec<BTreeSet<String>>> {
    let mut result = vec![BTreeSet::new(); selected.len()];
    for request in requested {
        let qualifier = request.split_once('/');
        let package_selector = qualifier.is_some_and(|(package, _)| {
            selected
                .iter()
                .any(|manifest| manifest.package.name == package)
        });
        let mut matched = false;
        for (manifest, features) in selected.iter().zip(&mut result) {
            let feature = if let Some((package, feature)) = qualifier {
                if package_selector {
                    if manifest.package.name != package {
                        continue;
                    }
                    feature
                } else {
                    if !manifest
                        .dependencies
                        .iter()
                        .any(|dep| dep.alias == package.trim_end_matches('?'))
                    {
                        continue;
                    }
                    request.as_str()
                }
            } else {
                let implicit = manifest
                    .dependencies
                    .iter()
                    .any(|dep| dep.optional && dep.alias == *request)
                    && !manifest
                        .features
                        .values()
                        .flatten()
                        .any(|value| value.strip_prefix("dep:") == Some(request.as_str()));
                if !(manifest.features.contains_key(request) || implicit) {
                    continue;
                }
                request.as_str()
            };
            ensure!(!feature.is_empty(), "empty feature selector {request:?}");
            // Check the actual feature language, including hidden optional
            // aliases, before counting a selector as consumed.
            feature_request(manifest, &BTreeSet::from([feature.to_owned()]))?;
            features.insert(feature.to_owned());
            matched = true;
        }
        ensure!(
            matched,
            "feature {request:?} does not match any selected package"
        );
    }
    Ok(result)
}

impl Graph {
    /// Resolve host and target units and their feature closures.
    ///
    /// # Errors
    /// Invalid graph, feature requests, lockfile edges or source acquisition failure.
    pub fn resolve(sources: &Sources<'_>, options: ResolveOptions) -> Result<Self> {
        ensure!(!options.selected.is_empty(), "no selected packages");
        sources.validate_workspace_lock()?;
        let mut resolver = Resolver::new(sources, options);
        let selected = resolver
            .options
            .selected
            .iter()
            .map(|root| resolver.sources.manifest(root))
            .collect::<Result<Vec<_>>>()?;
        let selections = selected_features(&selected, &resolver.options.features)?;
        let mut roots = Vec::new();
        for (manifest, mut features) in selected.into_iter().zip(selections) {
            if resolver.sources.lock().version.is_some()
                && resolver.sources.locked_parent(&manifest, None)?.is_none()
            {
                return Err(crate::LockMismatch(format!(
                    "root {} {} is absent",
                    manifest.package.name, manifest.package.version
                ))
                .into());
            }
            default_feature(&manifest, resolver.options.default_features, &mut features);
            if resolver.options.all_features {
                all_features(&manifest, &mut features);
            }
            let domain = if is_proc_macro(&manifest) {
                BuildDomain::Host
            } else {
                BuildDomain::Target
            };
            let package = resolver.package(manifest, None);
            roots.push(resolver.unit(package, domain, features, true));
        }
        resolver.graph.roots = roots;
        resolver.resolve_all()?;
        resolver.finish_edges();
        resolver.graph.canonicalize();
        resolver.graph.source_roots = resolver
            .graph
            .packages
            .iter()
            .zip(&resolver.graph.sources)
            .map(|(manifest, source)| resolver.sources.source_root(manifest, source.as_deref()))
            .collect::<Result<_>>()?;
        resolver.graph.validate()?;
        Ok(resolver.graph)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.packages.len() == self.sources.len()
                && self.packages.len() == self.source_roots.len(),
            "inconsistent resolved package inventory"
        );
        for ((manifest, source), root) in self
            .packages
            .iter()
            .zip(&self.sources)
            .zip(&self.source_roots)
        {
            let is_registry = source.as_ref().is_some_and(|source| {
                source.starts_with("registry+") || source.starts_with("sparse+")
            });
            ensure!(
                is_registry == root.registry().is_some(),
                "resolved registry source lacks its verified tree"
            );
            if is_registry {
                ensure!(
                    root.path() == manifest.root,
                    "registry manifest differs from verified tree root"
                );
            }
        }
        let mut unit_keys = BTreeSet::new();
        let roots: BTreeSet<_> = self.roots.iter().copied().collect();
        ensure!(
            !roots.is_empty()
                && roots.len() == self.roots.len()
                && roots.iter().all(|index| *index < self.units.len()),
            "invalid resolved roots"
        );
        for (index, unit) in self.units.iter().enumerate() {
            ensure!(
                unit.package < self.packages.len() && unit_keys.insert((unit.package, unit.domain)),
                "invalid or duplicate resolved unit"
            );
            ensure!(
                unit.root == roots.contains(&index),
                "inconsistent resolved root flag"
            );
            ensure!(
                unit.edges.iter().all(|edge| edge.unit < self.units.len()),
                "invalid resolved dependency index"
            );
        }
        let mut links = BTreeMap::new();
        for unit in &self.units {
            let manifest = &self.packages[unit.package];
            if let Some(name) = &manifest.package.links {
                let key = (unit.domain, name);
                if let Some(previous) = links.insert(key, unit.package) {
                    ensure!(
                        previous == unit.package,
                        "multiple packages link native library {name}"
                    );
                }
            }
            for edge in &unit.edges {
                let dep = &self.packages[self.units[edge.unit].package];
                ensure!(
                    dep.targets.iter().any(|t| t.kind == TargetKind::Library),
                    "dependency {} has no library target",
                    edge.alias
                );
            }
        }
        Ok(())
    }

    fn canonicalize(&mut self) {
        let mut package_order: Vec<_> = (0..self.packages.len()).collect();
        package_order.sort_by(|&a, &b| {
            let a = (
                &self.packages[a].package.name,
                &self.packages[a].package.version,
                &self.sources[a],
                &self.packages[a].root,
            );
            let b = (
                &self.packages[b].package.name,
                &self.packages[b].package.version,
                &self.sources[b],
                &self.packages[b].root,
            );
            a.cmp(&b)
        });
        let mut packages: Vec<_> = std::mem::take(&mut self.packages)
            .into_iter()
            .map(Some)
            .collect();
        let mut sources: Vec<_> = std::mem::take(&mut self.sources)
            .into_iter()
            .map(Some)
            .collect();
        let mut package_map = vec![0; packages.len()];
        for (new, old) in package_order.into_iter().enumerate() {
            package_map[old] = new;
            if let Some(package) = packages[old].take() {
                self.packages.push(package);
            }
            if let Some(source) = sources[old].take() {
                self.sources.push(source);
            }
        }
        let mut order: Vec<_> = (0..self.units.len()).collect();
        order.sort_by_key(|&index| {
            (
                package_map[self.units[index].package],
                self.units[index].domain,
            )
        });
        let mut units: Vec<_> = std::mem::take(&mut self.units)
            .into_iter()
            .map(Some)
            .collect();
        let mut map = vec![0; units.len()];
        for (new, old) in order.into_iter().enumerate() {
            map[old] = new;
            if let Some(mut unit) = units[old].take() {
                unit.package = package_map[unit.package];
                self.units.push(unit);
            }
        }
        for unit in &mut self.units {
            for edge in &mut unit.edges {
                edge.unit = map[edge.unit];
            }
        }
        for root in &mut self.roots {
            *root = map[*root];
        }
    }

    /// Access the manifest for a graph-owned unit ID.
    ///
    /// # Panics
    /// An ID outside the resolved graph violates the caller's graph contract.
    #[must_use = "use the resolved manifest"]
    pub fn manifest(&self, unit: usize) -> &Manifest {
        &self.packages[self.units[unit].package]
    }

    /// Find the library target of a resolved unit.
    ///
    /// # Errors
    /// The dependency does not provide a library target.
    ///
    /// # Panics
    /// An ID outside the resolved graph violates the caller's graph contract.
    pub fn library(&self, unit: usize) -> Result<&crate::Target> {
        self.manifest(unit)
            .targets
            .iter()
            .find(|t| t.kind == TargetKind::Library)
            .context("package has no library")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Lockfile, Workspace};
    use std::fs;
    #[test]
    fn feature_selectors_are_consumed_by_selected_packages() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut manifests = Vec::new();
        for (name, features) in [
            ("alpha", "shared=[]\nalpha=[]"),
            ("beta", "shared=[]\nbeta=[]"),
        ] {
            let path = root.path().join(name);
            fs::create_dir_all(path.join("src"))?;
            fs::write(path.join("src/lib.rs"), "")?;
            fs::write(
                path.join("Cargo.toml"),
                format!(
                    "[package]\nname={name:?}\nversion=\"1.0.0\"\nedition=\"2024\"\n[features]\n{features}\n"
                ),
            )?;
            manifests.push(Arc::new(Manifest::load(&path, None)?));
        }
        let selected = selected_features(
            &manifests,
            &BTreeSet::from(["shared".into(), "beta/beta".into()]),
        )?;
        assert_eq!(
            selected,
            vec![
                BTreeSet::from(["shared".into()]),
                BTreeSet::from(["shared".into(), "beta".into()])
            ]
        );
        assert!(selected_features(&manifests, &BTreeSet::from(["typo".into()])).is_err());
        assert!(selected_features(&manifests, &BTreeSet::from(["alpha/beta".into()])).is_err());
        assert!(
            selected_features(&manifests, &BTreeSet::from(["missing/feature".into()])).is_err()
        );
        Ok(())
    }

    #[test]
    fn acquisition_replies_connect_only_their_own_edges() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let (trees, lock) = parallel_source_fixture(&root)?;
        fs::create_dir(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='root'\nversion='1.0.0'\n[dependencies]\na='1'\nb='1'\n[features]\nforward=['a/extra']\n",
        )?;
        let a = &trees["a"];
        let mut a_manifest = fs::read_to_string(a.join("Cargo.toml"))?;
        a_manifest.push_str("\n[features]\nextra=[]\n");
        fs::write(a.join("Cargo.toml"), a_manifest)?;
        let ws = Workspace::discover(&root.join("Cargo.toml"))?;
        let sources = Sources::new(&ws, lock, None, root.join("scratch"));
        let platform = Platform::parse("host".into(), "unix")?;
        let mut resolver = Resolver::new(
            &sources,
            ResolveOptions {
                selected: vec![root.clone()],
                features: BTreeSet::new(),
                default_features: true,
                all_features: false,
                dev_dependencies: false,
                host: platform.clone(),
                target: platform,
                source_jobs: NonZeroUsize::MIN,
            },
        );
        let package = resolver.package(ws.package(&root)?, None);
        let parent = resolver.unit(package, BuildDomain::Target, BTreeSet::new(), true);
        let (sender, receiver) = mpsc::channel();
        let drain = |resolver: &mut Resolver<'_, '_>| -> Result<()> {
            for _ in 0..16 {
                let Some(unit) = resolver.work.pop_first() else {
                    return Ok(());
                };
                resolver.expand(unit, &sender)?;
            }
            anyhow::bail!("dependency expansion failed to converge")
        };
        let receive = || {
            receiver
                .recv_timeout(std::time::Duration::from_secs(2))
                .context("missing acquisition request")
        };
        drain(&mut resolver)?;
        let mut requests = BTreeMap::new();
        for _ in 0..2 {
            let request = receive()?;
            let name = request.parent.dependencies[request.key.1].name.clone();
            assert!(requests.insert(name, request.key).is_none());
        }
        let a_key = requests.remove("a").context("missing a request")?;
        let b_key = requests.remove("b").context("missing b request")?;
        // Complete B while A remains pending. B's transitive dependency must
        // proceed independently, even when A receives a late feature request.
        resolver.acquired(Acquired {
            key: b_key,
            result: Ok((
                sources.immutable_manifest(&trees["b"])?,
                Some("registry".into()),
            )),
        })?;
        resolver.unit(
            package,
            BuildDomain::Target,
            BTreeSet::from(["forward".into()]),
            true,
        );
        drain(&mut resolver)?;
        let request = receive()?;
        assert_eq!(request.parent.package.name, "b");
        assert_eq!(request.parent.dependencies[request.key.1].name, "c");
        assert!(
            receiver.try_recv().is_err(),
            "in-flight acquisition was repeated"
        );
        resolver.acquired(Acquired {
            key: request.key,
            result: Ok((
                sources.immutable_manifest(&trees["c"])?,
                Some("registry".into()),
            )),
        })?;
        resolver.acquired(Acquired {
            key: a_key,
            result: Ok((sources.immutable_manifest(a)?, Some("registry".into()))),
        })?;
        drain(&mut resolver)?;
        assert!(
            receiver.try_recv().is_err(),
            "completed acquisition was repeated"
        );
        resolver.finish_edges();
        let graph = resolver.graph;
        assert_acquired_graph(&graph, parent)?;
        Ok(())
    }

    fn assert_acquired_graph(graph: &Graph, parent: usize) -> Result<()> {
        let edges = &graph.units[parent].edges;
        assert_eq!(edges.len(), 2);
        for edge in edges {
            assert_eq!(graph.manifest(edge.unit).package.name, edge.alias);
            assert_eq!(edge.kind, DependencyKind::Normal);
            let unit = &graph.units[edge.unit];
            match edge.alias.as_str() {
                "a" => {
                    assert_eq!(unit.features, BTreeSet::from([String::from("extra")]));
                    assert_eq!(unit.edges, Vec::<Edge>::new());
                }
                "b" => {
                    assert!(unit.features.is_empty());
                    assert_eq!(unit.edges.len(), 1);
                    assert_eq!(graph.manifest(unit.edges[0].unit).package.name, "c");
                }
                other => anyhow::bail!("unexpected dependency {other}"),
            }
        }
        assert_eq!(graph.units.len(), 4);
        Ok(())
    }

    #[test]
    fn repeated_aliases_preserve_first_declaration_and_detect_conflicts() -> Result<()> {
        let mut progress = UnitProgress::default();
        progress.connect(DependencyKind::Normal, "shared", 8, 2, "shared".into())?;
        progress.connect(DependencyKind::Normal, "other", 3, 5, "other".into())?;
        progress.connect(DependencyKind::Normal, "shared", 1, 2, "shared".into())?;
        assert!(
            progress
                .connect(DependencyKind::Normal, "shared", 4, 3, "shared".into())
                .is_err()
        );
        assert!(
            progress
                .connect(DependencyKind::Normal, "shared", 4, 2, "wrong_name".into())
                .is_err()
        );
        assert_eq!(
            progress
                .finish()
                .iter()
                .map(|edge| edge.alias.as_str())
                .collect::<Vec<_>>(),
            ["shared", "other"]
        );
        Ok(())
    }

    #[test]
    fn feature_union_reaches_fixed_point_with_optional_and_weak_edges() -> Result<()> {
        let root = tempfile::tempdir()?;
        let write = |name: &str, body: &str| -> Result<()> {
            let path = root.path().join(name);
            fs::create_dir_all(path.join("src"))?;
            fs::write(path.join("src/lib.rs"), "")?;
            fs::write(
                path.join("Cargo.toml"),
                format!("[package]\nname={name:?}\nversion=\"1.0.0\"\nedition=\"2024\"\n{body}"),
            )?;
            Ok(())
        };
        write(
            "a",
            "[dependencies]\nb={path=\"../b\",features=[\"enable\"]}\nc={path=\"../c\"}\n",
        )?;
        write(
            "b",
            "[dependencies]\nd={path=\"../d\",optional=true}\n[features]\nenable=[\"dep:d\",\"d?/extra\"]\nother=[\"d/other\"]\n",
        )?;
        write(
            "c",
            "[dependencies]\nb={path=\"../b\",features=[\"other\"]}\n",
        )?;
        write("d", "[features]\nextra=[]\nother=[]\n")?;
        fs::write(
            root.path().join("Cargo.toml"),
            "[workspace]\nmembers=[\"a\",\"b\",\"c\",\"d\"]\n",
        )?;
        let ws = Workspace::discover(&root.path().join("Cargo.toml"))?;
        let sources = Sources::new(&ws, Lockfile::default(), None, root.path().join("scratch"));
        let platform = Platform::parse("host".into(), "unix")?;
        let graph = Graph::resolve(
            &sources,
            ResolveOptions {
                selected: vec![root.path().join("a")],
                features: BTreeSet::new(),
                default_features: true,
                all_features: false,
                dev_dependencies: false,
                host: platform.clone(),
                target: platform,
                source_jobs: std::num::NonZeroUsize::MIN.saturating_add(3),
            },
        )?;
        graph.validate()?;
        assert_eq!(
            graph
                .packages
                .iter()
                .map(|manifest| manifest.package.name.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["a", "b", "c", "d"])
        );
        let unit = graph
            .units
            .iter()
            .find(|u| graph.packages[u.package].package.name == "d")
            .context("missing optional dependency")?;
        assert_eq!(
            unit.features,
            BTreeSet::from(["extra".into(), "other".into()])
        );
        Ok(())
    }
    fn parallel_source_fixture(
        root: &std::path::Path,
    ) -> Result<(BTreeMap<String, PathBuf>, Lockfile)> {
        let mut trees = BTreeMap::new();
        let mut packages = vec![crate::LockedPackage {
            name: "root".into(),
            version: "1.0.0".parse()?,
            source: None,
            checksum: None,
            dependencies: vec!["a".into(), "b".into()],
        }];
        for (name, body, deps) in [
            ("a", "", vec![]),
            ("b", "[dependencies]\nc=\"1\"\n", vec!["c".into()]),
            ("c", "", vec![]),
        ] {
            let package = root.join("package-trees").join(format!("{name}-1.0.0"));
            fs::create_dir_all(package.join("src"))?;
            fs::write(
                package.join("Cargo.toml"),
                format!("[package]\nname={name:?}\nversion=\"1.0.0\"\nedition=\"2024\"\n{body}"),
            )?;
            fs::write(package.join("src/lib.rs"), "")?;
            trees.insert(name.to_owned(), package);
            let checksum = "0".repeat(64);
            packages.push(crate::LockedPackage {
                name: name.into(),
                version: "1.0.0".parse()?,
                source: Some(crate::registry::CRATES_IO.into()),
                checksum: Some(checksum),
                dependencies: deps,
            });
        }
        Ok((
            trees,
            Lockfile {
                version: Some(4),
                packages,
            },
        ))
    }

    #[test]
    fn acquisitions_follow_ready_edges_without_a_level_barrier() -> Result<()> {
        use std::{sync::Condvar, time::Duration};
        let root = tempfile::tempdir()?;
        fs::create_dir(root.path().join("src"))?;
        fs::write(root.path().join("src/lib.rs"), "")?;
        fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname=\"root\"\nversion=\"1.0.0\"\n[dependencies]\na=\"1\"\nb=\"1\"\n",
        )?;
        let ws = Workspace::discover(&root.path().join("Cargo.toml"))?;
        let (trees, lock) = parallel_source_fixture(root.path())?;
        let signal = (Mutex::new(false), Condvar::new());
        let project =
            |request: &crate::RegistryRequest| -> Result<sccache_build::RegistryProjection> {
                let name = request
                    .archive()
                    .stem()
                    .strip_suffix("-1.0.0")
                    .context("wrong fixture archive root")?;
                if name == "a" {
                    let (ready, _) = signal
                        .1
                        .wait_timeout_while(
                            signal
                                .0
                                .lock()
                                .map_err(|_| anyhow::anyhow!("test signal poisoned"))?,
                            Duration::from_secs(5),
                            |ready| !*ready,
                        )
                        .map_err(|_| anyhow::anyhow!("test signal poisoned"))?;
                    ensure!(*ready, "acquisition of c was blocked behind unrelated a");
                } else if name == "c" {
                    *signal
                        .0
                        .lock()
                        .map_err(|_| anyhow::anyhow!("test signal poisoned"))? = true;
                    signal.1.notify_all();
                }
                crate::test_support::registry_projection(&trees[name], request)
            };
        let mut sources = Sources::new(&ws, lock, None, root.path().join("scratch"));
        sources.package_tree = Some(&project);
        let platform = Platform::parse("host".into(), "unix")?;
        let graph = Graph::resolve(
            &sources,
            ResolveOptions {
                selected: vec![root.path().to_owned()],
                features: BTreeSet::new(),
                default_features: true,
                all_features: false,
                dev_dependencies: false,
                host: platform.clone(),
                target: platform,
                source_jobs: NonZeroUsize::MIN.saturating_add(1),
            },
        )?;
        assert_eq!(
            graph
                .packages
                .iter()
                .map(|p| p.package.name.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "b", "c", "root"]
        );
        Ok(())
    }
}
