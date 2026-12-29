//! Registry resolution is independent of build execution. Search decisions are
//! reversible: later constraints can change earlier choices rather than silently
//! selecting incompatible duplicate versions in one semver compatibility class.
use crate::{
    Dependency, DependencyKind, IndexNotFound, LockedPackage, Lockfile, Manifest, Package,
    Registry, Sources,
    resolve::{all_features, default_feature, feature_request},
    source::{dependency_reference, identity, validate_dependency},
};
use anyhow::{Context, Result, bail, ensure};
use jiff::{SignedDuration, Timestamp};
use semver::{Version, VersionReq};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PackageId(usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ClassId(usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LinkId(usize);

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PackageIdentity {
    name: String,
    version: Version,
    source: Option<String>,
}

/// One invocation interns structural identities once. Search state, pending
/// needs and rollback records carry only compact domain-specific handles.
#[derive(Default)]
struct Identities {
    packages: BTreeMap<PackageIdentity, PackageId>,
    classes: BTreeMap<CompatibilityClass, ClassId>,
    links: BTreeMap<String, LinkId>,
}

impl Identities {
    fn package(&mut self, package: &LockedPackage) -> PackageId {
        let next = PackageId(self.packages.len());
        *self
            .packages
            .entry(PackageIdentity {
                name: package.name.clone(),
                version: package.version.clone(),
                source: package.source.clone(),
            })
            .or_insert(next)
    }

    fn class(&mut self, package: &LockedPackage) -> Option<ClassId> {
        let class = compatibility_class(package)?;
        let next = ClassId(self.classes.len());
        Some(*self.classes.entry(class).or_insert(next))
    }

    fn link(&mut self, name: &str) -> LinkId {
        let next = LinkId(self.links.len());
        *self.links.entry(name.to_owned()).or_insert(next)
    }
}

#[derive(Debug)]
struct Candidate {
    id: PackageId,
    class: Option<ClassId>,
    link: Option<LinkId>,
    manifest: Arc<Manifest>,
    lock: LockedPackage,
}

impl Candidate {
    fn new(manifest: Arc<Manifest>, lock: LockedPackage, identities: &mut Identities) -> Self {
        Self {
            id: identities.package(&lock),
            class: identities.class(&lock),
            link: manifest
                .package
                .links
                .as_deref()
                .map(|name| identities.link(name)),
            manifest,
            lock,
        }
    }
}

#[derive(Deserialize)]
struct IndexDependency {
    name: String,
    package: Option<String>,
    req: VersionReq,
    #[serde(default)]
    features: BTreeSet<String>,
    #[serde(default)]
    optional: bool,
    #[serde(default = "yes")]
    default_features: bool,
    target: Option<String>,
    kind: Option<String>,
    registry: Option<String>,
}

const fn yes() -> bool {
    true
}

#[derive(Deserialize)]
struct IndexRecord {
    name: String,
    vers: Version,
    cksum: String,
    #[serde(default)]
    deps: Vec<IndexDependency>,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    features2: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    yanked: bool,
    links: Option<String>,
    rust_version: Option<String>,
    pubtime: Option<String>,
    #[serde(default)]
    v: u32,
}

impl IndexRecord {
    fn candidate(self, source: &str, identities: &mut Identities) -> Result<Candidate> {
        let mut features = self.features;
        for (name, more) in self.features2 {
            features.entry(name).or_default().extend(more);
        }
        let dependencies = self
            .deps
            .into_iter()
            .map(|d| {
                let kind = match d.kind.as_deref() {
                    None | Some("normal") => DependencyKind::Normal,
                    Some("build") => DependencyKind::Build,
                    Some("dev") => DependencyKind::Dev,
                    Some(kind) => bail!("unknown registry dependency kind {kind}"),
                };
                Ok(Dependency {
                    alias: d.name.clone(),
                    renamed: d.package.is_some(),
                    name: d.package.unwrap_or(d.name),
                    requirement: d.req,
                    path: None,
                    git: None,
                    git_reference: None,
                    registry: d.registry.or_else(|| Some(source.to_owned())),
                    optional: d.optional,
                    default_features: d.default_features,
                    features: d.features,
                    kind,
                    platform: d
                        .target
                        .as_deref()
                        .map(crate::TargetSelector::parse)
                        .transpose()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let lock = LockedPackage {
            name: self.name.clone(),
            version: self.vers.clone(),
            source: Some(source.to_owned()),
            checksum: Some(self.cksum),
            dependencies: Vec::new(),
        };
        Ok(Candidate::new(
            Arc::new(Manifest {
                root: PathBuf::new(),
                package: Package {
                    name: self.name,
                    version: self.vers,
                    edition: String::new(),
                    default_run: None,
                    links: self.links,
                    metadata: BTreeMap::new(),
                    publication: crate::Publication::default(),
                },
                dependencies,
                features,
                targets: Vec::new(),
                lint_arguments: Vec::new(),
                cargo_lint_requirements: Vec::new(),
                metadata: None,
            }),
            lock,
            identities,
        ))
    }
}

fn records(bytes: &[u8]) -> Result<Vec<IndexRecord>> {
    // The local sparse cache contains NUL-delimited JSON entries, whereas
    // the network index contains newline-delimited JSON. Neither needs a
    // Cargo process or a Cargo library.
    let segments: Vec<_> = if bytes.first() == Some(&3) {
        bytes
            .split(|&b| b == 0)
            .filter(|s| s.first() == Some(&b'{'))
            .collect()
    } else {
        bytes
            .split(|&b| b == b'\n')
            .filter(|s| !s.is_empty())
            .collect()
    };
    segments
        .into_iter()
        .map(|s| Ok(serde_json::from_slice(s)?))
        .collect()
}

fn rust_version(value: &str) -> Option<Version> {
    Version::parse(value)
        .or_else(|_| Version::parse(&format!("{value}.0")))
        .ok()
}

struct Chosen {
    candidate: Arc<Candidate>,
    requested: BTreeSet<String>,
    root: bool,
    edges: BTreeMap<usize, PackageId>,
}

#[derive(Clone)]
struct Need {
    parent: PackageId,
    index: usize,
    features: BTreeSet<String>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CompatibilityClass {
    name: String,
    source: String,
    major: u64,
    minor: u64,
    patch: u64,
}

fn compatibility_class(package: &LockedPackage) -> Option<CompatibilityClass> {
    let source = package.source.clone()?;
    let v = &package.version;
    Some(CompatibilityClass {
        name: package.name.clone(),
        source,
        major: v.major,
        minor: if v.major == 0 { v.minor } else { 0 },
        patch: if v.major == 0 && v.minor == 0 {
            v.patch
        } else {
            0
        },
    })
}

enum Undo {
    RemoveChoice(PackageId),
    RestoreActivation {
        id: PackageId,
        added: BTreeSet<String>,
        was_root: bool,
    },
    RemoveClass(ClassId),
    RemoveLinks(LinkId),
    RemoveEdge(PackageId, usize),
    RestoreNeed(Need),
    RemoveNeeds(usize),
}

#[derive(Default)]
struct State {
    chosen: BTreeMap<PackageId, Chosen>,
    needs: VecDeque<Need>,
    classes: BTreeMap<ClassId, PackageId>,
    links: BTreeMap<LinkId, PackageId>,
    undo: Vec<Undo>,
}

impl State {
    const fn checkpoint(&self) -> usize {
        self.undo.len()
    }

    fn pop_need(&mut self) -> Option<Need> {
        let need = self.needs.pop_front()?;
        self.undo.push(Undo::RestoreNeed(need.clone()));
        Some(need)
    }

    fn rollback(&mut self, checkpoint: usize) -> Result<()> {
        ensure!(
            checkpoint <= self.undo.len(),
            "invalid resolution checkpoint"
        );
        while self.undo.len() > checkpoint {
            match self.undo.pop().context("missing resolution undo entry")? {
                Undo::RemoveChoice(id) => {
                    self.chosen.remove(&id);
                }
                Undo::RestoreActivation {
                    id,
                    added,
                    was_root,
                } => {
                    let choice = self.chosen.get_mut(&id).context("missing journal choice")?;
                    for feature in added {
                        choice.requested.remove(&feature);
                    }
                    choice.root = was_root;
                }
                Undo::RemoveClass(key) => {
                    self.classes.remove(&key);
                }
                Undo::RemoveLinks(name) => {
                    self.links.remove(&name);
                }
                Undo::RemoveEdge(id, index) => {
                    self.chosen
                        .get_mut(&id)
                        .context("missing journal parent choice")?
                        .edges
                        .remove(&index);
                }
                Undo::RestoreNeed(need) => self.needs.push_front(need),
                Undo::RemoveNeeds(count) => {
                    let len = self
                        .needs
                        .len()
                        .checked_sub(count)
                        .context("invalid resolution need journal")?;
                    self.needs.truncate(len);
                }
            }
        }
        Ok(())
    }

    fn activate(
        &mut self,
        candidate: &Arc<Candidate>,
        requested: BTreeSet<String>,
        root: bool,
    ) -> Result<PackageId> {
        let id = candidate.id;
        let previous = self.chosen.get(&id);
        if let Some(choice) = previous {
            ensure!(
                choice.candidate.manifest.root == candidate.manifest.root
                    && choice.candidate.lock.checksum == candidate.lock.checksum,
                "different source contents share lock identity {}",
                identity(&candidate.lock)
            );
        }
        let class = candidate.class;
        if let Some(class) = &class
            && let Some(previous) = self.classes.get(class)
        {
            ensure!(
                previous == &id,
                "semver-compatible versions {} and {} conflict",
                identity(&self.chosen[previous].candidate.lock),
                identity(&candidate.lock)
            );
        }
        if let Some(links) = candidate.link
            && let Some(previous) = self.links.get(&links)
        {
            ensure!(
                previous == &id,
                "native links conflict: {}",
                candidate
                    .manifest
                    .package
                    .links
                    .as_deref()
                    .unwrap_or_default()
            );
        }
        let mut added = requested;
        let was_root = previous.is_some_and(|choice| choice.root);
        let root = root || was_root;
        if let Some(choice) = previous {
            added.retain(|feature| !choice.requested.contains(feature));
            if added.is_empty() && root == was_root {
                return Ok(id);
            }
        }
        // Prepare the semantic delta before mutating the chosen graph. Only
        // newly enabled edges or changed forwarded features need processing.
        let needs = activation_needs(id, candidate, previous, &added, root)?;
        if let Some(choice) = self.chosen.get_mut(&id) {
            choice.requested.extend(added.iter().cloned());
            choice.root = root;
            self.undo.push(Undo::RestoreActivation {
                id,
                added,
                was_root,
            });
        } else {
            if let Some(class) = class {
                self.classes.insert(class, id);
                self.undo.push(Undo::RemoveClass(class));
            }
            if let Some(links) = candidate.link {
                self.links.insert(links, id);
                self.undo.push(Undo::RemoveLinks(links));
            }
            self.chosen.insert(
                id,
                Chosen {
                    candidate: Arc::clone(candidate),
                    requested: added,
                    root,
                    edges: BTreeMap::new(),
                },
            );
            self.undo.push(Undo::RemoveChoice(id));
        }
        if !needs.is_empty() {
            self.undo.push(Undo::RemoveNeeds(needs.len()));
            self.needs.extend(needs);
        }
        Ok(id)
    }

    fn choose(&mut self, need: &Need, candidate: &Arc<Candidate>) -> Result<()> {
        let id = candidate.id;
        let parent = &self.chosen[&need.parent];
        let dep = &parent.candidate.manifest.dependencies[need.index];
        if let Some(existing) = parent.edges.get(&need.index) {
            ensure!(existing == &id, "dependency edge already selected");
        }
        let mut requested = need.features.clone();
        default_feature(&candidate.manifest, dep.default_features, &mut requested);
        let id = self.activate(candidate, requested, false)?;
        let edges = &mut self
            .chosen
            .get_mut(&need.parent)
            .context("missing active parent")?
            .edges;
        if let std::collections::btree_map::Entry::Vacant(slot) = edges.entry(need.index) {
            slot.insert(id);
            self.undo.push(Undo::RemoveEdge(need.parent, need.index));
        }
        Ok(())
    }

    fn lock(self) -> Lockfile {
        let mut packages = self
            .chosen
            .values()
            .map(|chosen| {
                let mut lock = chosen.candidate.lock.clone();
                lock.dependencies = chosen
                    .edges
                    .values()
                    .map(|id| dependency_reference(&self.chosen[id].candidate.lock))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                lock
            })
            .collect::<Vec<_>>();
        packages.sort_by(|a, b| {
            (&a.name, &a.version, &a.source).cmp(&(&b.name, &b.version, &b.source))
        });
        Lockfile {
            version: Some(4),
            packages,
        }
    }
}

/// Return only dependency activations whose semantic requests have changed.
/// The previous state has already queued (or processed) every old request.
fn activation_needs(
    id: PackageId,
    candidate: &Candidate,
    previous: Option<&Chosen>,
    added: &BTreeSet<String>,
    root: bool,
) -> Result<Vec<Need>> {
    let manifest = previous.map_or(&candidate.manifest, |choice| &choice.candidate.manifest);
    let old = previous
        .map(|choice| feature_request(manifest, &choice.requested))
        .transpose()?;
    let combined = previous.map(|choice| choice.requested.union(added).cloned().collect());
    let features = feature_request(manifest, combined.as_ref().unwrap_or(added))?;
    let mut needs = Vec::new();
    for (index, dep) in manifest.dependencies.iter().enumerate() {
        if dep.kind == DependencyKind::Dev && !root {
            continue;
        }
        if dep.optional && !features.optional.contains(&dep.alias) {
            continue;
        }
        let forwards = features.forwards.get(&dep.alias);
        if let Some(old) = &old {
            let was_active = (dep.kind != DependencyKind::Dev
                || previous.is_some_and(|choice| choice.root))
                && (!dep.optional || old.optional.contains(&dep.alias));
            if was_active && old.forwards.get(&dep.alias) == forwards {
                continue;
            }
        }
        let mut requested = dep.features.clone();
        if let Some(forwards) = forwards {
            requested.extend(forwards.iter().cloned());
        }
        needs.push(Need {
            parent: id,
            index,
            features: requested,
        });
    }
    Ok(needs)
}

type GitCandidateKey = (String, Option<(String, String)>, String);

struct Search<'a, 'b> {
    sources: &'a mut Sources<'b>,
    cutoff: Timestamp,
    rustc: Version,
    identities: Identities,
    registry: BTreeMap<(String, String), Vec<Arc<Candidate>>>,
    paths: BTreeMap<(PathBuf, Option<String>), Arc<Candidate>>,
    git: BTreeMap<GitCandidateKey, Vec<Arc<Candidate>>>,
}

impl Search<'_, '_> {
    fn path(&mut self, root: &Path, source: Option<String>) -> Result<Arc<Candidate>> {
        let root = if source.is_none() {
            self.sources.observe_local_path(root)?
        } else {
            root.canonicalize()?
        };
        let key = (root.clone(), source.clone());
        if let Some(candidate) = self.paths.get(&key) {
            return Ok(Arc::clone(candidate));
        }
        let manifest = if source.is_none() {
            self.sources.manifest(&root)?
        } else {
            self.sources.immutable_manifest(&root)?
        };
        let lock = LockedPackage {
            name: manifest.package.name.clone(),
            version: manifest.package.version.clone(),
            source,
            checksum: None,
            dependencies: Vec::new(),
        };
        let candidate = Arc::new(Candidate::new(manifest, lock, &mut self.identities));
        self.paths.insert(key, Arc::clone(&candidate));
        Ok(candidate)
    }

    fn index_bytes(&self, registry: &Registry, name: &str) -> Result<Option<Vec<u8>>> {
        let bytes = if let Some(download) = self.sources.download {
            if let Some(url) = registry.sparse_url(name)? {
                match download(&url) {
                    Ok(bytes) => Some(bytes),
                    Err(error) if error.is::<IndexNotFound>() => None,
                    Err(error) => return Err(error),
                }
            } else {
                // A Git index is pinned once per resolution invocation; all
                // subsequent object reads refer to that exact snapshot.
                let repo = self
                    .sources
                    .scratch
                    .join("registry-index")
                    .join(blake3::hash(registry.source.as_bytes()).to_hex().as_str());
                if !repo.exists() {
                    fs::create_dir_all(repo.parent().context("missing registry index parent")?)?;
                    let status = std::process::Command::new("git")
                        .args(["clone", "--bare", "--depth=1", "--filter=blob:none", "--"])
                        .arg(
                            registry
                                .index
                                .strip_prefix("registry+")
                                .unwrap_or(&registry.index),
                        )
                        .arg(&repo)
                        .status()?;
                    ensure!(
                        status.success(),
                        "cannot acquire registry index {}",
                        registry.source
                    );
                }
                let relative = crate::registry::index_path(name)?;
                let object = format!("HEAD:{relative}");
                let output = std::process::Command::new("git")
                    .arg("--git-dir")
                    .arg(&repo)
                    .args(["show", &object])
                    .output()?;
                if output.status.success() {
                    Some(output.stdout)
                } else {
                    // Distinguish an absent entry from a failed object fetch.
                    let tree = std::process::Command::new("git")
                        .arg("--git-dir")
                        .arg(&repo)
                        .args(["ls-tree", "HEAD", "--", &relative])
                        .output()?;
                    ensure!(
                        tree.status.success() && tree.stdout.is_empty(),
                        "failed to read registry index object {object}"
                    );
                    None
                }
            }
        } else {
            registry.offline_entry(self.sources.import_root.as_deref(), name)?
        };
        Ok(bytes)
    }

    fn index(&mut self, registry: &Registry, name: &str) -> Result<Vec<Arc<Candidate>>> {
        let key = (registry.source.clone(), name.to_owned());
        if let Some(candidates) = self.registry.get(&key) {
            return Ok(candidates.clone());
        }
        let bytes = self.index_bytes(registry, name)?;
        let mut result = Vec::new();
        if let Some(bytes) = bytes {
            for record in records(&bytes)? {
                if !record.name.eq_ignore_ascii_case(name) || record.v > 2 {
                    continue;
                }
                let pinned = self.sources.locked_identity(
                    &record.name,
                    &record.vers,
                    Some(registry.source.as_str()),
                )?;
                if let Some(pinned) = pinned {
                    ensure!(
                        pinned.checksum.as_deref() == Some(record.cksum.as_str()),
                        "registry changed checksum for previously locked {} {}",
                        record.name,
                        record.vers
                    );
                } else if record.yanked
                    || record
                        .pubtime
                        .as_deref()
                        .and_then(|v| v.parse::<Timestamp>().ok())
                        .is_none_or(|time| time > self.cutoff)
                {
                    continue;
                }
                if record
                    .rust_version
                    .as_deref()
                    .and_then(rust_version)
                    .is_some_and(|v| v > self.rustc)
                {
                    continue;
                }
                result.push(Arc::new(
                    record.candidate(&registry.source, &mut self.identities)?,
                ));
            }
        }
        result.sort_by(|a, b| b.lock.version.cmp(&a.lock.version));
        self.registry.insert(key, result.clone());
        Ok(result)
    }

    fn git_candidates(&mut self, dep: &Dependency) -> Result<Vec<Arc<Candidate>>> {
        let url = dep.git.as_ref().context("missing Git URL")?;
        let key = (url.clone(), dep.git_reference.clone(), dep.name.clone());
        if let Some(candidates) = self.git.get(&key) {
            return Ok(candidates
                .iter()
                .filter(|c| dep.requirement.matches(&c.lock.version))
                .cloned()
                .collect());
        }
        let source = self.sources.git_source(dep)?;
        let manifests = self.sources.git_manifests(&source, &dep.name)?;
        let candidates = manifests
            .into_iter()
            .map(|manifest| {
                let lock = LockedPackage {
                    name: manifest.package.name.clone(),
                    version: manifest.package.version.clone(),
                    source: Some(source.clone()),
                    checksum: None,
                    dependencies: Vec::new(),
                };
                Arc::new(Candidate::new(manifest, lock, &mut self.identities))
            })
            .collect::<Vec<_>>();
        let matching = candidates
            .iter()
            .filter(|c| dep.requirement.matches(&c.lock.version))
            .cloned()
            .collect();
        self.git.insert(key, candidates);
        Ok(matching)
    }

    fn candidates(&mut self, state: &State, need: &Need) -> Result<Vec<Arc<Candidate>>> {
        let parent = &state.chosen[&need.parent];
        let dep = &parent.candidate.manifest.dependencies[need.index];
        if let Some(id) = parent.edges.get(&need.index) {
            return Ok(vec![Arc::clone(&state.chosen[id].candidate)]);
        }
        if let Some(path) = &dep.path {
            let candidate = self.path(
                path,
                parent
                    .candidate
                    .lock
                    .source
                    .clone()
                    .filter(|s| s.starts_with("git+")),
            )?;
            validate_dependency(&candidate.manifest, dep)?;
            return Ok(vec![candidate]);
        }
        let mut candidates = if dep.git.is_some() {
            self.git_candidates(dep)?
        } else {
            let registry = self
                .sources
                .registries()
                .get(dep.registry.as_deref())?
                .clone();
            self.index(&registry, &dep.name)?
        };
        for patch in self.sources.patches(dep)? {
            let patches = if let Some(path) = &patch.path {
                vec![self.path(path, None)?]
            } else if patch.git.is_some() {
                self.git_candidates(&patch)?
            } else {
                let registry = self
                    .sources
                    .registries()
                    .get(patch.registry.as_deref())?
                    .clone();
                self.index(&registry, &patch.name)?
            };
            for candidate in patches {
                if patch.requirement.matches(&candidate.lock.version)
                    && candidate.lock.name == dep.name
                {
                    candidates.retain(|other| other.lock.version != candidate.lock.version);
                    candidates.push(candidate);
                }
            }
        }
        candidates.retain(|c| dep.requirement.matches(&c.lock.version));
        // Prefer reusing an existing choice, then locked versions from the
        // previous lockfile, then the newest eligible version.
        candidates.sort_by_cached_key(|c| {
            let reused = state.chosen.contains_key(&c.id);
            let locked = self.sources.contains_locked_identity(&c.lock);
            (
                std::cmp::Reverse(reused),
                std::cmp::Reverse(locked),
                std::cmp::Reverse(c.lock.version.clone()),
            )
        });
        Ok(candidates)
    }

    fn solve(&mut self) -> Result<Lockfile> {
        let mut state = State::default();
        for member in &self.sources.workspace.members.clone() {
            let candidate = self.path(member, None)?;
            let mut requested = BTreeSet::new();
            all_features(&candidate.manifest, &mut requested);
            state.activate(&candidate, requested, true)?;
        }
        // A decision stores only a journal position and unexplored versions.
        // Failed branches undo their own mutations, not a clone of the graph.
        let mut alternatives = Vec::<(usize, Need, std::vec::IntoIter<Arc<Candidate>>)>::new();
        let mut failure = String::new();
        loop {
            if alternatives.is_empty() {
                state.undo.clear();
            }
            let Some(mut need) = state.pop_need() else {
                return Ok(state.lock());
            };
            let mut candidates = self.candidates(&state, &need)?.into_iter();
            loop {
                let checkpoint = state.checkpoint();
                let mut selected = false;
                for candidate in candidates.by_ref() {
                    match state.choose(&need, &candidate) {
                        Ok(()) => {
                            selected = true;
                            break;
                        }
                        Err(error) => {
                            failure = format!("{error:#}");
                            state.rollback(checkpoint)?;
                        }
                    }
                }
                if selected {
                    if !candidates.as_slice().is_empty() {
                        alternatives.push((checkpoint, need, candidates));
                    }
                    break;
                }
                let dep = &state.chosen[&need.parent].candidate.manifest.dependencies[need.index];
                let requirement = format!(
                    "{} requires {} {} with features {:?}",
                    identity(&state.chosen[&need.parent].candidate.lock),
                    dep.name,
                    dep.requirement,
                    need.features
                );
                let Some((checkpoint, previous, remaining)) = alternatives.pop() else {
                    bail!("no version solution: {requirement}; {failure}");
                };
                state.rollback(checkpoint)?;
                need = previous;
                candidates = remaining;
            }
        }
    }
}

impl Sources<'_> {
    /// Resolve compatible dependency versions for the specified compiler.
    ///
    /// # Errors
    /// Unresolvable constraints, missing sources or invalid compiler version.
    pub fn resolve_lock(&mut self, rustc: &Version) -> Result<Lockfile> {
        let mut version = rustc.clone();
        // Nightly is allowed to build packages requiring the corresponding
        // stable language version.
        version.pre = semver::Prerelease::EMPTY;
        Search {
            sources: self,
            cutoff: Timestamp::now() - SignedDuration::from_hours(72),
            rustc: version,
            identities: Identities::default(),
            registry: BTreeMap::new(),
            paths: BTreeMap::new(),
            git: BTreeMap::new(),
        }
        .solve()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Workspace;
    use serde_json::json;

    fn package(root: &Path, name: &str, body: &str) -> Result<()> {
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            format!("[package]\nname={name:?}\nversion=\"0.1.0\"\nedition=\"2024\"\n{body}"),
        )?;
        Ok(())
    }

    fn index(root: &Path, name: &str, entries: &[serde_json::Value]) -> Result<()> {
        let path = root
            .join("registry/index/index.crates.io-fixture/.cache")
            .join(crate::registry::index_path(name)?);
        fs::create_dir_all(path.parent().context("missing index parent")?)?;
        let mut bytes = vec![3, 2, 0, 0, 0];
        bytes.extend_from_slice(b"etag: fixture\0");
        for entry in entries {
            bytes.extend_from_slice(
                entry["vers"]
                    .as_str()
                    .context("version missing")?
                    .as_bytes(),
            );
            bytes.push(0);
            bytes.extend_from_slice(&serde_json::to_vec(entry)?);
            bytes.push(0);
        }
        fs::write(path, bytes)?;
        Ok(())
    }

    fn release(
        name: &str,
        version: &str,
        deps: serde_json::Value,
        features: serde_json::Value,
    ) -> serde_json::Value {
        let mut record = json!({"name": name, "vers": version, "cksum": "0".repeat(64), "pubtime": "2020-01-01T00:00:00Z"});
        record["deps"] = deps;
        record["features"] = features;
        record
    }

    fn fixture_candidate(
        identities: &mut Identities,
        name: &str,
        dependencies: serde_json::Value,
        features: serde_json::Value,
    ) -> Result<Arc<Candidate>> {
        let record: IndexRecord =
            serde_json::from_value(release(name, "1.0.0", dependencies, features))?;
        Ok(Arc::new(
            record.candidate(crate::registry::CRATES_IO, identities)?,
        ))
    }

    #[test]
    fn solver_rejects_version_and_native_link_conflicts_and_releases_them_on_rollback() -> Result<()>
    {
        let mut identities = Identities::default();
        let candidate = |identities: &mut Identities,
                         version: &str,
                         source: &str,
                         links: Option<&str>|
         -> Result<Arc<Candidate>> {
            let mut record = release("package", version, json!([]), json!({}));
            record["links"] = json!(links);
            let record: IndexRecord = serde_json::from_value(record)?;
            Ok(Arc::new(record.candidate(source, identities)?))
        };
        let a = candidate(&mut identities, "1.0.0", "registry+one", Some("native"))?;
        let equal = candidate(&mut identities, "1.0.0", "registry+one", Some("native"))?;
        let compatible = candidate(&mut identities, "1.1.0", "registry+one", None)?;
        let incompatible = candidate(&mut identities, "2.0.0", "registry+one", None)?;
        let other_registry = candidate(&mut identities, "1.0.0", "registry+two", Some("native"))?;
        let mut state = State::default();
        let checkpoint = state.checkpoint();
        state.activate(&a, BTreeSet::new(), true)?;
        state.activate(&equal, BTreeSet::new(), false)?;
        let conflict = state
            .activate(&compatible, BTreeSet::new(), false)
            .err()
            .context("compatible versions were accepted together")?;
        assert!(conflict.to_string().contains("semver-compatible versions"));
        let conflict = state
            .activate(&other_registry, BTreeSet::new(), false)
            .err()
            .context("duplicate native link was accepted")?;
        assert!(conflict.to_string().contains("native links conflict"));
        state.activate(&incompatible, BTreeSet::new(), false)?;
        state.rollback(checkpoint)?;
        // Both formerly conflicting choices must become legal again. The
        // same version from a different registry has a distinct identity.
        state.activate(&other_registry, BTreeSet::new(), false)?;
        state.activate(&compatible, BTreeSet::new(), false)?;
        state.activate(&compatible, BTreeSet::new(), false)?;
        let lock = state.lock();
        assert_eq!(lock.packages.len(), 2);
        assert!(lock.packages.contains(&other_registry.lock));
        assert!(lock.packages.contains(&compatible.lock));
        Ok(())
    }

    // Observe the actual dependency requests, not journal positions or
    // queue ordering. Selecting a requested dependency may reveal more work.
    fn satisfy_requests(
        state: &mut State,
        candidates: &[Arc<Candidate>],
    ) -> Result<BTreeMap<String, BTreeSet<String>>> {
        let mut observed = BTreeMap::new();
        while let Some(need) = state.pop_need() {
            let name = state.chosen[&need.parent].candidate.manifest.dependencies[need.index]
                .name
                .clone();
            assert!(
                observed
                    .insert(name.clone(), need.features.clone())
                    .is_none(),
                "duplicate request for {name}"
            );
            let candidate = candidates
                .iter()
                .find(|candidate| candidate.lock.name == name)
                .context("unexpected dependency")?;
            state.choose(&need, candidate)?;
        }
        Ok(observed)
    }

    #[test]
    fn feature_activation_and_root_promotion_can_be_rolled_back_and_retried() -> Result<()> {
        let mut identities = Identities::default();
        let parent = fixture_candidate(
            &mut identities,
            "parent",
            json!([
                {"name":"base", "req":"1"},
                {"name":"extra", "req":"1", "optional":true},
                {"name":"dev", "req":"1", "kind":"dev"},
                {"name":"unchanged", "req":"1"}
            ]),
            json!({"forward":["base/late"], "enable":["dep:extra"], "unrelated":[]}),
        )?;
        let base = fixture_candidate(
            &mut identities,
            "base",
            json!([{"name":"late-leaf", "req":"1", "optional":true}]),
            json!({"late":["dep:late-leaf"]}),
        )?;
        let mut candidates = vec![base];
        for name in ["extra", "dev", "unchanged", "late-leaf"] {
            candidates.push(fixture_candidate(
                &mut identities,
                name,
                json!([]),
                json!({}),
            )?);
        }
        let mut state = State::default();
        state.activate(&parent, BTreeSet::new(), false)?;
        let baseline = BTreeMap::from([
            (String::from("base"), BTreeSet::new()),
            (String::from("unchanged"), BTreeSet::new()),
        ]);
        assert_eq!(satisfy_requests(&mut state, &candidates)?, baseline);
        let before = state.checkpoint();
        let added = BTreeSet::from(["forward".into(), "enable".into(), "unrelated".into()]);
        let expanded = BTreeMap::from([
            (String::from("base"), BTreeSet::from([String::from("late")])),
            (String::from("extra"), BTreeSet::new()),
            (String::from("dev"), BTreeSet::new()),
            (String::from("late-leaf"), BTreeSet::new()),
        ]);
        for retry in [false, true] {
            state.activate(&parent, BTreeSet::new(), false)?;
            assert!(
                state
                    .activate(&parent, BTreeSet::from(["invalid".into()]), false)
                    .is_err()
            );
            assert!(satisfy_requests(&mut state, &candidates)?.is_empty());
            state.activate(&parent, added.clone(), true)?;
            assert_eq!(satisfy_requests(&mut state, &candidates)?, expanded);
            state.activate(&parent, added.clone(), true)?;
            assert!(satisfy_requests(&mut state, &candidates)?.is_empty());
            if !retry {
                state.rollback(before)?;
            }
        }
        let lock = state.lock();
        assert_eq!(lock.packages.len(), 6);
        let root = lock
            .packages
            .iter()
            .find(|p| p.name == "parent")
            .context("missing root")?;
        let base = lock
            .packages
            .iter()
            .find(|p| p.name == "base")
            .context("missing base")?;
        assert_eq!(
            root.dependencies,
            [
                "base 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)",
                "dev 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)",
                "extra 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)",
                "unchanged 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)"
            ]
        );
        assert_eq!(
            base.dependencies,
            ["late-leaf 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)"]
        );
        Ok(())
    }

    #[test]
    fn backtracks_and_preserves_feature_and_version_constraints() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("workspace");
        package(&root, "app", "[dependencies]\na = \"1\"\nb = \"1\"\n")?;
        let import = temp.path().join("import");
        index(
            &import,
            "a",
            &[
                release("a", "1.0.0", json!([]), json!({"needed": []})),
                release("a", "1.1.0", json!([]), json!({})),
            ],
        )?;
        index(
            &import,
            "b",
            &[release(
                "b",
                "1.0.0",
                json!([{"name":"a", "req":"=1.0.0", "features":["needed"], "default_features":true}]),
                json!({}),
            )],
        )?;
        let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
        let scratch = temp.path().join("scratch");
        fs::create_dir_all(&scratch)?;
        let mut sources = Sources::new(&workspace, Lockfile::default(), Some(import), scratch);
        let lock = sources.resolve_lock(&Version::parse("1.100.0-nightly")?)?;
        assert_eq!(lock.packages.len(), 3);
        assert!(
            lock.packages
                .iter()
                .any(|p| p.name == "a" && p.version == Version::new(1, 0, 0))
        );
        assert!(
            !lock
                .packages
                .iter()
                .any(|p| p.name == "a" && p.version == Version::new(1, 1, 0))
        );
        let file = root.join("Cargo.lock");
        lock.commit(&file, &Lockfile::default())?;
        let loaded = Lockfile::load(&file)?;
        assert_eq!(toml::to_string(&loaded)?, toml::to_string(&lock)?);
        Ok(())
    }

    #[test]
    fn selects_two_incompatible_major_versions_and_rejects_new_release() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("workspace");
        package(
            &root,
            "app",
            "[dependencies]\nold = { package = \"a\", version = \"1\" }\nnew = { package = \"a\", version = \"2\" }\n",
        )?;
        let import = temp.path().join("import");
        let mut future = release("a", "2.1.0", json!([]), json!({}));
        future["pubtime"] = json!("2100-01-01T00:00:00Z");
        index(
            &import,
            "a",
            &[
                release("a", "1.0.0", json!([]), json!({})),
                release("a", "2.0.0", json!([]), json!({})),
                future,
            ],
        )?;
        let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
        let scratch = temp.path().join("scratch");
        fs::create_dir_all(&scratch)?;
        let mut sources = Sources::new(&workspace, Lockfile::default(), Some(import), scratch);
        let lock = sources.resolve_lock(&Version::parse("1.100.0-nightly")?)?;
        assert_eq!(
            lock.packages
                .iter()
                .filter(|p| p.name == "a")
                .map(|p| p.version.clone())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([Version::new(1, 0, 0), Version::new(2, 0, 0)])
        );
        Ok(())
    }
    #[test]
    fn equal_versions_in_distinct_registries_have_distinct_lock_identities() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("workspace");
        package(
            &root,
            "app",
            "[dependencies]\npublic = { package = \"a\", version = \"1\" }\nprivate = { package = \"a\", version = \"1\", registry = \"private\" }\n",
        )?;
        let import = temp.path().join("import");
        let entry = release("a", "1.0.0", json!([]), json!({}));
        index(&import, "a", std::slice::from_ref(&entry))?;
        let alternate = temp.path().join("alternate");
        let file = alternate.join(crate::registry::index_path("a")?);
        fs::create_dir_all(file.parent().context("missing index parent")?)?;
        fs::write(file, serde_json::to_vec(&entry)?)?;
        let settings: toml::Table = toml::from_str(&format!(
            "[registries.private]\nindex=\"sparse+https://registry.example/index/\"\nsccache-index-cache={:?}\n",
            alternate.to_string_lossy()
        ))?;
        let workspace = Workspace::discover(&root.join("Cargo.toml"))?;
        let scratch = temp.path().join("scratch");
        fs::create_dir_all(&scratch)?;
        let mut sources = Sources::new(&workspace, Lockfile::default(), Some(import), scratch);
        sources.set_registries(crate::Registries::from_settings(&settings)?);
        let lock = sources.resolve_lock(&Version::parse("1.100.0-nightly")?)?;
        let identities = lock
            .packages
            .iter()
            .filter(|package| package.name == "a")
            .filter_map(|package| package.source.as_deref())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            identities,
            BTreeSet::from([
                crate::registry::CRATES_IO,
                "sparse+https://registry.example/index/"
            ])
        );
        let root_package = lock
            .packages
            .iter()
            .find(|p| p.name == "app")
            .context("missing app lock")?;
        assert_eq!(root_package.dependencies.len(), 2);
        Ok(())
    }
}
