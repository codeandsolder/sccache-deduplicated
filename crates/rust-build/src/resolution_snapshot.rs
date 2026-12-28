//! A native resolution handoff contains the selected topology and source
//! identities, never the temporary paths of a registry or Git source lease.
use crate::{
    Graph, Manifest, Platform, ResolveOptions, Sources, Unit, WorkspaceInputs,
    workspace_io::PortablePath,
};
use anyhow::{Context, Result, ensure};

use semver::Version;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    num::NonZeroUsize,
    path::{Component, Path},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

const MAGIC: &[u8; 8] = b"SRPLAN03";
const MAX_PAYLOAD: u64 = 128 * 1024 * 1024;

const fn codec() -> sccache_binary_codec::Codec {
    sccache_binary_codec::encoding().with_limit(MAX_PAYLOAD)
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PlatformIdentity {
    triple: String,
    cfg: BTreeSet<String>,
}

impl From<&Platform> for PlatformIdentity {
    fn from(platform: &Platform) -> Self {
        Self {
            triple: platform.triple.clone(),
            cfg: platform.cfg_identity(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ResolutionIdentity {
    workspace: PortablePath,
    selected: Vec<PortablePath>,
    features: BTreeSet<String>,
    default_features: bool,
    all_features: bool,
    dev_dependencies: bool,
    host: PlatformIdentity,
    target: PlatformIdentity,
    compiler_version: String,
    registries: [u8; 32],
    lock: [u8; 32],
}

impl ResolutionIdentity {
    fn new(
        sources: &Sources<'_>,
        options: &ResolveOptions,
        compiler_version: &str,
    ) -> Result<Self> {
        // Lockfile serde uses omitted optional fields; its self-describing
        // representation is the exact semantic version/dependency snapshot.
        let lock = blake3::hash(&serde_json::to_vec(sources.lock())?);
        let registries =
            codec().digest(b"sccache-resolution-registries-v1\0", sources.registries())?;
        Ok(Self {
            workspace: sources.workspace.root.as_path().into(),
            selected: options
                .selected
                .iter()
                .map(|path| path.as_path().into())
                .collect(),
            features: options.features.clone(),
            default_features: options.default_features,
            all_features: options.all_features,
            dev_dependencies: options.dev_dependencies,
            host: (&options.host).into(),
            target: (&options.target).into(),
            compiler_version: compiler_version.to_owned(),
            registries,
            lock: *lock.as_bytes(),
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
enum Origin {
    Local {
        path: PortablePath,
        workspace: PortablePath,
    },
    Registry {
        source: String,
        identity: sccache_build::PackageIdentity,
    },
    Git {
        source: String,
        relative: PortablePath,
    },
}

impl Origin {
    fn source(&self) -> Option<&str> {
        match self {
            Self::Local { .. } => None,
            Self::Registry { source, .. } | Self::Git { source, .. } => Some(source),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PackageLocator {
    name: String,
    version: Version,
    origin: Origin,
    resolution: [u8; 32],
}

struct MaterializedPackage {
    manifest: Arc<Manifest>,
    source: Option<String>,
    root: sccache_build::CompilerSource,
    unchanged: bool,
}

fn relative_path(path: &Path) -> Result<()> {
    ensure!(
        path.components()
            .all(|component| matches!(component, Component::Normal(_))),
        "invalid relative source path {}",
        path.display()
    );
    Ok(())
}

// Compare the actual parsed dependency semantics after reprojection. Source
// bytes are immutable, but inherited workspaces and symlink targets can be
// influenced by the surrounding filesystem. Relative paths in the source
// tree must not bind the topology to a particular lease directory.
fn resolution_fingerprint(manifest: &Manifest, root: &Path) -> Result<[u8; 32]> {
    let portable = |path: &Path| path.strip_prefix(root).unwrap_or(path).to_owned();
    let mut dependencies = manifest.dependencies.clone();
    let mut canonical = Vec::with_capacity(dependencies.len());
    for dependency in &mut dependencies {
        canonical.push(
            dependency
                .path
                .as_ref()
                .and_then(|path| path.canonicalize().ok())
                .map(|path| PortablePath::from(portable(&path))),
        );
        if let Some(path) = &mut dependency.path {
            *path = portable(path);
        }
    }
    let targets: Vec<_> = manifest
        .targets
        .iter()
        .map(|target| {
            (
                target.kind,
                (target.kind == crate::TargetKind::Library).then_some(&target.name),
                &target.crate_types,
            )
        })
        .collect();
    let semantics = (
        &dependencies,
        &canonical,
        &manifest.features,
        &manifest.package.links,
        targets,
    );
    Ok(codec().digest(b"sccache-resolution-semantics-v1\0", &semantics)?)
}

impl PackageLocator {
    fn capture(
        graph: &Graph,
        index: usize,
        sources: &Sources<'_>,
        inputs: &WorkspaceInputs,
    ) -> Result<Self> {
        let manifest = &graph.packages[index];
        let source_root = graph.source_roots[index].path();
        let source = graph.sources[index].as_deref();
        let locked = sources
            .locked_parent(manifest, source)?
            .context("resolved package absent from lockfile")?;
        let origin = match source {
            None => {
                ensure!(
                    inputs.observes_manifest(&manifest.root)
                        && inputs.observes_manifest(source_root),
                    "local package lacks resolution observations: {}",
                    manifest.root.display()
                );
                Origin::Local {
                    path: manifest.root.as_path().into(),
                    workspace: source_root.into(),
                }
            }
            Some(source) if source.starts_with("git+") => {
                let root = source_root.canonicalize()?;
                let relative = manifest
                    .root
                    .strip_prefix(&root)
                    .context("Git package escapes pinned checkout")?;
                relative_path(relative)?;
                Origin::Git {
                    source: source.to_owned(),
                    relative: relative.into(),
                }
            }
            Some(source) => {
                let identity = sources.registry_request(locked)?.archive().identity();
                ensure!(
                    sources.registry(locked)?.root() == manifest.root,
                    "registry package differs from its verified projection"
                );
                Origin::Registry {
                    source: source.to_owned(),
                    identity,
                }
            }
        };
        Ok(Self {
            name: manifest.package.name.clone(),
            version: manifest.package.version.clone(),
            origin,
            resolution: resolution_fingerprint(manifest, source_root)?,
        })
    }

    fn materialize(&self, sources: &Sources<'_>) -> Result<MaterializedPackage> {
        let source = self.origin.source();
        let locked = sources
            .locked_identity(&self.name, &self.version, source)?
            .context("snapshot package absent from lockfile")?;
        let (manifest, root) = match &self.origin {
            Origin::Local { path, workspace } => {
                let manifest = sources.manifest(path.as_path())?;
                ensure!(
                    manifest.root == path.as_path(),
                    "local package changed canonical path"
                );
                let root = sources.source_root(&manifest, None)?;
                ensure!(
                    root.path() == workspace.as_path(),
                    "local package changed workspace"
                );
                (manifest, root)
            }
            Origin::Registry { identity, .. } => {
                ensure!(
                    sources.registry_request(locked)?.archive().identity() == *identity,
                    "registry package checksum changed"
                );
                let projection = sources.registry(locked)?;
                let manifest = sources.immutable_manifest(projection.root())?;
                ensure!(
                    manifest.root == projection.root(),
                    "registry manifest escapes verified projection"
                );
                (
                    manifest,
                    sccache_build::CompilerSource::Registry(projection),
                )
            }
            Origin::Git { source, relative } => {
                relative_path(relative.as_path())?;
                let root = sources.git_checkout(source)?.canonicalize()?;
                let path = root.join(relative.as_path());
                ensure!(
                    path.canonicalize()? == path,
                    "Git package path changed within pinned checkout"
                );
                let manifest = sources.immutable_manifest(&path)?;
                ensure!(
                    manifest.root == path,
                    "Git manifest escapes pinned package path"
                );
                (manifest, sccache_build::CompilerSource::Filesystem(root))
            }
        };
        ensure!(
            manifest.package.name == self.name && manifest.package.version == self.version,
            "reprojected package identity changed"
        );
        let unchanged = self.resolution == resolution_fingerprint(&manifest, root.path())?;
        Ok(MaterializedPackage {
            manifest,
            source: source.map(str::to_owned),
            root,
            unchanged,
        })
    }
}

/// A native resolved topology independent of temporary source leases.
///
/// Bound to mutable observations, the lockfile, compiler cfg and registry
/// selection, so a fresh lease can restore manifests without traversing edges.
#[derive(Debug, Serialize, Deserialize)]
pub struct ResolutionSnapshot {
    identity: ResolutionIdentity,
    inputs: WorkspaceInputs,
    packages: Vec<PackageLocator>,
    units: Vec<Unit>,
    roots: Vec<usize>,
}

impl ResolutionSnapshot {
    /// Capture a completed native resolution. Inputs include the workspace
    /// and all mutable external path dependency observations.
    /// # Errors
    /// Incomplete observations or inconsistent locked/source identities.
    pub fn capture(
        graph: &Graph,
        sources: &Sources<'_>,
        options: &ResolveOptions,
        compiler_version: &str,
        inputs: WorkspaceInputs,
    ) -> Result<Self> {
        graph.validate()?;
        ensure!(
            sources.lock().version.is_some(),
            "resolution snapshot requires a committed lockfile"
        );
        let packages = (0..graph.packages.len())
            .map(|index| PackageLocator::capture(graph, index, sources, &inputs))
            .collect::<Result<_>>()?;
        Ok(Self {
            identity: ResolutionIdentity::new(sources, options, compiler_version)?,
            inputs,
            packages,
            units: graph.units.clone(),
            roots: graph.roots.clone(),
        })
    }

    /// Write one versioned and content-checked private handoff.
    /// # Errors
    /// Encoding or output failure.
    pub fn write(&self, mut writer: impl Write) -> Result<()> {
        let payload = codec().encode(self)?;
        writer.write_all(MAGIC)?;
        writer.write_all(blake3::hash(&payload).as_bytes())?;
        writer.write_all(&payload)?;
        Ok(())
    }

    /// Read and verify a bounded handoff before decoding its topology.
    /// # Errors
    /// Wrong schema, corrupt digest, excessive length or malformed encoding.
    pub fn read(mut reader: impl Read) -> Result<Self> {
        let mut magic = [0; 8];
        reader.read_exact(&mut magic)?;
        ensure!(&magic == MAGIC, "unknown native resolution snapshot schema");
        let mut digest = [0; 32];
        reader.read_exact(&mut digest)?;
        let payload =
            sccache_bounded_io::read(reader, MAX_PAYLOAD).context("read resolution snapshot")?;
        ensure!(
            blake3::hash(&payload).as_bytes() == &digest,
            "resolution snapshot digest mismatch"
        );
        Ok(sccache_binary_codec::decode(&payload, MAX_PAYLOAD)?)
    }

    /// Reuse a still-current snapshot, reprojecting sources into the new
    /// lease. An ordinary input/selector change returns None before source
    /// acquisition, permitting a fresh native resolution instead.
    /// # Errors
    /// Invalid topology or failed source acquisition/verification.
    pub fn restore(
        mut self,
        sources: &mut Sources<'_>,
        options: &ResolveOptions,
        compiler_version: &str,
        current_inputs: &WorkspaceInputs,
    ) -> Result<Option<(Graph, WorkspaceInputs)>> {
        if self.identity != ResolutionIdentity::new(sources, options, compiler_version)?
            || !self.inputs.validate()?
            || self.inputs.merge(current_inputs).is_err()
        {
            return Ok(None);
        }
        let materialized = materialize_packages(&self.packages, sources, options.source_jobs)?;
        self.inputs.merge(sources.local_inputs()?)?;
        ensure!(
            self.inputs.validate()?,
            "resolution inputs changed during source reprojection"
        );
        if materialized.iter().any(|package| !package.unchanged) {
            return Ok(None);
        }
        let mut graph = Graph {
            packages: Vec::with_capacity(materialized.len()),
            sources: Vec::with_capacity(materialized.len()),
            source_roots: Vec::with_capacity(materialized.len()),
            units: self.units,
            roots: self.roots,
        };
        for package in materialized {
            graph.packages.push(package.manifest);
            graph.sources.push(package.source);
            graph.source_roots.push(package.root);
        }
        graph.validate()?;
        ensure!(
            graph.roots.len() == options.selected.len()
                && graph
                    .roots
                    .iter()
                    .zip(&options.selected)
                    .all(
                        |(&unit, path)| graph.sources[graph.units[unit].package].is_none()
                            && graph.manifest(unit).root == *path
                    ),
            "snapshot root selection mismatch"
        );
        Ok(Some((graph, self.inputs)))
    }
}

fn materialize_packages(
    packages: &[PackageLocator],
    sources: &Sources<'_>,
    jobs: NonZeroUsize,
) -> Result<Vec<MaterializedPackage>> {
    let next = AtomicUsize::new(0);
    let cancelled = AtomicBool::new(false);
    let mut result = std::iter::repeat_with(|| None)
        .take(packages.len())
        .collect::<Vec<_>>();
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        let mut failure = None;
        for _ in 0..jobs.get().min(packages.len()) {
            let worker = std::thread::Builder::new().spawn_scoped(scope, || -> Result<Vec<_>> {
                let mut entries = Vec::new();
                while !cancelled.load(Ordering::Acquire) {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(package) = packages.get(index) else {
                        break;
                    };
                    match package.materialize(sources) {
                        Ok(package) => entries.push((index, package)),
                        Err(error) => {
                            cancelled.store(true, Ordering::Release);
                            return Err(error);
                        }
                    }
                }
                Ok(entries)
            });
            match worker {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    cancelled.store(true, Ordering::Release);
                    failure = Some(error.into());
                    break;
                }
            }
        }
        for worker in workers {
            match worker.join() {
                Ok(Ok(entries)) => {
                    for (index, package) in entries {
                        result[index] = Some(package);
                    }
                }
                Ok(Err(error)) => {
                    failure.get_or_insert(error);
                }
                Err(_) => {
                    failure.get_or_insert_with(|| {
                        anyhow::anyhow!("source reprojection worker panicked")
                    });
                }
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        result
            .into_iter()
            .map(|package| package.context("missing reprojected package"))
            .collect()
    })
}

#[cfg(test)]
mod tests;
