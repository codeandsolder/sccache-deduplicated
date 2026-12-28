use super::*;
use crate::test_support::{add_gitlink, commit_all, git_at as git};
use crate::{GitHandoff, LockedPackage, Lockfile, RegistryRequest, WorkspaceSnapshot};
use std::path::PathBuf;
use std::{collections::BTreeMap, fs};

fn package(root: &Path, name: &str, extra: &str) -> Result<()> {
    fs::create_dir_all(root.join("src"))?;
    fs::write(root.join("src/lib.rs"), "pub fn value() {}")?;
    fs::write(
        root.join("Cargo.toml"),
        format!("[package]\nname={name:?}\nversion='1.0.0'\nedition='2024'\n{extra}"),
    )?;
    Ok(())
}

#[test]
fn resolved_extern_names_are_part_of_the_handoff_fingerprint() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    package(
        &root,
        "fixture",
        "[dependencies]\nInflector='0.11'\n[lib]\nname='fixture_api'\n",
    )?;
    let original = Manifest::load(&root, None)?;
    let before = resolution_fingerprint(&original, &root)?;
    let mut renamed = original.clone();
    renamed.dependencies[0].renamed = true;
    assert_ne!(before, resolution_fingerprint(&renamed, &root)?);
    let mut renamed_library = original.clone();
    renamed_library
        .targets
        .iter_mut()
        .find(|target| target.kind == crate::TargetKind::Library)
        .context("missing library target")?
        .name = "different_api".into();
    assert_ne!(before, resolution_fingerprint(&renamed_library, &root)?);

    // Non-resolution metadata must not change this fingerprint.
    let mut debug_metadata = original.clone();
    debug_metadata.metadata = Some(toml::Value::String("unrelated debug note".into()));
    assert_eq!(before, resolution_fingerprint(&debug_metadata, &root)?);
    Ok(())
}

#[test]
fn resolved_extern_names_replan_previous_semantic_handoffs() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    package(&root, "fixture", "[lib]\nname='fixture_api'\n")?;
    let snapshot = WorkspaceSnapshot::discover(None, &root, None, BTreeMap::new())?;
    let lock = Lockfile {
        version: Some(4),
        packages: vec![LockedPackage {
            name: "fixture".into(),
            version: Version::new(1, 0, 0),
            source: None,
            checksum: None,
            dependencies: Vec::new(),
        }],
    };
    let platform = Platform::parse("host".into(), "unix")?;
    let options = ResolveOptions {
        selected: vec![root.clone()],
        features: BTreeSet::new(),
        default_features: true,
        all_features: false,
        dev_dependencies: false,
        host: platform.clone(),
        target: platform,
        source_jobs: NonZeroUsize::MIN,
    };
    let mut sources = Sources::new(&snapshot.workspace, lock, None, root.join("sources"));
    let graph = Graph::resolve(&sources, options.clone())?;
    let mut inputs = snapshot.inputs;
    inputs.merge(sources.local_inputs()?)?;
    let mut previous =
        ResolutionSnapshot::capture(&graph, &sources, &options, "compiler-v1", inputs)?;
    // With no dependencies, the old serialized tuple differs only in the
    // missing library name. Reconstruct the prior digest on otherwise
    // identical, normally materialized inputs.
    let [manifest] = graph.packages.as_slice() else {
        anyhow::bail!("expected one package");
    };
    let old_targets: Vec<_> = manifest
        .targets
        .iter()
        .map(|target| (target.kind, &target.crate_types))
        .collect();
    let canonical = Vec::<Option<PortablePath>>::new();
    previous.packages[0].resolution = codec().digest(
        b"sccache-resolution-semantics-v1\0",
        &(
            &manifest.dependencies,
            &canonical,
            &manifest.features,
            &manifest.package.links,
            old_targets,
        ),
    )?;
    assert_ne!(
        previous.packages[0].resolution,
        resolution_fingerprint(manifest, &root)?
    );
    let current = WorkspaceSnapshot::discover(None, &root, None, BTreeMap::new())?;
    assert!(
        previous
            .restore(&mut sources, &options, "compiler-v1", &current.inputs)?
            .is_none()
    );
    Ok(())
}

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    app: PathBuf,
    lock: Lockfile,
}

impl Fixture {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let app = root.join("app");
        let repo = root.join("remote");
        package(&root.join("local"), "local", "[features]\nextra=[]\n")?;
        package(&repo.join("nested"), "gitdep", "")?;
        fs::write(
            repo.join("Cargo.toml"),
            "[workspace]\nmembers=['nested']\nresolver='3'\n",
        )?;
        git(&repo, &["init", "--quiet", "--object-format=sha1"])?;
        git(&repo, &["add", "."])?;
        git(&repo, &["commit", "--quiet", "-m", "pinned"])?;
        let commit = git(&repo, &["rev-parse", "HEAD"])?;
        let url =
            url::Url::from_file_path(&repo).map_err(|()| anyhow::anyhow!("invalid fixture URL"))?;
        package(
            &app,
            "app",
            &format!(
                "[dependencies]\nlocal={{path='../local',features=['extra']}}\nreg='1'\ngitdep={{git={:?}}}\n",
                url.as_str()
            ),
        )?;
        let locked = |name: &str,
                      source: Option<String>,
                      checksum: Option<String>,
                      dependencies: Vec<String>| LockedPackage {
            name: name.into(),
            version: Version::new(1, 0, 0),
            source,
            checksum,
            dependencies,
        };
        let lock = Lockfile {
            version: Some(4),
            packages: vec![
                locked(
                    "app",
                    None,
                    None,
                    ["local", "reg", "gitdep"].map(str::to_owned).to_vec(),
                ),
                locked("local", None, None, vec![]),
                locked(
                    "reg",
                    Some("registry+https://github.com/rust-lang/crates.io-index".into()),
                    Some("ab".repeat(32)),
                    vec![],
                ),
                locked("gitdep", Some(format!("git+{url}#{commit}")), None, vec![]),
            ],
        };
        Ok(Self {
            _temp: temp,
            root,
            app,
            lock,
        })
    }

    fn add_submodule_package(&mut self) -> Result<()> {
        let leaf = self.root.join("leaf");
        package(&leaf, "gitleaf", "")?;
        git(&leaf, &["init", "--quiet", "--object-format=sha1"])?;
        let commit = commit_all(&leaf)?;
        let repo = self.root.join("remote");
        add_gitlink(&repo, "vendor", "nested/vendor/leaf", "../leaf", &commit)?;
        package(
            &repo.join("nested"),
            "gitdep",
            "[dependencies]\ngitleaf={path='vendor/leaf'}\n",
        )?;
        fs::write(
            repo.join("Cargo.toml"),
            "[workspace]\nmembers=['nested','nested/vendor/leaf']\nresolver='3'\n",
        )?;
        let commit = commit_all(&repo)?;
        let url =
            url::Url::from_file_path(&repo).map_err(|()| anyhow::anyhow!("invalid fixture URL"))?;
        let source = format!("git+{url}#{commit}");
        let package = self
            .lock
            .packages
            .iter_mut()
            .find(|p| p.name == "gitdep")
            .context("missing Git package")?;
        package.source = Some(source.clone());
        package.dependencies.push("gitleaf".into());
        self.lock.packages.push(LockedPackage {
            name: "gitleaf".into(),
            version: Version::new(1, 0, 0),
            source: Some(source),
            checksum: None,
            dependencies: Vec::new(),
        });
        Ok(())
    }

    fn workspace(&self) -> Result<WorkspaceSnapshot> {
        WorkspaceSnapshot::discover(None, &self.app, None, BTreeMap::new())
    }

    fn options(&self) -> Result<ResolveOptions> {
        let platform = Platform::parse("host".into(), "unix\ntarget_os=\"linux\"")?;
        Ok(ResolveOptions {
            selected: vec![self.app.clone()],
            features: BTreeSet::new(),
            default_features: true,
            all_features: false,
            dev_dependencies: false,
            host: platform.clone(),
            target: platform,
            source_jobs: NonZeroUsize::MIN.saturating_add(2),
        })
    }

    fn project(
        lease: &Path,
        request: &RegistryRequest,
    ) -> Result<sccache_build::RegistryProjection> {
        let archive = request.archive();
        ensure!(
            archive.stem() == "reg-1.0.0" && archive.identity().sha256 == [0xab; 32],
            "wrong archive identity"
        );
        let root = lease.join(archive.stem());
        package(&root, "reg", "")?;
        crate::test_support::registry_projection(&root, request)
    }

    fn capture(
        &self,
        lease: &Path,
        handoff: Option<&Path>,
    ) -> Result<(Vec<u8>, Vec<Unit>, Vec<usize>)> {
        let snapshot = self.workspace()?;
        let project = |request: &RegistryRequest| Self::project(lease, request);
        let download = |_: &str| anyhow::bail!("locked graph must not query an index");
        let mut sources = Sources::new(
            &snapshot.workspace,
            self.lock.clone(),
            None,
            lease.join("sources"),
        );
        sources.git_handoff = handoff.map(|path| GitHandoff::Capture(path.to_owned()));
        sources.package_tree = Some(&project);
        sources.download = Some(&download);
        let options = self.options()?;
        let graph = Graph::resolve(&sources, options.clone())?;
        let mut inputs = snapshot.inputs;
        inputs.merge(sources.local_inputs()?)?;
        assert!(inputs.validate()?);
        let handoff =
            ResolutionSnapshot::capture(&graph, &sources, &options, "compiler-v1", inputs)?;
        let mut bytes = Vec::new();
        handoff.write(&mut bytes)?;
        Ok((bytes, graph.units, graph.roots))
    }
}

fn shared_registry_graph(graph: &Graph, root: &Path) -> Result<()> {
    graph.validate()?;
    let packages = graph
        .packages
        .iter()
        .enumerate()
        .filter(|(_, manifest)| manifest.package.name == "reg")
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    ensure!(packages.len() == 2, "logical registry packages collapsed");
    let left = packages[0];
    let right = packages[1];
    assert_ne!(graph.sources[left], graph.sources[right]);
    assert_eq!(graph.packages[left].root, graph.packages[right].root);
    assert_eq!(
        graph.packages[left].package.version,
        graph.packages[right].package.version
    );
    let (
        sccache_build::CompilerSource::Registry(left_tree),
        sccache_build::CompilerSource::Registry(right_tree),
    ) = (&graph.source_roots[left], &graph.source_roots[right])
    else {
        anyhow::bail!("registry packages lost their verified projections");
    };
    assert!(Arc::ptr_eq(left_tree, right_tree));
    assert!(left_tree.root().starts_with(root));
    assert_eq!(left_tree.receipt().source.identity.sha256, [0xab; 32]);
    assert_eq!(left_tree.receipt().tree, left_tree.manifest().id()?);
    let root_unit = &graph.units[graph.roots[0]];
    assert_eq!(root_unit.edges.len(), 2);
    assert_ne!(root_unit.edges[0].unit, root_unit.edges[1].unit);
    Ok(())
}

fn shared_registry_lock() -> Result<(crate::Registries, Lockfile)> {
    let config = toml::from_str(
        "[registries.other]\nindex='sparse+https://other.invalid/index/'\nsccache-upstream='other'\nsccache-archive-path='objects/{sha256-checksum}/{crate}-{version}.crate'\n",
    )?;
    let registries = crate::Registries::from_settings(&config)?;
    let registry_sources = [
        crate::registry::CRATES_IO,
        registries.get(Some("other"))?.source.as_str(),
    ];
    let lock = Lockfile {
        version: Some(4),
        packages: std::iter::once(LockedPackage {
            name: "app".into(),
            version: Version::new(1, 0, 0),
            source: None,
            checksum: None,
            dependencies: registry_sources
                .iter()
                .map(|source| format!("reg 1.0.0 ({source})"))
                .collect(),
        })
        .chain(
            registry_sources
                .iter()
                .enumerate()
                .map(|(index, source)| LockedPackage {
                    name: "reg".into(),
                    version: Version::new(1, 0, 0),
                    source: Some((*source).into()),
                    checksum: Some(if index == 0 {
                        "ab".repeat(32)
                    } else {
                        "AB".repeat(32)
                    }),
                    dependencies: Vec::new(),
                }),
        )
        .collect(),
    };
    Ok((registries, lock))
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercise the same retained package through resolution, snapshot restoration and plan lowering"
)]
fn registry_aliases_share_archive_projection_without_collapsing_graph_or_snapshot() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let app = root.join("app");
    package(
        &app,
        "app",
        "[dependencies]\nleft={package='reg',version='1'}\nright={package='reg',version='1',registry='other'}\n",
    )?;
    let (registries, lock) = shared_registry_lock()?;
    let snapshot = WorkspaceSnapshot::discover(None, &app, None, BTreeMap::new())?;
    let platform = Platform::parse("host".into(), "unix")?;
    let options = ResolveOptions {
        selected: vec![app.clone()],
        features: BTreeSet::new(),
        default_features: true,
        all_features: false,
        dev_dependencies: false,
        host: platform.clone(),
        target: platform,
        source_jobs: NonZeroUsize::MIN.saturating_add(2),
    };
    let old = root.join("old");
    let count = AtomicUsize::new(0);
    let project = |request: &RegistryRequest| {
        count.fetch_add(1, Ordering::Relaxed);
        Fixture::project(&old, request)
    };
    let mut sources = Sources::new(&snapshot.workspace, lock.clone(), None, old.join("sources"));
    sources.set_registries(registries.clone());
    sources.package_tree = Some(&project);
    let graph = Graph::resolve(&sources, options.clone())?;
    shared_registry_graph(&graph, &old)?;
    let mut inputs = snapshot.inputs;
    inputs.merge(sources.local_inputs()?)?;
    let handoff = ResolutionSnapshot::capture(&graph, &sources, &options, "compiler-v1", inputs)?;
    let mut bytes = Vec::new();
    handoff.write(&mut bytes)?;
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "capture projected the same archive twice"
    );
    drop(sources);
    fs::remove_dir_all(&old)?;
    let current = WorkspaceSnapshot::discover(None, &app, None, BTreeMap::new())?;
    let new = root.join("new");
    let project = |request: &RegistryRequest| {
        count.fetch_add(1, Ordering::Relaxed);
        Fixture::project(&new, request)
    };
    let mut sources = Sources::new(&current.workspace, lock, None, new.join("sources"));
    sources.set_registries(registries);
    sources.package_tree = Some(&project);
    let (restored, _) = ResolutionSnapshot::read(bytes.as_slice())?
        .restore(&mut sources, &options, "compiler-v1", &current.inputs)?
        .context("shared registry snapshot invalidated")?;
    shared_registry_graph(&restored, &new)?;
    assert_eq!(graph.units, restored.units);
    assert_eq!(graph.sources, restored.sources);
    for (before, after) in graph.source_roots.iter().zip(&restored.source_roots) {
        if let Some(before) = before.registry() {
            let after = after.registry().context("missing restored package proof")?;
            assert_eq!(before.receipt(), after.receipt());
            assert_eq!(before.manifest(), after.manifest());
            assert_ne!(before.root(), after.root());
            assert_ne!(before.session(), after.session());
        }
    }
    // Lower the restored graph, not the original physical checkout. A
    // compiler action must carry the new lease and the same verified tree.
    let settings = crate::Settings::default();
    let toolchain = crate::CompilerIdentity::test_toolchain(&app)?.platforms(None, &settings)?;
    let plan_options = crate::PlanOptions::default();
    let (planner, mut ready) = crate::Planner::select(
        &restored,
        &current.workspace,
        &settings,
        &toolchain,
        &plan_options,
        new.join("intermediate"),
        new.join("target"),
    )?
    .lower()?;
    let index = ready
        .take_ready()
        .context("missing registry compiler action")?;
    let node = planner.prepare(index)?;
    node.validate()?;
    let sccache_build::PlanAction::Compile { inputs, command } = node.action else {
        anyhow::bail!("expected a compiler action");
    };
    let projection = inputs
        .source
        .registry()
        .context("compiler action discarded registry tree")?;
    assert!(projection.root().starts_with(&new));
    assert_eq!(command.cwd.as_path(), projection.root());
    assert!(
        restored
            .source_roots
            .iter()
            .filter_map(sccache_build::CompilerSource::registry)
            .any(|expected| std::ptr::eq(expected, projection))
    );
    assert_eq!(
        count.load(Ordering::Relaxed),
        2,
        "restore projected the same archive twice"
    );
    Ok(())
}

#[test]
fn restore_reprojects_registry_and_git_sources_after_original_lease_is_removed() -> Result<()> {
    let fixture = Fixture::new()?;
    let old = fixture.root.join("lease-old");
    let new = fixture.root.join("lease-new");
    let (bytes, units, roots) = fixture.capture(&old, None)?;
    fs::remove_dir_all(&old)?;
    let current = fixture.workspace()?;
    let project = |request: &RegistryRequest| Fixture::project(&new, request);
    let download = |_: &str| anyhow::bail!("snapshot must not query an index");
    let mut sources = Sources::new(
        &current.workspace,
        fixture.lock.clone(),
        None,
        new.join("sources"),
    );
    sources.package_tree = Some(&project);
    sources.download = Some(&download);
    let (graph, mut inputs) = ResolutionSnapshot::read(bytes.as_slice())?
        .restore(
            &mut sources,
            &fixture.options()?,
            "compiler-v1",
            &current.inputs,
        )?
        .context("valid snapshot invalidated")?;
    assert_eq!(graph.units, units);
    assert_eq!(graph.roots, roots);
    for (index, manifest) in graph.packages.iter().enumerate() {
        let loaded = if graph.sources[index].is_some() {
            sources.immutable_manifest(&manifest.root)?
        } else {
            sources.manifest(&manifest.root)?
        };
        assert_eq!(manifest.root, loaded.root);
        assert_eq!(manifest.package.name, loaded.package.name);
        assert_eq!(manifest.package.version, loaded.package.version);
        assert_eq!(manifest.features, loaded.features);
    }
    let by_name = graph
        .packages
        .iter()
        .map(|package| (package.package.name.as_str(), &package.root))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(by_name["reg"], &new.join("reg-1.0.0"));
    assert!(by_name["gitdep"].starts_with(new.join("sources/git")));
    assert!(by_name["gitdep"].ends_with("nested"));
    assert_eq!(by_name["local"], &fixture.root.join("local"));
    assert!(!old.exists());
    inputs.merge(sources.local_inputs()?)?;
    assert!(inputs.validate()?);
    Ok(())
}

#[test]
fn restore_reuses_captured_git_objects_without_remote_or_original_lease() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.add_submodule_package()?;
    let old = fixture.root.join("lease-old");
    let handoff = fixture.root.join("handoff");
    fs::create_dir(&handoff)?;
    let (bytes, units, roots) = fixture.capture(&old, Some(&handoff))?;
    let objects = handoff.join("git-objects");
    assert_eq!(fs::read_dir(&objects)?.count(), 2);
    fs::remove_dir_all(&old)?;
    fs::rename(
        fixture.root.join("remote"),
        fixture.root.join("unavailable-remote"),
    )?;
    fs::remove_dir_all(fixture.root.join("leaf"))?;
    let current = fixture.workspace()?;
    let new = fixture.root.join("lease-new");
    let project = |request: &RegistryRequest| Fixture::project(&new, request);
    let mut sources = Sources::new(
        &current.workspace,
        fixture.lock.clone(),
        None,
        new.join("sources"),
    );
    sources.git_handoff = Some(GitHandoff::Restore(handoff));
    sources.package_tree = Some(&project);
    // Neither an import cache nor online acquisition is available.
    let (graph, _) = ResolutionSnapshot::read(bytes.as_slice())?
        .restore(
            &mut sources,
            &fixture.options()?,
            "compiler-v1",
            &current.inputs,
        )?
        .context("valid snapshot invalidated")?;
    assert_eq!(graph.units, units);
    assert_eq!(graph.roots, roots);
    let index = graph
        .packages
        .iter()
        .position(|package| package.package.name == "gitdep")
        .context("missing Git package")?;
    assert!(
        graph.source_roots[index]
            .path()
            .starts_with(new.join("sources/git"))
    );
    assert_eq!(
        fs::read_to_string(graph.packages[index].root.join("src/lib.rs"))?,
        "pub fn value() {}"
    );
    let leaf = graph
        .packages
        .iter()
        .position(|p| p.package.name == "gitleaf")
        .context("missing submodule package")?;
    assert_eq!(graph.sources[leaf], graph.sources[index]);
    assert_eq!(graph.source_roots[leaf], graph.source_roots[index]);
    assert!(graph.packages[leaf].root.ends_with("nested/vendor/leaf"));
    assert!(graph.packages[leaf].root.join(".git").is_file());
    assert_eq!(
        fs::read_to_string(graph.packages[leaf].root.join("src/lib.rs"))?,
        "pub fn value() {}"
    );
    assert!(!new.join("sources/git-objects").exists());
    assert_eq!(fs::read_dir(&objects)?.count(), 2);
    assert!(!old.exists());
    Ok(())
}

#[test]
fn snapshot_rejects_changed_inputs_and_semantic_resolution_options_before_acquisition() -> Result<()>
{
    let fixture = Fixture::new()?;
    let old = fixture.root.join("lease-old");
    let (bytes, _, _) = fixture.capture(&old, None)?;
    let current = fixture.workspace()?;
    let mut sources = Sources::new(
        &current.workspace,
        fixture.lock.clone(),
        None,
        fixture.root.join("unavailable"),
    );
    // No registry provider or Git downloader is configured: any acquisition
    // before invalidation would be a test failure.
    let mut options = fixture.options()?;
    options.target = Platform::parse("host".into(), "windows")?;
    assert!(
        ResolutionSnapshot::read(bytes.as_slice())?
            .restore(&mut sources, &options, "compiler-v1", &current.inputs)?
            .is_none()
    );
    assert!(
        ResolutionSnapshot::read(bytes.as_slice())?
            .restore(
                &mut sources,
                &fixture.options()?,
                "compiler-v2",
                &current.inputs
            )?
            .is_none()
    );
    fs::write(
        fixture.root.join("local/Cargo.toml"),
        "[package]\nname='local'\nversion='1.0.0'\nedition='2024'\n[features]\nextra=[]\nnew=[]\n",
    )?;
    assert!(
        ResolutionSnapshot::read(bytes.as_slice())?
            .restore(
                &mut sources,
                &fixture.options()?,
                "compiler-v1",
                &current.inputs
            )?
            .is_none()
    );
    let mut corrupt = bytes;
    let last = corrupt.last_mut().context("missing snapshot payload")?;
    *last ^= 1;
    assert!(ResolutionSnapshot::read(corrupt.as_slice()).is_err());
    Ok(())
}

#[test]
fn changed_projected_manifest_semantics_invalidate_reuse() -> Result<()> {
    let fixture = Fixture::new()?;
    let (bytes, _, _) = fixture.capture(&fixture.root.join("lease-old"), None)?;
    let current = fixture.workspace()?;
    let new = fixture.root.join("lease-new");
    let project = |request: &RegistryRequest| {
        let root = Fixture::project(&new, request)?;
        package(root.root(), "reg", "[features]\ndefault=[]\n")?;
        crate::test_support::registry_projection(root.root(), request)
    };
    let download = |_: &str| anyhow::bail!("snapshot must not query an index");
    let mut sources = Sources::new(
        &current.workspace,
        fixture.lock.clone(),
        None,
        new.join("sources"),
    );
    sources.package_tree = Some(&project);
    sources.download = Some(&download);
    assert!(
        ResolutionSnapshot::read(bytes.as_slice())?
            .restore(
                &mut sources,
                &fixture.options()?,
                "compiler-v1",
                &current.inputs
            )?
            .is_none()
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn native_path_serialization_preserves_non_utf8_bytes() -> Result<()> {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt as _};
    let path = PathBuf::from(OsString::from_vec(b"/tmp/\xff/native".to_vec()));
    let encoded = codec().encode(&PortablePath::from(path.as_path()))?;
    let decoded: PortablePath = codec().decode(&encoded)?;
    assert_eq!(decoded.as_path(), path);
    Ok(())
}
