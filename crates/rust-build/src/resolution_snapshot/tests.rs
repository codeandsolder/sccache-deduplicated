use super::*;
use crate::test_support::{add_gitlink, commit_all, git_at as git};
use crate::{GitHandoff, LockedPackage, Lockfile, Registry, WorkspaceSnapshot};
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

    fn project(lease: &Path, locked: &LockedPackage, stem: &str) -> Result<PathBuf> {
        ensure!(
            locked.name == "reg"
                && locked.checksum.as_deref()
                    == Some("abababababababababababababababababababababababababababababababab"),
            "wrong archive identity"
        );
        let root = lease.join(stem);
        package(&root, &locked.name, "")?;
        Ok(root)
    }

    fn capture(
        &self,
        lease: &Path,
        handoff: Option<&Path>,
    ) -> Result<(Vec<u8>, Vec<Unit>, Vec<usize>)> {
        let snapshot = self.workspace()?;
        let project = |locked: &LockedPackage, _: &Registry, _: &str, stem: &str| {
            Self::project(lease, locked, stem)
        };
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

#[test]
fn restore_reprojects_registry_and_git_sources_after_original_lease_is_removed() -> Result<()> {
    let fixture = Fixture::new()?;
    let old = fixture.root.join("lease-old");
    let new = fixture.root.join("lease-new");
    let (bytes, units, roots) = fixture.capture(&old, None)?;
    fs::remove_dir_all(&old)?;
    let current = fixture.workspace()?;
    let project = |locked: &LockedPackage, _: &Registry, _: &str, stem: &str| {
        Fixture::project(&new, locked, stem)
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
        assert!(Arc::ptr_eq(manifest, &loaded));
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
    let project = |locked: &LockedPackage, _: &Registry, _: &str, stem: &str| {
        Fixture::project(&new, locked, stem)
    };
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
    assert!(graph.source_roots[index].starts_with(new.join("sources/git")));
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
    let project = |locked: &LockedPackage, _: &Registry, _: &str, stem: &str| {
        let root = Fixture::project(&new, locked, stem)?;
        package(&root, &locked.name, "[features]\ndefault=[]\n")?;
        Ok(root)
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
    let encoded = codec().serialize(&PortablePath::from(path.as_path()))?;
    let decoded: PortablePath = codec().deserialize(&encoded)?;
    assert_eq!(decoded.as_path(), path);
    Ok(())
}
