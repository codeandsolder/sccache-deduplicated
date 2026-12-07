use super::*;
use crate::{DependencyKind, Lockfile, Workspace};

use crate::test_support::{add_gitlink, commit_all, git_at};

fn package(root: &Path, name: &str) -> Result<()> {
    fs::create_dir_all(root.join("src"))?;
    fs::write(root.join("src/lib.rs"), "pub fn example() {}")?;
    fs::write(
        root.join("Cargo.toml"),
        format!("[package]\nname={name:?}\nversion=\"1.0.0\"\nedition=\"2024\"\n"),
    )?;
    Ok(())
}

struct RepositoryFixture {
    temp: TempDir,
    repo: PathBuf,
    url: String,
    first: String,
    second: String,
    workspace: Workspace,
}

impl RepositoryFixture {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let repo = root.join("remote");
        package(&repo, "audit-dep")?;
        git_at(
            &repo,
            &[
                "init",
                "--quiet",
                "--initial-branch=main",
                "--object-format=sha1",
            ],
        )?;
        git_at(&repo, &["add", "."])?;
        git_at(&repo, &["commit", "--quiet", "-m", "first"])?;
        let first = git_at(&repo, &["rev-parse", "HEAD"])?;
        git_at(&repo, &["tag", "-a", "shared", "-m", "first tag"])?;
        fs::write(repo.join("src/lib.rs"), "pub fn second() {}")?;
        git_at(&repo, &["commit", "--quiet", "-am", "second"])?;
        let second = git_at(&repo, &["rev-parse", "HEAD"])?;
        git_at(&repo, &["branch", "shared"])?;
        let url = url::Url::from_file_path(&repo)
            .map_err(|()| anyhow::anyhow!("invalid test repo URL"))?
            .to_string();
        let app = root.join("app");
        package(&app, "audit-app")?;
        let workspace = Workspace::discover(&app.join("Cargo.toml"))?;
        Ok(Self {
            temp,
            repo,
            url,
            first,
            second,
            workspace,
        })
    }

    fn dependency(&self, reference: Option<(&str, &str)>) -> Result<Dependency> {
        let mut value =
            toml::Table::from_iter([("git".into(), toml::Value::String(self.url.clone()))]);
        if let Some((kind, name)) = reference {
            value.insert(kind.into(), toml::Value::String(name.into()));
        }
        crate::manifest::dependency(
            "audit-dep",
            &toml::Value::Table(value),
            DependencyKind::Normal,
            None,
            &self.workspace.root,
            Some(&self.workspace),
        )
    }

    fn add_abbreviation_collision(&self) -> Result<()> {
        // Fixed SHA-1 commit payloads independently generated to collide
        // in the first four hex digits, both with the empty tree.
        assert_eq!(
            git_at(&self.repo, &["mktree"])?,
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        );
        for (message, expected, branch) in [
            (
                99,
                "cd3a7df4e5aff497619a412d9ffb28f016dddbcf",
                "refs/heads/collision-one",
            ),
            (
                306,
                "cd3a7f5226745870cab0fb9638284f2c56730a38",
                "refs/heads/collision-two",
            ),
        ] {
            let path = self.temp.path().join("commit-object");
            fs::write(
                &path,
                format!(
                    "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Audit <audit@example.invalid> 1700000000 +0000\ncommitter Audit <audit@example.invalid> 1700000000 +0000\n\ncollision {message}\n"
                ),
            )?;
            let id = git_at(
                &self.repo,
                &[
                    "hash-object",
                    "-t",
                    "commit",
                    "-w",
                    path.to_str().context("test path not UTF-8")?,
                ],
            )?;
            assert_eq!(id, expected);
            git_at(&self.repo, &["update-ref", branch, &id])?;
        }
        Ok(())
    }
}

fn assert_local_git_graph(graph: &crate::Graph, local: &Path, pin: &str) -> Result<()> {
    let unit = &graph.units[graph.roots[0]];
    assert_eq!(unit.edges.len(), 2);
    for edge in &unit.edges {
        let package = graph.units[edge.unit].package;
        match edge.alias.as_str() {
            "local" => {
                assert_eq!(graph.packages[package].root, local);
                assert!(graph.sources[package].is_none());
            }
            "remote" => {
                assert!(
                    graph.sources[package]
                        .as_deref()
                        .is_some_and(|source| source.ends_with(pin))
                );
            }
            _ => bail!("unexpected dependency alias {}", edge.alias),
        }
    }
    Ok(())
}

#[test]
fn cargo_lockfile_disambiguates_identical_path_and_git_package_versions() -> Result<()> {
    use crate::{Graph, Platform, ResolveOptions};
    let fixture = RepositoryFixture::new()?;
    let root = fixture.temp.path().canonicalize()?;
    let app = fixture.workspace.root.clone();
    let local = root.join("local");
    package(&local, "audit-dep")?;
    let manifest = app.join("Cargo.toml");
    fs::write(
        &manifest,
        format!(
            "[package]\nname='audit-app'\nversion='1.0.0'\nedition='2024'\n[dependencies]\nlocal={{package='audit-dep',path='../local'}}\nremote={{package='audit-dep',git={:?}}}\n",
            fixture.url
        ),
    )?;
    // Independent, pinned Cargo oracle. No compiler actions are invoked.
    let home = root.join("oracle-home");
    fs::create_dir(&home)?;
    let oracle = |args: &[&str]| -> Result<Vec<u8>> {
        let result = crate::test_support::cargo_oracle(&app, &home)?
            .args(args)
            .output()?;
        ensure!(
            result.status.success(),
            "Cargo lockfile oracle: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(result.stdout)
    };
    oracle(&["generate-lockfile"])?;
    let locked = Lockfile::load(&app.join("Cargo.lock"))?;
    let workspace = Workspace::discover(&manifest)?;
    let mut sources = Sources::new(&workspace, locked, None, root.join("scratch"));
    let online = |_: &str| -> Result<Vec<u8>> { bail!("no registry download in Git fixture") };
    sources.download = Some(&online);
    let platform = Platform::parse("host".into(), "unix")?;
    let options = ResolveOptions {
        selected: workspace.defaults.clone(),
        features: std::collections::BTreeSet::new(),
        default_features: true,
        all_features: false,
        dev_dependencies: false,
        host: platform.clone(),
        target: platform,
        source_jobs: std::num::NonZeroUsize::MIN.saturating_add(1),
    };
    for generated in [false, true] {
        if generated {
            let lock = sources.resolve_lock(&semver::Version::parse("1.100.0-nightly")?)?;
            let root_package = lock
                .packages
                .iter()
                .find(|p| p.name == "audit-app")
                .context("missing root package")?;
            assert!(
                root_package
                    .dependencies
                    .iter()
                    .any(|edge| edge.starts_with("audit-dep 1.0.0 (git+") && !edge.contains('#'))
            );
            lock.commit(&app.join("Cargo.lock"), sources.lock())?;
            let metadata: serde_json::Value = serde_json::from_slice(&oracle(&[
                "metadata",
                "--locked",
                "--offline",
                "--format-version",
                "1",
            ])?)?;
            let nodes = metadata["resolve"]["nodes"]
                .as_array()
                .context("missing Cargo resolve nodes")?;
            let root = nodes
                .iter()
                .find(|node| node["id"] == metadata["resolve"]["root"])
                .context("missing Cargo root node")?;
            assert_eq!(
                root["deps"]
                    .as_array()
                    .context("missing Cargo edges")?
                    .len(),
                2
            );
            sources.replace_lock(lock);
        }
        let graph = Graph::resolve(&sources, options.clone())?;
        assert_local_git_graph(&graph, &local, &fixture.second)?;
    }
    Ok(())
}

#[test]
fn encoded_git_references_match_cargo_and_checkout_transport_url() -> Result<()> {
    let fixture = RepositoryFixture::new()?;
    let app = &fixture.workspace.root;
    let home = fixture.temp.path().join("oracle-home");
    fs::create_dir(&home)?;
    let mut sources = Sources::new(
        &fixture.workspace,
        Lockfile::default(),
        None,
        fixture.temp.path().join("scratch"),
    );
    let online = |_: &str| -> Result<Vec<u8>> { bail!("no registry download in Git fixture") };
    sources.download = Some(&online);
    for (branch, encoded) in [
        ("feature/foo", "feature%2Ffoo"),
        ("feature&foo", "feature%26foo"),
        ("feature#foo", "feature%23foo"),
        ("feature+foo", "feature%2Bfoo"),
        ("feature%foo", "feature%25foo"),
    ] {
        git_at(&fixture.repo, &["branch", branch])?;
        let url = format!("{}/../remote", fixture.url);
        let mut dependency = fixture.dependency(Some(("branch", branch)))?;
        dependency.git = Some(url.clone());
        fs::write(
            app.join("Cargo.toml"),
            format!(
                "[package]\nname='audit-app'\nversion='1.0.0'\nedition='2024'\n[dependencies]\naudit-dep={{git={url:?},branch={branch:?}}}\n"
            ),
        )?;
        let lock_path = app.join("Cargo.lock");
        if lock_path.exists() {
            fs::remove_file(&lock_path)?;
        }
        let output = crate::test_support::cargo_oracle(app, &home)?
            .arg("generate-lockfile")
            .output()?;
        ensure!(
            output.status.success(),
            "Cargo Git oracle: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let lock = Lockfile::load(&lock_path)?;
        let expected = lock
            .packages
            .iter()
            .find(|p| p.name == "audit-dep")
            .and_then(|p| p.source.as_deref())
            .context("missing Cargo Git pin")?;
        assert_eq!(
            expected,
            format!("git+{}?branch={encoded}#{}", fixture.url, fixture.second)
        );
        let output = crate::test_support::cargo_oracle(app, &home)?
            .args(["metadata", "--no-deps", "--format-version", "1"])
            .output()?;
        ensure!(
            output.status.success(),
            "Cargo metadata oracle: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(
            metadata["packages"][0]["dependencies"][0]["source"],
            super::super::git_metadata_source(&dependency)?
        );
        sources.replace_lock(Lockfile::default());
        let actual = sources.git_source(&dependency)?;
        assert_eq!(actual, expected);
        let pin = PinnedSource::parse(expected)?;
        assert_eq!(pin.repository.as_str(), fixture.url);
        assert_eq!(pin.commit, fixture.second);
        let checkout = sources.git_checkout(expected)?;
        assert_eq!(git_at(&checkout, &["rev-parse", "HEAD"])?, fixture.second);
        assert_eq!(
            git_at(&checkout, &["config", "--get", "remote.origin.url"])?,
            fixture.url
        );
        sources.replace_lock(lock);
        assert_eq!(sources.git_source(&dependency)?, actual);
        assert!(sources.matches_git_source(&dependency, Some(&actual))?);
    }
    Ok(())
}

#[test]
fn pin_index_rejects_malformed_and_ambiguous_pins() -> Result<()> {
    let fixture = RepositoryFixture::new()?;
    let mut sources = Sources::new(
        &fixture.workspace,
        Lockfile::default(),
        None,
        fixture.temp.path().join("scratch"),
    );
    let dep = fixture.dependency(Some(("branch", "shared")))?;
    let prefix = super::super::git_source_prefix(&dep)?;
    let package = |name: &str, source: String| crate::LockedPackage {
        name: name.into(),
        version: semver::Version::new(1, 0, 0),
        source: Some(source),
        checksum: None,
        dependencies: Vec::new(),
    };
    let first = format!("{prefix}#{}", fixture.first);
    let second = format!("{prefix}#{}", fixture.second);
    sources.replace_lock(Lockfile {
        version: Some(4),
        packages: vec![package("one", first.clone()), package("two", first.clone())],
    });
    assert_eq!(sources.git_source(&dep)?, first);
    sources.replace_lock(Lockfile {
        version: Some(4),
        packages: vec![package("one", first.clone()), package("two", second)],
    });
    assert!(sources.git_source(&dep).is_err());
    sources.replace_lock(Lockfile {
        version: Some(4),
        packages: vec![package("one", format!("{prefix}#wrong"))],
    });
    assert!(
        sources
            .git_source(&dep)
            .err()
            .context("invalid pin accepted")?
            .is::<super::super::LockMismatch>()
    );
    sources.replace_lock(Lockfile {
        version: Some(4),
        packages: vec![package("one", first.clone())],
    });
    assert_eq!(sources.git_source(&dep)?, first);
    for invalid in [
        format!("git+{}?branch=one&tag=two#{}", fixture.url, fixture.first),
        format!("git+{}?unknown=one#{}", fixture.url, fixture.first),
        format!("git+{}?branch=#{}", fixture.url, fixture.first),
        format!("git+{}", fixture.url),
    ] {
        assert!(PinnedSource::parse(&invalid).is_err(), "{invalid}");
    }
    Ok(())
}

struct RecursiveFixture {
    base: RepositoryFixture,
    leaf: PathBuf,
    middle: PathBuf,
    leaf_first: String,
    leaf_second: String,
    middle_commit: String,
    source: String,
}

impl RecursiveFixture {
    fn new() -> Result<Self> {
        let base = RepositoryFixture::new()?;
        let leaf = base.temp.path().join("leaf");
        package(&leaf, "leaf")?;
        git_at(&leaf, &["init", "--quiet", "--object-format=sha1"])?;
        let leaf_first = commit_all(&leaf)?;
        fs::write(leaf.join("src/lib.rs"), "pub fn changed() {}")?;
        let leaf_second = commit_all(&leaf)?;
        let middle = base.temp.path().join("middle");
        package(&middle, "middle")?;
        git_at(&middle, &["init", "--quiet", "--object-format=sha1"])?;
        add_gitlink(
            &middle,
            "nested",
            "nested/leaf with space",
            "../leaf",
            &leaf_first,
        )?;
        let middle_commit = commit_all(&middle)?;
        add_gitlink(
            &base.repo,
            "mid",
            "deps/middle",
            "../middle",
            &middle_commit,
        )?;
        add_gitlink(
            &base.repo,
            "same",
            "deps/leaf first",
            "../leaf",
            &leaf_first,
        )?;
        add_gitlink(
            &base.repo,
            "other",
            "deps/leaf second",
            "../leaf",
            &leaf_second,
        )?;
        let commit = commit_all(&base.repo)?;
        let source = format!("git+{}#{commit}", base.url);
        Ok(Self {
            base,
            leaf,
            middle,
            leaf_first,
            leaf_second,
            middle_commit,
            source,
        })
    }

    fn assert_checkout(&self, checkout: &Path) -> Result<()> {
        let middle = checkout.join("deps/middle");
        let nested = middle.join("nested/leaf with space");
        let first = checkout.join("deps/leaf first");
        let second = checkout.join("deps/leaf second");
        for (path, commit) in [
            (&middle, &self.middle_commit),
            (&nested, &self.leaf_first),
            (&first, &self.leaf_first),
            (&second, &self.leaf_second),
        ] {
            assert_eq!(&git_at(path, &["rev-parse", "HEAD"])?, commit);
            assert!(path.join(".git").is_file());
        }
        assert_eq!(
            fs::read_to_string(nested.join("src/lib.rs"))?,
            "pub fn example() {}"
        );
        assert_eq!(
            fs::read_to_string(second.join("src/lib.rs"))?,
            "pub fn changed() {}"
        );
        let status = git_at(checkout, &["submodule", "status", "--recursive"])?;
        assert_eq!(status.lines().count(), 4);
        assert!(
            status
                .lines()
                .all(|line| !line.starts_with(['-', '+', 'U']))
        );
        assert_eq!(
            git_at(&nested, &["config", "--get", "remote.origin.url"])?,
            url::Url::from_file_path(&self.leaf)
                .map_err(|()| anyhow::anyhow!("invalid leaf URL"))?
                .as_str()
        );
        Ok(())
    }
}

#[test]
fn recursive_gitlinks_restore_exact_objects_offline_after_upstreams_disappear() -> Result<()> {
    use crate::GitHandoff;
    let fixture = RecursiveFixture::new()?;
    let root = fixture.base.temp.path();
    let handoff = root.join("handoff");
    let old = root.join("lease-old");
    let online = |_: &str| -> Result<Vec<u8>> { bail!("no registry download in Git fixture") };
    let mut sources = Sources::new(
        &fixture.base.workspace,
        Lockfile::default(),
        None,
        old.clone(),
    );
    sources.download = Some(&online);
    sources.git_handoff = Some(GitHandoff::Capture(handoff.clone()));
    fixture.assert_checkout(&sources.git_checkout(&fixture.source)?)?;
    assert_eq!(fs::read_dir(handoff.join("git-objects"))?.count(), 4);
    drop(sources);
    fs::remove_dir_all(old)?;
    for path in [&fixture.base.repo, &fixture.middle, &fixture.leaf] {
        fs::remove_dir_all(path)?;
    }
    let mut restored = Sources::new(
        &fixture.base.workspace,
        Lockfile::default(),
        None,
        root.join("lease-new"),
    );
    restored.git_handoff = Some(GitHandoff::Restore(handoff.clone()));
    fixture.assert_checkout(&restored.git_checkout(&fixture.source)?)?;
    assert_eq!(fs::read_dir(handoff.join("git-objects"))?.count(), 4);
    assert!(!root.join("lease-new/git-objects").exists());
    drop(restored);
    let missing = ObjectKey {
        repository: url::Url::from_file_path(&fixture.leaf)
            .map_err(|()| anyhow::anyhow!("invalid leaf URL"))?
            .as_str()
            .into(),
        commit: fixture.leaf_second.clone(),
    };
    fs::remove_dir_all(missing.path(&handoff))?;
    let mut incomplete = Sources::new(
        &fixture.base.workspace,
        Lockfile::default(),
        None,
        root.join("lease-incomplete"),
    );
    incomplete.git_handoff = Some(GitHandoff::Restore(handoff));
    let error = incomplete
        .git_checkout(&fixture.source)
        .err()
        .context("missing gitlink object accepted")?;
    assert!(format!("{error:#}").contains("not available offline"));
    Ok(())
}

#[test]
fn capture_retains_imported_objects_without_external_cache_dependency() -> Result<()> {
    use crate::GitHandoff;
    let fixture = RepositoryFixture::new()?;
    let root = fixture.temp.path();
    let import = root.join("import");
    let db = import.join("git/db");
    fs::create_dir_all(&db)?;
    git_at(&db, &["clone", "--bare", "--quiet", &fixture.url, "repo"])?;
    let source = format!("git+{}#{}", fixture.url, fixture.second);
    let handoff = root.join("handoff");
    let old = root.join("lease-old");
    let mut sources = Sources::new(
        &fixture.workspace,
        Lockfile::default(),
        Some(import.clone()),
        old.clone(),
    );
    sources.git_handoff = Some(GitHandoff::Capture(handoff.clone()));
    assert_eq!(
        git_at(&sources.git_checkout(&source)?, &["rev-parse", "HEAD"])?,
        fixture.second
    );
    drop(sources);
    fs::remove_dir_all(old)?;
    fs::remove_dir_all(import)?;
    fs::remove_dir_all(&fixture.repo)?;
    let mut sources = Sources::new(
        &fixture.workspace,
        Lockfile::default(),
        None,
        root.join("lease-new"),
    );
    sources.git_handoff = Some(GitHandoff::Restore(handoff));
    assert_eq!(
        git_at(&sources.git_checkout(&source)?, &["rev-parse", "HEAD"])?,
        fixture.second
    );
    Ok(())
}

#[test]
fn distinct_locked_selectors_share_one_exact_object_database() -> Result<()> {
    let fixture = RepositoryFixture::new()?;
    let scratch = fixture.temp.path().join("scratch");
    let mut sources = Sources::new(
        &fixture.workspace,
        Lockfile::default(),
        None,
        scratch.clone(),
    );
    let online = |_: &str| -> Result<Vec<u8>> { bail!("no registry download in Git fixture") };
    sources.download = Some(&online);
    let first = format!("git+{}?branch=main#{}", fixture.url, fixture.second);
    let second = format!("git+{}?branch=shared#{}", fixture.url, fixture.second);
    let other = format!("git+{}?tag=shared#{}", fixture.url, fixture.first);
    let first_pin = PinnedSource::parse(&first)?;
    let second_pin = PinnedSource::parse(&second)?;
    assert_eq!(first_pin.object_key(), second_pin.object_key());
    assert_ne!(
        first_pin.object_key(),
        PinnedSource::parse(&other)?.object_key()
    );
    let left = sources.git_checkout(&first)?;
    assert_eq!(fs::read_dir(scratch.join("git-objects"))?.count(), 1);
    fs::rename(&fixture.repo, fixture.temp.path().join("unavailable"))?;
    sources.download = None;
    let right = sources.git_checkout(&second)?;
    assert_ne!(left, right);
    assert_eq!(git_at(&left, &["rev-parse", "HEAD"])?, fixture.second);
    assert_eq!(git_at(&right, &["rev-parse", "HEAD"])?, fixture.second);
    assert_eq!(fs::read_dir(scratch.join("git-objects"))?.count(), 1);
    assert!(sources.git_checkout(&other).is_err());
    Ok(())
}

#[test]
fn resolves_git_objects_and_exact_refs_once() -> Result<()> {
    let fixture = RepositoryFixture::new()?;
    fixture.add_abbreviation_collision()?;
    let scratch = fixture.temp.path().join("scratch");
    let mut sources = Sources::new(
        &fixture.workspace,
        Lockfile::default(),
        None,
        scratch.clone(),
    );
    let online = |_: &str| -> Result<Vec<u8>> { bail!("no registry download in Git fixture") };
    sources.download = Some(&online);
    let short = &fixture.first[..10];
    let tag = git_at(&fixture.repo, &["rev-parse", "refs/tags/shared"])?;
    for (reference, expected) in [
        (None, &fixture.second),
        (Some(("branch", "shared")), &fixture.second),
        (Some(("tag", "shared")), &fixture.first),
        (Some(("rev", "refs/tags/shared")), &fixture.first),
        (Some(("rev", short)), &fixture.first),
        (Some(("rev", fixture.first.as_str())), &fixture.first),
        (Some(("rev", tag.as_str())), &fixture.first),
        (Some(("rev", "HEAD~1")), &fixture.first),
        (Some(("rev", "main~1")), &fixture.first),
    ] {
        let dep = fixture.dependency(reference)?;
        let source = sources.git_source(&dep)?;
        let prefix = super::super::git_source_prefix(&dep)?;
        assert_eq!(source, format!("{prefix}#{expected}"), "{reference:?}");
        assert!(contains_commit(
            &PinnedSource::parse(&source)?.object_key().path(&scratch),
            expected
        )?);
    }
    for reference in [
        ("rev", "shared"),
        ("rev", "cd3a"),
        ("rev", "missing"),
        ("branch", "shared:refs/heads/other"),
        ("tag", "*"),
    ] {
        assert!(
            sources
                .git_source(&fixture.dependency(Some(reference))?)
                .is_err(),
            "{reference:?}"
        );
    }
    // Once resolved, the same source remains pinned and its fetched
    // objects suffice for checkout, even with no remote available.
    let dep = fixture.dependency(Some(("rev", short)))?;
    let source = sources.git_source(&dep)?;
    fs::rename(&fixture.repo, fixture.temp.path().join("unavailable"))?;
    assert_eq!(sources.git_source(&dep)?, source);
    let checkout = sources.git_checkout(&source)?;
    assert_eq!(git_at(&checkout, &["rev-parse", "HEAD"])?, fixture.first);
    let first = sources.git_manifests(&source, "audit-dep")?;
    let second = sources.git_manifests(&source, "audit-dep")?;
    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 1);
    assert_eq!(first[0].package.name, "audit-dep");
    assert_eq!(first[0].root, checkout);
    assert_eq!(first[0].root, second[0].root);
    assert_eq!(first[0].package.version, second[0].package.version);
    assert!(sources.git_manifests(&source, "absent")?.is_empty());
    let loaded = sources.immutable_manifest(&checkout)?;
    assert_eq!(loaded.root, checkout);
    assert_eq!(loaded.package.name, "audit-dep");
    assert_eq!(loaded.package.version, first[0].package.version);
    assert_eq!(
        fs::read_to_string(checkout.join("src/lib.rs"))?,
        "pub fn example() {}"
    );
    Ok(())
}

#[test]
fn offline_revisions_require_repository_identity_or_full_object_id() -> Result<()> {
    let fixture = RepositoryFixture::new()?;
    let import = fixture.temp.path().join("import");
    let db = import.join("git/db");
    fs::create_dir_all(&db)?;
    let repo = db.join("remote");
    git_at(
        &db,
        &[
            "clone",
            "--bare",
            "--quiet",
            &fixture.url,
            repo.to_str().context("test path not UTF-8")?,
        ],
    )?;
    let sources = Sources::new(
        &fixture.workspace,
        Lockfile::default(),
        Some(import),
        fixture.temp.path().join("scratch"),
    );
    let short = &fixture.first[..10];
    let dep = fixture.dependency(Some(("rev", short)))?;
    assert_eq!(
        sources.git_source(&dep)?,
        format!("git+{}?rev={short}#{}", fixture.url, fixture.first)
    );
    let full = fixture.dependency(Some(("rev", fixture.first.as_str())))?;
    // Imported caches need not record their origin for a complete ID.
    git_at(&repo, &["config", "--unset", "remote.origin.url"])?;
    let unbound = Sources::new(
        &fixture.workspace,
        Lockfile::default(),
        sources.import_root,
        fixture.temp.path().join("scratch-unbound"),
    );
    assert!(unbound.git_source(&dep).is_err());
    assert_eq!(
        unbound.git_source(&full)?,
        format!(
            "git+{}?rev={}#{}",
            fixture.url, fixture.first, fixture.first
        )
    );
    let mut online_cached = Sources::new(
        &fixture.workspace,
        Lockfile::default(),
        unbound.import_root.clone(),
        fixture.temp.path().join("scratch-online-cached"),
    );
    let online = |_: &str| -> Result<Vec<u8>> { bail!("no registry download in Git fixture") };
    online_cached.download = Some(&online);
    fs::rename(&fixture.repo, fixture.temp.path().join("unavailable"))?;
    assert_eq!(online_cached.git_source(&full)?, unbound.git_source(&full)?);
    Ok(())
}
