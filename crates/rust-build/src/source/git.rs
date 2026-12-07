//! Git source acquisition and exact revision resolution. A source pin
//! names a commit object, never an arbitrarily selected advertised ref.

use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use tempfile::TempDir;

use super::{Dependency, Lockfile, Sources};

#[derive(Clone, Copy)]
enum Reference<'a> {
    Default,
    Branch(&'a str),
    Tag(&'a str),
    Revision(&'a str),
}

impl<'a> Reference<'a> {
    fn from_dependency(dep: &'a Dependency) -> Result<Self> {
        Ok(
            match dep
                .git_reference
                .as_ref()
                .map(|(key, value)| (key.as_str(), value.as_str()))
            {
                None => Self::Default,
                Some(("branch", value)) => Self::Branch(value),
                Some(("tag", value)) => Self::Tag(value),
                Some(("rev", value)) => Self::Revision(value),
                Some((key, _)) => bail!("invalid Git reference type {key}"),
            },
        )
    }

    const fn pair(self) -> Option<(&'static str, &'a str)> {
        match self {
            Self::Default => None,
            Self::Branch(value) => Some(("branch", value)),
            Self::Tag(value) => Some(("tag", value)),
            Self::Revision(value) => Some(("rev", value)),
        }
    }

    fn exact_remote_ref(&self) -> Result<Option<String>> {
        let reference = match self {
            Self::Default | Self::Revision("HEAD") => "HEAD".into(),
            Self::Branch(branch) => format!("refs/heads/{branch}"),
            Self::Tag(tag) => format!("refs/tags/{tag}"),
            Self::Revision(rev) if object_id(rev) => return Ok(Some(rev.to_ascii_lowercase())),
            Self::Revision(rev) if rev.starts_with("refs/") && valid_ref(rev)? => {
                return Ok(Some((*rev).to_owned()));
            }
            Self::Revision(_) => return Ok(None),
        };
        ensure!(
            reference == "HEAD" || valid_ref(&reference)?,
            "invalid Git reference {reference:?}"
        );
        Ok(Some(reference))
    }

    // Imported Git databases can use Cargo's remote-tracking ref layout.
    fn local_refs(&self) -> Vec<String> {
        match self {
            Self::Default => vec!["HEAD".into(), "refs/remotes/origin/HEAD".into()],
            Self::Branch(branch) => vec![
                format!("refs/heads/{branch}"),
                format!("refs/remotes/origin/{branch}"),
            ],
            Self::Tag(tag) => vec![format!("refs/tags/{tag}")],
            Self::Revision(rev) if object_id(rev) => vec![rev.to_ascii_lowercase()],
            Self::Revision(rev) => vec![(*rev).to_owned()],
        }
    }

    fn is_object_id(&self) -> bool {
        matches!(self, Self::Revision(rev) if object_id(rev))
    }
}

/// A manifest's normalized transport URL and reference are distinct from
/// the URL-encoded Cargo source identity used in lockfiles.
pub(super) struct SourceRequest<'a> {
    repository: url::Url,
    reference: Reference<'a>,
}

impl<'a> SourceRequest<'a> {
    pub(super) fn from_dependency(dep: &'a Dependency) -> Result<Self> {
        let repository = url::Url::parse(dep.git.as_deref().context("missing Git URL")?)?;
        ensure!(
            repository.query().is_none() && repository.fragment().is_none(),
            "Git repository URL must not contain a query or fragment; specify branch, tag or rev separately"
        );
        let reference = Reference::from_dependency(dep)?;
        ensure!(
            reference.pair().is_none_or(|(_, value)| !value.is_empty()),
            "empty Git reference"
        );
        Ok(Self {
            repository,
            reference,
        })
    }

    /// Cargo metadata uses the display representation, not the lock codec.
    pub(super) fn metadata_source(&self) -> String {
        let mut source = format!("git+{}", self.repository);
        if let Some((key, value)) = self.reference.pair() {
            use std::fmt::Write as _;
            let _ = write!(source, "?{key}={value}");
        }
        source
    }

    pub(super) fn prefix(&self) -> String {
        let mut encoded = self.repository.clone();
        if let Some((key, value)) = self.reference.pair() {
            encoded.query_pairs_mut().append_pair(key, value);
        }
        format!("git+{encoded}")
    }
}

/// The exact object ID is never part of the repository's transport URL.
/// Validate the full lock identity at the boundary, rather than stripping
/// arbitrary delimiters and accepting malformed selectors.
pub(super) struct PinnedSource {
    pub(super) repository: url::Url,
    pub(super) commit: String,
    pub(super) prefix: String,
}

impl PinnedSource {
    pub(super) fn parse(source: &str) -> Result<Self> {
        let mut repository =
            url::Url::parse(source.strip_prefix("git+").context("not a Git source")?)?;
        let commit = repository
            .fragment()
            .filter(|value| object_id(value))
            .context("invalid or missing pinned Git commit")?
            .to_ascii_lowercase();
        repository.set_fragment(None);
        if repository.query().is_some() {
            let mut pairs = repository.query_pairs();
            let (key, value) = pairs.next().context("missing Git source selector")?;
            ensure!(
                matches!(key.as_ref(), "branch" | "tag" | "rev")
                    && !value.is_empty()
                    && pairs.next().is_none(),
                "invalid Git source selector"
            );
            let (key, value) = (key.into_owned(), value.into_owned());
            repository.set_query(None);
            let mut encoded = repository.clone();
            encoded.query_pairs_mut().append_pair(&key, &value);
            return Ok(Self {
                repository,
                commit,
                prefix: format!("git+{encoded}"),
            });
        }
        let prefix = format!("git+{repository}");
        Ok(Self {
            repository,
            commit,
            prefix,
        })
    }
}

/// Immutable Git object identity is independent of the branch/tag selector
/// that resolved it. Distinct Cargo source identities still own separate
/// checkouts; acquisition shares only the exact pinned object database.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ObjectKey {
    repository: url::Url,
    commit: String,
}

impl PinnedSource {
    pub(super) fn object_key(&self) -> ObjectKey {
        ObjectKey {
            repository: self.repository.clone(),
            commit: self.commit.clone(),
        }
    }
}

impl ObjectKey {
    pub(super) fn path(&self, root: &Path) -> PathBuf {
        let mut hash = blake3::Hasher::new();
        hash.update(b"sccache-git-objects-v1\0");
        hash.update(self.repository.as_str().as_bytes());
        hash.update(b"\0");
        hash.update(self.commit.as_bytes());
        root.join("git-objects")
            .join(hash.finalize().to_hex().as_str())
    }

    pub(super) fn commit(&self) -> &str {
        &self.commit
    }
}

/// Index unique pinned source strings by normalized selector. Multiple
/// packages from one checkout share a pin; different pins for one selector
/// are ambiguous during lock generation, not silently replaced by HEAD.
#[derive(Default)]
pub(super) struct PinIndex {
    sources: BTreeMap<String, PinnedSource>,
    selectors: BTreeMap<String, BTreeSet<String>>,
}

impl PinIndex {
    pub(super) fn from_lock(lock: &Lockfile) -> Result<Self> {
        let mut index = Self::default();
        for source in lock
            .packages
            .iter()
            .filter_map(|package| package.source.as_deref())
            .filter(|source| source.starts_with("git+"))
        {
            if index.sources.contains_key(source) {
                continue;
            }
            let pin = PinnedSource::parse(source)?;
            index
                .selectors
                .entry(pin.prefix.clone())
                .or_default()
                .insert(source.to_owned());
            index.sources.insert(source.to_owned(), pin);
        }
        Ok(index)
    }

    pub(super) fn unique(&self, prefix: &str) -> Result<Option<&str>> {
        let Some(sources) = self.selectors.get(prefix) else {
            return Ok(None);
        };
        ensure!(
            sources.len() == 1,
            "ambiguous existing Git source pins for {prefix}"
        );
        Ok(sources.first().map(String::as_str))
    }

    pub(super) fn matches(&self, prefix: &str, source: &str) -> bool {
        self.sources
            .get(source)
            .is_some_and(|pin| pin.prefix == prefix)
    }
}

fn object_id(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_ref(reference: &str) -> Result<bool> {
    Ok(Command::new("git")
        .args(["check-ref-format", reference])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success())
}

fn repository_command(repo: &Path) -> Command {
    let mut command = Command::new("git");
    command.arg("--git-dir").arg(repo);
    command
}

fn checked(output: &Output, operation: &str) -> Result<()> {
    ensure!(
        output.status.success(),
        "{operation}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn resolve_commit(repo: &Path, revision: &str) -> Result<Option<String>> {
    let output = repository_command(repo)
        .args([
            "-c",
            "core.warnAmbiguousRefs=true",
            "rev-parse",
            "--verify",
            "--end-of-options",
        ])
        .arg(format!("{revision}^{{commit}}"))
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    // Git rejects ambiguous abbreviated object IDs, but may warn and still
    // pick one of multiple equally named refs. Reject that ambiguity too.
    ensure!(
        output.stderr.is_empty(),
        "ambiguous Git revision {revision:?}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let commit = String::from_utf8(output.stdout)?.trim().to_owned();
    ensure!(object_id(&commit), "invalid Git commit object ID");
    Ok(Some(commit))
}

pub(super) fn contains_commit(repo: &Path, commit: &str) -> Result<bool> {
    if !repo.is_dir() {
        return Ok(false);
    }
    let output = repository_command(repo)
        .args(["cat-file", "-t", commit])
        .stderr(Stdio::null())
        .output()?;
    Ok(output.status.success() && output.stdout == b"commit\n")
}

fn new_repository(scratch: &Path) -> Result<TempDir> {
    let parent = scratch.join("git-objects");
    fs::create_dir_all(&parent)?;
    let staging = tempfile::Builder::new()
        .prefix("staging-")
        .tempdir_in(parent)?;
    checked(
        &Command::new("git")
            .arg("-C")
            .arg(staging.path())
            .args(["init", "--bare", "--quiet", "--object-format=sha1"])
            .output()?,
        "initialize Git object database",
    )?;
    Ok(staging)
}

fn fetch(repo: &Path, url: &str, references: &[&str], shallow: bool) -> Result<()> {
    let mut command = repository_command(repo);
    command.args(["fetch", "--no-tags"]);
    if shallow {
        command.arg("--depth=1");
    }
    checked(
        &command.arg("--").arg(url).args(references).output()?,
        "fetch Git objects",
    )
}

fn publish(staging: &TempDir, scratch: &Path, key: &ObjectKey) -> Result<PathBuf> {
    let commit = key.commit();
    ensure!(
        contains_commit(staging.path(), commit)?,
        "fetched Git commit is absent"
    );
    let target = key.path(scratch);
    if let Err(error) = fs::rename(staging.path(), &target) {
        // Another acquisition may have already published the same immutable
        // commit. Never replace or delete a database that a checkout uses.
        if !contains_commit(&target, commit)? {
            return Err(error).context("publish Git object database");
        }
    }
    Ok(target)
}

pub(super) fn fetch_locked(scratch: &Path, key: &ObjectKey) -> Result<PathBuf> {
    let staging = new_repository(scratch)?;
    fetch(
        staging.path(),
        key.repository.as_str(),
        &[key.commit()],
        true,
    )?;
    publish(&staging, scratch, key)
}

fn resolve_online(
    sources: &Sources<'_>,
    url: &str,
    prefix: &str,
    reference: &Reference<'_>,
) -> Result<String> {
    let staging = new_repository(sources.git_write_root())?;
    let repo = staging.path();
    let revision = if let Some(exact) = reference.exact_remote_ref()? {
        // Fetch the named ref/object, not a separately advertised hash.
        // This is shallow for ordinary branches, tags and complete IDs.
        fetch(repo, url, &[&exact], true)?;
        "FETCH_HEAD"
    } else {
        // An abbreviated object ID or revision expression is not an
        // ls-remote pattern. Fetch the reachable history and ask Git to
        // resolve the actual object, including Git's ambiguity checks.
        fetch(
            repo,
            url,
            &[
                "+HEAD:refs/sccache/remote-head",
                "+refs/heads/*:refs/heads/*",
                "+refs/heads/*:refs/remotes/origin/*",
                "+refs/tags/*:refs/tags/*",
            ],
            false,
        )?;
        checked(
            &repository_command(repo)
                .args(["symbolic-ref", "HEAD", "refs/sccache/remote-head"])
                .output()?,
            "record remote HEAD",
        )?;
        match reference {
            Reference::Revision(rev) => rev,
            _ => bail!("missing exact Git reference"),
        }
    };
    let commit = resolve_commit(repo, revision)?.with_context(|| {
        format!("Git revision {revision:?} did not resolve uniquely to a commit")
    })?;
    let source = format!("{prefix}#{commit}");
    let key = ObjectKey {
        repository: url::Url::parse(url)?,
        commit,
    };
    publish(&staging, sources.git_write_root(), &key)?;
    Ok(source)
}

fn resolve_imported(
    sources: &Sources<'_>,
    url: &str,
    reference: &Reference<'_>,
) -> Result<Option<String>> {
    // Validate explicit branch/tag spellings even for offline lookup.
    drop(reference.exact_remote_ref()?);
    let Some(import) = &sources.import_root else {
        return Ok(None);
    };
    let db = import.join("git/db");
    if !db.is_dir() {
        return Ok(None);
    }
    let mut commits = BTreeSet::new();
    let references = reference.local_refs();
    for entry in fs::read_dir(db)? {
        let repo = entry?.path();
        if !reference.is_object_id() {
            // An abbreviated hash or symbolic ref is meaningful only in
            // the selected repository. A complete object ID is sufficient
            // to verify content from any imported database.
            let origin = repository_command(&repo)
                .args(["config", "--get", "remote.origin.url"])
                .output()?;
            if !origin.status.success() || String::from_utf8_lossy(&origin.stdout).trim() != url {
                continue;
            }
        }
        for revision in &references {
            if let Some(commit) = resolve_commit(&repo, revision)? {
                commits.insert(commit);
            }
        }
    }
    ensure!(
        commits.len() <= 1,
        "ambiguous imported Git reference {references:?}"
    );
    Ok(commits.pop_first())
}

pub(super) fn resolve(
    sources: &Sources<'_>,
    request: &SourceRequest<'_>,
    prefix: &str,
) -> Result<String> {
    let url = request.repository.as_str();
    let reference = &request.reference;
    // A complete object ID is immutable. Reuse an already imported
    // object even when online acquisition is permitted. Mutable ref names
    // and abbreviated IDs must resolve against the current remote online.
    if (sources.download.is_none() || reference.is_object_id())
        && let Some(commit) = resolve_imported(sources, url, reference)?
    {
        return Ok(format!("{prefix}#{commit}"));
    }
    ensure!(
        sources.download.is_some(),
        "cannot uniquely resolve offline Git reference"
    );
    resolve_online(sources, url, prefix, reference)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DependencyKind, Lockfile, Workspace};

    fn git_at(root: &Path, args: &[&str]) -> Result<String> {
        let output = Command::new("git")
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "user.name=Audit",
                "-c",
                "user.email=audit@example.invalid",
            ])
            .args(args)
            .output()?;
        ensure!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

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
                    root_package.dependencies.iter().any(|edge| edge
                        .starts_with("audit-dep 1.0.0 (git+")
                        && !edge.contains('#'))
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
        assert!(std::sync::Arc::ptr_eq(&first[0], &second[0]));
        assert!(sources.git_manifests(&source, "absent")?.is_empty());
        assert!(std::sync::Arc::ptr_eq(
            &first[0],
            &sources.immutable_manifest(&checkout)?
        ));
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
}
