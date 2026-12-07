//! Git source acquisition and exact revision resolution. A source pin
//! names a commit object, never an arbitrarily selected advertised ref.

use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use tempfile::TempDir;

use super::{Dependency, Lockfile, Sources};

mod submodules;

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
    repository: OsString,
    commit: String,
}

impl PinnedSource {
    pub(super) fn object_key(&self) -> ObjectKey {
        ObjectKey {
            repository: self.repository.as_str().into(),
            commit: self.commit.clone(),
        }
    }
}

impl ObjectKey {
    pub(super) fn path(&self, root: &Path) -> PathBuf {
        let mut hash = blake3::Hasher::new();
        hash.update(b"sccache-git-objects-v1\0");
        hash.update(self.repository.as_encoded_bytes());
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

fn fetch(repo: &Path, url: impl AsRef<OsStr>, references: &[&str], shallow: bool) -> Result<()> {
    let mut command = repository_command(repo);
    command.args(["fetch", "--no-tags", "--no-recurse-submodules"]);
    if shallow {
        command.arg("--depth=1");
    }
    checked(
        &command
            .arg("--")
            .arg(url.as_ref())
            .args(references)
            .output()?,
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
    fetch(staging.path(), &key.repository, &[key.commit()], true)?;
    publish(&staging, scratch, key)
}

/// Copy an exact imported commit into the invocation-owned handoff. No
/// checkout path or dependency on the external import cache survives.
pub(super) fn retain_locked(scratch: &Path, key: &ObjectKey, imported: &Path) -> Result<PathBuf> {
    let staging = new_repository(scratch)?;
    fetch(staging.path(), imported, &[key.commit()], true)?;
    publish(&staging, scratch, key)
}

fn checkout_tree(root: &Path, repo: &Path, key: &ObjectKey) -> Result<()> {
    let git = || {
        let mut command = Command::new("git");
        command.arg("-C").arg(root);
        command
    };
    checked(
        &git()
            .args(["init", "--quiet", "--object-format=sha1"])
            .output()?,
        "initialize pinned checkout",
    )?;
    checked(
        &git()
            .args([
                "fetch",
                "--no-tags",
                "--depth=1",
                "--no-recurse-submodules",
                "--",
            ])
            .arg(repo)
            .arg(key.commit())
            .output()?,
        "import pinned Git objects",
    )?;
    checked(
        &git()
            .args(["remote", "add", "origin"])
            .arg(&key.repository)
            .output()?,
        "configure pinned source origin",
    )?;
    checked(
        &git()
            .args([
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.symlinks=true",
                "checkout",
                "--no-recurse-submodules",
                "--detach",
                "--force",
            ])
            .arg(key.commit())
            .output()?,
        "check out pinned Git commit",
    )
}

pub(super) fn checkout_pinned(
    sources: &Sources<'_>,
    root: &Path,
    pin: &PinnedSource,
) -> Result<()> {
    let key = pin.object_key();
    let repo = sources.git_object_database(&key)?;
    checkout_tree(root, &repo, &key)?;
    submodules::checkout(sources, root, &key)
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
        repository: url.into(),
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
mod tests;
