//! Restore recursive pinned gitlinks through the same invocation-scoped
//! object provider as the top-level checkout. Git itself resolves relative
//! repository URLs, so the fetch location and the recorded origin agree.
use super::{ObjectKey, Sources, checked, checkout_tree, object_id};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs,
    path::{Component, Path, PathBuf},
    process::{Command, Output},
};

fn git(root: &Path) -> Command {
    let mut command = Command::new("git");
    command.arg("-C").arg(root);
    command
}

fn native_string(bytes: &[u8]) -> Result<OsString> {
    ensure!(!bytes.contains(&0), "embedded NUL in Git output");
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        Ok(OsString::from_vec(bytes.to_vec()))
    }
    #[cfg(not(unix))]
    {
        Ok(OsString::from(std::str::from_utf8(bytes)?))
    }
}

fn records(output: &Output) -> impl Iterator<Item = &[u8]> {
    output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
}

fn split_record(record: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let index = record.iter().position(|byte| *byte == delimiter)?;
    Some((&record[..index], &record[index + 1..]))
}

fn gitlinks(root: &Path, commit: &str) -> Result<BTreeMap<PathBuf, String>> {
    let output = git(root).args(["ls-tree", "-r", "-z", commit]).output()?;
    checked(&output, "inspect pinned Git tree")?;
    let mut links = BTreeMap::new();
    for record in records(&output).filter(|record| record.starts_with(b"160000 commit ")) {
        let (header, path) = split_record(record, b'\t').context("malformed gitlink record")?;
        let commit = std::str::from_utf8(&header[b"160000 commit ".len()..])?;
        ensure!(object_id(commit), "invalid gitlink commit");
        let path = PathBuf::from(native_string(path)?);
        ensure!(
            !path.as_os_str().is_empty()
                && path.components().all(|c| matches!(c, Component::Normal(_))),
            "invalid gitlink path: {}",
            path.display()
        );
        ensure!(
            links.insert(path, commit.to_ascii_lowercase()).is_none(),
            "duplicate gitlink path"
        );
    }
    Ok(links)
}

fn module_names(root: &Path) -> Result<BTreeMap<PathBuf, OsString>> {
    let output = git(root)
        .args([
            "config",
            "--file",
            ".gitmodules",
            "--null",
            "--get-regexp",
            r"^submodule\..*\.path$",
        ])
        .output()?;
    checked(&output, "read pinned .gitmodules paths")?;
    let mut names = BTreeMap::new();
    for record in records(&output) {
        let (key, path) =
            split_record(record, b'\n').context("invalid submodule configuration record")?;
        let name = key
            .strip_suffix(b".path")
            .context("invalid submodule path key")?;
        let mut key = native_string(name)?;
        key.push(".url");
        ensure!(
            names
                .insert(PathBuf::from(native_string(path)?), key)
                .is_none(),
            "duplicate submodule path"
        );
    }
    Ok(names)
}

fn repository(root: &Path, path: &Path, url_key: &OsStr) -> Result<OsString> {
    // No clone, fetch, or checkout: Git resolves ../ and ./ against origin
    // and records the effective transport URL in the parent config.
    checked(
        &git(root)
            .arg("--literal-pathspecs")
            .args(["submodule", "init", "--"])
            .arg(path)
            .output()?,
        "initialize pinned submodule configuration",
    )?;
    let output = git(root)
        .args(["config", "--local", "--null", "--get"])
        .arg(url_key)
        .output()?;
    checked(&output, "read resolved submodule origin")?;
    let url = output
        .stdout
        .strip_suffix(&[0])
        .context("invalid resolved submodule URL")?;
    ensure!(
        !url.is_empty() && !url.contains(&0),
        "invalid resolved submodule URL"
    );
    let url = native_string(url)?;
    // A plain local path is interpreted from the parent checkout, just as
    // Git's submodule clone does, not from the bare acquisition directory.
    if !Path::new(&url).is_absolute() && !url.as_encoded_bytes().contains(&b':') {
        return Ok(root.join(url).into_os_string());
    }
    Ok(url)
}

fn children(
    sources: &Sources<'_>,
    root: &Path,
    key: &ObjectKey,
) -> Result<Vec<(PathBuf, ObjectKey)>> {
    let links = gitlinks(root, key.commit())?;
    if links.is_empty() {
        return Ok(Vec::new());
    }
    let names = module_names(root)?;
    let canonical_root = root.canonicalize()?;
    let mut next = Vec::with_capacity(links.len());
    for (path, commit) in links {
        let url_key = names
            .get(&path)
            .with_context(|| format!("gitlink {} has no .gitmodules entry", path.display()))?;
        let repository = repository(root, &path, url_key)?;
        let child = root.join(&path);
        fs::create_dir_all(&child)?;
        ensure!(
            child.canonicalize()? == canonical_root.join(&path),
            "submodule path escapes pinned checkout: {}",
            child.display()
        );
        ensure!(
            fs::read_dir(&child)?.next().transpose()?.is_none(),
            "nonempty pinned submodule directory: {}",
            child.display()
        );
        let key = ObjectKey { repository, commit };
        let repo = sources.git_object_database(&key)?;
        checkout_tree(&child, &repo, &key)?;
        next.push((child, key));
    }
    Ok(next)
}

pub(super) fn checkout(sources: &Sources<'_>, root: &Path, key: &ObjectKey) -> Result<()> {
    let mut pending = children(sources, root, key)?;
    if pending.is_empty() {
        return Ok(());
    }
    // Iterative traversal avoids a call stack proportional to nesting depth.
    while let Some((path, key)) = pending.pop() {
        pending.extend(children(sources, &path, &key)?);
    }
    checked(
        &git(root).args(["submodule", "absorbgitdirs"]).output()?,
        "attach recursive pinned submodule Git directories",
    )
}
