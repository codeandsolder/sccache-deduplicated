//! Produce verified line-level changes from immutable native source trees.
//! Git's histogram diff supplies an alignment only; the build runtime checks
//! every unchanged span against the actual content identities.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    process::Command,
};

use anyhow::{Context, Result, ensure};
use tempfile::TempDir;

use crate::build_runtime::{
    PreparedTree, TreePath,
    test_runtime::impact::{BlobChange, LineEdit, SourceDelta, SourceSnapshot, VerifiedLines},
};
use crate::dist::native::copy_verified;

/// Compare source manifests and compute line edits for mapped code files.
///
/// Only changed regular files classified as line-sensitive are opened. The
/// remaining changes are whole-file or topology changes. Diff inputs are
/// named by temporary ordinals, not by repository-controlled path names.
/// One Git invocation handles the entire batch.
///
/// # Errors
/// Invalid manifests, changed/corrupt source bytes, Git failure or incomplete
/// edit alignments prevent use of the delta.
pub fn prepare_source_delta(
    before: &PreparedTree,
    after: &PreparedTree,
    mut line_sensitive: impl FnMut(&TreePath) -> bool,
) -> Result<SourceDelta> {
    let old = SourceSnapshot::new(before.manifest())?;
    let new = SourceSnapshot::new(after.manifest())?;
    SourceDelta::between(&old, &new, |candidates| {
        let files = candidates
            .iter()
            .filter(|(path, _)| line_sensitive(path))
            .collect::<Vec<_>>();
        verified_diffs(before, after, &files)
    })
}

fn verified_diffs(
    before: &PreparedTree,
    after: &PreparedTree,
    files: &[(&TreePath, &BlobChange)],
) -> Result<BTreeMap<TreePath, VerifiedLines>> {
    if files.is_empty() {
        return Ok(BTreeMap::new());
    }
    let scratch = TempDir::new()?;
    let old_dir = scratch.path().join("before");
    let new_dir = scratch.path().join("after");
    fs::create_dir(&old_dir)?;
    fs::create_dir(&new_dir)?;
    for (index, (_, change)) in files.iter().enumerate() {
        let name = index.to_string();
        copy_verified(
            before.open_blob(change.before.id)?,
            change.before,
            File::create(old_dir.join(&name))?,
        )?;
        copy_verified(
            after.open_blob(change.after.id)?,
            change.after,
            File::create(new_dir.join(&name))?,
        )?;
    }
    let output = Command::new("git")
        .current_dir(scratch.path())
        .args([
            "--no-pager",
            "diff",
            "--no-index",
            "--no-ext-diff",
            "--no-textconv",
            "--text",
            "--no-color",
            "--no-prefix",
            "--no-renames",
            "--unified=0",
            "--diff-algorithm=histogram",
            "--no-indent-heuristic",
            "--",
            "before",
            "after",
        ])
        .output()
        .context("execute batched source diff")?;
    ensure!(
        output.status.code() == Some(1),
        "source diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let edits = parse_edits(&output.stdout, files.len())?;
    files
        .iter()
        .zip(edits)
        .enumerate()
        .map(|(index, ((path, change), edits))| {
            let name = index.to_string();
            let old_bytes = fs::read(old_dir.join(&name))?;
            let new_bytes = fs::read(new_dir.join(&name))?;
            let lines =
                VerifiedLines::new(change.before, change.after, &old_bytes, &new_bytes, &edits)?;
            Ok(((*path).clone(), lines))
        })
        .collect()
}

fn parse_edits(output: &[u8], file_count: usize) -> Result<Vec<Vec<LineEdit>>> {
    let mut files = vec![None; file_count];
    let mut current = None;
    for line in output.split(|byte| *byte == b'\n') {
        if let Some(header) = line.strip_prefix(b"diff --git ") {
            let header = std::str::from_utf8(header)?;
            let (before, after) = header
                .split_once(' ')
                .context("invalid source diff header")?;
            let old = ordinal(before, "before/")?;
            let new = ordinal(after, "after/")?;
            ensure!(old == new, "unexpected source diff rename");
            let slot = files.get_mut(old).context("unknown source diff file")?;
            ensure!(slot.is_none(), "duplicate source diff file");
            *slot = Some(Vec::new());
            current = Some(old);
        } else if line.starts_with(b"@@ ") {
            let file = current.context("source diff hunk before file header")?;
            let mut fields = line.split(|byte| *byte == b' ');
            ensure!(
                fields.next() == Some(b"@@".as_slice()),
                "invalid source hunk"
            );
            let (old_start, old_len) =
                coordinates(fields.next().context("missing old hunk range")?, '-')?;
            let (new_start, new_len) =
                coordinates(fields.next().context("missing new hunk range")?, '+')?;
            ensure!(
                fields.next() == Some(b"@@".as_slice()),
                "invalid source hunk terminator"
            );
            files[file]
                .as_mut()
                .context("missing source diff file")?
                .push(LineEdit {
                    old_start,
                    old_len,
                    new_start,
                    new_len,
                });
        }
    }
    files
        .into_iter()
        .map(|file| file.context("missing changed source in batched diff"))
        .collect()
}

fn ordinal(path: &str, prefix: &str) -> Result<usize> {
    path.strip_prefix(prefix)
        .context("unexpected source diff path")?
        .parse()
        .context("invalid source diff ordinal")
}

fn coordinates(field: &[u8], sign: char) -> Result<(usize, usize)> {
    let text = std::str::from_utf8(field)?
        .strip_prefix(sign)
        .context("invalid source hunk sign")?;
    let (start, length) = text.split_once(',').unwrap_or((text, "1"));
    let start: usize = start.parse().context("invalid source hunk start")?;
    let length: usize = length.parse().context("invalid source hunk length")?;
    // Nonempty ranges use 1-based line numbers. Empty ranges use the
    // preceding line number (zero at the start), i.e. insertion boundaries.
    let start = if length == 0 {
        start
    } else {
        start
            .checked_sub(1)
            .context("invalid nonempty source hunk start")?
    };
    Ok((start, length))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{MappedTree, TreeMetadata};

    #[test]
    fn parses_zero_length_ranges_and_multiple_files() -> Result<()> {
        let output = b"diff --git before/0 after/0\n@@ -1 +1 @@\n-a\n+b\n@@ -4,0 +5,2 @@ fn a\n+x\n+y\ndiff --git before/1 after/1\n@@ -1,2 +0,0 @@\n-a\n-b\n";
        let edits = parse_edits(output, 2)?;
        assert_eq!(edits[0].len(), 2);
        let insertion = edits[0][1];
        assert_eq!(
            (
                insertion.old_start,
                insertion.old_len,
                insertion.new_start,
                insertion.new_len
            ),
            (4, 0, 4, 2)
        );
        let deletion = edits[1][0];
        assert_eq!(
            (
                deletion.old_start,
                deletion.old_len,
                deletion.new_start,
                deletion.new_len
            ),
            (0, 2, 0, 0)
        );
        assert!(parse_edits(output, 3).is_err());
        assert!(parse_edits(b"@@ -1 +1 @@\n", 1).is_err());
        assert!(parse_edits(b"diff --git before/0 after/1\n", 2).is_err());
        Ok(())
    }

    fn mapped(a: &[u8], b: &[u8], fixture: &[u8]) -> Result<PreparedTree> {
        let mut tree = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        for (path, data) in [
            (b"src/a.rs".as_slice(), a),
            (b"src/b.rs".as_slice(), b),
            (b"runtime/fixture".as_slice(), fixture),
        ] {
            tree.add_bytes(
                TreePath::new(path.to_vec())?,
                data.to_vec(),
                TreeMetadata::compiler_file(0o644),
            )?;
        }
        tree.prepare()
    }

    #[test]
    fn batched_git_diff_verifies_disjoint_edits_and_insertions() -> Result<()> {
        let before = mapped(b"a\nb\nc\nd\n", b"a\nb\n", b"fixture")?;
        let after = mapped(b"aa\nb\nc\ndd\n", b"begin\na\nb\nend\n", b"new fixture")?;
        let mut opened = Vec::new();
        let delta = prepare_source_delta(&before, &after, |path| {
            let selected = path.as_bytes().starts_with(b"src/");
            if selected {
                opened.push(path.clone());
            }
            selected
        })?;
        assert_eq!(opened.len(), 2);
        assert_eq!(delta.snapshots(), (before.id(), after.id()));
        Ok(())
    }
}
