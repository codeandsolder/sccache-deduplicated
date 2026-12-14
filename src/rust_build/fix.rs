//! Apply complete machine-applicable compiler suggestions on the submitting
//! host. A fresh native plan verifies each pass; a failed pass restores edits
//! made by this invocation, without overwriting concurrent caller changes.

use anyhow::{Context, Result, ensure};
use sccache_build::CommandSpec;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    io::Write as _,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    sync::Mutex,
};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Edit {
    path: PathBuf,
    start: usize,
    end: usize,
    replacement: String,
}

struct Line {
    start: usize,
    end: usize,
    normalized: usize,
}

struct Source {
    text: String,
    lines: Vec<Line>,
    crlf: bool,
}

impl Source {
    fn new(text: String) -> Self {
        // rustc's SourceMap removes an initial BOM and normalizes CRLF.
        // Keep original byte coordinates so fixes preserve the file format.
        let mut start = usize::from(text.starts_with('\u{feff}')) * '\u{feff}'.len_utf8();
        let mut normalized = 0;
        let mut lines = Vec::new();
        let mut crlf = false;
        for raw in text[start..].split('\n') {
            let has_cr = raw.ends_with('\r') && start + raw.len() < text.len();
            crlf |= has_cr;
            let end = start + raw.len() - usize::from(has_cr);
            lines.push(Line {
                start,
                end,
                normalized,
            });
            normalized += end - start + 1;
            start += raw.len() + 1;
        }
        Self { text, lines, crlf }
    }

    fn coordinate(&self, line: usize, column: usize) -> Result<(usize, usize)> {
        let line = self
            .lines
            .get(line.checked_sub(1).context("zero diagnostic line")?)
            .context("diagnostic line no longer exists")?;
        let text = &self.text[line.start..line.end];
        let column = column.checked_sub(1).context("zero diagnostic column")?;
        let offset = text
            .char_indices()
            .map(|(offset, _)| offset)
            .chain(std::iter::once(text.len()))
            .nth(column)
            .context("diagnostic column no longer exists")?;
        Ok((line.start + offset, line.normalized + offset))
    }

    fn range(&self, span: &Value) -> Result<(usize, usize)> {
        let first = integer(span, "line_start")?;
        let last = integer(span, "line_end")?;
        ensure!(first > 0 && last >= first, "invalid diagnostic line range");
        let lines = self
            .lines
            .get(first - 1..last)
            .context("diagnostic lines no longer exist")?;
        let witness = span["text"]
            .as_array()
            .context("missing diagnostic source witness")?;
        ensure!(
            witness.len() == lines.len()
                && witness.iter().zip(lines).all(|(value, line)| {
                    value["text"].as_str() == Some(&self.text[line.start..line.end])
                }),
            "compiler suggestion source changed"
        );
        let (start, normalized_start) = self.coordinate(first, integer(span, "column_start")?)?;
        let (end, normalized_end) = self.coordinate(last, integer(span, "column_end")?)?;
        let reported = (integer(span, "byte_start")?, integer(span, "byte_end")?);
        ensure!(
            start <= end
                && (reported == (normalized_start, normalized_end) || reported == (start, end)),
            "compiler suggestion offsets disagree with source witness"
        );
        Ok((start, end))
    }
}

fn integer(value: &Value, name: &str) -> Result<usize> {
    Ok(usize::try_from(
        value[name]
            .as_u64()
            .with_context(|| format!("missing diagnostic {name}"))?,
    )?)
}

fn environment<'a>(command: &'a CommandSpec, name: &[u8]) -> Option<&'a Path> {
    command
        .environment
        .get(name)
        .map(|value| Path::new(OsStr::from_bytes(value)))
}

/// Resolve only actual caller source coordinates. Generated outputs, registry
/// trees and suggestions in another package are never writable fix inputs.
struct Coordinates<'a> {
    cwd: &'a Path,
    build: &'a Path,
    package: PathBuf,
    intermediate: Option<&'a Path>,
}

impl<'a> Coordinates<'a> {
    fn for_command(command: &'a CommandSpec) -> Result<Option<Self>> {
        if !command
            .environment
            .contains_key(b"CARGO_PRIMARY_PACKAGE".as_slice())
        {
            return Ok(None);
        }
        let cwd = command.cwd.as_path();
        let package = environment(command, b"CARGO_MANIFEST_DIR")
            .context("missing primary package directory")?
            .canonicalize()?;
        Ok(Some(Self {
            cwd,
            build: environment(command, b"SCCACHE_CANONICAL_BUILD_ROOT").unwrap_or(cwd),
            package,
            intermediate: environment(command, b"SCCACHE_CANONICAL_TARGET_ROOT"),
        }))
    }

    fn source(&self, name: &str) -> Result<Option<PathBuf>> {
        let path = Path::new(name);
        let physical = path.strip_prefix("/sccache/cwd").map_or_else(
            |_| {
                path.strip_prefix("/build").map_or_else(
                    |_| self.cwd.join(path),
                    |relative| self.build.join(relative),
                )
            },
            |relative| self.cwd.join(relative),
        );
        let path = match physical.canonicalize() {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !path.starts_with(&self.package)
            || self.intermediate.is_some_and(|root| path.starts_with(root))
            || !fs::metadata(&path)?.is_file()
        {
            return Ok(None);
        }
        Ok(Some(path))
    }
}

#[derive(Default)]
struct Pending {
    sources: BTreeMap<PathBuf, Source>,
    groups: BTreeSet<Vec<Edit>>,
}

impl Pending {
    fn edit(&mut self, coordinates: &Coordinates<'_>, span: &Value) -> Result<Option<Edit>> {
        let name = span["file_name"]
            .as_str()
            .context("missing suggestion filename")?;
        let Some(path) = coordinates.source(name)? else {
            return Ok(None);
        };
        let source = match self.sources.entry(path.clone()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(Source::new(fs::read_to_string(&path)?))
            }
        };
        let (start, end) = source
            .range(span)
            .with_context(|| format!("validate fix in {}", path.display()))?;
        let replacement = span["suggested_replacement"]
            .as_str()
            .context("missing replacement")?;
        Ok(Some(Edit {
            path,
            start,
            end,
            replacement: if source.crlf {
                replacement.replace("\r\n", "\n").replace('\n', "\r\n")
            } else {
                replacement.to_owned()
            },
        }))
    }

    fn observe(&mut self, coordinates: &Coordinates<'_>, diagnostic: &Value) -> Result<()> {
        if let Some(spans) = diagnostic["spans"].as_array() {
            let replacements = spans
                .iter()
                .filter(|span| !span["suggested_replacement"].is_null());
            if replacements
                .clone()
                .all(|span| span["suggestion_applicability"] == "MachineApplicable")
            {
                let mut group = Vec::new();
                for span in replacements {
                    if let Some(edit) = self.edit(coordinates, span)? {
                        group.push(edit);
                    } else {
                        // A multipart suggestion is indivisible, including
                        // when one member refers to an unwritable source.
                        group.clear();
                        break;
                    }
                }
                group.sort_unstable();
                group.dedup();
                if !group.is_empty() && !group.windows(2).any(|pair| conflicts(&pair[0], &pair[1]))
                {
                    self.groups.insert(group);
                }
            }
        }
        if let Some(children) = diagnostic["children"].as_array() {
            for child in children {
                self.observe(coordinates, child)?;
            }
        }
        Ok(())
    }

    fn changes(mut self) -> Vec<Change> {
        let mut selected = BTreeMap::<PathBuf, BTreeMap<usize, Edit>>::new();
        for group in self.groups {
            if group.iter().any(|edit| {
                selected.get(&edit.path).is_some_and(|edits| {
                    edits
                        .range(..=edit.start)
                        .next_back()
                        .is_some_and(|(_, other)| conflicts(other, edit))
                        || edits
                            .range(edit.start..)
                            .next()
                            .is_some_and(|(_, other)| conflicts(edit, other))
                })
            }) {
                // Conflicting groups are reconsidered against fresh compiler
                // diagnostics after the non-conflicting edits are verified.
                continue;
            }
            for edit in group {
                selected
                    .entry(edit.path.clone())
                    .or_default()
                    .insert(edit.start, edit);
            }
        }
        selected
            .into_iter()
            .filter_map(|(path, edits)| {
                let source = self.sources.remove(&path)?;
                let mut after = source.text.clone();
                for (_, edit) in edits.into_iter().rev() {
                    after.replace_range(edit.start..edit.end, &edit.replacement);
                }
                (after != source.text).then_some(Change {
                    path,
                    before: source.text,
                    after,
                })
            })
            .collect()
    }
}

/// Equal edits from multiple targets are one edit. Other overlapping edits,
/// including different insertions at the same coordinate, are alternatives.
fn conflicts(left: &Edit, right: &Edit) -> bool {
    left.path == right.path
        && left != right
        && (left.start == right.start || (left.start < right.end && right.start < left.end))
}

fn contains_suggestion(diagnostic: &Value) -> bool {
    diagnostic["spans"].as_array().is_some_and(|spans| {
        spans.iter().any(|span| {
            span["suggestion_applicability"] == "MachineApplicable"
                && span["suggested_replacement"].is_string()
        })
    }) || diagnostic["children"]
        .as_array()
        .is_some_and(|children| children.iter().any(contains_suggestion))
}

#[derive(Default)]
pub struct Fixes(Mutex<Pending>);

impl Fixes {
    pub fn observe(&self, command: &CommandSpec, diagnostic: &Value) -> Result<()> {
        if !contains_suggestion(diagnostic) {
            return Ok(());
        }
        let Some(coordinates) = Coordinates::for_command(command)? else {
            return Ok(());
        };
        self.0
            .lock()
            .map_err(|_| anyhow::anyhow!("source fix lock poisoned"))?
            .observe(&coordinates, diagnostic)
    }

    fn changes(self) -> Result<Vec<Change>> {
        Ok(self
            .0
            .into_inner()
            .map_err(|_| anyhow::anyhow!("source fix lock poisoned"))?
            .changes())
    }
}

struct Change {
    path: PathBuf,
    before: String,
    after: String,
}

impl Change {
    fn verify(&self) -> Result<()> {
        ensure!(
            self.path.canonicalize()? == self.path
                && fs::read_to_string(&self.path)? == self.before,
            "source changed during fix: {}",
            self.path.display()
        );
        Ok(())
    }
}

/// Retain original caller contents until the final validation pass succeeds.
#[derive(Default)]
struct Transaction(BTreeMap<PathBuf, (String, String)>);

impl Transaction {
    fn apply(&mut self, changes: Vec<Change>) -> Result<()> {
        let mut directories = crate::output_staging::StageDirectories::default();
        let mut staged = Vec::with_capacity(changes.len());
        for change in changes {
            change.verify()?;
            ensure!(
                self.0
                    .get(&change.path)
                    .is_none_or(|(_, last)| last == &change.before),
                "source changed between fix passes: {}",
                change.path.display()
            );
            let parent = change.path.parent().context("source has no parent")?;
            let (stage, mut file) = directories.create(parent)?;
            file.write_all(change.after.as_bytes())?;
            file.set_permissions(fs::metadata(&change.path)?.permissions())?;
            staged.push((stage, change));
        }
        for (stage, change) in staged {
            change.verify()?;
            stage.persist(&change.path)?;
            let display = std::env::current_dir()
                .ok()
                .and_then(|cwd| change.path.strip_prefix(cwd).ok().map(Path::to_owned));
            eprintln!(
                "Fixed {}",
                display.as_deref().unwrap_or(&change.path).display()
            );
            self.0
                .entry(change.path)
                .and_modify(|(_, last)| last.clone_from(&change.after))
                .or_insert((change.before, change.after));
        }
        Ok(())
    }

    fn rollback(self) -> Result<()> {
        // Restore every unchanged edited file, even when one path was
        // independently modified. Never overwrite such a concurrent edit.
        let mut errors = Vec::new();
        for (path, (after, before)) in self.0 {
            let change = Change {
                path,
                before,
                after,
            };
            if let Err(error) = change.verify().and_then(|()| {
                sccache_atomic_file::replace(
                    &change.path,
                    sccache_atomic_file::Durability::Atomic,
                    |file| {
                        file.as_file_mut()
                            .set_permissions(fs::metadata(&change.path)?.permissions())?;
                        file.write_all(change.after.as_bytes())?;
                        change.verify()
                    },
                )
            }) {
                errors.push(format!("{}: {error:#}", change.path.display()));
            }
        }
        ensure!(
            errors.is_empty(),
            "could not restore edited sources: {}",
            errors.join("; ")
        );
        Ok(())
    }
}

pub fn run(mut compile: impl FnMut(&Fixes) -> Result<i32>) -> Result<i32> {
    let mut transaction = Transaction::default();
    let result = (|| {
        // Bound non-convergent diagnostics; never leave an unverified pass.
        for _ in 0..16 {
            let fixes = Fixes::default();
            let status = compile(&fixes)?;
            ensure!(
                status == 0,
                "source fix verification failed with status {status}"
            );
            let changes = fixes.changes()?;
            if changes.is_empty() {
                return Ok(0);
            }
            transaction.apply(changes)?;
        }
        anyhow::bail!("machine-applicable suggestions did not converge")
    })();
    if let Err(error) = result {
        if let Err(rollback) = transaction.rollback() {
            return Err(error.context(format!("rollback unsuccessful source fix: {rollback:#}")));
        }
        return Err(error);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn span(name: &str, start: usize, end: usize, text: &str, replacement: &str) -> Value {
        json!({
            "file_name": name, "line_start": 1, "line_end": 1,
            "column_start": start + 1, "column_end": end + 1,
            "byte_start": start, "byte_end": end,
            "text": [{"text":text}],
            "suggestion_applicability": "MachineApplicable",
            "suggested_replacement": replacement
        })
    }

    #[test]
    fn grouped_fixes_validate_source_and_preserve_original_coordinates() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let path = root.join("lib.rs");
        fs::write(&path, "\u{feff}abcdef\r\n")?;
        let coordinates = Coordinates {
            cwd: &root,
            build: &root,
            package: root.clone(),
            intermediate: None,
        };
        let mut pending = Pending::default();
        let group = json!({"spans":[span("/build/lib.rs", 0, 1, "abcdef", "A"), span("lib.rs", 4, 6, "abcdef", "EF")]});
        pending.observe(&coordinates, &group)?;
        pending.observe(&coordinates, &group)?;
        // An unwritable member invalidates its whole multipart suggestion.
        pending.observe(
            &coordinates,
            &json!({"spans":[span("lib.rs", 2, 3, "abcdef", "C"),span("absent", 0, 1, "a", "A")]}),
        )?;
        let changes = pending.changes();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].after, "\u{feff}AbcdEF\r\n");
        let mut transaction = Transaction::default();
        transaction.apply(changes)?;
        assert_eq!(fs::read_to_string(&path)?, "\u{feff}AbcdEF\r\n");
        transaction.rollback()?;
        assert_eq!(fs::read_to_string(&path)?, "\u{feff}abcdef\r\n");
        Ok(())
    }

    #[test]
    fn failed_validation_restores_prior_edits() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let path = root.join("lib.rs");
        fs::write(&path, "abcdef")?;
        let coordinates = Coordinates {
            cwd: &root,
            build: &root,
            package: root.clone(),
            intermediate: None,
        };
        let mut calls = 0;
        let result = run(|fixes| {
            calls += 1;
            if calls == 1 {
                fixes
                    .0
                    .lock()
                    .map_err(|_| anyhow::anyhow!("source fix lock poisoned"))?
                    .observe(
                        &coordinates,
                        &json!({"spans":[span("lib.rs", 0, 1, "abcdef", "A")]}),
                    )?;
                Ok(0)
            } else {
                assert_eq!(fs::read_to_string(&path)?, "Abcdef");
                anyhow::bail!("compiler rejected changed source")
            }
        });
        assert!(result.is_err());
        assert_eq!(calls, 2);
        assert_eq!(fs::read_to_string(&path)?, "abcdef");
        Ok(())
    }

    #[test]
    fn stale_source_and_partial_applicability_are_not_applied() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        fs::write(root.join("lib.rs"), "abcdef")?;
        let coordinates = Coordinates {
            cwd: &root,
            build: &root,
            package: root.clone(),
            intermediate: None,
        };
        let mut pending = Pending::default();
        let mut uncertain = span("lib.rs", 2, 3, "abcdef", "C");
        uncertain["suggestion_applicability"] = json!("MaybeIncorrect");
        pending.observe(
            &coordinates,
            &json!({"spans":[span("lib.rs", 0, 1, "abcdef", "A"),uncertain]}),
        )?;
        assert!(pending.groups.is_empty());
        assert!(
            pending
                .observe(
                    &coordinates,
                    &json!({"spans":[span("lib.rs", 0, 1, "zbcdef", "A")]})
                )
                .is_err()
        );
        Ok(())
    }
}
