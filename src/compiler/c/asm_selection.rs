//! Closed, literal subsets of GNU extended asm. Return None for everything
//! else so ordinary conservative input selection is never silently narrowed.
use super::{
    AssemblerDependency, AssemblerFileDirective, Path, PathBuf, assembler_dependency_at,
    resolve_assembler_file,
};
use std::collections::{BTreeMap, BTreeSet};

/// A single integral input, no output operands and no clobbers. Do not
/// interpret a C expression, a named operand or a target register spelling.
pub(super) fn one_decimal_immediate(template: &[u8], suffix: &[u8]) -> Option<Vec<u8>> {
    let tail = suffix
        .trim_ascii_start()
        .strip_prefix(b":")?
        .trim_ascii_start()
        .strip_prefix(b":")?
        .trim_ascii_start()
        .strip_prefix(b"\"i\"")?
        .trim_ascii_start()
        .strip_prefix(b"(")?
        .trim_ascii()
        .strip_suffix(b")")?
        .trim_ascii();
    if tail.is_empty()
        || (tail.len() > 1 && tail[0] == b'0')
        || !tail.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let decimal = std::str::from_utf8(tail)
        .ok()?
        .parse::<i32>()
        .ok()?
        .to_string();
    let mut output = Vec::new();
    let mut rest = template;
    while let Some(pos) = memchr::memchr(b'%', rest) {
        output.extend_from_slice(&rest[..pos]);
        let after = &rest[pos + 1..];
        if let Some(tail) = after.strip_prefix(b"%") {
            output.push(b'%');
            rest = tail;
        } else {
            rest = after.strip_prefix(b"c0")?;
            if rest.first().is_some_and(u8::is_ascii_digit) {
                return None;
            }
            output.extend_from_slice(decimal.as_bytes());
        }
    }
    output.extend_from_slice(rest);
    Some(output)
}

struct State<'a> {
    cwd: &'a Path,
    directories: &'a [PathBuf],
    values: BTreeMap<Vec<u8>, i64>,
    files: BTreeSet<PathBuf>,
    ancestors: BTreeSet<PathBuf>,
    bytes_left: usize,
}

impl State<'_> {
    fn walk(&mut self, source: &[u8]) -> Option<()> {
        self.bytes_left = self.bytes_left.checked_sub(source.len())?;
        let mut branches = Vec::new();
        let mut active = true;
        for line in source.split(|b| *b == b'\n').map(<[u8]>::trim_ascii) {
            if line.is_empty() {
                continue;
            }
            let end = line
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(line.len());
            let (op, argument) = line.split_at(end);
            let argument = argument.trim_ascii();
            match op {
                b".if" => {
                    let truth = !active || self.value(argument)? != 0;
                    branches.push((active, truth, false));
                    active &= truth;
                }
                b".else" if argument.is_empty() => {
                    let (parent, truth, seen) = branches.last_mut()?;
                    if *seen {
                        return None;
                    }
                    *seen = true;
                    active = *parent && !*truth;
                }
                b".endif" if argument.is_empty() => {
                    active = branches.pop()?.0;
                }
                b".set" | b".equ" if active => {
                    let pos = memchr::memchr(b',', argument)?;
                    let key = argument[..pos].trim_ascii();
                    if key.is_empty()
                        || !key.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    {
                        return None;
                    }
                    let n = self.value(argument[pos + 1..].trim_ascii())?;
                    self.values.insert(key.to_vec(), n);
                }
                b".include" | b".incbin" if active => {
                    let (AssemblerDependency::File(kind, name), used) =
                        assembler_dependency_at(line)?
                    else {
                        return None;
                    };
                    if used != line.len() {
                        return None;
                    }
                    if let Some(path) =
                        resolve_assembler_file(&name, self.cwd, self.directories).ok()?
                    {
                        self.files.insert(path.clone());
                        if kind == AssemblerFileDirective::Include {
                            if self.ancestors.len() >= 32
                                || !self.ancestors.insert(path.clone())
                                || std::fs::metadata(&path).ok()?.len()
                                    > u64::try_from(self.bytes_left).ok()?
                            {
                                return None;
                            }
                            self.walk(&std::fs::read(&path).ok()?)?;
                            self.ancestors.remove(&path);
                        }
                    }
                }
                // A section operand is not a second assembler statement.
                b".pushsection" | b".popsection" | b".section" | b".text" | b".data"
                    if !line.contains(&b';') => {}
                b".set" | b".equ" | b".include" | b".incbin"
                    if !active && !line.contains(&b';') => {}
                _ => return None,
            }
        }
        branches.is_empty().then_some(())
    }
    fn value(&self, name: &[u8]) -> Option<i64> {
        std::str::from_utf8(name)
            .ok()?
            .parse()
            .ok()
            .or_else(|| self.values.get(name).copied())
    }
}

pub(super) fn selected(bytes: &[u8], cwd: &Path, directories: &[PathBuf]) -> Option<Vec<PathBuf>> {
    if memchr::memmem::find(bytes, b".if").is_none() {
        return None;
    }
    let mut state = State {
        cwd,
        directories,
        values: BTreeMap::new(),
        files: BTreeSet::new(),
        ancestors: BTreeSet::new(),
        bytes_left: 2 * 1024 * 1024,
    };
    state.walk(bytes)?;
    Some(state.files.into_iter().collect())
}
