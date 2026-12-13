//! Frame GCC/Clang dry-run transcripts without confusing a quoted argument
//! containing a newline with a new command or diagnostic.
use anyhow::{Result, ensure};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RecordKind {
    Stage,
    CollectOptions,
    Other,
}

pub(super) struct Record<'a> {
    pub kind: RecordKind,
    pub bytes: &'a [u8],
}

pub(super) fn records(mut bytes: &[u8]) -> impl Iterator<Item = Result<Record<'_>>> {
    std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let line_end = memchr::memchr(b'\n', bytes).unwrap_or(bytes.len());
        let line = &bytes[..line_end];
        // GCC and Clang prefix printed commands with exactly one space.
        // Indented diagnostic excerpts are not shell-quoted stage records.
        let kind = if line.starts_with(b"COLLECT_GCC_OPTIONS=") {
            RecordKind::CollectOptions
        } else if line.strip_prefix(b" ").is_some_and(|body| {
            body.first().is_some_and(|byte| !byte.is_ascii_whitespace())
                && body.trim_ascii_end() != b"(in-process)"
        }) {
            RecordKind::Stage
        } else {
            RecordKind::Other
        };
        let end = match kind {
            RecordKind::Other => Ok(line_end),
            _ => quoted_record_end(bytes, kind),
        };
        Some(match end {
            Ok(end) => {
                let record = Record {
                    kind,
                    bytes: &bytes[..end],
                };
                bytes = bytes.get(end + 1..).unwrap_or_default();
                Ok(record)
            }
            Err(error) => {
                bytes = &[];
                Err(error)
            }
        })
    })
}

fn quoted_record_end(bytes: &[u8], kind: RecordKind) -> Result<usize> {
    let mut quote = None;
    let mut escaped = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if byte == b'\\' && !(kind == RecordKind::CollectOptions && quote == Some(b'\'')) {
            // Printed executable stages use GNU argument quoting. GCC's
            // COLLECT_GCC_OPTIONS instead uses shell single-quoted words;
            // a backslash inside those words is literal.
            escaped = true;
        } else if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
            }
        } else if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
        } else if byte == b'\n' {
            return Ok(index);
        }
    }
    ensure!(
        !escaped && quote.is_none(),
        "unterminated compiler driver transcript record"
    );
    Ok(bytes.len())
}

#[cfg(all(unix, any(test, all(feature = "dist-client", target_os = "linux"))))]
pub(super) fn collect_environment(
    dry_run: &[u8],
) -> Result<std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString>> {
    use std::{collections::BTreeMap, ffi::OsStr, os::unix::ffi::OsStrExt};
    let mut environment = BTreeMap::new();
    for record in records(dry_run) {
        let record = record?;
        if record.kind != RecordKind::Other {
            continue;
        }
        let Some(separator) = memchr::memchr(b'=', record.bytes) else {
            continue;
        };
        let name = &record.bytes[..separator];
        if !matches!(
            name,
            b"COMPILER_PATH" | b"COLLECT_GCC" | b"COLLECT_LTO_WRAPPER" | b"LIBRARY_PATH"
        ) {
            continue;
        }
        let value = OsStr::from_bytes(&record.bytes[separator + 1..]);
        let name = OsStr::from_bytes(name);
        if let Some(previous) = environment.insert(name.to_owned(), value.to_owned()) {
            ensure!(
                previous.as_os_str() == value,
                "ambiguous compiler driver assignment: {}",
                name.display()
            );
        }
    }
    Ok(environment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_newline_cannot_create_a_second_driver_stage() -> Result<()> {
        let transcript = br#"Using built-in specs.
COLLECT_GCC_OPTIONS='-o' 'a\b
 fake-stage' 'a'\''quoted'
 /usr/bin/cc1 "source
 fake-stage.c" -o temp.s
 as -o "out
 object.o" temp.s
"#;
        let parsed = records(transcript).collect::<Result<Vec<_>>>()?;
        assert_eq!(parsed.len(), 4);
        assert!(parsed[0].kind == RecordKind::Other);
        assert!(parsed[1].kind == RecordKind::CollectOptions);
        assert!(parsed[2].kind == RecordKind::Stage);
        assert!(parsed[3].kind == RecordKind::Stage);
        assert_eq!(
            parsed[2].bytes,
            b" /usr/bin/cc1 \"source\n fake-stage.c\" -o temp.s"
        );
        assert_eq!(parsed[3].bytes, b" as -o \"out\n object.o\" temp.s");
        Ok(())
    }

    #[test]
    fn diagnostic_apostrophes_are_not_command_quoting() -> Result<()> {
        let parsed = records(
            b"clang: warning: can't optimize\n (in-process)\n \"clang\" \"-cc1\" \"a\nb.c\"",
        )
        .collect::<Result<Vec<_>>>()?;
        assert_eq!(parsed.len(), 3);
        assert!(parsed[0].kind == RecordKind::Other);
        assert!(parsed[1].kind == RecordKind::Other);
        assert!(parsed[2].kind == RecordKind::Stage);
        assert!(records(b" cc1 \"unfinished").next().transpose().is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn collect_environment_does_not_read_assignments_inside_quoted_operands() -> Result<()> {
        let dry_run = b"COLLECT_GCC_OPTIONS='-o' 'out\nCOLLECT_GCC=/fake/options'\n /usr/bin/cc1 \"source\nCOLLECT_LTO_WRAPPER=/fake/wrapper\" -o temp.s\nCOLLECT_GCC=/real/gcc\nCOLLECT_LTO_WRAPPER=/real/wrapper\nLIBRARY_PATH=/real/lib\n";
        let environment = collect_environment(dry_run)?;
        assert_eq!(
            environment,
            [
                ("COLLECT_GCC", "/real/gcc"),
                ("COLLECT_LTO_WRAPPER", "/real/wrapper"),
                ("LIBRARY_PATH", "/real/lib"),
            ]
            .map(|(key, value)| (key.into(), value.into()))
            .into_iter()
            .collect()
        );
        assert!(collect_environment(b"COLLECT_GCC=/first\nCOLLECT_GCC=/second\n").is_err());
        Ok(())
    }
}
