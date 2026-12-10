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
        let kind = if line.starts_with(b"COLLECT_GCC_OPTIONS=") {
            RecordKind::CollectOptions
        } else if line.first().is_some_and(u8::is_ascii_whitespace)
            && !line.trim_ascii().is_empty()
            && line.trim_ascii() != b"(in-process)"
        {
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
}
