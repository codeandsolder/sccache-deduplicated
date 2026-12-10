//! Project the output name and export presence from an LLD module
//! definition. Symbol decoration and validation remain the linker's job.
use super::{path, replace_extension};
use std::path::PathBuf;

#[derive(Default)]
pub(super) struct Definition {
    pub output: Option<PathBuf>,
    pub exports: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Identifier(&'a [u8]),
    Keyword(&'a [u8]),
    Equal,
    Alias,
    Comma,
}

fn keyword(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        b"BASE"
            | b"CONSTANT"
            | b"DATA"
            | b"EXPORTS"
            | b"EXPORTAS"
            | b"HEAPSIZE"
            | b"LIBRARY"
            | b"NAME"
            | b"NONAME"
            | b"PRIVATE"
            | b"STACKSIZE"
            | b"VERSION"
    )
}

fn tokens(mut bytes: &[u8]) -> impl Iterator<Item = Token<'_>> {
    std::iter::from_fn(move || {
        loop {
            bytes = bytes.trim_ascii_start();
            match bytes.first()? {
                0 => return None,
                b';' => {
                    let end = bytes.iter().position(|byte| *byte == b'\n')?;
                    bytes = &bytes[end + 1..];
                }
                b'=' => {
                    bytes = &bytes[1..];
                    if let Some(rest) = bytes.strip_prefix(b"=") {
                        bytes = rest;
                        return Some(Token::Alias);
                    }
                    return Some(Token::Equal);
                }
                b',' => {
                    bytes = &bytes[1..];
                    return Some(Token::Comma);
                }
                b'"' => {
                    let quoted = &bytes[1..];
                    let end = quoted
                        .iter()
                        .position(|byte| *byte == b'"')
                        .unwrap_or(quoted.len());
                    let word = &quoted[..end];
                    bytes = quoted.get(end + 1..).unwrap_or_default();
                    return Some(Token::Identifier(word));
                }
                _ => {
                    let end = bytes
                        .iter()
                        .position(|byte| {
                            byte.is_ascii_whitespace() || matches!(byte, b'=' | b',' | b';')
                        })
                        .unwrap_or(bytes.len());
                    let word = &bytes[..end];
                    bytes = &bytes[end..];
                    return Some(if keyword(word) {
                        Token::Keyword(word)
                    } else {
                        Token::Identifier(word)
                    });
                }
            }
        }
    })
}

/// Consume a module-definition export tail, including aliases, ordinal
/// modifiers and `EXPORTAS` operands which can themselves spell keywords.
fn export_tail<'a>(tokens: &mut std::iter::Peekable<impl Iterator<Item = Token<'a>>>) {
    if tokens.next_if_eq(&Token::Equal).is_some() {
        tokens.next();
    }
    loop {
        match tokens.peek() {
            Some(Token::Identifier(word)) if word.starts_with(b"@") => {
                let digits = &word[1..];
                if !digits.iter().all(u8::is_ascii_digit) {
                    break;
                }
                let separate = digits.is_empty();
                tokens.next();
                if separate {
                    tokens.next();
                }
                tokens.next_if_eq(&Token::Keyword(b"NONAME"));
            }
            Some(Token::Keyword(b"DATA" | b"CONSTANT" | b"PRIVATE")) => {
                tokens.next();
            }
            Some(Token::Alias) => {
                tokens.next();
                tokens.next();
            }
            Some(Token::Keyword(b"EXPORTAS")) => {
                tokens.next();
                tokens.next();
                break;
            }
            _ => break,
        }
    }
}

impl Definition {
    pub(super) fn parse(bytes: &[u8]) -> Self {
        let mut result = Self::default();
        let mut tokens = tokens(bytes).peekable();
        while let Some(token) = tokens.next() {
            match token {
                Token::Keyword(kind @ (b"LIBRARY" | b"NAME")) => {
                    let name = match tokens.next_if(|token| matches!(token, Token::Identifier(_))) {
                        Some(Token::Identifier(name)) => name,
                        _ => b"",
                    };
                    if result.output.is_none() {
                        let name = path(name);
                        result.output = Some(if super::extension_start(&name).is_some() {
                            name
                        } else {
                            replace_extension(&name, if kind == b"LIBRARY" { "dll" } else { "exe" })
                        });
                    }
                    if tokens.next_if_eq(&Token::Keyword(b"BASE")).is_some() {
                        tokens.next();
                        tokens.next();
                    }
                }
                Token::Keyword(b"EXPORTS") => {
                    while tokens
                        .next_if(|token| matches!(token, Token::Identifier(_)))
                        .is_some()
                    {
                        result.exports = true;
                        export_tail(&mut tokens);
                    }
                }
                Token::Keyword(b"HEAPSIZE" | b"STACKSIZE") => {
                    tokens.next();
                    if tokens.next_if_eq(&Token::Comma).is_some() {
                        tokens.next();
                    }
                }
                Token::Keyword(b"VERSION") => {
                    tokens.next();
                }
                // Malformed input is diagnosed by the linker. Never guess a
                // new output name from words within an invalid directive.
                _ => break,
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definition_names_and_exports_follow_quoted_tokens_and_comments() {
        let def = Definition::parse(
            br#"; LIBRARY ignored
LIBRARY "bin/named target" BASE=0x10000
EXPORTS
 "NAME"=f @ 17 NONAME
 @fastcall EXPORTAS LIBRARY
 VERSIONED
NAME ignored.exe"#,
        );
        assert_eq!(def.output, Some(PathBuf::from("bin/named target.dll")));
        assert!(def.exports);
        let empty = Definition::parse(b"LIBRARY\nEXPORTS\n");
        assert_eq!(empty.output, Some(PathBuf::from(".dll")));
        assert!(!empty.exports);
        assert!(Definition::parse(b"EXPORTS\n f").output.is_none());
        assert_eq!(
            Definition::parse(b"NAME .hidden").output,
            Some(PathBuf::from(".hidden"))
        );
    }
}
