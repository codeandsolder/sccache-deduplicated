//! Compiler-driver response grammars. GCC 16 adopted POSIX-like backslash
//! rules; earlier libiberty and LLVM's GNU tokenizer are different dialects.
//! None of these grammars performs shell substitution or comment expansion.

use super::ResponseBudget;
use anyhow::{Result, ensure};
use std::{borrow::Cow, ffi::OsString};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::compiler) enum Dialect {
    GccLegacy,
    GccPosix,
    GccUnknown,
    LlvmGnu,
    LlvmWindows,
    // Preserve the established tokenizer for non-GCC vendor drivers until
    // their own response grammars are identified.
    Vendor,
}

impl Dialect {
    pub(in crate::compiler) fn gcc(version: Option<&str>) -> Self {
        match version
            .and_then(|version| version.trim_start_matches('"').split('.').next())
            .and_then(|major| major.parse::<u32>().ok())
        {
            Some(16..) => Self::GccPosix,
            Some(_) => Self::GccLegacy,
            None => Self::GccUnknown,
        }
    }

    pub(in crate::compiler) fn clang(arguments: &[OsString], default_cl: bool) -> Self {
        // Clang chooses the tokenizer from the original argv, before it
        // expands any file. The last explicit selection wins.
        let mut cl = default_cl;
        let mut quoting = None;
        for arg in arguments {
            match arg.as_encoded_bytes() {
                b"--rsp-quoting=posix" => quoting = Some(Self::LlvmGnu),
                b"--rsp-quoting=windows" => quoting = Some(Self::LlvmWindows),
                bytes if bytes.starts_with(b"--driver-mode=") => {
                    cl = bytes == b"--driver-mode=cl";
                }
                _ => {}
            }
        }
        quoting.unwrap_or(if cl { Self::LlvmWindows } else { Self::LlvmGnu })
    }

    pub(in crate::compiler) fn words(
        self,
        contents: &[u8],
        budget: &mut ResponseBudget,
    ) -> Result<Vec<OsString>> {
        let contents = if self.is_llvm() {
            llvm_text(contents)?
        } else {
            Cow::Borrowed(contents)
        };
        ensure!(!contents.contains(&0), "NUL in compiler response file");
        if self == Self::LlvmWindows {
            return windows_words(&contents, budget);
        }
        if self == Self::GccUnknown {
            // An unreported compiler version does not establish a dialect.
            // Admit the common grammar, but not an ambiguous escape.
            let mut other = budget.clone();
            let legacy = Self::GccLegacy.gnu_words(&contents, budget)?;
            let posix = Self::GccPosix.gnu_words(&contents, &mut other)?;
            ensure!(
                legacy == posix,
                "GCC response quoting depends on an unknown compiler version"
            );
            return Ok(legacy);
        }
        self.gnu_words(&contents, budget)
    }

    /// LLVM tokenizes CL/_CL_ directly as a Windows command line, without
    /// the BOM decoding performed on response-file contents.
    pub(in crate::compiler) fn windows_environment_words(
        value: &std::ffi::OsStr,
        budget: &mut ResponseBudget,
    ) -> Result<Vec<OsString>> {
        budget.charge(u64::try_from(value.len())?)?;
        windows_words(value.as_encoded_bytes(), budget)
    }

    pub(in crate::compiler) const fn max_response_files(self) -> usize {
        match self {
            // libiberty rejects the 2000th @file directive.
            Self::GccLegacy | Self::GccPosix | Self::GccUnknown => 1999,
            _ => usize::MAX,
        }
    }

    const fn is_llvm(self) -> bool {
        matches!(self, Self::LlvmGnu | Self::LlvmWindows)
    }

    const fn whitespace(self, byte: u8) -> bool {
        match byte {
            b' ' | b'\t' | b'\n' | b'\r' => true,
            b'\x0b' => matches!(self, Self::GccLegacy | Self::GccPosix),
            b'\x0c' => matches!(self, Self::GccLegacy | Self::GccPosix | Self::Vendor),
            _ => false,
        }
    }

    fn gnu_words(self, contents: &[u8], budget: &mut ResponseBudget) -> Result<Vec<OsString>> {
        let mut args = Vec::new();
        let mut word = Vec::new();
        let mut quote = None;
        let mut started = false;
        let mut bytes = contents.iter().copied().peekable();
        while let Some(byte) = bytes.next() {
            if byte == b'\\' && self.escape_in(quote) {
                started = true;
                if let Some(&next) = bytes.peek() {
                    if self == Self::GccPosix
                        && quote == Some(b'"')
                        && !matches!(next, b'$' | b'`' | b'"' | b'\\' | b'\n')
                    {
                        word.push(byte);
                    } else {
                        bytes.next();
                        if self == Self::GccPosix && next == b'\n' {
                            continue;
                        }
                        word.push(next);
                    }
                } else if self == Self::LlvmGnu {
                    // LLVM preserves a final backslash, including within
                    // an unterminated quoted token.
                    word.push(byte);
                }
            } else if let Some(delimiter) = quote {
                if byte == delimiter {
                    quote = None;
                } else {
                    word.push(byte);
                }
            } else if matches!(byte, b'\'' | b'"') {
                quote = Some(byte);
                started = true;
            } else if self.whitespace(byte) {
                if started {
                    push_word(budget, &mut args, std::mem::take(&mut word))?;
                    started = false;
                }
            } else {
                word.push(byte);
                started = true;
            }
        }
        if started {
            push_word(budget, &mut args, word)?;
        }
        Ok(args)
    }

    const fn escape_in(self, quote: Option<u8>) -> bool {
        !matches!(self, Self::GccPosix | Self::Vendor) || !matches!(quote, Some(b'\''))
    }
}

fn push_word(budget: &mut ResponseBudget, args: &mut Vec<OsString>, bytes: Vec<u8>) -> Result<()> {
    #[cfg(unix)]
    let word = {
        use std::os::unix::ffi::OsStringExt as _;
        OsString::from_vec(bytes)
    };
    #[cfg(windows)]
    let word = String::from_utf8(bytes)?.into();
    budget.push_argument(args, word)
}

/// LLVM accepts BOM-marked UTF-16 (either byte order) and UTF-8. Otherwise
/// retain the original bytes, including non-Unicode Unix path operands.
fn llvm_text(bytes: &[u8]) -> Result<Cow<'_, [u8]>> {
    if let Some(bytes) = bytes.strip_prefix(b"\xef\xbb\xbf") {
        return Ok(Cow::Borrowed(bytes));
    }
    let Some((little, body)) = bytes
        .strip_prefix(b"\xff\xfe")
        .map(|body| (true, body))
        .or_else(|| bytes.strip_prefix(b"\xfe\xff").map(|body| (false, body)))
    else {
        return Ok(Cow::Borrowed(bytes));
    };
    ensure!(
        body.len().is_multiple_of(2),
        "truncated UTF-16 compiler response"
    );
    let units = body.as_chunks::<2>().0.iter().map(|&pair| {
        if little {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    });
    let text = char::decode_utf16(units).collect::<std::result::Result<String, _>>()?;
    Ok(Cow::Owned(text.into_bytes()))
}

// LLVM's Windows tokenizer recognizes runs of backslashes before quotes;
// single quotes are ordinary bytes. Keep the tokenization byte-preserving on
// Unix even when selecting the Windows grammar explicitly.
fn windows_words(bytes: &[u8], budget: &mut ResponseBudget) -> Result<Vec<OsString>> {
    let mut args = Vec::new();
    let mut bytes = bytes.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        if Dialect::LlvmWindows.whitespace(byte) {
            continue;
        }
        let mut word = Vec::new();
        let mut quoted = false;
        let mut next = Some(byte);
        while let Some(byte) = next {
            if byte == b'\\' {
                let mut count = 1;
                while bytes.peek() == Some(&b'\\') {
                    bytes.next();
                    count += 1;
                }
                if bytes.peek() == Some(&b'"') {
                    word.extend(std::iter::repeat_n(b'\\', count / 2));
                    bytes.next();
                    if !count.is_multiple_of(2) {
                        word.push(b'"');
                    } else if quoted && bytes.peek() == Some(&b'"') {
                        bytes.next();
                        word.push(b'"');
                    } else {
                        quoted = !quoted;
                    }
                } else {
                    word.extend(std::iter::repeat_n(b'\\', count));
                }
            } else if byte == b'"' {
                if quoted && bytes.peek() == Some(&b'"') {
                    bytes.next();
                    word.push(b'"');
                } else {
                    quoted = !quoted;
                }
            } else if !quoted && Dialect::LlvmWindows.whitespace(byte) {
                break;
            } else {
                word.push(byte);
            }
            next = bytes.next();
        }
        push_word(budget, &mut args, word)?;
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(dialect: Dialect, bytes: &[u8]) -> Result<Vec<OsString>> {
        dialect.words(bytes, &mut ResponseBudget::default())
    }

    fn expected(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn actual_gcc_and_clang_quoting_dialects() -> Result<()> {
        // Reproduced with GCC 16.2.1 and Clang 23.1.5 -###, and the GCC
        // 15 -> 16 change is documented in upstream libiberty.
        let source = br#"-c sample.c '-DVALUE=c\d' "-DOTHER=c\d" -DOUTSIDE=c\d"#;
        assert_eq!(
            words(Dialect::gcc(Some("\"16.2.1 20260810\"")), source)?,
            expected(&[
                "-c",
                "sample.c",
                r"-DVALUE=c\d",
                r"-DOTHER=c\d",
                "-DOUTSIDE=cd"
            ])
        );
        let old = expected(&["-c", "sample.c", "-DVALUE=cd", "-DOTHER=cd", "-DOUTSIDE=cd"]);
        assert_eq!(words(Dialect::gcc(Some("\"15.2.0\"")), source)?, old);
        assert_eq!(words(Dialect::LlvmGnu, source)?, old);
        assert!(words(Dialect::gcc(None), source).is_err());
        assert_eq!(
            words(Dialect::gcc(None), b"-c 'sample file.c'")?,
            expected(&["-c", "sample file.c"])
        );
        Ok(())
    }

    #[test]
    fn empty_tokens_line_continuations_and_trailing_backslashes() -> Result<()> {
        let input = b"'' \"\" a\"\"b foo\\\nbar \"d\\\ne\" 'f\\\ng' tail\\";
        assert_eq!(
            words(Dialect::GccPosix, input)?,
            expected(&["", "", "ab", "foobar", "de", "f\\\ng", "tail"])
        );
        assert_eq!(
            words(Dialect::LlvmGnu, input)?,
            expected(&["", "", "ab", "foo\nbar", "d\ne", "f\ng", "tail\\"])
        );
        assert_eq!(words(Dialect::LlvmGnu, b"\"a\\")?, expected(&["a\\"]));
        assert_eq!(
            words(Dialect::GccPosix, b"a\x0bb\x0cc")?,
            expected(&["a", "b", "c"])
        );
        assert_eq!(
            words(Dialect::LlvmGnu, b"a\x0bb\x0cc")?,
            expected(&["a\x0bb\x0cc"])
        );
        Ok(())
    }

    #[test]
    fn clang_raw_argv_selects_quoting_and_decodes_unicode_response_files() -> Result<()> {
        let arguments = expected(&["--rsp-quoting=posix", "@args", "--rsp-quoting=windows"]);
        let windows = Dialect::clang(&arguments, false);
        assert_eq!(
            words(windows, br#"/c "C:\a b\source.c" '-DVALUE=x' "" "a""b""#)?,
            expected(&["/c", r"C:\a b\source.c", "'-DVALUE=x'", "", "a\"b"])
        );
        let text = "/c \"źródło pliku.c\"";
        let bytes = [0xff, 0xfe]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
            .collect::<Vec<_>>();
        assert_eq!(
            words(Dialect::clang(&[], true), &bytes)?,
            expected(&["/c", "źródło pliku.c"])
        );
        assert_eq!(
            words(Dialect::LlvmGnu, b"\xef\xbb\xbf-c source.c")?,
            expected(&["-c", "source.c"])
        );
        assert!(words(windows, b"\xff\xfe\x01").is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_nonunicode_operands_are_not_decoded_lossily() -> Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        for dialect in [
            Dialect::GccPosix,
            Dialect::GccLegacy,
            Dialect::LlvmGnu,
            Dialect::LlvmWindows,
        ] {
            let args = words(dialect, b"-c \"a\xff b.c\"")?;
            assert_eq!(args[1].as_bytes(), b"a\xff b.c");
        }
        Ok(())
    }
}
