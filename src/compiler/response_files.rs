//! Shared stack for compilers whose response files expand recursively.
//!
//! A recursive @file can refer back to itself. Keep a marker on the stack for
//! every active file so an active ancestor cannot indefinitely re-enter the
//! same response file. Reusing a file after its earlier expansion completed
//! remains valid, and the per-compiler tokenizer is supplied by the caller.

use anyhow::{Context, Result, ensure};
use log::debug;

mod dialect;
pub(super) use dialect::Dialect;
use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs::{File, Metadata, OpenOptions},
    path::Path,
};

/// Expansion can amplify a small IPC request into a large metadata closure.
/// Use the same 64 MiB ceiling as the default native metadata budget, counting
/// cumulative file reads and decoded argument storage, not merely one file.
const RESPONSE_BUDGET: u64 = 64 * 1024 * 1024;

#[derive(Clone)]
pub(super) struct ResponseBudget {
    remaining: u64,
}

impl Default for ResponseBudget {
    fn default() -> Self {
        Self::new(RESPONSE_BUDGET)
    }
}

impl ResponseBudget {
    pub(super) const fn new(remaining: u64) -> Self {
        Self { remaining }
    }

    pub(super) const fn remaining_bytes(&self) -> u64 {
        self.remaining
    }

    pub(super) fn charge(&mut self, bytes: u64) -> Result<()> {
        let Some(remaining) = self.remaining.checked_sub(bytes) else {
            self.remaining = 0;
            anyhow::bail!("compiler response expansion exceeds metadata budget");
        };
        self.remaining = remaining;
        Ok(())
    }

    fn charge_path(&mut self, path: &Path) -> Result<()> {
        // Charge even empty and missing files so expansion cannot perform
        // unbounded repeated opens without consuming the request budget.
        self.charge(
            u64::try_from(path.as_os_str().len())?
                .checked_add(size_of::<Metadata>() as u64)
                .context("response path size overflow")?,
        )
    }

    fn open(&mut self, path: &Path) -> Result<(File, Metadata)> {
        self.charge_path(path)?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // A response file is replayable metadata, not a byte stream.
            // Never wait for a writer on a FIFO during compiler classification.
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options.open(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file(),
            "compiler response is not a regular file"
        );
        Ok((file, metadata))
    }

    fn read_opened(&mut self, file: File, metadata: &Metadata) -> Result<Vec<u8>> {
        if metadata.len() > self.remaining {
            self.remaining = 0;
            anyhow::bail!("compiler response exceeds remaining metadata budget");
        }
        let bytes = match sccache_bounded_io::read(file, self.remaining) {
            Ok(bytes) => bytes,
            Err(error) => {
                // A failed bounded read may already have consumed the full
                // allowance. Do not retry it as though nothing was read.
                self.remaining = 0;
                return Err(error.into());
            }
        };
        self.charge(u64::try_from(bytes.len())?)?;
        Ok(bytes)
    }

    pub(super) fn read(&mut self, path: &Path) -> Result<Vec<u8>> {
        let (file, metadata) = self.open(path)?;
        self.read_opened(file, &metadata)
    }

    pub(super) fn charge_argument(&mut self, argument: &OsStr) -> Result<()> {
        let bytes = u64::try_from(argument.len())?
            .checked_add(size_of::<OsString>() as u64)
            .context("response argument size overflow")?;
        self.charge(bytes)
    }

    pub(super) fn push_argument(
        &mut self,
        arguments: &mut Vec<OsString>,
        argument: OsString,
    ) -> Result<()> {
        self.charge_argument(&argument)?;
        arguments.push(argument);
        Ok(())
    }

    pub(super) fn collect_arguments(
        &mut self,
        words: impl IntoIterator<Item = OsString>,
    ) -> Result<Vec<OsString>> {
        let mut arguments = Vec::new();
        for word in words {
            self.push_argument(&mut arguments, word)?;
        }
        Ok(arguments)
    }
}

/// File identity is obtained from the descriptor we read, not a separately
/// canonicalized pathname. Hardlinks and symlinks name the same active file.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum ResponseIdentity {
    File {
        volume: u64,
        id: [u8; 16],
    },
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    Captured(blake3::Hash),
}

#[cfg(unix)]
fn response_identity(metadata: &Metadata) -> ResponseIdentity {
    use std::os::unix::fs::MetadataExt as _;
    ResponseIdentity::File {
        volume: metadata.dev(),
        id: u128::from(metadata.ino()).to_le_bytes(),
    }
}

#[cfg(windows)]
fn response_identity(file: &File) -> Result<ResponseIdentity> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };
    let mut info = FILE_ID_INFO::default();
    // SAFETY: the live file owns the handle, and FileIdInfo writes exactly
    // FILE_ID_INFO into the aligned, initialized output buffer.
    let success = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            u32::try_from(size_of::<FILE_ID_INFO>())?,
        )
    };
    if success == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(ResponseIdentity::File {
        volume: info.VolumeSerialNumber,
        id: info.FileId.Identifier,
    })
}

enum Entry {
    Argument(OsString),
    EndFile(ResponseIdentity),
}

pub(super) struct ResponseFileExpansion {
    pending: Vec<Entry>,
    active: HashSet<ResponseIdentity>,
    budget: ResponseBudget,
}

impl ResponseFileExpansion {
    pub(super) fn new(args: &[OsString]) -> Self {
        Self::with_budget(args, ResponseBudget::default())
    }

    pub(super) fn with_budget(args: &[OsString], budget: ResponseBudget) -> Self {
        Self {
            pending: args.iter().rev().cloned().map(Entry::Argument).collect(),
            active: HashSet::new(),
            budget,
        }
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn into_budget(self) -> ResponseBudget {
        self.budget
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn depth(&self) -> usize {
        self.active.len()
    }

    pub(super) fn next_argument(&mut self) -> Option<OsString> {
        loop {
            match self.pending.pop()? {
                Entry::Argument(arg) => return Some(arg),
                Entry::EndFile(identity) => {
                    self.active.remove(&identity);
                }
            }
        }
    }

    /// Expand a file only when it is not already an active ancestor.
    ///
    /// On false the caller emits its original response directive unchanged,
    /// letting the compiler-specific parser mark the request uncacheable.
    pub(super) fn expand(
        &mut self,
        file: &Path,
        split: impl FnOnce(&[u8], &mut ResponseBudget) -> Result<Vec<OsString>>,
    ) -> bool {
        match self.expand_checked(file, split) {
            Ok(_) => true,
            Err(error) => {
                debug!(
                    "failed to expand response file {}: {error:#}",
                    file.display()
                );
                false
            }
        }
    }

    pub(super) fn expand_checked(
        &mut self,
        path: &Path,
        split: impl FnOnce(&[u8], &mut ResponseBudget) -> Result<Vec<OsString>>,
    ) -> Result<Vec<u8>> {
        let (file, metadata) = self.budget.open(path)?;
        #[cfg(unix)]
        let identity = response_identity(&metadata);
        #[cfg(windows)]
        let identity = response_identity(&file)?;
        ensure!(
            !self.active.contains(&identity),
            "cyclic response file reference"
        );
        let contents = self.budget.read_opened(file, &metadata)?;
        self.push_response(identity, &contents, split)?;
        Ok(contents)
    }

    /// Replay bytes captured in another execution namespace. Identical
    /// active bytes expand to identical cwd-relative directives, so a
    /// content identity detects recursion through captured path aliases
    /// without requiring a file to exist on the planning host.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn expand_captured(
        &mut self,
        path: &Path,
        contents: &[u8],
        split: impl FnOnce(&[u8], &mut ResponseBudget) -> Result<Vec<OsString>>,
    ) -> Result<()> {
        self.budget.charge_path(path)?;
        self.budget.charge(u64::try_from(contents.len())?)?;
        let identity = ResponseIdentity::Captured(blake3::hash(contents));
        self.push_response(identity, contents, split)
    }

    fn push_response(
        &mut self,
        identity: ResponseIdentity,
        contents: &[u8],
        split: impl FnOnce(&[u8], &mut ResponseBudget) -> Result<Vec<OsString>>,
    ) -> Result<()> {
        ensure!(
            !self.active.contains(&identity),
            "cyclic response file reference"
        );
        let arguments = split(contents, &mut self.budget)?;
        self.active.insert(identity);
        self.pending.push(Entry::EndFile(identity));
        self.pending
            .extend(arguments.into_iter().rev().map(Entry::Argument));
        Ok(())
    }
}

/// Form one immutable argument snapshot before classification or hashing.
/// No caller may independently expand response files after this step.
pub(super) fn expand_driver_arguments<'a>(
    arguments: &'a [OsString],
    cwd: &Path,
    dialect: Dialect,
) -> Result<std::borrow::Cow<'a, [OsString]>> {
    use crate::util::OsStrExt as _;
    if !arguments
        .iter()
        .any(|arg| arg.as_encoded_bytes().starts_with(b"@") && arg.len() > 1)
    {
        return Ok(std::borrow::Cow::Borrowed(arguments));
    }
    let mut expanded = Vec::new();
    let mut remaining_files = dialect.max_response_files();
    let mut expansion = ResponseFileExpansion::new(arguments);
    while let Some(argument) = expansion.next_argument() {
        if let Some(path) = argument.split_prefix("@").filter(|path| !path.is_empty()) {
            remaining_files = remaining_files
                .checked_sub(1)
                .context("compiler response-file count limit exceeded")?;
            let path = cwd.join(path);
            drop(
                expansion
                    .expand_checked(&path, |bytes, budget| dialect.words(bytes, budget))
                    .with_context(|| format!("expand compiler response {}", path.display()))?,
            );
        } else {
            expanded.push(argument);
        }
    }
    Ok(std::borrow::Cow::Owned(expanded))
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
// GNU response files support backslash quoting and either quote style.
// Unlike a shell, '#' is not a comment delimiter and there is no expansion.
pub(super) fn gnu_response_words(bytes: &[u8]) -> anyhow::Result<Vec<OsString>> {
    gnu_response_words_bounded(bytes, &mut ResponseBudget::default())
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn gnu_response_words_bounded(
    bytes: &[u8],
    budget: &mut ResponseBudget,
) -> Result<Vec<OsString>> {
    strict_gnu_response_words(bytes, budget, GnuQuoteMode::Joined)
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum GnuQuoteMode {
    Joined,
    Separate,
}

// mold <2.40.3 recognized quotes only at the beginning of a token and
// ended that token at the closing quote. Newer mold joins quoted segments.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn strict_gnu_response_words(
    bytes: &[u8],
    budget: &mut ResponseBudget,
    mode: GnuQuoteMode,
) -> Result<Vec<OsString>> {
    use std::os::unix::ffi::OsStringExt;
    ensure!(!bytes.contains(&0), "NUL in linker response file");
    let mut result = Vec::new();
    let mut word = Vec::new();
    let mut started = false;
    let mut quote = None;
    let mut escaped = false;
    for &byte in bytes {
        if escaped {
            word.push(byte);
            escaped = false;
            started = true;
        } else if byte == b'\\' {
            escaped = true;
            started = true;
        } else if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
                if mode == GnuQuoteMode::Separate {
                    budget.push_argument(
                        &mut result,
                        OsString::from_vec(std::mem::take(&mut word)),
                    )?;
                    started = false;
                }
            } else {
                word.push(byte);
            }
        } else if matches!(byte, b'\'' | b'"') && (!started || mode == GnuQuoteMode::Joined) {
            quote = Some(byte);
            started = true;
        } else if byte.is_ascii_whitespace() || byte == b'\x0b' {
            if started {
                budget.push_argument(&mut result, OsString::from_vec(std::mem::take(&mut word)))?;
                started = false;
            }
        } else {
            word.push(byte);
            started = true;
        }
    }
    anyhow::ensure!(
        !escaped && quote.is_none(),
        "unterminated GNU response-file quoting"
    );
    if started {
        budget.push_argument(&mut result, OsString::from_vec(word))?;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn words(contents: &[u8], budget: &mut ResponseBudget) -> Result<Vec<OsString>> {
        budget.collect_arguments(
            std::str::from_utf8(contents)?
                .split_whitespace()
                .map(OsString::from),
        )
    }

    #[test]
    fn response_budget_counts_repeated_expansions_and_never_admits_a_prefix() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("args.rsp");
        let text = "a".repeat(1500);
        fs::write(&path, &text)?;
        let mut expansion = ResponseFileExpansion::new(&[]);
        expansion.budget = ResponseBudget { remaining: 4096 };
        assert!(expansion.expand(&path, words));
        assert_eq!(expansion.next_argument(), Some(OsString::from(text)));
        assert!(expansion.next_argument().is_none());

        // The same file is individually small enough but the cumulative
        // read and decoded-argument storage cannot fit a second expansion.
        assert!(!expansion.expand(&path, words));
        assert!(expansion.next_argument().is_none());
        let empty = directory.path().join("empty.rsp");
        fs::write(&empty, b"")?;
        assert!(!expansion.expand(&empty, words));
        Ok(())
    }

    #[test]
    fn active_hardlinks_are_cycles_but_completed_file_reuse_is_valid() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let first = directory.path().join("first.rsp");
        let alias = directory.path().join("alias.rsp");
        fs::write(&first, b"@alias.rsp tail")?;
        fs::hard_link(&first, &alias)?;
        let args = [OsString::from("@first.rsp"), OsString::from("@alias.rsp")];
        assert!(expand_driver_arguments(&args, directory.path(), Dialect::GccPosix).is_err());
        fs::write(&first, b"-DVALUE=1")?;
        assert_eq!(
            expand_driver_arguments(&args, directory.path(), Dialect::GccPosix)?.as_ref(),
            ["-DVALUE=1", "-DVALUE=1"].map(OsString::from)
        );
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn response_fifo_is_not_consumed_during_argument_classification() -> Result<()> {
        use rustix::fs::{CWD, Mode, OFlags, mkfifoat, open};
        use std::{sync::mpsc, thread, time::Duration};

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("pipe.rsp");
        mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR)?;
        let args = [OsString::from("@pipe.rsp")];
        thread::scope(|scope| -> Result<()> {
            let (send, receive) = mpsc::channel();
            let cwd = directory.path();
            let args = &args;
            scope.spawn(move || {
                let gcc = expand_driver_arguments(args, cwd, Dialect::GccPosix);
                let rust = super::super::rust_response::expand(args, cwd);
                let _ = send.send((gcc, rust));
            });
            let result = receive.recv_timeout(Duration::from_secs(2));
            if result.is_err() {
                // Rescue a regressed blocking open so the test fails rather
                // than hanging the entire compiler test suite.
                let _writer = open(&path, OFlags::RDWR | OFlags::NONBLOCK, Mode::empty())?;
                drop(receive.recv_timeout(Duration::from_secs(2))?);
            }
            let (gcc, rust) = result?;
            assert!(gcc.is_err());
            assert!(rust.is_err());
            Ok(())
        })?;
        Ok(())
    }
}
