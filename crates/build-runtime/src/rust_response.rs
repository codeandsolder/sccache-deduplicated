//! Lossless lowering of logical Rust arguments to process argv.
use anyhow::{Context, Result, bail};
use std::{
    ffi::{OsStr, OsString},
    path::Path,
};

/// Determine whether the compiler argv needs response-file lowering.
///
/// Keep the process comfortably below Bubblewrap's argument ceiling and
/// platform exec limits. Local discovery and worker execution use the same
/// lossless representation.
#[must_use = "the caller must lower arguments when required"]
pub fn needs_response_file<'a>(arguments: impl ExactSizeIterator<Item = &'a [u8]>) -> bool {
    if arguments.len() >= 4096 {
        return true;
    }
    let mut bytes = 0_usize;
    for argument in arguments {
        bytes = bytes.saturating_add(argument.len()).saturating_add(1);
        if bytes >= 128 * 1024 || argument.starts_with(b"@") {
            return true;
        }
    }
    false
}

/// Recognize the managed Clippy driver by its executable name.
#[must_use = "the managed driver has a distinct metadata contract"]
pub fn is_native_clippy_driver(executable: &Path) -> bool {
    executable
        .file_stem()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.eq_ignore_ascii_case("sccache-clippy-driver"))
}

/// Recognize both stock and managed Clippy driver names.
#[must_use = "Clippy needs its raw driver controls"]
pub fn is_clippy_driver(executable: &Path) -> bool {
    is_native_clippy_driver(executable)
        || executable
            .file_stem()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.eq_ignore_ascii_case("clippy-driver"))
}

/// Clippy reads these controls before rustc expands response files. The
/// managed Clippy driver additionally removes its metadata operand at that point.
/// Keep the original raw option and separated value together, including
/// occurrences after other options (the driver scans the raw argv).
fn driver_visible(executable: &Path, arguments: &[OsString]) -> Vec<bool> {
    let mut visible = vec![false; arguments.len()];
    if !is_clippy_driver(executable) {
        return visible;
    }
    if arguments.first().and_then(|arg| Path::new(arg).file_stem()) == Some(OsStr::new("rustc")) {
        visible[0] = true;
    }
    for (index, arg) in arguments.iter().enumerate() {
        let Some(arg) = arg.to_str() else { continue };
        let (key, value) = arg
            .split_once('=')
            .map_or((arg, None), |(key, value)| (key, Some(value)));
        if matches!(
            key,
            "--cap-lints" | "--force-warn" | "--print" | "--sysroot" | "--sccache-clippy-metadata"
        ) {
            visible[index] = true;
            if value.is_none() && index + 1 < visible.len() {
                visible[index + 1] = true;
            }
        } else if matches!(
            arg,
            "--rustc"
                | "--version"
                | "-V"
                | "-vV"
                | "--help"
                | "-h"
                | "--sccache-clippy-metadata-version"
        ) {
            visible[index] = true;
        }
    }
    visible
}

/// Encode contiguous argument groups using rustc's plain response files.
///
/// Preserve arguments the driver observes directly and those that cannot
/// be represented on one line. An emitter returns the
/// actual @file operand: local scratch paths or content-addressed worker paths.
///
/// # Errors
/// Returns an error for unrepresentable arguments or failed file creation.
pub fn encode(
    executable: &Path,
    arguments: &[OsString],
    mut emit: impl FnMut(Vec<u8>) -> Result<OsString>,
) -> Result<Vec<OsString>> {
    let visible = driver_visible(executable, arguments);
    let mut prepared = Vec::new();
    let mut contents = Vec::new();
    let mut flush = |contents: &mut Vec<u8>, prepared: &mut Vec<OsString>| -> Result<()> {
        if !contents.is_empty() {
            prepared.push(emit(std::mem::take(contents))?);
        }
        Ok(())
    };
    for (index, argument) in arguments.iter().enumerate() {
        let text = argument.to_str().context("Rust argument must be Unicode")?;
        if visible[index] || text.contains('\n') || text.ends_with('\r') {
            if text.starts_with('@') {
                bail!(
                    "Cannot encode literal @ argument that must remain visible on the Rust command line"
                );
            }
            flush(&mut contents, &mut prepared)?;
            prepared.push(argument.clone());
        } else {
            contents.extend_from_slice(text.as_bytes());
            contents.push(b'\n');
        }
    }
    flush(&mut contents, &mut prepared)?;
    Ok(prepared)
}
