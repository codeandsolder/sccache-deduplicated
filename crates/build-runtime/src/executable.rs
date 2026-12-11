//! Kernel executable-format dependencies shared by discovery and toolchain packaging.
use anyhow::{Context, Result, ensure};
use object::read::elf::ProgramHeader;
use std::{
    ffi::OsStr,
    fs,
    io::Read,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

/// Read the exact interpreter spelling embedded in the installed ELF image,
/// not a guessed system loader name or the canonicalized interpreter path.
///
/// # Errors
/// Returns an error for an invalid interpreter segment or unsupported format.
pub fn elf_interpreter<'data, R: object::read::ReadRef<'data>>(
    file: &object::File<'data, R>,
    data: R,
) -> Result<Option<PathBuf>> {
    let segment = match file {
        object::File::Elf32(elf) => elf
            .elf_program_headers()
            .iter()
            .find(|header| header.p_type(elf.endian()) == object::elf::PT_INTERP)
            .map(|header| header.data(elf.endian(), data)),
        object::File::Elf64(elf) => elf
            .elf_program_headers()
            .iter()
            .find(|header| header.p_type(elf.endian()) == object::elf::PT_INTERP)
            .map(|header| header.data(elf.endian(), data)),
        _ => anyhow::bail!("unsupported installed executable format"),
    };
    segment
        .map(|data| {
            let bytes = data.map_err(|()| anyhow::anyhow!("invalid ELF interpreter segment"))?;
            let path = bytes
                .strip_suffix(b"\0")
                .context("unterminated ELF interpreter")?;
            ensure!(
                !path.is_empty() && !path.contains(&0),
                "invalid ELF interpreter path"
            );
            Ok(PathBuf::from(OsStr::from_bytes(path)))
        })
        .transpose()
}

/// Linux `binfmt_script` reads the first `BINPRM_BUF_SIZE` bytes. Only spaces
/// and tabs delimit the interpreter name; the rest of the line is an
/// optional single argument, not shell syntax.
///
/// # Errors
/// Returns an error if the file cannot be read or its shebang is malformed.
pub fn script_interpreter(path: &Path) -> Result<Option<PathBuf>> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};
    use std::os::fd::AsRawFd as _;

    // Pin the executable before inspecting its kind. A FIFO/device replacing
    // the pathname must not be opened for reading by compiler detection.
    let pinned = open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
    ensure!(
        FileType::from_raw_mode(fstat(&pinned)?.st_mode) == FileType::RegularFile,
        "executable is not a regular file"
    );
    let procfd = format!("/proc/self/fd/{}", pinned.as_raw_fd());
    script_interpreter_reader(fs::File::open(procfd)?)
}

pub(crate) fn script_interpreter_reader(reader: impl Read) -> Result<Option<PathBuf>> {
    let mut prefix = Vec::new();
    reader.take(256).read_to_end(&mut prefix)?;
    shebang_interpreter(&prefix)
}

pub(crate) fn shebang_interpreter(prefix: &[u8]) -> Result<Option<PathBuf>> {
    let Some(line) = prefix.strip_prefix(b"#!") else {
        return Ok(None);
    };
    let line = line
        .split(|byte| matches!(byte, b'\n' | 0))
        .next()
        .unwrap_or_default();
    let name = line
        .split(|byte| matches!(byte, b' ' | b'\t'))
        .find(|part| !part.is_empty())
        .context("missing shebang interpreter")?;
    Ok(Some(PathBuf::from(OsStr::from_bytes(name))))
}
