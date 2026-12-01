//! Capture successful filesystem probes made by native tool queries.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{Seek, Write},
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use anyhow::{Context, Result, ensure};

#[derive(Default)]
pub(super) struct DiscoveryPaths {
    pub files: BTreeSet<PathBuf>,
    pub opened_files: BTreeSet<PathBuf>,
    pub directories: BTreeSet<PathBuf>,
}

fn hex_path(value: &str) -> Result<PathBuf> {
    let (chunks, remainder) = value.as_bytes().as_chunks::<4>();
    ensure!(remainder.is_empty(), "invalid strace hexadecimal path");
    let bytes = chunks
        .iter()
        .map(|chunk| {
            ensure!(&chunk[..2] == b"\\x", "invalid strace path escape");
            Ok(u8::from_str_radix(std::str::from_utf8(&chunk[2..])?, 16)?)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

fn path_from_call(line: &str, cwd: &Path) -> Result<Option<PathBuf>> {
    let Some((call, _)) = line.rsplit_once(" = ") else {
        return Ok(None);
    };
    // Writable files are not input discovery. Access(F_OK) and stat probes
    // are retained, except for declared output paths at the caller.
    if call.contains("O_WRONLY") || call.contains("O_RDWR") || call.contains("O_CREAT") {
        return Ok(None);
    }
    let Some((prefix, rest)) = call.split_once('"') else {
        return Ok(None);
    };
    let encoded = rest.split_once('"').context("incomplete strace path")?.0;
    let path = hex_path(encoded)?;
    if path.is_absolute() {
        return Ok(Some(path));
    }
    let base = if let Some((_, rest)) = prefix.split_once('<') {
        let encoded = rest
            .split_once('>')
            .context("incomplete strace directory annotation")?
            .0;
        // strace annotates pipes, sockets, and other anonymous descriptors
        // as non-path objects. They cannot name a filesystem input.
        if !encoded.starts_with("\\x2f") {
            return Ok(None);
        }
        // Anonymous temporary descriptors can carry the literal (deleted)
        // suffix after the escaped filename.
        let encoded = encoded.strip_suffix("(deleted)").unwrap_or(encoded);
        Some(hex_path(encoded.trim_end())?)
    } else {
        None
    };
    if path.as_os_str().is_empty() {
        return Ok(base);
    }
    Ok(Some(base.as_deref().unwrap_or(cwd).join(path)))
}

/// Observe the first executable invoked by a helper's version-only query.
/// Keep the exact executed spelling: canonicalizing a symlink would lose
/// the alias required by the worker's subsequent executable lookup.
pub(super) fn selected_child_executable(
    helper: &Path,
    arguments: &[OsString],
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    private: &Path,
) -> Result<PathBuf> {
    let trace = private.join("linker-execs");
    let output = Command::new("/usr/bin/strace")
        .current_dir(cwd)
        .env_clear()
        .envs(environment)
        .env("TMPDIR", private)
        .args([
            "-f",
            "-qq",
            "-xx",
            "-s",
            "0",
            "-e",
            "trace=execve",
            "-e",
            "status=successful",
            "-o",
        ])
        .arg(&trace)
        .arg("--")
        .arg(helper)
        .args(arguments)
        .arg("--version")
        .arg("-o")
        .arg(private.join("version-output"))
        .output()
        .context("trace selected linker version query")?;
    ensure!(
        output.status.success(),
        "linker selection query failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(
        !private.join("version-output").exists(),
        "linker version query produced an output artifact"
    );
    first_child_executable(&fs::read_to_string(trace)?, cwd)
}

fn first_child_executable(trace: &str, cwd: &Path) -> Result<PathBuf> {
    let mut executables = trace
        .lines()
        .filter(|line| line.contains("execve("))
        .map(|line| {
            path_from_call(line, cwd).and_then(|path| path.context("missing executable trace path"))
        });
    executables.next().context("missing helper execution")??;
    executables
        .next()
        .context("helper did not execute a linker")?
}

impl DiscoveryPaths {
    pub(super) fn query(
        executable: &Path,
        arguments: &[OsString],
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
        private: &Path,
        stdin: Option<&[u8]>,
    ) -> Result<(Output, Self)> {
        // Each query gets its own trace files. Planning and dependency
        // queries share a private TMPDIR, but never consume stale traces.
        let traces = tempfile::Builder::new()
            .prefix("discovery-")
            .tempdir_in(private)?;
        let mut command = Command::new("/usr/bin/strace");
        command.current_dir(cwd).env_clear().envs(environment)
            .env("TMPDIR", private)
            .args(["-ff", "-qq", "-y", "-xx", "-s", "0",
                "-e", "trace=open,openat,openat2,stat,statx,newfstatat,access,faccessat,faccessat2,readlink,readlinkat",
                "-e", "status=successful", "-o"])
            .arg(traces.path().join("query-reads"))
            .arg("--").arg(executable).args(arguments);
        // Replay the caller's exact stdin. A temporary anonymous descriptor
        // avoids pipe backpressure for multi-megabyte source streams.
        if let Some(bytes) = stdin {
            let mut source = tempfile::tempfile_in(private)?;
            source.write_all(bytes)?;
            source.rewind()?;
            command.stdin(source);
        } else {
            command.stdin(Stdio::piped());
        }
        let output = command.output().context("trace native tool discovery")?;
        let mut paths = Self::default();
        for entry in fs::read_dir(traces.path())? {
            let entry = entry?;
            if !entry
                .file_name()
                .to_string_lossy()
                .starts_with("query-reads.")
            {
                continue;
            }
            for line in fs::read_to_string(entry.path())?.lines() {
                let Some(path) = path_from_call(line, cwd)? else {
                    continue;
                };
                if path.starts_with(private)
                    || ["/proc", "/sys", "/dev"]
                        .iter()
                        .any(|root| path.starts_with(root))
                    || path == Path::new("/etc/ld.so.cache")
                {
                    continue;
                }
                let Ok(metadata) = fs::metadata(&path) else {
                    continue;
                };
                if metadata.is_file() {
                    let call = line.split_once('(').map_or("", |(name, _)| name);
                    if ["open", "openat", "openat2"]
                        .iter()
                        .any(|name| call == *name)
                    {
                        paths.opened_files.insert(path.clone());
                    }
                    paths.files.insert(path);
                } else if metadata.is_dir() {
                    paths.directories.insert(path);
                }
            }
        }
        Ok((output, paths))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linker_trace_preserves_executed_alias() -> Result<()> {
        let trace = concat!(
            "10 execve(\"\\x2f\\x63\\x32\", [...], 0x123) = 0\n",
            "11 execve(\"\\x2f\\x75\\x73\\x72\\x2f\\x62\\x69\\x6e\\x2f\\x6c\\x64\", [...], 0x123) = 0\n",
        );
        assert_eq!(
            first_child_executable(trace, Path::new("/caller"))?,
            Path::new("/usr/bin/ld")
        );
        assert!(first_child_executable("", Path::new("/caller")).is_err());
        Ok(())
    }

    #[test]
    fn trace_paths_preserve_directory_relative_and_escaped_names() -> Result<()> {
        let cwd = Path::new("/caller");
        assert_eq!(
            path_from_call(
                r#"newfstatat(3<\x2f\x67\x63\x63>, "\x63\x72\x74\x20\x6f", {}, 0) = 0"#,
                cwd
            )?,
            Some("/gcc/crt o".into())
        );
        assert_eq!(
            path_from_call(r#"access("\x2f\x61\x62", F_OK) = 0"#, cwd)?,
            Some("/ab".into())
        );
        assert!(path_from_call(r#"openat(AT_FDCWD, "\x61", O_WRONLY) = 3"#, cwd)?.is_none());
        assert!(
            path_from_call(
                r#"newfstatat(1<pipe:[123]>, "", {}, AT_EMPTY_PATH) = 0"#,
                cwd
            )?
            .is_none()
        );
        assert_eq!(
            path_from_call(r#"newfstatat(3<\x2f\x61>, "", {}, AT_EMPTY_PATH) = 0"#, cwd)?,
            Some("/a".into())
        );
        Ok(())
    }
}
