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

use crate::build_runtime::DiscoveryMode;
use anyhow::{Context, Result, ensure};

#[derive(Default)]
pub(super) struct DiscoveryPaths {
    pub files: BTreeSet<PathBuf>,
    pub opened_files: BTreeSet<PathBuf>,
    pub directories: BTreeSet<PathBuf>,
    pub executed_files: BTreeSet<PathBuf>,
    pub interpreter_files: BTreeSet<PathBuf>,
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

fn descriptor_path(annotation: &str) -> Result<Option<PathBuf>> {
    let Some((_, rest)) = annotation.split_once('<') else {
        return Ok(None);
    };
    let encoded = rest
        .split_once('>')
        .context("incomplete strace descriptor annotation")?
        .0;
    // Pipes, sockets, and anonymous descriptors have no filesystem path.
    // A deleted object cannot be reconstructed by reopening its former name.
    if !encoded.starts_with("\\x2f") || encoded.ends_with("(deleted)") {
        return Ok(None);
    }
    Ok(Some(hex_path(encoded)?))
}

fn path_from_call(line: &str, cwd: &Path) -> Result<Option<PathBuf>> {
    let Some((call, _)) = line.rsplit_once(" = ") else {
        return Ok(None);
    };
    let name = call.split_once('(').map_or("", |(name, _)| name);
    let Some((prefix, rest)) = call.split_once('"') else {
        // fstat can observe an inherited or O_PATH descriptor without
        // ever spelling its filename in the syscall arguments.
        return if name == "fstat" {
            descriptor_path(call)
        } else {
            Ok(None)
        };
    };
    let encoded = rest.split_once('"').context("incomplete strace path")?.0;
    let path = hex_path(encoded)?;
    if path.is_absolute() {
        return Ok(Some(path));
    }
    let base = descriptor_path(prefix)?;
    if path.as_os_str().is_empty() {
        return Ok(base);
    }
    if base.is_none() && prefix.contains('<') {
        return Ok(None);
    }
    Ok(Some(base.as_deref().unwrap_or(cwd).join(path)))
}

fn writable_open(call: &str) -> bool {
    call.contains("O_WRONLY")
        || call.contains("O_RDWR")
        || call.contains("O_CREAT")
        || call.contains("O_TRUNC")
        || call.contains("O_TMPFILE")
}

fn virtual_path(path: &Path) -> bool {
    ["/proc", "/sys", "/dev"]
        .iter()
        .any(|root| path.starts_with(root))
        || path == Path::new("/etc/ld.so.cache")
}

#[derive(Default)]
struct TraceAccess {
    observed: bool,
    opened: bool,
    writable: bool,
}

/// The textual trace is collected after the query exits. Resolve each distinct
/// spelling once across all tracee files, preserving independent read opens and
/// writable aliases for the final output exclusion.
#[derive(Default)]
struct TraceObservations(BTreeMap<OsString, TraceAccess>);

impl TraceObservations {
    fn collect(&mut self, trace: &str, cwd: &Path, private: &Path) -> Result<()> {
        for line in trace.lines() {
            let Some(path) = path_from_call(line, cwd)? else {
                continue;
            };
            if path.starts_with(private) || virtual_path(&path) {
                continue;
            }
            let call = line.split_once('(').map_or("", |(name, _)| name);
            let opened = matches!(call, "open" | "openat" | "openat2");
            let access = self.0.entry(path.into_os_string()).or_default();
            if opened && writable_open(line) {
                access.writable = true;
            } else {
                access.observed = true;
                access.opened |= opened;
            }
        }
        Ok(())
    }

    fn resolve(self, private: &Path) -> Result<DiscoveryPaths> {
        let mut paths = DiscoveryPaths::default();
        let mut writable = BTreeSet::new();
        for (spelling, access) in self.0 {
            let path = PathBuf::from(spelling);
            let Ok(resolved) = path.canonicalize() else {
                continue;
            };
            if resolved.starts_with(private) || virtual_path(&resolved) {
                continue;
            }
            if access.observed {
                let metadata = fs::metadata(&resolved)?;
                if metadata.is_file() {
                    if access.opened {
                        paths.opened_files.insert(path.clone());
                    }
                    paths.files.insert(path.clone());
                } else if metadata.is_dir() {
                    paths.directories.insert(path.clone());
                }
            }
            if access.writable {
                writable.insert(path);
                writable.insert(resolved);
            }
        }
        // A probe's own output must not become an immutable input merely
        // because it queried the metadata of a writable fd. Keep independently
        // opened read inputs even if another tracee wrote the same spelling.
        paths
            .files
            .retain(|path| !writable.contains(path) || paths.opened_files.contains(path));
        Ok(paths)
    }
}

/// The worker mounts its own /dev/null after the immutable input root. Its
/// contents are always empty, and its original path is part of the command.
/// Do not apply this rule to other devices, FIFOs or arbitrary aliases.
pub(super) fn sandbox_null_input(path: &Path) -> Result<bool> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

    if path != Path::new("/dev/null") {
        return Ok(false);
    }
    let metadata = fs::metadata(path)?;
    ensure!(
        metadata.file_type().is_char_device() && metadata.rdev() == libc::makedev(1, 3),
        "compiler input /dev/null is not the Linux null device"
    );
    Ok(true)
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
            "--seccomp-bpf",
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
        let mut environment = environment.clone();
        environment.insert("TMPDIR".into(), private.as_os_str().to_owned());
        Self::query_in_environment(executable, arguments, cwd, &environment, private, stdin)
    }

    /// The native driver's planning query retains physical metadata while
    /// observing the actual executable chain.
    pub(super) fn query_driver(
        executable: &Path,
        arguments: &[OsString],
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
        private: &Path,
    ) -> Result<(Output, Self)> {
        let mut environment = environment.clone();
        environment.insert("TMPDIR".into(), private.as_os_str().to_owned());
        Self::query_native(
            executable,
            arguments,
            cwd,
            &environment,
            private,
            &BTreeSet::new(),
            None,
            DiscoveryMode::Observe,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "query metadata policy is independent of the exact invocation and output exclusions"
    )]
    pub(super) fn query_native(
        executable: &Path,
        arguments: &[OsString],
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
        private: &Path,
        excluded: &BTreeSet<PathBuf>,
        stdin: Option<&[u8]>,
        mode: DiscoveryMode,
    ) -> Result<(Output, Self)> {
        #[cfg(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let mut command = Command::new(executable);
            command
                .current_dir(cwd)
                .env_clear()
                .envs(environment)
                .args(arguments);
            let (timeout, output_limit, cancellation) = super::preparation::discovery_limits();
            let control = crate::build_runtime::discovery::QueryControl {
                deadline: std::time::Instant::now()
                    .checked_add(timeout)
                    .context("invalid discovery timeout")?,
                output_limit,
                cancelled: &|| cancellation.is_cancelled(),
            };
            let (output, observed) = crate::build_runtime::discovery::query(
                command, private, excluded, stdin, mode, &control,
            )?;
            Ok((
                output,
                Self {
                    files: observed.files,
                    opened_files: observed.opened_files,
                    directories: observed.directories,
                    executed_files: observed.executed_files,
                    interpreter_files: observed.interpreter_files,
                },
            ))
        }
        #[cfg(not(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let _ = (
                executable,
                arguments,
                cwd,
                environment,
                private,
                excluded,
                stdin,
                mode,
            );
            anyhow::bail!("unsupported native compiler discovery host ABI")
        }
    }

    /// Trace source-level observations without changing the caller-visible
    /// environment. In particular TMPDIR may be read by opaque compiler code.
    pub(super) fn query_in_environment(
        executable: &Path,
        arguments: &[OsString],
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
        private: &Path,
        stdin: Option<&[u8]>,
    ) -> Result<(Output, Self)> {
        Self::query_with_tracee_environment(
            executable,
            arguments,
            cwd,
            environment,
            private,
            stdin,
            &[],
        )
    }

    /// Diagnostic overrides belong to the traced process, not to strace
    /// itself (which would otherwise inject its own loader diagnostics).
    pub(super) fn query_with_tracee_environment(
        executable: &Path,
        arguments: &[OsString],
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
        private: &Path,
        stdin: Option<&[u8]>,
        tracee_environment: &[&str],
    ) -> Result<(Output, Self)> {
        // Each query gets its own trace files. Planning and dependency
        // queries share a private TMPDIR, but never consume stale traces.
        let traces = tempfile::Builder::new()
            .prefix("discovery-")
            .tempdir_in(private)?;
        let mut command = Command::new("/usr/bin/strace");
        command.current_dir(cwd).env_clear().envs(environment)
            .args(["--seccomp-bpf", "-ff", "-qq", "-y", "-xx", "-s", "0",
                "-e", "trace=open,openat,openat2,stat,lstat,statx,newfstatat,fstat,access,faccessat,faccessat2,readlink,readlinkat",
                "-e", "status=successful", "-o"])
            .arg(traces.path().join("query-reads"));
        for value in tracee_environment {
            command.args(["-E", value]);
        }
        command.arg("--").arg(executable).args(arguments);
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
        let mut observations = TraceObservations::default();
        let private = private.canonicalize()?;
        for entry in fs::read_dir(traces.path())? {
            let entry = entry?;
            if !entry
                .file_name()
                .to_string_lossy()
                .starts_with("query-reads.")
            {
                continue;
            }
            observations.collect(&fs::read_to_string(entry.path())?, cwd, &private)?;
        }
        Ok((output, observations.resolve(&private)?))
    }

    /// Response-file staging belongs to the probe, not the program.
    pub(super) fn exclude_scratch(&mut self, scratch: &Path) {
        let root = scratch
            .canonicalize()
            .unwrap_or_else(|_| scratch.to_owned());
        let keep = |path: &PathBuf| {
            !path.starts_with(scratch) && !path.canonicalize().is_ok_and(|p| p.starts_with(&root))
        };
        self.files.retain(keep);
        self.opened_files.retain(keep);
        self.directories.retain(keep);
        self.executed_files.retain(keep);
        self.interpreter_files.retain(keep);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_sandbox_null_path_is_a_special_source() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let regular = temp.path().join("empty");
        fs::write(&regular, [])?;
        let alias = temp.path().join("null-alias");
        std::os::unix::fs::symlink("/dev/null", &alias)?;
        assert!(sandbox_null_input(Path::new("/dev/null"))?);
        assert!(!sandbox_null_input(Path::new("/dev/zero"))?);
        assert!(!sandbox_null_input(&regular)?);
        assert!(!sandbox_null_input(&alias)?);
        Ok(())
    }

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
    #[ignore = "requires Linux strace and system tools"]
    fn trace_observes_metadata_only_files_and_actual_caller_environment() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let private = root.join("private");
        let project = root.join("project");
        fs::create_dir(&private)?;
        fs::create_dir_all(project.join("child"))?;
        let sidecar = project.join("child/sidecar");
        fs::write(&sidecar, b"observed only through metadata")?;
        fs::write(project.join("unrelated"), b"not observed")?;
        let environment = BTreeMap::from([
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
            ("TMPDIR".into(), "/declared-probe-temp".into()),
        ]);
        let arguments = ["-c", r#"cd child; /usr/bin/stat sidecar >/dev/null; printf '%s' "$TMPDIR"; printf 'generated' > output"#].map(OsString::from);
        let (output, observed) = DiscoveryPaths::query_in_environment(
            Path::new("/bin/sh"),
            &arguments,
            &project,
            &environment,
            &private,
            None,
        )?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"/declared-probe-temp");
        assert!(observed.files.contains(&sidecar), "{:?}", observed.files);
        assert!(!observed.opened_files.contains(&sidecar));
        assert!(!observed.files.contains(&project.join("unrelated")));
        assert!(!observed.files.contains(&project.join("child/output")));
        Ok(())
    }

    #[test]
    fn trace_observations_coalesce_repeated_paths_and_preserve_read_write_aliases() -> Result<()> {
        use std::{
            fmt::Write as _,
            os::unix::{ffi::OsStrExt, fs::symlink},
        };

        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let private = root.join("private");
        fs::create_dir(&private)?;
        let shared = root.join("shared");
        let alias = root.join("alias");
        let output = root.join("output");
        let output_alias = root.join("output-alias");
        let metadata = root.join("metadata");
        let scratch_alias = root.join("scratch");
        for file in [&shared, &output, &metadata, &private.join("scratch")] {
            fs::write(file, [])?;
        }
        symlink(&shared, &alias)?;
        symlink(&output, &output_alias)?;
        symlink(private.join("scratch"), &scratch_alias)?;
        let encoded = |path: &Path| -> Result<String> {
            let mut value = String::new();
            for byte in path.as_os_str().as_bytes() {
                write!(value, "\\x{byte:02x}")?;
            }
            Ok(value)
        };
        let open = |path: &Path, flags: &str| -> Result<String> {
            Ok(format!(
                "openat(AT_FDCWD, \"{}\", {flags}) = 3\n",
                encoded(path)?
            ))
        };
        let stat = |path: &Path| -> Result<String> {
            Ok(format!(
                "newfstatat(AT_FDCWD, \"{}\", {{}}, 0) = 0\n",
                encoded(path)?
            ))
        };
        let mut first = String::new();
        for _ in 0..32 {
            first.push_str(&open(&alias, "O_RDWR")?);
            first.push_str(&stat(&shared)?);
            first.push_str(&open(&output_alias, "O_WRONLY")?);
            first.push_str(&stat(&output)?);
            first.push_str(&stat(&metadata)?);
            first.push_str(&stat(&root)?);
            first.push_str(&stat(&scratch_alias)?);
        }
        let mut observations = TraceObservations::default();
        observations.collect(&first, &root, &private)?;
        assert_eq!(observations.0.len(), 7);
        observations.collect(&open(&shared, "O_RDONLY")?, &root, &private)?;
        assert_eq!(observations.0.len(), 7);
        let paths = observations.resolve(&private)?;
        assert_eq!(paths.files, BTreeSet::from([shared.clone(), metadata]));
        assert_eq!(paths.opened_files, BTreeSet::from([shared]));
        assert_eq!(paths.directories, BTreeSet::from([root]));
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
        assert!(writable_open(r#"openat(AT_FDCWD, "\x61", O_WRONLY) = 3"#));
        assert_eq!(
            path_from_call(r"fstat(3<\x2f\x61>, {}) = 0", cwd)?,
            Some("/a".into())
        );
        assert!(path_from_call(r"fstat(3<\x2f\x61 (deleted)>, {}) = 0", cwd)?.is_none());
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
