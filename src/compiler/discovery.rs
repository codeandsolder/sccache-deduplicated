//! Capture successful filesystem probes made by native tool queries.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Output,
};

use crate::build_runtime::DiscoveryMode;
use anyhow::{Context, Result, ensure};

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct DiscoveryPaths {
    pub files: BTreeSet<PathBuf>,
    pub opened_files: BTreeSet<PathBuf>,
    pub directories: BTreeSet<PathBuf>,
    pub executed_files: BTreeSet<PathBuf>,
    pub interpreter_files: BTreeSet<PathBuf>,
    pub first_followup_exec: Option<PathBuf>,
    // A validated proof is a qualification of these observations, not part
    // of their semantic identity (e.g. comparing alternate compiler clocks).
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[serde(skip)]
    pub(super) proof: Option<std::sync::Arc<crate::build_runtime::discovery::ProbeWitness>>,
}

impl PartialEq for DiscoveryPaths {
    fn eq(&self, other: &Self) -> bool {
        self.files == other.files
            && self.opened_files == other.opened_files
            && self.directories == other.directories
            && self.executed_files == other.executed_files
            && self.interpreter_files == other.interpreter_files
            && self.first_followup_exec == other.first_followup_exec
    }
}
impl Eq for DiscoveryPaths {}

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

/// Stop before the first executable invoked by a helper's version-only query
/// runs any userspace code.
/// Keep the exact executed spelling: canonicalizing a symlink would lose
/// the alias required by the worker's subsequent executable lookup.
pub(super) fn selected_child_executable(
    helper: &Path,
    arguments: &[OsString],
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    private: &Path,
) -> Result<PathBuf> {
    let mut arguments = arguments.to_vec();
    arguments.extend([
        "--version".into(),
        "-o".into(),
        private.join("version-output").into_os_string(),
    ]);
    let mut environment = environment.clone();
    environment.insert("TMPDIR".into(), private.as_os_str().to_owned());
    let (output, observed) = DiscoveryPaths::query_native(
        helper,
        &arguments,
        cwd,
        &environment,
        private,
        &BTreeSet::new(),
        None,
        DiscoveryMode::SelectExecutable,
    )?;
    // Successful selection deliberately terminates the launcher before
    // the selected linker runs. A normal exit without a boundary is not
    // a selection, regardless of its status.
    let selected = observed.first_followup_exec.with_context(|| {
        format!(
            "helper did not execute a linker: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    ensure!(
        !private.join("version-output").exists(),
        "linker version query produced an output artifact"
    );
    Ok(selected)
}

impl DiscoveryPaths {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn from_runtime(observed: crate::build_runtime::discovery::DiscoveryPaths) -> Self {
        Self {
            files: observed.files,
            opened_files: observed.opened_files,
            directories: observed.directories,
            executed_files: observed.executed_files,
            interpreter_files: observed.interpreter_files,
            first_followup_exec: observed.exec_boundary.map(|boundary| boundary.invoked),
            proof: None,
        }
    }

    /// Combine actual frontend observations from complementary metadata
    /// queries. Neither query alone describes the complete AST producer.
    pub(super) fn extend(&mut self, other: Self) {
        #[cfg(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            self.proof = None;
        }
        self.files.extend(other.files);
        self.opened_files.extend(other.opened_files);
        self.directories.extend(other.directories);
        self.executed_files.extend(other.executed_files);
        self.interpreter_files.extend(other.interpreter_files);
        if self.first_followup_exec.is_none() {
            self.first_followup_exec = other.first_followup_exec;
        }
    }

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
            let mut command = crate::compiler::process_command(executable);
            command
                .current_dir(cwd)
                .env_clear()
                .envs(environment)
                .args(arguments);
            let (output, observed) = super::probe::run(command, private, excluded, stdin, mode)?;
            Ok((output, Self::from_runtime(observed)))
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
        Self::query_native(
            executable,
            arguments,
            cwd,
            environment,
            private,
            &BTreeSet::new(),
            stdin,
            DiscoveryMode::Observe,
        )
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
    #[ignore = "requires Linux ptrace and seccomp support"]
    fn linker_trace_preserves_executed_alias() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let private = root.join("private");
        fs::create_dir(&private)?;
        let alias = root.join("z-linker alias");
        symlink("/usr/bin/true", &alias)?;
        symlink("/usr/bin/true", root.join("a-second"))?;
        let args = ["-c".into(), "'./z-linker alias'; exec ./a-second".into()];
        let environment = BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]);
        assert_eq!(
            selected_child_executable(Path::new("/bin/sh"), &args, root, &environment, &private)?,
            alias
        );
        let args = ["-c".into(), "exit 0".into()];
        assert!(
            selected_child_executable(Path::new("/bin/sh"), &args, root, &environment, &private)
                .is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires Linux ptrace and system tools"]
    fn trace_observes_metadata_only_files_and_actual_caller_environment() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let private = root.join("private");
        let project = root.join("project");
        fs::create_dir(&private)?;
        fs::create_dir_all(project.join("child"))?;
        let sidecar = project.join("child/sidecar");
        fs::write(&sidecar, b"observed only through metadata")?;
        fs::File::open(&sidecar)?.set_times(
            fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(12345)),
        )?;
        fs::write(project.join("unrelated"), b"not observed")?;
        let environment = BTreeMap::from([
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
            ("TMPDIR".into(), "/declared-probe-temp".into()),
        ]);
        let arguments = ["-c", r#"cd child; /usr/bin/stat -c '%Y' sidecar; printf '%s' "$TMPDIR"; printf 'generated' > output"#].map(OsString::from);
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
        assert_eq!(output.stdout, b"12345\n/declared-probe-temp");
        assert!(observed.files.contains(&sidecar), "{:?}", observed.files);
        assert!(!observed.opened_files.contains(&sidecar));
        assert!(!observed.files.contains(&project.join("unrelated")));
        assert!(!observed.files.contains(&project.join("child/output")));
        Ok(())
    }

    #[test]
    #[ignore = "requires Linux ptrace and seccomp support"]
    fn physical_observations_preserve_read_write_aliases_and_exclude_transients() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let private = root.join("private");
        fs::create_dir(&private)?;
        for name in ["shared", "output", "metadata", "private/scratch"] {
            fs::write(root.join(name), b"input")?;
        }
        symlink("shared", root.join("alias"))?;
        symlink("output", root.join("output-alias"))?;
        symlink("private/scratch", root.join("scratch"))?;
        let args = [
            "-c",
            r"
            /usr/bin/stat output >/dev/null
            printf changed > output-alias
            exec 3<>alias
            /usr/bin/stat shared metadata scratch >/dev/null
            exec 4<shared
            printf temporary > transient
            exec 5<transient
            /usr/bin/rm transient
        ",
        ]
        .map(OsString::from);
        let (output, paths) = DiscoveryPaths::query_in_environment(
            Path::new("/bin/sh"),
            &args,
            &root,
            &BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]),
            &private,
            None,
        )?;
        ensure!(
            output.status.success(),
            "fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let local = |paths: &BTreeSet<PathBuf>| {
            paths
                .iter()
                .filter(|path| path.starts_with(&root))
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            local(&paths.files),
            BTreeSet::from([root.join("shared"), root.join("metadata")])
        );
        assert_eq!(
            local(&paths.opened_files),
            BTreeSet::from([root.join("shared")])
        );
        Ok(())
    }
}
