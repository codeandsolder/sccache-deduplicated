//! Reuse the preprocessor output and dependency-file writes while its
//! observed input identities and lookup results remain unchanged.
use super::discovery::DiscoveryPaths;
use crate::{
    build_runtime::DiscoveryMode,
    server::activity::{IntervalKind, TraceInterval},
};
use anyhow::Result;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::OsString,
    path::{Path, PathBuf},
    process::Output,
};

#[derive(Clone)]
pub(super) enum Executables {
    Installed(std::sync::Arc<crate::server::shared::installations::ManagedEnvironment>),
    Discovered(HashSet<PathBuf>),
}

impl Executables {
    pub(super) fn contains(&self, path: &Path) -> bool {
        match self {
            Self::Installed(environment) => environment.file(path).is_ok_and(|blob| blob.is_some()),
            Self::Discovered(paths) => path.canonicalize().is_ok_and(|path| paths.contains(&path)),
        }
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn generation(&self) -> Option<crate::build_runtime::TreeId> {
        match self {
            Self::Installed(environment) => Some(environment.id()),
            Self::Discovered(_) => None,
        }
    }
}

#[derive(Clone)]
pub(super) struct Policy {
    pub(super) executables: Executables,
    pub(super) native_target: Option<crate::build_runtime::ContentId>,
}

pub(super) struct Query<'a> {
    pub(super) executable: &'a Path,
    pub(super) arguments: &'a [OsString],
    pub(super) cwd: &'a Path,
    pub(super) environment: &'a BTreeMap<OsString, OsString>,
    pub(super) private: &'a Path,
    pub(super) excluded: &'a BTreeSet<PathBuf>,
    pub(super) stdin: Option<&'a [u8]>,
    pub(super) phase: IntervalKind,
    pub(super) depfile: Option<PathBuf>,
}

impl Query<'_> {
    fn ordinary(&self) -> Result<(Output, DiscoveryPaths)> {
        let _interval = TraceInterval::new(self.phase);
        DiscoveryPaths::query_native(
            self.executable,
            self.arguments,
            self.cwd,
            self.environment,
            self.private,
            self.excluded,
            self.stdin,
            DiscoveryMode::NormalizeAndObserve,
        )
    }

    pub(super) fn run(&self, policy: Option<&Policy>) -> Result<(Output, DiscoveryPaths)> {
        #[cfg(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(policy) = policy
            && self.eligible()
        {
            if let Some(memo) = super::preparation::probe_memo() {
                return self.retained(policy, &memo);
            }
            return self.closed_ordinary();
        }
        let _ = policy;
        self.ordinary()
    }
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod retained {
    use super::{DiscoveryPaths, Policy, Query};
    use crate::{
        build_runtime::{
            ContentId, DiscoveryMode, FileVersion, QueryControl, discovery::ProbeWitness,
        },
        server::activity::TraceInterval,
        server::shared::probe_artifact::{self, ArtifactUpdate, Offer},
    };
    use anyhow::{Result, ensure};
    use serde::{Deserialize, Serialize};
    use std::{
        collections::BTreeMap,
        fs::{self, File},
        io::Write as _,
        os::unix::{fs::MetadataExt as _, process::ExitStatusExt as _},
        path::{Path, PathBuf},
        process::Output,
    };

    #[derive(Serialize, Deserialize)]
    struct Observation {
        witness: ProbeWitness,
        paths: DiscoveryPaths,
        status: i32,
        #[serde(with = "serde_bytes")]
        stdout: Vec<u8>,
        #[serde(with = "serde_bytes")]
        stderr: Vec<u8>,
        writes: BTreeMap<PathBuf, Vec<u8>>,
        destination: Option<OutputDestination>,
    }

    // Borrow the captured streams rather than duplicate large translations.
    #[derive(Serialize)]
    struct Publication<'a> {
        witness: &'a ProbeWitness,
        paths: &'a DiscoveryPaths,
        status: i32,
        #[serde(with = "serde_bytes")]
        stdout: &'a [u8],
        #[serde(with = "serde_bytes")]
        stderr: &'a [u8],
        writes: BTreeMap<PathBuf, Vec<u8>>,
        destination: Option<OutputDestination>,
    }

    struct PublicationInput<'a> {
        witness: Option<ProbeWitness>,
        output: &'a Output,
        writes: BTreeMap<PathBuf, Vec<u8>>,
        destination: Result<Option<OutputDestination>>,
    }

    /// The output may be missing on the next invocation. Bind the parent
    /// directory and leaf spelling, rather than the old output inode.
    /// Never replay into a reselected directory or an alias of an input.
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct OutputDestination {
        parent: PathBuf,
        device: u64,
        inode: u64,
    }

    impl OutputDestination {
        fn capture(path: &Path) -> Result<Self> {
            regular_output(path)?;
            let parent = path
                .parent()
                .ok_or_else(|| anyhow::anyhow!("depfile has no parent"))?
                .canonicalize()?;
            let metadata = fs::metadata(&parent)?;
            ensure!(metadata.is_dir(), "depfile parent is not a directory");
            Ok(Self {
                parent,
                device: metadata.dev(),
                inode: metadata.ino(),
            })
        }

        fn matches(&self, path: &Path) -> bool {
            Self::capture(path).is_ok_and(|current| current == *self)
        }

        fn replay(&self, path: &Path, bytes: &[u8], witness: &ProbeWitness) -> Result<()> {
            use rustix::fs::{Mode, OFlags, open, openat};
            ensure!(self.matches(path), "depfile destination changed");
            let parent = open(
                &self.parent,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let parent = fs::File::from(parent);
            let meta = parent.metadata()?;
            ensure!(
                meta.dev() == self.device && meta.ino() == self.inode,
                "depfile parent changed during open"
            );
            let leaf = path
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("missing depfile filename"))?;
            // Opening without truncation lets us verify the descriptor's
            // identity, link count and independence before changing bytes.
            let mut file = fs::File::from(openat(
                &parent,
                leaf,
                OFlags::WRONLY
                    | OFlags::CREATE
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
                Mode::from_bits_truncate(0o666),
            )?);
            let meta = file.metadata()?;
            let current = fs::symlink_metadata(path)?;
            ensure!(
                meta.is_file()
                    && meta.nlink() == 1
                    && current.dev() == meta.dev()
                    && current.ino() == meta.ino()
                    && self.matches(path)
                    && !witness.contains_inode(FileVersion::from(&meta)),
                "depfile aliases an input or changed during open"
            );
            file.set_len(0)?;
            file.write_all(bytes)?;
            Ok(())
        }
    }

    fn known(paths: &DiscoveryPaths, policy: &Policy) -> bool {
        !paths.executed_files.is_empty()
            && paths
                .executed_files
                .iter()
                .all(|path| policy.executables.contains(path))
    }

    fn regular_output(path: &Path) -> Result<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) => ensure!(
                meta.is_file() && meta.nlink() == 1,
                "depfile is not an ordinary independent file"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    impl Query<'_> {
        fn closed_command(&self) -> std::process::Command {
            let mut command = super::super::process_command(self.executable);
            command
                .current_dir(self.cwd)
                .env_clear()
                .envs(self.environment)
                .args(self.arguments);
            crate::build_runtime::discovery::close_inherited_on_exec(&mut command);
            command
        }

        pub(super) fn closed_ordinary(&self) -> Result<(Output, DiscoveryPaths)> {
            let _interval = TraceInterval::new(self.phase);
            let (output, observed) = super::super::probe::run(
                self.closed_command(),
                self.private,
                self.excluded,
                self.stdin,
                DiscoveryMode::NormalizeAndObserve,
            )?;
            Ok((output, DiscoveryPaths::from_runtime(observed)))
        }

        pub(super) fn eligible(&self) -> bool {
            !self.environment.iter().any(|(name, value)| {
                    !value.is_empty()
                        && matches!(
                            name.to_str(),
                            Some(
                                "LD_PRELOAD"
                                    | "LD_AUDIT"
                                    | "CCC_OVERRIDE_OPTIONS"
                                    | "DEPENDENCIES_OUTPUT"
                                    | "SUNPRO_DEPENDENCIES"
                                    | "GCC_COMPARE_DEBUG"
                            )
                        )
                })
                // System-wide preload can run code without an explicit
                // LD_PRELOAD or driver extension in the caller's command.
                && fs::symlink_metadata("/etc/ld.so.preload")
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                && !super::super::c_driver_environment::opaque_driver_extension(self.arguments)
                && self
                    .depfile
                    .as_ref()
                    .is_none_or(|path| regular_output(path).is_ok())
        }

        fn effects_match(&self, writes: &BTreeMap<PathBuf, Vec<u8>>, success: bool) -> bool {
            if !success && writes.is_empty() {
                return true;
            }
            self.depfile.as_ref().map_or(writes.is_empty(), |path| {
                writes.len() == 1 && writes.contains_key(path)
            })
        }

        fn current(
            &self,
            observation: &Observation,
            policy: &Policy,
            control: &QueryControl<'_>,
        ) -> Result<bool> {
            let destination_matches = match (&observation.destination, &self.depfile) {
                (Some(destination), Some(path)) => destination.matches(path),
                (None, None) => true,
                _ => false,
            };
            Ok(destination_matches
                && self.effects_match(
                    &observation.writes,
                    std::process::ExitStatus::from_raw(observation.status).success(),
                )
                && known(&observation.paths, policy)
                && (observation.stdout.len() as u64)
                    .saturating_add(observation.stderr.len() as u64)
                    <= control.output_limit
                && observation.witness.validate_in(self.cwd, control)?)
        }

        fn reuse(
            &self,
            candidate: probe_artifact::Artifact,
            policy: &Policy,
            control: &QueryControl<'_>,
        ) -> Result<Option<(Output, DiscoveryPaths)>> {
            use crate::server::activity::IntervalKind;
            let observation: Observation = {
                let _interval = TraceInterval::new(IntervalKind::CPreprocessingMemoDecode);
                candidate.decode(&mut || control.check())?
            };
            let _interval = TraceInterval::new(IntervalKind::CPreprocessingMemoValidate);
            if !self.current(&observation, policy, control)? {
                return Ok(None);
            }
            control.check()?;
            for (path, bytes) in &observation.writes {
                observation
                    .destination
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("missing depfile destination"))?
                    .replay(path, bytes, &observation.witness)?;
            }
            Ok(Some((
                Output {
                    status: std::process::ExitStatus::from_raw(observation.status),
                    stdout: observation.stdout,
                    stderr: observation.stderr,
                },
                observation.paths,
            )))
        }

        fn publish(
            &self,
            observed: PublicationInput<'_>,
            paths: &DiscoveryPaths,
            policy: &Policy,
            control: &QueryControl<'_>,
        ) -> Result<Option<File>> {
            let Some(witness) = observed.witness else {
                return Ok(None);
            };
            if observed.output.status.code().is_none()
                || !known(paths, policy)
                || !self.effects_match(&observed.writes, observed.output.status.success())
                || !witness.validate_in(self.cwd, control)?
            {
                return Ok(None);
            }
            let destination = observed.destination?;
            for (path, bytes) in &observed.writes {
                regular_output(path)?;
                if !destination
                    .as_ref()
                    .is_some_and(|destination| destination.matches(path))
                    || witness.contains_inode(FileVersion::from(&fs::metadata(path)?))
                    || fs::read(path)? != *bytes
                {
                    return Ok(None);
                }
            }
            let file = probe_artifact::encode(&Publication {
                witness: &witness,
                paths,
                status: observed.output.status.into_raw(),
                stdout: &observed.output.stdout,
                stderr: &observed.output.stderr,
                writes: observed.writes,
                destination,
            })?;
            Ok(Some(file))
        }

        fn cold(
            &self,
            policy: &Policy,
            control: &QueryControl<'_>,
        ) -> Result<((Output, DiscoveryPaths), ArtifactUpdate)> {
            control.check()?;
            let destination = self
                .depfile
                .as_ref()
                .map(|path| OutputDestination::capture(path))
                .transpose();
            let command = self.closed_command();
            let mut excluded = self.excluded.clone();
            excluded.extend(self.depfile.iter().cloned());
            let (output, mut observed) = {
                let _interval = TraceInterval::new(self.phase);
                crate::build_runtime::discovery::query(
                    command,
                    self.private,
                    &excluded,
                    self.stdin,
                    DiscoveryMode::NormalizeAndWitness,
                    control,
                )?
            };
            let witness = observed.probe_witness.take();
            let writes = std::mem::take(&mut observed.output_writes);
            let paths = DiscoveryPaths::from_runtime(observed);
            let publication = self.publish(
                PublicationInput {
                    witness,
                    output: &output,
                    writes,
                    destination,
                },
                &paths,
                policy,
                control,
            );
            let update = match publication {
                Ok(Some(file)) => ArtifactUpdate::Publish(file),
                Ok(None) => ArtifactUpdate::Discard,
                Err(error) => {
                    debug!("source preprocessing observation not retained: {error:#}");
                    ArtifactUpdate::Discard
                }
            };
            Ok(((output, paths), update))
        }

        pub(super) fn retained(
            &self,
            policy: &Policy,
            memo: &super::super::probe_memo::ProbeMemo,
        ) -> Result<(Output, DiscoveryPaths)> {
            let key = sccache_binary_codec::encoding().digest(
                b"c-source-preprocessing-observation-v2",
                &(
                    self.executable,
                    super::super::invocation_argv0(self.executable.as_os_str()),
                    self.arguments,
                    policy.native_target,
                    policy.executables.generation(),
                    self.cwd,
                    self.environment,
                    self.stdin.map(ContentId::of),
                    self.excluded,
                    &self.depfile,
                ),
            );
            let Ok(key) = key else {
                return self.closed_ordinary();
            };
            let _interval =
                TraceInterval::new(crate::server::activity::IntervalKind::CPreprocessingMemo);
            super::super::preparation::with_discovery_control(|control| {
                memo.artifact(key, |offer| {
                    let Offer::Retained(candidate) = offer else {
                        return Ok((self.closed_ordinary()?, ArtifactUpdate::Discard));
                    };
                    if let Some(candidate) = candidate {
                        match self.reuse(candidate, policy, control) {
                            Ok(Some(result)) => return Ok((result, ArtifactUpdate::Keep)),
                            Ok(None) => {}
                            Err(error) => {
                                debug!("source preprocessing observation unavailable: {error:#}");
                            }
                        }
                    }
                    self.cold(policy, control)
                })
            })
        }
    }
}
