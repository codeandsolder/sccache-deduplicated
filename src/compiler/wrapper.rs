//! Lower only a guarded, terminal launcher invocation into the existing
//! typed C frontend. The observed selection is per request, never memoized.
use crate::build_runtime::{
    ContentId, DiscoveryMode, FileVersion, TreeEntry, TreeManifest, TreePath,
    discovery::ExecBoundary,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{OsStr, OsString},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        process::ExitStatusExt,
    },
    path::{Component, Path, PathBuf},
    process::Command,
};

#[derive(Clone, Debug)]
pub struct SelectedDriver {
    pub invoked: PathBuf,
    argv0: OsString,
    image: PathBuf,
    version: FileVersion,
    digest: ContentId,
}

// The selected invocation is scoped to one admitted compiler request. All
// origin probes must use the same process spelling as the worker, including
// blocking preparation. Unrelated helper executables retain their own argv0.
tokio::task_local! {
    static SELECTED: Option<std::sync::Arc<SelectedDriver>>;
}

pub async fn scope<F: std::future::Future>(driver: Option<SelectedDriver>, future: F) -> F::Output {
    SELECTED
        .scope(driver.map(std::sync::Arc::new), future)
        .await
}

pub(super) fn inherit_blocking<F: FnOnce() -> R, R>(work: F) -> impl FnOnce() -> R {
    let selected = SELECTED.try_with(Clone::clone).unwrap_or_default();
    move || SELECTED.sync_scope(selected, work)
}

pub(super) fn argv0(executable: &OsStr) -> Option<OsString> {
    SELECTED
        .try_with(|driver| {
            driver.as_ref().and_then(|driver| {
                (driver.invoked.as_os_str() == executable && driver.argv0 != executable)
                    .then(|| driver.argv0.clone())
            })
        })
        .ok()
        .flatten()
}

impl SelectedDriver {
    /// Check the live coordinate before compiler discovery. The immutable
    /// package is checked independently, using its manifest rather than a
    /// second read of the executable pathname.
    pub fn verify_live(&self) -> Result<()> {
        ensure!(
            self.invoked.canonicalize()? == self.image
                && FileVersion::from(&std::fs::metadata(&self.invoked)?) == self.version,
            "selected compiler changed after launcher exec"
        );
        Ok(())
    }

    pub(super) fn verify_digest(&self, path: &Path, digest: ContentId) -> Result<()> {
        if path == self.invoked {
            self.verify_live()?;
            ensure!(
                digest == self.digest,
                "selected compiler digest changed after launcher exec"
            );
        }
        Ok(())
    }

    pub(super) fn verify_toolchain(
        &self,
        manifests: &[&TreeManifest],
        environment: Option<&crate::server::shared::installations::PreparedEnvironment>,
        executable: &[u8],
    ) -> Result<()> {
        self.verify_live()?;
        let path = resolve_file(
            manifests,
            environment,
            Path::new(OsStr::from_bytes(executable)),
        )?;
        let digest = if let Some(entry) = manifests
            .iter()
            .find_map(|manifest| manifest.entries.get(&path))
        {
            let entry = match entry {
                TreeEntry::Hardlink(target) => manifests
                    .iter()
                    .find_map(|manifest| manifest.entries.get(target))
                    .context("selected compiler hardlink missing from prepared toolchain")?,
                entry => entry,
            };
            match entry {
                TreeEntry::File { blob, .. } => Some(blob.id),
                _ => None,
            }
        } else if let Some(environment) = environment {
            environment
                .file(&Path::new("/").join(OsStr::from_bytes(path.as_bytes())))?
                .map(|blob| blob.id)
        } else {
            None
        };
        ensure!(
            digest == Some(self.digest),
            "prepared compiler differs from the kernel-selected image"
        );
        Ok(())
    }
}

/// Follow the prepared namespace's symlinks, including symlinked parent
/// directories. Host canonicalization alone does not identify a packaged
/// executable. The manifest has already validated hardlink targets.
fn resolve_file(
    manifests: &[&TreeManifest],
    environment: Option<&crate::server::shared::installations::PreparedEnvironment>,
    executable: &Path,
) -> Result<TreePath> {
    fn components(path: &Path) -> VecDeque<OsString> {
        path.components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name.to_owned()),
                Component::ParentDir => Some("..".into()),
                _ => None,
            })
            .collect()
    }
    ensure!(
        executable.is_absolute(),
        "selected compiler path is relative"
    );
    let mut remaining = components(executable);
    let mut resolved = PathBuf::new();
    let mut links = 0;
    while let Some(part) = remaining.pop_front() {
        if part == ".." {
            resolved.pop();
            continue;
        }
        resolved.push(part);
        let path = TreePath::new(resolved.as_os_str().as_bytes().to_vec())?;
        let entry = manifests
            .iter()
            .find_map(|manifest| manifest.entries.get(&path))
            .or_else(|| environment.and_then(|image| image.entry(path.as_bytes())))
            .context("missing selected compiler path component")?;
        if let TreeEntry::Symlink { target, .. } = entry {
            links += 1;
            ensure!(links <= 40, "selected compiler symlink cycle");
            let target = Path::new(OsStr::from_bytes(target));
            resolved.pop();
            if target.is_absolute() {
                resolved.clear();
            }
            let mut prefix = components(target);
            prefix.append(&mut remaining);
            remaining = prefix;
        } else if !remaining.is_empty() {
            ensure!(
                matches!(entry, TreeEntry::Directory(_)),
                "non-directory selected compiler path component"
            );
        }
    }
    TreePath::new(resolved.as_os_str().as_bytes().to_vec())
}

pub struct LoweredInvocation {
    pub driver: SelectedDriver,
    pub arguments: Vec<OsString>,
    pub cwd: PathBuf,
    pub environment: Vec<(OsString, OsString)>,
    pub output: (Vec<u8>, Vec<u8>),
}

impl LoweredInvocation {
    fn from_boundary(boundary: ExecBoundary, output: (Vec<u8>, Vec<u8>)) -> Result<Self> {
        let ExecBoundary {
            invoked,
            image,
            cwd,
            argv,
            environment,
            guarded_image,
        } = boundary;
        let identity = guarded_image.context("missing guarded compiler identity")?;
        let mut arguments = argv.into_iter();
        let argv0 = arguments
            .next()
            .context("missing selected compiler argv[0]")?;
        // The kernel accepts redundant separators and dot components in
        // execve's filename. The worker manifest requires canonical path
        // components; keep the exact independent argv[0] spelling.
        let invoked: PathBuf = invoked.components().collect();
        let invoked = if invoked
            .components()
            .any(|part| part == Component::ParentDir)
        {
            invoked
                .parent()
                .context("missing selected compiler parent")?
                .canonicalize()?
                .join(
                    invoked
                        .file_name()
                        .context("missing selected compiler filename")?,
                )
        } else {
            invoked
        };
        let driver = SelectedDriver {
            invoked,
            argv0,
            image,
            version: identity.version,
            digest: identity.digest,
        };
        driver.verify_live()?;
        let mut variables = BTreeMap::new();
        for entry in environment {
            let bytes = entry.into_vec();
            let separator = bytes
                .iter()
                .position(|byte| *byte == b'=')
                .context("invalid selected compiler environment")?;
            ensure!(separator > 0, "empty selected compiler environment name");
            let name = OsString::from_vec(bytes[..separator].to_vec());
            let value = OsString::from_vec(bytes[separator + 1..].to_vec());
            ensure!(
                variables.insert(name, value).is_none(),
                "duplicate selected compiler environment name"
            );
        }
        Ok(Self {
            driver,
            arguments: arguments.collect(),
            cwd,
            environment: variables.into_iter().collect(),
            output,
        })
    }
}

/// Run the original argv, not a synthetic compiler query. Rejected probes
/// leave the opaque managed driver path as the authority.
pub async fn select(
    executable: PathBuf,
    arguments: Vec<OsString>,
    cwd: PathBuf,
    environment: Vec<(OsString, OsString)>,
    pool: &tokio::runtime::Handle,
) -> Result<Option<LoweredInvocation>> {
    super::preparation::blocking(pool, move || {
        if crate::build_runtime::executable::script_interpreter(&executable)?.is_none() {
            return Ok(None);
        }
        let private = tempfile::Builder::new()
            .prefix("sccache-launcher-")
            .tempdir()?;
        let mut command = Command::new(executable);
        command
            .current_dir(cwd)
            .env_clear()
            .envs(environment)
            .args(arguments);
        log::debug!(
            "Starting guarded compiler launcher probe: {}",
            command.get_program().to_string_lossy()
        );
        let (output, observations) = super::probe::run(
            command,
            private.path(),
            &BTreeSet::new(),
            None,
            DiscoveryMode::GuardedSelectExecutable,
        )?;
        log::debug!(
            "Guarded compiler launcher probe finished: {}",
            output.status
        );
        ensure!(
            output.status.signal() == Some(libc::SIGKILL),
            "launcher did not reach a terminal exec"
        );
        let boundary = observations
            .exec_boundary
            .context("launcher did not select a compiler")?;
        LoweredInvocation::from_boundary(boundary, (output.stdout, output.stderr)).map(Some)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{BlobRef, TreeMetadata, TreeTimestamp};

    #[test]
    fn selected_compiler_resolves_in_prepared_namespace() -> Result<()> {
        let mut entries = BTreeMap::new();
        for dir in [b"opt".as_slice(), b"opt/bin"] {
            entries.insert(
                TreePath::new(dir.to_vec())?,
                TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
            );
        }
        entries.insert(
            TreePath::new(b"bin".to_vec())?,
            TreeEntry::Symlink {
                target: b"/opt/bin".to_vec(),
                modified: TreeTimestamp::COMPILER,
            },
        );
        entries.insert(
            TreePath::new(b"opt/bin/cc".to_vec())?,
            TreeEntry::Symlink {
                target: b"gcc".to_vec(),
                modified: TreeTimestamp::COMPILER,
            },
        );
        let blob = BlobRef {
            id: ContentId::of(b"compiler"),
            size: 8,
        };
        entries.insert(
            TreePath::new(b"opt/bin/gcc".to_vec())?,
            TreeEntry::File {
                blob,
                metadata: TreeMetadata::compiler_file(0o755),
            },
        );
        let manifest = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries,
        };
        manifest.validate()?;
        assert_eq!(
            resolve_file(&[&manifest], None, Path::new("/bin/cc"))?,
            TreePath::new(b"opt/bin/gcc".to_vec())?
        );
        Ok(())
    }
}
