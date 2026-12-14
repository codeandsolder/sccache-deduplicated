//! Early artifacts are independent immutable tree leases. The compiler's JSON
//! event selects a declared output; its pathname is never opened directly.
use super::{Capture, OutputLocation};
use crate::{
    Artifact, BuildPath, Checkpoint, ExecutionSpec, NativeStore, OutputKind, TreeLease,
    checkpoint::CheckedReader,
};
use anyhow::{Context, Result, ensure};
use rustix::{
    fd::OwnedFd,
    fs::{FileType, fstat, inotify},
    io::Errno,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    mem::MaybeUninit,
    os::unix::{ffi::OsStrExt, fs::FileExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

const MAX_ARTIFACT_LINE: usize = 64 * 1024;

#[derive(serde::Deserialize)]
struct ArtifactMessage<'a> {
    #[serde(rename = "$message_type")]
    kind: &'a str,
    emit: &'a str,
    artifact: std::borrow::Cow<'a, str>,
}

fn artifact_message(line: &[u8]) -> Option<ArtifactMessage<'_>> {
    let message: ArtifactMessage<'_> = serde_json::from_slice(line).ok()?;
    (message.kind == "artifact").then_some(message)
}

/// Remove only internally requested compiler artifact records. Preserve every
/// other byte, including diagnostics longer than a bounded artifact record.
pub(super) fn strip_artifact_messages(file: &File, check: &mut Checkpoint<'_>) -> Result<()> {
    let mut read_offset = 0u64;
    let mut write_offset = 0u64;
    let mut line = Vec::new();
    let mut passthrough = false;
    let mut buffer = [0; 8192];
    let write = |bytes: &[u8], offset: &mut u64| -> Result<()> {
        file.write_all_at(bytes, *offset)?;
        *offset += u64::try_from(bytes.len())?;
        Ok(())
    };
    loop {
        check()?;
        let read = file.read_at(&mut buffer, read_offset)?;
        if read == 0 {
            break;
        }
        read_offset += u64::try_from(read)?;
        for part in buffer[..read].split_inclusive(|&byte| byte == b'\n') {
            let finished = part.ends_with(b"\n");
            if passthrough {
                write(part, &mut write_offset)?;
            } else if line.len() + part.len() > MAX_ARTIFACT_LINE {
                write(&line, &mut write_offset)?;
                line.clear();
                write(part, &mut write_offset)?;
                passthrough = true;
            } else {
                line.extend_from_slice(part);
                if finished {
                    if artifact_message(&line).is_none() {
                        write(&line, &mut write_offset)?;
                    }
                    line.clear();
                }
            }
            if finished {
                passthrough = false;
            }
        }
    }
    write(&line, &mut write_offset)?;
    file.set_len(write_offset)?;
    Ok(())
}

/// An independently pinned snapshot, not evidence of producer success.
/// The tree has one entry, named "blob", containing the exact bytes.
pub struct EarlyArtifact {
    pub name: String,
    pub path: BuildPath,
    pub artifact: Artifact,
    pub lease: Arc<TreeLease>,
}

impl EarlyArtifact {
    /// The exact immutable artifact that a consumer will receive.
    ///
    /// # Errors
    /// The artifact is not a regular file with a declared mode.
    pub fn receipt(&self) -> Result<crate::wire::EarlyArtifactReceipt> {
        let Artifact::File {
            blob,
            mode: Some(mode),
        } = self.artifact
        else {
            anyhow::bail!("invalid early file artifact");
        };
        Ok(crate::wire::EarlyArtifactReceipt {
            name: self.name.clone(),
            blob,
            mode,
        })
    }
}

pub(super) type EarlyApproval<'a> =
    dyn FnMut(&EarlyArtifact, &mut Checkpoint<'_>) -> Result<bool> + 'a;

/// Select the precise declared file outputs eligible for early metadata.
pub struct EarlyArtifactObserver<'a> {
    pub outputs: &'a BTreeSet<String>,
    pub ready: &'a mut dyn FnMut(EarlyArtifact) -> Result<()>,
}

struct Retained {
    artifact: Artifact,
    lease: Arc<TreeLease>,
}

#[derive(Default)]
pub(super) struct VerifiedEarly {
    pub artifacts: BTreeMap<String, Artifact>,
    pub leases: Vec<Arc<TreeLease>>,
}

pub(super) struct EarlyCapture<'a, 'b> {
    requested: BTreeMap<BuildPath, String>,
    retained: BTreeMap<String, Retained>,
    attempted: BTreeSet<String>,
    cwd: &'a Path,
    locations: &'a BTreeMap<String, OutputLocation>,
    store: &'a NativeStore,
    remaining: u64,
    ready: &'b mut dyn FnMut(EarlyArtifact) -> Result<()>,
}

impl<'a, 'b> EarlyCapture<'a, 'b> {
    pub(super) fn new(
        spec: &'a ExecutionSpec,
        locations: &'a BTreeMap<String, OutputLocation>,
        store: &'a NativeStore,
        remaining: u64,
        observer: EarlyArtifactObserver<'b>,
    ) -> Result<Self> {
        let EarlyArtifactObserver { outputs, ready } = observer;
        let requested = outputs
            .iter()
            .map(|name| {
                let output = spec.outputs.get(name).context("unknown early output")?;
                ensure!(
                    output.required && output.kind == OutputKind::File,
                    "early output must be a required file"
                );
                Ok((output.path.clone(), name.clone()))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            requested,
            retained: BTreeMap::new(),
            attempted: BTreeSet::new(),
            cwd: spec.command.cwd.as_path(),
            locations,
            store,
            remaining,
            ready,
        })
    }

    fn line(
        &mut self,
        line: &[u8],
        check: &mut Checkpoint<'_>,
        approve: &mut EarlyApproval<'_>,
    ) -> Result<()> {
        let Some(message) = artifact_message(line) else {
            return Ok(());
        };
        if message.emit != "metadata" {
            return Ok(());
        }
        let Some(path) = absolute_path(self.cwd, Path::new(message.artifact.as_ref())) else {
            return Ok(());
        };
        let Some(name) = self.requested.get(&path) else {
            return Ok(());
        };
        if self.attempted.contains(name) {
            return Ok(());
        }
        check()?;
        let location = self
            .locations
            .get(name)
            .context("missing early output location")?;
        // A notification may be malformed or arrive before a file is ready.
        // Never follow a symlink, nor block opening a special file.
        let Some(file) = location.open(OutputKind::File, false)? else {
            return Ok(());
        };
        let before = fstat(&file)?;
        ensure!(
            FileType::from_raw_mode(before.st_mode) == FileType::RegularFile,
            "early output is not regular"
        );
        let size = u64::try_from(before.st_size)?;
        if size > self.remaining {
            return Ok(());
        }
        let stage = match self.store.reserve_staging(0)?.stage_content(
            CheckedReader::new(file.take(size.saturating_add(1)), check),
            Some(size),
        ) {
            Ok(stage) => stage,
            Err(error)
                if error.is::<crate::StageSpaceExhausted>()
                    || error.is::<crate::StageSpaceTooLarge>()
                    || error.is::<crate::NativeServiceBusy>() =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let blob = stage.reference();
        // Reopen the anchored location: reject a replacement inode, not only
        // changes to the opened file's byte count.
        let Some(after) = location.open(OutputKind::File, false)? else {
            return Ok(());
        };
        crate::source::unchanged(&before, &fstat(&after)?)?;
        ensure!(blob.size == size, "early artifact size changed");
        let mode = before.st_mode & 0o777;
        let artifact = Artifact::File {
            blob,
            mode: Some(mode),
        };
        let manifest = NativeStore::blob_retention_manifest(blob)?;
        let lease = match self.store.publish_tree_pinned(&manifest, vec![stage]) {
            Ok(lease) => Arc::new(lease),
            Err(error)
                if error.is::<crate::StageSpaceExhausted>()
                    || error.is::<crate::StageSpaceTooLarge>()
                    || error.is::<crate::NativeServiceBusy>() =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if lease.open_physical(blob.id)?.1 != self.store.physical_encoding() {
            return Ok(());
        }
        check()?;
        let early = EarlyArtifact {
            name: name.clone(),
            path,
            artifact: artifact.clone(),
            lease: Arc::clone(&lease),
        };
        self.attempted.insert(name.clone());
        if !approve(&early, check)? {
            return Ok(());
        }
        (self.ready)(early)?;
        self.remaining -= size;
        self.retained
            .insert(name.clone(), Retained { artifact, lease });
        Ok(())
    }

    /// The published result must contain exactly what speculative consumers
    /// saw. Rehash final bytes (without compressing them again) and reuse the
    /// pinned CAS file. This also catches a producer replacing an output.
    pub(super) fn finish(
        self,
        capture: &mut Capture,
        check: &mut Checkpoint<'_>,
    ) -> Result<VerifiedEarly> {
        let mut verified = VerifiedEarly::default();
        for (name, retained) in self.retained {
            let Artifact::File { blob, mode } = retained.artifact else {
                anyhow::bail!("early artifact is not a file");
            };
            let file = self.locations[&name]
                .open(OutputKind::File, true)?
                .context("missing final early output")?;
            let before = fstat(&file)?;
            ensure!(
                FileType::from_raw_mode(before.st_mode) == FileType::RegularFile,
                "final early output is not regular"
            );
            ensure!(
                mode == Some(before.st_mode & 0o777) && u64::try_from(before.st_size)? == blob.size,
                "early artifact changed before producer completion"
            );
            ensure!(
                blob.size <= capture.remaining,
                "native result byte limit exceeded"
            );
            let final_blob = crate::source::hash_file(&file, &before, check)?;
            blob.verify(final_blob)
                .context("early artifact bytes changed before producer completion")?;
            // Content ingested by this capture uses the canonical encoding.
            let (file, encoding) = retained.lease.open_physical(blob.id)?;
            ensure!(
                encoding == capture.encoding,
                "early artifact encoding mismatch"
            );
            capture
                .files
                .entry(blob.id)
                .or_insert_with(|| Arc::new(file));
            capture.remaining -= blob.size;
            verified
                .artifacts
                .insert(name, Artifact::File { blob, mode });
            verified.leases.push(retained.lease);
        }
        Ok(verified)
    }
}

fn absolute_path(cwd: &Path, path: &Path) -> Option<BuildPath> {
    let path = cwd.join(path);
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Normal(_) => result.push(component),
            Component::CurDir => {}
            Component::ParentDir if result.pop() => {}
            _ => return None,
        }
    }
    BuildPath::new(result.as_os_str().as_bytes().to_vec()).ok()
}

/// Watch the existing stderr spool. Inotify wakes the same poll as the
/// child pidfd; no extra polling thread, stderr pipe or backpressure.
pub(super) struct MetadataEvents {
    pub(super) watch: OwnedFd,
    position: u64,
    line: Vec<u8>,
    discard: bool,
}

impl MetadataEvents {
    pub(super) fn new(stderr: &File) -> Result<Self> {
        let watch = inotify::init(inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC)?;
        inotify::add_watch(
            &watch,
            crate::source::descriptor_path(stderr),
            inotify::WatchFlags::MODIFY,
        )?;
        Ok(Self {
            watch,
            position: 0,
            line: Vec::new(),
            discard: false,
        })
    }

    pub(super) fn drain(
        &mut self,
        stderr: &File,
        capture: &mut EarlyCapture<'_, '_>,
        check: &mut Checkpoint<'_>,
        approve: &mut EarlyApproval<'_>,
    ) -> Result<()> {
        // Drain/coalesce notifications first. Concurrent writes after this
        // drain remain visible to the next poll.
        let mut events = [MaybeUninit::uninit(); 4096];
        let mut reader = inotify::Reader::new(&self.watch, &mut events);
        loop {
            check()?;
            match reader.next() {
                Err(Errno::WOULDBLOCK) => break,
                Ok(_) | Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
        // Snapshot the available extent so a verbose compiler cannot starve
        // the pidfd/lease checks. Positional reads never disturb stderr's
        // shared write cursor or its later diagnostic capture.
        let end = stderr.metadata()?.len();
        let mut buffer = [0; 8192];
        while self.position < end {
            check()?;
            let limit = usize::try_from((end - self.position).min(buffer.len() as u64))?;
            let read = stderr.read_at(&mut buffer[..limit], self.position)?;
            if read == 0 {
                break;
            }
            self.position += u64::try_from(read)?;
            for &byte in &buffer[..read] {
                if byte == b'\n' {
                    if !self.discard {
                        capture.line(&self.line, check, approve)?;
                    }
                    self.line.clear();
                    self.discard = false;
                } else if !self.discard {
                    // Enough for any Linux pathname even JSON-escaped. Long
                    // diagnostics are preserved in stderr, not buffered here.
                    if self.line.len() == MAX_ARTIFACT_LINE {
                        self.line.clear();
                        self.discard = true;
                    } else {
                        self.line.push(byte);
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CommandSpec, ContentId, ExecutionRoot, OutputSpec, TreeMetadata, TreeRecipe};
    use std::{
        io::Write,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    fn fixture(root: &Path) -> Result<(ExecutionSpec, BTreeMap<String, OutputLocation>)> {
        let path = BuildPath::new(root.join("lib.rmeta").as_os_str().as_bytes().to_vec())?;
        let spec = ExecutionSpec {
            unkeyed_environment: std::collections::BTreeSet::new(),
            late_link: None,
            runtime_dependencies: crate::wire::RuntimeDependencies::Static,
            incremental_auxiliary: None,
            rust_argument_offset: None,
            incremental_toolchain: None,
            early_outputs: std::collections::BTreeSet::new(),
            compiler_result: None,
            working_inputs: BTreeSet::new(),
            working_producer: None,
            scratch: BTreeSet::new(),
            platform: ContentId::of(b"early fixture"),
            root: ExecutionRoot {
                id: crate::TreeId([0; 32]),
                recipe: TreeRecipe::union(
                    TreeMetadata::COMPILER_DIRECTORY,
                    [crate::TreeId([0; 32])],
                ),
            },
            mounts: BTreeMap::new(),
            command: CommandSpec {
                address_space: crate::AddressSpaceLayout::Inherited,
                argv0: None,
                umask: 0o022,
                stdin: None,
                executable: BuildPath::new(b"/bin/sh".to_vec())?,
                arguments: Vec::new(),
                cwd: BuildPath::new(root.as_os_str().as_bytes().to_vec())?,
                environment: BTreeMap::new(),
            },
            outputs: BTreeMap::from([(
                "metadata".into(),
                OutputSpec {
                    path,
                    kind: OutputKind::File,
                    required: true,
                },
            )]),
        };
        let locations = BTreeMap::from([(
            "metadata".into(),
            OutputLocation {
                directory: File::open(root)?,
                relative: "lib.rmeta".into(),
                baseline: None,
                previous_file: None,
            },
        )]);
        Ok((spec, locations))
    }

    fn capture_buffer(root: &Path, encoding: crate::BlobEncoding) -> Capture {
        Capture {
            files: BTreeMap::new(),
            staged: BTreeMap::new(),
            budget: None,
            encoding,
            remaining: 4096,
            scratch: root.to_path_buf(),
        }
    }

    fn assert_original(artifact: &EarlyArtifact) -> Result<()> {
        let Artifact::File { blob, .. } = artifact.artifact else {
            anyhow::bail!("expected file");
        };
        let mut bytes = Vec::new();
        artifact.lease.open_blob(blob.id)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"original");
        assert_eq!(blob.id, ContentId::of(b"original"));
        Ok(())
    }

    // Child cannot terminate until the consumer has opened the leased bytes.
    // This exercises actual notification wakeup, not merely a post-exit parse.
    #[test]
    fn metadata_event_releases_immutable_bytes_before_process_exit() -> Result<()> {
        for (after, outcome) in [
            ("printf object > object.o", "success"),
            ("printf changed! > lib.rmeta", "mutation"),
            ("exit 7", "failure"),
        ] {
            let temp = tempfile::tempdir()?;
            let root = temp.path();
            let store = NativeStore::open(&root.join("store"))?;
            let (spec, locations) = fixture(root)?;
            let stderr = tempfile::tempfile_in(root)?;
            let script = format!(
                r#"
                printf original > lib.rmeta
                printf '%s\n' '{{"$message_type":"artifact","emit":"metadata","artifact":"not-declared.rmeta"}}' >&2
                printf '%s' '{{"$message_type":"artifact","emit":"metadata",' >&2
                printf '%s\n' '"artifact":"./lib.rmeta"}}' >&2
                read -r signal || exit 9
                test "$signal" = release || exit 10
                printf '%s\n' '{{"$message_type":"artifact","emit":"metadata","artifact":"lib.rmeta"}}' >&2
                {after}
            "#
            );
            let mut child = super::super::RunningChild(
                Command::new("/bin/sh")
                    .current_dir(root)
                    .args(["-c", &script])
                    .stdin(Stdio::piped())
                    .stderr(stderr.try_clone()?)
                    .stdout(Stdio::null())
                    .spawn()?,
            );
            let mut release = child.0.stdin.take().context("missing release pipe")?;
            let mut observed = None;
            let mut ready = |artifact: EarlyArtifact| -> Result<()> {
                ensure!(observed.is_none(), "duplicate early event");
                assert_eq!(artifact.path, spec.outputs["metadata"].path);
                assert_original(&artifact)?;
                observed = Some(artifact);
                release.write_all(b"release\n")?;
                release.flush()?;
                Ok(())
            };
            let outputs = BTreeSet::from(["metadata".into()]);
            let mut early = EarlyCapture::new(
                &spec,
                &locations,
                &store,
                4096,
                EarlyArtifactObserver {
                    outputs: &outputs,
                    ready: &mut ready,
                },
            )?;
            let status = child.wait(
                Instant::now() + Duration::from_secs(5),
                &stderr,
                Some(&mut early),
                &mut || Ok(()),
            )?;
            let mut final_capture = capture_buffer(root, store.physical_encoding());
            match outcome {
                "success" => {
                    assert!(status.success());
                    let verified = early.finish(&mut final_capture, &mut || Ok(()))?;
                    assert_eq!(verified.artifacts.len(), 1);
                    assert_eq!(verified.leases.len(), 1);
                    assert!(final_capture.staged.is_empty(), "metadata compressed again");
                    assert_eq!(
                        verified.artifacts["metadata"],
                        observed.as_ref().context("no early event")?.artifact
                    );
                    assert_eq!(final_capture.remaining, 4096 - 8);
                }
                "mutation" => {
                    assert!(status.success());
                    let result = early.finish(&mut final_capture, &mut || Ok(()));
                    assert!(result.is_err_and(|error| {
                        error.to_string().contains("early artifact bytes changed")
                    }));
                }
                _ => {
                    assert_eq!(status.code(), Some(7));
                    drop(early);
                }
            }
            // The producer can fail or mutate its own output without changing
            // the independent lease received by the consumer.
            let observed = observed.context("no early event")?;
            assert_original(&observed)?;
            assert!(stderr.metadata()?.len() > 0);
        }
        Ok(())
    }

    #[test]
    fn internal_artifact_records_do_not_change_user_diagnostics() -> Result<()> {
        let file = tempfile::tempfile()?;
        let artifact = b"{\"$message_type\":\"artifact\",\"artifact\":\"/out/lib.rmeta\",\"emit\":\"metadata\"}\n";
        let diagnostic = b"{\"$message_type\":\"diagnostic\",\"message\":\"warning\"}\n";
        let mut long = vec![b'x'; MAX_ARTIFACT_LINE + 9000];
        long.push(b'\n');
        let mut original = [
            artifact.as_slice(),
            diagnostic,
            &long,
            artifact,
            b"trailing",
        ]
        .concat();
        file.write_all_at(&original, 0)?;
        strip_artifact_messages(&file, &mut || Ok(()))?;
        original.clear();
        (&file).read_to_end(&mut original)?;
        assert_eq!(
            original,
            [diagnostic.as_slice(), &long, b"trailing"].concat()
        );
        Ok(())
    }

    #[test]
    fn notification_does_not_authorize_undeclared_or_symlink_outputs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let store = NativeStore::open(&root.join("store"))?;
        let (spec, locations) = fixture(root)?;
        std::fs::write(root.join("unrelated"), b"unrelated data")?;
        std::os::unix::fs::symlink("unrelated", root.join("lib.rmeta"))?;
        let outputs = BTreeSet::from(["metadata".into()]);
        let mut ready =
            |_: EarlyArtifact| -> Result<()> { anyhow::bail!("unexpected notification") };
        let mut early = EarlyCapture::new(
            &spec,
            &locations,
            &store,
            4096,
            EarlyArtifactObserver {
                outputs: &outputs,
                ready: &mut ready,
            },
        )?;
        early.line(
            br#"{"$message_type":"artifact","emit":"metadata","artifact":"unrelated"}"#,
            &mut || Ok(()),
            &mut |_, _| Ok(true),
        )?;
        early.line(
            br#"{"$message_type":"artifact","emit":"link","artifact":"lib.rmeta"}"#,
            &mut || Ok(()),
            &mut |_, _| Ok(true),
        )?;
        assert!(
            early
                .line(
                    br#"{"$message_type":"artifact","emit":"metadata","artifact":"lib.rmeta"}"#,
                    &mut || Ok(()),
                    &mut |_, _| Ok(true)
                )
                .is_err()
        );
        Ok(())
    }
}
