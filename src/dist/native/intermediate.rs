//! Session filesystem IPC. Only local tokens and exact content identities
//! cross the existing daemon connection.
use crate::{
    build_runtime::{
        Artifact, ContentId, ExecutionSpec, OutputKind, ReferenceBlobProvider, RegistryProjection,
        ResultManifest, RetainedPackage, TreeEntry,
        intermediate_fs::{
            IntermediateContent, IntermediateReference, RegistryPublisher, attach_intermediate,
            create_intermediate, intermediate_session,
        },
        materialize_tree,
        wire::{EarlyArtifactReceipt, Ticket},
    },
    client::{ServerConnection, connect_to_server},
    protocol::{TransferReply, TransferRequest},
};
use anyhow::{Context, Result, ensure};

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Cursor, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

fn connection() -> Result<ServerConnection> {
    connect_to_server(&crate::commands::get_addr())
        .context("connect to managed intermediate daemon")
}

/// Authorize late retained inputs without locking an active action exchange.
pub(crate) fn authorize_blobs(
    session: Ticket,
    blobs: &[crate::build_runtime::BlobRef],
) -> Result<()> {
    let mut connection = connection()?;
    for batch in blobs.chunks(crate::protocol::MAX_INTERMEDIATE_AUTHORIZATION_BLOBS) {
        ensure!(
            matches!(
                connection.transfer(TransferRequest::IntermediateAuthorize {
                    session,
                    blobs: batch.to_vec(),
                })?,
                TransferReply::Ack
            ),
            "unexpected intermediate authorization response"
        );
    }
    Ok(())
}

/// Verified content provider for one private build namespace.
pub struct Content {
    session: Ticket,
    packages: Mutex<BTreeMap<ContentId, u64>>,
}

/// Request owner-derived identities through the existing authenticated daemon.
/// The caller must establish the exact linker role of every original.
///
/// # Errors
/// Invalid or expired local session, or invalid projection reply.
pub fn project_archives(
    session: Ticket,
    originals: Vec<crate::build_runtime::BlobRef>,
) -> Result<Vec<crate::build_runtime::OwnerProjection>> {
    let count = originals.len();
    let TransferReply::IntermediateProjected(outcomes) = connection()?
        .transfer(TransferRequest::IntermediateProjectArchives { session, originals })?
    else {
        anyhow::bail!("unexpected archive projection reply");
    };
    ensure!(
        outcomes.len() == count,
        "invalid archive projection response count"
    );
    Ok(outcomes)
}

impl Content {
    /// Resolve and pin a registry package through the managed daemon, then
    /// atomically publish its private source tree without copying file data.
    ///
    /// # Errors
    /// Invalid source identity, unavailable package, expired lease or I/O error.
    pub fn project_package(
        &self,
        locator: &super::PackageLocator,
        offline: bool,
        destination: &Path,
        stem: &str,
        registry: &RegistryPublisher,
    ) -> Result<Option<RegistryProjection>> {
        locator.validate()?;
        let mut connection = connection()?;
        let TransferReply::ReadStarted(length) =
            connection.transfer(TransferRequest::IntermediatePackage {
                session: self.session,
                identity: locator.identity,
                upstream: locator.upstream.clone(),
                path: locator.path.clone(),
                offline,
            })?
        else {
            anyhow::bail!("unexpected package tree reply");
        };
        let Some(length) = length else {
            return Ok(None);
        };
        let mut reader = RetainedReader::started(connection, length);
        let package: RetainedPackage =
            sccache_binary_codec::encoding().decode_from(&mut reader, length)?;
        ensure!(reader.unread() == 0, "trailing package tree metadata");
        ensure!(
            locator
                .expected_size
                .is_none_or(|size| size == package.receipt.source.size),
            "incorrect original package length"
        );
        let projection = RegistryProjection::new(
            destination.join(stem),
            self.session,
            package,
            locator.identity,
            stem,
        )?;
        let verified = projection.verified();
        {
            // The daemon already authorized every member of this exact
            // package closure. No per-file IPC round trips during projection.
            let mut retained = self
                .packages
                .lock()
                .map_err(|_| anyhow::anyhow!("package authorization map poisoned"))?;
            ensure!(
                verified
                    .blobs()
                    .iter()
                    .all(|(id, size)| retained.get(id).is_none_or(|old| old == size)),
                "conflicting package content length"
            );
            retained.extend(verified.blobs().iter().map(|(&id, &size)| (id, size)));
        }
        registry.publish(&projection)?;
        Ok(Some(projection))
    }
}

impl IntermediateContent for Content {
    fn authorize(&self, reference: IntermediateReference) -> Result<()> {
        ensure!(
            reference.session == self.session,
            "foreign intermediate session"
        );
        if self
            .packages
            .lock()
            .map_err(|_| anyhow::anyhow!("package authorization map poisoned"))?
            .get(&reference.blob.id)
            == Some(&reference.blob.size)
        {
            return Ok(());
        }
        ensure!(
            matches!(
                connection()?.transfer(TransferRequest::IntermediateAuthorize {
                    session: reference.session,
                    blobs: vec![reference.blob],
                })?,
                TransferReply::Ack
            ),
            "unexpected reference authorization reply"
        );
        Ok(())
    }

    fn fetch(&self, reference: IntermediateReference, destination: &mut dyn Write) -> Result<()> {
        ensure!(
            reference.session == self.session,
            "foreign intermediate session"
        );
        fetch_retained(reference, destination)
    }
}

struct RetainedReader {
    connection: ServerConnection,
    remaining: u64,
    chunk: Cursor<Vec<u8>>,
}

impl RetainedReader {
    const fn started(connection: ServerConnection, remaining: u64) -> Self {
        Self {
            connection,
            remaining,
            chunk: Cursor::new(Vec::new()),
        }
    }

    const fn unread(&self) -> u64 {
        self.remaining + (self.chunk.get_ref().len() as u64 - self.chunk.position())
    }

    fn open(reference: IntermediateReference) -> Result<Self> {
        let mut connection = connection()?;
        let TransferReply::ReadStarted(Some(remaining)) =
            connection.transfer(TransferRequest::IntermediateRead {
                session: reference.session,
                blob: reference.blob,
            })?
        else {
            anyhow::bail!("unexpected retained content response");
        };
        ensure!(
            remaining == reference.blob.size,
            "retained content length mismatch"
        );
        Ok(Self::started(connection, remaining))
    }
}

impl Read for RetainedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.chunk.position() == self.chunk.get_ref().len() as u64 && self.remaining != 0 {
            let reply = self
                .connection
                .transfer(TransferRequest::IntermediateChunk)
                .map_err(io::Error::other)?;
            let TransferReply::Chunk(chunk) = reply else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected retained chunk response",
                ));
            };
            if chunk.is_empty() || chunk.len() as u64 > self.remaining {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid retained chunk size",
                ));
            }
            self.remaining -= chunk.len() as u64;
            self.chunk = Cursor::new(chunk);
        }
        self.chunk.read(buf)
    }
}

fn fetch_retained(reference: IntermediateReference, destination: &mut dyn Write) -> Result<()> {
    io::copy(&mut RetainedReader::open(reference)?, destination)?;
    Ok(())
}

/// Open the daemon connection that owns the build's retention lease.
///
/// # Errors
/// The managed daemon is unavailable or rejects the new session.
pub fn open() -> Result<(Ticket, ServerConnection)> {
    let mut conn = connection()?;
    let TransferReply::IntermediateOpened(token) =
        conn.transfer(TransferRequest::IntermediateOpen)?
    else {
        anyhow::bail!("unexpected intermediate session response");
    };
    Ok((token, conn))
}

/// Resolve an exact package receipt authorized by this build session.
/// The public intermediate connection is independent of the action stream.
pub(crate) fn retained_package(
    reference: &crate::build_runtime::RegistrySourceRef,
) -> Result<RetainedPackage> {
    let mut conn = connection()?;
    let TransferReply::ReadStarted(Some(length)) =
        conn.transfer(TransferRequest::IntermediatePackageReceipt {
            session: reference.session,
            receipt: reference.receipt,
        })?
    else {
        anyhow::bail!("unexpected retained package receipt reply");
    };
    let mut reader = RetainedReader::started(conn, length);
    let package: RetainedPackage =
        sccache_binary_codec::encoding().decode_from(&mut reader, length)?;
    ensure!(
        reader.unread() == 0 && package.receipt == reference.receipt,
        "retained package receipt mismatch"
    );
    Ok(package)
}

/// A provider for a whole retained closure. Every requested blob is checked
/// by the daemon against the session, not a caller-supplied filename.
pub(crate) fn session_source(session: Ticket) -> ReferenceBlobProvider {
    ReferenceBlobProvider::retained(session, move |blob| {
        Ok(Box::new(RetainedReader::open(IntermediateReference {
            session,
            blob,
        })?))
    })
}

pub(crate) fn source(reference: IntermediateReference) -> ReferenceBlobProvider {
    ReferenceBlobProvider::retained(reference.session, move |blob| {
        ensure!(
            reference.blob == blob,
            "different requested retained content"
        );
        // The input consumer verifies the exact digest while reading. Keep a
        // bounded chunk reader instead of writing another private spool.
        Ok(Box::new(RetainedReader::open(reference)?))
    })
}

/// Partition selected outputs by the actual destination filesystem, never
/// by filename, extension, compiler type, or environment variable.
pub(super) struct Destinations {
    pub eager: BTreeMap<String, PathBuf>,
    lazy: BTreeMap<String, (PathBuf, Ticket)>,
    installed: Mutex<BTreeMap<String, EarlyArtifactReceipt>>,
}
impl Destinations {
    pub(super) fn new(
        spec: &ExecutionSpec,
        destinations: BTreeMap<String, PathBuf>,
        delivery: super::client::ArtifactDelivery<'_>,
    ) -> Result<Self> {
        let mut result = Self {
            eager: BTreeMap::new(),
            lazy: BTreeMap::new(),
            installed: Mutex::default(),
        };
        for (name, path) in destinations {
            if matches!(
                spec.outputs[&name].kind,
                OutputKind::AppendFile | OutputKind::FileWithParents
            ) || delivery.requires_eager(&name)
            {
                result.eager.insert(name, path);
                continue;
            }
            let parent = if spec.outputs[&name].kind == OutputKind::GeneratedFiles {
                path.as_path()
            } else {
                path.parent().context("intermediate output has no parent")?
            };
            if let Some(session) = intermediate_session(parent)? {
                result.lazy.insert(name, (path, session));
            } else {
                result.eager.insert(name, path);
            }
        }
        Ok(result)
    }
    /// Late companions are ordinary named files. They use the verified
    /// eager stream even inside a private FUSE namespace, avoiding a new
    /// retention lease after the action has already been admitted.
    pub(super) fn with_eager_companions(
        &self,
        companions: BTreeMap<String, PathBuf>,
    ) -> Result<Self> {
        let mut eager = self.eager.clone();
        for (name, path) in companions {
            ensure!(
                !self.lazy.contains_key(&name) && eager.insert(name, path).is_none(),
                "late linker companion overlaps delivery"
            );
        }
        Ok(Self {
            eager,
            lazy: self.lazy.clone(),
            installed: Mutex::new(
                self.installed
                    .lock()
                    .map_err(|_| anyhow::anyhow!("early output map poisoned"))?
                    .clone(),
            ),
        })
    }

    pub(super) fn sessions(&self) -> BTreeSet<Ticket> {
        self.lazy.values().map(|(_, session)| *session).collect()
    }
    pub(super) fn early_sessions(&self, spec: &ExecutionSpec) -> BTreeMap<String, Ticket> {
        self.lazy
            .iter()
            .filter(|(name, _)| spec.early_outputs.contains(*name))
            .map(|(name, (_, session))| (name.clone(), *session))
            .collect()
    }

    /// The daemon has already authorized the exact bytes under this mount's
    /// build group. Install the reference atomically, before readiness.
    pub(super) fn install_early(
        &self,
        requested: &BTreeSet<String>,
        receipt: EarlyArtifactReceipt,
        umask: Option<u32>,
        action: &super::action::ActionControl,
    ) -> Result<()> {
        ensure!(
            requested.contains(&receipt.name),
            "unrequested early output"
        );
        ensure!(receipt.mode <= 0o777, "invalid early file mode");
        let (path, session) = self
            .lazy
            .get(&receipt.name)
            .context("early output is not a leased intermediate")?;
        let mut installed = self
            .installed
            .lock()
            .map_err(|_| anyhow::anyhow!("early output map poisoned"))?;
        if let Some(previous) = installed.get(&receipt.name) {
            ensure!(previous == &receipt, "conflicting early output");
            return Ok(());
        }
        let mut staged = super::client::StagedIntermediates::default();
        staged.reference(
            path.clone(),
            Some(super::client::delivery_mode(receipt.mode, umask)),
            |file| {
                attach_intermediate(
                    file,
                    IntermediateReference {
                        session: *session,
                        blob: receipt.blob,
                    },
                )
            },
        )?;
        action.install(|| staged.install())?;
        log::debug!(
            "installed early artifact {} ({} bytes)",
            path.display(),
            receipt.blob.size
        );
        installed.insert(receipt.name.clone(), receipt);
        drop(installed);
        Ok(())
    }

    pub(super) fn stage(
        &self,
        manifest: &ResultManifest,
        delivery_umask: Option<u32>,
    ) -> Result<super::client::StagedIntermediates> {
        let installed = self
            .installed
            .lock()
            .map_err(|_| anyhow::anyhow!("early output map poisoned"))?
            .clone();
        for (name, receipt) in &installed {
            ensure!(
                manifest.outputs.get(name) == Some(&receipt.artifact()),
                "final result differs from installed early artifact"
            );
        }
        let mut staged = super::client::StagedIntermediates::default();
        for (name, (path, session)) in &self.lazy {
            // Do not replace an already visible immutable inode during
            // downstream input discovery.
            if installed.contains_key(name) {
                continue;
            }
            let Some(artifact) = manifest.outputs.get(name) else {
                continue;
            };
            let parent = path.parent().context("intermediate output has no parent")?;
            log::debug!("publishing leased intermediate {}", path.display());
            match artifact {
                Artifact::AppendFile { .. } => {
                    anyhow::bail!("append output requires eager delivery")
                }
                Artifact::File { blob, mode } => {
                    staged.reference(
                        path.clone(),
                        mode.map(|mode| super::client::delivery_mode(mode, delivery_umask)),
                        |file| {
                            attach_intermediate(
                                file,
                                IntermediateReference {
                                    session: *session,
                                    blob: *blob,
                                },
                            )
                        },
                    )?;
                }
                Artifact::GeneratedFiles(tree) => {
                    for (relative, entry) in &tree.entries {
                        let TreeEntry::File { blob, metadata } = entry else {
                            anyhow::bail!("generated result contains a nonregular file");
                        };
                        let destination =
                            super::client::generated_file_destination(path, relative)?;
                        staged.reference(
                            destination,
                            Some(super::client::delivery_mode(metadata.mode, delivery_umask)),
                            |file| {
                                attach_intermediate(
                                    file,
                                    IntermediateReference {
                                        session: *session,
                                        blob: *blob,
                                    },
                                )
                            },
                        )?;
                    }
                }
                Artifact::Tree(tree) | Artifact::GeneratedTree(tree) => {
                    let tree = super::client::delivery_tree(tree, delivery_umask);
                    let tree = materialize_tree(&tree, parent, &mut || Ok(()), |blob, path, _| {
                        create_intermediate(
                            path,
                            IntermediateReference {
                                session: *session,
                                blob,
                            },
                        )
                    })?;
                    staged.tree(tree, path.clone());
                }
            }
        }
        Ok(staged)
    }
}

/// Construct the FUSE provider for the corresponding open daemon session.
#[must_use = "retain the provider while the build namespace is mounted"]
pub fn content(session: Ticket) -> Arc<Content> {
    Arc::new(Content {
        session,
        packages: Mutex::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{
        BlobRef, TreeManifest, TreeMetadata, TreePath, TreeTimestamp,
        intermediate_fs::mount_intermediates,
    };
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn retained_reader_streams_only_requested_chunks() -> Result<()> {
        use crate::protocol::{Request, Response};
        use std::os::unix::net::UnixStream;
        let (client, mut server) = UnixStream::pair()?;
        let mut reader = RetainedReader::started(ServerConnection::new(Box::new(client))?, 5);
        std::thread::scope(|scope| -> Result<()> {
            let worker = scope.spawn(|| -> Result<()> {
                for chunk in [b"abc".as_slice(), b"de".as_slice()] {
                    assert!(matches!(
                        crate::ipc::read_sync::<Request>(&mut server)?,
                        Request::Transfer(TransferRequest::IntermediateChunk)
                    ));
                    crate::util::write_length_prefixed_metadata(
                        &mut server,
                        Response::Transfer(Ok(TransferReply::Chunk(chunk.to_vec()))),
                    )?;
                }
                Ok(())
            });
            let mut first = [0];
            reader.read_exact(&mut first)?;
            assert_eq!(first, *b"a");
            assert_eq!(reader.unread(), 4);
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest)?;
            assert_eq!(rest, b"bcde");
            assert_eq!(reader.unread(), 0);
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("stream fixture panicked"))??;
            Ok(())
        })
    }

    struct RetainedContent {
        reference: IntermediateReference,
        fetches: AtomicUsize,
    }

    impl IntermediateContent for RetainedContent {
        fn authorize(&self, reference: IntermediateReference) -> Result<()> {
            ensure!(
                reference.session == self.reference.session
                    && reference.blob == self.reference.blob,
                "unexpected retained reference"
            );
            Ok(())
        }

        fn fetch(
            &self,
            reference: IntermediateReference,
            destination: &mut dyn Write,
        ) -> Result<()> {
            self.authorize(reference)?;
            self.fetches.fetch_add(1, Ordering::Relaxed);
            destination.write_all(b"leased output")?;
            Ok(())
        }
    }

    fn verify_early_installation(mount: &Path, session: Ticket, blob: BlobRef) -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        let path = mount.join("lib.rmeta");
        let destinations = Destinations {
            eager: BTreeMap::new(),
            lazy: BTreeMap::from([("metadata".into(), (path.clone(), session))]),
            installed: Mutex::default(),
        };
        let requested = BTreeSet::from(["metadata".into()]);
        let receipt = EarlyArtifactReceipt {
            name: "metadata".into(),
            blob,
            mode: 0o644,
        };
        let action = super::super::action::ActionControl::new(std::time::Duration::from_secs(10))?;
        destinations.install_early(&requested, receipt.clone(), Some(0o027), &action)?;
        let before = fs::metadata(&path)?;
        assert_eq!(before.mode() & 0o777, 0o640);
        let pinned = crate::build_runtime::PinnedInput::open(&path, false)?;
        assert_eq!(
            crate::build_runtime::intermediate_fs::intermediate_reference(&pinned)?,
            Some(IntermediateReference { session, blob })
        );
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("metadata".into(), receipt.artifact())]),
            stdout: None,
            stderr: None,
        };
        destinations.install_early(&requested, receipt, Some(0o027), &action)?;
        destinations.stage(&manifest, Some(0o027))?.install()?;
        assert_eq!(fs::metadata(&path)?.ino(), before.ino());
        pinned.verify()?;
        assert_eq!(fs::read(&path)?, b"leased output");
        let changed = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::new(),
            ..manifest
        };
        assert!(destinations.stage(&changed, Some(0o027)).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires a real /dev/fuse mount and fusermount3"]
    fn generated_result_staging_preserves_lazy_references_and_restrictive_modes() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let mount = scratch.path().join("mount");
        let backing = scratch.path().join("backing");
        let spool = scratch.path().join("spool");
        for path in [&mount, &backing, &spool] {
            fs::create_dir(path)?;
        }
        let session = Ticket([3; 32]);
        let blob = BlobRef {
            id: ContentId::of(b"leased output"),
            size: 13,
        };
        let content = Arc::new(RetainedContent {
            reference: IntermediateReference { session, blob },
            fetches: AtomicUsize::new(0),
        });
        let _mount = mount_intermediates(
            &mount,
            &backing,
            &spool,
            session,
            Arc::clone(&content) as Arc<dyn IntermediateContent>,
        )?;
        let metadata = TreeMetadata {
            mode: 0o644,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        };
        let mut entries = BTreeMap::new();
        for index in 0..64 {
            let name = TreePath::new(format!("generated-{index}").into_bytes())?;
            entries.insert(
                name,
                TreeEntry::File {
                    blob,
                    metadata: TreeMetadata {
                        mode: if index == 0 { 0 } else { metadata.mode },
                        ..metadata
                    },
                },
            );
        }
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "generated".into(),
                Artifact::GeneratedFiles(TreeManifest {
                    root: TreeMetadata {
                        mode: 0o755,
                        ..metadata
                    },
                    entries,
                }),
            )]),
            stdout: None,
            stderr: None,
        };
        let destinations = Destinations {
            eager: BTreeMap::new(),
            lazy: BTreeMap::from([("generated".into(), (mount.clone(), session))]),
            installed: Mutex::default(),
        };
        let staged = destinations.stage(&manifest, None)?;
        assert_eq!(content.fetches.load(Ordering::Relaxed), 0);
        staged.install()?;
        assert_eq!(content.fetches.load(Ordering::Relaxed), 0);
        assert_eq!(fs::read_dir(&mount)?.count(), 64);
        assert_eq!(
            fs::metadata(mount.join("generated-0"))?
                .permissions()
                .mode()
                & 0o777,
            0
        );
        assert_eq!(fs::read(mount.join("generated-1"))?, b"leased output");
        assert_eq!(content.fetches.load(Ordering::Relaxed), 1);
        verify_early_installation(&mount, session, blob)?;
        Ok(())
    }
}
