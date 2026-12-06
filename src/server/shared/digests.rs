//! Metadata-only, cross-executor digest memo. All bytes are read in the
//! credential-isolated executor. The root supervisor inspects only duplicated
//! open file descriptors, never a requester-supplied pathname.
use super::{frame, peer, read_sync_frame};
use crate::build_runtime::{
    BlobRef, ContentId, DescriptorDigestProvider, DescriptorMemo, DescriptorMiss,
    MAX_DESCRIPTOR_DIGEST_BATCH, SourceDigestCache,
};
use anyhow::{Result, ensure};
use rustix::net::{RecvFlags, SendFlags};
use std::{
    fs::{self, File},
    io::Write,
    os::unix::{ffi::OsStrExt, fs::MetadataExt, net::UnixStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// Catalogs are supervisor-owned authority. Resolve only configured paths
/// in the supervisor's namespace and reject caller-writable files or ancestors.
pub(super) fn trusted_catalogs(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths
        .iter()
        .filter_map(|path| {
            let checked = (|| {
                let canonical = path.canonicalize()?;
                let metadata = fs::metadata(&canonical)?;
                ensure!(
                    metadata.is_file() && super::root_owned(&metadata),
                    "installation catalog must be a root-owned regular file"
                );
                for ancestor in canonical.ancestors().skip(1) {
                    let metadata = fs::metadata(ancestor)?;
                    ensure!(
                        metadata.is_dir() && super::root_owned(&metadata),
                        "installation catalog has a writable or untrusted ancestor"
                    );
                }
                Ok::<_, anyhow::Error>(canonical)
            })();
            match checked {
                Ok(path) => Some(path),
                Err(error) => {
                    warn!(
                        "Ignoring untrusted installation catalog {}: {error:#}",
                        path.display()
                    );
                    None
                }
            }
        })
        .collect()
}

pub(super) fn scope(peer: &peer::Peer) -> Result<ContentId> {
    let mount = peer.mount.metadata()?;
    let root = peer.root.metadata()?;
    let pid = peer.pid_namespace.metadata()?;
    let credentials = &peer.credentials;
    Ok(ContentId::of(&bincode::serialize(&(
        credentials.uid,
        credentials.gid,
        &credentials.groups,
        mount.dev(),
        mount.ino(),
        root.dev(),
        root.ino(),
        pid.dev(),
        pid.ino(),
    ))?))
}

fn send_descriptors(stream: &UnixStream, files: &[&File]) -> Result<()> {
    let count = u8::try_from(files.len())?;
    super::descriptor_wire::send(stream, &[count], files, SendFlags::empty())
}

fn receive_descriptors(stream: &UnixStream) -> Result<Option<Vec<File>>> {
    let mut marker = [0];
    let (bytes, files) = super::descriptor_wire::receive(stream, &mut marker, RecvFlags::empty())?;
    if bytes == 0 {
        ensure!(files.is_empty(), "unexpected descriptor on EOF");
        return Ok(None);
    }
    ensure!(
        !files.is_empty()
            && files.len() <= MAX_DESCRIPTOR_DIGEST_BATCH
            && usize::from(marker[0]) == files.len(),
        "invalid descriptor message"
    );
    Ok(Some(files))
}

type Reply<T> = std::result::Result<T, String>;

fn reply<T: serde::Serialize>(stream: &mut UnixStream, result: Result<T>) -> Result<()> {
    stream.write_all(&frame(&result.map_err(|error| format!("{error:#}")))?)?;
    Ok(())
}

pub(super) fn serve(
    mut stream: UnixStream,
    scope: ContentId,
    memo: &DescriptorMemo,
    attestations: &SourceDigestCache,
) -> Result<()> {
    let mut hits = 0_u64;
    let mut bytes = 0_u64;
    let mut attested_hits = 0_u64;
    let mut attested_bytes = 0_u64;
    while let Some(files) = receive_descriptors(&stream)? {
        // Labels are raw Unix pathname bytes, not UTF-8. Never open them
        // in this namespace; only inspect the transferred descriptors.
        let paths: Vec<Vec<u8>> = read_sync_frame(&mut stream)?;
        ensure!(paths.len() == files.len(), "descriptor path count mismatch");
        let mut pending = Vec::new();
        let mut outcomes = Vec::with_capacity(files.len());
        let probes = memo.probe_batch(scope, &files)?;
        for ((file, probe), path) in files.into_iter().zip(probes).zip(paths) {
            match probe {
                Ok((probe, value)) => {
                    if let Some(blob) = value {
                        hits = hits.saturating_add(1);
                        bytes = bytes.saturating_add(blob.size);
                        outcomes.push(Ok(Some(blob)));
                        continue;
                    }
                    let path = Path::new(std::ffi::OsStr::from_bytes(&path));
                    match probe.attested(attestations, path, &file) {
                        Ok(Some(blob)) => {
                            attested_hits = attested_hits.saturating_add(1);
                            attested_bytes = attested_bytes.saturating_add(blob.size);
                            outcomes.push(Ok(Some(blob)));
                        }
                        Ok(None) => {
                            // Hold the original descriptor until publication.
                            pending.push((file, probe));
                            outcomes.push(Ok(None));
                        }
                        Err(error) => outcomes.push(Err(format!("{error:#}"))),
                    }
                }
                Err(error) => outcomes.push(Err(format!("{error:#}"))),
            }
        }
        stream.write_all(&frame(&outcomes)?)?;
        if !pending.is_empty() {
            let publications: Vec<Option<BlobRef>> = read_sync_frame(&mut stream)?;
            ensure!(
                publications.len() == pending.len(),
                "descriptor publication count mismatch"
            );
            let result =
                pending
                    .into_iter()
                    .zip(publications)
                    .try_for_each(|((file, probe), blob)| {
                        blob.map_or(Ok(()), |blob| memo.remember(&probe, &file, blob))
                    });
            reply(&mut stream, result)?;
        }
    }
    debug!(
        "shared toolchain memo: reused {hits} files ({bytes} bytes), attested {attested_hits} files ({attested_bytes} bytes)"
    );
    Ok(())
}

fn local_digests(count: usize, resolve: &mut DescriptorMiss<'_>) -> Result<Vec<BlobRef>> {
    (0..count).map(resolve).collect()
}

pub(super) fn provider(stream: UnixStream) -> DescriptorDigestProvider {
    let stream = Mutex::new(Some(stream));
    Arc::new(move |files, resolve| {
        ensure!(
            !files.is_empty() && files.len() <= MAX_DESCRIPTOR_DIGEST_BATCH,
            "invalid descriptor digest batch"
        );
        let mut guard = stream
            .lock()
            .map_err(|_| anyhow::anyhow!("descriptor memo channel poisoned"))?;
        let Some(stream) = guard.as_mut() else {
            drop(guard);
            return local_digests(files.len(), resolve);
        };
        let lookup = (|| {
            let descriptors = files.iter().map(|(_, file)| *file).collect::<Vec<_>>();
            let paths = files
                .iter()
                .map(|(path, _)| path.as_os_str().as_bytes())
                .collect::<Vec<_>>();
            let labels = frame(&paths)?;
            send_descriptors(stream, &descriptors)?;
            stream.write_all(&labels)?;
            let outcomes = read_sync_frame::<Vec<Reply<Option<BlobRef>>>>(stream)?;
            ensure!(
                outcomes.len() == files.len(),
                "descriptor lookup count mismatch"
            );
            Ok::<_, anyhow::Error>(outcomes)
        })();
        let outcomes = match lookup {
            Ok(outcomes) => outcomes,
            Err(error) => {
                warn!("shared toolchain memo transport unavailable: {error:#}");
                *guard = None;
                drop(guard);
                return local_digests(files.len(), resolve);
            }
        };
        let mut values = Vec::with_capacity(files.len());
        let mut publications = Vec::new();
        for (index, outcome) in outcomes.into_iter().enumerate() {
            let value = match outcome {
                Ok(Some(blob)) => Ok(blob),
                Ok(None) => {
                    let digest = resolve(index);
                    publications.push(digest.as_ref().ok().copied());
                    digest
                }
                Err(error) => {
                    debug!("shared toolchain memo unavailable for descriptor: {error}");
                    resolve(index)
                }
            };
            values.push(value);
        }
        if !publications.is_empty() {
            let acknowledgement = (|| {
                stream.write_all(&frame(&publications)?)?;
                read_sync_frame::<Reply<()>>(stream)
            })();
            match acknowledgement {
                Ok(Ok(())) => (),
                Ok(Err(error)) => return Err(anyhow::Error::msg(error)),
                Err(error) => {
                    // The bytes were independently verified under the caller's
                    // credentials; a lost memo publication cannot change them.
                    warn!("shared toolchain memo publication unavailable: {error:#}");
                    *guard = None;
                }
            }
        }
        drop(guard);
        values.into_iter().collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::hash_descriptor;
    use anyhow::Context as _;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, sendmsg};
    use std::{io::IoSlice, mem::MaybeUninit, os::fd::AsFd};

    fn request(provider: &DescriptorDigestProvider, files: &[&File]) -> Result<Vec<BlobRef>> {
        let inputs = files
            .iter()
            .map(|file| (Path::new("/test"), *file))
            .collect::<Vec<_>>();
        provider(&inputs, &mut |index| hash_descriptor(files[index]))
    }

    #[test]
    fn descriptor_transfer_preserves_identity_and_closes_on_exec() -> Result<()> {
        let (sender, receiver) = UnixStream::pair()?;
        let file = tempfile::tempfile()?;
        send_descriptors(&sender, &[&file])?;
        let descriptor = receive_descriptors(&receiver)?
            .context("descriptor batch missing")?
            .pop()
            .context("descriptor missing")?;
        assert_eq!(descriptor.metadata()?.ino(), file.metadata()?.ino());
        assert_eq!(descriptor.metadata()?.dev(), file.metadata()?.dev());
        assert!(rustix::io::fcntl_getfd(&descriptor)?.contains(rustix::io::FdFlags::CLOEXEC));
        drop(sender);
        assert!(receive_descriptors(&receiver)?.is_none());
        Ok(())
    }

    #[test]
    fn descriptor_batch_mixed_hits_and_misses_preserve_order() -> Result<()> {
        use std::io::Seek;
        let dir = tempfile::tempdir()?;
        let paths = [
            dir.path().join("a"),
            dir.path().join("b"),
            dir.path().join("c"),
        ];
        for (index, path) in paths.iter().enumerate() {
            std::fs::write(path, [u8::try_from(index)?])?;
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
        let (client, server) = UnixStream::pair()?;
        let scope = ContentId::of(b"test scope");
        let worker = std::thread::spawn(move || {
            serve(
                server,
                scope,
                &DescriptorMemo::default(),
                &SourceDigestCache::default(),
            )
        });
        let provider = provider(client);
        let first = request(
            &provider,
            &[&File::open(&paths[0])?, &File::open(&paths[1])?],
        )?;
        let mut b = File::open(&paths[1])?;
        let mut c = File::open(&paths[2])?;
        let mut a = File::open(&paths[0])?;
        let second = request(&provider, &[&b, &c, &a])?;
        assert_eq!(
            second,
            [
                first[1],
                BlobRef {
                    id: ContentId::of(&[2]),
                    size: 1
                },
                first[0]
            ]
        );
        assert_eq!(a.stream_position()?, 0);
        assert_eq!(b.stream_position()?, 0);
        assert_eq!(c.stream_position()?, 1);
        drop(provider);
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("digest broker panicked"))??;
        Ok(())
    }

    #[test]
    fn supervisor_attests_across_scopes_without_opening_peer_paths() -> Result<()> {
        use crate::build_runtime::{
            InstallationCatalog, MappedMetadata, MappedTree, TreeMetadata, TreePath,
        };
        use std::{io::Seek, os::unix::ffi::OsStrExt};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("tool");
        let other_path = dir.path().join("other");
        fs::write(&path, b"original")?;
        fs::write(&other_path, b"distinct")?;
        std::thread::sleep(std::time::Duration::from_secs(3));
        let path = path.canonicalize()?;
        let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        mapping.add_file(
            TreePath::new(b"tool".to_vec())?,
            path.clone(),
            MappedMetadata::Normalize(TreeMetadata::COMPILER_DIRECTORY.modified),
        )?;
        let (catalog, report) = InstallationCatalog::from_prepared(&mapping.prepare()?)?;
        assert_eq!(report.verified_files, 1);
        let catalog_path = dir.path().join("installation.catalog");
        catalog.write(File::create(&catalog_path)?)?;
        let attestations = Arc::new(SourceDigestCache::default().with_catalogs(vec![catalog_path]));
        let memo = Arc::new(DescriptorMemo::default());
        let expected = BlobRef {
            id: ContentId::of(b"original"),
            size: 8,
        };
        for scope in [b"namespace one".as_slice(), b"namespace two".as_slice()] {
            let (client, server) = UnixStream::pair()?;
            let catalog = Arc::clone(&attestations);
            let memo = Arc::clone(&memo);
            let scope = ContentId::of(scope);
            let worker = std::thread::spawn(move || serve(server, scope, &memo, &catalog));
            let provider = provider(client);
            let mut matching = File::open(&path)?;
            let mut wrong_label = File::open(&path)?;
            let mut wrong_file = File::open(&other_path)?;
            // A non-UTF8, nonexistent path label must survive transport but
            // never be opened by the supervisor.
            let nonexistent = Path::new(std::ffi::OsStr::from_bytes(b"/absent-\xff"));
            let inputs = [
                (path.as_path(), &matching),
                (nonexistent, &wrong_label),
                (path.as_path(), &wrong_file),
            ];
            let result = provider(&inputs, &mut |index| hash_descriptor(inputs[index].1))?;
            assert_eq!(
                result,
                [
                    expected,
                    expected,
                    BlobRef {
                        id: ContentId::of(b"distinct"),
                        size: 8,
                    }
                ]
            );
            assert_eq!(matching.stream_position()?, 0);
            assert_eq!(wrong_label.stream_position()?, 8);
            assert_eq!(wrong_file.stream_position()?, 8);
            drop(provider);
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("digest broker panicked"))??;
        }
        assert_eq!(attestations.catalog_hits(), (2, 16));

        // A same-size edit invalidates the trusted record. The current
        // descriptor is hashed normally even in a new namespace.
        fs::write(&path, b"modified")?;
        let (client, server) = UnixStream::pair()?;
        let catalog = Arc::clone(&attestations);
        let worker = std::thread::spawn(move || {
            serve(server, ContentId::of(b"namespace three"), &memo, &catalog)
        });
        let provider = provider(client);
        let mut modified = File::open(&path)?;
        assert_eq!(
            provider(&[(&path, &modified)], &mut |_| hash_descriptor(&modified))?[0].id,
            ContentId::of(b"modified")
        );
        assert_eq!(modified.stream_position()?, 8);
        drop(provider);
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("digest broker panicked"))??;
        assert_eq!(attestations.catalog_hits(), (2, 16));
        Ok(())
    }

    #[test]
    fn descriptor_batch_enforces_ancillary_count_and_bounds() -> Result<()> {
        let (sender, receiver) = UnixStream::pair()?;
        let file = tempfile::tempfile()?;
        assert!(send_descriptors(&sender, &[]).is_err());
        assert!(send_descriptors(&sender, &[&file; MAX_DESCRIPTOR_DIGEST_BATCH + 1]).is_err());
        send_descriptors(&sender, &[&file; MAX_DESCRIPTOR_DIGEST_BATCH])?;
        let files = receive_descriptors(&receiver)?.context("missing descriptor batch")?;
        assert_eq!(files.len(), MAX_DESCRIPTOR_DIGEST_BATCH);
        for descriptor in files {
            assert_eq!(descriptor.metadata()?.ino(), file.metadata()?.ino());
            assert!(rustix::io::fcntl_getfd(&descriptor)?.contains(rustix::io::FdFlags::CLOEXEC));
        }
        // A claimed count of two cannot authorize one descriptor.
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let descriptors = [file.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&descriptors)));
        assert_eq!(
            sendmsg(
                &sender,
                &[IoSlice::new(&[2])],
                &mut control,
                SendFlags::NOSIGNAL
            )?,
            1
        );
        assert!(receive_descriptors(&receiver).is_err());
        Ok(())
    }

    #[test]
    fn descriptor_transfer_rejects_missing_ancillary_data() -> Result<()> {
        let (mut sender, receiver) = UnixStream::pair()?;
        sender.write_all(b"M")?;
        assert!(receive_descriptors(&receiver).is_err());
        Ok(())
    }
}
