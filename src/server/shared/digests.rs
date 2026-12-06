//! Metadata-only, cross-executor digest memo. All bytes are read in the
//! credential-isolated executor. The root supervisor inspects only duplicated
//! open file descriptors, never a requester-supplied pathname.
use super::{
    frame, peer,
    probe_store::{MAX_ENTRY_BYTES, ProbeStore, Update},
    read_sync_frame,
};
use crate::build_runtime::{
    BlobRef, ContentId, DescriptorDigestProvider, DescriptorMemo, DescriptorMiss,
    MAX_DESCRIPTOR_DIGEST_BATCH,
};
use anyhow::{Result, ensure};
use rustix::net::{RecvFlags, SendFlags};
use std::{
    fs::File,
    io::Write,
    os::unix::{fs::MetadataExt, net::UnixStream},
    sync::{Arc, Mutex},
};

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

enum MemoRequest {
    Descriptors(Vec<File>),
    Probe([u8; 32]),
}

fn receive_request(stream: &mut UnixStream) -> Result<Option<MemoRequest>> {
    let mut marker = [0];
    let (bytes, files) =
        super::descriptor_wire::receive(&*stream, &mut marker, RecvFlags::empty())?;
    if bytes == 0 {
        ensure!(files.is_empty(), "unexpected descriptor on EOF");
        return Ok(None);
    }
    if marker[0] == 0 {
        ensure!(files.is_empty(), "probe request must not carry descriptors");
        return Ok(Some(MemoRequest::Probe(read_sync_frame(stream)?)));
    }
    ensure!(
        !files.is_empty()
            && files.len() <= MAX_DESCRIPTOR_DIGEST_BATCH
            && usize::from(marker[0]) == files.len(),
        "invalid descriptor message"
    );
    Ok(Some(MemoRequest::Descriptors(files)))
}

#[cfg(test)]
fn receive_descriptors(stream: &UnixStream) -> Result<Option<Vec<File>>> {
    let mut stream = stream.try_clone()?;
    match receive_request(&mut stream)? {
        None => Ok(None),
        Some(MemoRequest::Descriptors(files)) => Ok(Some(files)),
        Some(MemoRequest::Probe(_)) => anyhow::bail!("unexpected probe request"),
    }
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
    probe_scope: ContentId,
    probes: &ProbeStore,
) -> Result<()> {
    let mut hits = 0_u64;
    let mut bytes = 0_u64;
    while let Some(request) = receive_request(&mut stream)? {
        match request {
            MemoRequest::Descriptors(files) => {
                serve_descriptors(&mut stream, scope, memo, files, &mut hits, &mut bytes)?;
            }
            MemoRequest::Probe(key) => {
                let result = probes.transact(probe_scope, key, |candidate| {
                    stream.write_all(&frame(&candidate.map(serde_bytes::Bytes::new))?)?;
                    let update: Update = read_sync_frame(&mut stream)?;
                    Ok(((), update))
                });
                reply(&mut stream, result)?;
            }
        }
    }
    debug!("shared toolchain memo: reused {hits} files ({bytes} bytes)");
    Ok(())
}

fn serve_descriptors(
    stream: &mut UnixStream,
    scope: ContentId,
    memo: &DescriptorMemo,
    files: Vec<File>,
    hits: &mut u64,
    bytes: &mut u64,
) -> Result<()> {
    let mut pending = Vec::new();
    let mut outcomes = Vec::with_capacity(files.len());
    let probes = memo.probe_batch(scope, &files)?;
    for (file, probe) in files.into_iter().zip(probes) {
        match probe {
            Ok((probe, value)) => {
                if let Some(blob) = value {
                    *hits = hits.saturating_add(1);
                    *bytes = bytes.saturating_add(blob.size);
                } else {
                    // Hold the original descriptor until publication.
                    pending.push((file, probe));
                }
                outcomes.push(Ok(value));
            }
            Err(error) => outcomes.push(Err(format!("{error:#}"))),
        }
    }
    stream.write_all(&frame(&outcomes)?)?;
    if !pending.is_empty() {
        let publications: Vec<Option<BlobRef>> = read_sync_frame(stream)?;
        ensure!(
            publications.len() == pending.len(),
            "descriptor publication count mismatch"
        );
        let result = pending
            .into_iter()
            .zip(publications)
            .try_for_each(|((file, probe), blob)| {
                blob.map_or(Ok(()), |blob| memo.remember(&probe, &file, blob))
            });
        reply(stream, result)?;
    }
    Ok(())
}

fn local_digests(count: usize, resolve: &mut DescriptorMiss<'_>) -> Result<Vec<BlobRef>> {
    (0..count).map(resolve).collect()
}

/// The same authenticated, CLOEXEC channel serves both descriptor digests
/// and opaque probe records. A transaction owns the stream through its reply.
#[derive(Clone)]
pub struct MemoTransport {
    stream: Arc<Mutex<Option<UnixStream>>>,
}

impl MemoTransport {
    pub(super) fn new(stream: UnixStream) -> Self {
        Self {
            stream: Arc::new(Mutex::new(Some(stream))),
        }
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn probe<T>(
        &self,
        key: [u8; 32],
        work: impl FnOnce(Option<&[u8]>) -> Result<(T, Update)>,
    ) -> Result<T> {
        let mut guard = self
            .stream
            .lock()
            .map_err(|_| anyhow::anyhow!("probe memo channel poisoned"))?;
        let Some(stream) = guard.as_mut() else {
            drop(guard);
            return work(None).map(|(result, _)| result);
        };
        let lookup = (|| {
            stream.write_all(&[0])?;
            stream.write_all(&frame(&key)?)?;
            let candidate: Option<serde_bytes::ByteBuf> = read_sync_frame(stream)?;
            ensure!(
                candidate
                    .as_ref()
                    .is_none_or(|bytes| bytes.len() <= MAX_ENTRY_BYTES),
                "oversized probe record"
            );
            Ok::<_, anyhow::Error>(candidate)
        })();
        let candidate = match lookup {
            Ok(candidate) => candidate,
            Err(error) => {
                warn!("shared compiler probe memo unavailable: {error:#}");
                *guard = None;
                drop(guard);
                return work(None).map(|(result, _)| result);
            }
        };
        let result = work(candidate.as_deref().map(AsRef::as_ref));
        let update = result
            .as_ref()
            .map_or(&Update::Discard, |(_, update)| update);
        let publication = (|| {
            stream.write_all(&frame(update)?)?;
            let acknowledgement: Reply<()> = read_sync_frame(stream)?;
            acknowledgement.map_err(anyhow::Error::msg)
        })();
        if let Err(error) = publication {
            warn!("shared compiler probe publication unavailable: {error:#}");
            *guard = None;
        }
        drop(guard);
        result.map(|(result, _)| result)
    }

    pub(super) fn digest_provider(&self) -> DescriptorDigestProvider {
        let stream = Arc::clone(&self.stream);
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
                send_descriptors(stream, files)?;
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
}

#[cfg(test)]
pub fn test_transport(
    scope: ContentId,
    probes: Arc<ProbeStore>,
) -> Result<(MemoTransport, std::thread::JoinHandle<Result<()>>)> {
    let (client, server) = UnixStream::pair()?;
    let thread = std::thread::spawn(move || {
        serve(server, scope, &DescriptorMemo::default(), scope, &probes)
    });
    Ok((MemoTransport::new(client), thread))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::hash_descriptor;
    use anyhow::Context as _;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, sendmsg};
    use std::{io::IoSlice, mem::MaybeUninit, os::fd::AsFd};

    fn request(provider: &DescriptorDigestProvider, files: &[&File]) -> Result<Vec<BlobRef>> {
        provider(files, &mut |index| hash_descriptor(files[index]))
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn probe_records_survive_private_connection_and_interleave_with_descriptors() -> Result<()> {
        let probes = Arc::new(ProbeStore::default());
        let scope = ContentId::of(b"authenticated caller");
        let key = [42; 32];
        let open = || test_transport(scope, Arc::clone(&probes));
        let (first, broker) = open()?;
        first.probe(key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::Publish(vec![1, 2, 3])))
        })?;
        drop(first);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        let (second, broker) = open()?;
        second.probe(key, |candidate| {
            assert_eq!(candidate, Some([1, 2, 3].as_slice()));
            Ok(((), Update::Keep))
        })?;
        let file = tempfile::tempfile()?;
        assert_eq!(
            request(&second.digest_provider(), &[&file])?,
            [hash_descriptor(&file)?]
        );
        drop(second);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        Ok(())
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
                scope,
                &ProbeStore::default(),
            )
        });
        let provider = MemoTransport::new(client).digest_provider();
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
