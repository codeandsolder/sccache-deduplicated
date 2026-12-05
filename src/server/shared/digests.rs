//! Metadata-only, cross-executor digest memo. All bytes are read in the
//! credential-isolated executor. The root supervisor inspects only duplicated
//! open file descriptors, never a requester-supplied pathname.
use super::{frame, peer, read_sync_frame};
use crate::build_runtime::{
    BlobRef, ContentId, DescriptorDigestProvider, DescriptorMemo, DescriptorMiss,
    MAX_DESCRIPTOR_DIGEST_BATCH,
};
use anyhow::{Result, ensure};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use std::{
    fs::File,
    io::{IoSlice, IoSliceMut, Write},
    mem::MaybeUninit,
    os::{
        fd::AsFd,
        unix::{fs::MetadataExt, net::UnixStream},
    },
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
    ensure!(
        !files.is_empty() && files.len() <= MAX_DESCRIPTOR_DIGEST_BATCH,
        "invalid descriptor batch size"
    );
    let mut space =
        [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_DESCRIPTOR_DIGEST_BATCH))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let descriptors = files.iter().map(|file| file.as_fd()).collect::<Vec<_>>();
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&descriptors)),
        "descriptor control buffer full"
    );
    let count = u8::try_from(files.len())?;
    ensure!(
        sendmsg(
            stream,
            &[IoSlice::new(&[count])],
            &mut control,
            SendFlags::NOSIGNAL
        )? == 1,
        "incomplete descriptor message"
    );
    Ok(())
}

fn receive_descriptors(stream: &UnixStream) -> Result<Option<Vec<File>>> {
    let mut space =
        [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_DESCRIPTOR_DIGEST_BATCH))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut marker = [0];
    let msg = recvmsg(
        stream,
        &mut [IoSliceMut::new(&mut marker)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut files = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(descriptors) = message {
            files.extend(descriptors.map(File::from));
        } else {
            anyhow::bail!("unexpected descriptor control message");
        }
    }
    ensure!(
        !msg.flags.contains(ReturnFlags::CTRUNC),
        "truncated descriptor message"
    );
    if msg.bytes == 0 {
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

pub(super) fn serve(mut stream: UnixStream, scope: ContentId, memo: &DescriptorMemo) -> Result<()> {
    let mut hits = 0_u64;
    let mut bytes = 0_u64;
    while let Some(files) = receive_descriptors(&stream)? {
        let mut pending = Vec::new();
        let mut outcomes = Vec::with_capacity(files.len());
        for file in files {
            match memo.probe(scope, &file) {
                Ok((probe, value)) => {
                    if let Some(blob) = value {
                        hits = hits.saturating_add(1);
                        bytes = bytes.saturating_add(blob.size);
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
    debug!("shared toolchain memo: reused {hits} files ({bytes} bytes)");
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::hash_descriptor;
    use anyhow::Context as _;

    fn request(provider: &DescriptorDigestProvider, files: &[&File]) -> Result<Vec<BlobRef>> {
        provider(files, &mut |index| hash_descriptor(files[index]))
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
        let worker = std::thread::spawn(move || serve(server, scope, &DescriptorMemo::default()));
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
