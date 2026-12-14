//! Large compiler observations use the worker's existing managed CAS.
//! The memo retains only a scoped content reference. Eviction of its ordinary
//! CAS retention root is a cache miss, not a second store or permanent pin.
use crate::build_runtime::{BlobEncoding, BlobReader, BlobRef, ContentId, NativeStore};
use anyhow::{Result, ensure};
use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, memfd_create};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Seek},
    os::unix::fs::FileExt,
};

use super::probe_store::{ProbeStore, Update};

const LIMIT: u64 = sccache_binary_codec::MAX_METADATA_BYTES;
const SEALS: SealFlags = SealFlags::WRITE
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK)
    .union(SealFlags::SEAL);

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Reference {
    pub blob: BlobRef,
    pub encoding: u8,
}

/// Keep artifact references in a server-selected domain disjoint from
/// ordinary opaque inline publications. No peer can submit a CAS reference
/// via the inline memo protocol and subsequently ask to open that blob.
pub fn scope(inline_scope: ContentId) -> ContentId {
    let mut hash = blake3::Hasher::new_derive_key("sccache CAS compiler observation scope v1");
    hash.update(&inline_scope.0);
    ContentId(*hash.finalize().as_bytes())
}

pub enum ArtifactUpdate {
    Keep,
    Discard,
    Publish(File),
}

/// A lease distinguishes a retainable miss from an unavailable memo.
pub enum Offer {
    Unavailable,
    Retained(Option<Artifact>),
}

pub struct Artifact {
    pub(super) reference: Reference,
    pub(super) file: File,
}

impl Artifact {
    pub fn decode<T: serde::de::DeserializeOwned>(
        self,
        check: &mut crate::build_runtime::Checkpoint<'_>,
    ) -> Result<T> {
        let reader = BlobReader::open(self.file, BlobEncoding::try_from(self.reference.encoding)?)?;
        ensure!(
            self.reference.blob.size <= LIMIT,
            "oversized compiler observation"
        );
        // Interpret bounded bytes while hashing them, but release no decoded
        // observation until the entire exact logical identity is verified.
        self.reference.blob.verify_size(reader.len())?;
        let reader = crate::build_runtime::CheckedReader::new(reader, check);
        crate::build_runtime::read_verified(reader, self.reference.blob, |reader| {
            Ok(sccache_binary_codec::encoding().decode_from(reader, self.reference.blob.size)?)
        })
    }
}

/// Execute the same bounded artifact transaction locally as in the private
/// broker. Without a lease, never populate CAS with an unreachable proof.
pub fn transact<T>(
    memo: &ProbeStore,
    key: [u8; 32],
    work: impl FnOnce(Offer) -> Result<(T, ArtifactUpdate)>,
) -> Result<T> {
    let Some(store) = memo.artifact_store() else {
        return work(Offer::Unavailable).map(|(value, _)| value);
    };
    let Some(lease) = memo.begin(scope(ContentId::of(b"local compiler probes")), key, true)? else {
        return work(Offer::Unavailable).map(|(value, _)| value);
    };
    let artifact = lease.candidate().and_then(|candidate| {
        load(store, candidate).unwrap_or_else(|error| {
            debug!("compiler observation unavailable: {error:#}");
            None
        })
    });
    let (value, update) = work(Offer::Retained(artifact))?;
    let update = match update {
        ArtifactUpdate::Keep => Update::Keep,
        ArtifactUpdate::Discard => Update::Discard,
        ArtifactUpdate::Publish(file) => publish(store, &file).unwrap_or_else(|error| {
            debug!("could not retain compiler observation: {error:#}");
            Update::Discard
        }),
    };
    lease.complete(update)?;
    Ok(value)
}

/// Producer-side publication is an immutable anonymous descriptor, not a
/// pathname for the privileged supervisor to open. Use the existing bounded
/// metadata codec without accumulating a second in-memory encoded frame.
pub fn encode(value: &impl Serialize) -> Result<File> {
    let mut file = File::from(memfd_create(
        "sccache-compiler-observation",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    sccache_binary_codec::encoding().encode_into(&mut file, value)?;
    fcntl_add_seals(&file, SEALS)?;
    file.rewind()?;
    Ok(file)
}

// A duplicated descriptor shares its open-file offset with the caller.
// Read at explicit offsets even after sealing to avoid trusting that offset.
struct Positional<'a> {
    file: &'a File,
    offset: u64,
    remaining: u64,
}

impl Read for Positional<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let count = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let n = self.file.read_at(&mut buf[..count], self.offset)?;
        self.offset += n as u64;
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Decode a supervisor-generated sealed manifest at an independent offset.
pub(super) fn decode_sealed<T: serde::de::DeserializeOwned>(file: &File) -> Result<T> {
    ensure!(
        fcntl_get_seals(file)?.contains(SEALS),
        "unsealed installation manifest"
    );
    let size = file.metadata()?.len();
    ensure!(
        size > 0 && size <= LIMIT,
        "invalid installation manifest size"
    );
    Ok(sccache_binary_codec::encoding().decode_from(
        Positional {
            file,
            offset: 0,
            remaining: size,
        },
        size,
    )?)
}

/// Verify and publish the producer's actual bytes before any reference is
/// admitted to the scoped memo. The caller cannot select an unrelated blob.
pub fn publish(store: &NativeStore, file: &File) -> Result<Update> {
    ensure!(
        fcntl_get_seals(file)?.contains(SEALS),
        "unsealed compiler observation"
    );
    let metadata = file.metadata()?;
    let size = metadata.len();
    ensure!(
        metadata.is_file() && size > 0 && size <= LIMIT,
        "invalid compiler observation size"
    );
    let staged = store.stage(Positional {
        file,
        offset: 0,
        remaining: size,
    })?;
    let blob = staged.reference();
    ensure!(blob.size == size, "truncated compiler observation");
    let manifest = NativeStore::blob_retention_manifest(blob)?;
    let lease = store.publish_tree_pinned(&manifest, vec![staged])?;
    // The reference names immutable CAS bytes. Any mutable filesystem
    // witness inside those bytes is validated by its consumer.
    let update = Update::PublishImmutable(crate::ipc::encode(&blob)?);
    drop(lease);
    Ok(update)
}

pub fn load(store: &NativeStore, candidate: &[u8]) -> Result<Option<Artifact>> {
    let blob: BlobRef = crate::ipc::decode(candidate)?;
    ensure!(
        blob.size > 0 && blob.size <= LIMIT,
        "invalid retained observation size"
    );
    let manifest = NativeStore::blob_retention_manifest(blob)?;
    let Some(lease) = store.lookup_tree(manifest.id()?)? else {
        return Ok(None);
    };
    ensure!(
        lease.manifest() == &manifest,
        "mismatched observation retention root"
    );
    let (file, encoding) = lease.open_physical(blob.id)?;
    store.record_input_demand([&lease])?;
    Ok(Some(Artifact {
        reference: Reference {
            blob,
            encoding: encoding as u8,
        },
        file,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_observation_uses_existing_cas_and_survives_open_eviction() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let bytes = serde_bytes::ByteBuf::from(vec![37; 9 * 1024 * 1024]);
        let file = encode(&bytes)?;
        let Update::PublishImmutable(candidate) = publish(&store, &file)? else {
            anyhow::bail!("missing publication");
        };
        let artifact =
            load(&store, &candidate)?.ok_or_else(|| anyhow::anyhow!("missing artifact"))?;
        let manifest = NativeStore::blob_retention_manifest(artifact.reference.blob)?;
        store.evict_tree(manifest.id()?)?;
        assert!(load(&store, &candidate)?.is_none());
        assert_eq!(
            artifact.decode::<serde_bytes::ByteBuf>(&mut || Ok(()))?,
            bytes
        );
        Ok(())
    }

    #[test]
    fn mutable_descriptor_is_not_admitted() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let file = tempfile::tempfile()?;
        assert!(publish(&store, &file).is_err());
        Ok(())
    }
}
