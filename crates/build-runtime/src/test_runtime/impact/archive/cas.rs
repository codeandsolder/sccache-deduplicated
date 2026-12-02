//! Store immutable successful baselines using the existing native CAS result
//! publication and eviction machinery. No independent baseline cache.

use std::{collections::BTreeMap, io::Read, sync::Arc};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use super::BaselineArchive;
use crate::{
    ActionFingerprint, ActionKey, ActionMode, Artifact, BlobRef, ContentId, NativeStore,
    PreparedTree, ReferenceBlobProvider, ResultId, ResultLease, ResultManifest,
    test_runtime::{
        TestInventory,
        impact::{ShadowBaseline, SourceSnapshot},
    },
};

const METADATA: &str = "baseline";
const SOURCE: &str = "source";

/// An exact immutable publication. The coordinator must carry this handle
/// through a trusted channel, rather than discovering it from PR input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineHandle {
    pub action: ActionKey,
    pub result: ResultId,
}

/// A loaded baseline and its leased previous source snapshot.
pub struct StoredBaseline {
    baseline: ShadowBaseline,
    source: PreparedTree,
    _lease: Arc<ResultLease>,
}

impl StoredBaseline {
    /// Atomically publish a complete successful baseline and its source
    /// tree. Already resident source blobs are retained without restaging.
    ///
    /// # Errors
    /// Incomplete inventory, wrong source snapshot, invalid source bytes,
    /// oversized metadata or storage failure prevents publication.
    pub fn publish(
        store: &NativeStore,
        inventory: &TestInventory,
        baseline: &ShadowBaseline,
        source: &PreparedTree,
        limit: u64,
    ) -> Result<BaselineHandle> {
        ensure!(
            source.id() == inventory.source(),
            "baseline publication source mismatch"
        );
        let archive = BaselineArchive::seal(inventory, baseline)?;
        let bytes = archive.encode(limit)?;
        let blob = BlobRef {
            id: ContentId::of(&bytes),
            size: u64::try_from(bytes.len())?,
        };
        let fingerprint = fingerprint(&archive, blob);
        let manifest = ResultManifest {
            outputs: BTreeMap::from([
                (METADATA.into(), Artifact::File { blob, mode: None }),
                (SOURCE.into(), Artifact::Tree(source.manifest().clone())),
            ]),
            stdout: None,
            stderr: None,
        };
        let reservation = store.reserve_upload(&manifest)?;
        let mut staged = Vec::new();
        for missing in reservation.missing() {
            let stage = if *missing == blob {
                store.stage_expected(*missing, bytes.as_slice())?
            } else {
                store.stage_expected(*missing, source.open_blob(missing.id)?)?
            };
            staged.push(stage);
        }
        let result = store.publish(&fingerprint, &manifest, staged, ActionMode::Reuse)?;
        Ok(BaselineHandle {
            action: result.action,
            result: result.result,
        })
    }

    /// Restore a trusted publication. Evicted evidence is a cache miss;
    /// inconsistent identities or malformed archives are errors.
    ///
    /// # Errors
    /// A mismatched handle, invalid metadata, incomplete inventory or
    /// corrupt source manifest fails admission.
    pub fn load(store: &NativeStore, handle: BaselineHandle, limit: u64) -> Result<Option<Self>> {
        let Some(lease) = store.lookup(handle.action)? else {
            return Ok(None);
        };
        ensure!(
            lease.manifest().id()? == handle.result,
            "baseline result identity mismatch"
        );
        let (blob, tree) = parts(lease.manifest())?;
        let bytes = read_metadata(&lease, blob, limit)?;
        let archive = BaselineArchive::decode(&bytes, limit)?;
        ensure!(
            fingerprint(&archive, blob).key()? == handle.action,
            "baseline action identity mismatch"
        );
        let baseline = archive.restore(&SourceSnapshot::new(tree)?)?;
        let tree = tree.clone();
        let lease = Arc::new(lease);
        let source_lease = Arc::clone(&lease);
        let provider = ReferenceBlobProvider::new(move |blob| {
            // Retain the result lease for the lifetime of every source reader.
            // Decode only the requested changed file, not the entire snapshot.
            let reader = source_lease.open_owned_blob(blob.id)?;
            Ok(Box::new(reader))
        });
        let source = PreparedTree::from_references(tree, &provider)?;
        Ok(Some(Self {
            baseline,
            source,
            _lease: lease,
        }))
    }

    #[must_use = "this is the verified successful shadow baseline"]
    pub const fn baseline(&self) -> &ShadowBaseline {
        &self.baseline
    }

    #[must_use = "the prepared tree retains the previous source CAS lease"]
    pub const fn source(&self) -> &PreparedTree {
        &self.source
    }
}

fn fingerprint(archive: &BaselineArchive, metadata: BlobRef) -> ActionFingerprint {
    ActionFingerprint {
        schema: "native-shadow-baseline-v1".into(),
        components: BTreeMap::from([
            ("scope".into(), archive.scope),
            ("subject".into(), archive.execution.subject),
            ("source".into(), ContentId(archive.attempt.source.0)),
            ("archive".into(), metadata.id),
        ]),
    }
}

fn parts(manifest: &ResultManifest) -> Result<(BlobRef, &crate::TreeManifest)> {
    ensure!(
        manifest.outputs.len() == 2 && manifest.stdout.is_none() && manifest.stderr.is_none(),
        "invalid baseline result contract"
    );
    let Some(Artifact::File { blob, mode: None }) = manifest.outputs.get(METADATA) else {
        anyhow::bail!("missing baseline metadata");
    };
    let Some(Artifact::Tree(tree)) = manifest.outputs.get(SOURCE) else {
        anyhow::bail!("missing baseline source tree");
    };
    Ok((*blob, tree))
}

fn read_metadata(lease: &ResultLease, blob: BlobRef, limit: u64) -> Result<Vec<u8>> {
    ensure!(blob.size <= limit, "baseline metadata exceeds limit");
    let mut bytes = Vec::new();
    lease
        .open_blob(blob.id)?
        .take(blob.size.checked_add(1).context("invalid metadata size")?)
        .read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len())? == blob.size && ContentId::of(&bytes) == blob.id,
        "baseline metadata content mismatch"
    );
    Ok(bytes)
}
