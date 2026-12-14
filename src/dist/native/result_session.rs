//! A build-scoped lease for immutable intermediate artifacts.
use super::{NativeCacheClient, RetainedFile, renewal::Renewal};
use crate::build_runtime::{
    BlobRef, ContentId, IndexedRegistryPackage, PackageReceipt, ResultManifest, wire::Ticket,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    fs::File,
    os::fd::AsRawFd,
    sync::{Arc, Mutex},
    time::Duration,
};

pub(super) fn early_groups(
    names: BTreeMap<String, Ticket>,
    retained: &BTreeMap<Ticket, std::sync::Arc<NativeResultSession>>,
) -> Result<super::client::EarlyGroups> {
    names
        .into_iter()
        .map(|(name, token)| {
            Ok((
                name,
                std::sync::Arc::clone(
                    retained
                        .get(&token)
                        .context("missing early retention group")?,
                ),
            ))
        })
        .collect()
}

pub(super) fn resolve_groups(
    tokens: std::collections::BTreeSet<Ticket>,
    registry: Option<(&Registry, u32)>,
) -> Result<BTreeMap<Ticket, std::sync::Arc<NativeResultSession>>> {
    tokens
        .into_iter()
        .map(|token| {
            let (registry, uid) = registry.context("retention registry unavailable")?;
            Ok((token, registry.get(uid, token)?))
        })
        .collect()
}

/// One immutable index and one encoded IPC frame, owned by the build lease.
pub struct RetainedRegistryPackage {
    pub index: IndexedRegistryPackage,
    encoded: File,
}

impl RetainedRegistryPackage {
    fn new(index: IndexedRegistryPackage) -> Result<Self> {
        let encoded = crate::server::shared::probe_artifact::encode(&index)?;
        Ok(Self { index, encoded })
    }

    // Reopen the sealed descriptor rather than dup it: concurrent IPC
    // readers must have independent file offsets.
    pub fn open_metadata(&self) -> Result<File> {
        Ok(File::open(format!(
            "/proc/self/fd/{}",
            self.encoded.as_raw_fd()
        ))?)
    }
}

pub struct NativeResultSession {
    client: NativeCacheClient,
    group: Ticket,
    renewals: Option<Renewal>,
    blobs: Mutex<BTreeMap<ContentId, u64>>,
    packages: Mutex<BTreeMap<PackageReceipt, Arc<RetainedRegistryPackage>>>,
}

impl NativeResultSession {
    pub fn open(client: NativeCacheClient, interval: Duration) -> Result<Self> {
        let client = client.for_recovery_generation();
        let group = client.open_retention()?;
        let mut session = Self {
            client,
            group,
            renewals: None,
            blobs: Mutex::new(BTreeMap::new()),
            packages: Mutex::new(BTreeMap::new()),
        };
        let renewals = Renewal::start_retention(session.client.clone(), group, interval)?;

        session.renewals = Some(renewals);
        Ok(session)
    }

    fn check(&self) -> Result<()> {
        self.renewals
            .as_ref()
            .context("closed intermediate session")?
            .check()
            .map_err(|error| self.client.recover_error(error))
    }

    pub(super) fn retain(
        &self,
        client: &NativeCacheClient,
        action: Ticket,
        manifest: &ResultManifest,
    ) -> Result<()> {
        self.check()?;
        let blobs = manifest.blobs()?;
        client
            .retain_result(self.group, action, manifest.id()?)
            .map_err(|error| self.client.recover_error(error))?;
        self.record_blobs(blobs)
    }

    pub(super) async fn retain_early(
        &self,
        client: &NativeCacheClient,
        action: Ticket,
        name: &str,
        timeout: Duration,
    ) -> Result<Option<crate::build_runtime::wire::EarlyArtifactReceipt>> {
        self.check()?;
        let receipt = client
            .retain_early_artifact(self.group, action, name, timeout)
            .await
            .map_err(|error| self.client.recover_error(error))?;
        if let Some(receipt) = &receipt {
            ensure!(
                receipt.name == name && receipt.mode <= 0o777,
                "incorrect early artifact receipt"
            );
            self.record_blobs(BTreeMap::from([(receipt.blob.id, receipt.blob.size)]))?;
        }
        Ok(receipt)
    }

    fn record_blobs(&self, blobs: BTreeMap<ContentId, u64>) -> Result<()> {
        let mut retained = self
            .blobs
            .lock()
            .map_err(|_| anyhow::anyhow!("intermediate session poisoned"))?;
        for (id, size) in blobs {
            ensure!(
                retained.get(&id).is_none_or(|old| *old == size),
                "conflicting retained content size"
            );
            retained.insert(id, size);
        }
        drop(retained);
        Ok(())
    }

    pub fn retain_package(
        &self,
        identity: crate::build_runtime::PackageIdentity,
        upstream: String,
        path: String,
        offline: bool,
    ) -> Result<Option<Arc<RetainedRegistryPackage>>> {
        self.check()?;
        let locator = super::PackageLocator {
            identity,
            expected_size: None,
            upstream,
            path,
        };
        locator.validate()?;
        let Some(package) = self.acquire_retained_package(&locator, offline)? else {
            return Ok(None);
        };
        let receipt = package.receipt;
        let retained = self
            .packages
            .lock()
            .map_err(|_| anyhow::anyhow!("intermediate package map poisoned"))?
            .get(&receipt)
            .cloned();
        if let Some(retained) = retained {
            return Ok(Some(retained));
        }
        let index = IndexedRegistryPackage::new(package)?;
        self.record_blobs(index.blobs().clone())?;
        let package = Arc::new(RetainedRegistryPackage::new(index)?);
        let mut retained = self
            .packages
            .lock()
            .map_err(|_| anyhow::anyhow!("intermediate package map poisoned"))?;
        let package = Arc::clone(retained.entry(receipt).or_insert(package));
        drop(retained);
        Ok(Some(package))
    }

    pub(crate) fn acquire_retained_package(
        &self,
        locator: &super::PackageLocator,
        offline: bool,
    ) -> Result<Option<crate::build_runtime::RetainedPackage>> {
        for _ in 0..3 {
            self.check()?;
            let runtime = crate::http_client::io_runtime()?;
            let package = if offline {
                runtime.block_on(self.client.lookup_package_tree(locator.identity))?
            } else {
                Some(runtime.block_on(self.client.acquire_package_tree(locator))?)
            };
            let Some(package) = package else {
                return Ok(None);
            };
            if self
                .client
                .retain_package(self.group, &package)
                .map_err(|error| self.client.recover_error(error))?
            {
                return Ok(Some(package));
            }
        }
        anyhow::bail!("package owner disappeared before build retention")
    }

    #[cfg(feature = "dist-server")]
    pub(crate) fn retain_installation_original(
        &self,
        locator: &super::PackageLocator,
        source: crate::build_runtime::PackageSource,
        tree: crate::build_runtime::TreeId,
        offline: bool,
    ) -> Result<()> {
        let original = self
            .acquire_retained_package(locator, offline)?
            .context("original Rust installer unavailable")?;
        ensure!(
            original.receipt.source == source && original.receipt.tree == tree,
            "Rust installer provenance changed during acquisition"
        );
        self.record_blobs(original.manifest.blobs()?)
    }

    /// Return only a package receipt acquired by this live retention group.
    /// No registry request or new scheduler acquisition is needed.
    pub fn retained_package(
        &self,
        receipt: PackageReceipt,
    ) -> Result<Arc<RetainedRegistryPackage>> {
        self.check()?;
        self.packages
            .lock()
            .map_err(|_| anyhow::anyhow!("intermediate package map poisoned"))?
            .get(&receipt)
            .cloned()
            .context("package receipt not retained by this build")
    }

    /// Authorize exact originals before deriving any link-facing view.
    /// # Errors
    /// Missing authorization, owner lease failure or invalid projection reply.
    pub fn project_archives(
        &self,
        originals: &[BlobRef],
    ) -> Result<Vec<crate::build_runtime::OwnerProjection>> {
        self.authorize(originals)?;
        let outcomes = self
            .client
            .project_retained_archives(self.group, originals)
            .map_err(|error| self.client.recover_error(error))?;
        self.record_blobs(
            outcomes
                .iter()
                .filter_map(|outcome| match outcome {
                    crate::build_runtime::OwnerProjection::Projected(blob) => {
                        Some((blob.id, blob.size))
                    }
                    _ => None,
                })
                .collect(),
        )?;
        Ok(outcomes)
    }

    pub fn authorize(&self, blobs: &[BlobRef]) -> Result<()> {
        self.check()?;
        let retained = self
            .blobs
            .lock()
            .map_err(|_| anyhow::anyhow!("intermediate session poisoned"))?;
        validate_authorization(&retained, blobs)
    }

    /// Read verified content under this build's exact retention grant.
    /// # Errors
    /// The lease or content is unavailable.
    pub fn read(&self, blob: BlobRef) -> Result<RetainedFile> {
        crate::http_client::io_runtime()?.block_on(self.read_async(blob))
    }

    /// Asynchronous retained-content read for callers on the node reactor.
    /// # Errors
    /// The lease or content is unavailable.
    pub(crate) async fn read_async(&self, blob: BlobRef) -> Result<RetainedFile> {
        self.authorize(&[blob])?;
        self.client
            .download_retained_async(self.group, blob)
            .await
            .map_err(|error| self.client.recover_error(error))
    }
}

fn validate_authorization(retained: &BTreeMap<ContentId, u64>, blobs: &[BlobRef]) -> Result<()> {
    ensure!(
        !blobs.is_empty() && blobs.len() <= crate::protocol::MAX_INTERMEDIATE_AUTHORIZATION_BLOBS,
        "invalid intermediate authorization batch size"
    );
    ensure!(
        blobs
            .iter()
            .all(|blob| retained.get(&blob.id) == Some(&blob.size)),
        "content not retained by this build"
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn authorization_requires_every_exact_blob_and_bounds_batch_size() -> Result<()> {
    let a = BlobRef {
        id: ContentId::of(b"a"),
        size: 1,
    };
    let b = BlobRef {
        id: ContentId::of(b"bb"),
        size: 2,
    };
    let retained = BTreeMap::from([(a.id, a.size), (b.id, b.size)]);
    validate_authorization(&retained, &[a, b])?;
    validate_authorization(
        &retained,
        &[a; crate::protocol::MAX_INTERMEDIATE_AUTHORIZATION_BLOBS],
    )?;
    assert!(validate_authorization(&retained, &[]).is_err());
    assert!(
        validate_authorization(
            &retained,
            &[a; crate::protocol::MAX_INTERMEDIATE_AUTHORIZATION_BLOBS + 1]
        )
        .is_err()
    );
    assert!(validate_authorization(&retained, &[a, BlobRef { id: b.id, size: 3 }]).is_err());
    assert!(
        validate_authorization(
            &retained,
            &[
                a,
                BlobRef {
                    id: ContentId::of(b"x"),
                    size: 1
                }
            ]
        )
        .is_err()
    );
    Ok(())
}

impl Drop for NativeResultSession {
    fn drop(&mut self) {
        let renewals = self.renewals.take();
        let client = self.client.clone();
        let group = self.group;
        let cleanup = move || {
            drop(renewals);
            if let Err(error) = client.close_retention(group) {
                log::debug!("intermediate lease close: {error:#}");
            }
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(cleanup);
        } else {
            cleanup();
        }
    }
}

/// Tokens exposed to the local filesystem never contain scheduler authority.
#[derive(Default)]
pub struct Registry {
    groups: Mutex<BTreeMap<Ticket, (u32, std::sync::Weak<NativeResultSession>)>>,
}

impl Registry {
    pub(crate) fn insert(
        &self,
        uid: u32,
        session: &std::sync::Arc<NativeResultSession>,
    ) -> Result<Ticket> {
        let mut groups = self
            .groups
            .lock()
            .map_err(|_| anyhow::anyhow!("intermediate registry poisoned"))?;
        groups.retain(|_, (_, group)| group.strong_count() > 0);
        loop {
            let token = Ticket(rand::random());
            if let std::collections::btree_map::Entry::Vacant(entry) = groups.entry(token) {
                entry.insert((uid, std::sync::Arc::downgrade(session)));
                return Ok(token);
            }
        }
    }

    pub(crate) fn get(
        &self,
        uid: u32,
        token: Ticket,
    ) -> Result<std::sync::Arc<NativeResultSession>> {
        let groups = self
            .groups
            .lock()
            .map_err(|_| anyhow::anyhow!("intermediate registry poisoned"))?;
        let (owner, group) = groups.get(&token).context("unknown intermediate session")?;
        ensure!(*owner == uid, "intermediate session owner mismatch");
        let group = group.upgrade().context("intermediate session closed");
        drop(groups);
        group
    }
}
