use super::*;
use crate::{
    NativeStore, OwnerLeaseFuture, OwnerLeaseTransport, OwnerLeases, ResultCatalog, TreeIngress,
    TreeIngressLimits, TreeMetadata, wire::OwnerLeaseRequest,
};
use tokio::sync::Notify;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Commit,
    Renew,
}

struct Transport {
    worker: PeerId,
    ingress: Arc<TreeIngress>,
    leases: OwnerLeases,
    pause: Mutex<Option<Operation>>,
    replied: Notify,
    release: Notify,
}

impl OwnerLeaseTransport for Transport {
    fn live_workers(&self) -> Result<Vec<PeerId>> {
        Ok(vec![self.worker])
    }
    fn request(&self, worker: PeerId, request: OwnerLeaseRequest) -> OwnerLeaseFuture<'_> {
        Box::pin(async move {
            ensure!(worker == self.worker, "unexpected worker");
            self.leases.handle(request)
        })
    }
}

impl TreeIngressTransport for Transport {
    fn workers(&self) -> Result<BTreeMap<PeerId, RouteSet>> {
        Ok(BTreeMap::from([
            (self.worker, RouteSet::new("127.0.0.1:12345".parse()?, [])),
            (
                PeerId::from_digest([2; 32]),
                RouteSet::new("0.0.0.0:0".parse()?, []),
            ),
        ]))
    }

    fn package_catalog(
        &self,
        _worker: PeerId,
        _query: Arc<PackageCatalogQuery>,
    ) -> PackageCatalogFuture<'_> {
        Box::pin(async { anyhow::bail!("unexpected package query") })
    }

    fn ingress(&self, worker: PeerId, request: TreeIngressRequest) -> TreeIngressFuture<'_> {
        Box::pin(async move {
            ensure!(worker == self.worker, "invalid route selected");
            let operation = match &request {
                TreeIngressRequest::Commit { .. } => Some(Operation::Commit),
                TreeIngressRequest::Renew { .. } => Some(Operation::Renew),
                _ => None,
            };
            let reply = self.ingress.handle(request).await?;
            let pause = {
                let mut pause = self
                    .pause
                    .lock()
                    .map_err(|_| anyhow!("test pause poisoned"))?;
                if operation.is_some() && *pause == operation {
                    *pause = None;
                    true
                } else {
                    false
                }
            };
            if pause {
                self.replied.notify_one();
                self.release.notified().await;
            }
            Ok(reply)
        })
    }
}

fn fixture(
    root: &std::path::Path,
    lifetime: Duration,
) -> Result<(Arc<RemoteTreeOffers>, Arc<Transport>)> {
    let store = NativeStore::open(&root.join("worker"))?;
    let transport = Arc::new(Transport {
        worker: PeerId::from_digest([1; 32]),
        ingress: Arc::new(TreeIngress::new(
            store.clone(),
            TreeIngressLimits {
                idle_timeout: Duration::from_secs(10),
                metadata_bytes: 1024 * 1024,
                concurrent_uploads: 4,
                uploads_per_tree: 2,
            },
        )?),
        leases: OwnerLeases::new(store, Duration::from_secs(10), 1024 * 1024)?,
        pause: Mutex::default(),
        replied: Notify::new(),
        release: Notify::new(),
    });
    let offers = Arc::new(RemoteTreeOffers::new(
        OwnerDirectory::new(transport.clone(), Duration::ZERO, 2)?,
        Arc::new(ResultCatalog::open(&root.join("catalog"), 1, 1024 * 1024)?),
        transport.clone(),
        lifetime,
        8,
        1024 * 1024,
    )?);
    Ok((offers, transport))
}

fn empty_tree() -> TreeManifest {
    TreeManifest {
        root: TreeMetadata::COMPILER_DIRECTORY,
        entries: BTreeMap::new(),
    }
}

#[tokio::test]
async fn closed_explicit_ticket_cannot_be_restored_by_delayed_worker_reply() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (offers, transport) = fixture(root.path(), Duration::from_secs(5))?;
    let sender = PeerId::from_digest([3; 32]);
    for operation in [Operation::Commit, Operation::Renew] {
        let offer = offers
            .offer(sender, VerifiedOwnerManifest::new(empty_tree())?)
            .await?;
        assert_eq!(offer.worker, transport.worker);
        *transport
            .pause
            .lock()
            .map_err(|_| anyhow!("test pause poisoned"))? = Some(operation);
        let remote = Arc::clone(&offers);
        let request = tokio::spawn(async move {
            match operation {
                Operation::Commit => remote.commit(offer.ticket, sender).await.map(|_| ()),
                Operation::Renew => remote.renew(offer.ticket, sender).await.map(|_| ()),
            }
        });
        tokio::time::timeout(Duration::from_secs(2), transport.replied.notified()).await?;
        offers.close(offer.ticket, sender).await?;
        transport.release.notify_one();
        let failure = request.await?.err().context("closed ticket accepted")?;
        assert_eq!(
            failure.downcast_ref::<NativeLeaseRejected>(),
            Some(&NativeLeaseRejected::Expired)
        );
        assert_eq!(offers.count()?, 0);
        assert!(offers.manifest(offer.id)?.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn slow_action_publication_obtains_fresh_worker_proof() -> Result<()> {
    let root = tempfile::tempdir()?;
    let lifetime = Duration::from_millis(250);
    let (offers, transport) = fixture(root.path(), lifetime)?;
    let sender = PeerId::from_digest([3; 32]);
    let input = Arc::new(
        offers
            .offer_input(transport.worker, sender, empty_tree())
            .await?,
    );
    let ticket = input.initial().ticket;
    *transport
        .pause
        .lock()
        .map_err(|_| anyhow!("test pause poisoned"))? = Some(Operation::Commit);
    let remote = Arc::clone(&input);
    let commit = tokio::spawn(async move { remote.commit(ticket).await });
    tokio::time::timeout(Duration::from_secs(2), transport.replied.notified()).await?;
    tokio::time::sleep(lifetime).await;
    assert!(!input.live());
    transport.release.notify_one();
    commit.await??;
    assert!(input.committed());
    assert!(input.live());
    assert!(input.renew(Ticket([0; 32])).await.is_err());
    drop(input);
    Ok(())
}

#[tokio::test]
async fn definitive_worker_expiry_revokes_manifest_and_fences_delayed_proof() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (offers, transport) = fixture(root.path(), Duration::from_secs(5))?;
    let sender = PeerId::from_digest([3; 32]);
    let offer = offers
        .offer(sender, VerifiedOwnerManifest::new(empty_tree())?)
        .await?;
    offers.commit(offer.ticket, sender).await?;
    assert!(offers.manifest(offer.id)?.is_some());
    *transport
        .pause
        .lock()
        .map_err(|_| anyhow!("test pause poisoned"))? = Some(Operation::Renew);
    let remote = Arc::clone(&offers);
    let delayed = tokio::spawn(async move { remote.renew(offer.ticket, sender).await });
    tokio::time::timeout(Duration::from_secs(2), transport.replied.notified()).await?;
    transport.ingress.release(offer.ticket)?;
    let rejection = offers
        .renew(offer.ticket, sender)
        .await
        .err()
        .context("worker expiry accepted")?;
    assert_eq!(
        rejection.downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Expired)
    );
    assert!(offers.manifest(offer.id)?.is_none());
    transport.release.notify_one();
    assert!(delayed.await?.is_err());
    assert_eq!(offers.reap()?, 1);
    Ok(())
}

#[tokio::test]
async fn definitive_worker_expiry_revokes_action_scoped_offer() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (offers, transport) = fixture(root.path(), Duration::from_secs(5))?;
    let sender = PeerId::from_digest([3; 32]);
    let input = offers
        .offer_input(transport.worker, sender, empty_tree())
        .await?;
    let ticket = input.initial().ticket;
    input.commit(ticket).await?;
    assert!(input.live());
    transport.ingress.release(ticket)?;
    assert!(input.renew(ticket).await.is_err());
    assert!(!input.live());
    assert!(input.refresh().await.is_err());
    drop(input);
    Ok(())
}
