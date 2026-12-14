use super::*;
use crate::{
    NativeStore, OwnerLeaseFuture, OwnerLeaseTransport, OwnerLeases, ResultCatalog, TreeIngress,
    TreeIngressLimits, TreeMetadata, wire::OwnerLeaseRequest,
};
use tokio::sync::Notify;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Offer,
    Commit,
    Renew,
}

struct Transport {
    worker: PeerId,
    ingress: Arc<TreeIngress>,
    store: NativeStore,
    leases: OwnerLeases,
    pause: Mutex<Option<Operation>>,
    offer_bodies: Mutex<Vec<(PeerId, bytes::Bytes)>>,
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

    fn offer<'a>(&'a self, worker: PeerId, request: &'a TreeOfferRequest) -> TreeIngressFuture<'a> {
        Box::pin(async move {
            let body = request.encoded()?;
            let decoded = sccache_binary_codec::encoding().decode(&body)?;
            self.offer_bodies
                .lock()
                .map_err(|_| anyhow!("test offers poisoned"))?
                .push((worker, body));
            self.ingress(worker, decoded).await
        })
    }

    fn ingress(&self, worker: PeerId, request: TreeIngressRequest) -> TreeIngressFuture<'_> {
        Box::pin(async move {
            ensure!(worker == self.worker, "invalid route selected");
            let operation = match &request {
                TreeIngressRequest::Offer { .. } => Some(Operation::Offer),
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
        store: store.clone(),
        leases: OwnerLeases::new(store, Duration::from_secs(10), 1024 * 1024)?,
        pause: Mutex::default(),
        offer_bodies: Mutex::default(),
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
async fn failed_candidate_reuses_exact_offer_on_next_worker() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (offers, transport) = fixture(root.path(), Duration::from_secs(5))?;
    let sender = PeerId::from_digest([3; 32]);
    let unavailable = PeerId::from_digest([2; 32]);
    let routes = RouteSet::new("127.0.0.1:12345".parse()?, []);
    let manifest = empty_tree();
    let verified = VerifiedOwnerManifest::new(manifest.clone())?;
    let session = Arc::new(Arc::clone(&offers.sessions).try_acquire_owned()?);
    let (routed, entry) = offers
        .create_offer(
            sender,
            verified,
            vec![(unavailable, routes.clone()), (transport.worker, routes)],
            None,
            session,
        )
        .await?;
    assert_eq!(routed.worker, transport.worker);
    assert_eq!(transport.ingress.refresh(routed.ticket)?.id, routed.id);
    let bodies = transport
        .offer_bodies
        .lock()
        .map_err(|_| anyhow!("test offers poisoned"))?;
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0].0, unavailable);
    assert_eq!(bodies[1].0, transport.worker);
    assert_eq!(bodies[0].1.as_ptr(), bodies[1].1.as_ptr());
    let expected = TreeIngressRequest::Offer {
        ticket: routed.ticket,
        sender,
        manifest: Arc::new(manifest),
    };
    assert_eq!(
        sccache_binary_codec::encoding().decode::<TreeIngressRequest>(&bodies[1].1)?,
        expected
    );
    drop(bodies);
    drop(entry);
    Ok(())
}

#[tokio::test]
async fn closed_explicit_ticket_cannot_be_restored_by_delayed_worker_reply() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (offers, transport) = fixture(root.path(), Duration::from_secs(5))?;
    let sender = PeerId::from_digest([3; 32]);
    for operation in [Operation::Commit, Operation::Renew] {
        let offer = offers
            .offer(
                offers.reserve(sender)?,
                sender,
                VerifiedOwnerManifest::new(empty_tree())?,
            )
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
                Operation::Offer => unreachable!(),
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
        .offer(
            offers.reserve(sender)?,
            sender,
            VerifiedOwnerManifest::new(empty_tree())?,
        )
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

#[tokio::test]
async fn explicit_reservation_replay_binds_sender_manifest_and_worker() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (offers, transport) = fixture(root.path(), Duration::from_secs(5))?;
    let sender = PeerId::from_digest([3; 32]);
    let other = PeerId::from_digest([4; 32]);
    let manifest = empty_tree();
    let id = transport.store.publish_tree(&manifest, Vec::new())?;
    let initial_sessions = offers.sessions.available_permits();
    let initial_metadata = offers.metadata.available_permits();
    let ticket = offers.reserve(sender)?;
    assert_eq!(offers.count()?, 1);
    assert_eq!(offers.sessions.available_permits(), initial_sessions - 1);
    assert!(transport.ingress.refresh(ticket).is_err());
    let verified = VerifiedOwnerManifest::new(manifest.clone())?;
    assert!(
        offers
            .offer(ticket, other, Arc::clone(&verified))
            .await
            .is_err()
    );
    assert!(offers.abandon(ticket, other).is_err());
    let offer = offers.offer(ticket, sender, Arc::clone(&verified)).await?;
    assert_eq!(offer.ticket, ticket);
    assert_eq!(offer.id, id);
    assert_eq!(
        offers.offer(ticket, sender, Arc::clone(&verified)).await?,
        offer
    );
    assert_eq!(offers.sessions.available_permits(), initial_sessions - 1);
    let mut different = manifest;
    different.root.mode = 0o700;
    assert!(
        offers
            .offer(ticket, sender, VerifiedOwnerManifest::new(different)?)
            .await
            .is_err()
    );
    assert_eq!(offers.count()?, 1);
    offers.commit(ticket, sender).await?;
    assert_eq!(transport.store.evict_tree(id)?, crate::Eviction::Pinned);
    offers.close(ticket, sender).await?;
    assert!(offers.offer(ticket, sender, verified).await.is_err());
    assert!(transport.ingress.refresh(ticket).is_err());
    assert_eq!(offers.count()?, 0);
    assert_eq!(offers.sessions.available_permits(), initial_sessions);
    assert_eq!(offers.metadata.available_permits(), initial_metadata);
    Ok(())
}

#[tokio::test]
async fn abandoned_explicit_reservation_fences_inflight_worker_admission() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (offers, transport) = fixture(root.path(), Duration::from_secs(5))?;
    let sender = PeerId::from_digest([3; 32]);
    let manifest = empty_tree();
    let id = transport.store.publish_tree(&manifest, Vec::new())?;
    let sessions = offers.sessions.available_permits();
    let metadata = offers.metadata.available_permits();
    let ingress = transport.ingress.reservation_usage()?;
    let ticket = offers.reserve(sender)?;
    *transport
        .pause
        .lock()
        .map_err(|_| anyhow!("test pause poisoned"))? = Some(Operation::Offer);
    let remote = Arc::clone(&offers);
    let admission = tokio::spawn(async move {
        remote
            .offer(ticket, sender, VerifiedOwnerManifest::new(manifest)?)
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), transport.replied.notified()).await?;
    assert_eq!(transport.ingress.refresh(ticket)?.id, id);
    assert_eq!(transport.ingress.reservation_usage()?.0, ingress.0 + 1);
    assert_eq!(transport.store.evict_tree(id)?, crate::Eviction::Pinned);
    offers.abandon(ticket, sender)?;
    assert_eq!(offers.count()?, 0);
    transport.release.notify_one();
    assert!(
        admission
            .await?
            .is_err_and(|error| error.is::<NativeLeaseRejected>())
    );
    // The late response is fenced, and the worker ticket's guard must
    // release its exact reservation without waiting for either idle timeout.
    tokio::time::timeout(Duration::from_secs(2), async {
        while transport.ingress.refresh(ticket).is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        while transport.store.evict_tree(id)? == crate::Eviction::Pinned {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert_eq!(offers.sessions.available_permits(), sessions);
    assert_eq!(offers.metadata.available_permits(), metadata);
    assert_eq!(transport.ingress.reservation_usage()?, ingress);
    assert_eq!(offers.count()?, 0);
    Ok(())
}

#[tokio::test]
async fn unused_explicit_reservation_is_bounded_and_reaped() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (offers, transport) = fixture(root.path(), Duration::from_millis(500))?;
    let sender = PeerId::from_digest([3; 32]);
    let capacity = offers.sessions.available_permits();
    let tickets = (0..capacity)
        .map(|_| offers.reserve(sender))
        .collect::<Result<Vec<_>>>()?;
    assert!(
        offers
            .reserve(sender)
            .is_err_and(|error| error.is::<NativeServiceBusy>())
    );
    assert_eq!(offers.count()?, capacity);
    tokio::time::sleep(Duration::from_millis(550)).await;
    assert_eq!(offers.reap()?, capacity);
    assert_eq!(offers.sessions.available_permits(), capacity);
    assert_eq!(offers.count()?, 0);
    for ticket in tickets {
        assert!(transport.ingress.refresh(ticket).is_err());
        assert!(
            offers
                .offer(ticket, sender, VerifiedOwnerManifest::new(empty_tree())?)
                .await
                .is_err()
        );
    }
    Ok(())
}

#[tokio::test]
async fn abandon_only_retires_the_named_explicit_offer() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (offers, transport) = fixture(root.path(), Duration::from_secs(5))?;
    let sender = PeerId::from_digest([3; 32]);
    let first = empty_tree();
    let mut second = first.clone();
    second.root.mode = 0o700;
    let first_id = transport.store.publish_tree(&first, Vec::new())?;
    let second_id = transport.store.publish_tree(&second, Vec::new())?;
    let initial_sessions = offers.sessions.available_permits();
    let initial_metadata = offers.metadata.available_permits();
    let initial_ingress = transport.ingress.reservation_usage()?;
    let first_ticket = offers.reserve(sender)?;
    offers
        .offer(first_ticket, sender, VerifiedOwnerManifest::new(first)?)
        .await?;
    let first_metadata = offers.metadata.available_permits();
    let first_ingress = transport.ingress.reservation_usage()?;
    let second_ticket = offers.reserve(sender)?;
    offers
        .offer(second_ticket, sender, VerifiedOwnerManifest::new(second)?)
        .await?;
    assert_eq!(offers.count()?, 2);
    assert_eq!(
        transport.ingress.reservation_usage()?.0,
        initial_ingress.0 + 2
    );
    assert_eq!(
        transport.store.evict_tree(first_id)?,
        crate::Eviction::Pinned
    );
    assert_eq!(
        transport.store.evict_tree(second_id)?,
        crate::Eviction::Pinned
    );

    offers.abandon(second_ticket, sender)?;
    offers.abandon(second_ticket, sender)?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while transport.ingress.refresh(second_ticket).is_ok()
            || transport.store.evict_tree(second_id)? == crate::Eviction::Pinned
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert_eq!(offers.count()?, 1);
    assert_eq!(offers.sessions.available_permits(), initial_sessions - 1);
    assert_eq!(offers.metadata.available_permits(), first_metadata);
    assert_eq!(transport.ingress.reservation_usage()?, first_ingress);
    assert_eq!(transport.ingress.refresh(first_ticket)?.id, first_id);
    assert_eq!(
        transport.store.evict_tree(first_id)?,
        crate::Eviction::Pinned
    );
    offers.close(first_ticket, sender).await?;
    assert_eq!(offers.count()?, 0);
    assert_eq!(offers.sessions.available_permits(), initial_sessions);
    assert_eq!(offers.metadata.available_permits(), initial_metadata);
    assert_eq!(transport.ingress.reservation_usage()?, initial_ingress);
    Ok(())
}
