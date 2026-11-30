//! Scheduler result admission and publication without scheduler CAS content.
//! A receipt records semantic identity; only a live worker lease proves a hit.
use std::{collections::VecDeque, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use tokio::task::JoinSet;

use crate::{
    ActionFingerprint, ActionKey, ActionMode, OwnerLeaseError, OwnerLeaseTransport, PeerId,
    RemoteOwnerGroup, RemoteResult, ResultCatalog, ResultCatalogStats, ResultId, ResultManifest,
    ResultReceipt,
    analytics::DuplicateMisses,
    coordinator::{ActionFlight, ActionFlights, FlightAdmission},
    wire::TraceContext,
};

/// Admission evidence for a reuse attempt. A miss preserves the exact
/// previous receipt identity for a later conditional metadata publication.
pub enum OwnerLookup {
    Hit(RemoteResult),
    Miss { previous: Option<ResultId> },
}

/// The exclusive owner-backed admission decision. No scheduler content
/// is accessed, even when every worker has lost the previous result.
pub enum OwnerAdmission {
    Hit(RemoteResult),
    InFlight(Option<TraceContext>),
    Compile(OwnerCompilePermit),
}

/// A single-flight action reservation, bound to the exact previous receipt.
/// It survives until the metadata transaction completes or publication fails.
pub struct OwnerCompilePermit {
    flight: ActionFlight,
    fingerprint: ActionFingerprint,
    previous: Option<ResultId>,
    mode: ActionMode,
    results: OwnerResults,
}

impl OwnerCompilePermit {
    #[must_use]
    pub const fn key(&self) -> ActionKey {
        self.flight.key()
    }

    /// Publish only the reserved action, after exact worker acquisition.
    /// The detached transaction retains its exclusive compile permit.
    /// # Errors
    /// Missing producer content, expiry, stale receipt or storage failure.
    pub async fn publish(self, producer: PeerId, manifest: ResultManifest) -> Result<RemoteResult> {
        let results = self.results.clone();
        let lease = results
            .acquire_on(producer, manifest.clone())
            .await?
            .context("producing worker does not own its declared result")?;
        ensure!(lease.valid(), OwnerLeaseError::Expired);
        tokio::task::spawn_blocking(move || {
            let id = results.catalog.publish(
                &self.fingerprint,
                manifest,
                producer,
                self.previous,
                self.mode,
            )?;
            ensure!(
                id == lease.id(),
                "published receipt differs from owner lease"
            );
            ensure!(lease.valid(), OwnerLeaseError::Expired);
            // Explicit drop keeps the complete permit alive through commit.
            drop(self);
            Ok::<_, anyhow::Error>(lease)
        })
        .await?
    }
}

/// The scheduler's data-free result service. The outer action coordinator
/// owns exclusive compiler permits, while this service owns receipt/lease
/// ordering and worker discovery.
#[derive(Clone)]
pub struct OwnerResults {
    catalog: Arc<ResultCatalog>,
    transport: Arc<dyn OwnerLeaseTransport>,
    hedge_delay: Duration,
    max_parallel_probes: usize,
    flights: ActionFlights,
}

impl OwnerResults {
    /// # Errors
    /// Rejects unusable probe bounds.
    pub fn new(
        catalog: ResultCatalog,
        transport: Arc<dyn OwnerLeaseTransport>,
        hedge_delay: Duration,
        max_parallel_probes: usize,
    ) -> Result<Self> {
        ensure!(
            max_parallel_probes > 0,
            "owner probe parallelism must be nonzero"
        );
        Ok(Self {
            catalog: Arc::new(catalog),
            transport,
            hedge_delay,
            max_parallel_probes,
            flights: ActionFlights::default(),
        })
    }

    /// Reserve a single compilation before examining the durable receipt.
    /// Reuse can still hit a previous exact result while a refresh is active.
    /// No lock is held across owner discovery or durable metadata reads.
    /// # Errors
    /// Invalid fingerprint, metadata or owner discovery failure.
    pub async fn admit(
        &self,
        trace: Option<TraceContext>,
        fingerprint: ActionFingerprint,
        mode: ActionMode,
    ) -> Result<OwnerAdmission> {
        let key = fingerprint.key()?;
        let reservation = self.flights.reserve(key, trace)?;
        let previous = if mode == ActionMode::Reuse {
            match self.lookup(key).await? {
                OwnerLookup::Hit(lease) => return Ok(OwnerAdmission::Hit(lease)),
                OwnerLookup::Miss { previous } => previous,
            }
        } else {
            // A competing forced refresh need not read the catalog.
            if let FlightAdmission::InFlight(producer) = reservation {
                return Ok(OwnerAdmission::InFlight(producer));
            }
            self.previous(key).await?
        };
        Ok(match reservation {
            FlightAdmission::InFlight(producer) => OwnerAdmission::InFlight(producer),
            FlightAdmission::Reserved(flight) => OwnerAdmission::Compile(OwnerCompilePermit {
                flight,
                fingerprint,
                previous,
                mode,
                results: self.clone(),
            }),
        })
    }

    /// Lookup metadata without establishing availability, for a forced refresh.
    /// # Errors
    /// Receipt metadata or database failure.
    pub async fn previous(&self, action: ActionKey) -> Result<Option<ResultId>> {
        Ok(self.receipt(action).await?.map(|receipt| receipt.result))
    }

    async fn receipt(&self, action: ActionKey) -> Result<Option<ResultReceipt>> {
        let catalog = Arc::clone(&self.catalog);
        tokio::task::spawn_blocking(move || catalog.lookup(action)).await?
    }

    /// Resolve a reuse request against live worker owners. The last producer
    /// gets a head start; if it is slow or missing, bounded parallel probes
    /// cover every other live worker, not just approximate inventory hits.
    ///
    /// # Errors
    /// Receipt or discovery metadata failure. Individual unavailable workers
    /// are negative evidence, never authority to manufacture a cache hit.
    pub async fn lookup(&self, action: ActionKey) -> Result<OwnerLookup> {
        let Some(receipt) = self.receipt(action).await? else {
            return Ok(OwnerLookup::Miss { previous: None });
        };
        let Some(lease) = self.find_owner(&receipt).await? else {
            return Ok(OwnerLookup::Miss {
                previous: Some(receipt.result),
            });
        };
        if lease.worker() != receipt.producer {
            let catalog = Arc::clone(&self.catalog);
            let worker = lease.worker();
            let expected = receipt.result;
            // Do not overwrite a newer refresh or resurrect trimmed metadata.
            tokio::task::spawn_blocking(move || catalog.update_producer(action, expected, worker))
                .await??;
        }
        ensure!(lease.valid(), OwnerLeaseError::Expired);
        Ok(OwnerLookup::Hit(lease))
    }

    async fn find_owner(&self, receipt: &ResultReceipt) -> Result<Option<RemoteResult>> {
        let mut candidates = self.transport.live_workers()?;
        candidates.sort_unstable();
        candidates.dedup();
        let preferred = candidates
            .iter()
            .position(|&peer| peer == receipt.producer)
            .map(|index| candidates.remove(index));
        let mut candidates = VecDeque::from(candidates);
        let mut active = JoinSet::new();
        if let Some(worker) = preferred {
            self.start_probe(&mut active, worker, &receipt.manifest);
            if let Ok(Some(outcome)) =
                tokio::time::timeout(self.hedge_delay, active.join_next()).await
                && let Some(lease) = probe_result(outcome)
            {
                return Ok(Some(lease));
            }
        }
        loop {
            while active.len() < self.max_parallel_probes {
                let Some(worker) = candidates.pop_front() else {
                    break;
                };
                self.start_probe(&mut active, worker, &receipt.manifest);
            }
            let Some(outcome) = active.join_next().await else {
                return Ok(None);
            };
            if let Some(lease) = probe_result(outcome) {
                // Dropping outstanding probes aborts their futures; their
                // owner guards release any ambiguously created worker groups.
                return Ok(Some(lease));
            }
        }
    }

    fn start_probe(
        &self,
        active: &mut JoinSet<Result<Option<RemoteResult>>>,
        worker: PeerId,
        manifest: &ResultManifest,
    ) {
        let transport = Arc::clone(&self.transport);
        let manifest = manifest.clone();
        active.spawn(async move {
            RemoteOwnerGroup::open(transport, worker, manifest)
                .await
                .with_context(|| format!("owner probe {worker:?}"))
        });
    }

    /// Acquire a new exact result group on a specific worker. This is used
    /// for the first retained result of a build on that worker as well as
    /// for newly completed compiler actions.
    ///
    /// # Errors
    /// Owner lease or transport failure.
    pub async fn acquire_on(
        &self,
        worker: PeerId,
        manifest: ResultManifest,
    ) -> Result<Option<RemoteResult>> {
        RemoteOwnerGroup::open(Arc::clone(&self.transport), worker, manifest).await
    }

    /// Observe metadata allocation, independently of physical worker stores.
    /// # Errors
    /// Catalog metadata read failure.
    pub fn stats(&self) -> Result<ResultCatalogStats> {
        self.catalog.stats()
    }

    /// Durable global duplicate misses, even across different workers.
    /// # Errors
    /// Counter read failure.
    pub fn duplicate_misses(&self) -> Result<DuplicateMisses> {
        self.catalog.duplicate_misses()
    }
}

fn probe_result(
    outcome: Result<Result<Option<RemoteResult>>, tokio::task::JoinError>,
) -> Option<RemoteResult> {
    match outcome {
        Ok(Ok(lease)) => lease,
        Ok(Err(error)) => {
            log::debug!("native exact owner unavailable: {error:#}");
            None
        }
        Err(error) => {
            log::warn!("native owner probe task failed: {error:#}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Artifact, NativeStore, OwnerLeaseFuture, OwnerLeases, wire::OwnerLeaseRequest};
    use std::{collections::BTreeMap, sync::Mutex};

    #[derive(Default)]
    struct Fleet(Mutex<BTreeMap<PeerId, Arc<OwnerLeases>>>);

    impl Fleet {
        fn add(&self, peer: PeerId, store: NativeStore) -> Result<()> {
            let service = Arc::new(OwnerLeases::new(store, Duration::from_secs(60), 64 * 1024)?);
            self.0.lock().unwrap().insert(peer, service);
            Ok(())
        }

        fn remove(&self, peer: PeerId) {
            self.0.lock().unwrap().remove(&peer);
        }
    }

    impl OwnerLeaseTransport for Fleet {
        fn live_workers(&self) -> Result<Vec<PeerId>> {
            Ok(self.0.lock().unwrap().keys().copied().collect())
        }

        fn request(&self, worker: PeerId, request: OwnerLeaseRequest) -> OwnerLeaseFuture<'_> {
            Box::pin(async move {
                let service = self
                    .0
                    .lock()
                    .unwrap()
                    .get(&worker)
                    .cloned()
                    .context("test worker offline")?;
                service.handle(request)
            })
        }
    }

    fn action(name: &str) -> ActionFingerprint {
        ActionFingerprint {
            schema: name.into(),
            components: BTreeMap::new(),
        }
    }

    fn publish_worker(
        store: &NativeStore,
        action: &ActionFingerprint,
        bytes: &[u8],
    ) -> Result<ResultManifest> {
        let stage = store.stage(bytes)?;
        let manifest = ResultManifest {
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob: stage.reference(),
                    mode: None,
                },
            )]),
            stdout: None,
            stderr: None,
        };
        store.publish(action, &manifest, vec![stage], ActionMode::Refresh)?;
        Ok(manifest)
    }

    async fn publish(
        results: &OwnerResults,
        fingerprint: ActionFingerprint,
        manifest: ResultManifest,
        producer: PeerId,
        expected: Option<ResultId>,
        mode: ActionMode,
    ) -> Result<RemoteResult> {
        let OwnerAdmission::Compile(permit) = results.admit(None, fingerprint, mode).await? else {
            anyhow::bail!("expected compile permit");
        };
        assert_eq!(permit.previous, expected);
        permit.publish(producer, manifest).await
    }

    #[tokio::test]
    async fn metadata_only_publication_and_owner_loss_recover_exact_result() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let scheduler = dir.path().join("scheduler");
        let first = NativeStore::open(&dir.path().join("worker-a"))?;
        let second = NativeStore::open(&dir.path().join("worker-b"))?;
        let a = PeerId::from_digest([1; 32]);
        let b = PeerId::from_digest([2; 32]);
        let fleet = Arc::new(Fleet::default());
        fleet.add(a, first.clone())?;
        fleet.add(b, second.clone())?;
        let transport: Arc<dyn OwnerLeaseTransport> = fleet.clone();
        let results = OwnerResults::new(
            ResultCatalog::open(&scheduler, 11, 64 * 1024)?,
            transport,
            Duration::from_millis(10),
            2,
        )?;
        let fingerprint = action("compile");
        let key = fingerprint.key()?;
        assert!(matches!(
            results.lookup(key).await?,
            OwnerLookup::Miss { previous: None }
        ));
        let original = publish_worker(&first, &fingerprint, b"old result")?;
        // A separate local action on a second worker owns the same bytes.
        let alias = publish_worker(&second, &action("other"), b"old result")?;
        assert_eq!(alias, original);
        let committed = publish(
            &results,
            fingerprint.clone(),
            original.clone(),
            a,
            None,
            ActionMode::Reuse,
        )
        .await?;
        assert_eq!(committed.worker(), a);
        drop(committed);
        let OwnerLookup::Hit(hit) = results.lookup(key).await? else {
            anyhow::bail!("missing primary hit")
        };
        assert_eq!(hit.worker(), a);
        drop(hit);
        fleet.remove(a);
        let OwnerLookup::Hit(hit) = results.lookup(key).await? else {
            anyhow::bail!("missing exact alternate hit")
        };
        assert_eq!(hit.worker(), b);
        assert_eq!(hit.id(), original.id()?);
        assert_eq!(
            results
                .receipt(key)
                .await?
                .context("missing receipt")?
                .producer,
            b
        );

        // A refresh changes only the mapping; the already admitted older
        // result remains pinned on its owner until its consumer releases it.
        second.evict(action("other").key()?)?;
        let replacement = publish_worker(&second, &fingerprint, b"new result")?;
        let updated = publish(
            &results,
            fingerprint.clone(),
            replacement.clone(),
            b,
            Some(original.id()?),
            ActionMode::Refresh,
        )
        .await?;
        assert_eq!(updated.id(), replacement.id()?);
        second.collect_garbage(32)?;
        assert!(
            second
                .open_available_physical(original.outputs["obj"].test_file_blob())?
                .is_some()
        );
        let OwnerLookup::Hit(current) = results.lookup(key).await? else {
            anyhow::bail!("missing refreshed hit")
        };
        assert_eq!(current.manifest(), &replacement);
        drop(current);
        drop(updated);
        drop(hit);

        fleet.remove(b);
        assert!(
            matches!(results.lookup(key).await?, OwnerLookup::Miss { previous: Some(id) } if id == replacement.id()?)
        );
        assert_eq!(results.stats()?.entries, 1);
        assert_eq!(std::fs::read_dir(scheduler)?.count(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn failed_producer_acquisition_cannot_publish_even_with_alternate_content() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let first = NativeStore::open(&dir.path().join("worker-a"))?;
        let second = NativeStore::open(&dir.path().join("worker-b"))?;
        let a = PeerId::from_digest([1; 32]);
        let b = PeerId::from_digest([2; 32]);
        let fleet = Arc::new(Fleet::default());
        fleet.add(a, first)?;
        fleet.add(b, second.clone())?;
        let results = OwnerResults::new(
            ResultCatalog::open(&dir.path().join("scheduler"), 11, 4096)?,
            fleet,
            Duration::ZERO,
            2,
        )?;
        let fingerprint = action("compile");
        let manifest = publish_worker(&second, &fingerprint, b"result")?;
        assert!(
            publish(
                &results,
                fingerprint.clone(),
                manifest.clone(),
                a,
                None,
                ActionMode::Reuse
            )
            .await
            .is_err()
        );
        assert_eq!(results.stats()?.entries, 0);
        let lease = publish(
            &results,
            fingerprint.clone(),
            manifest,
            b,
            None,
            ActionMode::Reuse,
        )
        .await?;
        assert_eq!(lease.worker(), b);
        assert_eq!(results.stats()?.entries, 1);
        Ok(())
    }
    #[tokio::test]
    async fn owner_admission_serializes_compiles_and_keeps_refresh_hits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(&dir.path().join("worker"))?;
        let peer = PeerId::from_digest([1; 32]);
        let fleet = Arc::new(Fleet::default());
        fleet.add(peer, store.clone())?;
        let results = OwnerResults::new(
            ResultCatalog::open(&dir.path().join("scheduler"), 11, 4096)?,
            fleet,
            Duration::ZERO,
            2,
        )?;
        let fingerprint = action("compile");
        let trace = TraceContext::request("producer");
        let OwnerAdmission::Compile(first) = results
            .admit(Some(trace), fingerprint.clone(), ActionMode::Reuse)
            .await?
        else {
            anyhow::bail!("expected first compile")
        };
        assert!(
            matches!(results.admit(None, fingerprint.clone(), ActionMode::Reuse).await?,
            OwnerAdmission::InFlight(Some(producer)) if producer == trace)
        );
        assert!(
            matches!(results.admit(None, fingerprint.clone(), ActionMode::Refresh).await?,
            OwnerAdmission::InFlight(Some(producer)) if producer == trace)
        );
        drop(first);
        let OwnerAdmission::Compile(permit) = results
            .admit(None, fingerprint.clone(), ActionMode::Reuse)
            .await?
        else {
            anyhow::bail!("cancelled permit not released")
        };
        let original = publish_worker(&store, &fingerprint, b"old")?;
        let lease = permit.publish(peer, original.clone()).await?;
        let OwnerAdmission::Compile(refresh) = results
            .admit(None, fingerprint.clone(), ActionMode::Refresh)
            .await?
        else {
            anyhow::bail!("expected refresh")
        };
        let OwnerAdmission::Hit(hit) = results
            .admit(None, fingerprint.clone(), ActionMode::Reuse)
            .await?
        else {
            anyhow::bail!("refresh hid original receipt")
        };
        assert_eq!(hit.id(), original.id()?);
        let updated = publish_worker(&store, &fingerprint, b"new")?;
        let new_lease = refresh.publish(peer, updated.clone()).await?;
        assert_eq!(new_lease.id(), updated.id()?);
        assert!(lease.valid() && hit.valid());
        let OwnerAdmission::Hit(hit) = results.admit(None, fingerprint, ActionMode::Reuse).await?
        else {
            anyhow::bail!("new receipt not admitted")
        };
        assert_eq!(hit.id(), updated.id()?);
        Ok(())
    }
}
