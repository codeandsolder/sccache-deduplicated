//! Scheduler result admission and publication without scheduler CAS content.
//! A receipt records semantic identity; only a live worker lease proves a hit.
use std::{collections::BTreeSet, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};

use crate::{
    ActionFingerprint, ActionKey, ActionMode, OwnerDirectory, OwnerDiscovery, OwnerLeaseError,
    OwnerLeaseTransport, OwnerMissEvidence, PeerId, RemoteResult, ResultCatalog,
    ResultCatalogStats, ResultId, ResultManifest, ResultReceipt, VerifiedOwnerManifest,
    analytics::{DuplicateMisses, DuplicatePublication},
    coordinator::{ActionFlight, ActionFlights, FlightAdmission, ReuseSelection},
    wire::{RecomputeWitness, TraceContext},
};

/// Admission evidence for a reuse attempt. A miss preserves the exact
/// previous receipt identity for a later conditional metadata publication.
pub enum OwnerLookup {
    Hit(RemoteResult),
    MissingReceipt,
    Unavailable {
        previous: ResultId,
        evidence: OwnerMissEvidence,
    },
}

/// The exclusive owner-backed admission decision. No scheduler content
/// is accessed, even when every worker has lost the previous result.
pub enum OwnerAdmission {
    Hit(RemoteResult),
    Discovery { generation: u64, bytes: Vec<u8> },
    InFlight(crate::FlightObservation),
    Compile(Box<OwnerCompilePermit>),
}

/// A lookup-only replay candidate never acquires compiler ownership.
pub enum ExactProbe {
    Available(OwnerAdmission),
    Missing {
        owner: Option<(ResultId, OwnerMissEvidence)>,
        absence: Option<crate::store::AbsenceWitness>,
        repeated: bool,
    },
}

impl RecomputeWitness {
    fn new(action: ActionKey, receipt: &ResultReceipt) -> Self {
        Self {
            action,
            result: receipt.result(),
            producer: receipt.producer,
            generation: receipt.generation,
        }
    }

    fn matches(self, action: ActionKey, receipt: &ResultReceipt) -> bool {
        self == Self::new(action, receipt)
    }
}

/// Why an exclusive compile permit was granted instead of reusing a result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompileReason {
    MissingReceipt,
    OwnerUnavailable,
    Refresh,
}

/// A single-flight action reservation, bound to the exact previous receipt.
/// It survives until the metadata transaction completes or publication fails.
pub struct OwnerCompilePermit {
    flight: ActionFlight,
    fingerprint: ActionFingerprint,
    previous: Option<ResultId>,
    owner_miss: Option<Box<OwnerMissEvidence>>,
    mode: ActionMode,
    recompute_target: Option<PeerId>,
    results: OwnerResults,
    trace: Option<TraceContext>,
    admission_generation: Option<u64>,
}

impl OwnerCompilePermit {
    #[must_use = "the action key identifies the reserved computation"]
    pub const fn key(&self) -> ActionKey {
        self.flight.key()
    }

    #[must_use = "the compile reason distinguishes misses from refreshes"]
    pub const fn reason(&self) -> CompileReason {
        match (self.mode, self.previous) {
            (ActionMode::Refresh, _) => CompileReason::Refresh,
            (ActionMode::Reuse, None) => CompileReason::MissingReceipt,
            (ActionMode::Reuse, Some(_)) => CompileReason::OwnerUnavailable,
        }
    }

    #[must_use = "owner miss evidence distinguishes unavailable content from failed probes"]
    pub fn take_owner_miss(&mut self) -> Option<(ResultId, OwnerMissEvidence)> {
        self.previous
            .zip(self.owner_miss.take().map(|evidence| *evidence))
    }

    /// Adaptive recomputation is restricted to the worker in the comparison.
    /// The scheduler must revalidate that worker's capacity before assigning.
    #[must_use = "the chosen worker must match the comparison"]
    pub const fn recompute_target(&self) -> Option<PeerId> {
        self.recompute_target
    }

    /// Publish a complete result first, then its independent discovery receipt.
    /// The original permit reserves discovery, never an incompletely keyed executable.
    pub(crate) async fn publish_discovery(
        self,
        producer: PeerId,
        discovery: Vec<u8>,
        fingerprint: ActionFingerprint,
        manifest: Arc<VerifiedOwnerManifest<ResultManifest>>,
        timeout: Duration,
    ) -> Result<RemoteResult> {
        let final_lease = tokio::time::timeout(timeout, async {
            loop {
                match self
                    .results
                    .admit(self.trace, fingerprint.clone(), self.mode)
                    .await?
                {
                    OwnerAdmission::Hit(lease) => return Ok(lease),
                    OwnerAdmission::Compile(permit) => {
                        return permit.publish(producer, manifest).await;
                    }
                    OwnerAdmission::InFlight(observation) => observation.released().await,
                    OwnerAdmission::Discovery { .. } => {
                        anyhow::bail!("resolved action returned discovery metadata")
                    }
                }
            }
        })
        .await
        .context("timed out admitting resolved link")??;
        let catalog = Arc::clone(&self.results.catalog);
        tokio::task::spawn_blocking(move || {
            catalog.publish_discovery(self.key(), &discovery, producer)?;
            drop(self);
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        Ok(final_lease)
    }

    /// Publish only the reserved action, after exact worker acquisition.
    /// The detached transaction retains its exclusive compile permit.
    /// # Errors
    /// Missing producer content, expiry, stale receipt or storage failure.
    pub async fn publish(
        self,
        producer: PeerId,
        verified: Arc<VerifiedOwnerManifest<ResultManifest>>,
    ) -> Result<RemoteResult> {
        ensure!(
            self.recompute_target
                .is_none_or(|target| target == producer),
            "recomputation producer differs from the reserved worker"
        );
        let results = self.results.clone();
        let lease = results
            .owners
            .acquire_on(producer, Arc::clone(&verified))
            .await?
            .context("producing worker does not own its declared result")?;
        ensure!(lease.valid(), OwnerLeaseError::Expired);
        tokio::task::spawn_blocking(move || {
            let (id, duplicate) = results.catalog.publish(
                &self.fingerprint,
                &verified,
                producer,
                self.previous,
                self.mode,
            )?;
            ensure!(
                id == lease.id(),
                "published receipt differs from owner lease"
            );
            ensure!(lease.valid(), OwnerLeaseError::Expired);
            if let (Some(observe), Some(trace), Some(duplicate)) =
                (results.duplicate_observer, self.trace, duplicate)
            {
                observe(trace, self.admission_generation, &duplicate);
            }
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
    duplicate_observer: Option<fn(TraceContext, Option<u64>, &DuplicatePublication)>,
    catalog: Arc<ResultCatalog>,
    owners: OwnerDirectory,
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
        Ok(Self {
            duplicate_observer: None,
            catalog: Arc::new(catalog),
            owners: OwnerDirectory::new(transport, hedge_delay, max_parallel_probes)?,
            flights: ActionFlights::default(),
        })
    }

    /// Attach bounded evidence for committed new-key duplicate publications.
    #[must_use = "use the result service with its observation sink"]
    pub fn with_duplicate_observer(
        mut self,
        observer: fn(TraceContext, Option<u64>, &DuplicatePublication),
    ) -> Self {
        self.duplicate_observer = Some(observer);
        self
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
        self.admit_selected(trace, fingerprint, mode, None).await
    }

    /// Look up a reconstructed exact action without reserving a compiler.
    /// If an actual producer is active, wait for that producer instead of
    /// discarding a candidate which may shortly become a hit.
    pub(crate) async fn probe_exact(
        &self,
        key: ActionKey,
        previous: Option<crate::store::AbsenceWitness>,
    ) -> Result<ExactProbe> {
        let prior = self.flights.observe_exact(key)?;
        if let Some(observation) = &prior
            && observation.confirmed_miss
        {
            return Ok(ExactProbe::Available(OwnerAdmission::InFlight(
                observation.clone(),
            )));
        }
        let (missing, absence, repeated) = if let Some(witness) =
            previous.filter(crate::store::AbsenceWitness::current)
        {
            (None, Some(witness), true)
        } else {
            let catalog = Arc::clone(&self.catalog);
            let (receipt, absence) =
                tokio::task::spawn_blocking(move || catalog.replay_receipt(key)).await??;
            let missing = if let Some(receipt) = receipt {
                match self.acquire_receipt(key, receipt).await? {
                    OwnerLookup::Hit(lease) => {
                        return Ok(ExactProbe::Available(OwnerAdmission::Hit(lease)));
                    }
                    OwnerLookup::MissingReceipt => None,
                    OwnerLookup::Unavailable { previous, evidence } => Some((previous, evidence)),
                }
            } else {
                None
            };
            (missing, absence, false)
        };
        // A producer can appear while a historical candidate is being
        // checked. Waiting for the actual flight takes precedence over
        // reusing a negative catalog observation.
        if let Some(observation) = self.flights.observe_exact(key)?.or(prior) {
            return Ok(ExactProbe::Available(OwnerAdmission::InFlight(observation)));
        }
        Ok(ExactProbe::Missing {
            owner: missing,
            absence,
            repeated,
        })
    }

    /// The discovery group and its exact final results share ordinary
    /// ownership checks and the provisional action's single flight.
    pub(crate) async fn admit_selected(
        &self,
        trace: Option<TraceContext>,
        fingerprint: ActionFingerprint,
        mode: ActionMode,
        rejected_discoveries: Option<&BTreeSet<u64>>,
    ) -> Result<OwnerAdmission> {
        let key = fingerprint.key()?;
        let selection = if mode == ActionMode::Reuse {
            Some(match rejected_discoveries {
                None => ReuseSelection::Exact,
                Some(rejected) => ReuseSelection::Discovery(crate::ContentId(
                    crate::identity::typed_digest(b"sccache-discovery-selection-v1\0", rejected)?,
                )),
            })
        } else {
            None
        };
        let reservation = self.flights.reserve(key, trace, selection)?;
        if let FlightAdmission::InFlight(producer) = &reservation
            && producer.confirmed_miss
        {
            // The identical lookup has already proved that no receipt is
            // usable for this generation. In particular, do not probe the
            // same unavailable owner while its producer negotiates inputs.
            return Ok(OwnerAdmission::InFlight(producer.clone()));
        }
        let (previous, owner_miss) = if mode == ActionMode::Reuse {
            let lookup = if let Some(rejected) = rejected_discoveries {
                let catalog = Arc::clone(&self.catalog);
                let rejected = rejected.clone();
                if let Some((action, generation, bytes)) = tokio::task::spawn_blocking(move || {
                    catalog.next_discovery(key, &rejected, None)
                })
                .await??
                {
                    self.catalog.record_hit(action, generation);
                    return Ok(OwnerAdmission::Discovery { generation, bytes });
                }
                OwnerLookup::MissingReceipt
            } else {
                self.lookup(key).await?
            };
            match lookup {
                OwnerLookup::Hit(lease) => return Ok(OwnerAdmission::Hit(lease)),
                OwnerLookup::MissingReceipt => (None, None),
                OwnerLookup::Unavailable { previous, evidence } => (Some(previous), Some(evidence)),
            }
        } else {
            // A competing forced refresh need not read the catalog.
            if let FlightAdmission::InFlight(producer) = reservation {
                return Ok(OwnerAdmission::InFlight(producer));
            }
            let previous = if rejected_discoveries.is_some() {
                None
            } else {
                self.previous(key).await?
            };
            (previous, None)
        };
        // The watermark is taken before releasing the compile permit to
        // scheduling. Matches published later are not evidence of an
        // already-existing cache entry at admission.
        let admission_generation = if mode == ActionMode::Reuse
            && previous.is_none()
            && rejected_discoveries.is_none()
            && trace.is_some()
            && self.duplicate_observer.is_some()
            && matches!(&reservation, FlightAdmission::Reserved(_))
        {
            let catalog = Arc::clone(&self.catalog);
            Some(tokio::task::spawn_blocking(move || catalog.generation_watermark()).await??)
        } else {
            None
        };
        let admission = match reservation {
            FlightAdmission::InFlight(producer) => OwnerAdmission::InFlight(producer),
            FlightAdmission::Reserved(flight) => {
                if let Some(selection) = selection {
                    flight.confirm_miss(selection)?;
                }
                OwnerAdmission::Compile(Box::new(OwnerCompilePermit {
                    flight,
                    fingerprint,
                    previous,
                    owner_miss: owner_miss.map(Box::new),
                    mode,
                    recompute_target: None,
                    results: self.clone(),
                    trace,
                    admission_generation,
                }))
            }
        };
        Ok(admission)
    }

    /// Capture the durable generation underlying a live hit without reserving
    /// compiler capacity or opening additional content leases. A changed
    /// producer or result means that the caller should obtain a fresh hit.
    ///
    /// # Errors
    /// Returns an error for invalid catalog metadata or storage failure.
    pub async fn recompute_witness(
        &self,
        action: ActionKey,
        lease: &RemoteResult,
    ) -> Result<Option<RecomputeWitness>> {
        if !lease.valid() {
            return Ok(None);
        }
        let receipt = self.receipt(action).await?;
        Ok(receipt
            .filter(|receipt| {
                lease.valid()
                    && receipt.result() == lease.id()
                    && receipt.producer == lease.worker()
            })
            .map(|receipt| RecomputeWitness::new(action, &receipt)))
    }

    /// Reserve a recomputation only if the comparison still describes the
    /// authoritative receipt. Do not wait for another compile: the caller
    /// already has a usable result and can continue its ordinary delivery.
    /// This does not invalidate its existing owner lease or other readers.
    ///
    /// # Errors
    /// Invalid action identity, catalog failure or admission lock failure.
    pub async fn reserve_recompute(
        &self,
        trace: Option<TraceContext>,
        fingerprint: ActionFingerprint,
        witness: RecomputeWitness,
        target: PeerId,
    ) -> Result<Option<OwnerCompilePermit>> {
        let key = fingerprint.key()?;
        ensure!(
            witness.action == key,
            "recomputation witness belongs to another action"
        );
        // Re-running on the existing data owner cannot avoid its delivery.
        if target == witness.producer {
            return Ok(None);
        }
        let FlightAdmission::Reserved(flight) = self.flights.reserve(key, trace, None)? else {
            return Ok(None);
        };
        let Some(receipt) = self.receipt(key).await? else {
            return Ok(None);
        };
        if !witness.matches(key, &receipt) {
            return Ok(None);
        }
        Ok(Some(OwnerCompilePermit {
            flight,
            fingerprint,
            previous: Some(receipt.result()),
            owner_miss: None,
            // This is intentional repeat execution, not a new-key miss.
            // Use the existing conditional replacement publication policy.
            mode: ActionMode::Refresh,
            recompute_target: Some(target),
            results: self.clone(),
            trace,
            admission_generation: None,
        }))
    }

    /// Lookup metadata without establishing availability, for a forced refresh.
    /// # Errors
    /// Receipt metadata or database failure.
    pub async fn previous(&self, action: ActionKey) -> Result<Option<ResultId>> {
        let catalog = Arc::clone(&self.catalog);
        tokio::task::spawn_blocking(move || catalog.previous(action)).await?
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
            return Ok(OwnerLookup::MissingReceipt);
        };
        self.acquire_receipt(action, receipt).await
    }

    async fn acquire_receipt(
        &self,
        action: ActionKey,
        receipt: ResultReceipt,
    ) -> Result<OwnerLookup> {
        let lease = match self
            .owners
            .discover_result(Some(receipt.producer), &receipt.manifest)
            .await?
        {
            OwnerDiscovery::Hit(lease) => lease,
            OwnerDiscovery::Unavailable(evidence) => {
                return Ok(OwnerLookup::Unavailable {
                    previous: receipt.result(),
                    evidence,
                });
            }
        };
        if lease.worker() != receipt.producer {
            let catalog = Arc::clone(&self.catalog);
            let worker = lease.worker();
            let expected = receipt.result();
            // Do not overwrite a newer refresh or resurrect trimmed metadata.
            tokio::task::spawn_blocking(move || catalog.update_producer(action, expected, worker))
                .await??;
        }
        ensure!(lease.valid(), OwnerLeaseError::Expired);
        self.catalog.record_hit(action, receipt.generation);
        Ok(OwnerLookup::Hit(lease))
    }

    #[must_use = "the directory identifies authorized result owners"]
    pub const fn owners(&self) -> &OwnerDirectory {
        &self.owners
    }

    pub(crate) fn catalog(&self) -> Arc<ResultCatalog> {
        Arc::clone(&self.catalog)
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
            exit_code: 0,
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
        permit
            .publish(producer, VerifiedOwnerManifest::new(manifest)?)
            .await
    }

    async fn assert_disconnected_owner_miss(
        results: &OwnerResults,
        fingerprint: ActionFingerprint,
        previous: ResultId,
        preferred: PeerId,
    ) -> Result<()> {
        let OwnerAdmission::Compile(mut permit) =
            results.admit(None, fingerprint, ActionMode::Reuse).await?
        else {
            anyhow::bail!("expected a compile with unavailable owners")
        };
        assert_eq!(permit.reason(), CompileReason::OwnerUnavailable);
        assert_eq!(
            permit.take_owner_miss(),
            Some((
                previous,
                OwnerMissEvidence {
                    preferred_worker: Some(preferred),
                    preferred_live: Some(false),
                    ..OwnerMissEvidence::default()
                }
            ))
        );
        drop(permit);
        Ok(())
    }

    async fn commit_discovery(
        permit: OwnerCompilePermit,
        store: &NativeStore,
        producer: PeerId,
        marker: &str,
    ) -> Result<Vec<u8>> {
        let discovery = crate::owner_test_support::discovery(marker.as_bytes())?;
        let bytes = discovery.encode()?;
        let resolved = action(marker);
        let manifest = publish_worker(store, &resolved, marker.as_bytes())?;
        let result = permit
            .publish_discovery(
                producer,
                bytes.clone(),
                resolved,
                VerifiedOwnerManifest::new(manifest.clone())?,
                Duration::from_secs(2),
            )
            .await?;
        assert_eq!(result.manifest(), &manifest);
        Ok(bytes)
    }

    async fn discovery_hit(
        results: &OwnerResults,
        provisional: &ActionFingerprint,
        rejected: &BTreeSet<u64>,
        expected: &[u8],
    ) -> Result<u64> {
        let OwnerAdmission::Discovery { generation, bytes } = results
            .admit_selected(None, provisional.clone(), ActionMode::Reuse, Some(rejected))
            .await?
        else {
            anyhow::bail!("expected live discovery candidate");
        };
        assert_eq!(bytes, expected);
        Ok(generation)
    }

    async fn assert_discovery_result_resident(
        results: &OwnerResults,
        store: &NativeStore,
        provisional: &ActionFingerprint,
        marker: &str,
        receipt: &[u8],
    ) -> Result<()> {
        let key = crate::wire::DependencyDiscovery::fingerprint(
            provisional.key()?,
            crate::wire::DependencyDiscovery::manifest_bytes(receipt)?.id()?,
        )
        .key()?;
        assert!(store.lookup(key)?.is_none());
        let OwnerLookup::Hit(lease) = results.lookup(action(marker).key()?).await? else {
            anyhow::bail!("missing independently published exact result");
        };
        let Artifact::File { blob, .. } = &lease.manifest().outputs["obj"] else {
            anyhow::bail!("expected final file");
        };
        assert_eq!(blob.id, crate::ContentId::of(marker.as_bytes()));
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercise alternate replay generations, shared flights, refresh and disconnected owners"
    )]
    async fn alternate_discovery_receipts_remain_resident_and_share_the_provisional_flight()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(&dir.path().join("worker"))?;
        let peer = PeerId::from_digest([1; 32]);
        let fleet = Arc::new(Fleet::default());
        fleet.add(peer, store.clone())?;
        let results = OwnerResults::new(
            ResultCatalog::open(&dir.path().join("scheduler"), 11, 64 * 1024)?,
            fleet.clone(),
            Duration::from_millis(10),
            2,
        )?;
        let provisional = action("provisional");
        let empty = BTreeSet::new();
        let admit = async |mode, rejected: &BTreeSet<u64>| {
            results
                .admit_selected(None, provisional.clone(), mode, Some(rejected))
                .await
        };
        let OwnerAdmission::Compile(first) = admit(ActionMode::Reuse, &empty).await? else {
            anyhow::bail!("cold discovery must compile");
        };
        assert!(matches!(
            admit(ActionMode::Reuse, &empty).await?,
            OwnerAdmission::InFlight(_)
        ));
        let first = commit_discovery(*first, &store, peer, "first").await?;
        let first_generation = discovery_hit(&results, &provisional, &empty, &first).await?;
        let rejected = BTreeSet::from([first_generation]);
        let OwnerAdmission::Compile(second) = admit(ActionMode::Reuse, &rejected).await? else {
            anyhow::bail!("an excluded receipt must not block new discovery");
        };
        assert!(matches!(
            admit(ActionMode::Reuse, &rejected).await?,
            OwnerAdmission::InFlight(_)
        ));
        assert_eq!(
            discovery_hit(&results, &provisional, &empty, &first).await?,
            first_generation
        );
        let second = commit_discovery(*second, &store, peer, "second").await?;
        assert_ne!(first, second);

        // Exact results remain on workers; discovery is exclusively catalog metadata.
        for (marker, receipt) in [("first", &first), ("second", &second)] {
            assert_discovery_result_resident(&results, &store, &provisional, marker, receipt)
                .await?;
        }
        let second_generation = discovery_hit(&results, &provisional, &empty, &second).await?;
        assert_eq!(
            discovery_hit(
                &results,
                &provisional,
                &BTreeSet::from([second_generation]),
                &first
            )
            .await?,
            first_generation
        );
        let rejected = BTreeSet::from([first_generation, second_generation]);
        let OwnerAdmission::Compile(abandoned) = admit(ActionMode::Reuse, &rejected).await? else {
            anyhow::bail!("all candidates were rejected");
        };
        drop(abandoned);
        let stats = results.stats()?;
        assert_eq!(stats.entries, 2);
        assert_eq!(stats.discovery_entries, 2);

        // Refresh is exclusive and never returns a discovery hit. A reuse
        // waiter can still acquire historical results while it runs.
        let OwnerAdmission::Compile(refresh) = admit(ActionMode::Refresh, &empty).await? else {
            anyhow::bail!("explicit refresh must compile");
        };
        assert!(matches!(
            admit(ActionMode::Refresh, &empty).await?,
            OwnerAdmission::InFlight(_)
        ));
        assert_eq!(
            discovery_hit(&results, &provisional, &empty, &second).await?,
            second_generation
        );
        assert_eq!(
            commit_discovery(*refresh, &store, peer, "second").await?,
            second
        );
        let renewed_generation = discovery_hit(&results, &provisional, &rejected, &second).await?;
        assert!(renewed_generation > second_generation);
        let stats = results.stats()?;
        assert_eq!(stats.entries, 2);
        assert_eq!(stats.discovery_entries, 2);

        // A newer metadata candidate survives loss of its worker. Its exact
        // result still requires a live owner; the origin can try an older receipt.
        let other_store = NativeStore::open(&dir.path().join("other"))?;
        let other_peer = PeerId::from_digest([2; 32]);
        fleet.add(other_peer, other_store.clone())?;
        let OwnerAdmission::Compile(third) = admit(ActionMode::Refresh, &empty).await? else {
            anyhow::bail!("expected refresh on second owner");
        };
        let third = commit_discovery(*third, &other_store, other_peer, "third").await?;
        fleet.remove(other_peer);
        let third_generation = discovery_hit(&results, &provisional, &empty, &third).await?;
        assert!(matches!(
            results.lookup(action("third").key()?).await?,
            OwnerLookup::Unavailable { .. }
        ));
        assert_eq!(
            discovery_hit(
                &results,
                &provisional,
                &BTreeSet::from([third_generation]),
                &second
            )
            .await?,
            renewed_generation
        );
        Ok(())
    }

    #[tokio::test]
    async fn replica_retention_survives_producer_loss_without_local_action() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = NativeStore::open(&dir.path().join("producer"))?;
        let destination = dir.path().join("replica");
        let replica = NativeStore::open(&destination)?;
        let a = PeerId::from_digest([1; 32]);
        let b = PeerId::from_digest([2; 32]);
        let fleet = Arc::new(Fleet::default());
        fleet.add(a, first.clone())?;
        let results = OwnerResults::new(
            ResultCatalog::open(&dir.path().join("scheduler"), 11, 64 * 1024)?,
            fleet.clone(),
            Duration::from_millis(10),
            2,
        )?;
        let fingerprint = action("replicated-action");
        let manifest = publish_worker(&first, &fingerprint, b"immutable result")?;
        let committed = publish(
            &results,
            fingerprint.clone(),
            manifest.clone(),
            a,
            None,
            ActionMode::Reuse,
        )
        .await?;
        let closure = manifest.blobs()?;
        let root = NativeStore::replica_retention_manifest(&closure)?;
        assert!(replica.publish_tree(&root, Vec::new()).is_err());
        assert!(replica.lookup_tree(root.id()?)?.is_none());
        replica.publish_tree(&root, vec![replica.stage(b"immutable result".as_slice())?])?;
        assert!(replica.lookup(fingerprint.key()?)?.is_none());
        assert_eq!(replica.stats()?.actions, 0);
        drop(replica);
        drop(committed);
        fleet.remove(a);
        drop(first);
        let reopened = NativeStore::open(&destination)?;
        fleet.add(b, reopened.clone())?;
        let OwnerLookup::Hit(hit) = results.lookup(fingerprint.key()?).await? else {
            anyhow::bail!("replica did not recover exact result");
        };
        assert_eq!(hit.worker(), b);
        assert_eq!(hit.manifest(), &manifest);
        assert_eq!(reopened.stats()?.actions, 0);
        Ok(())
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
            OwnerLookup::MissingReceipt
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
            matches!(results.lookup(key).await?, OwnerLookup::Unavailable { previous: id, .. } if id == replacement.id()?)
        );
        assert_disconnected_owner_miss(&results, fingerprint, replacement.id()?, b).await?;
        assert_eq!(results.stats()?.entries, 1);
        Ok(())
    }

    #[tokio::test]
    async fn live_owner_hits_protect_receipts_but_metadata_lookups_do_not() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let scheduler = dir.path().join("scheduler");
        let worker = NativeStore::open(&dir.path().join("worker"))?;
        let peer = PeerId::from_digest([1; 32]);
        let fleet = Arc::new(Fleet::default());
        fleet.add(peer, worker.clone())?;
        let (first, second, third) = (action("first"), action("second"), action("third"));
        let manifest = publish_worker(&worker, &first, b"object")?;
        let catalog = ResultCatalog::open(&scheduler, 11, 4096)?;
        for fingerprint in [&first, &second] {
            catalog.publish(
                fingerprint,
                VerifiedOwnerManifest::new(manifest.clone())?.as_ref(),
                peer,
                None,
                ActionMode::Reuse,
            )?;
        }
        let limit = catalog.stats()?.metadata_bytes;
        drop(catalog);
        let results = OwnerResults::new(
            ResultCatalog::open(&scheduler, 11, limit)?,
            fleet,
            Duration::ZERO,
            1,
        )?;
        let first_key = first.key()?;
        let second_key = second.key()?;
        let third_key = third.key()?;
        assert!(matches!(
            results.lookup(first_key).await?,
            OwnerLookup::Hit(_)
        ));
        assert!(results.receipt(second_key).await?.is_some());
        publish(&results, third, manifest, peer, None, ActionMode::Reuse).await?;
        assert!(results.receipt(first_key).await?.is_some());
        assert!(results.receipt(second_key).await?.is_none());
        assert!(results.receipt(third_key).await?.is_some());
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
    async fn recomputation_is_generation_conditional_target_bound_and_single_flight() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let a = PeerId::from_digest([1; 32]);
        let b = PeerId::from_digest([2; 32]);
        let first = NativeStore::open(&dir.path().join("worker-a"))?;
        let second = NativeStore::open(&dir.path().join("worker-b"))?;
        let fleet = Arc::new(Fleet::default());
        fleet.add(a, first.clone())?;
        fleet.add(b, second.clone())?;
        let results = OwnerResults::new(
            ResultCatalog::open(&dir.path().join("scheduler"), 11, 64 * 1024)?,
            fleet,
            Duration::ZERO,
            2,
        )?;
        let fingerprint = action("compile");
        let key = fingerprint.key()?;
        let original = publish_worker(&first, &fingerprint, b"same bytes")?;
        let lease = publish(
            &results,
            fingerprint.clone(),
            original.clone(),
            a,
            None,
            ActionMode::Reuse,
        )
        .await?;
        let witness = results
            .recompute_witness(key, &lease)
            .await?
            .context("missing live comparison")?;
        assert_eq!(witness.producer(), a);
        assert!(
            results
                .reserve_recompute(None, fingerprint.clone(), witness, a)
                .await?
                .is_none()
        );
        assert!(
            results
                .reserve_recompute(None, action("different"), witness, b)
                .await
                .is_err()
        );
        let permit = results
            .reserve_recompute(None, fingerprint.clone(), witness, b)
            .await?
            .context("missing reservation")?;
        assert_eq!(permit.recompute_target(), Some(b));
        assert!(
            results
                .reserve_recompute(None, fingerprint.clone(), witness, b)
                .await?
                .is_none()
        );
        assert!(matches!(
            results
                .admit(None, fingerprint.clone(), ActionMode::Reuse)
                .await?,
            OwnerAdmission::Hit(_)
        ));
        assert!(permit.publish(a, lease.verified_manifest()).await.is_err());
        let permit = results
            .reserve_recompute(None, fingerprint.clone(), witness, b)
            .await?
            .context("failed reservation was not released")?;
        drop(permit);
        let permit = results
            .reserve_recompute(None, fingerprint.clone(), witness, b)
            .await?
            .context("cancelled reservation was not released")?;
        publish_worker(&second, &fingerprint, b"same bytes")?;
        let updated = permit.publish(b, lease.verified_manifest()).await?;
        assert_eq!(updated.id(), lease.id());
        assert_eq!(updated.worker(), b);
        assert!(lease.valid());
        // An identical result on a better owner is a new delivery opportunity.
        assert!(
            results
                .reserve_recompute(None, fingerprint.clone(), witness, b)
                .await?
                .is_none()
        );
        assert!(results.recompute_witness(key, &lease).await?.is_none());
        let fresh = results
            .recompute_witness(key, &updated)
            .await?
            .context("missing updated witness")?;
        assert_ne!(fresh, witness);
        assert_eq!(fresh.producer(), b);
        assert!(
            results
                .reserve_recompute(None, fingerprint, fresh, a)
                .await?
                .is_some()
        );
        assert_eq!(results.duplicate_misses()?.total.new_keys, 1);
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
            OwnerAdmission::InFlight(observation) if observation.trace == Some(trace))
        );
        assert!(
            matches!(results.admit(None, fingerprint.clone(), ActionMode::Refresh).await?,
            OwnerAdmission::InFlight(observation) if observation.trace == Some(trace))
        );
        assert_eq!(first.reason(), CompileReason::MissingReceipt);
        drop(first);
        let OwnerAdmission::Compile(permit) = results
            .admit(None, fingerprint.clone(), ActionMode::Reuse)
            .await?
        else {
            anyhow::bail!("cancelled permit not released")
        };
        let original = publish_worker(&store, &fingerprint, b"old")?;
        let lease = permit
            .publish(peer, VerifiedOwnerManifest::new(original.clone())?)
            .await?;
        let OwnerAdmission::Compile(refresh) = results
            .admit(None, fingerprint.clone(), ActionMode::Refresh)
            .await?
        else {
            anyhow::bail!("expected refresh")
        };
        assert_eq!(refresh.reason(), CompileReason::Refresh);
        let OwnerAdmission::Hit(hit) = results
            .admit(None, fingerprint.clone(), ActionMode::Reuse)
            .await?
        else {
            anyhow::bail!("refresh hid original receipt")
        };
        assert_eq!(hit.id(), original.id()?);
        let updated = publish_worker(&store, &fingerprint, b"new")?;
        let new_lease = refresh
            .publish(peer, VerifiedOwnerManifest::new(updated.clone())?)
            .await?;
        assert_eq!(new_lease.id(), updated.id()?);
        assert!(lease.valid() && hit.valid());
        let OwnerAdmission::Hit(hit) = results.admit(None, fingerprint, ActionMode::Reuse).await?
        else {
            anyhow::bail!("new receipt not admitted")
        };
        assert_eq!(hit.id(), updated.id()?);
        Ok(())
    }
    #[tokio::test]
    async fn exact_tree_owner_discovery_does_not_require_a_result_receipt() -> Result<()> {
        use crate::{TreeEntry, TreeManifest, TreeMetadata, TreePath, TreeTimestamp};
        let dir = tempfile::tempdir()?;
        let first = NativeStore::open(&dir.path().join("first"))?;
        let second = NativeStore::open(&dir.path().join("second"))?;
        let a = PeerId::from_digest([1; 32]);
        let b = PeerId::from_digest([2; 32]);
        let fleet = Arc::new(Fleet::default());
        fleet.add(a, first)?;
        fleet.add(b, second.clone())?;
        let owners = OwnerDirectory::new(fleet, Duration::ZERO, 2)?;
        let stage = second.stage(&b"tree only"[..])?;
        let blob = stage.reference();
        let root = TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        };
        let tree = TreeManifest {
            root,
            entries: BTreeMap::from([(
                TreePath::new(b"input".to_vec())?,
                TreeEntry::File {
                    blob,
                    metadata: TreeMetadata {
                        mode: 0o644,
                        ..root
                    },
                },
            )]),
        };
        let id = second.publish_tree(&tree, vec![stage])?;
        let lease = owners
            .discover(Some(a), &crate::VerifiedOwnerManifest::new(tree.clone())?)
            .await?
            .into_lease()
            .context("no exact tree owner")?;
        assert_eq!(lease.worker(), b);
        assert_eq!(lease.id(), id);
        assert_eq!(lease.manifest(), &tree);
        assert_eq!(lease.blobs().get(&blob.id), Some(&blob.size));
        assert!(lease.valid());
        second.evict_tree(id)?;
        second.collect_garbage(32)?;
        assert!(second.open_available_physical(blob)?.is_some());
        drop(lease);
        let start = std::time::Instant::now();
        loop {
            second.collect_garbage(32)?;
            if second.open_available_physical(blob)?.is_none() {
                break;
            }
            ensure!(
                start.elapsed() < Duration::from_secs(5),
                "tree owner lease was not released"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            owners
                .discover(None, &crate::VerifiedOwnerManifest::new(tree)?)
                .await?
                .into_lease()
                .is_none()
        );
        Ok(())
    }
}
