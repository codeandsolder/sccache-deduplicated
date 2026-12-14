//! An in-process worker endpoint, scoped to the same exact-content grants
//! and recipient policy as its network listener.
use std::{
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use crate::{
    build_runtime::{
        BlobEncoding, BlobRef, NativeLeaseRejected, PeerId, TreeIngress,
        wire::{
            BlobRecipient, BlobSource, NativeJobPhase, NativeRunRequest, NativeRunResult,
            RoutedTreeOffer, WorkerAllocation,
        },
    },
    dist::{WorkerBlobSource, http::PackageService},
    errors::Result,
};

type OpenContent =
    dyn Fn(BlobRef, BlobRecipient, &str) -> Result<Option<WorkerBlobSource>> + Send + Sync;

type OpenIngress = dyn Fn(PeerId) -> Result<Option<Arc<TreeIngress>>> + Send + Sync;
type OpenPackage = dyn Fn(PeerId) -> Result<Option<Arc<PackageService>>> + Send + Sync;
type RunJob =
    dyn Fn(PeerId, &WorkerAllocation, NativeRunRequest) -> Result<NativeRunResult> + Send + Sync;

type JobObservation =
    std::pin::Pin<Box<dyn std::future::Future<Output = Option<NativeJobPhase>> + Send>>;
type WatchJob = dyn Fn(PeerId, &WorkerAllocation, Option<NativeJobPhase>) -> Result<JobObservation>
    + Send
    + Sync;

struct Services {
    open: Box<OpenContent>,
    ingress: Option<Box<OpenIngress>>,
    package: Option<Box<OpenPackage>>,
    run: Option<Box<RunJob>>,
    watch: Option<Box<WatchJob>>,
}

#[derive(Clone)]
pub struct LocalContent {
    peer: PeerId,
    garage: Option<Arc<crate::build_runtime::GarageConnection>>,
    open: Arc<RwLock<Option<Services>>>,
    read_rate: Arc<AtomicU64>,
    write_rate: Arc<AtomicU64>,
}

impl LocalContent {
    pub(crate) fn new(
        peer: PeerId,
        open: impl Fn(BlobRef, BlobRecipient, &str) -> Result<Option<WorkerBlobSource>>
        + Send
        + Sync
        + 'static,
        ingress: Option<Box<OpenIngress>>,
        package: Option<Box<OpenPackage>>,
        run: Option<Box<RunJob>>,
        watch: Option<Box<WatchJob>>,
    ) -> Self {
        Self {
            peer,
            garage: None,
            open: Arc::new(RwLock::new(Some(Services {
                open: Box::new(open),
                ingress,
                package,
                run,
                watch,
            }))),
            read_rate: Arc::new(AtomicU64::new(0)),
            write_rate: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn with_garage_connection(
        mut self,
        garage: Option<Arc<crate::build_runtime::GarageConnection>>,
    ) -> Self {
        self.garage = garage;
        self
    }

    pub(super) fn garage_connection(&self) -> Option<Arc<crate::build_runtime::GarageConnection>> {
        self.garage.clone()
    }

    pub(super) fn rates(&self) -> crate::build_runtime::wire::LocalCasRates {
        let read = self.read_rate.load(Ordering::Relaxed);
        crate::build_runtime::wire::LocalCasRates {
            read_bytes_per_second: (read != 0).then_some(read),
            write_bytes_per_second: {
                let write = self.write_rate.load(Ordering::Relaxed);
                (write != 0).then_some(write)
            },
        }
    }

    pub(super) fn observe_read(&self, bytes: u64, duration: Duration) {
        Self::observe_rate(&self.read_rate, bytes, duration);
    }

    fn observe_rate(counter: &AtomicU64, bytes: u64, duration: Duration) {
        if bytes < 1 << 20 || duration.is_zero() {
            return;
        }
        let rate = u64::try_from(
            (u128::from(bytes) * 1_000_000_000 / duration.as_nanos()).clamp(1, 1_000_000_000_000),
        )
        .unwrap_or(1_000_000_000_000);
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
            Some(if old == 0 {
                rate
            } else {
                (3 * old + rate).div_ceil(4)
            })
        });
    }

    pub(super) fn owns(&self, source: &BlobSource) -> bool {
        self.owns_peer(source.peer)
    }

    pub(super) const fn peer(&self) -> PeerId {
        self.peer
    }

    pub(super) fn owns_peer(&self, peer: PeerId) -> bool {
        self.peer == peer
    }

    pub(super) fn upload(
        &self,
        offer: &RoutedTreeOffer,
        sender: PeerId,
        blob: BlobRef,
        encoding: BlobEncoding,
        reader: impl std::io::Read,
    ) -> Result<()> {
        anyhow::ensure!(
            self.owns_peer(offer.worker),
            NativeLeaseRejected::Unauthorized
        );
        let services = self
            .open
            .read()
            .map_err(|_| anyhow::anyhow!("local worker content admission poisoned"))?;
        let ingress = services
            .as_ref()
            .and_then(|services| services.ingress.as_ref())
            .ok_or(NativeLeaseRejected::Expired)?;
        let ingress = ingress(sender)?.ok_or(NativeLeaseRejected::Unauthorized)?;
        let started = std::time::Instant::now();
        let result = ingress.upload_reader(offer.ticket, sender, blob, encoding, reader);
        if matches!(result, Ok(true)) {
            Self::observe_rate(&self.write_rate, blob.size, started.elapsed());
        }
        // Keep shutdown fenced until the admitted synchronous upload completes.
        drop(services);
        result.map(|_| ())
    }

    pub(super) fn package(&self, sender: PeerId) -> Result<Arc<PackageService>> {
        let services = self
            .open
            .read()
            .map_err(|_| anyhow::anyhow!("local worker content admission poisoned"))?;
        let package = services
            .as_ref()
            .and_then(|services| services.package.as_ref())
            .ok_or(NativeLeaseRejected::Expired)?;
        let result =
            package(sender)?.ok_or_else(|| anyhow::anyhow!("local package service unavailable"));
        drop(services);
        result
    }

    pub(super) fn run(
        &self,
        sender: PeerId,
        allocation: &WorkerAllocation,
        operation: NativeRunRequest,
    ) -> Result<NativeRunResult> {
        anyhow::ensure!(
            self.owns_peer(allocation.peer),
            NativeLeaseRejected::Unauthorized
        );
        let services = self
            .open
            .read()
            .map_err(|_| anyhow::anyhow!("local worker content admission poisoned"))?;
        let run = services
            .as_ref()
            .and_then(|services| services.run.as_ref())
            .ok_or(NativeLeaseRejected::Expired)?;
        let result = run(sender, allocation, operation);
        drop(services);
        result
    }

    pub(super) fn watch(
        &self,
        sender: PeerId,
        allocation: &WorkerAllocation,
        after: Option<NativeJobPhase>,
    ) -> Result<JobObservation> {
        anyhow::ensure!(
            self.owns_peer(allocation.peer),
            NativeLeaseRejected::Unauthorized
        );
        let services = self
            .open
            .read()
            .map_err(|_| anyhow::anyhow!("local worker content admission poisoned"))?;
        let watch = services
            .as_ref()
            .and_then(|services| services.watch.as_ref())
            .ok_or(NativeLeaseRejected::Expired)?;
        let observation = watch(sender, allocation, after);
        drop(services);
        observation
    }

    // Revoke every clone and wait for admitted synchronous operations.
    // Package operations retain their admitted service independently.
    pub(crate) fn close(&self) {
        drop(
            self.open
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
    }

    pub(crate) fn open(
        &self,
        source: &BlobSource,
        blob: BlobRef,
        recipient: BlobRecipient,
    ) -> Result<Option<WorkerBlobSource>> {
        if !self.owns(source) {
            return Ok(None);
        }
        let open = self
            .open
            .read()
            .map_err(|_| anyhow::anyhow!("local worker content admission poisoned"))?;
        open.as_ref().map_or_else(
            || Ok(None),
            |services| (services.open)(blob, recipient, &source.token),
        )
    }
}
