//! In-process worker endpoint with the same admission and authorization as its network listener.
use std::sync::{Arc, RwLock};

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
    open: Arc<RwLock<Option<Services>>>,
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
            open: Arc::new(RwLock::new(Some(Services {
                open: Box::new(open),
                ingress,
                package,
                run,
                watch,
            }))),
        }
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
        let result = ingress.upload_reader(offer.ticket, sender, blob, encoding, reader);
        // Keep shutdown fenced until the admitted synchronous upload completes.
        drop(services);
        result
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
        watch(sender, allocation, after)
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
