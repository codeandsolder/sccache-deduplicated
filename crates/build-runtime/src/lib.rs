//! Native build storage: action identities, result manifests and immutable files.
//!
//! Workers own physical content and its indexes; the scheduler catalogs metadata.
//! Workers select native or compressed CAS backing independently of wire encoding.
//! Original package archives retain exact bytes; immutable execution trees
//! expose decoded content through a shared read-only filesystem view.

#![deny(rust_2018_idioms)]

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    feature = "normalized-discovery",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod discovery;

#[cfg(all(
    target_os = "linux",
    any(
        feature = "mapping",
        all(
            feature = "normalized-discovery",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
mod process_capture;
#[cfg(all(
    target_os = "linux",
    any(
        feature = "mapping",
        all(
            feature = "normalized-discovery",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
pub use process_capture::QueryControl;
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub use process_capture::capture_command;

/// Which information a native compiler discovery query needs.
#[cfg(all(target_os = "linux", feature = "normalized-discovery"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryMode {
    /// Collect filesystem and executable observations without rewriting metadata.
    Observe,
    /// Stop at the first successful subsequent exec, before its new image
    /// executes userspace code. Capture the installed invocation coordinates.
    /// The initial launcher runs normally; this is not a purity proof.
    SelectExecutable,
    /// Stop at a root-replacing exec, admitting only modeled launcher effects.
    /// No selected image is resumed; unsupported effects abort before entry.
    GuardedSelectExecutable,
    /// Capture bounded process output and own descendant lifetime, without
    /// observing filesystem or executable inputs.
    CaptureOnly,
    /// Capture physical lookup evidence for a reusable deterministic probe,
    /// including unsuccessful pathname lookups.
    Witness,
    /// Collect observations and normalize metadata to the worker contract.
    NormalizeAndObserve,
    /// Collect normalized source observations and physical lookup evidence together.
    NormalizeAndWitness,
    /// Normalize metadata when the compiler itself reports the input closure.
    NormalizeOnly,
}

#[cfg(all(target_os = "linux", feature = "normalized-discovery"))]
pub mod executable;

#[cfg(target_os = "linux")]
pub mod descriptor_wire;
#[cfg(target_os = "linux")]
pub use descriptor_wire::MAX_DESCRIPTOR_BATCH;
#[cfg(unix)]
pub mod process_spawn;
pub mod runtime_receipt;

mod blob_union;
pub use blob_union::merge_blob_maps;

pub mod analytics;
pub use analytics::{
    AdmissionStats, ManifestStatus, ResultCatalogStats, SessionStatus, TicketStatus,
};
#[cfg(feature = "archive")]
pub mod archive;
mod graph;
pub use graph::{BuildDependency, BuildGraph};
mod plan;
pub use plan::{
    ArtifactPublication, CargoMetadataInputs, CompilerInputs, CompilerPlanRequest, CompilerSource,
    JOBSERVER_ENV, PlanAction, PlanCompletion, PlanNode, RegistrySourceRef, ScriptCompletion,
    ScriptOutputs,
};
mod blob_digest;
mod identity;
mod lexical_path;
pub use lexical_path::lexical_path;
mod result_identity {
    include!(concat!(env!("OUT_DIR"), "/result-identity.rs"));
}
pub use blob_digest::{copy_verified, read_verified};
/// Durable action/result namespace generation, independent of CAS representation.
pub use result_identity::RESULT_EPOCH;
/// Schemas used for the native action and compiler result fingerprints.
pub use result_identity::{COMPILER_SCHEMA, EXECUTION_SCHEMA};
mod incremental;
pub use incremental::{
    IncrementalHead, IncrementalIdentity, IncrementalPredecessor, IncrementalSupersession,
    RUST_INCREMENTAL_ARGUMENT, RUST_INCREMENTAL_DIRECTORY,
};
mod installation;
#[cfg(all(
    target_os = "linux",
    any(
        feature = "store",
        all(
            feature = "mapping",
            feature = "normalized-discovery",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
mod logical_metadata;
mod network;
mod observed_reader;
pub use observed_reader::{ObservedReader, ReadObserver};
pub mod test_runtime;
pub use network::{
    ConcurrentCapacity, Direction, DirectionSnapshot, FlowCounters, FlowSample, FlowWindow,
    NetworkCheckpoint, NetworkMeter, NetworkPath, NetworkSnapshot, Peer, PeerCapacity,
    SharedCapacity, TransferDemand, TransferMeter, transfer_seconds,
};
mod owner_ranking;
mod package;
mod placement_class;
pub use owner_ranking::ranked_worker_routes;
pub mod provenance;
pub use installation::{
    COMPILER_METADATA_PATH, CompilerDescriptors, CompilerDriver, CudaHost, InstallationManifest,
    InstallationRecipe, InstalledComponent, read_compiler_descriptors, write_compiler_descriptors,
};
pub use package::{
    ArchiveLength, OriginRouteCosts, PackageArchive, PackageCatalog, PackageCompression,
    PackageDeliveryLimits, PackageIdentity, PackageOffer, PackageOrigin, PackageReceipt,
    PackageRoute, PackageRouteCost, PackageRouteEstimates, PackageSource, PackageTransferCost,
    PackageTransportMetadata, RegistryProjection, RetainedPackage, RetainedRouteEstimates,
    VerifiedRegistryPackage, sha256_hex, validate_upstream_name,
};
mod recipe;
mod residency;
pub use residency::BlobResidency;
mod space_policy;
pub use space_policy::SpacePolicy;
pub mod rust_response;
mod spec;
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub use recipe::{PreparedComposition, PreparedNamespace, PreparedPathLookup};
pub use recipe::{TreeLayer, TreeLayerKind, TreeRecipe};
pub use spec::{
    AddressSpaceLayout, BuildPath, CommandInput, CommandSpec, CompilerResultIdentity,
    ExecutionRoot, ExecutionSpec, OutputSpec,
};
mod tree;
pub mod wire;
pub use identity::{
    ActionFingerprint, ActionKey, ActionMode, Artifact, BlobIntegrityError, BlobRef, ContentId,
    LocalUploadError, OutputKind, ResultId, ResultManifest, validate_blob_subset,
};
pub use tree::{
    TreeEntry, TreeId, TreeManifest, TreeMetadata, TreePartition, TreePath, TreeTimestamp,
};

#[cfg(feature = "store")]
mod blob_codec;
#[cfg(feature = "archive")]
mod physical_io;
#[cfg(feature = "store")]
pub use blob_codec::{
    BlobDestinationError, BlobEncoding, BlobReader, BlobWireEncoder, WireFrame,
    encode as encode_native_blob, encode_raw as encode_native_raw_blob,
    transfer as transfer_native_blob,
};

#[cfg(all(unix, feature = "async-io"))]
pub use blob_codec::{
    CasCodec, CasCodecConfig, EncodedWindow, FrameCredits, cas_codec_statistics,
    configure_cas_codec, configured_cas_codec,
};

#[cfg(all(unix, feature = "async-io"))]
mod disk;
#[cfg(all(unix, feature = "async-io"))]
pub use disk::{initialize_async_disk, read_file_at};

#[cfg(all(unix, feature = "store"))]
mod owner_leases;
#[cfg(all(test, unix, feature = "store"))]
mod owner_test_support;
#[cfg(all(unix, feature = "store"))]
pub use owner_leases::OwnerLeases;
pub use wire::OwnerProjection;

#[cfg(all(unix, feature = "store"))]
mod lease_window;
#[cfg(all(unix, feature = "store"))]
mod remote_owners;
#[cfg(all(unix, feature = "store"))]
pub use remote_owners::{
    OwnerDirectory, OwnerDiscovery, OwnerLeaseError, OwnerLeaseFuture, OwnerLeaseTransport,
    OwnerManifest, OwnerMissEvidence, RemoteLease, RemoteOwnerGroup, RemotePackage, RemoteResult,
    RemoteTree, ResultSizes, VerifiedOwnerManifest,
};
#[cfg(all(unix, feature = "store"))]
mod owner_results;
#[cfg(all(unix, feature = "store"))]
pub use owner_results::{
    CompileReason, OwnerAdmission, OwnerCompilePermit, OwnerLookup, OwnerResults,
};

#[cfg(all(unix, feature = "store"))]
mod coordinator;
#[cfg(all(unix, feature = "store"))]
pub use coordinator::FlightObservation;
#[cfg(all(unix, feature = "store"))]
mod remote_ingress;
#[cfg(all(unix, feature = "store"))]
pub use remote_ingress::{
    PackageCatalogFuture, PackageCatalogQuery, RemoteTreeOffers, TreeIngressFuture,
    TreeIngressTransport, TreeOfferRequest,
};
#[cfg(all(unix, feature = "store"))]
mod transfer;
#[cfg(all(unix, feature = "store"))]
mod tree_ingress;
#[cfg(all(unix, feature = "store"))]
pub use tree_ingress::{TreeIngress, TreeIngressClaim, TreeIngressLimits};
#[cfg(all(unix, feature = "store"))]
mod session;
#[cfg(all(unix, feature = "store"))]
pub use session::{
    AdmissionDecision, AdmissionOwnerEvidence, AdmissionReason, DeliveryReceipt, MaintenanceLeases,
    NativeInputRejected, NativeInputSource, NativeLeaseRejected, NativeServiceBusy, NativeSessions,
    NativeUploadAlreadyStaged, PlacementInputs, PreparedRecompute, RecomputePreparation,
    SchedulePreparation, ScheduleReservation, SessionLimits,
};
#[cfg(all(unix, feature = "store"))]
mod store;
#[cfg(all(unix, feature = "store"))]
pub use store::{
    BlobAcquisition, CacheAnalyticsSampler, CacheStats, ComponentAudit, Eviction,
    EvictionObservation, EvictionRegret, EvictionTarget, GarbageCollected, LeasedContent,
    NativeIndexAudit, NativeStore, PackageArchiveLease, PackageDecoder, PackageImport,
    PackageImportLimits, PackagePolicy, PackagePreparation, PackageSlot, PhysicalStager, Published,
    ReclamationDemand, ReclamationPlan, ReclamationPreview, ResultCatalog, ResultLease,
    ResultReceipt, SchemaInventory, SpaceMaintenanceTiming, SpaceReport, SpaceStatus, StageBudget,
    StageSpaceExhausted, StageSpaceTooLarge, StagedBlob, TreeLease, UploadReservation,
    VerifiedPackage, decode_package_process,
};

#[cfg(all(target_os = "linux", feature = "mapping"))]
mod checkpoint;
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub use checkpoint::{CheckedReader, Checkpoint};
#[cfg(all(target_os = "linux", feature = "store"))]
mod execution;
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub mod sandbox;
#[cfg(all(
    target_os = "linux",
    feature = "store",
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use execution::{ObservationAttempt, execute_observed};

#[cfg(all(target_os = "linux", feature = "store"))]
pub use execution::{
    CapturedExecution, CompilerCgroup, EarlyArtifact, EarlyArtifactObserver, ExecutionObserver,
    ExecutionPhase, ExecutionPolicy, ExecutionTimings, LinkExecution, LinkExit, LinkReply,
    LinkRequest, LiveLinker, ObservedIncrementalSeed, acquire_execution_inputs, execute,
    execute_with_linker, runtime_response_tree,
};

#[cfg(all(target_os = "linux", feature = "store"))]
pub use store::{InstallationMount, MountedTree, mountinfo_path};
#[cfg(all(target_os = "linux", feature = "mapping"))]
mod tree_fs;
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub use tree_fs::{MaterializationStats, MaterializedTree, TreeStaging, materialize_tree};

#[cfg(any(
    all(unix, feature = "store"),
    all(
        target_os = "linux",
        any(feature = "mapping", feature = "normalized-discovery")
    )
))]
mod metadata_clock;
#[cfg(any(
    all(unix, feature = "store"),
    all(
        target_os = "linux",
        any(feature = "mapping", feature = "normalized-discovery")
    )
))]
pub use metadata_clock::MetadataClock;
#[cfg(any(target_os = "linux", all(unix, feature = "store")))]
mod file_version;
#[cfg(all(
    target_os = "linux",
    any(feature = "mapping", feature = "normalized-discovery")
))]
pub use file_version::FileObservation;
#[cfg(any(target_os = "linux", all(unix, feature = "store")))]
pub use file_version::FileVersion;
#[cfg(all(target_os = "linux", feature = "mapping"))]
mod mapped;
#[cfg(all(target_os = "linux", feature = "mapping"))]
mod source;
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub use mapped::{
    DescriptorDigestProvider, DescriptorMemo, DescriptorMiss, DiscoveryFileIdentity,
    IndexedRegistryPackage, InstallationCatalog, InstallationReport, InstalledTreeRecord,
    InvocationDigests, MappedMetadata, MappedTree, OpenedBlob, PinnedInput, PreparedScriptResult,
    PreparedTree, ReferenceBlobProvider, ReferenceReplacement, ReferenceResolver,
    RetainedTreeMetadata, SourceDigestCache, hash_descriptor,
};

#[cfg(all(target_os = "linux", feature = "mapping"))]
pub use source::try_reflink;

// Cluster principals are independent of socket endpoints and TLS implementation.
pub use sccache_peer_identity::PeerId;

#[cfg(all(target_os = "linux", feature = "store"))]
mod content_spool;
#[cfg(all(target_os = "linux", feature = "store"))]
mod fuse_session;
#[cfg(all(target_os = "linux", feature = "store"))]
pub mod intermediate_fs;
