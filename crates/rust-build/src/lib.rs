//! Independent Rust workspace planning. The on-disk manifest and lock formats
//! are interchange formats; reusable Cargo schemas are linked directly, and
//! no Cargo executable participates in native planning.
mod filenames;
mod options;
mod planner;
pub mod settings;
pub use options::{BuildMode, PlanFlag, PlanOptions, TargetSelection, effective_profile};
pub use planner::{Planner, RetainedExecutable, SelectedPlan};
pub use settings::{CompilerIdentity, Settings, Toolchain};
mod manifest;
mod snapshot;
mod toml_fields;
mod workspace_io;
pub use snapshot::WorkspaceSnapshot;
pub use workspace_io::WorkspaceInputs;
mod metadata;
mod platform;
mod profile;
mod registry;
mod resolution_snapshot;
mod resolve;
pub use resolution_snapshot::ResolutionSnapshot;
mod script;
mod solve;
mod source;
pub use profile::Profile;
pub use registry::{IndexNotFound, Registries, Registry, RegistryArchive, RegistryRequest};
pub use script::{LinkDirective, LinkScope, ScriptDiagnostic, ScriptOutput, ScriptPolicy};

pub use manifest::{
    Dependency, DependencyKind, Manifest, Package, Publication, Target, TargetKind, TargetTests,
    Workspace,
};
pub use metadata::{
    CLIPPY_METADATA_ARGUMENT, CLIPPY_METADATA_CAPABILITY, CLIPPY_METADATA_VERSION, ClippyPackage,
    DependencyMetadata, EdgeMetadata, NativeClippyInput, PackageMetadata, ResolvedMetadata,
    TargetMetadata, UnitMetadata, WorkspaceMetadata, workspace_metadata,
};
pub use platform::{Platform, TargetSelector};
pub use resolve::{BuildDomain, Edge, Graph, ResolveOptions, Unit};
pub use source::{GitHandoff, LockMismatch, LockedPackage, Lockfile, Sources};

#[cfg(test)]
mod test_support;
