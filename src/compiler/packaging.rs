//! Concrete native compiler input and deferred toolchain discovery.
use super::{
    c::{CInputsPackager, CToolchainPackager},
    rust::{RustInputsPackager, RustToolchainPackager},
};
use crate::{
    build_runtime::{CompilerResultIdentity, ContentId, MappedTree, TreeId},
    dist::pkg::{NativeInputPlan, NativeToolchain},
    errors::Result,
};

/// C's driver searches may be normalized only for a proven source contract.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CToolchainScope {
    Full,
    Preprocessed,
}

/// Rust never needs an unconditionally complete installation inventory.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RustToolchainScope {
    Compiler,
    Opaque,
}

/// The C frontend owns source replay and normalized-driver decisions.
pub(super) enum CPackagingPolicy {
    Full,
    Preprocessed,
    SourceReplay,
    ExactSourceReplay,
    ProjectedSourceReplay(Box<crate::build_runtime::CommandSpec>),
    ProjectedPreprocessed(Box<crate::build_runtime::CommandSpec>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RustResultPolicy {
    Semantic,
    Exact,
    Observed { semantic: bool },
}

impl RustResultPolicy {
    pub(super) const fn new(observe: bool, semantic: bool, observed_semantic: bool) -> Self {
        if observe {
            Self::Observed {
                semantic: semantic && observed_semantic,
            }
        } else if semantic {
            Self::Semantic
        } else {
            Self::Exact
        }
    }

    pub(super) const fn observes_runtime(self) -> bool {
        matches!(self, Self::Observed { .. })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectDriverStage {
    Compile,
    Link,
}

pub(super) struct SelectedToolchain {
    pub(super) package: NativeToolchain,
    pub(super) preprocessed_c: bool,
    pub(super) additional_code: Vec<std::path::PathBuf>,
    pub(super) source_driver: Option<crate::build_runtime::BuildPath>,
    pub(super) verified_tree: Option<TreeId>,
    pub(super) installed: Vec<crate::build_runtime::PreparedTree>,
}

/// Input discovery runs before the toolchain scope is selected from the
/// prepared input manifest. The linker already owns both mapped inventories.
pub struct NativePackaging(CompilerInventory);

enum CompilerInventory {
    C(CInputsPackager, CToolchainPackager, CPackagingPolicy, bool),
    Rust(RustInputsPackager, RustToolchainPackager, RustResultPolicy),
    DirectDriver(
        MappedTree,
        NativeToolchain,
        DirectDriverStage,
        Option<(TreeId, TreeId)>,
    ),
}

pub(super) enum DeferredToolchain {
    C(CToolchainPackager, CPackagingPolicy),
    Rust(RustToolchainPackager, RustResultPolicy),
    DirectDriver(NativeToolchain, Option<TreeId>),
}

impl NativePackaging {
    pub(super) const fn c(
        inputs: CInputsPackager,
        toolchain: CToolchainPackager,
        policy: CPackagingPolicy,
        observe: bool,
    ) -> Self {
        Self(CompilerInventory::C(inputs, toolchain, policy, observe))
    }

    pub(super) const fn rust(
        inputs: RustInputsPackager,
        toolchain: RustToolchainPackager,
        policy: RustResultPolicy,
    ) -> Self {
        Self(CompilerInventory::Rust(inputs, toolchain, policy))
    }

    pub(super) const fn direct_driver(
        inputs: MappedTree,
        toolchain: NativeToolchain,
        stage: DirectDriverStage,
        verified: Option<(TreeId, TreeId)>,
    ) -> Self {
        Self(CompilerInventory::DirectDriver(
            inputs, toolchain, stage, verified,
        ))
    }

    pub(super) const fn is_direct_link(&self) -> bool {
        matches!(
            self.0,
            CompilerInventory::DirectDriver(_, _, DirectDriverStage::Link, _)
        )
    }

    pub(super) const fn observes_runtime(&self) -> bool {
        matches!(
            self.0,
            CompilerInventory::DirectDriver(..)
                | CompilerInventory::C(_, _, _, true)
                | CompilerInventory::Rust(_, _, RustResultPolicy::Observed { .. })
        )
    }

    pub(super) fn discover_inputs(self) -> Result<(NativeInputPlan, DeferredToolchain)> {
        Ok(match self.0 {
            CompilerInventory::C(inputs, toolchain, policy, _) => (
                inputs.native_mapping()?,
                DeferredToolchain::C(toolchain, policy),
            ),
            CompilerInventory::Rust(inputs, toolchain, policy) => (
                inputs.native_mapping()?,
                DeferredToolchain::Rust(toolchain, policy),
            ),
            CompilerInventory::DirectDriver(mapping, toolchain, _, verified) => (
                NativeInputPlan {
                    mapping,
                    codegen_only: std::collections::BTreeSet::new(),
                    link_metadata: std::collections::BTreeSet::new(),
                    link_archives: std::collections::BTreeSet::new(),
                    source_prefix_maps: None,
                    verified_tree: verified.map(|(inputs, _)| inputs),
                    compiler_projected_dirs: std::collections::BTreeSet::new(),
                },
                DeferredToolchain::DirectDriver(toolchain, verified.map(|(_, tools)| tools)),
            ),
        })
    }
}

impl DeferredToolchain {
    pub(super) fn managed_executable(&self) -> Option<&std::path::Path> {
        match self {
            Self::C(toolchain, _) => Some(toolchain.executable()),
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            Self::Rust(toolchain, _) => Some(toolchain.managed_executable()),
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            Self::Rust(..) => None,
            Self::DirectDriver(..) => None,
        }
    }

    pub(super) fn managed_covers_inputs(
        &self,
        environment: &crate::server::shared::installations::ManagedEnvironment,
    ) -> Result<bool> {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if let Self::Rust(toolchain, _) = self {
            return toolchain.managed_covers_inputs(environment);
        }
        let _ = environment;
        Ok(true)
    }

    pub(super) const fn preprocessed_c(&self, opaque: bool) -> bool {
        matches!(
            self,
            Self::C(
                _,
                CPackagingPolicy::SourceReplay
                    | CPackagingPolicy::ExactSourceReplay
                    | CPackagingPolicy::ProjectedSourceReplay(_)
            )
        ) || (!opaque
            && matches!(
                self,
                Self::C(
                    _,
                    CPackagingPolicy::Preprocessed | CPackagingPolicy::ProjectedPreprocessed(_)
                )
            ))
    }

    pub(super) fn managed_source_driver(
        &self,
        command: &crate::build_runtime::CommandSpec,
        environment: &crate::server::shared::installations::ManagedEnvironment,
    ) -> Result<Option<crate::build_runtime::BuildPath>> {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if let Self::Rust(toolchain, policy) = self
            && policy.observes_runtime()
        {
            return toolchain.managed_source_driver(command, environment);
        }
        let _ = (command, environment);
        Ok(None)
    }

    pub(super) const fn gnu_driver_arguments(&self) -> bool {
        matches!(self, Self::C(toolchain, _) if toolchain.gnu_driver_arguments())
    }

    pub(super) const fn uses_opaque_scope(&self) -> bool {
        matches!(self, Self::Rust(..) | Self::C(..))
    }

    pub(super) const fn source_clock_is_unkeyed(&self) -> bool {
        matches!(self, Self::C(toolchain,
            CPackagingPolicy::SourceReplay | CPackagingPolicy::ExactSourceReplay
            | CPackagingPolicy::ProjectedSourceReplay(_)
        ) if toolchain.gnu_driver_arguments())
    }

    pub(super) const fn preserves_environment(&self) -> bool {
        matches!(
            self,
            Self::Rust(..)
                | Self::DirectDriver(..)
                | Self::C(
                    _,
                    CPackagingPolicy::SourceReplay
                        | CPackagingPolicy::ExactSourceReplay
                        | CPackagingPolicy::ProjectedSourceReplay(_)
                )
        )
    }

    pub(super) const fn is_rust(&self) -> bool {
        matches!(self, Self::Rust(..))
    }

    pub(super) fn compiler_result(&self, key: &ContentId) -> Option<CompilerResultIdentity> {
        matches!(
            self,
            Self::C(
                _,
                CPackagingPolicy::Full
                    | CPackagingPolicy::Preprocessed
                    | CPackagingPolicy::ProjectedPreprocessed(_)
                    | CPackagingPolicy::SourceReplay
            ) | Self::Rust(
                _,
                RustResultPolicy::Semantic | RustResultPolicy::Observed { semantic: true }
            )
        )
        .then(|| CompilerResultIdentity { semantic: *key })
    }

    pub(super) fn discover(
        self,
        opaque: bool,
        command: &crate::build_runtime::CommandSpec,
        native: Option<&super::native::NativePreparation>,
    ) -> Result<SelectedToolchain> {
        let verified_tree = match &self {
            Self::DirectDriver(_, verified) => *verified,
            _ => None,
        };
        let (package, preprocessed_c, additional_code, source_driver, installed) = match self {
            Self::C(toolchain, policy) => {
                let preprocessed = matches!(
                    policy,
                    CPackagingPolicy::SourceReplay
                        | CPackagingPolicy::ExactSourceReplay
                        | CPackagingPolicy::ProjectedSourceReplay(_)
                ) || (matches!(
                    policy,
                    CPackagingPolicy::Preprocessed | CPackagingPolicy::ProjectedPreprocessed(_)
                ) && !opaque);
                let scope = if preprocessed {
                    CToolchainScope::Preprocessed
                } else {
                    CToolchainScope::Full
                };
                let physical = match &policy {
                    CPackagingPolicy::ProjectedSourceReplay(physical)
                    | CPackagingPolicy::ProjectedPreprocessed(physical) => physical.as_ref(),
                    _ => command,
                };
                let selected = (!opaque && toolchain.supports_stage_planning()).then_some(physical);
                let (builder, additional_code) = toolchain.package_builder(scope, selected)?;
                let mut package = builder.into_native_toolchain()?;
                // A driver can resolve a non-default argv[0] through PATH
                // to find its installation and helper executables. Its
                // original search geometry is part of that invocation.
                // The verified loader closure is still independently usable.
                if command.argv0.is_some()
                    && let Some(search) = &mut package.search
                {
                    search.path = None;
                }
                anyhow::ensure!(
                    !preprocessed || package.search.is_some(),
                    "C toolchain did not establish its execution environment"
                );
                (package, preprocessed, additional_code, None, Vec::new())
            }
            Self::Rust(toolchain, policy) => {
                let scope = if opaque {
                    RustToolchainScope::Opaque
                } else {
                    RustToolchainScope::Compiler
                };
                let driver = if policy.observes_runtime() {
                    toolchain.source_driver(command)?
                } else {
                    None
                };
                let (package, installed) =
                    toolchain.prepare_package(scope, driver.as_deref(), native)?;
                let source_driver = driver
                    .map(|physical| -> Result<_> {
                        use std::os::unix::ffi::OsStrExt;
                        let logical = package.coordinates.runtime_logical_path(&physical);
                        crate::build_runtime::BuildPath::new(
                            logical.as_os_str().as_bytes().to_vec(),
                        )
                    })
                    .transpose()?;
                (package, false, Vec::new(), source_driver, installed)
            }
            Self::DirectDriver(toolchain, _) => (toolchain, false, Vec::new(), None, Vec::new()),
        };
        Ok(SelectedToolchain {
            package,
            preprocessed_c,
            additional_code,
            source_driver,
            verified_tree,
            installed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{TreeMetadata, TreePath};
    use crate::dist::pkg::NativeSearchEnvironment;

    #[test]
    fn prebuilt_driver_inventory_has_exact_identity_and_intrinsic_stage() -> Result<()> {
        for stage in [DirectDriverStage::Compile, DirectDriverStage::Link] {
            let metadata = TreeMetadata::COMPILER_DIRECTORY;
            let packaging = NativePackaging::direct_driver(
                MappedTree::new(metadata),
                NativeToolchain {
                    mapping: MappedTree::new(metadata),
                    search: None,
                    coordinates: crate::dist::PathLayout::default(),
                    runtime_bootstrap: std::collections::BTreeSet::new(),
                },
                stage,
                None,
            );
            assert_eq!(packaging.is_direct_link(), stage == DirectDriverStage::Link);
            let (_, toolchain) = packaging.discover_inputs()?;
            assert!(
                toolchain
                    .compiler_result(&ContentId::of(b"irrelevant"))
                    .is_none()
            );
            assert!(toolchain.preserves_environment());
            assert!(!toolchain.uses_opaque_scope());
            assert!(!toolchain.is_rust());
        }
        Ok(())
    }

    #[test]
    fn direct_link_inventory_retains_trees_and_runtime_search() -> Result<()> {
        let metadata = TreeMetadata::COMPILER_DIRECTORY;
        let tree = |directory: &[u8]| -> Result<MappedTree> {
            let mut mapping = MappedTree::new(metadata);
            mapping.add_directory(TreePath::new(directory.to_vec())?)?;
            Ok(mapping)
        };
        let expected_input = tree(b"input")?.prepare()?.id();
        let expected_toolchain = tree(b"tools")?.prepare()?.id();
        let inputs = tree(b"input")?;
        let tools = tree(b"tools")?;
        let (inputs, toolchain) = NativePackaging::direct_driver(
            inputs,
            NativeToolchain {
                mapping: tools,
                coordinates: crate::dist::PathLayout::default(),
                runtime_bootstrap: std::collections::BTreeSet::new(),
                search: Some(NativeSearchEnvironment {
                    path: Some(b"/tools".to_vec()),
                    libraries: Some(b"/lib".to_vec()),
                }),
            },
            DirectDriverStage::Link,
            None,
        )
        .discover_inputs()?;
        assert_eq!(inputs.mapping.prepare()?.id(), expected_input);
        assert!(inputs.codegen_only.is_empty());
        assert!(inputs.link_metadata.is_empty());
        assert!(inputs.source_prefix_maps.is_none());
        let command = crate::compiler::NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: "/tools/driver".into(),
            arguments: Vec::new(),
            env_vars: Vec::new(),
            cwd: "/".into(),
        }
        .into_spec()?;
        let selection = toolchain.discover(false, &command, None)?;
        assert!(!selection.preprocessed_c);
        let toolchain = selection.package;
        assert_eq!(toolchain.mapping.prepare()?.id(), expected_toolchain);
        let search = toolchain
            .search
            .ok_or_else(|| anyhow::anyhow!("missing link search contract"))?;
        assert_eq!(search.path.as_deref(), Some(b"/tools".as_slice()));
        assert_eq!(search.libraries.as_deref(), Some(b"/lib".as_slice()));
        Ok(())
    }
}
