//! Concrete native compiler input and deferred toolchain discovery.
use super::{
    CompilerPackagingPolicy,
    c::{CInputsPackager, CToolchainPackager},
    rust::{RustInputsPackager, RustToolchainPackager},
};
use crate::{
    build_runtime::MappedTree,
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

pub(super) struct SelectedToolchain {
    pub(super) package: NativeToolchain,
    pub(super) preprocessed_c: bool,
}

/// Input discovery runs before the toolchain scope is selected from the
/// prepared input manifest. The linker already owns both mapped inventories.
pub struct NativePackaging(CompilerInventory);

enum CompilerInventory {
    C(CInputsPackager, CToolchainPackager),
    Rust(RustInputsPackager, RustToolchainPackager),
    Link(MappedTree, NativeToolchain),
}

pub(super) enum DeferredToolchain {
    C(CToolchainPackager),
    Rust(RustToolchainPackager),
    Link(NativeToolchain),
}

impl NativePackaging {
    pub(super) const fn c(inputs: CInputsPackager, toolchain: CToolchainPackager) -> Self {
        Self(CompilerInventory::C(inputs, toolchain))
    }

    pub(super) const fn rust(inputs: RustInputsPackager, toolchain: RustToolchainPackager) -> Self {
        Self(CompilerInventory::Rust(inputs, toolchain))
    }

    pub(super) const fn link(inputs: MappedTree, toolchain: NativeToolchain) -> Self {
        Self(CompilerInventory::Link(inputs, toolchain))
    }

    pub(super) fn discover_inputs(self) -> Result<(NativeInputPlan, DeferredToolchain)> {
        Ok(match self.0 {
            CompilerInventory::C(inputs, toolchain) => {
                (inputs.native_mapping()?, DeferredToolchain::C(toolchain))
            }
            CompilerInventory::Rust(inputs, toolchain) => {
                (inputs.native_mapping()?, DeferredToolchain::Rust(toolchain))
            }
            CompilerInventory::Link(mapping, toolchain) => (
                NativeInputPlan {
                    mapping,
                    codegen_only: std::collections::BTreeSet::new(),
                    link_metadata: std::collections::BTreeSet::new(),
                    source_prefix_maps: None,
                },
                DeferredToolchain::Link(toolchain),
            ),
        })
    }
}

impl DeferredToolchain {
    pub(super) fn discover(
        self,
        policy: CompilerPackagingPolicy,
        opaque: bool,
    ) -> Result<SelectedToolchain> {
        use CompilerPackagingPolicy as Policy;
        let (package, preprocessed_c) = match (self, policy) {
            (Self::C(toolchain), Policy::CFull | Policy::PreprocessedC | Policy::SourceC) => {
                let preprocessed =
                    policy == Policy::SourceC || (policy == Policy::PreprocessedC && !opaque);
                let scope = if preprocessed {
                    CToolchainScope::Preprocessed
                } else {
                    CToolchainScope::Full
                };
                let package = toolchain.package_builder(scope)?.into_native_toolchain()?;
                anyhow::ensure!(
                    !preprocessed || package.search.is_some(),
                    "C toolchain did not establish its execution environment"
                );
                (package, preprocessed)
            }
            (Self::Rust(toolchain), Policy::Rust | Policy::RustExact) => {
                let scope = if opaque {
                    RustToolchainScope::Opaque
                } else {
                    RustToolchainScope::Compiler
                };
                (
                    toolchain.package_builder(scope)?.into_native_toolchain()?,
                    false,
                )
            }
            (Self::Link(toolchain), Policy::Link | Policy::CDriverCompile) => (toolchain, false),
            _ => anyhow::bail!("compiler inventory does not match its packaging policy"),
        };
        Ok(SelectedToolchain {
            package,
            preprocessed_c,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{TreeMetadata, TreePath};
    use crate::dist::pkg::NativeSearchEnvironment;

    #[test]
    fn prebuilt_link_inventory_rejects_compiler_policy() -> Result<()> {
        let mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        let toolchain = DeferredToolchain::Link(NativeToolchain {
            mapping,
            search: None,
        });
        let error = toolchain
            .discover(CompilerPackagingPolicy::Rust, false)
            .err()
            .ok_or_else(|| anyhow::anyhow!("mismatched policy accepted"))?;
        assert!(
            error
                .to_string()
                .contains("does not match its packaging policy")
        );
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
        let (inputs, toolchain) = NativePackaging::link(
            inputs,
            NativeToolchain {
                mapping: tools,
                search: Some(NativeSearchEnvironment {
                    path: Some(b"/tools".to_vec()),
                    libraries: Some(b"/lib".to_vec()),
                }),
            },
        )
        .discover_inputs()?;
        assert_eq!(inputs.mapping.prepare()?.id(), expected_input);
        assert!(inputs.codegen_only.is_empty());
        assert!(inputs.link_metadata.is_empty());
        assert!(inputs.source_prefix_maps.is_none());
        let selection = toolchain.discover(CompilerPackagingPolicy::Link, false)?;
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
