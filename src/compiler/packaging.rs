//! Concrete native compiler input and deferred toolchain discovery.
use super::{
    c::{CInputsPackager, CToolchainPackager},
    rust::{RustInputsPackager, RustToolchainPackager},
};
use crate::{
    build_runtime::MappedTree,
    dist::pkg::{NativeInputPlan, NativeToolchain, ToolchainScope},
    errors::Result,
};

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
    pub(super) fn discover(self, scope: ToolchainScope) -> Result<NativeToolchain> {
        match self {
            Self::C(toolchain) => toolchain.package_builder(scope)?.into_native_toolchain(),
            Self::Rust(toolchain) => toolchain.package_builder(scope)?.into_native_toolchain(),
            Self::Link(toolchain) => Ok(toolchain),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{TreeMetadata, TreePath};
    use crate::dist::pkg::NativeSearchEnvironment;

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
        let toolchain = toolchain.discover(ToolchainScope::Default)?;
        assert_eq!(toolchain.mapping.prepare()?.id(), expected_toolchain);
        let search = toolchain
            .search
            .ok_or_else(|| anyhow::anyhow!("missing link search contract"))?;
        assert_eq!(search.path.as_deref(), Some(b"/tools".as_slice()));
        assert_eq!(search.libraries.as_deref(), Some(b"/lib".as_slice()));
        Ok(())
    }
}
