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
pub struct NativePackaging {
    inputs: NativeInputs,
    toolchain: DeferredToolchain,
}

enum NativeInputs {
    C(CInputsPackager),
    Rust(RustInputsPackager),
    Link(MappedTree),
}

pub(super) enum DeferredToolchain {
    C(CToolchainPackager),
    Rust(RustToolchainPackager),
    Link(NativeToolchain),
}

impl NativePackaging {
    pub(super) const fn c(inputs: CInputsPackager, toolchain: CToolchainPackager) -> Self {
        Self {
            inputs: NativeInputs::C(inputs),
            toolchain: DeferredToolchain::C(toolchain),
        }
    }

    pub(super) const fn rust(inputs: RustInputsPackager, toolchain: RustToolchainPackager) -> Self {
        Self {
            inputs: NativeInputs::Rust(inputs),
            toolchain: DeferredToolchain::Rust(toolchain),
        }
    }

    pub(super) const fn link(inputs: MappedTree, toolchain: NativeToolchain) -> Self {
        Self {
            inputs: NativeInputs::Link(inputs),
            toolchain: DeferredToolchain::Link(toolchain),
        }
    }

    pub(super) fn discover_inputs(self) -> Result<(NativeInputPlan, DeferredToolchain)> {
        let inputs = match self.inputs {
            NativeInputs::C(inputs) => inputs.native_mapping()?,
            NativeInputs::Rust(inputs) => inputs.native_mapping()?,
            NativeInputs::Link(mapping) => NativeInputPlan {
                mapping,
                codegen_only: Default::default(),
                link_metadata: Default::default(),
                source_prefix_maps: None,
            },
        };
        Ok((inputs, self.toolchain))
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
