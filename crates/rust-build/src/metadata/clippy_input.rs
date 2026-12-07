//! The native Clippy input contract. Only metadata observed by the cargo
//! lint pass is represented. There are no checkout or cache locations.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const CLIPPY_METADATA_VERSION: u32 = 1;
pub const CLIPPY_METADATA_CAPABILITY: &str = "sccache-clippy-metadata-v1";
pub const CLIPPY_METADATA_ARGUMENT: &str = "--sccache-clippy-metadata";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeClippyInput {
    pub version: u32,
    pub workspace_packages: Vec<ClippyPackage>,
    /// Registry wildcard declarations in the package being compiled.
    pub wildcard_dependencies: Vec<String>,
    /// Versions reachable along normal edges from the selected compilation
    /// unit. Each entry has at least two distinct package identities.
    pub duplicate_versions: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClippyPackage {
    pub name: String,
    pub publish: Option<Vec<String>>,
    pub description: Option<String>,
    pub license: Option<String>,
    pub has_license_file: bool,
    pub repository: Option<String>,
    pub keywords: Vec<String>,
    pub categories: Vec<String>,
    pub features: Vec<String>,
}
