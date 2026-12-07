//! Consume Nextest's authoritative listing, without interpreting its filter DSL
//! or reconstructing Cargo's test binary paths.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use super::TestId;

mod observation;
pub use observation::{NextestObservation, NextestObserver, ObservedTest};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Listing {
    rust_build_meta: serde_json::Value,
    test_count: usize,
    rust_suites: BTreeMap<String, Suite>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Suite {
    binary_id: String,
    package_name: String,
    binary_name: String,
    kind: String,
    binary_path: PathBuf,
    package_id: String,
    cwd: PathBuf,
    build_platform: String,
    status: SuiteStatus,
    testcases: BTreeMap<String, Case>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum SuiteStatus {
    Listed,
    Skipped,
    SkippedDefaultFilter,
}

#[derive(Debug, Deserialize)]
struct Case {
    kind: Option<String>,
    ignored: bool,
    #[serde(rename = "filter-match")]
    filter: FilterMatch,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
enum FilterMatch {
    Matches,
    Mismatch { reason: String },
}

/// Paths are the actual local paths reported by Nextest. They are delivery
/// coordinates, not portable identities; the action's resolved tree supplies
/// the executable and runtime content identity.
#[derive(Debug)]
pub struct TestBinary {
    pub executable: PathBuf,
    pub package: String,
    pub package_name: String,
    pub binary_name: String,
    pub kind: String,
    pub cwd: PathBuf,
    pub platform: String,
    pub listed: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DiscoveredTest {
    pub kind: Option<String>,
    pub ignored: bool,
    pub excluded_reason: Option<String>,
}

#[derive(Debug)]
pub struct NextestInventory {
    pub binaries: BTreeMap<String, TestBinary>,
    pub tests: BTreeMap<TestId, DiscoveredTest>,
    /// Retain the complete metadata for runtime packaging, including linked
    /// libraries, build-script outputs, and non-test executables.
    pub build_metadata: serde_json::Value,
}

impl NextestInventory {
    /// Parse the output of a successful full Nextest list command. A skipped
    /// suite contributes no test IDs and is never evidence of deletion.
    ///
    /// # Errors
    /// Invalid/missing fields, unknown listing states, inconsistent test counts
    /// or invalid absolute paths are rejected. Managed Cargo may lease
    /// executables outside its nominal target directory; listing paths
    /// are delivery coordinates, not authority to execute an action.
    pub fn parse(json: &[u8]) -> Result<Self> {
        let listing: Listing = serde_json::from_slice(json).context("decode Nextest inventory")?;
        let target = listing
            .rust_build_meta
            .get("target-directory")
            .and_then(serde_json::Value::as_str)
            .map(Path::new)
            .context("Nextest target directory missing")?;
        validate_absolute(target)?;
        let mut binaries = BTreeMap::new();
        let mut tests = BTreeMap::new();
        for (key, suite) in listing.rust_suites {
            ensure!(key == suite.binary_id, "Nextest binary ID mismatch");
            ensure!(
                !key.is_empty() && !key.contains('\0'),
                "invalid Nextest binary ID"
            );
            validate_absolute(&suite.binary_path)?;
            validate_absolute(&suite.cwd)?;
            ensure!(
                suite.binary_path.file_name().is_some() && suite.binary_path != target,
                "invalid Nextest executable path"
            );
            ensure!(
                [
                    &suite.package_id,
                    &suite.package_name,
                    &suite.binary_name,
                    &suite.kind
                ]
                .into_iter()
                .all(|value| !value.is_empty() && !value.contains('\0')),
                "invalid Nextest suite identity"
            );
            ensure!(
                matches!(suite.build_platform.as_str(), "host" | "target"),
                "unknown Nextest build platform"
            );
            let listed = suite.status == SuiteStatus::Listed;
            ensure!(
                listed || suite.testcases.is_empty(),
                "skipped suite contains tests"
            );
            for (name, case) in suite.testcases {
                let id = TestId {
                    binary: key.clone(),
                    name,
                };
                id.validate()?;
                let excluded_reason = match case.filter {
                    FilterMatch::Matches => None,
                    FilterMatch::Mismatch { reason } => {
                        ensure!(!reason.is_empty(), "missing Nextest mismatch reason");
                        Some(reason)
                    }
                };
                tests.insert(
                    id,
                    DiscoveredTest {
                        kind: case.kind,
                        ignored: case.ignored,
                        excluded_reason,
                    },
                );
            }
            binaries.insert(
                key,
                TestBinary {
                    executable: suite.binary_path,
                    package: suite.package_id,
                    package_name: suite.package_name,
                    binary_name: suite.binary_name,
                    kind: suite.kind,
                    cwd: suite.cwd,
                    platform: suite.build_platform,
                    listed,
                },
            );
        }
        ensure!(
            tests.len() == listing.test_count,
            "Nextest inventory test count mismatch"
        );
        Ok(Self {
            binaries,
            tests,
            build_metadata: listing.rust_build_meta,
        })
    }

    /// The tests actually admitted by Nextest, including ignored tests when
    /// explicitly requested. Do not apply a second independent filter.
    #[must_use = "this is the authoritative set of admitted tests"]
    pub fn admitted(&self) -> BTreeSet<&TestId> {
        self.tests
            .iter()
            .filter_map(|(id, case)| case.excluded_reason.is_none().then_some(id))
            .collect()
    }

    /// True only when every binary has actually been enumerated.
    #[must_use = "unlisted suites cannot establish test deletion"]
    pub fn fully_listed(&self) -> bool {
        self.binaries.values().all(|binary| binary.listed)
    }

    /// Bind one action per admitted test to the exact listing. A runner
    /// cannot accidentally publish a baseline for a smaller set.
    ///
    /// # Errors
    /// Missing, duplicate, excluded or unexpected cases are rejected.
    pub fn bind(
        &self,
        scope: &crate::ActionFingerprint,
        attempt: super::TestAttempt,
        cases: impl IntoIterator<Item = super::TestCase>,
    ) -> Result<super::TestInventory> {
        let inventory = super::TestInventory::new(scope, attempt, cases)?;
        ensure!(
            inventory.cases.keys().collect::<BTreeSet<_>>() == self.admitted(),
            "native actions do not match Nextest's admitted test inventory"
        );
        Ok(inventory)
    }
}

fn validate_absolute(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute()
            && !path
                .components()
                .any(|part| matches!(part, Component::ParentDir)),
        "invalid absolute Nextest path"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(super) fn listing() -> serde_json::Value {
        json!({
            "rust-build-meta": {
                "target-directory": "/workspace/target",
                "non-test-binaries": {"package": [{"name": "child", "kind": "bin-exe", "path": "debug/child"}]}
            },
            "test-count": 3,
            "rust-suites": {
                "package::integration": {
                    "binary-id": "package::integration",
                    "package-name": "package",
                    "binary-name": "integration",
                    "kind": "test",
                    "binary-path": "/workspace/target/debug/deps/integration-123",
                    "package-id": "package",
                    "cwd": "/workspace",
                    "build-platform": "target",
                    "status": "listed",
                    "testcases": {
                        "run": {"kind": "test", "ignored": false, "filter-match": {"status": "matches"}},
                        "ignored_but_requested": {"kind": "benchmark", "ignored": true, "filter-match": {"status": "matches"}},
                        "excluded": {"ignored": false, "filter-match": {"status": "mismatch", "reason": "expression"}}
                    }
                },
                "package::other": {
                    "binary-id": "package::other",
                    "package-name": "package",
                    "binary-name": "other",
                    "kind": "test",
                    "binary-path": "/workspace/target/debug/deps/other-456",
                    "package-id": "package",
                    "cwd": "/workspace",
                    "build-platform": "host",
                    "status": "skipped-default-filter",
                    "testcases": {}
                }
            }
        })
    }

    #[test]
    fn exact_admission_keeps_ignored_and_skipped_semantics() -> Result<()> {
        let inventory = NextestInventory::parse(&serde_json::to_vec(&listing())?)?;
        assert_eq!(inventory.tests.len(), 3);
        assert_eq!(inventory.admitted().len(), 2);
        assert!(
            inventory
                .admitted()
                .iter()
                .any(|id| id.name == "ignored_but_requested")
        );
        assert!(!inventory.fully_listed());
        assert_eq!(inventory.binaries["package::other"].platform, "host");
        assert_eq!(
            inventory.build_metadata["non-test-binaries"]["package"][0]["name"],
            "child"
        );
        Ok(())
    }

    #[test]
    fn incomplete_or_malformed_listing_is_not_an_empty_success() -> Result<()> {
        for (field, value) in [
            ("test-count", json!(4)),
            ("rust-suites", json!(null)),
            ("rust-build-meta", json!({})),
        ] {
            let mut input = listing();
            input[field] = value;
            assert!(NextestInventory::parse(&serde_json::to_vec(&input)?).is_err());
        }
        for (field, value) in [
            ("status", json!("future-state")),
            ("binary-id", json!("wrong")),
            ("binary-path", json!("/workspace/target/../outside")),
            ("binary-path", json!("relative/executable")),
            ("binary-path", json!("/")),
            ("binary-path", json!("/workspace/target")),
            ("testcases", json!(null)),
        ] {
            let mut input = listing();
            input["rust-suites"]["package::integration"][field] = value;
            assert!(NextestInventory::parse(&serde_json::to_vec(&input)?).is_err());
        }
        Ok(())
    }
}
