//! Target selection and build mode independent of the command line.
use crate::{Target, TargetKind};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BuildMode {
    #[default]
    Build,
    Check,
    Test,
    Clippy,
    Run,
    Doc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlanFlag {
    Release,
    AllTargets,
    NoRun,
    DocOnly,
    NoDoc,
    NoDependencies,
    NoMetadataPipelining,
    NextestInventory,
}

#[derive(Debug, Clone)]
pub enum TargetSelection {
    All,
    Named(BTreeSet<String>),
}

#[derive(Debug, Clone)]
pub struct PlanOptions {
    pub mode: BuildMode,
    /// The caller's observed process mask, bound before action lowering.
    pub umask: u32,
    pub flags: BTreeSet<PlanFlag>,
    pub profile: Option<String>,
    pub targets: BTreeMap<TargetKind, TargetSelection>,
    pub trailing: Vec<OsString>,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            mode: BuildMode::default(),
            umask: 0o022,
            flags: BTreeSet::new(),
            profile: None,
            targets: BTreeMap::new(),
            trailing: Vec::new(),
        }
    }
}

/// Resolve an explicit profile before the release and test defaults.
#[must_use = "use the resolved profile name"]
pub fn effective_profile(explicit: Option<&str>, release: bool, test: bool) -> &str {
    explicit.unwrap_or(if release {
        "release"
    } else if test {
        "test"
    } else {
        "dev"
    })
}

impl PlanOptions {
    /// Test whether an independent build policy was selected.
    #[must_use = "use the selected build policy"]
    pub fn has(&self, flag: PlanFlag) -> bool {
        self.flags.contains(&flag)
    }

    /// Return the effective named compilation profile.
    #[must_use = "use the resolved profile name"]
    pub fn profile_name(&self) -> &str {
        effective_profile(
            self.profile.as_deref(),
            self.has(PlanFlag::Release),
            self.mode == BuildMode::Test,
        )
    }

    pub(crate) fn explicit_targets(&self) -> bool {
        !self.targets.is_empty() || self.has(PlanFlag::AllTargets)
    }

    pub(crate) fn selects_doctest(&self, target: &Target) -> bool {
        target.kind == TargetKind::Library
            && (self.has(PlanFlag::DocOnly) || target.tests.doctest)
            && target
                .crate_types
                .iter()
                .any(|kind| matches!(kind.as_str(), "lib" | "rlib" | "proc-macro"))
    }

    /// Test whether the requested build mode and target selectors include a target.
    #[must_use = "use the target selection decision"]
    pub fn selects(&self, target: &Target) -> bool {
        if !self.targets.is_empty() {
            return self
                .targets
                .get(&target.kind)
                .is_some_and(|selection| match selection {
                    TargetSelection::All => true,
                    TargetSelection::Named(names) => names.contains(&target.name),
                });
        }
        if self.mode == BuildMode::Run {
            return target.kind == TargetKind::Binary;
        }
        if self.mode == BuildMode::Doc {
            return target.doc;
        }
        if self.mode == BuildMode::Test && self.has(PlanFlag::DocOnly) {
            return self.selects_doctest(target);
        }
        if self.has(PlanFlag::AllTargets) {
            return target.kind != TargetKind::BuildScript;
        }
        if self.mode == BuildMode::Test {
            return target.tests.enabled
                && matches!(
                    target.kind,
                    TargetKind::Library
                        | TargetKind::Binary
                        | TargetKind::Test
                        | TargetKind::Example
                );
        }
        matches!(target.kind, TargetKind::Library | TargetKind::Binary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TargetTests;

    fn target(kind: TargetKind, name: &str) -> Target {
        let crate_type = if kind == TargetKind::Library {
            "lib"
        } else {
            "bin"
        };
        Target {
            name: name.into(),
            source: std::path::PathBuf::from("src/lib.rs"),
            kind,
            crate_types: vec![crate_type.into()],
            required_features: BTreeSet::new(),
            tests: TargetTests {
                enabled: true,
                harness: true,
                doctest: kind == TargetKind::Library,
            },
            doc: matches!(kind, TargetKind::Library | TargetKind::Binary),
            edition: None,
        }
    }

    #[test]
    fn normalized_selection_preserves_named_and_whole_kind_requests() {
        let options = PlanOptions {
            targets: BTreeMap::from([
                (
                    TargetKind::Binary,
                    TargetSelection::Named(BTreeSet::from(["selected".into()])),
                ),
                (TargetKind::Example, TargetSelection::All),
            ]),
            ..PlanOptions::default()
        };
        assert!(options.selects(&target(TargetKind::Binary, "selected")));
        assert!(!options.selects(&target(TargetKind::Binary, "other")));
        assert!(options.selects(&target(TargetKind::Example, "any")));
        assert!(!options.selects(&target(TargetKind::Library, "library")));
    }

    #[test]
    fn defaults_do_not_select_build_scripts_as_primary_targets() {
        let build = PlanOptions::default();
        assert!(build.selects(&target(TargetKind::Library, "library")));
        assert!(!build.selects(&target(TargetKind::Example, "example")));
        let check = PlanOptions {
            mode: BuildMode::Check,
            flags: BTreeSet::from([PlanFlag::AllTargets]),
            ..PlanOptions::default()
        };
        assert!(check.selects(&target(TargetKind::Bench, "benchmark")));
        assert!(!check.selects(&target(TargetKind::BuildScript, "build")));
        let docs = PlanOptions {
            mode: BuildMode::Test,
            flags: BTreeSet::from([PlanFlag::DocOnly]),
            ..PlanOptions::default()
        };
        assert!(docs.selects(&target(TargetKind::Library, "library")));
        assert!(!docs.selects(&target(TargetKind::Binary, "binary")));
    }
}
