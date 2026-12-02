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
}

#[derive(Debug, Clone)]
pub enum TargetSelection {
    All,
    Named(BTreeSet<String>),
}

#[derive(Debug, Default, Clone)]
pub struct PlanOptions {
    pub mode: BuildMode,
    pub flags: BTreeSet<PlanFlag>,
    pub profile: Option<String>,
    pub targets: BTreeMap<TargetKind, TargetSelection>,
    pub trailing: Vec<OsString>,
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
        self.profile
            .as_deref()
            .unwrap_or(if self.has(PlanFlag::Release) {
                "release"
            } else if self.mode == BuildMode::Test {
                "test"
            } else {
                "dev"
            })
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
            return target.kind == TargetKind::Library && target.tests.doctest;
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
