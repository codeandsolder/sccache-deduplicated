//! Build-script inputs are selected from the actual compile dependency graph.
//! Link searches propagate through linkable libraries, not executable tools.
use super::{Action, Planner};
use crate::{
    BuildDomain, DependencyKind, LinkDirective, Target, TargetKind, resolve::is_proc_macro,
};
use anyhow::{Context, Result};
use sccache_build::BuildGraph;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum DependencySet {
    Normal,
    Development,
    Build,
}

impl DependencySet {
    pub(super) const fn contains(self, kind: DependencyKind) -> bool {
        matches!(
            (self, kind),
            (Self::Normal | Self::Development, DependencyKind::Normal)
                | (Self::Development, DependencyKind::Dev)
                | (Self::Build, DependencyKind::Build)
        )
    }
}

pub(super) const fn dependency_set(target: &Target, script: bool, test: bool) -> DependencySet {
    if script {
        DependencySet::Build
    } else if test
        || matches!(
            target.kind,
            TargetKind::Example | TargetKind::Test | TargetKind::Bench
        )
    {
        DependencySet::Development
    } else {
        DependencySet::Normal
    }
}

#[derive(Default)]
pub(super) struct ScriptInputs {
    // Preorder, first occurrence per script unit. Preserve the order and
    // multiplicity of directives within each result, not just distinct paths.
    links: BTreeMap<(usize, DependencySet), Box<[usize]>>,
    pub(super) metadata: BTreeMap<usize, Box<[usize]>>,
}

impl Planner<'_> {
    /// Metadata belongs to immediate native-library dependencies. The normal
    /// dependency wins if the same links package also has a host build unit.
    pub(super) fn metadata_units(&self, unit: usize) -> Box<[usize]> {
        let mut by_links = BTreeMap::new();
        for kind in [DependencyKind::Normal, DependencyKind::Build] {
            for edge in &self.graph.units[unit].edges {
                if edge.kind == kind
                    && self.scripts[edge.unit].is_some()
                    && let Some(links) = &self.unit_manifest(edge.unit).package.links
                {
                    by_links.entry(links).or_insert(edge.unit);
                }
            }
        }
        by_links.into_values().collect()
    }

    /// Reuse the validated predecessor-before-consumer order. Each library's
    /// normal link closure is shared by all its consumers; each distinct
    /// unit/dependency-set pair is computed once before command construction.
    pub(super) fn prepare_link_inputs(&mut self, readiness: &BuildGraph) -> Result<()> {
        for index in readiness.reverse_topological().rev() {
            let (unit, target, script, test) = match self.nodes[index].action {
                Action::Compile {
                    unit,
                    target,
                    script,
                    test,
                    ..
                } => (unit, target, script, test),
                Action::Rustdoc { unit, target, test } => (unit, target, false, test),
                _ => continue,
            };
            let context = dependency_set(self.target(unit, target), script, test);
            if !self.script_inputs.links.contains_key(&(unit, context)) {
                let links = self.link_units(unit, context)?;
                self.script_inputs.links.insert((unit, context), links);
            }
        }
        Ok(())
    }

    fn link_units(&self, unit: usize, context: DependencySet) -> Result<Box<[usize]>> {
        let domain = if context == DependencySet::Build {
            BuildDomain::Host
        } else {
            self.graph.units[unit].domain
        };
        let mut direct = self.graph.units[unit]
            .edges
            .iter()
            .filter(|edge| context.contains(edge.kind))
            .map(|edge| edge.unit)
            .filter(|&dep| {
                self.graph.units[dep].domain == domain && !is_proc_macro(self.unit_manifest(dep))
            })
            .collect::<Vec<_>>();
        // Cargo's library dependency order is package identity order, not
        // alias/declaration order (renaming a dependency cannot change linking).
        direct.sort_unstable_by_key(|&dep| {
            let manifest = self.unit_manifest(dep);
            (
                &manifest.package.name,
                &manifest.package.version,
                &self.graph.sources[self.graph.units[dep].package],
                &manifest.root,
                dep,
            )
        });
        direct.dedup();
        let mut seen = BTreeSet::new();
        let mut ordered = Vec::new();
        for dep in direct {
            if self.scripts[dep].is_some() && seen.insert(dep) {
                ordered.push(dep);
            }
            let inherited = self
                .script_inputs
                .links
                .get(&(dep, DependencySet::Normal))
                .context("missing linked library dependency closure")?;
            ordered.extend(
                inherited
                    .iter()
                    .copied()
                    .filter(|&script| seen.insert(script)),
            );
        }
        Ok(ordered.into_boxed_slice())
    }

    pub(super) fn visit_script_searches(
        &self,
        unit: usize,
        mut visit: impl FnMut(&str),
    ) -> Result<()> {
        if let Some(output) = self.script_result(unit)? {
            for link in &output.links {
                if let LinkDirective::Search(path) = link {
                    visit(path);
                }
            }
        }
        Ok(())
    }

    pub(super) fn visit_dependency_searches(
        &self,
        unit: usize,
        context: DependencySet,
        mut visit: impl FnMut(&str),
    ) -> Result<()> {
        self.visit_dependency_links(unit, context, |directive| {
            if let LinkDirective::Search(path) = directive {
                visit(path);
            }
        })
    }

    pub(super) fn visit_dependency_links(
        &self,
        unit: usize,
        context: DependencySet,
        mut visit: impl FnMut(&LinkDirective),
    ) -> Result<()> {
        let links = self
            .script_inputs
            .links
            .get(&(unit, context))
            .context("missing native library search closure")?;
        for &dep in links {
            if let Some(output) = self.script_result(dep)? {
                for directive in &output.links {
                    visit(directive);
                }
            }
        }
        Ok(())
    }
}
