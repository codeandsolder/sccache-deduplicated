//! Resolve the lockfile's abbreviated dependency references once. The
//! resolved adjacency uses package ordinals, not repeatedly parsed strings.
use super::{LockMismatch, LockedPackage, Lockfile};
use semver::Version;
use std::{collections::BTreeMap, sync::OnceLock};

#[derive(Default)]
pub(super) struct LockIndex {
    names: BTreeMap<String, Vec<usize>>,
    edges: OnceLock<Result<Vec<Box<[usize]>>, String>>,
}

/// Git source identity in a dependency reference omits the precise commit;
/// the corresponding lock package supplies the pinned object ID.
fn source_reference(source: &str) -> &str {
    if source.starts_with("git+") {
        source.split_once('#').map_or(source, |(prefix, _)| prefix)
    } else {
        source
    }
}

pub fn dependency_reference(package: &LockedPackage) -> String {
    package.source.as_ref().map_or_else(
        || format!("{} {}", package.name, package.version),
        |source| {
            format!(
                "{} {} ({})",
                package.name,
                package.version,
                source_reference(source)
            )
        },
    )
}

/// One parent's exact, name-indexed locked dependency set. Subsets borrow
/// the same adjacency and package inventory, without allocating candidates.
#[derive(Clone, Copy)]
pub(super) struct LockedChildren<'a> {
    indices: &'a [usize],
    packages: &'a [LockedPackage],
}

impl<'a> LockedChildren<'a> {
    pub(super) const fn len(self) -> usize {
        self.indices.len()
    }

    pub(super) fn indexed(self) -> impl ExactSizeIterator<Item = (usize, &'a LockedPackage)> {
        self.indices
            .iter()
            .map(|&index| (index, &self.packages[index]))
    }

    pub(super) fn iter(self) -> impl ExactSizeIterator<Item = &'a LockedPackage> {
        self.indexed().map(|(_, package)| package)
    }

    pub(super) fn named(self, name: &str) -> Self {
        let start = self
            .indices
            .partition_point(|&index| self.packages[index].name.as_str() < name);
        let count = self.indices[start..]
            .partition_point(|&index| self.packages[index].name.as_str() == name);
        Self {
            indices: &self.indices[start..start + count],
            packages: self.packages,
        }
    }
}

struct Reference<'a> {
    name: &'a str,
    version: Option<Version>,
    source: Option<&'a str>,
}

impl<'a> Reference<'a> {
    fn parse(value: &'a str) -> Option<Self> {
        let mut fields = value.splitn(3, ' ');
        let name = fields.next().filter(|name| !name.is_empty())?;
        let version = match fields.next() {
            Some(version) => Some(Version::parse(version).ok()?),
            None => None,
        };
        let source = match fields.next() {
            Some(source) => Some(source.strip_prefix('(')?.strip_suffix(')')?)
                .filter(|source| !source.is_empty())?,
            None => {
                return Some(Self {
                    name,
                    version,
                    source: None,
                });
            }
        };
        Some(Self {
            name,
            version,
            source: Some(source),
        })
    }

    fn matches(&self, package: &LockedPackage) -> bool {
        self.version
            .as_ref()
            .is_none_or(|version| version == &package.version)
            && self.source.is_none_or(|reference| {
                package.source.as_deref().is_some_and(|source| {
                    reference == source
                        || (reference.starts_with("git+")
                            && !reference.contains('#')
                            && reference == source_reference(source))
                })
            })
    }
}

impl LockIndex {
    pub(super) fn new(lock: &Lockfile) -> Self {
        let mut names = BTreeMap::<String, Vec<usize>>::new();
        for (index, package) in lock.packages.iter().enumerate() {
            names.entry(package.name.clone()).or_default().push(index);
        }
        Self {
            names,
            edges: OnceLock::new(),
        }
    }

    pub(super) fn named(&self, name: &str) -> &[usize] {
        self.names.get(name).map_or(&[], Vec::as_slice)
    }

    fn resolve_reference(&self, lock: &Lockfile, value: &str) -> Result<usize, String> {
        let reference =
            Reference::parse(value).ok_or_else(|| format!("invalid locked reference {value:?}"))?;
        let mut matches = self
            .named(reference.name)
            .iter()
            .copied()
            .filter(|&index| reference.matches(&lock.packages[index]));
        let first = matches
            .next()
            .ok_or_else(|| format!("missing locked reference {value}"))?;
        let Some(second) = matches.next() else {
            return Ok(first);
        };
        // An omitted source is the encoding of a local path package when
        // another package has the same abbreviated identity. Prefer a unique
        // path match only for an unqualified reference.
        if reference.source.is_none() {
            let mut paths = [first, second]
                .into_iter()
                .chain(matches)
                .filter(|&index| lock.packages[index].source.is_none());
            if let Some(path) = paths.next()
                && paths.next().is_none()
            {
                return Ok(path);
            }
        }
        Err(format!("ambiguous locked reference {value}"))
    }

    fn resolve_all(&self, lock: &Lockfile) -> Result<Vec<Box<[usize]>>, String> {
        lock.packages
            .iter()
            .map(|package| {
                let mut children = package
                    .dependencies
                    .iter()
                    .map(|edge| {
                        self.resolve_reference(lock, edge)
                            .map_err(|error| format!("{}: {error}", package.name))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                children.sort_unstable_by(|&a, &b| {
                    (lock.packages[a].name.as_str(), a).cmp(&(lock.packages[b].name.as_str(), b))
                });
                children.dedup();
                Ok(children.into_boxed_slice())
            })
            .collect()
    }

    pub(super) fn lookup(
        &self,
        lock: &Lockfile,
        name: &str,
        version: &Version,
        source: Option<&str>,
    ) -> Result<Option<usize>, LockMismatch> {
        let mut matches = self.named(name).iter().copied().filter(|&index| {
            let package = &lock.packages[index];
            &package.version == version && package.source.as_deref() == source
        });
        let first = matches.next();
        if matches.next().is_some() {
            return Err(LockMismatch(format!(
                "ambiguous lock identity for {name} {version}"
            )));
        }
        Ok(first)
    }

    pub(super) fn children<'a>(
        &'a self,
        lock: &'a Lockfile,
        parent: &LockedPackage,
    ) -> Result<LockedChildren<'a>, LockMismatch> {
        let index = self
            .lookup(
                lock,
                &parent.name,
                &parent.version,
                parent.source.as_deref(),
            )?
            .ok_or_else(|| LockMismatch(format!("missing locked parent {}", parent.name)))?;
        self.children_at(lock, index)
    }

    pub(super) fn children_at<'a>(
        &'a self,
        lock: &'a Lockfile,
        index: usize,
    ) -> Result<LockedChildren<'a>, LockMismatch> {
        self.edges
            .get_or_init(|| self.resolve_all(lock))
            .as_ref()
            .map(|edges| LockedChildren {
                indices: &edges[index],
                packages: &lock.packages,
            })
            .map_err(|error| LockMismatch(error.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, version: &str, source: Option<&str>) -> anyhow::Result<LockedPackage> {
        Ok(LockedPackage {
            name: name.into(),
            version: Version::parse(version)?,
            source: source.map(str::to_owned),
            checksum: None,
            dependencies: Vec::new(),
        })
    }

    #[test]
    fn reference_resolution_distinguishes_paths_versions_and_pinned_sources() -> anyhow::Result<()>
    {
        let local = package("same", "1.0.0", None)?;
        let git = package(
            "same",
            "1.0.0",
            Some(
                "git+https://example.invalid/repo?branch=main#0123456789012345678901234567890123456789",
            ),
        )?;
        let registry = package(
            "same",
            "2.0.0",
            Some("registry+https://example.invalid/index"),
        )?;
        let other = package("another", "1.0.0", None)?;
        let mut parent = package("root", "1.0.0", None)?;
        let abbreviated_git = "same 1.0.0 (git+https://example.invalid/repo?branch=main)";
        let pinned_git = "same 1.0.0 (git+https://example.invalid/repo?branch=main#0123456789012345678901234567890123456789)";
        assert_eq!(dependency_reference(&git), abbreviated_git);
        parent.dependencies = vec![
            abbreviated_git.into(),
            "same 2.0.0".into(),
            "another".into(),
            "same 1.0.0".into(),
            pinned_git.into(), // A second reference to the same pin is not a second dependency.
        ];
        let mut lock = Lockfile {
            version: Some(4),
            packages: vec![
                parent.clone(),
                git.clone(),
                other.clone(),
                registry.clone(),
                local.clone(),
            ],
        };
        // Package ordinals and dependency declaration ordering do not
        // determine the source identities selected from a lockfile.
        for _ in 0..lock.packages.len() {
            let index = LockIndex::new(&lock);
            let children = index.children(&lock, &parent)?;
            assert_eq!(children.len(), 4);
            let same = children.named("same").iter().collect::<Vec<_>>();
            assert_eq!(same.len(), 3);
            for expected in [&git, &registry, &local] {
                assert!(
                    same.contains(&expected),
                    "missing exact locked package {expected:?}"
                );
            }
            assert_eq!(
                children.named("another").iter().collect::<Vec<_>>(),
                [&other]
            );
            assert_eq!(children.named("missing").len(), 0);
            for (reference, expected) in [
                ("same", &local),
                ("same 1.0.0", &local),
                ("same 2.0.0", &registry),
                (abbreviated_git, &git),
                (pinned_git, &git),
            ] {
                let selected = index
                    .resolve_reference(&lock, reference)
                    .map_err(LockMismatch)?;
                assert_eq!(&lock.packages[selected], expected, "reference {reference}");
            }
            for invalid in [
                "same 1.0.0 (git+https://example.invalid/repo?branch=main#wrong)",
                "same nonsense",
                "same 1.0.0 ()",
                "same 3.0.0",
            ] {
                assert!(
                    index.resolve_reference(&lock, invalid).is_err(),
                    "{invalid}"
                );
            }
            lock.packages.rotate_left(1);
            lock.packages
                .iter_mut()
                .find(|package| package.name == "root")
                .unwrap()
                .dependencies
                .rotate_left(1);
        }
        Ok(())
    }

    #[test]
    fn unresolved_and_ambiguous_references_are_lock_mismatches() -> anyhow::Result<()> {
        let mut parent = package("root", "1.0.0", None)?;
        parent.dependencies.push("same".into());
        let mut lock = Lockfile {
            version: Some(4),
            packages: vec![
                parent,
                package(
                    "same",
                    "1.0.0",
                    Some("registry+https://example.invalid/one"),
                )?,
                package(
                    "same",
                    "1.0.0",
                    Some("registry+https://example.invalid/two"),
                )?,
            ],
        };
        let index = LockIndex::new(&lock);
        assert!(index.children(&lock, &lock.packages[0]).is_err());
        lock.packages[0].dependencies =
            vec!["same 1.0.0 (registry+https://example.invalid/one)".into()];
        let replacement = LockIndex::new(&lock);
        assert_eq!(
            replacement
                .children(&lock, &lock.packages[0])?
                .iter()
                .collect::<Vec<_>>(),
            [&lock.packages[1]]
        );
        Ok(())
    }
}
