//! Advisory original-package coverage. Catalog entries contain verified
//! metadata, not leases or a promise that an original remains resident.

use super::{
    PackageArchive, PackageOffer, PackageOrigin, PackageRoute, PackageRouteCost, PackageSource,
    PackageTransferCost, PackageTransportMetadata,
};
use crate::{BlobRef, ContentId};
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const MAX_CATALOG_CANDIDATES: usize = 256;
pub const MAX_CATALOG_COVERAGE: usize = 262_144;
pub const MAX_ORIGINS_PER_PACKAGE: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub(crate) package: PackageTransportMetadata,
    pub(crate) archive: Option<BlobRef>,
    pub(crate) origins: BTreeSet<PackageOrigin>,
    pub(crate) covers: BTreeSet<ContentId>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageCatalog {
    pub(crate) candidates: BTreeMap<ContentId, Candidate>,
    pub(crate) tree_groups: Vec<Vec<ContentId>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PackageDeliveryLimits {
    pub max_archive_bytes: u64,
    pub max_expanded_bytes: u64,
    pub max_entries: u64,
    pub parallelism: u32,
}

impl PackageDeliveryLimits {
    #[must_use = "invalid reconstruction capabilities must not drive placement"]
    pub const fn valid(self) -> bool {
        self.max_archive_bytes > 0
            && self.max_expanded_bytes > 0
            && self.max_entries > 0
            && self.parallelism > 0
            && self.parallelism <= 32
    }

    const fn accepts(self, package: PackageTransportMetadata) -> bool {
        package.source.size <= self.max_archive_bytes
            && package.expanded_bytes <= self.max_expanded_bytes
            && package.entry_count <= self.max_entries
    }
}

/// Retained archive routes are supplied by the receiver.
///
/// Exact completion estimates include measured topology, congestion and request overhead;
/// the uniform cost is useful when the only source is one known store.
#[derive(Debug, Clone, Copy)]
pub enum RetainedRouteEstimates<'a> {
    Uniform(PackageRouteCost),
    Exact(&'a BTreeMap<ContentId, u128>),
}

impl RetainedRouteEstimates<'_> {
    fn completion(self, archive: BlobRef) -> Option<u128> {
        match self {
            Self::Uniform(cost) => cost.completion_nanoseconds(archive.size),
            Self::Exact(costs) => costs.get(&archive.id).copied(),
        }
    }
}

/// Exact origin completion costs for this receiver.
///
/// Keyed by immutable archive identity and approved relative location. Different versions at
/// the same URL do not inherit one another's size or failure decisions.
pub type OriginRouteCosts = BTreeMap<PackageSource, BTreeMap<PackageOrigin, u128>>;

/// Only locally reachable archive sources participate in the decision.
/// An absent exact retained estimate or origin excludes that route.
#[derive(Debug, Clone, Copy)]
pub struct PackageRouteEstimates<'a> {
    pub retained: RetainedRouteEstimates<'a>,
    pub origins: &'a OriginRouteCosts,
}

impl PackageRouteEstimates<'_> {
    /// Estimate archives from one known store, without considering upstreams.
    #[must_use = "the retained-only estimate drives archive selection"]
    pub const fn retained_only(cost: PackageRouteCost) -> Self {
        static NO_ORIGINS: OriginRouteCosts = BTreeMap::new();
        Self {
            retained: RetainedRouteEstimates::Uniform(cost),
            origins: &NO_ORIGINS,
        }
    }
}

impl Candidate {
    fn validate(&self, requested: &BTreeMap<ContentId, u64>) -> Result<()> {
        ensure!(
            self.archive.is_some() || !self.origins.is_empty(),
            "worker package has no acquisition route"
        );
        ensure!(
            self.archive
                .is_none_or(|archive| archive.size == self.package.source.size)
                && self.origins.len() <= MAX_ORIGINS_PER_PACKAGE
                && !self.covers.is_empty()
                && self.covers.len() <= MAX_CATALOG_COVERAGE
                && u64::try_from(self.covers.len())? <= self.package.entry_count,
            "invalid worker package metadata"
        );
        for origin in &self.origins {
            origin.validate()?;
        }
        self.validate_coverage(self.covers.iter(), requested)
    }

    fn validate_coverage<'a>(
        &self,
        mut ids: impl Iterator<Item = &'a ContentId>,
        requested: &BTreeMap<ContentId, u64>,
    ) -> Result<()> {
        let (bytes, entries) = ids.try_fold((0_u128, 0_u64), |(bytes, entries), id| {
            let size = requested
                .get(id)
                .ok_or_else(|| anyhow::anyhow!("undeclared package content"))?;
            Ok::<_, anyhow::Error>((bytes + u128::from(*size), entries + 1))
        })?;
        ensure!(
            bytes <= u128::from(self.package.expanded_bytes) && entries <= self.package.entry_count,
            "package coverage exceeds expanded content"
        );
        Ok(())
    }

    fn best_route(
        &self,
        bytes: u128,
        files: usize,
        cost: PackageTransferCost,
        routes: PackageRouteEstimates<'_>,
    ) -> Option<(u128, PackageRoute)> {
        let savings = |route| cost.route_savings_nanoseconds(bytes, files, self.package, route);
        let retained = self.archive.and_then(|blob| {
            let duration = routes.retained.completion(blob)?;
            savings(duration).map(|saving| (saving, PackageRoute::Retained(blob)))
        });
        // BTreeSet order makes equally good mirrors deterministic. Prefer
        // origin at equal completion cost rather than consume peer uplink.
        let origin = self
            .origins
            .iter()
            .filter_map(|origin| {
                let duration = routes
                    .origins
                    .get(&self.package.source)?
                    .get(origin)
                    .copied()?;
                savings(duration).map(|saving| (saving, origin))
            })
            .max_by(|(left, a), (right, b)| left.cmp(right).then_with(|| b.cmp(a)));
        match (retained, origin) {
            (Some((saving, route)), Some((origin_saving, _))) if saving > origin_saving => {
                Some((saving, route))
            }
            (_, Some((saving, origin))) => Some((saving, PackageRoute::Origin(origin.clone()))),
            (retained, None) => retained,
        }
    }
}

struct Selection<'a> {
    catalog: &'a PackageCatalog,
    limits: PackageDeliveryLimits,
    cost: PackageTransferCost,
    routes: PackageRouteEstimates<'a>,
    unseen: BTreeMap<ContentId, u64>,
    excluded: BTreeSet<ContentId>,
    selected: Vec<PackageOffer>,
}

impl Selection<'_> {
    fn tree(&mut self, mut tree: BTreeMap<ContentId, u64>, missing: &mut BTreeMap<ContentId, u64>) {
        for _ in 0..8 {
            let Some((key, route)) =
                self.catalog
                    .best(&tree, &self.excluded, self.cost, self.routes, |package| {
                        self.limits.accepts(package)
                    })
            else {
                break;
            };
            let Some(candidate) = self.catalog.candidates.get(&key) else {
                break;
            };
            self.excluded.insert(key);
            for id in &candidate.covers {
                tree.remove(id);
                if self.unseen.remove(id).is_some() {
                    missing.remove(id);
                }
            }
            self.selected.push(PackageOffer {
                package: candidate.package,
                route,
            });
        }
    }
}

impl PackageCatalog {
    /// Retained originals advertised by the catalog owner. Origin-only
    /// packages intentionally have no physical archive to pin.
    pub fn archives(&self) -> impl Iterator<Item = PackageArchive> + '_ {
        self.candidates.values().filter_map(|candidate| {
            let blob = candidate.archive?;
            let metadata = candidate.package;
            Some(PackageArchive {
                source: metadata.source,
                tree: metadata.tree,
                blob,
                expanded_bytes: metadata.expanded_bytes,
                entry_count: metadata.entry_count,
            })
        })
    }

    /// Verified repository locations with the corresponding package metadata.
    pub fn origins(&self) -> impl Iterator<Item = (&PackageOrigin, PackageTransportMetadata)> + '_ {
        self.candidates.values().flat_map(|candidate| {
            candidate
                .origins
                .iter()
                .map(|origin| (origin, candidate.package))
        })
    }

    /// Atomically merge bounded advisory metadata from an authenticated
    /// owner, preserving origin-only candidates and merging coverage once.
    /// The catalog conveys no authority to read content or execute work.
    /// # Errors
    /// Rejects inconsistent metadata, undeclared coverage or excessive size.
    pub fn merge(&mut self, other: Self, requested: &BTreeMap<ContentId, u64>) -> Result<()> {
        ensure!(
            self.tree_groups.is_empty()
                && other.tree_groups.is_empty()
                && other.candidates.len() <= MAX_CATALOG_CANDIDATES,
            "invalid worker package catalog"
        );
        let mut count = self.candidates.len();
        let mut coverage = self
            .candidates
            .values()
            .map(|candidate| candidate.covers.len())
            .sum::<usize>();
        // Validate the entire incoming catalog before modifying any entry.
        // No clone of the accumulated catalog or its large coverage sets.
        for (key, candidate) in &other.candidates {
            candidate.validate(requested)?;
            if let Some(previous) = self.candidates.get(key) {
                ensure!(
                    previous.package == candidate.package
                        && previous
                            .archive
                            .zip(candidate.archive)
                            .is_none_or(|(a, b)| a == b),
                    "conflicting original package metadata"
                );
                candidate.validate_coverage(previous.covers.union(&candidate.covers), requested)?;
                coverage =
                    coverage.saturating_add(candidate.covers.difference(&previous.covers).count());
            } else {
                count = count.saturating_add(1);
                coverage = coverage.saturating_add(candidate.covers.len());
            }
            ensure!(
                count <= MAX_CATALOG_CANDIDATES && coverage <= MAX_CATALOG_COVERAGE,
                "combined package catalog exceeds receiver metadata budget"
            );
        }
        for (key, candidate) in other.candidates {
            match self.candidates.entry(key) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(candidate);
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    let previous = entry.get_mut();
                    previous.archive = previous.archive.or(candidate.archive);
                    previous.covers.extend(candidate.covers);
                    previous.origins.extend(candidate.origins);
                    while previous.origins.len() > MAX_ORIGINS_PER_PACKAGE {
                        drop(previous.origins.pop_last());
                    }
                }
            }
        }
        Ok(())
    }

    /// Retain only package-covered identities in the real input-tree order.
    /// Excessively large advisory catalogs fall back to ordinary raw estimates.
    pub fn restrict_to_trees<'a>(
        &mut self,
        trees: impl IntoIterator<Item = &'a BTreeMap<ContentId, u64>>,
    ) {
        if self.candidates.is_empty() {
            return;
        }
        let covered: BTreeSet<_> = self
            .candidates
            .values()
            .flat_map(|candidate| candidate.covers.iter().copied())
            .collect();
        let mut total = 0_usize;
        for tree in trees {
            let group: Vec<_> = if covered.len() < tree.len() {
                covered
                    .iter()
                    .filter(|id| tree.contains_key(id))
                    .copied()
                    .collect()
            } else {
                tree.keys()
                    .filter(|id| covered.contains(id))
                    .copied()
                    .collect()
            };
            total = total.saturating_add(group.len());
            if total > MAX_CATALOG_COVERAGE {
                *self = Self::default();
                return;
            }
            if !group.is_empty() {
                self.tree_groups.push(group);
            }
        }
    }

    #[must_use = "empty catalogs require only raw transfer prediction"]
    pub const fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    /// Pick the best positive saving from the current uncovered set.
    /// Identical selection logic is used by the real archive delivery path.
    pub(crate) fn best(
        &self,
        remaining: &BTreeMap<ContentId, u64>,
        excluded: &BTreeSet<ContentId>,
        cost: PackageTransferCost,
        routes: PackageRouteEstimates<'_>,
        accepts: impl Fn(PackageTransportMetadata) -> bool,
    ) -> Option<(ContentId, PackageRoute)> {
        self.candidates
            .iter()
            .filter_map(|(key, candidate)| {
                if excluded.contains(key) || !accepts(candidate.package) {
                    return None;
                }
                let (bytes, files) = candidate
                    .covers
                    .iter()
                    .filter_map(|id| remaining.get(id))
                    .fold((0_u128, 0_usize), |(bytes, count), size| {
                        (bytes + u128::from(*size), count + 1)
                    });
                candidate
                    .best_route(bytes, files, cost, routes)
                    .map(|(saving, route)| (saving, *key, route))
            })
            .max_by_key(|(saving, key, _)| (*saving, *key))
            .map(|(_, key, route)| (key, route))
    }

    /// Remove only the actual newly covered digest identities, without
    /// treating package expansion bytes as additional requested files.
    #[must_use = "remaining exact blobs are still required after archive delivery"]
    pub fn select(
        &self,
        missing: &mut BTreeMap<ContentId, u64>,
        limits: PackageDeliveryLimits,
        cost: PackageTransferCost,
        routes: PackageRouteEstimates<'_>,
    ) -> Vec<PackageOffer> {
        if !limits.valid() || self.is_empty() {
            return Vec::new();
        }
        let unseen = self
            .candidates
            .values()
            .flat_map(|candidate| candidate.covers.iter())
            .filter_map(|id| missing.get(id).map(|&size| (*id, size)))
            .collect();
        let mut selection = Selection {
            catalog: self,
            limits,
            cost,
            routes,
            unseen,
            excluded: BTreeSet::new(),
            selected: Vec::new(),
        };
        if self.tree_groups.is_empty() {
            selection.tree(selection.unseen.clone(), missing);
        } else {
            for group in &self.tree_groups {
                let tree = group
                    .iter()
                    .filter_map(|id| selection.unseen.get(id).map(|&size| (*id, size)))
                    .collect();
                selection.tree(tree, missing);
                // Raw content delivered for an earlier tree cannot be saved
                // retroactively by an original chosen for a later tree.
                for id in group {
                    selection.unseen.remove(id);
                }
            }
        }
        selection.selected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PackageCompression, PackageIdentity, TreeId};

    fn archive(label: &[u8], size: u64, expanded_bytes: u64) -> PackageArchive {
        PackageArchive {
            source: PackageSource {
                identity: PackageIdentity {
                    sha256: [1; 32],
                    compression: PackageCompression::Zstd,
                },
                size,
            },
            tree: TreeId([1; 32]),
            blob: BlobRef {
                id: ContentId::of(label),
                size,
            },
            expanded_bytes,
            entry_count: 2,
        }
    }

    #[test]
    fn merged_catalog_keeps_origins_and_retained_archives_atomically() -> Result<()> {
        let key = ContentId([1; 32]);
        let a = ContentId([2; 32]);
        let b = ContentId([3; 32]);
        let unknown = ContentId([4; 32]);
        let original = archive(b"original", 1_000, 20_000);
        let location = PackageOrigin {
            upstream: "rust".into(),
            path: "dist/original.tar.zst".into(),
        };
        let request = BTreeMap::from([(a, 10_000), (b, 10_000)]);
        let remote_origin = Candidate {
            package: original.metadata(),
            archive: None,
            origins: BTreeSet::from([location.clone()]),
            covers: BTreeSet::from([a]),
        };
        let remote_archive = Candidate {
            package: original.metadata(),
            archive: Some(original.blob),
            origins: BTreeSet::new(),
            covers: BTreeSet::from([b]),
        };
        let single = |candidate| PackageCatalog {
            candidates: BTreeMap::from([(key, candidate)]),
            ..Default::default()
        };
        let mut merged = PackageCatalog::default();
        merged.merge(single(remote_origin.clone()), &request)?;
        assert_eq!(merged.archives().count(), 0);
        merged.merge(single(remote_archive.clone()), &request)?;
        assert_eq!(merged.archives().collect::<Vec<_>>(), vec![original]);
        assert_eq!(
            merged.origins().collect::<Vec<_>>(),
            vec![(&location, original.metadata())]
        );
        assert_eq!(
            merged
                .candidates
                .get(&key)
                .map(|candidate| &candidate.covers),
            Some(&BTreeSet::from([a, b]))
        );
        let mut reverse = PackageCatalog::default();
        reverse.merge(single(remote_archive.clone()), &request)?;
        reverse.merge(single(remote_origin.clone()), &request)?;
        assert_eq!(merged, reverse);

        // A late conflict in a report must not partially register an earlier
        // origin or authorize an unrelated blob for a later transfer.
        let mut conflict = remote_archive;
        conflict.package.tree = TreeId([9; 32]);
        let mut bad = single(conflict);
        bad.candidates
            .insert(ContentId([0; 32]), remote_origin.clone());
        assert!(merged.merge(bad, &request).is_err());
        assert_eq!(merged, reverse);
        let mut invalid = remote_origin;
        invalid.covers.insert(unknown);
        assert!(merged.merge(single(invalid), &request).is_err());
        assert_eq!(merged, reverse);
        Ok(())
    }

    #[test]
    fn catalog_merge_rejects_impossible_union_and_combined_candidate_overflow() -> Result<()> {
        let a = ContentId([1; 32]);
        let b = ContentId([2; 32]);
        let original = archive(b"original", 100, 1000);
        let key = ContentId([3; 32]);
        let request = BTreeMap::from([(a, 600), (b, 600)]);
        let one = |id| Candidate {
            package: original.metadata(),
            archive: Some(original.blob),
            origins: BTreeSet::new(),
            covers: BTreeSet::from([id]),
        };
        let mut merged = PackageCatalog::default();
        let single = |id| PackageCatalog {
            candidates: BTreeMap::from([(key, one(id))]),
            ..Default::default()
        };
        merged.merge(single(a), &request)?;
        assert!(merged.merge(single(b), &request).is_err());
        assert_eq!(merged, single(a));

        let full = PackageCatalog {
            candidates: (0..MAX_CATALOG_CANDIDATES)
                .map(|index| (ContentId::of(&index.to_le_bytes()), one(a)))
                .collect(),
            ..Default::default()
        };
        let mut bounded = PackageCatalog::default();
        bounded.merge(full.clone(), &request)?;
        assert!(bounded.merge(single(a), &request).is_err());
        assert_eq!(bounded, full);
        Ok(())
    }

    #[test]
    fn exact_route_forecasts_exclude_unreachable_archives_and_account_for_queueing() {
        let needed = ContentId([1; 32]);
        let slow = archive(b"slow", 100_000, 2_000_000);
        let fast = archive(b"fast", 200_000, 2_000_000);
        let candidate = |original: PackageArchive| Candidate {
            package: original.metadata(),
            archive: Some(original.blob),
            origins: BTreeSet::new(),
            covers: BTreeSet::from([needed]),
        };
        let catalog = PackageCatalog {
            candidates: BTreeMap::from([
                (slow.blob.id, candidate(slow)),
                (fast.blob.id, candidate(fast)),
            ]),
            ..Default::default()
        };
        let limits = PackageDeliveryLimits {
            max_archive_bytes: 1_000_000,
            max_expanded_bytes: 3_000_000,
            max_entries: 10,
            parallelism: 1,
        };
        let cost = PackageTransferCost {
            download_bytes_per_second: 1_000_000,
            ..Default::default()
        };
        let plan = |estimates: &BTreeMap<ContentId, u128>| {
            let mut missing = BTreeMap::from([(needed, 2_000_000)]);
            catalog.select(
                &mut missing,
                limits,
                cost,
                PackageRouteEstimates {
                    retained: RetainedRouteEstimates::Exact(estimates),
                    origins: &BTreeMap::new(),
                },
            )
        };
        let congested =
            BTreeMap::from([(slow.blob.id, 4_000_000_000), (fast.blob.id, 100_000_000)]);
        assert_eq!(
            plan(&congested)
                .first()
                .and_then(PackageOffer::retained_archive),
            Some(fast)
        );
        assert_eq!(plan(&BTreeMap::from([(slow.blob.id, 4_000_000_000)])), []);
        assert_eq!(plan(&BTreeMap::new()), []);
    }

    #[test]
    fn archive_route_selection_charges_origin_rtt_and_full_expansion() {
        let needed = ContentId::of(b"needed");
        let archive = archive(b"archive", 1_000_000, 10_000_000);
        let origin = PackageOrigin {
            upstream: "rust".into(),
            path: "dist/package.tar.zst".into(),
        };
        let catalog = PackageCatalog {
            candidates: BTreeMap::from([(
                archive.blob.id,
                Candidate {
                    package: archive.metadata(),
                    archive: Some(archive.blob),
                    origins: BTreeSet::from([origin.clone()]),
                    covers: BTreeSet::from([needed]),
                },
            )]),
            ..Default::default()
        };
        let limits = PackageDeliveryLimits {
            max_archive_bytes: 2_000_000,
            max_expanded_bytes: 20_000_000,
            max_entries: 10,
            parallelism: 1,
        };
        let cost = PackageTransferCost {
            download_bytes_per_second: 1_000_000,
            archive_download_bytes_per_second: 1_000_000,
            ..Default::default()
        };
        let plan = |size, origin_cost: Option<PackageRouteCost>| {
            let mut missing = BTreeMap::from([(needed, size)]);
            let origins = origin_cost
                .and_then(|rate| rate.completion_nanoseconds(archive.source.size))
                .map(|duration| (archive.source, BTreeMap::from([(origin.clone(), duration)])))
                .into_iter()
                .collect();
            let offers = catalog.select(
                &mut missing,
                limits,
                cost,
                PackageRouteEstimates {
                    retained: RetainedRouteEstimates::Uniform(cost.retained_route()),
                    origins: &origins,
                },
            );
            (offers, missing)
        };
        let fast_origin = PackageRouteCost {
            bytes_per_second: 20_000_000,
            request_nanoseconds: 90_000_000,
        };
        let (offers, remaining) = plan(5_000_000, Some(fast_origin));
        assert!(remaining.is_empty());
        assert_eq!(offers[0].route, PackageRoute::Origin(origin.clone()));
        let slow_setup = PackageRouteCost {
            request_nanoseconds: 2_000_000_000,
            ..fast_origin
        };
        let (offers, _) = plan(5_000_000, Some(slow_setup));
        assert_eq!(offers[0].route, PackageRoute::Retained(archive.blob));
        let (offers, _) = plan(5_000_000, None);
        assert_eq!(offers[0].route, PackageRoute::Retained(archive.blob));
        let (offers, remaining) = plan(1_000, Some(fast_origin));
        assert_eq!(offers, []);
        assert_eq!(remaining, BTreeMap::from([(needed, 1_000)]));
        // Origin can win even where a retained route would be slower than raw.
        let (offers, _) = plan(500_000, Some(fast_origin));
        assert_eq!(offers[0].route, PackageRoute::Origin(origin.clone()));
        assert_eq!(plan(500_000, None).0, []);
    }

    #[test]
    fn package_catalog_reduces_overlapping_coverage_and_respects_decoder_limits() {
        let a = ContentId::of(b"a");
        let b = ContentId::of(b"b");
        let c = ContentId::of(b"c");
        let left = archive(b"left", 10_000, 2_000_000);
        let right = archive(b"right", 20_000, 2_000_000);
        let oversize = archive(b"oversize", 1, 100_000_000);
        let catalog = PackageCatalog {
            candidates: BTreeMap::from([
                (
                    left.blob.id,
                    Candidate {
                        package: left.metadata(),
                        archive: Some(left.blob),
                        origins: BTreeSet::new(),
                        covers: BTreeSet::from([a, b]),
                    },
                ),
                (
                    right.blob.id,
                    Candidate {
                        package: right.metadata(),
                        archive: Some(right.blob),
                        origins: BTreeSet::new(),
                        covers: BTreeSet::from([b, c]),
                    },
                ),
                (
                    oversize.blob.id,
                    Candidate {
                        package: oversize.metadata(),
                        archive: Some(oversize.blob),
                        origins: BTreeSet::new(),
                        covers: BTreeSet::from([a, b, c]),
                    },
                ),
            ]),
            tree_groups: Vec::new(),
        };
        let limits = PackageDeliveryLimits {
            max_archive_bytes: 100_000,
            max_expanded_bytes: 3_000_000,
            max_entries: 10,
            parallelism: 2,
        };
        let cost = PackageTransferCost {
            download_bytes_per_second: 100_000,
            archive_download_bytes_per_second: 100_000,
            ..Default::default()
        };
        let mut missing = BTreeMap::from([(a, 1_000_000), (b, 1_000_000), (c, 1_000_000)]);
        assert_eq!(
            catalog
                .select(
                    &mut missing,
                    limits,
                    cost,
                    PackageRouteEstimates::retained_only(cost.retained_route())
                )
                .iter()
                .filter_map(PackageOffer::retained_archive)
                .collect::<Vec<_>>(),
            vec![left, right]
        );
        assert!(missing.is_empty());
        let mut missing = BTreeMap::from([(a, 1_000_000), (b, 1_000_000), (c, 10)]);
        assert_eq!(
            catalog
                .select(
                    &mut missing,
                    limits,
                    cost,
                    PackageRouteEstimates::retained_only(cost.retained_route())
                )
                .iter()
                .filter_map(PackageOffer::retained_archive)
                .collect::<Vec<_>>(),
            vec![left]
        );
        assert_eq!(missing, BTreeMap::from([(c, 10)]));
    }

    #[test]
    fn package_catalog_does_not_retroactively_cover_an_earlier_raw_tree() {
        let a = ContentId::of(b"a");
        let b = ContentId::of(b"b");
        let original = archive(b"archive", 200_000, 2_000_000);
        let mut catalog = PackageCatalog {
            candidates: BTreeMap::from([(
                original.blob.id,
                Candidate {
                    package: original.metadata(),
                    archive: Some(original.blob),
                    origins: BTreeSet::new(),
                    covers: BTreeSet::from([a, b]),
                },
            )]),
            ..Default::default()
        };
        let first = BTreeMap::from([(a, 100)]);
        let second = BTreeMap::from([(b, 1_000_000)]);
        catalog.restrict_to_trees([&first, &second]);
        let limits = PackageDeliveryLimits {
            max_archive_bytes: 1_000_000,
            max_expanded_bytes: 3_000_000,
            max_entries: 10,
            parallelism: 1,
        };
        let cost = PackageTransferCost {
            download_bytes_per_second: 100_000,
            archive_download_bytes_per_second: 100_000,
            ..Default::default()
        };
        let mut missing = BTreeMap::from([(a, 100), (b, 1_000_000)]);
        assert_eq!(
            catalog
                .select(
                    &mut missing,
                    limits,
                    cost,
                    PackageRouteEstimates::retained_only(cost.retained_route())
                )
                .iter()
                .filter_map(PackageOffer::retained_archive)
                .collect::<Vec<_>>(),
            vec![original]
        );
        assert_eq!(missing, first);
    }
}
