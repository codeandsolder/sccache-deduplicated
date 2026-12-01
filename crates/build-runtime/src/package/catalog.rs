//! Advisory original-package coverage. Catalog entries contain verified
//! metadata, not leases or a promise that an original remains resident.

use super::{
    PackageOffer, PackageOrigin, PackageRoute, PackageRouteCost, PackageTransferCost,
    PackageTransportMetadata,
};
use crate::{BlobRef, ContentId};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub(crate) package: PackageTransportMetadata,
    pub(crate) archive: Option<BlobRef>,
    pub(crate) origins: BTreeSet<PackageOrigin>,
    pub(crate) covers: BTreeSet<ContentId>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

/// Only locally reachable archive sources participate in the decision.
/// Retained archive cost may be absent when no eligible peer owns it.
#[derive(Debug, Clone, Copy)]
pub struct PackageRouteEstimates<'a> {
    pub retained: Option<PackageRouteCost>,
    pub origins: &'a BTreeMap<String, PackageRouteCost>,
}

impl Candidate {
    fn best_route(
        &self,
        bytes: u128,
        files: usize,
        cost: PackageTransferCost,
        routes: PackageRouteEstimates<'_>,
    ) -> Option<(u128, PackageRoute)> {
        let savings = |route| cost.route_savings_nanoseconds(bytes, files, self.package, route);
        let retained = self.archive.zip(routes.retained).and_then(|(blob, rate)| {
            savings(rate).map(|saving| (saving, PackageRoute::Retained(blob)))
        });
        // BTreeSet order makes equally good mirrors deterministic. Prefer
        // origin at equal completion cost rather than consume peer uplink.
        let origin = self
            .origins
            .iter()
            .filter_map(|origin| {
                let rate = routes.origins.get(&origin.upstream)?;
                savings(*rate).map(|saving| (saving, origin))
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
            let group: Vec<_> = tree
                .keys()
                .filter(|id| covered.contains(id))
                .copied()
                .collect();
            total = total.saturating_add(group.len());
            if total > 262_144 {
                *self = Self::default();
                return;
            }
            if !group.is_empty() {
                self.tree_groups.push(group);
            }
        }
    }

    #[must_use = "empty catalogs require only raw transfer prediction"]
    pub fn is_empty(&self) -> bool {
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
    use crate::{PackageArchive, PackageCompression, PackageIdentity, PackageSource, TreeId};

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
                .into_iter()
                .map(|rate| ("rust".into(), rate))
                .collect();
            let offers = catalog.select(
                &mut missing,
                limits,
                cost,
                PackageRouteEstimates {
                    retained: Some(cost.retained_route()),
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
        assert!(offers.is_empty());
        assert_eq!(remaining, BTreeMap::from([(needed, 1_000)]));
        // Origin can win even where a retained route would be slower than raw.
        let (offers, _) = plan(500_000, Some(fast_origin));
        assert_eq!(offers[0].route, PackageRoute::Origin(origin));
        assert!(plan(500_000, None).0.is_empty());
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
                    PackageRouteEstimates {
                        retained: Some(cost.retained_route()),
                        origins: &BTreeMap::new()
                    }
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
                    PackageRouteEstimates {
                        retained: Some(cost.retained_route()),
                        origins: &BTreeMap::new()
                    }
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
                    PackageRouteEstimates {
                        retained: Some(cost.retained_route()),
                        origins: &BTreeMap::new()
                    }
                )
                .iter()
                .filter_map(PackageOffer::retained_archive)
                .collect::<Vec<_>>(),
            vec![original]
        );
        assert_eq!(missing, first);
    }
}
