//! Stable content-based worker preference, independent of route ordering.
//! The ordering is a hint, not proof of residency or permission to transfer.
use crate::PeerId;
use sccache_peer_identity::RouteSet;
use std::collections::BTreeMap;

pub fn rank_workers<T>(workers: &mut [T], key: &[u8; 32], peer: impl Fn(&T) -> PeerId) {
    // Precompute the score once per candidate. Hash the raw peer digest,
    // avoiding hexadecimal allocations and repeated work per comparison.
    workers.sort_by_cached_key(|worker| {
        let peer = peer(worker);
        let mut hash = blake3::Hasher::new();
        hash.update(key);
        hash.update(peer.digest());
        (*hash.finalize().as_bytes(), peer)
    });
}

/// Select valid advertised routes in deterministic content-affinity order.
///
/// Adding or removing a worker preserves the relative ordering of survivors.
/// A rank is independent of route changes; actual transfers still authorize
/// the selected worker and validate residency.
#[must_use = "use only the validated ranked worker advertisements"]
pub fn ranked_worker_routes(
    workers: BTreeMap<PeerId, RouteSet>,
    key: &[u8; 32],
) -> Vec<(PeerId, RouteSet)> {
    let mut workers = workers
        .into_iter()
        .filter(|(_, routes)| routes.valid())
        .collect::<Vec<_>>();
    rank_workers(&mut workers, key, |(peer, _)| *peer);
    workers
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn affinity_is_stable_across_membership_and_distributes_distinct_content() {
        let peers = (1..=4)
            .map(|id| PeerId::from_digest([id; 32]))
            .collect::<Vec<_>>();
        let mut selected = BTreeSet::new();
        for key in 0..64 {
            let key = [key; 32];
            let mut ranked = peers.clone();
            rank_workers(&mut ranked, &key, |peer| *peer);
            selected.insert(ranked[0]);
            let removed = peers[1];
            let mut subset = peers
                .iter()
                .copied()
                .rev()
                .filter(|peer| *peer != removed)
                .collect::<Vec<_>>();
            rank_workers(&mut subset, &key, |peer| *peer);
            assert_eq!(
                subset,
                ranked
                    .into_iter()
                    .filter(|peer| *peer != removed)
                    .collect::<Vec<_>>()
            );
        }
        assert_eq!(selected, peers.into_iter().collect::<BTreeSet<_>>());
    }

    #[test]
    fn route_validity_and_identity_not_address_determine_order() -> anyhow::Result<()> {
        let key = [7; 32];
        let first = PeerId::from_digest([1; 32]);
        let second = PeerId::from_digest([2; 32]);
        let unavailable = PeerId::from_digest([3; 32]);
        let routes = |a, b| {
            BTreeMap::from([
                (first, RouteSet::new(a, [])),
                (second, RouteSet::new(b, [])),
            ])
        };
        let a = "100.64.0.1:1234".parse()?;
        let b = "100.64.0.2:1234".parse()?;
        let mut advertised = routes(a, b);
        advertised.insert(unavailable, RouteSet::new("0.0.0.0:0".parse()?, []));
        let peers = |routes| {
            ranked_worker_routes(routes, &key)
                .into_iter()
                .map(|(peer, _)| peer)
                .collect::<Vec<_>>()
        };
        let actual = peers(advertised);
        assert_eq!(actual.len(), 2);
        assert_eq!(actual, peers(routes(b, a)));
        Ok(())
    }
}
