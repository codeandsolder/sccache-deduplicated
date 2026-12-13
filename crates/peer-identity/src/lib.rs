//! Wire-level peer identity, with no TLS or runtime dependency.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Immutable identity of an enrolled public key, independent of the leaf certificate.
///
/// # Examples
///
/// A textual identity names the same enrolled key regardless of its route.
/// Parsing a digest does not authenticate the key or grant a role.
///
/// ```
/// use sccache_peer_identity::{PeerId, Role};
///
/// let peer = PeerId::from_digest([0x42; 32]);
/// let text = peer.to_string();
/// assert_eq!(text.len(), 64);
/// assert_eq!(text.parse::<PeerId>()?, peer);
/// assert!("not-a-digest".parse::<PeerId>().is_err());
/// assert_ne!(Role::Node.tls_name(peer), Role::Scheduler.tls_name(peer));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PeerId([u8; 32]);

impl PeerId {
    /// Construct an identity from a SHA-256 `SubjectPublicKeyInfo` digest.
    #[must_use = "the digest identifies the enrolled peer"]
    pub const fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// Raw address-independent enrolled key identity.
    #[must_use = "the bytes identify the enrolled peer"]
    pub const fn digest(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for PeerId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for PeerId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let text = String::deserialize(deserializer)?;
            text.parse().map_err(serde::de::Error::custom)
        } else {
            Ok(Self(<[u8; 32]>::deserialize(deserializer)?))
        }
    }
}

/// Invalid hexadecimal peer identity.
#[derive(Debug)]
pub struct ParsePeerIdError;

impl fmt::Display for ParsePeerIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("expected a 64-digit hexadecimal peer identity")
    }
}

impl std::error::Error for ParsePeerIdError {}

impl std::str::FromStr for PeerId {
    type Err = ParsePeerIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ParsePeerIdError);
        }
        let mut digest = [0; 32];
        for (byte, encoded) in digest.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
            *byte = u8::from_str_radix(
                std::str::from_utf8(encoded).map_err(|_| ParsePeerIdError)?,
                16,
            )
            .map_err(|_| ParsePeerIdError)?;
        }
        Ok(Self(digest))
    }
}

/// A role assigned by the enrollment authority, not the requesting peer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum Role {
    Scheduler,
    Node,
}

impl Role {
    /// Role name used in certificate subjects and logical service names.
    #[must_use = "the name identifies the authorized role"]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Scheduler => "scheduler",
            Self::Node => "node",
        }
    }

    /// Stable DNS-shaped TLS name. No DNS lookup is required.
    #[must_use = "the returned value is required for TLS identity verification"]
    pub fn tls_name(self, peer: PeerId) -> String {
        let hex = peer.to_string();
        let (left, right) = hex.split_at(32);
        format!("{left}.{right}.{}.sccache.invalid", self.label())
    }
}

/// Explicit trust and local identity storage for a cluster member.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub directory: std::path::PathBuf,
    pub ca_certificate: std::path::PathBuf,
    pub scheduler_id: PeerId,
}

/// An observed IP endpoint pair, local then remote from one host’s viewpoint. Ephemeral
/// TCP source ports are deliberately excluded from the capacity identity.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct NetworkPath {
    pub local: std::net::IpAddr,
    pub remote: std::net::IpAddr,
}

impl NetworkPath {
    #[must_use = "capacity observations are scoped to the connection endpoints"]
    pub const fn new(local: std::net::IpAddr, remote: std::net::IpAddr) -> Self {
        Self {
            local: local.to_canonical(),
            remote: remote.to_canonical(),
        }
    }

    #[must_use = "untrusted reported path endpoints must be validated"]
    pub const fn valid(self) -> bool {
        use std::net::{IpAddr, SocketAddr};
        matches!(
            (self.local, self.remote),
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
        ) && RouteSet::eligible(SocketAddr::new(self.local, 1))
            && RouteSet::eligible(SocketAddr::new(self.remote, 1))
    }
}

impl fmt::Display for NetworkPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{},{}", self.local, self.remote)
    }
}

impl std::str::FromStr for NetworkPath {
    type Err = ParseNetworkPathError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (local, remote) = value.split_once(',').ok_or(ParseNetworkPathError)?;
        let path = Self::new(
            local.parse().map_err(|_| ParseNetworkPathError)?,
            remote.parse().map_err(|_| ParseNetworkPathError)?,
        );
        if path.valid() {
            Ok(path)
        } else {
            Err(ParseNetworkPathError)
        }
    }
}

#[derive(Debug)]
pub struct ParseNetworkPathError;

impl fmt::Display for ParseNetworkPathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("expected a routable IP endpoint pair")
    }
}

impl std::error::Error for ParseNetworkPathError {}

/// The configured reliable endpoint and bounded alternate interface addresses.
/// Addresses are routing hints, not authentication credentials.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSet {
    pub primary: std::net::SocketAddr,
    pub alternatives: Vec<std::net::SocketAddr>,
}

impl RouteSet {
    pub const MAX_ALTERNATIVES: usize = 8;

    /// Accept routable unicast addresses. Scope-local IPv6 addresses cannot
    /// be used on another host without its own interface index.
    #[must_use = "eligibility determines whether an address can be advertised"]
    pub const fn eligible(address: std::net::SocketAddr) -> bool {
        use std::net::IpAddr;
        address.port() != 0
            && match address.ip() {
                IpAddr::V4(ip) => {
                    !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !ip.is_broadcast()
                        && !ip.is_link_local()
                }
                IpAddr::V6(ip) => {
                    !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !ip.is_unicast_link_local()
                        && ip.to_ipv4_mapped().is_none()
                        && matches!(address, std::net::SocketAddr::V6(v6) if v6.scope_id() == 0)
                }
            }
    }

    /// Canonicalize discovered addresses; preserve the configured fallback.
    #[must_use = "the canonical route set must be used"]
    pub fn new(
        primary: std::net::SocketAddr,
        candidates: impl IntoIterator<Item = std::net::SocketAddr>,
    ) -> Self {
        // Only the lowest MAX_ALTERNATIVES addresses of either family can win.
        // Keep discovery memory bounded even for a large candidate stream.
        let mut v4 = std::collections::BTreeSet::new();
        let mut v6 = std::collections::BTreeSet::new();
        for address in candidates {
            if address == primary || !Self::eligible(address) {
                continue;
            }
            let family = if address.is_ipv4() { &mut v4 } else { &mut v6 };
            family.insert(address);
            if family.len() > Self::MAX_ALTERNATIVES {
                let _ = family.pop_last();
            }
        }
        Self::balanced(primary, v4.into_iter(), v6.into_iter())
    }

    /// Select from locally ranked endpoints, keeping the best available
    /// candidates of each family. Wire order is canonical regardless of rank.
    #[must_use = "the canonical route set must be used"]
    pub fn from_ranked(
        primary: std::net::SocketAddr,
        candidates: impl IntoIterator<Item = std::net::SocketAddr>,
    ) -> Self {
        let mut v4 = Vec::with_capacity(Self::MAX_ALTERNATIVES);
        let mut v6 = Vec::with_capacity(Self::MAX_ALTERNATIVES);
        for address in candidates {
            if address == primary || !Self::eligible(address) {
                continue;
            }
            let family = if address.is_ipv4() { &mut v4 } else { &mut v6 };
            if family.len() < Self::MAX_ALTERNATIVES && !family.contains(&address) {
                family.push(address);
            }
            if v4.len() == Self::MAX_ALTERNATIVES && v6.len() == Self::MAX_ALTERNATIVES {
                break;
            }
        }
        Self::balanced(primary, v4.into_iter(), v6.into_iter())
    }

    fn balanced(
        primary: std::net::SocketAddr,
        mut ipv4: impl Iterator<Item = std::net::SocketAddr>,
        mut ipv6: impl Iterator<Item = std::net::SocketAddr>,
    ) -> Self {
        let mut alternatives = Vec::with_capacity(Self::MAX_ALTERNATIVES);
        while alternatives.len() < Self::MAX_ALTERNATIVES {
            let next = if alternatives.len().is_multiple_of(2) {
                ipv4.next().or_else(|| ipv6.next())
            } else {
                ipv6.next().or_else(|| ipv4.next())
            };
            let Some(next) = next else { break };
            alternatives.push(next);
        }
        alternatives.sort_unstable();
        Self {
            primary,
            alternatives,
        }
    }

    /// Reject malformed or oversized remote advertisements.
    #[must_use = "remote advertisements must be validated"]
    pub fn valid(&self) -> bool {
        Self::eligible(self.primary)
            && self.alternatives.len() <= Self::MAX_ALTERNATIVES
            && self
                .alternatives
                .iter()
                .all(|&address| address != self.primary && Self::eligible(address))
            && self
                .alternatives
                .iter()
                .is_sorted_by(|left, right| left < right)
    }

    pub fn iter(&self) -> impl Iterator<Item = std::net::SocketAddr> + '_ {
        std::iter::once(self.primary).chain(self.alternatives.iter().copied())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn ranked_advertisement_retains_best_distinct_endpoints_per_family() {
        let primary = SocketAddr::from(([100, 64, 0, 1], 10501));
        let v4 = |last| SocketAddr::new(Ipv4Addr::new(192, 168, 0, last).into(), 10501);
        let v6 =
            |last| SocketAddr::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, last).into(), 10501);
        let invalid = SocketAddr::from(([0, 0, 0, 0], 10501));
        let candidates = [primary, invalid, v4(10), v4(10)]
            .into_iter()
            .chain((1..=10).rev().map(v4))
            .chain((1..=10).rev().map(v6));
        let routes = RouteSet::from_ranked(primary, candidates);
        assert!(routes.valid());
        assert_eq!(
            routes.alternatives,
            (7..=10).map(v4).chain((7..=10).map(v6)).collect::<Vec<_>>()
        );
        let routes = RouteSet::from_ranked(primary, (1..=10).rev().map(v4));
        assert_eq!(routes.alternatives, (3..=10).map(v4).collect::<Vec<_>>());
    }

    #[test]
    fn late_candidates_displace_higher_addresses_and_validation_requires_canonical_order() {
        let primary = SocketAddr::from(([100, 64, 0, 1], 10501));
        let v4 = |last| SocketAddr::new(Ipv4Addr::new(192, 168, 0, last).into(), 10501);
        let v6 =
            |last| SocketAddr::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, last).into(), 10501);
        let candidates = (1..=250)
            .rev()
            .map(v4)
            .chain((1..=4096).rev().map(v6))
            .chain([v4(1), v6(1), primary]);
        let routes = RouteSet::new(primary, candidates);
        let expected = (1..=4).map(v4).chain((1..=4).map(v6)).collect::<Vec<_>>();
        assert_eq!(routes.alternatives, expected);
        assert!(routes.valid());
        let mut malformed = routes;
        malformed.alternatives.swap(0, 1);
        assert!(!malformed.valid());
        let routes = RouteSet::new(primary, (1..=250).rev().map(v4).chain([v6(1)]));
        assert_eq!(
            routes.alternatives,
            (1..=7).map(v4).chain([v6(1)]).collect::<Vec<_>>()
        );
        assert!(routes.valid());
    }

    #[test]
    fn candidate_budget_preserves_both_families() {
        let primary = SocketAddr::new(Ipv4Addr::new(100, 64, 0, 1).into(), 10501);
        let candidates = (1..=16)
            .map(|last| SocketAddr::new(Ipv4Addr::new(192, 168, 0, last).into(), 10501))
            .chain((1..=16).map(|last| {
                SocketAddr::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, last).into(), 10501)
            }));
        let candidates = candidates.collect::<Vec<_>>();
        let routes = RouteSet::new(primary, candidates.iter().copied());
        assert!(routes.valid());
        assert_eq!(routes.iter().next(), Some(primary));
        let invalid = [
            "0.0.0.0:10501",
            "224.0.0.1:10501",
            "255.255.255.255:10501",
            "169.254.1.1:10501",
            "192.168.0.1:0",
            "[::]:10501",
            "[ff02::1]:10501",
            "[fe80::1%1]:10501",
            "[::ffff:192.168.0.1]:10501",
        ]
        .map(|text| text.parse::<SocketAddr>().unwrap());
        assert_eq!(
            RouteSet::new(
                primary,
                candidates
                    .iter()
                    .copied()
                    .rev()
                    .chain(candidates.iter().copied())
                    .chain([primary])
                    .chain(invalid)
            ),
            routes
        );
        for address in invalid {
            let malformed = RouteSet {
                primary,
                alternatives: vec![address],
            };
            assert!(!malformed.valid(), "accepted invalid route {address}");
        }
        for ipv4 in [true, false] {
            let one_family = RouteSet::new(
                primary,
                candidates
                    .iter()
                    .copied()
                    .filter(|address| address.is_ipv4() == ipv4),
            );
            assert!(one_family.valid());
            assert_eq!(one_family.alternatives.len(), RouteSet::MAX_ALTERNATIVES);
            assert!(
                one_family
                    .alternatives
                    .iter()
                    .all(|address| address.is_ipv4() == ipv4)
            );
        }
        let first = candidates[0];
        assert!(
            !RouteSet {
                primary,
                alternatives: vec![first, first]
            }
            .valid()
        );
        assert!(
            !RouteSet {
                primary,
                alternatives: vec![primary]
            }
            .valid()
        );
        assert_eq!(routes.alternatives.len(), RouteSet::MAX_ALTERNATIVES);
        assert_eq!(
            routes
                .alternatives
                .iter()
                .filter(|address| address.is_ipv4())
                .count(),
            4
        );
        assert_eq!(
            routes
                .alternatives
                .iter()
                .filter(|address| address.is_ipv6())
                .count(),
            4
        );
    }
}
