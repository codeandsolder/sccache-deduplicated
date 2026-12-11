//! Process-local interface incarnations. A successful observation, not an
//! address alone, defines the lifetime of an authenticated physical path.
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

/// An address assigned to an operational local interface.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MeshInterfaceAddress {
    pub address: IpAddr,
    pub index: u32,
    pub name: String,
}

type Devices = BTreeSet<(u32, String)>;

struct LocalBinding {
    devices: Devices,
    epoch: u64,
}

type Bindings = BTreeMap<IpAddr, LocalBinding>;

#[derive(Default)]
pub(super) struct LocalTopology {
    epoch: u64,
    bindings: Option<Bindings>,
}

const fn binding_key(address: IpAddr) -> IpAddr {
    let address = address.to_canonical();
    // IPv4 loopback is routed across the entire 127/8. All its aliases
    // share one device incarnation; removing an assigned alias must not
    // reset an otherwise unchanged loopback path to an older generation.
    if address.is_ipv4() && address.is_loopback() {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    } else {
        address
    }
}

fn binding_epoch(bindings: &Bindings, address: IpAddr) -> Option<u64> {
    bindings
        .get(&binding_key(address))
        .map(|binding| binding.epoch)
}

impl LocalTopology {
    pub(super) const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(super) fn valid_since(&self, address: IpAddr, epoch: u64) -> bool {
        self.bindings.as_ref().is_none_or(|bindings| {
            binding_epoch(bindings, address).is_some_and(|observed| observed <= epoch)
        })
    }

    // Return the previous snapshot for precise link invalidation. The first
    // authoritative observation can validate preexisting sockets, but must
    // reject sockets on absent addresses.
    pub(super) fn reconcile(&mut self, snapshot: &[MeshInterfaceAddress]) -> PreviousTopology {
        let mut devices = BTreeMap::<IpAddr, Devices>::new();
        for entry in snapshot {
            devices
                .entry(binding_key(entry.address))
                .or_default()
                .insert((entry.index, entry.name.clone()));
        }
        let previous = self.bindings.take();
        if previous.as_ref().is_some_and(|old| {
            old.len() != devices.len()
                || devices
                    .iter()
                    .any(|(ip, set)| old.get(ip).is_none_or(|binding| binding.devices != *set))
        }) {
            self.epoch = self.epoch.saturating_add(1);
        }
        self.bindings = Some(
            devices
                .into_iter()
                .map(|(ip, devices)| {
                    let epoch = previous
                        .as_ref()
                        .and_then(|old| old.get(&ip))
                        .filter(|binding| binding.devices == devices)
                        .map_or(self.epoch, |binding| binding.epoch);
                    (ip, LocalBinding { devices, epoch })
                })
                .collect(),
        );
        PreviousTopology(previous)
    }
}

pub(super) struct PreviousTopology(Option<Bindings>);

impl PreviousTopology {
    pub(super) fn preserves(&self, current: &LocalTopology, address: IpAddr) -> bool {
        let Some(now) = current
            .bindings
            .as_ref()
            .and_then(|bindings| binding_epoch(bindings, address))
        else {
            return false;
        };
        self.0
            .as_ref()
            .is_none_or(|previous| binding_epoch(previous, address) == Some(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn topology_epochs_fence_only_changed_bindings_and_old_handshakes() -> Result<()> {
        let a = "192.0.2.1".parse()?;
        let b = "2001:db8::1".parse()?;
        let alias = "127.0.0.2".parse()?;
        let mut addresses = [
            MeshInterfaceAddress {
                address: a,
                index: 2,
                name: "eth0".into(),
            },
            MeshInterfaceAddress {
                address: b,
                index: 3,
                name: "wlan0".into(),
            },
            MeshInterfaceAddress {
                address: "127.0.0.1".parse()?,
                index: 1,
                name: "lo".into(),
            },
        ];
        let mut topology = LocalTopology::default();
        let initial = topology.epoch();
        let previous = topology.reconcile(&addresses);
        assert!(previous.preserves(&topology, a));
        assert!(topology.valid_since(alias, initial));
        addresses[1].index = 4;
        let previous = topology.reconcile(&addresses);
        assert!(previous.preserves(&topology, a));
        assert!(!previous.preserves(&topology, b));
        assert!(previous.preserves(&topology, alias));
        assert!(!topology.valid_since(b, initial));
        assert!(topology.valid_since(a, initial));
        let current = topology.epoch();
        assert!(topology.valid_since(b, current));
        // Even if the same name/index returns after observed removal, a
        // handshake initiated before removal cannot resurrect that socket.
        topology.reconcile(&addresses[..1]);
        topology.reconcile(&addresses);
        assert!(!topology.valid_since(b, current));
        assert!(topology.valid_since(a, current));
        let current = topology.epoch();
        addresses[2].address = alias;
        let previous = topology.reconcile(&addresses);
        assert!(previous.preserves(&topology, alias));
        assert!(topology.valid_since(alias, current));
        addresses[2].index = 5;
        let previous = topology.reconcile(&addresses);
        assert!(!previous.preserves(&topology, alias));
        assert!(!topology.valid_since(alias, current));
        assert!(topology.valid_since(a, current));
        Ok(())
    }
}
