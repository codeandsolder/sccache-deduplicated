//! Member advertisements survive any individual connection loss. They
//! are withdrawn only when the last authenticated path disappears.
use super::{ADVERTISE, Advertisement, PAGE_SIZE, Page, Query, ROSTER_WATCH, Revision};
use anyhow::{Result, ensure};
use sccache_cluster_identity::{
    PeerId, Role,
    mesh::{Mesh, ServiceRegistration},
};
use sccache_peer_identity::RouteSet;
use std::{
    collections::{BTreeMap, HashSet},
    ops::Bound,
    sync::{Arc, Mutex, PoisonError},
};
use tokio::sync::watch;

struct State {
    members: BTreeMap<PeerId, Advertisement>,
    revision: Revision,
}

pub(in crate::dist) struct Roster {
    state: Mutex<State>,
    changed: watch::Sender<Vec<Advertisement>>,
}

impl Roster {
    pub(in crate::dist) fn new(scheduler: PeerId, routes: RouteSet) -> Arc<Self> {
        let advertisement = Advertisement {
            peer: scheduler,
            role: Role::Scheduler,
            routes,
        };
        Arc::new(Self {
            state: Mutex::new(State {
                members: BTreeMap::from([(scheduler, advertisement.clone())]),
                revision: Revision {
                    incarnation: rand::random(),
                    sequence: 0,
                },
            }),
            changed: watch::channel(vec![advertisement]).0,
        })
    }

    pub(super) fn update_scheduler_routes(
        &self,
        scheduler: PeerId,
        routes: RouteSet,
    ) -> Result<()> {
        ensure!(routes.valid(), "invalid scheduler endpoint advertisement");
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let member = state
            .members
            .get_mut(&scheduler)
            .ok_or_else(|| anyhow::anyhow!("scheduler missing from roster"))?;
        ensure!(member.role == Role::Scheduler, "not the scheduler");
        if member.routes != routes {
            member.routes = routes;
            self.announce(&mut state);
        }
        drop(state);
        Ok(())
    }

    pub(in crate::dist) fn subscribe(&self) -> watch::Receiver<Vec<Advertisement>> {
        self.changed.subscribe()
    }

    pub(in crate::dist) fn register(
        self: &Arc<Self>,
        mesh: &Arc<Mesh>,
    ) -> Result<[ServiceRegistration; 2]> {
        let roster = Arc::clone(self);
        let watch = mesh.register(ROSTER_WATCH, move |_, body| {
            let roster = Arc::clone(&roster);
            async move {
                let query: Query = sccache_cluster_identity::mesh::decode(&body)?;
                sccache_cluster_identity::mesh::encode(&roster.page(query).await?)
            }
        })?;
        let roster = Arc::clone(self);
        let connectivity = Arc::downgrade(mesh);
        let advertise = mesh.register_control(ADVERTISE, move |peer, body| {
            let roster = Arc::clone(&roster);
            let connectivity = connectivity.clone();
            async move {
                ensure!(
                    peer.role == Role::Node,
                    "only nodes may advertise endpoints"
                );
                let routes: RouteSet = sccache_cluster_identity::mesh::decode(&body)?;
                let mesh = connectivity
                    .upgrade()
                    .ok_or_else(|| anyhow::anyhow!("mesh shut down"))?;
                roster.advertise(
                    Advertisement {
                        peer: peer.id,
                        role: peer.role,
                        routes,
                    },
                    || mesh.best_link(peer.id, peer.role).is_some(),
                )?;
                sccache_cluster_identity::mesh::encode(&())
            }
        })?;
        Ok([watch, advertise])
    }

    fn announce(&self, state: &mut State) {
        state.revision.sequence = state.revision.sequence.wrapping_add(1);
        self.changed
            .send_replace(state.members.values().cloned().collect());
    }

    fn advertise(
        &self,
        advertisement: Advertisement,
        connected: impl FnOnce() -> bool,
    ) -> Result<()> {
        ensure!(
            advertisement.routes.valid(),
            "invalid mesh endpoint advertisement"
        );
        let peer = advertisement.peer;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // Both admission and withdrawal sample connectivity while holding the
        // roster lock. A handler racing final disconnect cannot resurrect a
        // disconnected member after its withdrawal has been published.
        ensure!(connected(), "advertisement lost its authenticated path");
        if state.members.get(&peer) != Some(&advertisement) {
            state.members.insert(peer, advertisement);
            self.announce(&mut state);
        }
        drop(state);
        Ok(())
    }

    fn retain_connected(&self, connected: impl FnOnce() -> HashSet<PeerId>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let connected = connected();
        let before = state.members.len();
        state
            .members
            .retain(|peer, member| member.role == Role::Scheduler || connected.contains(peer));
        if state.members.len() != before {
            self.announce(&mut state);
        }
        drop(state);
    }

    pub(super) async fn watch_connections(&self, mesh: &Mesh) -> Result<()> {
        let mut changed = mesh.subscribe();
        loop {
            self.retain_connected(|| {
                mesh.links()
                    .into_iter()
                    .map(|link| link.remote.id)
                    .collect()
            });
            changed.changed().await?;
        }
    }

    async fn page(&self, query: Query) -> Result<Page> {
        let mut changed = self.changed.subscribe();
        loop {
            let page = {
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if query.after.is_some() || query.since != Some(state.revision) {
                    let after = query.after.filter(|_| query.since == Some(state.revision));
                    let start = after.map_or(Bound::Unbounded, Bound::Excluded);
                    let mut range = state.members.range((start, Bound::Unbounded));
                    let entries: Vec<_> = range
                        .by_ref()
                        .take(PAGE_SIZE)
                        .map(|(_, member)| member.clone())
                        .collect();
                    let next = range
                        .next()
                        .and_then(|_| entries.last().map(|last| last.peer));
                    Some(Page {
                        revision: state.revision,
                        entries,
                        next,
                    })
                } else {
                    None
                }
            };
            if let Some(page) = page {
                return Ok(page);
            }
            changed.changed().await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scheduler_route_change_wakes_roster_subscribers() -> Result<()> {
        let scheduler = PeerId::from_digest([1; 32]);
        let initial = RouteSet::new("127.0.0.1:10501".parse()?, []);
        let roster = Roster::new(scheduler, initial.clone());
        let mut changed = roster.subscribe();
        roster.update_scheduler_routes(scheduler, initial)?;
        assert!(!changed.has_changed()?);
        let updated = RouteSet::new("127.0.0.1:10501".parse()?, ["127.0.0.2:10501".parse()?]);
        roster.update_scheduler_routes(scheduler, updated.clone())?;
        changed.changed().await?;
        assert_eq!(changed.borrow()[0].routes, updated);
        Ok(())
    }

    #[tokio::test]
    async fn advertisement_survives_partial_disconnect_and_is_withdrawn_after_last_path()
    -> Result<()> {
        let scheduler = PeerId::from_digest([1; 32]);
        let node = PeerId::from_digest([2; 32]);
        let routes = RouteSet::new("127.0.0.1:10501".parse()?, []);
        let roster = Roster::new(scheduler, routes.clone());
        let advertisement = Advertisement {
            peer: node,
            role: Role::Node,
            routes,
        };
        roster.advertise(advertisement.clone(), || true)?;
        let mut changed = roster.subscribe();
        // The authenticated path set can shrink without changing the member set.
        roster.retain_connected(|| std::iter::once(node).collect());
        assert!(!changed.has_changed()?);
        roster.advertise(advertisement.clone(), || true)?;
        assert!(!changed.has_changed()?);
        roster.retain_connected(HashSet::new);
        changed.changed().await?;
        assert_eq!(changed.borrow().len(), 1);
        // An in-flight advertisement may not revive a disconnected node.
        assert!(roster.advertise(advertisement.clone(), || false).is_err());
        assert!(!changed.has_changed()?);
        roster.advertise(advertisement, || true)?;
        changed.changed().await?;
        assert_eq!(changed.borrow().len(), 2);
        Ok(())
    }
}
