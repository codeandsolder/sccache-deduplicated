//! A member advertisement is owned by its authenticated connection's
//! cancellable RPC, not by a periodically refreshed timestamp.
use super::{ADVERTISE, Advertisement, PAGE_SIZE, Page, Query, ROSTER_WATCH, Revision};
use anyhow::{Result, ensure};
use sccache_cluster_identity::{
    PeerId, Role,
    mesh::{Mesh, ServiceRegistration},
};
use sccache_peer_identity::RouteSet;
use std::{
    collections::BTreeMap,
    ops::Bound,
    sync::{Arc, Mutex, PoisonError},
};
use tokio::sync::watch;

struct Member {
    advertisement: Advertisement,
    generation: u64,
}

struct State {
    members: BTreeMap<PeerId, Member>,
    revision: Revision,
    next_generation: u64,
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
                members: BTreeMap::from([(
                    scheduler,
                    Member {
                        advertisement: advertisement.clone(),
                        generation: 0,
                    },
                )]),
                revision: Revision {
                    incarnation: rand::random(),
                    sequence: 0,
                },
                next_generation: 1,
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
        ensure!(
            member.advertisement.role == Role::Scheduler,
            "not the scheduler"
        );
        if member.advertisement.routes != routes {
            member.advertisement.routes = routes;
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
        let advertise = mesh.register(ADVERTISE, move |peer, body| {
            let roster = Arc::clone(&roster);
            async move {
                ensure!(
                    peer.role == Role::Node,
                    "only serving members may advertise endpoints"
                );
                let routes: RouteSet = sccache_cluster_identity::mesh::decode(&body)?;
                let _lease = roster.advertise(Advertisement {
                    peer: peer.id,
                    role: peer.role,
                    routes,
                })?;
                // Cancellation or link loss removes only this exact generation.
                std::future::pending::<Result<Vec<u8>>>().await
            }
        })?;
        Ok([watch, advertise])
    }

    fn announce(&self, state: &mut State) {
        state.revision.sequence = state.revision.sequence.wrapping_add(1);
        self.changed.send_replace(
            state
                .members
                .values()
                .map(|member| member.advertisement.clone())
                .collect(),
        );
    }

    fn advertise(self: &Arc<Self>, advertisement: Advertisement) -> Result<Lease> {
        ensure!(
            advertisement.routes.valid(),
            "invalid mesh endpoint advertisement"
        );
        let peer = advertisement.peer;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let generation = state.next_generation;
        state.next_generation = generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("mesh advertisement generation exhausted"))?;
        let changed = state
            .members
            .get(&peer)
            .is_none_or(|old| old.advertisement != advertisement);
        state.members.insert(
            peer,
            Member {
                advertisement,
                generation,
            },
        );
        if changed {
            self.announce(&mut state);
        }
        drop(state);
        Ok(Lease {
            roster: Arc::clone(self),
            peer,
            generation,
        })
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
                        .map(|(_, member)| member.advertisement.clone())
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

struct Lease {
    roster: Arc<Roster>,
    peer: PeerId,
    generation: u64,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = self
            .roster
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state
            .members
            .get(&self.peer)
            .is_some_and(|member| member.generation == self.generation)
        {
            state.members.remove(&self.peer);
            self.roster.announce(&mut state);
        }
        drop(state);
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
    async fn replacement_advertisement_survives_old_connection_drop() -> Result<()> {
        let scheduler = PeerId::from_digest([1; 32]);
        let worker = PeerId::from_digest([2; 32]);
        let routes = RouteSet::new("127.0.0.1:10501".parse()?, []);
        let roster = Roster::new(scheduler, routes.clone());
        let advertisement = Advertisement {
            peer: worker,
            role: Role::Node,
            routes,
        };
        let first = roster.advertise(advertisement.clone())?;
        let initial = roster
            .page(Query {
                since: None,
                after: None,
            })
            .await?;
        assert_eq!(initial.entries.len(), 2);
        let second = roster.advertise(advertisement)?;
        drop(first);
        assert_eq!(roster.subscribe().borrow().len(), 2);
        let revision = initial.revision;
        let changed = roster.page(Query {
            since: Some(revision),
            after: None,
        });
        tokio::pin!(changed);
        tokio::select! {
            _ = &mut changed => anyhow::bail!("unchanged roster woke watcher"),
            () = tokio::task::yield_now() => {}
        }
        drop(second);
        let next = changed.await?;
        assert_ne!(revision, next.revision);
        assert_eq!(next.entries.len(), 1);
        Ok(())
    }
}
