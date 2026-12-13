//! Shared input flights and the per-origin actionable demand index.
//!
//! A single short metadata transaction updates claim ownership, expiry and
//! every affected origin's index. No worker operation runs under this lock.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, ensure};
use tokio::sync::watch;

use super::{ClaimedOffer, InputSelection, NativeLeaseRejected};
use crate::{
    BlobRef, ContentId, PeerId, TreeId,
    wire::{InputDemand, Ticket},
};

#[derive(Clone, Default)]
pub(super) struct Backfills {
    state: Arc<Mutex<Registry>>,
    #[cfg(test)]
    locks: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    subscriptions: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    wait_cycles: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    selection_nanos: Arc<std::sync::atomic::AtomicU64>,
}

impl Backfills {
    fn lock(&self) -> Result<MutexGuard<'_, Registry>> {
        #[cfg(test)]
        self.locks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.state
            .lock()
            .map_err(|_| anyhow!("native backfill registry poisoned"))
    }

    pub(super) fn action(
        &self,
        ticket: Ticket,
        changes: watch::Sender<()>,
    ) -> Result<ActionDemands> {
        let mut registry = self.lock()?;
        ensure!(
            !registry.actions.contains_key(&ticket),
            "duplicate input demand owner"
        );
        registry.actions.insert(ticket, Queue::new(changes));
        Ok(ActionDemands {
            registry: self.clone(),
            ticket,
        })
    }

    pub(super) fn reap(&self, now: Instant) -> Result<()> {
        self.lock()?.expire(now);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn observe(&self) {
        self.subscriptions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn record_wait(&self) {
        self.wait_cycles
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn record_selection(&self, elapsed: Duration) {
        self.selection_nanos.fetch_add(
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    #[cfg(test)]
    pub(super) fn counts(&self) -> Result<BackfillCounts> {
        use std::sync::atomic::Ordering;
        let registry = self.lock()?;
        Ok(BackfillCounts {
            inspections: registry.inspections,
            index_updates: registry.index_updates,
            active_flights: registry.flights.len(),
            locks: self.locks.load(Ordering::Relaxed),
            subscriptions: self.subscriptions.load(Ordering::Relaxed),
            wait_cycles: self.wait_cycles.load(Ordering::Relaxed),
            selection: Duration::from_nanos(self.selection_nanos.load(Ordering::Relaxed)),
        })
    }
}

#[cfg(test)]
pub(super) struct BackfillCounts {
    pub(super) inspections: usize,
    pub(super) index_updates: usize,
    pub(super) active_flights: usize,
    pub(super) locks: usize,
    pub(super) subscriptions: usize,
    pub(super) wait_cycles: usize,
    pub(super) selection: Duration,
}

pub(super) struct ActionDemands {
    registry: Backfills,
    ticket: Ticket,
}

impl ActionDemands {
    pub(super) fn register(
        &self,
        requester: PeerId,
        tree: TreeId,
        missing: Vec<BlobRef>,
        unavailable: &BTreeSet<(TreeId, ContentId)>,
    ) -> Result<()> {
        let mut registry = self.registry.lock()?;
        for blob in missing {
            registry.register(
                self.ticket,
                requester,
                InputDemand { tree, blob },
                !unavailable.contains(&(tree, blob.id)),
            )?;
        }
        Ok(())
    }

    pub(super) fn select(&self, lifetime: Duration) -> Result<InputSelection> {
        let mut registry = self.registry.lock()?;
        let now = Instant::now();
        registry.expire(now);
        let expires = now + lifetime;
        let Some(id) = registry.actions[&self.ticket].next() else {
            return Ok(InputSelection::Waiting);
        };
        #[cfg(test)]
        {
            registry.inspections += 1;
        }
        let demand = &registry.actions[&self.ticket].demands[&id];
        let (input, flight) = (demand.input, demand.flight);
        let offer = if let Some(claim) = &registry.flights[&flight].claim {
            ensure!(
                claim.ticket == self.ticket,
                "backfill index disagrees with claim owner"
            );
            let offer = Arc::clone(&claim.offer);
            registry.renew(flight, expires);
            offer
        } else {
            let offer = Arc::new(tokio::sync::Mutex::new(None));
            registry.claim(
                flight,
                Claim {
                    ticket: self.ticket,
                    expires,
                    offer: Arc::clone(&offer),
                },
            );
            offer
        };
        let requester = registry.flights[&flight].requester;
        Ok(InputSelection::Claimed {
            demand: input,
            flight: Backfill {
                registry: self.registry.clone(),
                id: flight,
                requester,
            },
            offer,
        })
    }

    pub(super) fn deadline(&self) -> Result<Option<Instant>> {
        Ok(self.registry.lock()?.actions[&self.ticket].deadline())
    }

    pub(super) fn claim(
        &self,
        input: InputDemand,
        lifetime: Duration,
    ) -> Result<Option<ClaimedOffer>> {
        let mut registry = self.registry.lock()?;
        let now = Instant::now();
        registry.expire(now);
        let expires = now + lifetime;
        let Some(demand) = registry.actions[&self.ticket].demands.get(&input.blob.id) else {
            return Ok(None);
        };
        ensure!(demand.input == input, "input commit differs from demand");
        let flight = demand.flight;
        let state = &registry.flights[&flight];
        if state.complete {
            return Ok(None);
        }
        let offer = state
            .claim
            .as_ref()
            .filter(|claim| claim.ticket == self.ticket)
            .map(|claim| Arc::clone(&claim.offer))
            .ok_or(NativeLeaseRejected::Expired)?;
        registry.renew(flight, expires);
        Ok(Some(offer))
    }

    pub(super) fn received(&self, id: ContentId) -> Result<()> {
        let mut registry = self.registry.lock()?;
        if let Some(demand) = registry.actions[&self.ticket].demands.get(&id) {
            let flight = demand.flight;
            registry.finish(flight);
            registry.remove_demand(self.ticket, id);
        }
        Ok(())
    }

    pub(super) fn decline(&self, input: InputDemand, alternate: Option<TreeId>) -> Result<bool> {
        let mut registry = self.registry.lock()?;
        let queue = registry
            .actions
            .get_mut(&self.ticket)
            .expect("live demand owner");
        let Some(demand) = queue.demands.get_mut(&input.blob.id) else {
            return Ok(false);
        };
        ensure!(
            demand.input == input,
            "unavailable input differs from demand"
        );
        demand.available = alternate.is_some();
        if let Some(tree) = alternate {
            demand.input.tree = tree;
        }
        let flight = demand.flight;
        if registry.flights[&flight]
            .claim
            .as_ref()
            .is_some_and(|claim| claim.ticket == self.ticket)
        {
            registry.release(flight);
        } else {
            registry.refresh_member(flight, self.ticket);
        }
        Ok(true)
    }
}

impl Drop for ActionDemands {
    fn drop(&mut self) {
        if let Ok(mut registry) = self.registry.lock() {
            registry.remove_action(self.ticket);
        }
    }
}

/// Identifies a specific flight generation, even after the last member leaves
/// or a new request for the same content creates another flight.
pub(super) struct Backfill {
    registry: Backfills,
    id: u64,
    pub(super) requester: PeerId,
}

impl Backfill {
    pub(super) fn current(&self, ticket: Ticket, offer: &ClaimedOffer) -> Result<bool> {
        let registry = self.registry.lock()?;
        Ok(registry.flights.get(&self.id).is_some_and(|flight| {
            !flight.complete
                && flight.claim.as_ref().is_some_and(|claim| {
                    claim.ticket == ticket
                        && claim.expires > Instant::now()
                        && Arc::ptr_eq(&claim.offer, offer)
                })
        }))
    }
}

struct Claim {
    ticket: Ticket,
    expires: Instant,
    offer: ClaimedOffer,
}

struct Flight {
    blob: BlobRef,
    requester: PeerId,
    members: BTreeSet<Ticket>,
    claim: Option<Claim>,
    complete: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Readiness {
    Dormant,
    Ready,
    Owned(Instant),
    Blocked(Instant),
}

struct Demand {
    input: InputDemand,
    flight: u64,
    available: bool,
    readiness: Readiness,
}

struct Queue {
    changes: watch::Sender<()>,
    demands: BTreeMap<ContentId, Demand>,
    ready: BTreeSet<ContentId>,
    owned: BTreeSet<ContentId>,
    blocked: BTreeSet<(Instant, ContentId)>,
}

impl Queue {
    fn new(changes: watch::Sender<()>) -> Self {
        Self {
            changes,
            demands: BTreeMap::new(),
            ready: BTreeSet::new(),
            owned: BTreeSet::new(),
            blocked: BTreeSet::new(),
        }
    }

    fn next(&self) -> Option<ContentId> {
        self.owned.first().or_else(|| self.ready.first()).copied()
    }

    fn deadline(&self) -> Option<Instant> {
        if let Some(id) = self.owned.first() {
            if let Readiness::Owned(expires) = self.demands[id].readiness {
                return Some(expires);
            }
            unreachable!("owned demand index disagrees with state");
        }
        self.blocked.first().map(|(expires, _)| *expires)
    }

    fn unlink(&mut self, id: ContentId, old: Readiness) {
        match old {
            Readiness::Dormant => {}
            Readiness::Ready => {
                self.ready.remove(&id);
            }
            Readiness::Owned(_) => {
                self.owned.remove(&id);
            }
            Readiness::Blocked(expires) => {
                self.blocked.remove(&(expires, id));
            }
        }
    }

    fn set(&mut self, id: ContentId, readiness: Readiness) {
        let demand = self.demands.get_mut(&id).expect("flight member has demand");
        let old = std::mem::replace(&mut demand.readiness, readiness);
        if old == readiness {
            return;
        }
        self.unlink(id, old);
        match readiness {
            Readiness::Dormant => {}
            Readiness::Ready => {
                self.ready.insert(id);
            }
            Readiness::Owned(_) => {
                self.owned.insert(id);
            }
            Readiness::Blocked(expires) => {
                self.blocked.insert((expires, id));
            }
        }
        // Extending a deadline cannot make a sleeping origin miss readiness.
        // In particular, renewing our own claim must not wake our own wait.
        if !matches!((old, readiness),
            (Readiness::Owned(old), Readiness::Owned(new)) |
            (Readiness::Blocked(old), Readiness::Blocked(new)) if old <= new)
        {
            self.changes.send_replace(());
        }
    }

    fn refresh(&mut self, flight: &Flight, ticket: Ticket) {
        let id = flight.blob.id;
        let readiness = if flight.complete || !self.demands[&id].available {
            Readiness::Dormant
        } else if let Some(claim) = &flight.claim {
            if claim.ticket == ticket {
                Readiness::Owned(claim.expires)
            } else {
                Readiness::Blocked(claim.expires)
            }
        } else {
            Readiness::Ready
        };
        self.set(id, readiness);
    }
}

#[derive(Default)]
struct Registry {
    next_flight: u64,
    current: BTreeMap<(PeerId, ContentId), u64>,
    flights: BTreeMap<u64, Flight>,
    actions: BTreeMap<Ticket, Queue>,
    expirations: BTreeSet<(Instant, u64)>,
    #[cfg(test)]
    inspections: usize,
    #[cfg(test)]
    index_updates: usize,
}

impl Registry {
    fn register(
        &mut self,
        ticket: Ticket,
        requester: PeerId,
        input: InputDemand,
        available: bool,
    ) -> Result<()> {
        let id = input.blob.id;
        if let Some(demand) = self.actions[&ticket].demands.get(&id) {
            #[cfg(test)]
            {
                self.inspections += 1;
            }
            if !self.flights[&demand.flight].complete {
                ensure!(
                    demand.input.blob == input.blob,
                    "conflicting requested blob length"
                );
                return Ok(());
            }
            self.remove_demand(ticket, id);
        }
        let key = (requester, id);
        let flight = if let Some(&flight) = self.current.get(&key) {
            ensure!(
                self.flights[&flight].blob == input.blob,
                "conflicting requested blob length"
            );
            flight
        } else {
            let flight = self.next_flight;
            self.next_flight = flight
                .checked_add(1)
                .ok_or_else(|| anyhow!("input flight identities exhausted"))?;
            self.current.insert(key, flight);
            self.flights.insert(
                flight,
                Flight {
                    blob: input.blob,
                    requester,
                    members: BTreeSet::new(),
                    claim: None,
                    complete: false,
                },
            );
            flight
        };
        self.flights
            .get_mut(&flight)
            .expect("registered flight")
            .members
            .insert(ticket);
        self.actions
            .get_mut(&ticket)
            .expect("live demand owner")
            .demands
            .insert(
                id,
                Demand {
                    input,
                    flight,
                    available,
                    readiness: Readiness::Dormant,
                },
            );
        self.refresh_member(flight, ticket);
        Ok(())
    }

    fn refresh_member(&mut self, id: u64, ticket: Ticket) {
        #[cfg(test)]
        {
            self.index_updates += 1;
        }
        self.actions
            .get_mut(&ticket)
            .expect("flight member has owner")
            .refresh(&self.flights[&id], ticket);
    }

    fn refresh(&mut self, id: u64) {
        let flight = &self.flights[&id];
        for &ticket in &flight.members {
            #[cfg(test)]
            {
                self.index_updates += 1;
            }
            self.actions
                .get_mut(&ticket)
                .expect("flight member has owner")
                .refresh(flight, ticket);
        }
    }

    fn claim(&mut self, id: u64, claim: Claim) {
        self.expirations.insert((claim.expires, id));
        let old = self
            .flights
            .get_mut(&id)
            .expect("live flight")
            .claim
            .replace(claim);
        debug_assert!(old.is_none());
        self.refresh(id);
    }

    fn renew(&mut self, id: u64, expires: Instant) {
        let claim = self
            .flights
            .get_mut(&id)
            .expect("live flight")
            .claim
            .as_mut()
            .expect("claimed flight");
        self.expirations.remove(&(claim.expires, id));
        claim.expires = expires;
        self.expirations.insert((expires, id));
        self.refresh(id);
    }

    fn release(&mut self, id: u64) {
        if let Some(claim) = self.flights.get_mut(&id).expect("live flight").claim.take() {
            self.expirations.remove(&(claim.expires, id));
        }
        self.refresh(id);
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(expires, id)) = self.expirations.first() {
            if expires > now {
                break;
            }
            self.release(id);
        }
    }

    fn finish(&mut self, id: u64) {
        let flight = self.flights.get_mut(&id).expect("live flight");
        if !flight.complete {
            flight.complete = true;
            self.current.remove(&(flight.requester, flight.blob.id));
            self.release(id);
        }
    }

    fn detach(&mut self, ticket: Ticket, id: u64) {
        let flight = self.flights.get_mut(&id).expect("live flight");
        flight.members.remove(&ticket);
        if flight.members.is_empty() {
            if !flight.complete {
                self.current.remove(&(flight.requester, flight.blob.id));
            }
            if let Some(claim) = &flight.claim {
                self.expirations.remove(&(claim.expires, id));
            }
            self.flights.remove(&id);
        } else if flight
            .claim
            .as_ref()
            .is_some_and(|claim| claim.ticket == ticket)
        {
            self.release(id);
        }
    }

    fn remove_demand(&mut self, ticket: Ticket, id: ContentId) {
        let queue = self.actions.get_mut(&ticket).expect("live demand owner");
        if let Some(demand) = queue.demands.remove(&id) {
            queue.unlink(id, demand.readiness);
            self.detach(ticket, demand.flight);
        }
    }

    fn remove_action(&mut self, ticket: Ticket) {
        if let Some(queue) = self.actions.remove(&ticket) {
            for demand in queue.demands.into_values() {
                self.detach(ticket, demand.flight);
            }
        }
    }
}
