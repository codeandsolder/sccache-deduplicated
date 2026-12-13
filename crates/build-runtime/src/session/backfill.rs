//! Shared input flights and the per-origin actionable demand index.
//!
//! A single short metadata transaction updates claim ownership, expiry and
//! every affected origin's index. No worker operation runs under this lock.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};
use tokio::sync::watch;

use super::{ClaimedOffer, InputSelection, NativeLeaseRejected};
use crate::{
    BlobRef, ContentId, PeerId, TreeId,
    wire::{InputDemand, Ticket},
};

#[derive(Default)]
struct RegistryOwner {
    state: Mutex<Registry>,
    #[cfg(test)]
    locks: std::sync::atomic::AtomicUsize,
}

impl RegistryOwner {
    fn lock(&self) -> Result<MutexGuard<'_, Registry>> {
        #[cfg(test)]
        self.locks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.state
            .lock()
            .map_err(|_| anyhow!("native backfill registry poisoned"))
    }
}

#[derive(Default)]
pub(super) struct Backfills {
    state: Arc<RegistryOwner>,
    #[cfg(test)]
    subscriptions: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    wait_cycles: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    selection_nanos: std::sync::atomic::AtomicU64,
}

impl Backfills {
    pub(super) fn action(
        &self,
        ticket: Ticket,
        changes: watch::Sender<()>,
    ) -> Result<ActionDemands> {
        let mut registry = self.state.lock()?;
        ensure!(
            !registry.actions.contains_key(&ticket),
            "duplicate input demand owner"
        );
        registry.actions.insert(ticket, Queue::new(changes));
        drop(registry);
        let owner = Arc::clone(&self.state) as Arc<dyn DemandOwner>;
        Ok(ActionDemands {
            owner: Arc::downgrade(&owner),
            ticket,
        })
    }

    pub(super) fn register(
        &self,
        ticket: Ticket,
        requester: PeerId,
        tree: TreeId,
        missing: Vec<BlobRef>,
        unavailable: &BTreeSet<(TreeId, ContentId)>,
    ) -> Result<()> {
        let mut registry = self.state.lock()?;
        for blob in missing {
            registry.register(
                ticket,
                requester,
                InputDemand { tree, blob },
                !unavailable.contains(&(tree, blob.id)),
            )?;
        }
        drop(registry);
        Ok(())
    }

    pub(super) fn select(&self, ticket: Ticket, lifetime: Duration) -> Result<InputSelection> {
        let mut registry = self.state.lock()?;
        let now = Instant::now();
        registry.expire(now)?;
        let Some(id) = registry.queue(ticket)?.next() else {
            return Ok(InputSelection::Waiting);
        };
        #[cfg(test)]
        {
            registry.inspections += 1;
        }
        let demand = registry
            .queue(ticket)?
            .demands
            .get(&id)
            .context("indexed input demand missing")?;
        let (input, flight) = (demand.input, demand.flight);
        let existing = registry
            .flight(flight)?
            .claim
            .as_ref()
            .map(|claim| (claim.ticket, Arc::clone(&claim.offer)));
        let offer = if let Some((owner, offer)) = existing {
            ensure!(owner == ticket, "backfill index disagrees with claim owner");
            registry.renew(flight, now + lifetime)?;
            offer
        } else {
            let offer = Arc::new(tokio::sync::Mutex::new(None));
            registry.claim(
                flight,
                Claim {
                    ticket,
                    expires: now + lifetime,
                    offer: Arc::clone(&offer),
                },
            )?;
            offer
        };
        let requester = registry.flight(flight)?.requester;
        drop(registry);
        Ok(InputSelection::Claimed {
            demand: input,
            flight: Backfill {
                id: flight,
                requester,
            },
            offer,
        })
    }

    pub(super) fn deadline(&self, ticket: Ticket) -> Result<Option<Instant>> {
        Ok(self.state.lock()?.queue(ticket)?.deadline())
    }

    pub(super) fn claim(
        &self,
        ticket: Ticket,
        input: InputDemand,
        lifetime: Duration,
    ) -> Result<Option<ClaimedOffer>> {
        let mut registry = self.state.lock()?;
        let now = Instant::now();
        registry.expire(now)?;
        let Some(demand) = registry.queue(ticket)?.demands.get(&input.blob.id) else {
            return Ok(None);
        };
        ensure!(demand.input == input, "input commit differs from demand");
        let flight = demand.flight;
        let offer = {
            let state = registry.flight(flight)?;
            if state.complete {
                return Ok(None);
            }
            state
                .claim
                .as_ref()
                .filter(|claim| claim.ticket == ticket)
                .map(|claim| Arc::clone(&claim.offer))
                .ok_or(NativeLeaseRejected::Expired)?
        };
        registry.renew(flight, now + lifetime)?;
        drop(registry);
        Ok(Some(offer))
    }

    pub(super) fn received(&self, ticket: Ticket, id: ContentId) -> Result<()> {
        let mut registry = self.state.lock()?;
        if let Some(demand) = registry.queue(ticket)?.demands.get(&id) {
            let flight = demand.flight;
            registry.finish(flight)?;
            registry.remove_demand(ticket, id)?;
        }
        drop(registry);
        Ok(())
    }

    pub(super) fn decline(
        &self,
        ticket: Ticket,
        input: InputDemand,
        alternate: Option<TreeId>,
    ) -> Result<bool> {
        let mut registry = self.state.lock()?;
        let Some(demand) = registry.queue_mut(ticket)?.demands.get_mut(&input.blob.id) else {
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
        if registry
            .flight(flight)?
            .claim
            .as_ref()
            .is_some_and(|claim| claim.ticket == ticket)
        {
            registry.release(flight)?;
        } else {
            registry.refresh_member(flight, ticket)?;
        }
        drop(registry);
        Ok(true)
    }

    pub(super) fn current(
        &self,
        flight: &Backfill,
        ticket: Ticket,
        offer: &ClaimedOffer,
    ) -> Result<bool> {
        let registry = self.state.lock()?;
        Ok(registry.flights.get(&flight.id).is_some_and(|flight| {
            !flight.complete
                && flight.claim.as_ref().is_some_and(|claim| {
                    claim.ticket == ticket
                        && claim.expires > Instant::now()
                        && Arc::ptr_eq(&claim.offer, offer)
                })
        }))
    }

    pub(super) fn reap(&self, now: Instant) -> Result<()> {
        self.state.lock()?.expire(now)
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
        let registry = self.state.lock()?;
        let (inspections, index_updates, active_flights) = (
            registry.inspections,
            registry.index_updates,
            registry.flights.len(),
        );
        drop(registry);
        Ok(BackfillCounts {
            inspections,
            index_updates,
            active_flights,
            locks: self.state.locks.load(Ordering::Relaxed),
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

// The pending action owns registration lifetime, not the scheduler's
// registry. Dropping it releases all its claims, including on unwind.
trait DemandOwner: Send + Sync {
    fn retire(&self, ticket: Ticket) -> Result<()>;
}

impl DemandOwner for RegistryOwner {
    fn retire(&self, ticket: Ticket) -> Result<()> {
        self.lock()?.remove_action(ticket)
    }
}

pub(super) struct ActionDemands {
    owner: Weak<dyn DemandOwner>,
    ticket: Ticket,
}

impl Drop for ActionDemands {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade()
            && let Err(error) = owner.retire(self.ticket)
        {
            log::error!("retire native input demands: {error:#}");
        }
    }
}

/// Identifies a specific flight generation even after a new request for the
/// same content creates another flight.
pub(super) struct Backfill {
    id: u64,
    pub(super) requester: PeerId,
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
    owned: Option<(ContentId, Instant)>,
    blocked: BTreeSet<(Instant, ContentId)>,
}

impl Queue {
    const fn new(changes: watch::Sender<()>) -> Self {
        Self {
            changes,
            demands: BTreeMap::new(),
            ready: BTreeSet::new(),
            owned: None,
            blocked: BTreeSet::new(),
        }
    }

    fn next(&self) -> Option<ContentId> {
        self.owned
            .map(|(id, _)| id)
            .or_else(|| self.ready.first().copied())
    }

    fn deadline(&self) -> Option<Instant> {
        self.owned
            .map(|(_, expires)| expires)
            .or_else(|| self.blocked.first().map(|(expires, _)| *expires))
    }

    fn unlink(&mut self, id: ContentId, old: Readiness) {
        match old {
            Readiness::Dormant => {}
            Readiness::Ready => {
                self.ready.remove(&id);
            }
            Readiness::Owned(_) => {
                self.owned = None;
            }
            Readiness::Blocked(expires) => {
                self.blocked.remove(&(expires, id));
            }
        }
    }

    fn set(&mut self, id: ContentId, readiness: Readiness) -> Result<()> {
        let demand = self
            .demands
            .get_mut(&id)
            .context("flight member has no demand")?;
        let old = demand.readiness;
        if old == readiness {
            return Ok(());
        }
        if matches!(readiness, Readiness::Owned(_)) {
            ensure!(
                self.owned.is_none_or(|(owned, _)| owned == id),
                "origin already owns an input claim"
            );
        }
        demand.readiness = readiness;
        self.unlink(id, old);
        match readiness {
            Readiness::Dormant => {}
            Readiness::Ready => {
                self.ready.insert(id);
            }
            Readiness::Owned(expires) => {
                self.owned = Some((id, expires));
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
        Ok(())
    }

    fn refresh(&mut self, flight: &Flight, ticket: Ticket) -> Result<()> {
        let id = flight.blob.id;
        let demand = self
            .demands
            .get(&id)
            .context("flight member has no demand")?;
        let readiness = if flight.complete || !demand.available {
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
        self.set(id, readiness)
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
    fn queue(&self, ticket: Ticket) -> Result<&Queue> {
        self.actions
            .get(&ticket)
            .context("missing input demand owner")
    }

    fn queue_mut(&mut self, ticket: Ticket) -> Result<&mut Queue> {
        self.actions
            .get_mut(&ticket)
            .context("missing input demand owner")
    }

    fn flight(&self, id: u64) -> Result<&Flight> {
        self.flights.get(&id).context("missing input flight")
    }

    fn flight_mut(&mut self, id: u64) -> Result<&mut Flight> {
        self.flights.get_mut(&id).context("missing input flight")
    }

    fn register(
        &mut self,
        ticket: Ticket,
        requester: PeerId,
        input: InputDemand,
        available: bool,
    ) -> Result<()> {
        let id = input.blob.id;
        if let Some((flight, blob)) = self
            .queue(ticket)?
            .demands
            .get(&id)
            .map(|demand| (demand.flight, demand.input.blob))
        {
            #[cfg(test)]
            {
                self.inspections += 1;
            }
            if !self.flight(flight)?.complete {
                ensure!(blob == input.blob, "conflicting requested blob length");
                return Ok(());
            }
            self.remove_demand(ticket, id)?;
        }
        let key = (requester, id);
        let flight = if let Some(&flight) = self.current.get(&key) {
            ensure!(
                self.flight(flight)?.blob == input.blob,
                "conflicting requested blob length"
            );
            flight
        } else {
            let flight = self.next_flight;
            self.next_flight = flight
                .checked_add(1)
                .context("input flight identities exhausted")?;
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
        self.flight_mut(flight)?.members.insert(ticket);
        self.queue_mut(ticket)?.demands.insert(
            id,
            Demand {
                input,
                flight,
                available,
                readiness: Readiness::Dormant,
            },
        );
        self.refresh_member(flight, ticket)
    }

    fn refresh_member(&mut self, id: u64, ticket: Ticket) -> Result<()> {
        #[cfg(test)]
        {
            self.index_updates += 1;
        }
        let flight = self.flights.get(&id).context("missing input flight")?;
        self.actions
            .get_mut(&ticket)
            .context("flight member has no owner")?
            .refresh(flight, ticket)
    }

    fn refresh(&mut self, id: u64) -> Result<()> {
        let flight = self.flights.get(&id).context("missing input flight")?;
        flight.members.iter().copied().try_for_each(|ticket| {
            #[cfg(test)]
            {
                self.index_updates += 1;
            }
            self.actions
                .get_mut(&ticket)
                .context("flight member has no owner")?
                .refresh(flight, ticket)
        })
    }

    fn claim(&mut self, id: u64, claim: Claim) -> Result<()> {
        let expires = claim.expires;
        self.flight_mut(id)?.set_claim(claim)?;
        self.expirations.insert((expires, id));
        self.refresh(id)
    }

    fn renew(&mut self, id: u64, expires: Instant) -> Result<()> {
        let previous = std::mem::replace(
            &mut self
                .flight_mut(id)?
                .claim
                .as_mut()
                .context("missing input claim")?
                .expires,
            expires,
        );
        self.expirations.remove(&(previous, id));
        self.expirations.insert((expires, id));
        self.refresh(id)
    }

    fn release(&mut self, id: u64) -> Result<()> {
        if let Some(claim) = self.flight_mut(id)?.claim.take() {
            self.expirations.remove(&(claim.expires, id));
        }
        self.refresh(id)
    }

    fn expire(&mut self, now: Instant) -> Result<()> {
        while let Some(&(expires, id)) = self.expirations.first() {
            if expires > now {
                break;
            }
            self.release(id)?;
        }
        Ok(())
    }

    fn finish(&mut self, id: u64) -> Result<()> {
        let key = {
            let flight = self.flight_mut(id)?;
            if flight.complete {
                return Ok(());
            }
            flight.complete = true;
            (flight.requester, flight.blob.id)
        };
        self.current.remove(&key);
        self.release(id)
    }

    fn detach(&mut self, ticket: Ticket, id: u64) -> Result<()> {
        let (empty, key, expiry, owned) = {
            let flight = self.flight_mut(id)?;
            flight.members.remove(&ticket);
            (
                flight.members.is_empty(),
                (!flight.complete).then_some((flight.requester, flight.blob.id)),
                flight.claim.as_ref().map(|claim| claim.expires),
                flight
                    .claim
                    .as_ref()
                    .is_some_and(|claim| claim.ticket == ticket),
            )
        };
        if empty {
            if let Some(key) = key {
                self.current.remove(&key);
            }
            if let Some(expires) = expiry {
                self.expirations.remove(&(expires, id));
            }
            self.flights.remove(&id);
        } else if owned {
            self.release(id)?;
        }
        Ok(())
    }

    fn remove_demand(&mut self, ticket: Ticket, id: ContentId) -> Result<()> {
        let demand = {
            let queue = self.queue_mut(ticket)?;
            let demand = queue.demands.remove(&id);
            if let Some(demand) = &demand {
                queue.unlink(id, demand.readiness);
            }
            demand
        };
        if let Some(demand) = demand {
            self.detach(ticket, demand.flight)?;
        }
        Ok(())
    }

    fn remove_action(&mut self, ticket: Ticket) -> Result<()> {
        if let Some(queue) = self.actions.remove(&ticket) {
            for demand in queue.demands.into_values() {
                self.detach(ticket, demand.flight)?;
            }
        }
        Ok(())
    }
}

impl Flight {
    fn set_claim(&mut self, claim: Claim) -> Result<()> {
        ensure!(
            self.claim.is_none() && !self.complete,
            "input flight is not ready"
        );
        self.claim = Some(claim);
        Ok(())
    }
}
