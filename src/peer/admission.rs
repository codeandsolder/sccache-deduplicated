//! Capacity-driven admission. Pending requests own no forecast worker and
//! only a compatible free reservation can release a forecast ticket.
use super::{NativeAssignment, Scheduler, ServerId, ServerRegistry};
use sccache::build_runtime::{AddressSpaceLayout, ContentId};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, PoisonError},
    time::Instant,
};
use tokio::sync::oneshot;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Key {
    platform: ContentId,
    fixed: bool,
}

impl From<&NativeAssignment> for Key {
    fn from(assignment: &NativeAssignment) -> Self {
        Self {
            platform: assignment.spec.platform,
            fixed: assignment.spec.command.address_space == AddressSpaceLayout::NonRandomized,
        }
    }
}

#[derive(Default)]
struct Capacity {
    registered: usize,
    fixed_registered: usize,
    total: usize,
    fixed: usize,
}

impl Capacity {
    const fn compatible(&self, key: Key) -> bool {
        if key.fixed {
            self.fixed_registered != 0
        } else {
            self.registered != 0
        }
    }
}

// Keep aggregate admission capacity independent of placement generations.
// A worker's freshness deadline removes its capacity without a new heartbeat.
struct WorkerCapacity {
    platform: ContentId,
    fixed: bool,
    available: usize,
    expires: Option<Instant>,
}

#[derive(Default)]
struct CapacityIndex {
    workers: HashMap<ServerId, WorkerCapacity>,
    platforms: HashMap<ContentId, Capacity>,
    expiry: BTreeSet<(Instant, ServerId)>,
}

impl CapacityIndex {
    fn remove(&mut self, id: ServerId) {
        let Some(previous) = self.workers.remove(&id) else {
            return;
        };
        if let Some(expires) = previous.expires {
            self.expiry.remove(&(expires, id));
        }
        if let Some(group) = self.platforms.get_mut(&previous.platform) {
            group.registered -= 1;
            group.total -= previous.available;
            if previous.fixed {
                group.fixed_registered -= 1;
                group.fixed -= previous.available;
            }
            if group.registered == 0 {
                self.platforms.remove(&previous.platform);
            }
        }
    }

    fn refresh(&mut self, servers: &mut ServerRegistry) {
        let now = Instant::now();
        let mut dirty = servers.take_dirty();
        while let Some(&(expires, id)) = self.expiry.first() {
            if expires > now {
                break;
            }
            self.expiry.pop_first();
            dirty.insert(id);
        }
        for id in dirty {
            self.remove(id);
            let Some(worker) = servers.get(&id) else {
                continue;
            };
            let Some(platform) = worker.capabilities.native_platform else {
                continue;
            };
            let fixed = worker.capabilities.nonrandomized_address_space;
            let expires = worker
                .last_seen
                .checked_add(sccache_timing::timeouts().cluster_assignment_freshness())
                .filter(|&deadline| deadline > now);
            let available = if expires.is_some() {
                worker.native_headroom()
            } else {
                0
            };
            let group = self.platforms.entry(platform).or_default();
            group.registered += 1;
            group.total += available;
            if fixed {
                group.fixed_registered += 1;
                group.fixed += available;
            }
            if let Some(expires) = expires {
                self.expiry.insert((expires, id));
            }
            self.workers.insert(
                id,
                WorkerCapacity {
                    platform,
                    fixed,
                    available,
                    expires,
                },
            );
        }
    }
}

pub(super) enum Outcome {
    Ready,
    Unavailable(usize),
    Draining,
}

pub(super) struct Queue {
    capacity: CapacityIndex,
    waiting: BTreeMap<Key, BTreeMap<u64, oneshot::Sender<Outcome>>>,
    granted: HashMap<u64, Key>,
    counts: HashMap<Key, usize>,
    next: u64,
    width: usize,
}

impl Queue {
    pub(super) fn new(width: usize) -> Self {
        Self {
            capacity: CapacityIndex::default(),
            waiting: BTreeMap::new(),
            granted: HashMap::new(),
            counts: HashMap::new(),
            next: 0,
            width,
        }
    }

    fn register(&mut self, key: Key) -> anyhow::Result<(u64, oneshot::Receiver<Outcome>)> {
        let id = self.next;
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("admission ticket exhausted"))?;
        let (sender, receiver) = oneshot::channel();
        self.waiting.entry(key).or_default().insert(id, sender);
        Ok((id, receiver))
    }

    fn release(&mut self, id: u64, key: Key) {
        if self.granted.remove(&id).is_some() {
            if let Some(count) = self.counts.get_mut(&key) {
                *count -= 1;
                if *count == 0 {
                    self.counts.remove(&key);
                }
            }
        } else if let Some(waiters) = self.waiting.get_mut(&key) {
            waiters.remove(&id);
            if waiters.is_empty() {
                self.waiting.remove(&key);
            }
        }
    }

    fn available(&self, key: Key, capacity: &Capacity) -> bool {
        let normal = self
            .counts
            .get(&Key {
                fixed: false,
                ..key
            })
            .copied()
            .unwrap_or(0);
        let fixed = self
            .counts
            .get(&Key { fixed: true, ..key })
            .copied()
            .unwrap_or(0);
        if normal.saturating_add(fixed) >= capacity.total {
            return false;
        }
        !key.fixed
            || fixed.saturating_add(normal.saturating_sub(capacity.total - capacity.fixed))
                < capacity.fixed
    }

    pub(super) fn pump(&mut self, servers: &mut ServerRegistry, draining: bool) {
        if self.waiting.is_empty() {
            return;
        }
        self.capacity.refresh(servers);
        let capacity = &self.capacity.platforms;
        self.waiting.retain(|key, waiters| {
            if draining
                || !capacity
                    .get(&key.platform)
                    .is_some_and(|group| group.compatible(*key))
            {
                for (_, sender) in std::mem::take(waiters) {
                    let outcome = if draining {
                        Outcome::Draining
                    } else {
                        Outcome::Unavailable(servers.len())
                    };
                    let _ = sender.send(outcome);
                }
                false
            } else {
                true
            }
        });

        while self.granted.len() < self.width {
            let next = self
                .waiting
                .iter()
                .filter(|(key, _)| {
                    capacity
                        .get(&key.platform)
                        .is_some_and(|group| self.available(**key, group))
                })
                .filter_map(|(&key, waiters)| waiters.first_key_value().map(|(&id, _)| (id, key)))
                .min();
            let Some((id, key)) = next else { break };
            let Some(waiters) = self.waiting.get_mut(&key) else {
                continue;
            };
            let Some(sender) = waiters.remove(&id) else {
                continue;
            };
            if waiters.is_empty() {
                self.waiting.remove(&key);
            }
            if sender.send(Outcome::Ready).is_ok() {
                self.granted.insert(id, key);
                *self.counts.entry(key).or_default() += 1;
            }
        }
    }

    pub(super) const fn waiting(&self) -> bool {
        !self.waiting.is_empty()
    }
}

pub(super) struct Grant {
    scheduler: Arc<Scheduler>,
    id: u64,
    key: Key,
}

impl Drop for Grant {
    fn drop(&mut self) {
        let mut admission = self
            .scheduler
            .admission
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        admission.release(self.id, self.key);
        self.scheduler.pump_admission(&mut admission);
        drop(admission);
    }
}

impl Scheduler {
    pub(super) fn pump_admission(&self, admission: &mut Queue) {
        if admission.waiting() {
            let mut servers = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
            admission.pump(&mut servers, self.is_draining());
            drop(servers);
        }
    }

    pub(super) fn capacity_changed(&self) {
        let mut admission = self
            .admission
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.pump_admission(&mut admission);
        drop(admission);
    }

    pub(super) async fn admit(
        self: &Arc<Self>,
        assignment: &NativeAssignment,
    ) -> anyhow::Result<(Grant, Outcome)> {
        let key = Key::from(assignment);
        let (id, mut receiver) = {
            let mut admission = self
                .admission
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let request = admission.register(key)?;
            self.pump_admission(&mut admission);
            drop(admission);
            request
        };
        let grant = Grant {
            scheduler: Arc::clone(self),
            id,
            key,
        };
        let outcome = if assignment.recompute.is_some() {
            receiver.try_recv().unwrap_or(Outcome::Unavailable(0))
        } else {
            receiver.await?
        };
        Ok((grant, outcome))
    }
}
