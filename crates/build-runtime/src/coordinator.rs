//! Exclusive in-flight action ownership, independent of any content store.
use crate::{
    ActionKey, ContentId,
    wire::{Ticket, TraceContext},
};
use anyhow::{Result, anyhow};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::sync::watch;

/// Only callers using the same result lookup policy may share its negative
/// observation. Refresh and recomputation flights do not hide reuse hits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReuseSelection {
    Exact,
    Discovery(ContentId),
}

struct Running {
    generation: Ticket,
    trace: Option<TraceContext>,
    finished: watch::Sender<()>,
    confirmed_miss: Option<ReuseSelection>,
}

impl Running {
    fn observe(&self, selection: Option<ReuseSelection>) -> FlightObservation {
        FlightObservation {
            generation: self.generation,
            trace: self.trace,
            finished: self.finished.subscribe(),
            confirmed_miss: selection.is_some() && self.confirmed_miss == selection,
        }
    }
}

/// A particular producer incarnation, not an action-key-wide wait.
#[derive(Clone)]
pub struct FlightObservation {
    pub generation: Ticket,
    pub trace: Option<TraceContext>,
    finished: watch::Receiver<()>,
    pub(crate) confirmed_miss: bool,
}

impl FlightObservation {
    pub(crate) async fn released(mut self) {
        let _ = self.finished.changed().await;
    }
}

/// Exclusive compiler ownership, independent of any content store.
#[derive(Clone, Default)]
pub struct ActionFlights {
    running: Arc<Mutex<BTreeMap<ActionKey, Running>>>,
}

pub enum FlightAdmission {
    InFlight(FlightObservation),
    Reserved(ActionFlight),
}

pub struct ActionFlight {
    running: Arc<Mutex<BTreeMap<ActionKey, Running>>>,
    key: ActionKey,
}

impl ActionFlights {
    /// Observe an existing producer without becoming one.
    pub(crate) fn observe_exact(&self, key: ActionKey) -> Result<Option<FlightObservation>> {
        let running = self
            .running
            .lock()
            .map_err(|_| anyhow!("native action admission lock poisoned"))?;
        Ok(running
            .get(&key)
            .map(|owner| owner.observe(Some(ReuseSelection::Exact))))
    }

    pub(crate) fn reserve(
        &self,
        key: ActionKey,
        trace: Option<TraceContext>,
        selection: Option<ReuseSelection>,
    ) -> Result<FlightAdmission> {
        let mut running = self
            .running
            .lock()
            .map_err(|_| anyhow!("native action admission lock poisoned"))?;
        match running.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let owner = entry.get();
                Ok(FlightAdmission::InFlight(owner.observe(selection)))
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(Running {
                    generation: Ticket(rand::random()),
                    trace,
                    finished: watch::channel(()).0,
                    confirmed_miss: None,
                });
                Ok(FlightAdmission::Reserved(ActionFlight {
                    running: Arc::clone(&self.running),
                    key,
                }))
            }
        }
    }
}

impl ActionFlight {
    pub(crate) const fn key(&self) -> ActionKey {
        self.key
    }

    pub(crate) fn confirm_miss(&self, selection: ReuseSelection) -> Result<()> {
        let mut running = self
            .running
            .lock()
            .map_err(|_| anyhow!("native action admission lock poisoned"))?;
        let owner = running
            .get_mut(&self.key)
            .ok_or_else(|| anyhow!("native compilation permit lost its reservation"))?;
        owner.confirmed_miss = Some(selection);
        drop(running);
        Ok(())
    }
}

impl Drop for ActionFlight {
    fn drop(&mut self) {
        match self.running.lock() {
            Ok(mut running) => {
                let removed = running.remove(&self.key);
                drop(running);
                if removed.is_none() {
                    log::error!("native compilation permit lost its reservation");
                }
            }
            Err(error) => log::error!("could not release native compilation permit: {error:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, thread};

    #[test]
    fn concurrent_requests_receive_exactly_one_reservation() -> Result<()> {
        let flights = ActionFlights::default();
        let key = ActionKey([42; 32]);
        let barrier = Barrier::new(8);
        let results = thread::scope(|scope| -> Result<Vec<FlightAdmission>> {
            let jobs = (0..8)
                .map(|_| {
                    let flights = flights.clone();
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        flights.reserve(key, None, None)
                    })
                })
                .collect::<Vec<_>>();
            jobs.into_iter()
                .map(|job| {
                    job.join()
                        .map_err(|_| anyhow!("admission thread panicked"))?
                })
                .collect()
        })?;
        assert_eq!(
            results
                .iter()
                .filter(|item| matches!(item, FlightAdmission::Reserved(_)))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|item| matches!(item, FlightAdmission::InFlight(_)))
                .count(),
            7
        );
        drop(results);
        assert!(matches!(
            flights.reserve(key, None, None)?,
            FlightAdmission::Reserved(_)
        ));
        Ok(())
    }
}
