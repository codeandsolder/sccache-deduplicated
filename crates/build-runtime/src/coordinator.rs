//! Exclusive in-flight action ownership, independent of any content store.
use crate::{
    ActionKey,
    wire::{Ticket, TraceContext},
};
use anyhow::{Result, anyhow};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::sync::watch;

struct Running {
    generation: Ticket,
    trace: Option<TraceContext>,
    finished: watch::Sender<()>,
    confirmed_miss: bool,
}

impl Running {
    fn observe(&self, reuse: bool) -> FlightObservation {
        FlightObservation {
            generation: self.generation,
            trace: self.trace,
            finished: self.finished.subscribe(),
            confirmed_miss: reuse && self.confirmed_miss,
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
    pub(crate) fn reserve(
        &self,
        key: ActionKey,
        trace: Option<TraceContext>,
        reuse: bool,
    ) -> Result<FlightAdmission> {
        let mut running = self
            .running
            .lock()
            .map_err(|_| anyhow!("native action admission lock poisoned"))?;
        match running.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let owner = entry.get();
                Ok(FlightAdmission::InFlight(owner.observe(reuse)))
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(Running {
                    generation: Ticket(rand::random()),
                    trace,
                    finished: watch::channel(()).0,
                    confirmed_miss: false,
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

    pub(crate) fn confirm_miss(&self) -> Result<()> {
        let mut running = self
            .running
            .lock()
            .map_err(|_| anyhow!("native action admission lock poisoned"))?;
        let owner = running
            .get_mut(&self.key)
            .ok_or_else(|| anyhow!("native compilation permit lost its reservation"))?;
        owner.confirmed_miss = true;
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
                        flights.reserve(key, None, false)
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
            flights.reserve(key, None, false)?,
            FlightAdmission::Reserved(_)
        ));
        Ok(())
    }
}
