//! Exclusive in-flight action ownership, independent of any content store.
use crate::{ActionKey, wire::TraceContext};
use anyhow::{Result, anyhow};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

/// Exclusive compiler ownership, independent of any content store.
#[derive(Clone, Default)]
pub(super) struct ActionFlights {
    running: Arc<Mutex<BTreeMap<ActionKey, Option<TraceContext>>>>,
}

pub(super) enum FlightAdmission {
    InFlight(Option<TraceContext>),
    Reserved(ActionFlight),
}

pub(super) struct ActionFlight {
    running: Arc<Mutex<BTreeMap<ActionKey, Option<TraceContext>>>>,
    key: ActionKey,
}

impl ActionFlights {
    pub(crate) fn reserve(
        &self,
        key: ActionKey,
        trace: Option<TraceContext>,
    ) -> Result<FlightAdmission> {
        let mut running = self
            .running
            .lock()
            .map_err(|_| anyhow!("native action admission lock poisoned"))?;
        match running.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                Ok(FlightAdmission::InFlight(*entry.get()))
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(trace);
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
}

impl Drop for ActionFlight {
    fn drop(&mut self) {
        match self.running.lock() {
            Ok(mut running) => {
                if running.remove(&self.key).is_none() {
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
                        flights.reserve(key, None)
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
            flights.reserve(key, None)?,
            FlightAdmission::Reserved(_)
        ));
        Ok(())
    }
}
