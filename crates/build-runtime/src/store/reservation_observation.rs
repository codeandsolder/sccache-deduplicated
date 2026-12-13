//! Test-only instrumentation of actual store reservation work.
use super::NativeStore;
use anyhow::{Context, Result, ensure};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
        mpsc::{self, Receiver, Sender},
    },
    time::Duration,
};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Work {
    pub calls: usize,
    pub probes: usize,
    pub pins: usize,
    pub tree_pins: usize,
}

type Pause = (Sender<()>, Receiver<()>);

#[derive(Default)]
pub(super) struct Observation {
    calls: AtomicUsize,
    probes: AtomicUsize,
    pins: AtomicUsize,
    tree_pins: AtomicUsize,
    pause: Mutex<Option<Pause>>,
}

impl Observation {
    pub(super) fn call(&self) {
        self.calls.fetch_add(1, Relaxed);
    }

    pub(super) fn probe(&self) {
        self.probes.fetch_add(1, Relaxed);
    }

    pub(super) fn pins(&self, count: usize) {
        self.pins.fetch_add(count, Relaxed);
    }

    pub(super) fn tree_pin(&self) {
        self.tree_pins.fetch_add(1, Relaxed);
    }

    pub(super) fn pause(&self) -> Result<()> {
        let pause = self
            .pause
            .lock()
            .expect("reservation pause poisoned")
            .take();
        if let Some((entered, resume)) = pause {
            entered.send(())?;
            resume.recv_timeout(Duration::from_secs(30))?;
        }
        Ok(())
    }
}

impl NativeStore {
    pub(crate) fn take_reservation_work(&self) -> Work {
        let observation = &self.inner.reservation_observation;
        Work {
            calls: observation.calls.swap(0, Relaxed),
            probes: observation.probes.swap(0, Relaxed),
            pins: observation.pins.swap(0, Relaxed),
            tree_pins: observation.tree_pins.swap(0, Relaxed),
        }
    }

    // Pause after the real indexed reservations have been acquired but
    // before physical presence checks, with no CAS or owner lock held.
    pub(crate) fn pause_next_reservation(&self) -> Result<(Receiver<()>, Sender<()>)> {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let mut pause = self
            .inner
            .reservation_observation
            .pause
            .lock()
            .ok()
            .context("reservation pause poisoned")?;
        ensure!(pause.is_none(), "reservation pause already armed");
        *pause = Some((entered_tx, resume_rx));
        drop(pause);
        Ok((entered_rx, resume_tx))
    }
}
