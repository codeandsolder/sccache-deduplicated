//! A submission daemon observes the authenticated scheduler process, not its
//! stable public-key identity. Old results remain durable, but live leases
//! from another incarnation must never be treated as valid.

use std::{
    io::Write as _,
    os::unix::fs::PermissionsExt as _,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, ensure};

use super::{super::SchedulerIncarnation, NativeCacheClient};

#[derive(Clone, Copy, Default)]
struct Observation {
    sequence: u64,
    generation: u64,
    epoch: Option<u64>,
    available: bool,
    connected: bool,
}

pub struct Recovery {
    path: PathBuf,
    local: u64,
    next: AtomicU64,
    observation: Mutex<Observation>,
}

impl Recovery {
    pub(crate) fn new(path: PathBuf) -> Result<Self> {
        ensure!(
            path.is_absolute(),
            "scheduler recovery state must be absolute"
        );
        let recovery = Self {
            path,
            local: rand::random(),
            next: AtomicU64::new(1),
            observation: Mutex::default(),
        };
        recovery.publish(&Observation::default())?;
        Ok(recovery)
    }

    fn publish(&self, observation: &Observation) -> Result<()> {
        let phase = if observation.available {
            "ready"
        } else {
            "unavailable"
        };
        let epoch = observation
            .epoch
            .map_or_else(|| "unknown".to_owned(), |id| format!("{id:016x}"));
        // A runtime sees the directory, never a bind mount of the old inode.
        sccache_atomic_file::replace(
            &self.path,
            sccache_atomic_file::Durability::Atomic,
            |file| {
                file.as_file()
                    .set_permissions(std::fs::Permissions::from_mode(0o644))?;
                writeln!(
                    file,
                    "{phase} {:016x}-{epoch}-{:016x}",
                    self.local, observation.generation
                )?;
                Ok(())
            },
        )
    }

    pub(super) fn generation(&self) -> u64 {
        self.observation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation
    }

    /// A live build lost a job or an indispensable lease. Re-enter the
    /// existing managed attempt supervisor without changing scheduler identity.
    /// Late failures from the interrupted attempt must not interrupt its successor.
    pub(super) fn lost(&self, generation: u64) -> Result<()> {
        let mut current = self
            .observation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if current.generation == generation {
            let updated = Observation {
                generation: current.generation.wrapping_add(1),
                ..*current
            };
            self.publish(&updated)?;
            *current = updated;
            drop(current);
            info!("Native build ownership lost; replay required");
        }
        Ok(())
    }

    fn start(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    fn known(&self) -> Option<SchedulerIncarnation> {
        let current = self
            .observation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        current
            .epoch
            .filter(|_| current.connected)
            .map(|epoch| SchedulerIncarnation {
                epoch,
                compute_registered: current.available,
            })
    }

    fn record(&self, sequence: u64, epoch: Option<SchedulerIncarnation>) -> Result<()> {
        let mut current = self
            .observation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sequence < current.sequence {
            // A response from a watch opened before a newer direct probe
            // cannot move the generation backward.
            return Ok(());
        }
        let next_epoch = epoch.map(|reply| reply.epoch).or(current.epoch);
        let updated = Observation {
            sequence,
            generation: current
                .generation
                .wrapping_add(u64::from(next_epoch != current.epoch)),
            epoch: next_epoch,
            available: epoch.is_some_and(|reply| reply.compute_registered),
            connected: epoch.is_some(),
        };
        if updated.epoch != current.epoch || updated.available != current.available {
            self.publish(&updated)?;
            if let (Some(old), Some(new)) = (current.epoch, updated.epoch)
                && old != new
            {
                info!(
                    "Scheduler incarnation changed from {old:016x} to {new:016x}; replay required"
                );
            }
        }
        *current = updated;
        drop(current);
        Ok(())
    }

    async fn observe(
        &self,
        client: &NativeCacheClient,
        known: Option<SchedulerIncarnation>,
    ) -> Result<()> {
        let sequence = self.start();
        let result = client.scheduler_incarnation(known).await;
        self.record(sequence, result.as_ref().ok().copied())?;
        result.map(|_| ())
    }

    /// The failing request must publish definitive epoch loss before its
    /// caller sees a stale-ticket rejection, even if the watch has not woken.
    pub(super) async fn confirm(&self, client: &NativeCacheClient) {
        if let Err(error) = self.observe(client, None).await {
            debug!("Scheduler incarnation confirmation unavailable: {error:#}");
        }
    }

    pub(crate) async fn watch(&self, client: &NativeCacheClient) {
        let mut delay = Duration::from_millis(100);
        loop {
            let known = self.known();
            match self.observe(client, known).await {
                Ok(()) => delay = Duration::from_millis(100),
                Err(error) => {
                    debug!("Scheduler incarnation watch disconnected: {error:#}");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(2));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_ownership_replays_once_without_changing_scheduler_incarnation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("scheduler-state");
        let state = Recovery::new(path.clone())?;
        let registered = Some(SchedulerIncarnation {
            epoch: 41,
            compute_registered: true,
        });
        state.record(state.start(), registered)?;
        let old = state.generation();
        let before = std::fs::read_to_string(&path)?;
        state.lost(old)?;
        let after = std::fs::read_to_string(&path)?;
        assert!(after.starts_with("ready "));
        assert_ne!(before, after);
        assert_eq!(state.known().map(|value| value.epoch), Some(41));
        state.lost(old)?;
        state.record(state.start(), registered)?;
        assert_eq!(std::fs::read_to_string(&path)?, after);
        let current = state.generation();
        state.record(
            state.start(),
            Some(SchedulerIncarnation {
                epoch: 42,
                compute_registered: true,
            }),
        )?;
        let replacement = std::fs::read_to_string(&path)?;
        state.lost(current)?;
        assert_eq!(std::fs::read_to_string(&path)?, replacement);
        Ok(())
    }

    #[test]
    fn late_observation_cannot_restore_an_old_incarnation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("scheduler-state");
        let state = Recovery::new(path.clone())?;
        let initial = std::fs::read_to_string(&path)?;
        assert!(initial.starts_with("unavailable "));
        let registered = |epoch| {
            Some(SchedulerIncarnation {
                epoch,
                compute_registered: true,
            })
        };
        let old = state.start();
        state.record(old, registered(41))?;
        let first = std::fs::read_to_string(&path)?;
        assert!(first.starts_with("ready "));
        let pending = state.start();
        let newer = state.start();
        state.record(
            newer,
            Some(SchedulerIncarnation {
                epoch: 42,
                compute_registered: false,
            }),
        )?;
        let recovering = std::fs::read_to_string(&path)?;
        assert!(recovering.starts_with("unavailable "));
        assert_ne!(
            recovering.split_whitespace().last(),
            first.split_whitespace().last()
        );
        state.record(state.start(), registered(42))?;
        let second = std::fs::read_to_string(&path)?;
        assert_ne!(first, second);
        state.record(pending, registered(41))?;
        assert_eq!(std::fs::read_to_string(&path)?, second);
        state.record(state.start(), None)?;
        assert_eq!(
            std::fs::read_to_string(&path)?,
            second.replacen("ready", "unavailable", 1)
        );
        state.record(state.start(), registered(42))?;
        assert_eq!(std::fs::read_to_string(&path)?, second);
        Ok(())
    }
}
