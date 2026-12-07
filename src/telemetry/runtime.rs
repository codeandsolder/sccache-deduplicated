//! Bounded, process-wide runtime observations. Registration follows physical
//! runtime ownership, not requests or logical service instances.

use std::collections::{BTreeMap, btree_map::Entry};
use std::sync::{Arc, Mutex};
use tokio::{runtime::RuntimeMetrics, sync::Semaphore};

/// Stable metric labels for physical runtime roles and listener admission.
/// A combined node registers its shared reactor only once.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RuntimeRole {
    Submission,
    Node,
    Worker,
    SchedulerControl,
    SchedulerNative,
    HttpIo,
}

impl RuntimeRole {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Submission => "submission",
            Self::Node => "node",
            Self::Worker => "worker",
            Self::SchedulerControl => "scheduler_control",
            Self::SchedulerNative => "scheduler_native",
            Self::HttpIo => "http_io",
        }
    }
}

#[derive(Clone)]
pub(crate) struct AdmissionLane {
    pub class: &'static str,
    pub capacity: usize,
    pub permits: Arc<Semaphore>,
}

struct Registry {
    runtimes: BTreeMap<RuntimeRole, RuntimeMetrics>,
    admission: BTreeMap<RuntimeRole, Vec<AdmissionLane>>,
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    runtimes: BTreeMap::new(),
    admission: BTreeMap::new(),
});

fn registry() -> std::sync::MutexGuard<'static, Registry> {
    REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone, Copy)]
enum Kind {
    Runtime,
    #[cfg(any(feature = "dist-server", target_os = "linux", test))]
    Admission,
}

/// Lifetime of a registered physical runtime or admission pool.
/// Dropping the owner removes it from future observations.
pub struct Registration {
    role: RuntimeRole,
    kind: Kind,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut registry = registry();
        match self.kind {
            Kind::Runtime => {
                registry.runtimes.remove(&self.role);
            }
            #[cfg(any(feature = "dist-server", target_os = "linux", test))]
            Kind::Admission => {
                registry.admission.remove(&self.role);
            }
        }
    }
}

/// Register a physical runtime for periodic observations. The owner retains
/// the returned guard; duplicate roles are rejected rather than double-counted.
#[must_use = "keep the registration alive with the runtime"]
pub fn register_runtime(
    role: RuntimeRole,
    handle: &tokio::runtime::Handle,
) -> Option<Registration> {
    match registry().runtimes.entry(role) {
        Entry::Vacant(entry) => {
            entry.insert(handle.metrics());
        }
        Entry::Occupied(_) => {
            warn!("duplicate runtime metrics role: {}", role.label());
            return None;
        }
    }
    Some(Registration {
        role,
        kind: Kind::Runtime,
    })
}

#[cfg(any(feature = "dist-server", target_os = "linux", test))]
pub(crate) fn register_admission(
    role: RuntimeRole,
    lanes: impl IntoIterator<Item = AdmissionLane>,
) -> Option<Registration> {
    match registry().admission.entry(role) {
        Entry::Vacant(entry) => {
            entry.insert(lanes.into_iter().collect());
        }
        Entry::Occupied(_) => {
            warn!(
                "duplicate listener admission metrics role: {}",
                role.label()
            );
            return None;
        }
    }
    Some(Registration {
        role,
        kind: Kind::Admission,
    })
}

#[derive(Debug)]
pub(super) struct RuntimeSample {
    pub workers: usize,
    pub alive_tasks: usize,
    pub global_queue: usize,
    #[cfg(target_has_atomic = "64")]
    pub busy_duration: std::time::Duration,
}

impl RuntimeSample {
    fn read(metrics: &RuntimeMetrics) -> Self {
        let workers = metrics.num_workers();
        Self {
            workers,
            alive_tasks: metrics.num_alive_tasks(),
            global_queue: metrics.global_queue_depth(),
            #[cfg(target_has_atomic = "64")]
            busy_duration: (0..workers).fold(std::time::Duration::ZERO, |total, worker| {
                total.saturating_add(metrics.worker_total_busy_duration(worker))
            }),
        }
    }
}

pub(super) struct AdmissionSample {
    pub role: RuntimeRole,
    pub class: &'static str,
    pub capacity: usize,
    pub occupied: usize,
}

pub(super) fn samples() -> (Vec<(RuntimeRole, RuntimeSample)>, Vec<AdmissionSample>) {
    let registry = registry();
    let runtimes: Vec<_> = registry
        .runtimes
        .iter()
        .map(|(&role, metrics)| (role, RuntimeSample::read(metrics)))
        .collect();
    let admission = registry
        .admission
        .iter()
        .flat_map(|(&role, lanes)| {
            lanes.iter().map(move |lane| AdmissionSample {
                role,
                class: lane.class,
                capacity: lane.capacity,
                occupied: lane
                    .capacity
                    .saturating_sub(lane.permits.available_permits()),
            })
        })
        .collect();
    drop(registry);
    #[cfg(any(feature = "dist-client", feature = "dist-server"))]
    let runtimes = {
        let mut runtimes = runtimes;
        if let Some(metrics) = crate::http_client::io_runtime_metrics() {
            runtimes.push((RuntimeRole::HttpIo, RuntimeSample::read(&metrics)));
        }
        runtimes
    };
    (runtimes, admission)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };

    #[test]
    fn queued_tasks_and_busy_time_track_actual_runtime_load() -> anyhow::Result<()> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let metrics = runtime.metrics();
        #[cfg(target_has_atomic = "64")]
        let before = RuntimeSample::read(&metrics);
        let (entered, waiting) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let busy = runtime.spawn(async move {
            entered.send(())?;
            gate.recv_timeout(Duration::from_secs(5))?;
            Ok::<_, anyhow::Error>(())
        });
        waiting.recv_timeout(Duration::from_secs(5))?;
        // Spawn from outside the occupied worker, so these tasks enter the
        // actual injection queue and cannot execute until the gate opens.
        let jobs: Vec<_> = (0..16).map(|_| runtime.spawn(async { 1_usize })).collect();
        let loaded = RuntimeSample::read(&metrics);
        assert_eq!(loaded.workers, 1);
        assert!(loaded.alive_tasks >= 17);
        assert!(loaded.global_queue >= 16);
        release.send(())?;
        runtime.block_on(async {
            busy.await??;
            for job in jobs {
                assert_eq!(job.await?, 1);
            }
            Ok::<_, anyhow::Error>(())
        })?;
        // Busy time is batched and becomes visible when the worker parks.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let after = RuntimeSample::read(&metrics);
            #[cfg(target_has_atomic = "64")]
            let busy_observed = after.busy_duration > before.busy_duration;
            #[cfg(not(target_has_atomic = "64"))]
            let busy_observed = true;
            if after.global_queue == 0 && after.alive_tasks == 0 && busy_observed {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "runtime metrics did not drain: {after:?}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    #[test]
    fn admission_observation_follows_real_permit_ownership() -> anyhow::Result<()> {
        let control = Arc::new(Semaphore::new(1));
        let bulk = Arc::new(Semaphore::new(4));
        let registration = register_admission(
            RuntimeRole::SchedulerNative,
            [
                AdmissionLane {
                    class: "control",
                    capacity: 1,
                    permits: control,
                },
                AdmissionLane {
                    class: "bulk",
                    capacity: 4,
                    permits: Arc::clone(&bulk),
                },
            ],
        )
        .ok_or_else(|| anyhow::anyhow!("admission registration unavailable"))?;
        let permits = bulk.try_acquire_many(3)?;
        let occupied = |class| {
            samples()
                .1
                .into_iter()
                .find(|sample| sample.role == RuntimeRole::SchedulerNative && sample.class == class)
                .map(|sample| (sample.capacity, sample.occupied))
        };
        assert_eq!(occupied("bulk"), Some((4, 3)));
        assert_eq!(occupied("control"), Some((1, 0)));
        drop(permits);
        assert_eq!(occupied("bulk"), Some((4, 0)));
        drop(registration);
        assert_eq!(occupied("bulk"), None);
        Ok(())
    }

    #[test]
    #[ignore = "manual runtime-sampler overhead measurement"]
    fn sample_overhead() -> anyhow::Result<()> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(32)
            .enable_all()
            .build()?;
        let metrics = runtime.metrics();
        let start = Instant::now();
        for _ in 0..100_000 {
            std::hint::black_box(RuntimeSample::read(&metrics));
        }
        eprintln!("100000 samples of 32 workers: {:?}", start.elapsed());
        Ok(())
    }
}
