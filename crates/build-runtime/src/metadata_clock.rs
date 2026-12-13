//! The clock domain of timestamp-only filesystem observations.
//!
//! Immutable content identities never depend on this clock. A Linux
//! timerfd notices discontinuous changes even when the previous wall-clock
//! offset is restored before the next cache access. The boot identity and
//! exact paired coarse-clock offset also detect changes across processes.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataClock {
    #[cfg(target_os = "linux")]
    boot: u64,
    #[cfg(target_os = "linux")]
    origin: i64,
    #[cfg(target_os = "linux")]
    observed: i64,
    #[cfg(target_os = "linux")]
    last_change: i64,
}

impl MetadataClock {
    /// Capture the clock domain before admitting mutable metadata.
    #[must_use = "timestamp observations need a clock domain"]
    pub fn capture() -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            linux::capture()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Some(Self {})
        }
    }

    /// Compare a previously admitted observation against this current sample.
    #[must_use = "a change of clock domain invalidates timestamp evidence"]
    pub const fn accepts(self, previous: Self) -> bool {
        #[cfg(target_os = "linux")]
        {
            let earliest_observation = if self.observed < previous.observed {
                self.observed
            } else {
                previous.observed
            };
            let latest_change = if self.last_change > previous.last_change {
                self.last_change
            } else {
                previous.last_change
            };
            self.boot == previous.boot
                && self.origin == previous.origin
                && earliest_observation >= latest_change
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = previous;
            true
        }
    }

    /// Check the observation against the live clock monitor.
    #[must_use = "only current timestamp observations may be reused"]
    pub fn is_current(self) -> bool {
        Self::capture().is_some_and(|current| current.accepts(self))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::MetadataClock;
    use rustix::{
        fd::OwnedFd,
        io::{Errno, read},
        time::{
            ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
            clock_gettime, timerfd_create, timerfd_settime,
        },
    };
    use std::sync::{Mutex, OnceLock};

    static MONITOR: OnceLock<Option<Mutex<Monitor>>> = OnceLock::new();
    const NANOS: i64 = 1_000_000_000;

    fn nanos(time: Timespec) -> Option<i64> {
        time.tv_sec.checked_mul(NANOS)?.checked_add(time.tv_nsec)
    }

    // Both coarse clocks are taken from the same timekeeper update. A
    // repeated monotonic read excludes crossing a kernel timestamp tick.
    // Unlike two precise clock reads this does not round a noisy offset.
    fn origin() -> Option<i64> {
        loop {
            let before = clock_gettime(ClockId::MonotonicCoarse);
            let wall = clock_gettime(ClockId::RealtimeCoarse);
            let after = clock_gettime(ClockId::MonotonicCoarse);
            if before == after {
                return nanos(wall)?.checked_sub(nanos(before)?);
            }
        }
    }

    struct Monitor {
        timer: OwnedFd,
        boot: u64,
        last_change: i64,
        origin: i64,
    }

    impl Monitor {
        fn new() -> Option<Self> {
            let boot = std::fs::read("/proc/sys/kernel/random/boot_id").ok()?;
            let boot = u64::from_le_bytes(blake3::hash(&boot).as_bytes()[..8].try_into().ok()?);
            let timer = timerfd_create(
                TimerfdClockId::Realtime,
                TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK,
            )
            .ok()?;
            let monitor = Self {
                timer,
                boot,
                last_change: 0,
                origin: origin()?,
            };
            monitor.arm()?;
            Some(monitor)
        }

        fn arm(&self) -> Option<()> {
            let now = clock_gettime(ClockId::Realtime);
            let deadline = Timespec {
                tv_sec: now.tv_sec.checked_add(365 * 24 * 60 * 60)?,
                tv_nsec: now.tv_nsec,
            };
            match timerfd_settime(
                &self.timer,
                TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
                &Itimerspec {
                    it_interval: Timespec::default(),
                    it_value: deadline,
                },
            ) {
                Ok(_) | Err(Errno::CANCELED) => Some(()),
                Err(_) => None,
            }
        }

        fn snapshot(&mut self) -> Option<MetadataClock> {
            let mut buffer = [0_u8; 8];
            loop {
                // Capture before the nonblocking read: a step between
                // these operations is either consumed or leaves the sample
                // older than the next observed discontinuity.
                let observed = nanos(clock_gettime(ClockId::Monotonic))?;
                let origin = origin()?;
                match read(&self.timer, &mut buffer) {
                    Err(Errno::AGAIN) if origin == self.origin => {
                        return Some(MetadataClock {
                            boot: self.boot,
                            origin,
                            observed,
                            last_change: self.last_change,
                        });
                    }
                    Ok(_) | Err(Errno::CANCELED | Errno::AGAIN) => {
                        self.last_change = nanos(clock_gettime(ClockId::Monotonic))?;
                        self.origin = origin;
                        self.arm()?;
                    }
                    Err(Errno::INTR) => {}
                    Err(_) => return None,
                }
            }
        }
    }

    pub(super) fn capture() -> Option<MetadataClock> {
        let monitor = MONITOR
            .get_or_init(|| Monitor::new().map(Mutex::new))
            .as_ref()?;
        monitor.lock().ok()?.snapshot()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn unchanged_clock_accepts_observations_and_rejects_discontinuities() {
        let before = MetadataClock::capture().expect("Linux clock monitor");
        let later = MetadataClock::capture().expect("Linux clock monitor");
        assert!(later.accepts(before));
        assert!(before.is_current());
        let rollback = MetadataClock {
            origin: later.origin - 10_000_000_000,
            ..later
        };
        assert!(!rollback.accepts(before));
        let restored = MetadataClock {
            observed: later.observed + 20,
            last_change: later.observed + 10,
            ..later
        };
        assert!(!restored.accepts(before));
        assert!(restored.accepts(restored));
        assert!(
            !MetadataClock {
                boot: later.boot ^ 1,
                ..later
            }
            .accepts(before)
        );
    }
}
