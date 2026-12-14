//! Read-only observations; never wait for a session performing I/O.
use std::sync::{
    Arc, Mutex, MutexGuard, TryLockError,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

use anyhow::{Result, anyhow};

use super::{Kind, NativeSessions, Phase};
use crate::{AdmissionStats, CompileReason, ManifestStatus, SessionStatus, TicketStatus};

/// The actual scheduler decision, independent of the client request outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionReason {
    Hit,
    Compile(CompileReason),
    InFlight,
    MissingInputs,
    LookupMiss,
    RepeatedLookupMiss,
    Discovery,
}

impl AdmissionReason {
    #[must_use = "Stable admission reason for trace classification"]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Compile(CompileReason::MissingReceipt) => "missing_receipt",
            Self::Compile(CompileReason::OwnerUnavailable) => "owner_unavailable",
            Self::Compile(CompileReason::Refresh) => "refresh",
            Self::InFlight => "in_flight",
            Self::MissingInputs => "missing_inputs",
            Self::LookupMiss => "lookup_miss",
            Self::RepeatedLookupMiss => "repeated_lookup_miss",
            Self::Discovery => "discovery",
        }
    }
}

#[derive(Default)]
pub(super) struct AdmissionCounters {
    hits: AtomicU64,
    misses: AtomicU64,
    refreshes: AtomicU64,
    in_flight: AtomicU64,
    missing_inputs: AtomicU64,
    busy: AtomicU64,
    errors: AtomicU64,
}

impl AdmissionCounters {
    pub(super) fn record(&self, result: std::result::Result<AdmissionReason, &anyhow::Error>) {
        let counter = match result {
            Ok(AdmissionReason::Hit | AdmissionReason::Discovery) => &self.hits,
            Ok(AdmissionReason::Compile(CompileReason::Refresh)) => &self.refreshes,
            Ok(
                AdmissionReason::Compile(
                    CompileReason::MissingReceipt | CompileReason::OwnerUnavailable,
                )
                | AdmissionReason::LookupMiss
                | AdmissionReason::RepeatedLookupMiss,
            ) => &self.misses,
            Ok(AdmissionReason::InFlight) => &self.in_flight,
            Ok(AdmissionReason::MissingInputs) => &self.missing_inputs,
            Err(error) if error.is::<super::NativeServiceBusy>() => &self.busy,
            Err(_) => &self.errors,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> AdmissionStats {
        AdmissionStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            refreshes: self.refreshes.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Relaxed),
            missing_inputs: self.missing_inputs.load(Ordering::Relaxed),
            busy: self.busy.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

impl NativeSessions {
    /// Process-lifetime counters; no storage locks or external telemetry.
    #[must_use = "Admission statistics are a read-only observation."]
    pub fn admission_stats(&self) -> AdmissionStats {
        self.admission_counters.snapshot()
    }
}

pub(super) fn observe<T>(mutex: &Mutex<T>) -> Result<Option<MutexGuard<'_, T>>> {
    match mutex.try_lock() {
        Ok(guard) => Ok(Some(guard)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Poisoned(_)) => Err(anyhow!("native telemetry lock poisoned")),
    }
}

impl NativeSessions {
    /// Observe service capacity without touching ticket expiry, acquiring a
    /// service slot, reaping, or blocking on I/O under another session lock.
    ///
    /// # Errors
    /// Returns an error for a poisoned resource lock.
    pub fn telemetry(&self) -> Result<SessionStatus> {
        let tickets = self.ticket_telemetry()?;
        let manifests = observe(&self.manifests)?.map(|catalog| ManifestStatus {
            entries: catalog.entries.len(),
            bytes: catalog.bytes,
        });
        Ok(SessionStatus {
            max_sessions: self.limits.max_sessions,
            admission_in_use: self.limits.max_sessions - self.admission_slots.available_permits(),
            action_in_use: self.limits.max_sessions - self.session_slots.available_permits(),
            required_delivery_in_use: self.limits.max_sessions
                - self.required_delivery_slots.available_permits(),
            advisory_delivery_in_use: self.limits.max_sessions
                - self.advisory_delivery_slots.available_permits(),
            manifest_budget_bytes: self.limits.max_manifest_cache_bytes,
            tickets,
            manifests,
        })
    }

    fn ticket_telemetry(&self) -> Result<Option<TicketStatus>> {
        let snapshot = observe(&self.sessions)?.map(|sessions| {
            // Keep map lock duration independent of individual ticket locks.
            sessions.values().map(Arc::clone).collect::<Vec<_>>()
        });
        snapshot
            .map(|tickets| -> Result<_> {
                let now = Instant::now();
                let mut status = TicketStatus {
                    registered: tickets.len(),
                    ..Default::default()
                };
                for session in tickets {
                    let Some(session) = observe(&session)? else {
                        status.busy += 1;
                        continue;
                    };
                    match session.kind {
                        Kind::Action => status.action += 1,
                        Kind::Tree => status.tree += 1,
                    }
                    match session.phase {
                        Phase::Admitting(_) => status.admitting += 1,
                        Phase::TreeOpening(_) | Phase::Pending(_) => status.pending += 1,
                        Phase::Publishing(_) => status.publishing += 1,
                        Phase::Ready(_) => status.ready += 1,
                        Phase::Failed => status.failed += 1,
                    }
                    if session.expires <= now {
                        status.expired += 1;
                    }
                }
                Ok(status)
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_and_forced_refresh_are_not_cache_misses() {
        let counters = AdmissionCounters::default();
        for reason in [
            CompileReason::MissingReceipt,
            CompileReason::OwnerUnavailable,
            CompileReason::Refresh,
        ] {
            counters.record(Ok(AdmissionReason::Compile(reason)));
            counters.record(Ok(AdmissionReason::InFlight));
            counters.record(Ok(AdmissionReason::MissingInputs));
        }
        counters.record(Err(&super::super::NativeServiceBusy.into()));
        counters.record(Err(&anyhow!("failed")));
        assert_eq!(
            counters.snapshot(),
            AdmissionStats {
                hits: 0,
                misses: 2,
                refreshes: 1,
                in_flight: 3,
                missing_inputs: 3,
                busy: 1,
                errors: 1,
            }
        );
    }
}
