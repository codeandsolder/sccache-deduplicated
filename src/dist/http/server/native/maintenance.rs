//! Scheduler maintenance is an atomic admission fence, not an allocation
//! rejection while a build still owns results or has pending requests.
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result};
use axum::{
    Router,
    extract::Request,
    middleware::{self, Next},
    response::IntoResponse,
};
use http::StatusCode;

use crate::{
    build_runtime::NativeSessions,
    dist::{SchedulerIncoming, SchedulerMaintenanceStatus},
};

#[derive(Default)]
struct State {
    requests: usize,
    frozen: bool,
}

pub(in crate::dist::http::server) struct MaintenanceGate {
    sessions: Arc<NativeSessions>,
    marker: Option<PathBuf>,
    assigned_jobs: Box<dyn Fn() -> Result<usize> + Send + Sync>,
    publish: Box<dyn Fn(bool) + Send + Sync>,
    state: Mutex<State>,
}

impl MaintenanceGate {
    pub(super) fn for_scheduler(
        sessions: Arc<NativeSessions>,
        scheduler: Arc<dyn SchedulerIncoming>,
    ) -> Arc<Self> {
        let marker = scheduler.maintenance_drain_file().map(PathBuf::from);
        let status_scheduler = Arc::clone(&scheduler);
        Self::new(
            sessions,
            marker,
            move || Ok(status_scheduler.handle_status()?.in_progress),
            move |frozen| scheduler.set_maintenance_frozen(frozen),
        )
    }

    pub(super) fn new(
        sessions: Arc<NativeSessions>,
        marker: Option<PathBuf>,
        assigned_jobs: impl Fn() -> Result<usize> + Send + Sync + 'static,
        publish: impl Fn(bool) + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            sessions,
            marker,
            assigned_jobs: Box::new(assigned_jobs),
            publish: Box::new(publish),
            state: Mutex::default(),
        })
    }

    fn requested(&self) -> Result<bool> {
        self.marker
            .as_ref()
            .map_or(Ok(false), |path| path.try_exists())
            .context("inspect scheduler maintenance marker")
    }

    fn set_frozen(&self, state: &mut State, frozen: bool) {
        if state.frozen != frozen {
            state.frozen = frozen;
            (self.publish)(frozen);
        }
    }

    // Holding the gate across the observation and transition is essential:
    // a request cannot register a new session after a zero-count observation.
    fn snapshot(&self, state: &mut State, requested: bool) -> Result<SchedulerMaintenanceStatus> {
        let leases = self.sessions.maintenance_leases()?;
        let assigned_jobs = (self.assigned_jobs)()?;
        if !requested {
            self.set_frozen(state, false);
        } else if state.requests == 0 && assigned_jobs == 0 && leases.is_empty() {
            self.set_frozen(state, true);
        }
        Ok(SchedulerMaintenanceStatus {
            requested,
            frozen: state.frozen,
            ready: requested
                && state.frozen
                && state.requests == 0
                && assigned_jobs == 0
                && leases.is_empty(),
            native_requests: state.requests,
            assigned_jobs,
            actions_and_admissions: leases.actions_and_admissions,
            build_retention_groups: leases.build_retention_groups,
            tree_offers: leases.tree_offers,
        })
    }

    pub(in crate::dist::http::server) fn status(&self) -> Result<SchedulerMaintenanceStatus> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("maintenance gate poisoned"))?;
        self.snapshot(&mut state, self.requested()?)
    }

    /// Advance the barrier even when there are no native or status requests.
    /// The dashboard and deployment observer must see maintenance transitions
    /// without generating work just to drive the state machine.
    pub(in crate::dist::http::server) fn refresh(&self) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("maintenance gate poisoned"))?;
        if self.requested()? {
            if !state.frozen && state.requests == 0 {
                self.snapshot(&mut state, true)?;
            }
        } else {
            self.set_frozen(&mut state, false);
        }
        Ok(())
    }

    fn admit(self: &Arc<Self>) -> Result<Option<Arc<ActiveRequest>>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("maintenance gate poisoned"))?;
        match self.requested() {
            Ok(false) => self.set_frozen(&mut state, false),
            Ok(true) if !state.frozen && state.requests == 0 => {
                self.snapshot(&mut state, true)?;
            }
            Ok(true) => {}
            // A broken marker cannot certify maintenance readiness, but
            // must not revoke outstanding capabilities either.
            Err(error) => {
                warn!("scheduler maintenance marker unavailable: {error:#}");
            }
        }
        if state.frozen {
            return Ok(None);
        }
        state.requests += 1;
        drop(state);
        Ok(Some(Arc::new(ActiveRequest(Arc::clone(self)))))
    }

    /// Mesh lifecycle handlers and HTTP requests share the same admission
    /// fence. The blocking transition retains its guard across cancellation.
    pub(super) async fn control<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let active = self
            .admit()?
            .ok_or(crate::build_runtime::NativeServiceBusy)?;
        tokio::task::spawn_blocking(move || {
            let _active = active;
            operation()
        })
        .await?
    }

    pub(super) fn protect(self: &Arc<Self>, router: Router) -> Router {
        let gate = Arc::clone(self);
        router.layer(middleware::from_fn(
            move |mut request: Request, next: Next| {
                let gate = Arc::clone(&gate);
                async move {
                    match gate.admit() {
                        Ok(Some(active)) => {
                            // The native route adapter retains Request (and its
                            // extensions) inside detached async/blocking handlers.
                            // A disconnected HTTP caller cannot release the fence
                            // before the actual handler finishes.
                            request.extensions_mut().insert(Arc::clone(&active));
                            let response = next.run(request).await;
                            drop(active);
                            response
                        }
                        Ok(None) => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            "scheduler maintenance barrier frozen",
                        )
                            .into_response(),
                        Err(error) => {
                            error!("scheduler maintenance admission: {error:#}");
                            StatusCode::SERVICE_UNAVAILABLE.into_response()
                        }
                    }
                }
            },
        ))
    }
}

struct ActiveRequest(Arc<MaintenanceGate>);

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.requests -= 1;
    }
}
