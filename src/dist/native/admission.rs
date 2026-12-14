//! The client acquires a bounded inert ticket before admission work. Dropping
//! this guard cancels that exact ticket, including an in-flight owner lookup
//! or an unknown response. A terminal reply hands ownership to the action Pin.
use super::{NativeAdmission, NativeCacheClient, Ticket};
use crate::build_runtime::{
    ExecutionSpec, TreeId, TreeManifest,
    wire::{
        AdmissionPolicy, RecomputeReserveReply, RecomputeReserveRequest, ReservationControl,
        TraceContext,
    },
};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, time::Duration};

pub(in crate::dist) struct Reservation<'a> {
    client: &'a NativeCacheClient,
    ticket: Option<Ticket>,
}

impl<'a> Reservation<'a> {
    pub(in crate::dist) fn open(client: &'a NativeCacheClient, timeout: Duration) -> Result<Self> {
        let timeout = client.action_timeout(timeout.min(client.timeout))?;
        let ticket = crate::http_client::io_runtime()?.block_on(client.action_wait(Box::pin(
            super::retry_busy(timeout, || {
                client.reservation_control(ReservationControl::OpenAdmission, timeout)
            }),
        )))?;
        Ok(Self {
            client,
            ticket: Some(ticket.context("admission open returned no reservation")?),
        })
    }

    fn ticket(&self) -> Result<Ticket> {
        self.ticket.context("native admission already transferred")
    }

    pub(super) const fn available(&self) -> bool {
        self.ticket.is_some()
    }

    pub(super) fn admit(
        &self,
        trace: Option<TraceContext>,
        spec: &ExecutionSpec,
        policy: &AdmissionPolicy,
        declared: &BTreeMap<TreeId, TreeManifest>,
    ) -> Result<NativeAdmission> {
        self.client
            .admission_control("admit", &(self.ticket()?, trace, spec, policy, declared))
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(super) fn wait_for_producer(&self, generation: Ticket, timeout: Duration) -> Result<()> {
        use crate::build_runtime::wire::{AdmissionWatch, MESH_WATCH_ADMISSION};
        let deadline =
            super::transport::RequestDeadline::new(self.client.action_timeout(timeout)?)?;
        let watch = AdmissionWatch {
            ticket: self.ticket()?,
            generation,
        };
        crate::http_client::io_runtime()?.block_on(self.client.mesh_watch(
            self.client.peer.scheduler_id(),
            sccache_cluster_identity::Role::Scheduler,
            &self.client.cache_routes(),
            MESH_WATCH_ADMISSION,
            &watch,
            deadline,
        ))
    }

    pub(in crate::dist) fn reserve_recompute(
        &self,
        request: &RecomputeReserveRequest,
        timeout: Duration,
    ) -> Result<RecomputeReserveReply> {
        self.client
            .control_with_timeout("reserve_recompute", &(self.ticket()?, request), timeout)
    }

    pub(in crate::dist) fn transfer(&mut self, ticket: Ticket) -> Result<()> {
        ensure!(
            self.ticket()? == ticket,
            "native admission returned a different ticket"
        );
        self.ticket.take();
        Ok(())
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            let timeout = if self.client.action.is_some() {
                self.client
                    .timeout
                    .min(sccache_timing::timeouts().native_cleanup())
            } else {
                self.client.timeout
            };
            let result = crate::http_client::io_runtime().and_then(|runtime| {
                runtime.block_on(
                    self.client
                        .unscoped()
                        .reservation_control(ReservationControl::CancelAdmission(ticket), timeout),
                )
            });
            if let Err(error) = result {
                debug!("native admission cleanup failed: {error:#}");
            }
        }
    }
}

impl NativeCacheClient {
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(super) fn reserve_alternate(
        &self,
        mut request: RecomputeReserveRequest,
    ) -> Result<Option<Ticket>> {
        let started = std::time::Instant::now();
        let budget = request.max_cost.saturating_sub(request.quote.cost);
        let mut reservation = Reservation::open(self, budget)?;
        // The extra control exchange is part of the measured recomputation
        // budget, not free time added to an otherwise unprofitable quote.
        request.max_cost = request.max_cost.saturating_sub(started.elapsed());
        let remaining = request.max_cost.saturating_sub(request.quote.cost);
        if remaining.is_zero() {
            return Ok(None);
        }
        let RecomputeReserveReply::Reserved(ticket) =
            reservation.reserve_recompute(&request, remaining)?
        else {
            return Ok(None);
        };
        reservation.transfer(ticket)?;
        Ok(Some(ticket))
    }
}
