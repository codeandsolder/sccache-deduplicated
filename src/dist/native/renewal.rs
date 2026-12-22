//! A renewal guard owns one scheduler lease. The scheduler alone decides
//! whether the lease is lost; a missed client-side timer is not an expiry.

use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::build_runtime::wire::{LeaseRenewal, LeaseRenewalRequest, Ticket};

use super::{NativeCacheClient, failure::NativeFailure, lease_revoked};

struct RenewalFailure {
    message: String,
    revoked: bool,
}

pub(super) struct Renewal {
    failure: Arc<Mutex<Option<RenewalFailure>>>,
    stop: CancellationToken,
    ended: CancellationToken,
    task: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl Renewal {
    pub(super) fn start(
        client: NativeCacheClient,
        ticket: Ticket,
        interval: Duration,
    ) -> Result<Self> {
        let request = client.action_renewal_request(ticket);
        Self::start_operation(client, interval, request)
    }

    pub(super) fn start_tree(
        client: NativeCacheClient,
        ticket: Ticket,
        interval: Duration,
    ) -> Result<Self> {
        Self::start_operation(client, interval, LeaseRenewalRequest::Tree { ticket })
    }

    pub(super) fn start_retention(
        client: NativeCacheClient,
        ticket: Ticket,
        interval: Duration,
    ) -> Result<Self> {
        Self::start_operation(
            client,
            interval,
            LeaseRenewalRequest::Retention { group: ticket },
        )
    }

    pub(super) fn start_input(
        client: NativeCacheClient,
        ticket: Ticket,
        demand: crate::build_runtime::wire::InputDemand,
        remote: Ticket,
        interval: Duration,
    ) -> Result<Self> {
        Self::start_operation(
            client,
            interval,
            LeaseRenewalRequest::Input {
                ticket,
                demand,
                remote,
            },
        )
    }

    fn start_operation(
        client: NativeCacheClient,
        interval: Duration,
        request: LeaseRenewalRequest,
    ) -> Result<Self> {
        let timeout = client
            .timeout
            .min(sccache_timing::timeouts().native_renewal_request());
        Self::spawn(interval, timeout, move |timeout| {
            let client = client.clone();
            async move { client.renew_lease_async(request, timeout).await }
        })
    }

    fn spawn<F, Fut>(interval: Duration, timeout: Duration, renew: F) -> Result<Self>
    where
        F: Fn(Duration) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<LeaseRenewal>> + Send + 'static,
    {
        ensure!(
            !interval.is_zero() && !timeout.is_zero(),
            "invalid native renewal timing"
        );
        let failure = Arc::new(Mutex::new(None));
        let stop = CancellationToken::new();
        let shared = Arc::clone(&failure);
        let cancelled = stop.clone();
        let ended = CancellationToken::new();
        let completion = ended.clone().drop_guard();
        let task = crate::http_client::io_runtime()?.spawn(async move {
            let _completion = completion;
            tokio::select! {
                biased;
                result = renewal_loop(interval, timeout, renew) => {
                    if let Err(error) = result {
                        *shared.lock().map_err(|_| anyhow!("native renewal state poisoned"))? =
                            Some(RenewalFailure {
                                message: format!("{error:#}"),
                                revoked: lease_revoked(&error),
                            });
                    }
                    Ok(())
                },
                () = cancelled.cancelled() => Ok(()),
            }
        });
        Ok(Self {
            failure,
            stop,
            ended,
            task: Some(task),
        })
    }

    pub(super) fn check(&self) -> Result<()> {
        let failure = self
            .failure
            .lock()
            .map_err(|_| anyhow!("native renewal state poisoned"))?;
        if let Some(error) = &*failure {
            let message = format!("native scheduler lease renewal failed: {}", error.message);
            return if error.revoked {
                Err(anyhow!(crate::build_runtime::NativeLeaseRejected::Expired).context(message))
            } else {
                Err(anyhow!(message))
            };
        }
        drop(failure);
        ensure!(
            self.stop.is_cancelled() || !self.ended.is_cancelled(),
            "native renewal task terminated unexpectedly"
        );
        Ok(())
    }

    #[cfg(any(test, all(target_os = "linux", feature = "native-store")))]
    pub(super) async fn interrupted(&self) -> anyhow::Error {
        self.ended.cancelled().await;
        self.check()
            .err()
            .unwrap_or_else(|| anyhow!("native renewal task terminated"))
    }

    /// Keep a single result lease live across comparison, payload delivery,
    /// and retention. A boundary is a cancellation/revocation checkpoint,
    /// not a new ticket or an occasion for a second immediate renewal RPC.
    #[cfg(any(test, all(target_os = "linux", feature = "dist-client")))]
    pub(super) fn during<T>(
        &self,
        action_check: impl Fn() -> Result<()> + Sync,
        operation: impl FnOnce(&super::LeaseCheck<'_>) -> Result<T>,
    ) -> Result<T> {
        let check = || {
            action_check()?;
            self.check()
        };
        check()?;
        let result = operation(&check)?;
        check()?;
        Ok(result)
    }

    /// Always join, including when a previous delivery phase failed.
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(super) fn finish_after(self, result: Result<()>) -> Result<()> {
        let joined = self.finish();
        result.and(joined)
    }

    pub(super) fn finish(self) -> Result<()> {
        crate::http_client::io_runtime()?.block_on(self.finish_async())
    }

    pub(super) async fn finish_async(mut self) -> Result<()> {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            task.await.context("native renewal task terminated")??;
        }
        self.check()
    }
}

impl Drop for Renewal {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Err(error) = self.check() {
            debug!("native renewal loop ended: {error:#}");
        }
    }
}

fn retryable_renewal_error(error: &anyhow::Error) -> bool {
    // Renewal identifies an existing lease, never creates a new one.
    // After receiver restart its definitive expiry can be observed safely.
    error.is::<sccache_cluster_identity::mesh::ReliableSessionLost>()
        || NativeFailure::classify(error).replayable_control()
}

async fn renewal_loop<F, Fut>(interval: Duration, timeout: Duration, renew: F) -> Result<()>
where
    F: Fn(Duration) -> Fut,
    Fut: Future<Output = Result<LeaseRenewal>>,
{
    let mut confirmed_until = None;
    let mut delay = Duration::from_millis(100);
    let mut degraded_since = None;
    let mut warned = false;
    loop {
        // Renew immediately on creation, including retention groups. A fresh
        // reply advertises the server's actual idle timeout. Use the send time
        // as a conservative lower bound on confirmed validity, never a proof
        // of expiration (ordinary operations may also extend a lease).
        let sent = Instant::now();
        let attempt_timeout = confirmed_until
            .map(|until: Instant| until.saturating_duration_since(sent))
            .filter(|remaining| !remaining.is_zero())
            .map_or(timeout, |remaining| timeout.min(remaining));
        let result = tokio::time::timeout(attempt_timeout, renew(attempt_timeout))
            .await
            .unwrap_or_else(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "native renewal request timed out",
                )
                .into())
            });
        match result {
            Ok(reply) => {
                let lifetime = reply.valid_for;
                ensure!(
                    !lifetime.is_zero(),
                    "scheduler advertised zero lease lifetime"
                );
                confirmed_until = Some(
                    sent.checked_add(lifetime)
                        .context("native lease lifetime overflow")?,
                );
                if let Some(since) = degraded_since.take() {
                    debug!(
                        "native lease renewal recovered after {:?}",
                        Instant::now() - since
                    );
                }
                warned = false;
                delay = Duration::from_millis(100);
                // The configured interval is an upper bound, not a deadline.
                // Keep at least two thirds of the advertised lifetime for
                // recovery, even when the server has a shorter lease policy.
                let cadence = interval.min(lifetime / 3).max(Duration::from_nanos(1));
                tokio::time::sleep_until(
                    sent.checked_add(cadence)
                        .context("native renewal cadence overflow")?
                        .max(Instant::now()),
                )
                .await;
            }
            Err(error) if retryable_renewal_error(&error) => {
                let since = *degraded_since.get_or_insert(sent);
                let now = Instant::now();
                if !warned
                    && (confirmed_until.is_some_and(|until| now >= until)
                        || now - since >= interval)
                {
                    warn!(
                        "native lease renewal delayed; retrying until the scheduler confirms or rejects the lease: {error:#}"
                    );
                    warned = true;
                } else {
                    debug!("retrying native lease renewal: {error:#}");
                }
                let remaining = confirmed_until
                    .map(|until| until.saturating_duration_since(now))
                    .filter(|remaining| !remaining.is_zero());
                // Desynchronize independent builds recovering from the same
                // scheduler interruption without changing healthy cadence.
                let jittered = delay / 2 + (delay / 2) * u32::from(rand::random::<u8>()) / 255;
                let pause = remaining.map_or(jittered, |remaining| jittered.min(remaining));
                tokio::time::sleep(pause).await;
                delay = (delay * 2).min(Duration::from_secs(2));
            }
            Err(error) => return Err(error).context("scheduler renewal rejected"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn reply(seconds: u64) -> LeaseRenewal {
        LeaseRenewal {
            valid_for: Duration::from_secs(seconds),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_stops_on_attributed_io_and_authoritative_rejection() {
        use crate::build_runtime::{BlobDestinationError, LocalUploadError, NativeLeaseRejected};
        use std::io::{Error, ErrorKind};
        let errors = [
            anyhow::Error::new(Error::from(ErrorKind::WouldBlock)).context(LocalUploadError),
            anyhow::Error::new(Error::from(ErrorKind::NotConnected)).context(BlobDestinationError),
            anyhow::Error::new(Error::from(ErrorKind::ConnectionReset))
                .context(NativeLeaseRejected::Unauthorized),
            anyhow::Error::new(Error::from(ErrorKind::TimedOut))
                .context(NativeLeaseRejected::Expired),
        ];
        for (index, error) in errors.into_iter().enumerate() {
            let error = Mutex::new(Some(error));
            let attempts = AtomicUsize::new(0);
            let result = renewal_loop(Duration::from_secs(2), Duration::from_secs(1), |_| {
                attempts.fetch_add(1, Ordering::Relaxed);
                std::future::ready(Err(error
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or_else(|| anyhow!("unexpected replay"))))
            })
            .await
            .expect_err("terminal renewal failure");
            assert_eq!(attempts.load(Ordering::Relaxed), 1);
            assert_eq!(lease_revoked(&result), index == 3);
            match index {
                0 => assert!(result.is::<LocalUploadError>()),
                1 => assert!(result.is::<BlobDestinationError>()),
                _ => assert!(result.is::<NativeLeaseRejected>()),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn outage_longer_than_renewal_interval_recovers() {
        let calls = AtomicUsize::new(0);
        let start = Instant::now();
        let result = renewal_loop(Duration::from_secs(15), Duration::from_secs(10), |_| {
            let call = calls.fetch_add(1, Ordering::Relaxed);
            std::future::ready(if call == 0 {
                Ok(reply(120))
            } else if Instant::now() - start < Duration::from_secs(45) {
                Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into())
            } else if Instant::now() - start < Duration::from_secs(60) {
                Ok(reply(120))
            } else {
                Err(anyhow!("authoritative rejection"))
            })
        })
        .await;
        assert!(format!("{:#}", result.unwrap_err()).contains("authoritative rejection"));
        assert!(Instant::now() - start >= Duration::from_secs(60));
        assert!(calls.load(Ordering::Relaxed) > 3);
    }

    #[tokio::test(start_paused = true)]
    async fn initial_renewal_retries_without_a_confirmed_lifetime() {
        let start = Instant::now();
        let recovered = AtomicUsize::new(0);
        let result = renewal_loop(Duration::from_secs(2), Duration::from_secs(5), |_| {
            std::future::ready(if Instant::now() - start < Duration::from_secs(8) {
                Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into())
            } else if recovered.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(reply(30))
            } else {
                Err(anyhow!("terminal"))
            })
        })
        .await;
        assert!(result.is_err());
        assert_eq!(recovered.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn uncertain_expiry_is_not_fabricated_lease_loss() {
        let start = Instant::now();
        let result = renewal_loop(Duration::from_secs(15), Duration::from_secs(10), |_| {
            std::future::ready(if Instant::now() == start {
                Ok(reply(6))
            } else if Instant::now() - start < Duration::from_secs(20) {
                Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into())
            } else {
                Err(anyhow!("scheduler lost the lease"))
            })
        })
        .await;
        assert!(format!("{:#}", result.unwrap_err()).contains("scheduler lost the lease"));
        assert!(Instant::now() - start >= Duration::from_secs(20));
    }

    #[tokio::test(start_paused = true)]
    async fn cadence_tracks_short_scheduler_lifetime() {
        let start = Instant::now();
        let result = renewal_loop(Duration::from_secs(15), Duration::from_secs(10), |_| {
            std::future::ready(if Instant::now() == start {
                Ok(reply(6))
            } else {
                Err(anyhow!("terminal"))
            })
        })
        .await;
        assert!(result.is_err());
        assert_eq!(Instant::now() - start, Duration::from_secs(2));
    }

    #[test]
    fn result_phases_share_one_renewal_and_check_action_boundaries() -> Result<()> {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let (entered, observed) = std::sync::mpsc::channel();
        let lease = Renewal::spawn(
            Duration::from_secs(60),
            Duration::from_secs(10),
            move |_| {
                counted.fetch_add(1, Ordering::Relaxed);
                std::future::ready(entered.send(()).map(|()| reply(300)).map_err(Into::into))
            },
        )?;
        observed.recv_timeout(Duration::from_secs(5))?;
        let checks = AtomicUsize::new(0);
        // Download and multiple retention groups use the same live result
        // lease. Each still checks before, during, and after its operation.
        for _ in 0..3 {
            lease.during(
                || {
                    checks.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                },
                |check| check(),
            )?;
        }
        let rejected: Result<()> = lease.during(
            || Err(anyhow!("action cancelled")),
            |_| panic!("a cancelled action cannot start delivery"),
        );
        assert!(rejected.is_err());
        assert_eq!(checks.load(Ordering::Relaxed), 9);
        lease.finish()?;
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[test]
    fn result_phase_rejects_revocation_even_after_last_payload_check() -> Result<()> {
        let (release, rejected) = tokio::sync::oneshot::channel::<()>();
        let response = Mutex::new(Some(rejected));
        let lease = Renewal::spawn(
            Duration::from_secs(60),
            Duration::from_secs(10),
            move |_| {
                let response = response.lock().unwrap().take().expect("single renewal");
                async move {
                    response.await?;
                    Err(crate::build_runtime::NativeLeaseRejected::Expired.into())
                }
            },
        )?;
        let staged = lease.during(
            || Ok(()),
            |check| {
                check()?;
                release
                    .send(())
                    .map_err(|()| anyhow!("renewal task gone"))?;
                let reason = crate::http_client::io_runtime()?.block_on(async {
                    tokio::time::timeout(Duration::from_secs(2), lease.interrupted()).await
                })?;
                assert!(lease_revoked(&reason));
                Ok(())
            },
        );
        assert!(lease_revoked(
            &staged.expect_err("cannot install privately staged bytes")
        ));
        assert!(lease_revoked(
            &lease.finish().expect_err("lost result lease")
        ));
        Ok(())
    }

    #[test]
    fn renewal_guard_preserves_authoritative_lease_revocation() -> Result<()> {
        let (entered, observed) = std::sync::mpsc::channel();
        let lease = Renewal::spawn(
            Duration::from_secs(15),
            Duration::from_secs(10),
            move |_| {
                let _ = entered.send(());
                std::future::ready(Err(
                    crate::build_runtime::NativeLeaseRejected::Expired.into()
                ))
            },
        )?;
        observed.recv_timeout(Duration::from_secs(5))?;
        let error = lease
            .finish()
            .expect_err("revoked lease must not be usable");
        assert!(lease_revoked(&error), "{error:#}");
        Ok(())
    }

    #[test]
    fn stalled_lease_is_independent_and_shutdown_is_nonblocking() -> Result<()> {
        let (observed, events) = std::sync::mpsc::channel();
        let stalled = Renewal::spawn(Duration::from_secs(15), Duration::from_secs(10), |_| {
            std::future::pending()
        })?;
        let healthy = Renewal::spawn(
            Duration::from_secs(15),
            Duration::from_secs(10),
            move |_| std::future::ready(observed.send(()).map(|()| reply(120)).map_err(Into::into)),
        )?;
        events.recv_timeout(Duration::from_secs(2))?;
        let start = std::time::Instant::now();
        stalled.finish()?;
        healthy.finish()?;
        assert!(start.elapsed() < Duration::from_secs(1));
        Ok(())
    }

    #[test]
    fn terminal_error_survives_shutdown() -> Result<()> {
        let guard = Renewal::spawn(Duration::from_secs(15), Duration::from_secs(10), |_| {
            std::future::ready(Err(anyhow!("lost lease")))
        })?;
        let error = crate::http_client::io_runtime()?.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), guard.interrupted()).await
        })?;
        assert!(format!("{error:#}").contains("lost lease"));
        assert!(format!("{:#}", guard.finish().unwrap_err()).contains("lost lease"));
        Ok(())
    }
}
