//! One action deadline and cancellation identity shared by an async owner
//! and its blocking executor. Cleanup RPCs are deliberately independent of
//! the action deadline: they release already acquired remote resources.
use anyhow::{Context, Result, ensure};
use std::{
    future::Future,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub struct ActionControl {
    until: Instant,
    cancellation: CancellationToken,
}

impl ActionControl {
    pub(crate) fn new(timeout: Duration) -> Result<Self> {
        ensure!(!timeout.is_zero(), "invalid native action timeout");
        let until = Instant::now()
            .checked_add(timeout)
            .context("native action deadline overflow")?;
        Ok(Self {
            until,
            cancellation: CancellationToken::new(),
        })
    }

    pub(crate) const fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    pub(crate) fn check(&self) -> Result<()> {
        self.remaining().map(|_| ())
    }

    pub(super) fn remaining(&self) -> Result<Duration> {
        ensure!(!self.cancellation.is_cancelled(), "native action cancelled");
        let remaining = self.until.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "native action deadline exceeded");
        Ok(remaining)
    }

    /// The request is safe to abandon: any remote mutation is already
    /// associated with an owned ticket, or it is read-only.
    pub(super) async fn run<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        self.check()?;
        tokio::select! {
            biased;
            () = self.cancellation.cancelled() => anyhow::bail!("native action cancelled"),
            result = tokio::time::timeout_at(self.until.into(), work) => {
                result.context("native action deadline exceeded")?
            }
        }
    }

    // Final installation is a commit boundary, not a series of independently
    // cancellable renames. Cancellation observed before this check prevents
    // all publication; after this point finish the selected output set.
    pub(super) fn install<T>(&self, publish: impl FnOnce() -> Result<T>) -> Result<T> {
        self.check()?;
        publish()
    }
}

/// Retain the join handle until completion or explicit cancellation. A
/// detached blocking actor cannot outlive its action resources unnoticed.
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub struct ActionTask<T: Send + 'static> {
    control: ActionControl,
    runtime: tokio::runtime::Handle,
    task: Option<tokio::task::JoinHandle<Result<T>>>,
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
impl<T: Send + 'static> ActionTask<T> {
    pub(crate) fn spawn(
        runtime: &tokio::runtime::Handle,
        control: ActionControl,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Self {
        let actor = control.clone();
        let task = runtime.spawn_blocking(move || {
            actor.check()?;
            work()
        });
        Self {
            control,
            runtime: runtime.clone(),
            task: Some(task),
        }
    }

    pub(crate) async fn join(&mut self) -> Result<T> {
        let task = self.task.as_mut().context("native action already joined")?;
        // Do not take the handle before the wait: a dropped join future or
        // deadline must leave the actor's cleanup under the same owner.
        let result = self.control.run(async { Ok(task.await) }).await?;
        self.task.take();
        result?
    }
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
impl<T: Send + 'static> Drop for ActionTask<T> {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            self.control.cancellation().cancel();
            task.abort(); // prevents a queued blocking job from starting
            // A running blocking job observes cancellation and unwinds its
            // resources. Keep a supervisor for its eventual outcome.
            self.runtime.spawn(async move {
                match task.await {
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) => debug!("abandoned native action completed: {error:#}"),
                    Err(error) if error.is_cancelled() => {}
                    Err(error) => error!("abandoned native action failed: {error}"),
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future;

    #[tokio::test]
    async fn cancellation_interrupts_a_stalled_network_future() -> Result<()> {
        let control = ActionControl::new(Duration::from_secs(60))?;
        let work = control.run(future::pending::<Result<()>>());
        let cancel = async {
            tokio::task::yield_now().await;
            control.cancellation().cancel();
        };
        let (result, ()) = tokio::join!(work, cancel);
        let error = result.expect_err("cancelled request must fail");
        assert!(error.to_string().contains("cancelled"));
        assert!(control.remaining().is_err());
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    #[tokio::test]
    async fn dropped_blocking_owner_cancels_and_releases_actor_resources() -> Result<()> {
        struct Resource(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for Resource {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }
        let control = ActionControl::new(Duration::from_secs(60))?;
        let runtime = tokio::runtime::Handle::current();
        let actor_runtime = runtime.clone();
        let actor = control.clone();
        let (started, running) = tokio::sync::oneshot::channel();
        let (released, cleanup) = tokio::sync::oneshot::channel();
        let task = ActionTask::spawn(&runtime, control.clone(), move || {
            let _resource = Resource(Some(released));
            started
                .send(())
                .map_err(|()| anyhow::anyhow!("test owner missing"))?;
            actor_runtime.block_on(actor.run(future::pending::<Result<()>>()))
        });
        running.await?;
        drop(task);
        assert!(control.cancellation().is_cancelled());
        tokio::time::timeout(Duration::from_secs(2), cleanup).await??;
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    #[tokio::test]
    async fn cancellation_releases_join_wait_without_waiting_for_blocking_actor() -> Result<()> {
        let control = ActionControl::new(Duration::from_secs(30))?;
        let (started, running) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let mut task = ActionTask::spawn(
            &tokio::runtime::Handle::current(),
            control.clone(),
            move || {
                started
                    .send(())
                    .map_err(|()| anyhow::anyhow!("test owner missing"))?;
                blocked.recv_timeout(Duration::from_secs(5))?;
                Ok(())
            },
        );
        running.await?;
        let cancel = async {
            tokio::task::yield_now().await;
            control.cancellation().cancel();
        };
        let outcome = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(task.join(), cancel)
        })
        .await;
        release.send(())?;
        let (result, ()) = outcome?;
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        Ok(())
    }

    #[test]
    fn cancellation_and_expiry_prevent_installation() -> Result<()> {
        let control = ActionControl::new(Duration::from_secs(60))?;
        control.cancellation().cancel();
        let mut installed = false;
        assert!(
            control
                .install(|| {
                    installed = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!installed);
        let expired = ActionControl::new(Duration::from_nanos(1))?;
        std::thread::sleep(Duration::from_millis(1));
        assert!(expired.check().is_err());
        Ok(())
    }
}
