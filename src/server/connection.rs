//! Public listener admission and request-boundary lifetime.
use crate::{errors::Result, net::Acceptor};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    io,
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

/// Limits for externally accepted connections, independent of compiler slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionLimits {
    pub max_connections: Option<NonZeroUsize>,
    pub idle_request_timeout_secs: NonZeroU64,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_connections: None,
            idle_request_timeout_secs: NonZeroU64::MIN.saturating_add(29),
        }
    }
}

impl ConnectionLimits {
    // Allow multiple control/observation connections per outstanding job.
    // Shared private executors do not consume public listener slots.
    pub(super) fn capacity(self, execution_capacity: usize) -> usize {
        self.max_connections.map_or_else(
            || {
                execution_capacity
                    .saturating_mul(4)
                    .saturating_add(32)
                    .max(256)
            },
            NonZeroUsize::get,
        )
    }

    pub(super) const fn idle_timeout(self) -> Duration {
        Duration::from_secs(self.idle_request_timeout_secs.get())
    }
}

// The daemon-wide idle clock must be stopped throughout active requests,
// including the response write and dedicated observer lifecycle.
#[derive(Clone)]
pub(super) struct RequestActivity(watch::Sender<usize>);

impl Default for RequestActivity {
    fn default() -> Self {
        let (sender, _) = watch::channel(0);
        Self(sender)
    }
}

impl RequestActivity {
    pub(super) fn begin(&self) -> ActiveRequest {
        self.0.send_if_modified(|count| {
            *count += 1;
            *count == 1
        });
        ActiveRequest(self.0.clone())
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<usize> {
        self.0.subscribe()
    }
}

pub(super) struct ActiveRequest(watch::Sender<usize>);

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.0.send_if_modified(|count| {
            *count -= 1;
            *count == 0
        });
    }
}

pub(super) async fn shutdown_or_inactive(
    mut requests: futures::channel::mpsc::Receiver<super::ServerMessage>,
    mut active: watch::Receiver<usize>,
    timeout: Duration,
) {
    use super::ServerMessage;
    use futures::StreamExt as _;

    loop {
        let idle = *active.borrow() == 0;
        tokio::select! {
            biased;
            message = requests.next() => {
                match message {
                    Some(ServerMessage::Request) => {}
                    Some(ServerMessage::Shutdown) | None => return,
                }
            }
            result = active.changed() => {
                if result.is_err() { return; }
            }
            () = async { tokio::time::sleep(timeout).await }, if idle && !timeout.is_zero() => return,
        }
    }
}

/// A connection consumes its slot until the entire reader/writer task exits.
pub(super) struct Connections {
    tasks: JoinSet<Result<()>>,
    capacity: usize,
}

impl Connections {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            tasks: JoinSet::new(),
            capacity,
        }
    }

    pub(super) async fn serve<A, F>(
        &mut self,
        listener: A,
        mut handler: impl FnMut(A::Socket) -> F,
    ) -> io::Result<()>
    where
        A: Acceptor,
        A::Socket: 'static,
        F: Future<Output = Result<()>> + Send + 'static,
    {
        loop {
            tokio::select! {
                biased;
                Some(outcome) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                    Self::observe(outcome);
                }
                socket = listener.accept(), if self.tasks.len() < self.capacity => {
                    trace!("incoming connection");
                    self.tasks.spawn(handler(socket?));
                }
            }
        }
    }

    fn observe(outcome: std::result::Result<Result<()>, tokio::task::JoinError>) {
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(error)) => debug!("connection ended: {error:#}"),
            Err(error) if error.is_cancelled() => debug!("connection task cancelled: {error}"),
            Err(error) => error!("connection task failed: {error}"),
        }
    }

    pub(super) async fn drain(&mut self) {
        while let Some(outcome) = self.tasks.join_next().await {
            Self::observe(outcome);
        }
    }

    pub(super) async fn abort(&mut self) {
        self.tasks.abort_all();
        self.drain().await;
    }
}

/// Start the deadline only when the handler needs a new top-level request.
/// A partial frame cannot reset it. Active work and queued backpressure
/// retain their own phase deadlines instead.
pub(super) async fn receive_idle<T>(
    requests: &mut mpsc::Receiver<T>,
    timeout: Duration,
    shutdown: &CancellationToken,
) -> Result<Option<T>> {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => Ok(None),
        request = tokio::time::timeout(timeout, requests.recv()) => {
            request.map_err(|_| anyhow::anyhow!("idle request framing deadline exceeded"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn capacity_recovers_and_shutdown_drains_accepted_connections() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut pool = Connections::new(1);
        let (accepted, mut notifications) = mpsc::channel(2);
        let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
        let runner = async {
            tokio::select! {
                result = pool.serve(listener, move |mut socket| {
                    let accepted = accepted.clone();
                    async move {
                        accepted.send(()).await.map_err(|_| anyhow::anyhow!("test receiver closed"))?;
                        let _ = socket.read_u8().await;
                        Ok(())
                    }
                }) => result?,
                _ = shutdown => {}
            }
            pool.drain().await;
            Ok::<_, anyhow::Error>(())
        };
        let clients = async {
            let first = tokio::net::TcpStream::connect(addr).await?;
            assert_eq!(notifications.recv().await, Some(()));
            let second = tokio::net::TcpStream::connect(addr).await?;
            assert!(
                tokio::time::timeout(Duration::from_millis(50), notifications.recv())
                    .await
                    .is_err()
            );
            drop(first);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), notifications.recv()).await?,
                Some(())
            );
            stop.send(())
                .map_err(|()| anyhow::anyhow!("server stopped prematurely"))?;
            drop(second);
            Ok::<_, anyhow::Error>(())
        };
        let (server, clients) = tokio::join!(runner, clients);
        clients?;
        server
    }

    #[tokio::test(start_paused = true)]
    async fn daemon_idle_shutdown_waits_for_active_work_and_full_idle_window() -> Result<()> {
        let activity = RequestActivity::default();
        let (_tx, rx) = futures::channel::mpsc::channel(1);
        let work = activity.begin();
        let task = crate::util::spawn(shutdown_or_inactive(
            rx,
            activity.subscribe(),
            Duration::from_secs(10),
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(100)).await;
        assert!(!task.is_finished());
        drop(work);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        task.await?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn daemon_idle_shutdown_accepts_long_and_disabled_timeouts() -> Result<()> {
        for timeout in [Duration::ZERO, Duration::MAX] {
            let activity = RequestActivity::default();
            let (mut tx, rx) = futures::channel::mpsc::channel(1);
            let task = crate::util::spawn(shutdown_or_inactive(rx, activity.subscribe(), timeout));
            tokio::task::yield_now().await;
            tx.try_send(super::super::ServerMessage::Request)?;
            tokio::task::yield_now().await;
            let work = activity.begin();
            tokio::task::yield_now().await;
            drop(work);
            tokio::task::yield_now().await;
            assert!(!task.is_finished());
            tx.try_send(super::super::ServerMessage::Shutdown)?;
            task.await?;
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn active_work_does_not_spend_the_next_request_budget() -> Result<()> {
        let (tx, mut rx) = mpsc::channel(1);
        let shutdown = CancellationToken::new();
        let limit = Duration::from_secs(1);
        tx.send(1).await?;
        assert_eq!(receive_idle(&mut rx, limit, &shutdown).await?, Some(1));
        tokio::time::advance(Duration::from_secs(120)).await;
        tx.send(2).await?;
        assert_eq!(receive_idle(&mut rx, limit, &shutdown).await?, Some(2));
        assert!(receive_idle(&mut rx, limit, &shutdown).await.is_err());
        shutdown.cancel();
        assert_eq!(receive_idle(&mut rx, limit, &shutdown).await?, None);
        Ok(())
    }
}
