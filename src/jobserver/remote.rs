//! One authenticated, private socket per credential-isolated executor.
//! No daemon jobserver file descriptor is exposed to compiler subprocesses.
use super::Client;
use anyhow::{Context, Result, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{mpsc, oneshot},
};

const ACQUIRE: u8 = 1;
const GRANTED: u8 = 2;
const RELEASE: u8 = 3;
const CANCEL: u8 = 4;
const CANCELLED: u8 = 5;

// A one-byte read is cancellation safe. EOF is distinct from a message.
async fn read_message(stream: &mut UnixStream) -> Result<Option<u8>> {
    let mut message = [0];
    Ok((stream.read(&mut message).await? != 0).then_some(message[0]))
}

pub struct RemotePermit {
    // Dropping the sender releases the grant even when a command is cancelled.
    _release: oneshot::Sender<()>,
}

#[derive(Clone)]
pub struct RemoteClient {
    requests: mpsc::Sender<oneshot::Sender<RemotePermit>>,
}

impl RemoteClient {
    pub(crate) fn new(stream: std::os::unix::net::UnixStream) -> Result<Self> {
        stream.set_nonblocking(true)?;
        let stream = UnixStream::from_std(stream)?;
        let (requests, receiver) = mpsc::channel(1);
        // The task exits when the final client is dropped, or on socket failure.
        tokio::spawn(async move {
            if let Err(error) = client_loop(stream, receiver).await {
                log::debug!("private compiler permit connection closed: {error:#}");
            }
        });
        Ok(Self { requests })
    }

    pub(crate) async fn acquire(&self) -> Result<RemotePermit> {
        let (send, receive) = oneshot::channel();
        self.requests
            .send(send)
            .await
            .context("compiler permit broker closed")?;
        receive.await.context("compiler permit grant lost")
    }
}

async fn client_loop(
    mut stream: UnixStream,
    mut requests: mpsc::Receiver<oneshot::Sender<RemotePermit>>,
) -> Result<()> {
    while let Some(mut request) = requests.recv().await {
        // Cancellation before the request was serviced does not consume a grant.
        if request.is_closed() {
            continue;
        }
        stream.write_u8(ACQUIRE).await?;
        let granted = tokio::select! {
            biased;
            () = request.closed() => false,
            message = read_message(&mut stream) => {
                ensure!(message? == Some(GRANTED), "invalid compiler permit grant");
                true
            }
        };
        if !granted {
            stream.write_u8(CANCEL).await?;
            // The broker may have acquired a token and sent GRANTED just
            // before receiving CANCEL. Consume that response too; the
            // cancellation acknowledgement is the actual reuse barrier.
            let mut response = read_message(&mut stream).await?;
            if response == Some(GRANTED) {
                response = read_message(&mut stream).await?;
            }
            ensure!(
                response == Some(CANCELLED),
                "invalid compiler permit cancellation acknowledgement"
            );
            continue;
        }
        let (release, released) = oneshot::channel();
        // On a cancelled acquisition the permit is immediately dropped.
        drop(request.send(RemotePermit { _release: release }));
        let _ = released.await;
        stream.write_u8(RELEASE).await?;
    }
    Ok(())
}

pub async fn serve(stream: std::os::unix::net::UnixStream, client: Client) -> Result<()> {
    serve_with(stream, || client.acquire()).await
}

/// A separate budget for local preparation, not for compiler subprocesses.
#[cfg(feature = "dist-client")]
pub async fn serve_preparation(
    stream: std::os::unix::net::UnixStream,
    permits: std::sync::Arc<tokio::sync::Semaphore>,
) -> Result<()> {
    serve_with(stream, || async { Ok(permits.acquire().await?) }).await
}

async fn serve_with<T, F: Future<Output = Result<T>>>(
    stream: std::os::unix::net::UnixStream,
    mut acquire: impl FnMut() -> F,
) -> Result<()> {
    stream.set_nonblocking(true)?;
    let mut stream = UnixStream::from_std(stream)?;
    loop {
        let Some(message) = read_message(&mut stream).await? else {
            return Ok(());
        };
        ensure!(message == ACQUIRE, "invalid compiler permit request");
        // A cancelled or disconnected executor must leave the admission
        // queue even when a running compiler holds every available permit.
        let token = tokio::select! {
            message = read_message(&mut stream) => {
                match message? {
                    None => return Ok(()),
                    Some(CANCEL) => {
                        stream.write_u8(CANCELLED).await?;
                        continue;
                    }
                    _ => anyhow::bail!("unexpected pending compiler permit message"),
                }
            }
            result = acquire() => result?,
        };
        stream.write_u8(GRANTED).await?;
        let message = read_message(&mut stream).await?;
        drop(token);
        match message {
            None => return Ok(()),
            Some(RELEASE) => {}
            Some(CANCEL) => stream.write_u8(CANCELLED).await?,
            _ => anyhow::bail!("invalid compiler permit release"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::net::UnixStream as StdStream, time::Duration};

    #[tokio::test]
    async fn client_cancels_pending_grant_and_reuses_connection_after_race() -> Result<()> {
        for raced_grant in [false, true] {
            let (socket, peer) = StdStream::pair()?;
            peer.set_nonblocking(true)?;
            let mut peer = UnixStream::from_std(peer)?;
            let client = RemoteClient::new(socket)?;
            let mut request = Box::pin(client.acquire());
            tokio::select! {
                message = tokio::time::timeout(Duration::from_secs(5), peer.read_u8()) => assert_eq!(message??, ACQUIRE),
                result = &mut request => anyhow::bail!("request completed without grant: {}", result.is_ok()),
            }
            drop(request);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), peer.read_u8()).await??,
                CANCEL
            );
            if raced_grant {
                peer.write_u8(GRANTED).await?;
            }
            peer.write_u8(CANCELLED).await?;
            let mut next = Box::pin(client.acquire());
            tokio::select! {
                message = tokio::time::timeout(Duration::from_secs(5), peer.read_u8()) => assert_eq!(message??, ACQUIRE),
                result = &mut next => anyhow::bail!("request completed before next grant: {}", result.is_ok()),
            }
            peer.write_u8(GRANTED).await?;
            let permit = tokio::time::timeout(Duration::from_secs(5), next).await??;
            drop(permit);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), peer.read_u8()).await??,
                RELEASE
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn broker_cancels_before_or_after_grant_without_consuming_permit() -> Result<()> {
        let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let held = permits.acquire().await?;
        let (socket, peer) = StdStream::pair()?;
        socket.set_nonblocking(true)?;
        let mut socket = UnixStream::from_std(socket)?;
        let broker_permits = permits.clone();
        let broker = crate::util::spawn(async move {
            serve_with(peer, || async { Ok(broker_permits.acquire().await?) }).await
        });
        socket.write_u8(ACQUIRE).await?;
        socket.write_u8(CANCEL).await?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), socket.read_u8()).await??,
            CANCELLED
        );
        assert_eq!(permits.available_permits(), 0);
        drop(held);
        socket.write_u8(ACQUIRE).await?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), socket.read_u8()).await??,
            GRANTED
        );
        assert_eq!(permits.available_permits(), 0);
        socket.write_u8(CANCEL).await?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), socket.read_u8()).await??,
            CANCELLED
        );
        assert_eq!(permits.available_permits(), 1);
        drop(socket);
        tokio::time::timeout(Duration::from_secs(5), broker).await???;
        Ok(())
    }

    #[tokio::test]
    async fn disconnected_executor_cannot_leak_a_cpu_permit() -> Result<()> {
        let cpu = Client::new_num(1);
        let (socket, peer) = StdStream::pair()?;
        socket.set_nonblocking(true)?;
        let mut socket = UnixStream::from_std(socket)?;
        let broker = crate::util::spawn(serve(peer, cpu.clone()));
        socket.write_u8(ACQUIRE).await?;
        assert_eq!(socket.read_u8().await?, GRANTED);
        drop(socket);
        tokio::time::timeout(Duration::from_secs(5), broker).await???;
        drop(tokio::time::timeout(Duration::from_secs(5), cpu.acquire()).await??);
        // Disconnection before a grant is also bounded by EOF, not by the
        // running compiler's remaining duration.
        let held = cpu.acquire().await?;
        let (socket, peer) = StdStream::pair()?;
        socket.set_nonblocking(true)?;
        let mut socket = UnixStream::from_std(socket)?;
        let broker = crate::util::spawn(serve(peer, cpu.clone()));
        socket.write_u8(ACQUIRE).await?;
        drop(socket);
        tokio::time::timeout(Duration::from_secs(5), broker).await???;
        drop(held);
        drop(tokio::time::timeout(Duration::from_secs(5), cpu.acquire()).await??);
        Ok(())
    }

    #[cfg(feature = "dist-client")]
    #[tokio::test]
    async fn preparation_is_independent_of_outstanding_remote_jobs_and_compiler_permits()
    -> Result<()> {
        let preparation = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let cpu = Client::new_num(1);
        let (a, a_peer) = StdStream::pair()?;
        let (b, b_peer) = StdStream::pair()?;
        let broker_a = crate::util::spawn(serve_preparation(a_peer, preparation.clone()));
        let broker_b = crate::util::spawn(serve_preparation(b_peer, preparation.clone()));
        let a = RemoteClient::new(a)?;
        let b = RemoteClient::new(b)?;

        let first = a.acquire().await?;
        // A preparation can spawn a real compiler child while the independent
        // preparation permit is held, without consuming its own CPU token.
        let child = tokio::time::timeout(Duration::from_secs(5), cpu.acquire()).await??;
        let mut waiting = Box::pin(b.acquire());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut waiting)
                .await
                .is_err()
        );
        // A retains its connection (and outstanding executor) while waiting
        // remotely, but B can now prepare, even while the CPU token is held.
        drop(first);
        let second = tokio::time::timeout(Duration::from_secs(5), waiting).await??;
        drop(child);
        let mut resumed = Box::pin(a.acquire());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut resumed)
                .await
                .is_err()
        );
        drop(second);
        let first = tokio::time::timeout(Duration::from_secs(5), resumed).await??;
        drop(first);
        drop(a);
        drop(b);
        tokio::time::timeout(Duration::from_secs(5), broker_a).await???;
        tokio::time::timeout(Duration::from_secs(5), broker_b).await???;
        assert_eq!(preparation.available_permits(), 1);
        Ok(())
    }

    #[cfg(feature = "dist-client")]
    #[tokio::test]
    async fn preparation_permit_is_released_when_executor_disconnects() -> Result<()> {
        let preparation = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let (socket, peer) = StdStream::pair()?;
        socket.set_nonblocking(true)?;
        let mut socket = UnixStream::from_std(socket)?;
        let broker = crate::util::spawn(serve_preparation(peer, preparation.clone()));
        socket.write_u8(ACQUIRE).await?;
        assert_eq!(socket.read_u8().await?, GRANTED);
        assert_eq!(preparation.available_permits(), 0);
        drop(socket);
        tokio::time::timeout(Duration::from_secs(5), broker).await???;
        assert_eq!(preparation.available_permits(), 1);

        // A dead executor must also leave the pending preparation queue.
        let held = preparation.acquire().await?;
        let (socket, peer) = StdStream::pair()?;
        socket.set_nonblocking(true)?;
        let mut socket = UnixStream::from_std(socket)?;
        let broker = crate::util::spawn(serve_preparation(peer, preparation.clone()));
        socket.write_u8(ACQUIRE).await?;
        drop(socket);
        tokio::time::timeout(Duration::from_secs(5), broker).await???;
        drop(held);
        assert_eq!(preparation.available_permits(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn independent_executors_share_physical_permits_and_release_on_exit() -> Result<()> {
        let cpu = Client::new_num(1);
        let (a, a_peer) = StdStream::pair()?;
        let (b, b_peer) = StdStream::pair()?;
        let broker_a = crate::util::spawn(serve(a_peer, cpu.clone()));
        let broker_b = crate::util::spawn(serve(b_peer, cpu));
        let a = RemoteClient::new(a)?;
        let b = RemoteClient::new(b)?;
        let held = a.acquire().await?;
        // A second executor can exist while A runs but cannot start a second
        // physical compiler until the first grant has been returned.
        let mut waiting = Box::pin(b.acquire());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut waiting)
                .await
                .is_err()
        );
        drop(held);
        let grant = tokio::time::timeout(Duration::from_secs(5), waiting).await??;
        // A cancelled pending request must not leak the next token.
        assert!(
            tokio::time::timeout(Duration::from_millis(20), a.acquire())
                .await
                .is_err()
        );
        drop(grant);
        let grant = tokio::time::timeout(Duration::from_secs(5), a.acquire()).await??;
        drop(grant);
        drop(a);
        drop(b);
        tokio::time::timeout(Duration::from_secs(5), broker_a).await???;
        tokio::time::timeout(Duration::from_secs(5), broker_b).await???;
        Ok(())
    }
}
