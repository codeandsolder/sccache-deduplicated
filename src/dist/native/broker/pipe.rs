//! Bounded byte stream between the Tokio IPC request handler and the
//! blocking native HTTP transaction. No temporary files are involved.

use std::{
    io::{self, Cursor, Read, Write},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use tokio::{runtime::Handle, sync::mpsc};

use crate::{
    client::ServerConnection,
    protocol::{TransferReply, TransferRequest},
};

use super::NativeDescriptors;
use crate::dist::native::action::{ActionControl, ActionTask};

type Sender = mpsc::Sender<Bytes>;
type Receiver = mpsc::Receiver<Bytes>;

fn io_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{error:#}"))
}

#[derive(Clone)]
struct Deadline {
    handle: Handle,
    control: ActionControl,
}

impl Deadline {
    fn remaining(&self) -> io::Result<Duration> {
        self.control.remaining().map_err(io_error)
    }

    fn wait<T>(&self, work: impl std::future::Future<Output = Result<T>>) -> io::Result<T> {
        self.handle
            .block_on(self.control.run(work))
            .map_err(io_error)
    }
}

struct Reader {
    incoming: Receiver,
    bytes: Cursor<Bytes>,
    deadline: Deadline,
}

impl Read for Reader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.deadline.remaining()?;
        let count = self.bytes.read(output)?;
        if count != 0 || output.is_empty() {
            return Ok(count);
        }
        let next = self
            .deadline
            .wait(async { Ok(self.incoming.recv().await) })?;
        match next {
            Some(bytes) => {
                self.bytes = Cursor::new(bytes);
                self.bytes.read(output)
            }
            None => Ok(0),
        }
    }
}

#[derive(Clone)]
struct SharedReader(Arc<Mutex<Reader>>);

impl Read for SharedReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.0.lock().map_err(io_error)?.read(output)
    }
}

pub struct DaemonStream {
    reader: SharedReader,
    outgoing: Sender,
    deadline: Deadline,
    chunk_bytes: usize,
    descriptors: Option<Arc<NativeDescriptors>>,
}

impl DaemonStream {
    pub(super) fn action(&self) -> ActionControl {
        self.deadline.control.clone()
    }

    pub const fn chunk_bytes(&self) -> usize {
        self.chunk_bytes
    }

    pub(super) fn descriptors(&self) -> Option<&NativeDescriptors> {
        self.descriptors.as_deref()
    }

    pub fn blob_reader(&self, size: u64) -> impl Read + Send + 'static {
        self.reader.clone().take(size)
    }
}

impl Read for DaemonStream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reader.read(output)
    }
}

pub(super) trait OwnedSink: Write {
    fn send_owned(&mut self, bytes: Bytes) -> io::Result<()>;
}

impl OwnedSink for DaemonStream {
    fn send_owned(&mut self, mut bytes: Bytes) -> io::Result<()> {
        self.deadline.wait(async {
            while !bytes.is_empty() {
                let chunk = bytes.split_to(bytes.len().min(self.chunk_bytes));
                self.outgoing.send(chunk).await.map_err(io_error)?;
            }
            Ok(())
        })
    }
}

impl Write for DaemonStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(self.chunk_bytes);
        if count == 0 {
            return Ok(0);
        }
        self.send_owned(Bytes::copy_from_slice(&bytes[..count]))?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The async half of a single scoped native transaction. Dropping either
/// end unblocks its peer; all waits also have the action deadline.
pub struct NativeExchange {
    incoming: Receiver,
    outgoing: Option<Sender>,
    control: ActionControl,
    task: Option<ActionTask<()>>,
    chunk_bytes: usize,
}

impl NativeExchange {
    pub fn start(
        chunk_bytes: usize,
        timeout: Duration,
        descriptors: Option<Arc<NativeDescriptors>>,
        operation: impl FnOnce(DaemonStream) -> Result<()> + Send + 'static,
    ) -> Result<Self> {
        ensure!(
            chunk_bytes > 0 && !timeout.is_zero(),
            "invalid native stream limits"
        );
        let control = ActionControl::new(timeout)?;
        let deadline = Deadline {
            handle: Handle::current(),
            control: control.clone(),
        };
        // A bounded transport queue, not a staging cache.
        let (outgoing, reader) = mpsc::channel(2);
        let (writer, incoming) = mpsc::channel(2);
        let stream = DaemonStream {
            reader: SharedReader(Arc::new(Mutex::new(Reader {
                incoming: reader,
                bytes: Cursor::new(Bytes::new()),
                deadline: deadline.clone(),
            }))),
            outgoing: writer,
            deadline,
            chunk_bytes,
            descriptors,
        };
        let task = ActionTask::spawn(&Handle::current(), control.clone(), move || {
            operation(stream)
        });
        Ok(Self {
            incoming,
            outgoing: Some(outgoing),
            control,
            task: Some(task),
            chunk_bytes,
        })
    }

    pub async fn write(&mut self, bytes: Bytes) -> Result<()> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= self.chunk_bytes,
            "invalid native stream chunk"
        );
        let outgoing = self
            .outgoing
            .as_ref()
            .context("native action input closed")?;
        if self
            .control
            .run(async { Ok(outgoing.send(bytes).await) })
            .await?
            .is_err()
        {
            self.incoming.close();
            self.join().await?;
            anyhow::bail!("native daemon stopped reading input");
        }
        Ok(())
    }

    pub(crate) fn remaining(&self) -> Duration {
        self.control.remaining().unwrap_or_default()
    }

    pub async fn read(&mut self) -> Result<Bytes> {
        if let Some(bytes) = self
            .control
            .run(async { Ok(self.incoming.recv().await) })
            .await?
        {
            return Ok(bytes);
        }
        self.join().await?;
        anyhow::bail!("native daemon closed the action stream");
    }

    async fn join(&mut self) -> Result<()> {
        if let Some(task) = &mut self.task {
            task.join().await?;
            self.task.take();
        }
        Ok(())
    }

    pub async fn finish(mut self) -> Result<()> {
        self.incoming.close();
        self.outgoing.take();
        self.join().await
    }
}

impl Drop for NativeExchange {
    fn drop(&mut self) {
        self.control.cancellation().cancel();
        self.incoming.close();
        self.outgoing.take();
        // ActionTask retains responsibility for actor supervision.
    }
}

pub(super) struct CallerStream<'a> {
    connection: &'a mut ServerConnection,
    chunk_bytes: usize,
    bytes: Cursor<Bytes>,
    descriptors: Option<Arc<NativeDescriptors>>,
    action: ActionControl,
}

impl<'a> CallerStream<'a> {
    pub(super) const fn chunk_bytes(&self) -> usize {
        self.chunk_bytes
    }

    pub(super) const fn new(
        connection: &'a mut ServerConnection,
        chunk_bytes: usize,
        descriptors: Option<Arc<NativeDescriptors>>,
        action: ActionControl,
    ) -> Self {
        Self {
            connection,
            chunk_bytes,
            bytes: Cursor::new(Bytes::new()),
            descriptors,
            action,
        }
    }

    pub(super) const fn action(&self) -> &ActionControl {
        &self.action
    }

    pub(super) fn descriptors(&self) -> Option<&NativeDescriptors> {
        self.descriptors.as_deref()
    }
}

impl Read for CallerStream<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.bytes.read(output)?;
        if count != 0 || output.is_empty() {
            return Ok(count);
        }
        let response = self
            .connection
            .transfer(TransferRequest::NativeRead)
            .map_err(io_error)?;
        let TransferReply::Chunk(chunk) = response else {
            return Err(io_error("unexpected native stream response"));
        };
        if chunk.is_empty() || chunk.len() > self.chunk_bytes {
            return Err(io_error("invalid native stream response length"));
        }
        self.bytes = Cursor::new(chunk);
        self.bytes.read(output)
    }
}

impl OwnedSink for CallerStream<'_> {
    fn send_owned(&mut self, mut bytes: Bytes) -> io::Result<()> {
        while !bytes.is_empty() {
            let chunk = bytes.split_to(bytes.len().min(self.chunk_bytes));
            let response = self
                .connection
                .transfer(TransferRequest::NativeWrite(chunk))
                .map_err(io_error)?;
            if !matches!(response, TransferReply::Ack) {
                return Err(io_error("unexpected native stream write response"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
impl OwnedSink for Vec<u8> {
    fn send_owned(&mut self, bytes: Bytes) -> io::Result<()> {
        self.extend_from_slice(&bytes);
        Ok(())
    }
}

impl Write for CallerStream<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.chunk_bytes.min(bytes.len());
        if count == 0 {
            return Ok(0);
        }
        self.send_owned(Bytes::copy_from_slice(&bytes[..count]))?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bounded_stream_finishes_after_duplex_transfer() -> Result<()> {
        let mut exchange = NativeExchange::start(3, Duration::from_secs(2), None, |mut stream| {
            let mut bytes = [0; 6];
            stream.read_exact(&mut bytes)?;
            bytes.reverse();
            stream.write_all(&bytes)?;
            Ok(())
        })?;
        assert!(exchange.write(Bytes::new()).await.is_err());
        assert!(exchange.write(vec![0; 4].into()).await.is_err());
        exchange.write(Bytes::from_static(b"abc")).await?;
        exchange.write(Bytes::from_static(b"def")).await?;
        let mut output = exchange.read().await?.to_vec();
        output.extend(exchange.read().await?);
        assert_eq!(output, b"fedcba");
        exchange.finish().await
    }

    #[tokio::test]
    async fn cancelled_exchange_interrupts_pending_read_and_backpressured_write() -> Result<()> {
        for write in [false, true] {
            let (started, running) = tokio::sync::oneshot::channel();
            let (release, blocked) = std::sync::mpsc::channel();
            let mut exchange =
                NativeExchange::start(8, Duration::from_secs(30), None, move |_stream| {
                    started
                        .send(())
                        .map_err(|()| anyhow::anyhow!("test owner missing"))?;
                    blocked.recv_timeout(Duration::from_secs(5))?;
                    Ok(())
                })?;
            running.await?;
            if write {
                exchange.write(Bytes::from_static(&[1])).await?;
                exchange.write(Bytes::from_static(&[2])).await?;
            }
            let control = exchange.control.clone();
            let cancel = async {
                tokio::task::yield_now().await;
                control.cancellation().cancel();
            };
            let operation = async {
                if write {
                    exchange.write(Bytes::from_static(&[3])).await
                } else {
                    exchange.read().await.map(drop)
                }
            };
            let outcome = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(operation, cancel)
            })
            .await;
            release.send(())?;
            let (result, ()) = outcome?;
            assert!(result.unwrap_err().to_string().contains("cancelled"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn premature_finish_unblocks_reader() -> Result<()> {
        let exchange = NativeExchange::start(8, Duration::from_secs(2), None, |mut stream| {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            Ok(())
        })?;
        let error = exchange.finish().await;
        assert!(error.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn actor_error_propagates_without_raw_payload() -> Result<()> {
        let mut exchange = NativeExchange::start(8, Duration::from_secs(2), None, |_| {
            anyhow::bail!("actor failed")
        })?;
        let error = exchange.read().await;
        assert!(error.is_err_and(|error| error.to_string() == "actor failed"));
        Ok(())
    }
}
