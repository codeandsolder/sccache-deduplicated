//! FIFO lanes with bounded data admission and guaranteed cancellation capacity.
//! Each canceled request transfers its existing call credit to its cancel frame;
//! it cannot generate an unbounded queue by repeatedly canceling and reopening.
use super::wire::Frame;
use std::{io, sync::Arc};
use tokio::sync::{Semaphore, mpsc};

// A frame credit is exactly one reserved slot, transferred between a caller
// and the writer. It has no borrowed acquisition state.
pub(super) struct Credit(Arc<Semaphore>);
impl Credit {
    pub async fn acquire(pool: &Arc<Semaphore>) -> Result<Self, tokio::sync::AcquireError> {
        pool.acquire().await?.forget();
        Ok(Self(Arc::clone(pool)))
    }

    fn try_acquire(pool: &Arc<Semaphore>) -> Result<Self, tokio::sync::TryAcquireError> {
        pool.try_acquire()?.forget();
        Ok(Self(Arc::clone(pool)))
    }
}
impl Drop for Credit {
    fn drop(&mut self) {
        self.0.add_permits(1);
    }
}

pub(super) struct QueuedFrame {
    pub frame: Frame,
    _credit: Option<Credit>,
}

impl From<Frame> for QueuedFrame {
    fn from(frame: Frame) -> Self {
        Self {
            frame,
            _credit: None,
        }
    }
}

pub(super) struct FrameQueue {
    sender: mpsc::UnboundedSender<QueuedFrame>,
    capacity: Arc<Semaphore>,
}

impl FrameQueue {
    pub fn new(depth: usize) -> (Self, mpsc::UnboundedReceiver<QueuedFrame>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        (
            Self {
                sender,
                capacity: Arc::new(Semaphore::new(depth)),
            },
            receiver,
        )
    }

    pub async fn reserve(&self) -> Result<Credit, tokio::sync::AcquireError> {
        Credit::acquire(&self.capacity).await
    }

    pub fn enqueue(&self, frame: Frame, credit: Credit) -> io::Result<()> {
        self.sender
            .send(QueuedFrame {
                frame,
                _credit: Some(credit),
            })
            .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "mesh connection closed"))
    }

    pub fn try_send(&self, frame: Frame) -> io::Result<()> {
        let credit = Credit::try_acquire(&self.capacity)
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "mesh queue full"))?;
        self.enqueue(frame, credit)
    }

    pub async fn send(&self, frame: Frame) -> io::Result<()> {
        let credit = self.reserve().await.map_err(io::Error::other)?;
        self.enqueue(frame, credit)
    }
}
