//! FIFO lanes with bounded data admission and guaranteed cancellation capacity.
//! Each canceled request transfers its existing call credit to its cancel frame;
//! it cannot generate an unbounded queue by repeatedly canceling and reopening.
use super::wire::Frame;
use std::{io, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

pub(super) struct QueuedFrame {
    pub frame: Frame,
    _credit: Option<OwnedSemaphorePermit>,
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

    pub async fn reserve(&self) -> Result<OwnedSemaphorePermit, tokio::sync::AcquireError> {
        Arc::clone(&self.capacity).acquire_owned().await
    }

    pub fn enqueue(&self, frame: Frame, credit: OwnedSemaphorePermit) -> io::Result<()> {
        self.sender
            .send(QueuedFrame {
                frame,
                _credit: Some(credit),
            })
            .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "mesh connection closed"))
    }

    pub fn try_send(&self, frame: Frame) -> io::Result<()> {
        let credit = Arc::clone(&self.capacity)
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "mesh queue full"))?;
        self.enqueue(frame, credit)
    }

    pub async fn send(&self, frame: Frame) -> io::Result<()> {
        let credit = self.reserve().await.map_err(io::Error::other)?;
        self.enqueue(frame, credit)
    }
}
