//! Read observation independent of transport and accounting policy.
use std::io::{self, Read};

/// Observe successful reads and failures without changing the reader contract.
///
/// EOF means a successful zero-byte read into a nonempty buffer, not
/// cancellation, a pending asynchronous read or a zero-capacity request.
pub trait ReadObserver {
    fn observed(&mut self, bytes: u64, eof: bool);
    fn failed(&mut self, _error: &io::Error) {}
}

/// A reader whose observer owns the accounting lifetime.
pub struct ObservedReader<R, O> {
    reader: R,
    observer: O,
}

impl<R, O> ObservedReader<R, O> {
    /// Associate a reader with its independent observation state.
    #[must_use = "read observations occur while consuming the returned reader"]
    pub const fn new(reader: R, observer: O) -> Self {
        Self { reader, observer }
    }

    /// Access evidence or configuration owned by the observer.
    #[must_use = "the observer contains transfer evidence"]
    pub const fn observer(&self) -> &O {
        &self.observer
    }

    /// Access mutable observation state without exposing the underlying reader.
    #[must_use = "the observer contains transfer evidence"]
    pub const fn observer_mut(&mut self) -> &mut O {
        &mut self.observer
    }
}

impl<R: Read, O: ReadObserver> Read for ObservedReader<R, O> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.reader.read(buffer) {
            Ok(count) => {
                self.observer
                    .observed(count as u64, count == 0 && !buffer.is_empty());
                Ok(count)
            }
            Err(error) => {
                self.observer.failed(&error);
                Err(error)
            }
        }
    }
}

#[cfg(feature = "async-read")]
impl<R: tokio::io::AsyncRead + Unpin, O: ReadObserver + Unpin> tokio::io::AsyncRead
    for ObservedReader<R, O>
{
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::{pin::Pin, task::Poll};
        let this = self.get_mut();
        let before = buffer.filled().len();
        let nonempty = buffer.remaining() > 0;
        match Pin::new(&mut this.reader).poll_read(cx, buffer) {
            Poll::Ready(Ok(())) => {
                let count = buffer.filled().len() - before;
                this.observer.observed(count as u64, count == 0 && nonempty);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                this.observer.failed(&error);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Read(u64, bool),
        Error(io::ErrorKind),
    }

    #[derive(Default)]
    struct Evidence(Vec<Event>);

    impl ReadObserver for Evidence {
        fn observed(&mut self, bytes: u64, eof: bool) {
            self.0.push(Event::Read(bytes, eof));
        }

        fn failed(&mut self, error: &io::Error) {
            self.0.push(Event::Error(error.kind()));
        }
    }

    #[test]
    fn sync_reader_distinguishes_empty_request_eof_and_failure() -> io::Result<()> {
        struct Interrupted;
        impl Read for Interrupted {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::Interrupted.into())
            }
        }

        let mut reader = ObservedReader::new(&b"abc"[..], Evidence::default());
        assert_eq!(reader.read(&mut [])?, 0);
        let mut bytes = [0; 3];
        reader.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"abc");
        assert_eq!(reader.read(&mut [0])?, 0);
        assert_eq!(
            reader.observer().0,
            [
                Event::Read(0, false),
                Event::Read(3, false),
                Event::Read(0, true)
            ]
        );
        let mut failed = ObservedReader::new(Interrupted, Evidence::default());
        assert_eq!(
            failed.read(&mut bytes).err().map(|error| error.kind()),
            Some(io::ErrorKind::Interrupted)
        );
        assert_eq!(
            failed.observer().0,
            [Event::Error(io::ErrorKind::Interrupted)]
        );
        Ok(())
    }

    #[cfg(feature = "async-read")]
    #[tokio::test]
    async fn async_reader_counts_only_new_bytes_and_never_treats_pending_as_eof() -> io::Result<()>
    {
        use std::{
            pin::Pin,
            task::{Context, Poll, Waker},
        };
        use tokio::io::{AsyncRead, AsyncWriteExt as _, ReadBuf};

        struct Failed;
        impl AsyncRead for Failed {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }

        let (mut writer, source) = tokio::io::duplex(16);
        let mut reader = ObservedReader::new(source, Evidence::default());
        let mut cx = Context::from_waker(Waker::noop());
        let mut bytes = [0; 4];
        let mut buffer = ReadBuf::new(&mut bytes);
        buffer.put_slice(b"x");
        assert!(
            Pin::new(&mut reader)
                .poll_read(&mut cx, &mut buffer)
                .is_pending()
        );
        assert!(reader.observer().0.is_empty());
        writer.write_all(b"abc").await?;
        assert!(matches!(
            Pin::new(&mut reader).poll_read(&mut cx, &mut buffer),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buffer.filled(), b"xabc");
        assert!(matches!(
            Pin::new(&mut reader).poll_read(&mut cx, &mut buffer),
            Poll::Ready(Ok(()))
        ));
        drop(writer);
        buffer.clear();
        assert!(matches!(
            Pin::new(&mut reader).poll_read(&mut cx, &mut buffer),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            reader.observer().0,
            [
                Event::Read(3, false),
                Event::Read(0, false),
                Event::Read(0, true)
            ]
        );

        let mut failed = ObservedReader::new(Failed, Evidence::default());
        assert!(
            matches!(Pin::new(&mut failed).poll_read(&mut cx, &mut buffer), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset)
        );
        assert_eq!(
            failed.observer().0,
            [Event::Error(io::ErrorKind::ConnectionReset)]
        );
        Ok(())
    }
}
