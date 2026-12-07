//! Cooperative checkpoints for bounded filesystem and codec work.
use anyhow::Result;

/// Called between bounded operations. Errors abort the owning operation;
/// callers must never retry a checkpoint failure as an interrupted syscall.
pub type Checkpoint<'a> = dyn FnMut() -> Result<()> + 'a;

#[cfg(feature = "store")]
pub struct CheckedReader<'a, 'b, R> {
    inner: R,
    check: &'a mut Checkpoint<'b>,
}

#[cfg(feature = "store")]
impl<'a, 'b, R> CheckedReader<'a, 'b, R> {
    pub const fn new(inner: R, check: &'a mut Checkpoint<'b>) -> Self {
        Self { inner, check }
    }
}

#[cfg(feature = "store")]
impl<R: std::io::Read> std::io::Read for CheckedReader<'_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        (self.check)().map_err(std::io::Error::other)?;
        let limit = buf.len().min(256 * 1024);
        self.inner.read(&mut buf[..limit])
    }
}

/// Wait for a shared immutable preparation without losing the caller's
/// cancellation or deadline while another action owns its construction.
#[cfg(feature = "store")]
pub fn lock<'a, T>(
    mutex: &'a std::sync::Mutex<T>,
    check: &mut Checkpoint<'_>,
) -> Result<std::sync::MutexGuard<'a, T>> {
    loop {
        check()?;
        match mutex.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                anyhow::bail!("native preparation lock poisoned")
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }
}

#[cfg(all(test, feature = "store"))]
mod tests {
    use super::*;
    use std::{io::Read, sync::Mutex};

    #[test]
    fn cancelled_memo_wait_does_not_wait_for_producer() -> Result<()> {
        let mutex = Mutex::new(1);
        let held = mutex.lock().expect("producer");
        let mut calls = 0;
        let error = lock(&mutex, &mut || {
            calls += 1;
            anyhow::ensure!(calls < 3, "cancelled memo wait");
            Ok(())
        })
        .expect_err("held producer must not block cancellation");
        assert!(error.to_string().contains("cancelled memo wait"));
        drop(held);
        assert_eq!(*lock(&mutex, &mut || Ok(()))?, 1);
        Ok(())
    }

    #[test]
    fn reader_checks_between_bounded_chunks_and_does_not_retry_cancellation() -> Result<()> {
        let data = vec![1; 1024 * 1024];
        let mut calls = 0;
        let mut check = || {
            calls += 1;
            anyhow::ensure!(calls < 3, "cancelled read");
            Ok(())
        };
        let mut reader = CheckedReader::new(data.as_slice(), &mut check);
        let mut output = vec![0; data.len()];
        assert_eq!(reader.read(&mut output)?, 256 * 1024);
        assert_eq!(reader.read(&mut output)?, 256 * 1024);
        let error = reader.read(&mut output).expect_err("third read cancelled");
        assert_ne!(error.kind(), std::io::ErrorKind::Interrupted);
        assert!(error.to_string().contains("cancelled read"));
        Ok(())
    }
}
