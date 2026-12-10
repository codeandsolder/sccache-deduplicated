//! Read complete metadata without trusting a file size or stream size hint.
//! Prefix reads, framed messages and streamed bulk artifacts are different
//! contracts and must not silently truncate through this interface.

use std::{
    fmt,
    fs::{File, OpenOptions},
    io::{self, Read},
    path::Path,
};

#[derive(Debug)]
pub enum ReadError {
    Io(io::Error),
    LimitExceeded(u64),
}

impl fmt::Display for ReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => fmt::Display::fmt(error, formatter),
            Self::LimitExceeded(limit) => write!(formatter, "metadata exceeds {limit} bytes"),
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::LimitExceeded(_) => None,
        }
    }
}

impl From<io::Error> for ReadError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Open a regular metadata file, following intentional filesystem aliases.
///
/// Check the type of the opened descriptor rather than trusting a prior
/// pathname probe. On Unix a substituted FIFO must not wait for a writer.
/// # Errors
/// Filesystem access failure or an opened object that is not a regular file.
pub fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "metadata input is not a regular file",
        ));
    }
    Ok(file)
}

/// Open an optional regular file. Only a genuinely absent final name is
/// optional; a dangling alias or an unreadable object is not absence.
/// # Errors
/// Filesystem inspection or regular-file opening errors.
pub fn open_optional_regular(path: &Path) -> io::Result<Option<File>> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => open_regular(path).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Read to EOF, rejecting oversized input rather than returning a prefix.
///
/// # Errors
/// Returns an original read error or a size-limit rejection.
pub fn read(reader: impl Read, limit: u64) -> Result<Vec<u8>, ReadError> {
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(ReadError::LimitExceeded(limit));
    }
    Ok(bytes)
}

/// Read an entire open file positioned at its beginning.
///
/// A size check avoids allocating for a file already known to be too large.
/// The actual read is still bounded, even if its length changes.
///
/// # Errors
/// Returns an original metadata/read error or a size-limit rejection.
pub fn read_file(file: File, limit: u64) -> Result<Vec<u8>, ReadError> {
    if file.metadata()?.len() > limit {
        return Err(ReadError::LimitExceeded(limit));
    }
    read(file, limit)
}

/// Collect an asynchronous byte stream with the caller's own error type.
///
/// # Errors
/// Returns the original stream error or the supplied size-limit error.
#[cfg(feature = "async")]
pub async fn collect<E>(
    stream: impl futures::Stream<Item = Result<bytes::Bytes, E>>,
    limit: usize,
    oversized: impl FnOnce() -> E,
) -> Result<Vec<u8>, E> {
    use futures::StreamExt as _;
    let mut data = Vec::new();
    let mut stream = std::pin::pin!(stream);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if chunk.len() > limit.saturating_sub(data.len()) {
            return Err(oversized());
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_boundary_and_one_byte_overflow_probe() -> Result<(), ReadError> {
        assert_eq!(read(&b"abc"[..], 3)?, b"abc");
        assert_eq!(read(&b"abc"[..], u64::MAX)?, b"abc");
        assert_eq!(read(&b""[..], 0)?, b"");
        let mut input = &b"abcdef"[..];
        assert!(matches!(
            read(&mut input, 3),
            Err(ReadError::LimitExceeded(3))
        ));
        assert_eq!(input, b"ef");
        assert!(matches!(
            read(&b"x"[..], 0),
            Err(ReadError::LimitExceeded(0))
        ));
        Ok(())
    }

    #[test]
    fn interrupted_and_failed_reads_preserve_stream_semantics() -> Result<(), ReadError> {
        struct InterruptedOnce(bool);
        impl Read for InterruptedOnce {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if !self.0 {
                    self.0 = true;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                b"ok".as_slice().read(buffer)
            }
        }
        struct Fails;
        impl Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
        let reader = InterruptedOnce(false).take(2);
        assert_eq!(read(reader, 2)?, b"ok");
        assert!(
            matches!(read(Fails, 4), Err(ReadError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied)
        );
        Ok(())
    }
}
