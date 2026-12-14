//! Private, retryable destinations for verified result content.
use crate::build_runtime::{BlobDestinationError, BlobEncoding, BlobRef, transfer_native_blob};
use anyhow::{Context, Result};
use sccache_build::process_spawn::ProtectedFile;
#[cfg(feature = "dist-client")]
use std::{io::Seek, sync::Mutex};
use std::{
    io::{self, Read, Write},
    sync::Arc,
};

#[cfg(feature = "dist-client")]
const MEMORY_LIMIT: u64 = 1 << 20;

#[derive(Clone)]
pub(super) enum ResultTarget {
    File(Arc<ProtectedFile>),
    #[cfg(feature = "dist-client")]
    Memory(Arc<Mutex<Vec<u8>>>),
}

impl ResultTarget {
    pub(super) fn from_file(file: ProtectedFile) -> Self {
        Self::File(Arc::new(file))
    }

    pub(super) fn temporary() -> Result<Self> {
        Ok(Self::from_file(
            ProtectedFile::open(tempfile::tempfile).context(BlobDestinationError)?,
        ))
    }

    #[cfg(feature = "dist-client")]
    pub(super) fn buffered(blob: BlobRef) -> Result<Self> {
        if blob.size > MEMORY_LIMIT {
            return Self::temporary();
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(usize::try_from(blob.size)?)
            .context(BlobDestinationError)?;
        Ok(Self::Memory(Arc::new(Mutex::new(bytes))))
    }

    pub(super) fn into_file(self) -> Result<Arc<ProtectedFile>> {
        match self {
            Self::File(file) => Ok(file),
            #[cfg(feature = "dist-client")]
            Self::Memory(_) => anyhow::bail!("result target is not a descriptor"),
        }
    }

    #[cfg(feature = "dist-client")]
    pub(super) fn as_file(&self) -> Option<&ProtectedFile> {
        match self {
            Self::File(file) => Some(file),
            Self::Memory(_) => None,
        }
    }

    pub(super) fn reset(&self) -> Result<()> {
        match self {
            Self::File(file) => super::reset_file(file),
            #[cfg(feature = "dist-client")]
            Self::Memory(bytes) => {
                bytes
                    .lock()
                    .map_err(|_| io::Error::other("result buffer poisoned"))
                    .context(BlobDestinationError)?
                    .clear();
                Ok(())
            }
        }
    }

    pub(super) fn transfer(
        &self,
        reader: impl Read,
        encoding: BlobEncoding,
        blob: BlobRef,
    ) -> Result<()> {
        self.reset()?;
        transfer_native_blob(reader, io::sink(), self.clone(), blob, encoding)
    }

    #[cfg(feature = "dist-client")]
    pub(super) fn len(&self) -> Result<u64> {
        Ok(match self {
            Self::File(file) => file.metadata()?.len(),
            Self::Memory(bytes) => u64::try_from(
                bytes
                    .lock()
                    .map_err(|_| io::Error::other("result buffer poisoned"))?
                    .len(),
            )?,
        })
    }

    #[cfg(feature = "dist-client")]
    pub(super) fn write_to(&self, mut writer: impl Write) -> Result<()> {
        match self {
            Self::File(file) => {
                let mut file = &**file;
                file.rewind()?;
                io::copy(&mut file, &mut writer)?;
            }
            Self::Memory(bytes) => {
                let content = bytes
                    .lock()
                    .map_err(|_| io::Error::other("result buffer poisoned"))?;
                writer.write_all(content.as_slice())?;
            }
        }
        Ok(())
    }

    #[cfg(feature = "dist-client")]
    pub(super) fn into_bytes(self) -> Result<Vec<u8>> {
        match self {
            Self::File(file) => {
                let mut file = &*file;
                file.rewind()?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                Ok(bytes)
            }
            Self::Memory(bytes) => Arc::try_unwrap(bytes)
                .map_err(|_| anyhow::anyhow!("result buffer still shared"))?
                .into_inner()
                .map_err(|_| anyhow::anyhow!("result buffer poisoned")),
        }
    }
}

impl Write for ResultTarget {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => (&**file).write(data),
            #[cfg(feature = "dist-client")]
            Self::Memory(bytes) => {
                let mut bytes = bytes
                    .lock()
                    .map_err(|_| io::Error::other("result buffer poisoned"))?;
                if (bytes.len() as u64).saturating_add(data.len() as u64) > MEMORY_LIMIT {
                    return Err(io::Error::other("result buffer limit exceeded"));
                }
                bytes.extend_from_slice(data);
                drop(bytes);
                Ok(data.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::File(file) => (&**file).flush(),
            #[cfg(feature = "dist-client")]
            Self::Memory(_) => Ok(()),
        }
    }
}

#[cfg(all(test, feature = "dist-client"))]
mod tests {
    use super::*;
    use crate::build_runtime::ContentId;

    #[test]
    fn buffered_result_can_retry_corrupt_delivery() -> Result<()> {
        let expected = b"expected";
        let blob = BlobRef {
            id: ContentId::of(expected),
            size: expected.len() as u64,
        };
        let target = ResultTarget::buffered(blob)?;
        assert!(
            target
                .transfer(&b"bad data"[..], BlobEncoding::Raw, blob)
                .is_err()
        );
        target.transfer(&expected[..], BlobEncoding::Raw, blob)?;
        assert_eq!(target.into_bytes()?, expected);
        Ok(())
    }
}
