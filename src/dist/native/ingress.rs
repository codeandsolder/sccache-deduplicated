//! Shared asynchronous CAS ingestion and CPU codec executor.

use crate::build_runtime::{
    ArchiveLength, BlobEncoding, BlobRef, NativeStore, PackageImport, PhysicalStager, StagedBlob,
    TransferMeter, VerifiedPackage,
};
use anyhow::{Context, Result, ensure};
use std::{future::Future, sync::OnceLock};
use tokio::io::{AsyncRead, AsyncReadExt};

/// The receiver's local destination failed. Replacing the content owner
/// cannot repair this failure; retain the underlying diagnostic.
#[derive(Debug)]
pub(super) struct LocalDestinationError;

impl std::fmt::Display for LocalDestinationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native CAS local destination failed")
    }
}

impl std::error::Error for LocalDestinationError {}

/// Process-wide CPU executor. Queued tasks are bounded by admitted requests,
/// and no blocking I/O thread waits for a codec task. Cancellation drops the
/// returned state if the receiver has gone away.
pub(in crate::dist) async fn compute<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    static POOL: OnceLock<
        std::result::Result<rayon_core::ThreadPool, rayon_core::ThreadPoolBuildError>,
    > = OnceLock::new();
    let pool = POOL
        .get_or_init(|| {
            rayon_core::ThreadPoolBuilder::new()
                .num_threads(crate::util::num_cpus())
                .thread_name(|index| format!("sccache-codec-{index}"))
                .build()
        })
        .as_ref()
        .map_err(|error| anyhow::anyhow!("cannot initialize codec pool: {error}"))?;
    let (send, receive) = tokio::sync::oneshot::channel();
    pool.spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation))
            .unwrap_or_else(|_| Err(anyhow::anyhow!("native codec task panicked")));
        let _ = send.send(result);
    });
    receive.await.context("native codec task lost")?
}

/// Shared immutable-source body adapter for uploads and downloads. With no
/// configured executor, retain the current demand-driven CPU path.
#[cfg(unix)]
pub(in crate::dist) struct WireFrames {
    wire: crate::build_runtime::BlobWireEncoder,
    codec: Option<std::sync::Arc<crate::build_runtime::CasCodec>>,
    window: Option<crate::build_runtime::EncodedWindow>,
    deadline: Option<std::time::Instant>,
}

#[cfg(unix)]
impl WireFrames {
    pub(in crate::dist) fn new(
        size: u64,
        deadline: Option<std::time::Instant>,
    ) -> Result<(Self, [u8; 32])> {
        let (wire, header) = crate::build_runtime::BlobWireEncoder::new(size)?;
        Ok((
            Self {
                wire,
                codec: crate::build_runtime::configured_cas_codec(),
                window: None,
                deadline,
            },
            header,
        ))
    }

    pub(in crate::dist) async fn next_frame<T: Send + 'static>(
        mut self,
        file: std::sync::Arc<std::fs::File>,
        offset: u64,
        retained: T,
    ) -> Result<Option<(Vec<u8>, usize, Self)>> {
        if let Some(window) = &mut self.window
            && let Some((frame, width)) = window.next_frame().await?
        {
            return Ok(Some((frame, width, self)));
        }
        self.window = None;
        let width = self.wire.next_frame_size();
        if width == 0 {
            return Ok(None);
        }
        if let Some(codec) = &self.codec {
            self.window = Some(
                codec
                    .read_window(&mut self.wire, file, offset, retained, self.deadline)
                    .await?,
            );
            let (frame, width) = self
                .window
                .as_mut()
                .context("missing CAS read-ahead window")?
                .next_frame()
                .await?
                .context("empty CAS read-ahead window")?;
            return Ok(Some((frame, width, self)));
        }
        let (bytes, retained) =
            crate::build_runtime::read_file_at(file, offset, width, retained).await?;
        let (frame, wire) = compute(move || {
            let _retained = retained;
            let frame = self.wire.frame(&bytes)?;
            Ok((frame, self.wire))
        })
        .await?;
        self.wire = wire;
        Ok(Some((frame, width, self)))
    }

    /// The same bounded encoder for a logical source that is not backed by a
    /// contiguous raw file. No temporary file or whole-blob buffer is needed.
    pub(in crate::dist) async fn next_reader_frame<
        R: std::io::Read + Send + 'static,
        T: Send + 'static,
    >(
        mut self,
        mut reader: R,
        retained: T,
    ) -> Result<Option<(Vec<u8>, R, Self)>> {
        if let Some(window) = &mut self.window
            && let Some((frame, _)) = window.next_frame().await?
        {
            return Ok(Some((frame, reader, self)));
        }
        self.window = None;
        let width = self.wire.next_frame_size();
        if width == 0 {
            return Ok(None);
        }
        if let Some(codec) = &self.codec {
            let (mut window, reader) = codec
                .read_reader_window(&mut self.wire, reader, retained, self.deadline)
                .await?;
            let (frame, _) = window
                .next_frame()
                .await?
                .context("empty logical CAS read-ahead window")?;
            self.window = Some(window);
            return Ok(Some((frame, reader, self)));
        }
        let (reader, bytes, retained) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut bytes = vec![0; width];
            reader.read_exact(&mut bytes)?;
            Ok((reader, bytes, retained))
        })
        .await??;
        let (frame, wire) = compute(move || {
            let _retained = retained;
            let frame = self.wire.frame(&bytes)?;
            Ok((frame, self.wire))
        })
        .await?;
        self.wire = wire;
        Ok(Some((frame, reader, self)))
    }
}

pub(in crate::dist) trait BlobIngress: Send + Sized + 'static {
    fn requires_codec_pool(&self) -> bool;
    fn encode_pending(&mut self, bytes: &[u8]) -> Result<()>;
    fn finish_encoding(&mut self) -> Result<()>;
    fn flush_pending_async(self) -> impl Future<Output = Result<Self>> + Send;
    fn finish_file_async(self) -> impl Future<Output = Result<Self>> + Send;
}

macro_rules! blob_ingress {
    ($type:ty) => {
        impl BlobIngress for $type {
            fn requires_codec_pool(&self) -> bool {
                <$type>::requires_codec_pool(self)
            }
            fn encode_pending(&mut self, bytes: &[u8]) -> Result<()> {
                <$type>::encode_pending(self, bytes)
            }
            fn finish_encoding(&mut self) -> Result<()> {
                <$type>::finish_encoding(self)
            }
            async fn flush_pending_async(self) -> Result<Self> {
                <$type>::flush_pending_async(self).await
            }
            async fn finish_file_async(self) -> Result<Self> {
                <$type>::finish_file_async(self).await
            }
        }
    };
}
blob_ingress!(PhysicalStager);

pub(in crate::dist) async fn receive_blob<T: BlobIngress>(
    mut upload: T,
    input: &mut (impl AsyncRead + Unpin + Send),
    mut meter: Option<TransferMeter>,
    read_error: impl Fn(std::io::Error) -> anyhow::Error + Send + Sync,
) -> Result<T> {
    // Batch at the CAS frame size rather than dispatch work for each TLS record.
    let mut buffer = vec![0; 256 * 1024];
    let codec_pool = upload.requires_codec_pool();
    loop {
        let mut count = 0;
        while count < buffer.len() {
            let read = input
                .read(&mut buffer[count..])
                .await
                .map_err(&read_error)?;
            if read == 0 {
                break;
            }
            count += read;
            if let Some(meter) = &mut meter {
                meter.observe(read as u64);
            }
        }
        if count == 0 {
            break;
        }
        if codec_pool {
            (upload, buffer) = compute(move || {
                upload.encode_pending(&buffer[..count])?;
                Ok((upload, buffer))
            })
            .await?;
        } else {
            upload.encode_pending(&buffer[..count])?;
        }
        upload = upload
            .flush_pending_async()
            .await
            .context(LocalDestinationError)?;
        if count < buffer.len() {
            break;
        }
    }
    if codec_pool {
        upload = compute(move || {
            upload.finish_encoding()?;
            Ok(upload)
        })
        .await?;
    } else {
        upload.finish_encoding()?;
    }
    let upload = upload
        .finish_file_async()
        .await
        .context(LocalDestinationError)?;
    if let Some(meter) = &mut meter {
        meter.eof();
    }
    Ok(upload)
}

/// Receive into the normal CAS staging reservation, not a second archive.
pub(in crate::dist) async fn stage_blob(
    store: NativeStore,
    blob: BlobRef,
    encoding: BlobEncoding,
    input: &mut (impl AsyncRead + Unpin + Send),
    meter: Option<TransferMeter>,
) -> Result<StagedBlob> {
    let staging = tokio::task::spawn_blocking(move || store.prepare_physical(blob, encoding))
        .await
        .context(LocalDestinationError)?
        .context(LocalDestinationError)?;
    let staging = receive_blob(staging, input, meter, anyhow::Error::from).await?;
    tokio::task::spawn_blocking(move || staging.finish())
        .await
        .context(LocalDestinationError)?
        .context(LocalDestinationError)
}

/// Receive and verify an original archive, then decode it outside the reactor.
pub(in crate::dist) async fn receive_package<T: Send + 'static>(
    mut upload: Box<PackageImport<T>>,
    input: &mut (impl AsyncRead + Unpin + Send),
    mut meter: Option<TransferMeter>,
    length: ArchiveLength,
) -> Result<(VerifiedPackage, std::time::Instant)> {
    const CHUNK: usize = 256 * 1024;
    let mut buffer = vec![0; CHUNK];
    let mut remaining = length.maximum();
    loop {
        // Read at most one byte beyond the limit. An oversized stream cannot
        // prolong the reservation by withholding the remainder of a batch.
        let target = usize::try_from(remaining.saturating_add(1).min(CHUNK as u64))?;
        let mut count = 0;
        while count < target {
            let read = input.read(&mut buffer[count..target]).await?;
            if read == 0 {
                break;
            }
            count += read;
            if let Some(meter) = &mut meter {
                meter.observe(read as u64);
            }
            ensure!(
                count as u64 <= remaining,
                "incorrect original package length or archive size limit exceeded"
            );
        }
        if count == 0 {
            if let Some(meter) = &mut meter {
                meter.eof();
            }
            break;
        }
        remaining -= count as u64;
        buffer.truncate(count);
        (upload, buffer) = upload.append(buffer).await?;
        buffer.resize(CHUNK, 0);
        if count < target {
            if let Some(meter) = &mut meter {
                meter.eof();
            }
            break;
        }
    }
    let downloaded = std::time::Instant::now();
    let upload = upload.seal().await?;
    let package =
        tokio::task::spawn_blocking(move || upload.finish(&std::env::current_exe()?)).await??;
    Ok((package, downloaded))
}
