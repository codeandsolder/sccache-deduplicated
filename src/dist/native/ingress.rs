//! Shared asynchronous CAS ingestion and CPU codec executor.

use crate::build_runtime::{
    ArchiveLength, BlobEncoding, BlobRef, NativeStore, NativeUpload, PackageImport, PhysicalStager,
    StagedBlob, TransferMeter, VerifiedPackage,
};
use anyhow::{Context, Result, ensure};
use std::{future::Future, sync::OnceLock};
use tokio::io::{AsyncRead, AsyncReadExt};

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
blob_ingress!(NativeUpload);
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
                if let Some(meter) = &mut meter {
                    meter.eof();
                }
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
        upload = upload.flush_pending_async().await?;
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
    upload.finish_file_async().await
}

/// Receive into the normal CAS staging reservation, not a second archive.
pub(in crate::dist) async fn stage_blob(
    store: NativeStore,
    blob: BlobRef,
    encoding: BlobEncoding,
    input: &mut (impl AsyncRead + Unpin + Send),
    meter: Option<TransferMeter>,
) -> Result<StagedBlob> {
    let staging =
        tokio::task::spawn_blocking(move || store.prepare_physical(blob, encoding)).await??;
    let staging = receive_blob(staging, input, meter, anyhow::Error::from).await?;
    tokio::task::spawn_blocking(move || staging.finish()).await?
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
