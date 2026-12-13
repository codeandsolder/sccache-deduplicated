//! Shared asynchronous CAS ingestion and CPU codec executor.

use crate::build_runtime::{
    ArchiveLength, BlobDestinationError, BlobEncoding, BlobRef, NativeStore, PackageImport,
    PhysicalStager, StagedBlob, TransferMeter, VerifiedPackage,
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
        .map_err(|error| anyhow::anyhow!("cannot initialize codec pool: {error}"))
        .context(BlobDestinationError)?;
    let (send, receive) = tokio::sync::oneshot::channel();
    pool.spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation))
            .unwrap_or_else(|_| {
                Err(anyhow::anyhow!("native codec task panicked").context(BlobDestinationError))
            });
        let _ = send.send(result);
    });
    receive
        .await
        .context("native codec task lost")
        .context(BlobDestinationError)?
}

/// A raw file supports positional completion I/O; a logical reader owns
/// its cursor and can project compressed CAS content without materialization.
#[cfg(unix)]
pub(in crate::dist) enum WireSource {
    File(std::sync::Arc<std::fs::File>),
    Logical(Box<dyn std::io::Read + Send>),
}

/// Demand-driven wire encoding for immutable sources.
#[cfg(unix)]
pub(in crate::dist) struct WireFrames {
    source: WireSource,
    wire: crate::build_runtime::BlobWireEncoder,
    codec: Option<std::sync::Arc<crate::build_runtime::CasCodec>>,
    window: Option<crate::build_runtime::EncodedWindow>,
    offset: u64,
    deadline: Option<std::time::Instant>,
}

#[cfg(unix)]
impl WireFrames {
    pub(in crate::dist) fn new(
        source: WireSource,
        size: u64,
        deadline: Option<std::time::Instant>,
    ) -> Result<(Self, [u8; 32])> {
        Self::with_codec(
            source,
            size,
            deadline,
            crate::build_runtime::configured_cas_codec(),
        )
    }

    fn with_codec(
        source: WireSource,
        size: u64,
        deadline: Option<std::time::Instant>,
        codec: Option<std::sync::Arc<crate::build_runtime::CasCodec>>,
    ) -> Result<(Self, [u8; 32])> {
        let (wire, header) = crate::build_runtime::BlobWireEncoder::new(size)?;
        Ok((
            Self {
                source,
                wire,
                codec,
                window: None,
                offset: 0,
                deadline,
            },
            header,
        ))
    }

    pub(in crate::dist) async fn next_frame<T: Send + 'static>(
        mut self,
        retained: T,
    ) -> Result<Option<(Vec<u8>, usize, Self)>> {
        if let Some(window) = &mut self.window
            && let Some((frame, width)) = window.next_frame().await?
        {
            return Ok(Some(self.emitted(frame, width)?));
        }
        let width = self.wire.next_frame_size();
        if width == 0 {
            return Ok(None);
        }
        let Self {
            source,
            mut wire,
            codec,
            offset,
            deadline,
            ..
        } = self;
        let (source, frame, width, wire, window) = if let Some(executor) = &codec {
            let (source, mut window) = source
                .read_window(executor, &mut wire, offset, retained, deadline)
                .await?;
            let (frame, width) = window
                .next_frame()
                .await?
                .context("empty CAS read-ahead window")?;
            (source, frame, width, wire, Some(window))
        } else {
            let (source, bytes, retained) = source.read_frame(offset, width, retained).await?;
            let (frame, wire) = compute(move || {
                let _retained = retained;
                let frame = wire.frame(&bytes)?;
                Ok((frame, wire))
            })
            .await?;
            (source, frame, width, wire, None)
        };
        Ok(Some(
            Self {
                source,
                wire,
                codec,
                window,
                offset,
                deadline,
            }
            .emitted(frame, width)?,
        ))
    }

    fn emitted(mut self, frame: Vec<u8>, width: usize) -> Result<(Vec<u8>, usize, Self)> {
        self.offset = self
            .offset
            .checked_add(u64::try_from(width)?)
            .context("CAS frame offset overflow")?;
        Ok((frame, width, self))
    }
}

#[cfg(unix)]
impl WireSource {
    async fn read_window<T: Send + 'static>(
        self,
        codec: &crate::build_runtime::CasCodec,
        wire: &mut crate::build_runtime::BlobWireEncoder,
        offset: u64,
        retained: T,
        deadline: Option<std::time::Instant>,
    ) -> Result<(Self, crate::build_runtime::EncodedWindow)> {
        match self {
            Self::File(file) => {
                let window = codec
                    .read_window(
                        wire,
                        std::sync::Arc::clone(&file),
                        offset,
                        retained,
                        deadline,
                    )
                    .await?;
                Ok((Self::File(file), window))
            }
            Self::Logical(reader) => {
                let (window, reader) = codec
                    .read_reader_window(wire, reader, retained, deadline)
                    .await?;
                Ok((Self::Logical(reader), window))
            }
        }
    }

    async fn read_frame<T: Send + 'static>(
        self,
        offset: u64,
        width: usize,
        retained: T,
    ) -> Result<(Self, Vec<u8>, T)> {
        match self {
            Self::File(file) => {
                let (bytes, retained) = crate::build_runtime::read_file_at(
                    std::sync::Arc::clone(&file),
                    offset,
                    width,
                    retained,
                )
                .await?;
                Ok((Self::File(file), bytes, retained))
            }
            Self::Logical(mut reader) => {
                tokio::task::spawn_blocking(move || {
                    let mut bytes = vec![0; width];
                    reader.read_exact(&mut bytes)?;
                    Ok((Self::Logical(reader), bytes, retained))
                })
                .await?
            }
        }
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
            .context(BlobDestinationError)?;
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
        .context(BlobDestinationError)?;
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
        .context(BlobDestinationError)??;
    let staging = receive_blob(staging, input, meter, anyhow::Error::from).await?;
    tokio::task::spawn_blocking(move || staging.finish())
        .await
        .context(BlobDestinationError)?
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

#[cfg(all(test, unix))]
mod wire_frame_tests {
    use super::*;
    use crate::build_runtime::{BlobReader, CasCodec, CasCodecConfig};
    use std::{
        io::{Cursor, Read as _, Seek as _, Write as _},
        sync::Arc,
    };

    async fn encode_source(
        source: WireSource,
        size: u64,
        codec: Option<Arc<CasCodec>>,
    ) -> Result<Vec<u8>> {
        let (mut encoder, header) = WireFrames::with_codec(source, size, None, codec)?;
        let mut physical = tempfile::tempfile()?;
        physical.write_all(&header)?;
        let mut emitted = 0;
        loop {
            let step = encoder.next_frame(()).await?;
            let Some((frame, width, next)) = step else {
                break;
            };
            physical.write_all(&frame)?;
            emitted += u64::try_from(width)?;
            encoder = next;
        }
        assert_eq!(emitted, size);
        physical.rewind()?;
        let mut decoded = Vec::new();
        BlobReader::open(physical, BlobEncoding::ZstdChunks)?.read_to_end(&mut decoded)?;
        Ok(decoded)
    }

    #[tokio::test]
    async fn positional_and_logical_sources_preserve_wire_content_with_or_without_read_ahead()
    -> Result<()> {
        let (wire, _) = crate::build_runtime::BlobWireEncoder::new(1024 * 1024)?;
        let chunk = wire.next_frame_size();
        let config: CasCodecConfig = serde_json::from_value(serde_json::json!({
            "cpu_workers": 2,
            "queue_frames": 3,
            "read_ahead_frames": 2,
            "cpu": [{"frames": 1, "frame_bytes": chunk, "service_us": 1000}]
        }))?;
        let codec = Arc::new(CasCodec::new(&config).await?);
        let mut data = vec![0; 2 * chunk + 17];
        blake3::Hasher::new()
            .finalize_xof()
            .fill(&mut data[..chunk]);
        let mut file = tempfile::tempfile()?;
        file.write_all(&data)?;
        file.seek(std::io::SeekFrom::Start(123))?;
        let file = Arc::new(file);
        let size = u64::try_from(data.len())?;
        for codec in [None, Some(codec)] {
            let raw =
                encode_source(WireSource::File(Arc::clone(&file)), size, codec.clone()).await?;
            let logical = encode_source(
                WireSource::Logical(Box::new(Cursor::new(data.clone()))),
                size,
                codec.clone(),
            )
            .await?;
            assert_eq!(raw, data);
            assert_eq!(logical, data);
            assert_eq!((&*file).stream_position()?, 123);
            let short = WireSource::Logical(Box::new(Cursor::new(vec![1])));
            let (encoder, _) = WireFrames::with_codec(short, size, None, codec.clone())?;
            assert!(encoder.next_frame(()).await.is_err());
            let empty = encode_source(
                WireSource::Logical(Box::new(Cursor::new(Vec::<u8>::new()))),
                0,
                codec,
            )
            .await?;
            assert_eq!(empty, Vec::<u8>::new());
        }
        Ok(())
    }
}
