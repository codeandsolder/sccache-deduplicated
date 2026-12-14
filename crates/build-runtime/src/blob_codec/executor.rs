//! Opt-in process-shared CAS encoder. Read-ahead credits cover input,
//! executing work and completed frames until the stream drains its window.
use super::{
    BlobRef, BlobWireEncoder, CHUNK, FrameEncoder, FrameSink, WireFrame, encode_with,
    write_physical_frame,
};
use anyhow::{Context, Result, ensure};
use gpu_coprocessing::dispatch::{
    self, EncodedFrame, Encoder, Executor, Placement, Profile, Request, Sample, Worker,
};
use serde::Deserialize;
use std::{
    collections::{BTreeSet, VecDeque},
    fs::File,
    io::{Read, Write},
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Measurement {
    frames: usize,
    frame_bytes: usize,
    service_us: u64,
}

fn profile(samples: &[Measurement], frames: usize, bytes: usize) -> Result<Profile> {
    ensure!(
        samples
            .iter()
            .all(|s| s.frames <= frames && s.frame_bytes <= bytes),
        "CAS calibration exceeds arena geometry"
    );
    Ok(Profile::new(
        samples
            .iter()
            .map(|s| Sample {
                frames: s.frames,
                frame_bytes: s.frame_bytes,
                service: Duration::from_micros(s.service_us),
            })
            .collect(),
    )?)
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CompletionPolicy {
    Event,
    Query,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GpuConfig {
    ordinal: u32,
    arenas: usize,
    frame_capacity: usize,
    frame_bytes: usize,
    host_bytes: usize,
    device_bytes: usize,
    completion: CompletionPolicy,
    exclusive: Vec<Measurement>,
    #[serde(default)]
    shared: Vec<Vec<Measurement>>,
}

/// Explicit, measured process configuration. No GPU is probed without an
/// administrator-provided profile. Memory and concurrency are bounded.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasCodecConfig {
    cpu_workers: usize,
    queue_frames: usize,
    read_ahead_frames: usize,
    cpu: Vec<Measurement>,
    nvcomp_library: Option<PathBuf>,
    #[serde(default)]
    gpu: Vec<GpuConfig>,
}

impl CasCodecConfig {
    fn validate(&self) -> Result<Profile> {
        ensure!(
            self.cpu_workers > 0
                && self.queue_frames > 0
                && self.queue_frames <= Semaphore::MAX_PERMITS
                && u32::try_from(self.queue_frames).is_ok()
                && self.read_ahead_frames > 0
                && self.read_ahead_frames <= self.queue_frames
                && self.queue_frames.checked_mul(CHUNK).is_some(),
            "invalid CAS codec queue limits"
        );
        let cpu = profile(&self.cpu, 1, CHUNK)?;
        ensure!(
            cpu.estimate(1, CHUNK).is_some(),
            "CPU calibration must cover a full canonical frame"
        );
        ensure!(
            self.gpu.is_empty() == self.nvcomp_library.is_none(),
            "GPU profiles require an explicit nvCOMP library and vice versa"
        );
        if let Some(path) = &self.nvcomp_library {
            ensure!(path.is_absolute(), "nvCOMP library path must be absolute");
        }
        let mut devices = BTreeSet::new();
        for gpu in &self.gpu {
            ensure!(
                devices.insert(gpu.ordinal)
                    && gpu.arenas > 0
                    && gpu.frame_capacity > 0
                    && gpu.frame_bytes > 0
                    && gpu.frame_bytes <= CHUNK
                    && gpu.host_bytes > 0
                    && gpu.device_bytes > 0
                    && gpu.shared.len() < gpu.arenas
                    && gpu.arenas.checked_mul(8).is_some(),
                "invalid CAS GPU geometry or duplicate device"
            );
            profile(&gpu.exclusive, gpu.frame_capacity, gpu.frame_bytes)?;
            for shared in &gpu.shared {
                profile(shared, gpu.frame_capacity, gpu.frame_bytes)?;
            }
        }
        Ok(cpu)
    }
}

struct Cpu(zstd::bulk::Compressor<'static>);
impl Encoder for Cpu {
    fn encode(&mut self, frames: &[&[u8]]) -> gpu_coprocessing::Result<Vec<Vec<u8>>> {
        frames
            .iter()
            .map(|frame| {
                self.0
                    .compress(frame)
                    .map_err(|error| gpu_coprocessing::Error::Driver(error.to_string()))
            })
            .collect()
    }
}

#[cfg(not(feature = "gpu-cas"))]
fn gpu_workers(config: &CasCodecConfig) -> std::future::Ready<Result<Vec<Worker>>> {
    std::future::ready(match config.gpu.first() {
        None => Ok(Vec::new()),
        Some(gpu) => Err(anyhow::anyhow!(
            "GPU {} ({:?}) requires the gpu-cas build feature",
            gpu.ordinal,
            gpu.completion
        )),
    })
}

#[cfg(feature = "gpu-cas")]
async fn gpu_workers(config: &CasCodecConfig) -> Result<Vec<Worker>> {
    use gpu_coprocessing::{
        Device, Limits, Memory,
        cuda::{CompletionMode, Cuda},
    };
    use gpu_coprocessing_nvcomp::{EncodingOutput, Workload, Zstd};
    let Some(path) = &config.nvcomp_library else {
        return Ok(Vec::new());
    };
    // SAFETY: this is an explicit absolute native-library path from the
    // administrator's local daemon configuration, never a network request.
    let codec = match unsafe { Zstd::load(path) } {
        Ok(codec) => codec,
        Err(error) => {
            log::warn!("CAS GPU codec unavailable: {error}; using CPU");
            return Ok(Vec::new());
        }
    };
    let mut workers = Vec::new();
    for gpu in &config.gpu {
        let ordinal = gpu.ordinal;
        let mode = match gpu.completion {
            CompletionPolicy::Event => CompletionMode::Event,
            CompletionPolicy::Query => CompletionMode::Query {
                initial: Duration::from_micros(10),
                maximum: Duration::from_micros(200),
            },
        };
        let limits = Limits {
            memory: Memory {
                host: gpu.host_bytes,
                device: gpu.device_bytes,
            },
            pending: gpu.arenas * 8,
            streams: gpu.arenas,
        };
        let device = match Device::open(limits, move |_| Cuda::open_with_completion(ordinal, mode))
        {
            Ok(device) => device,
            Err(error) => {
                log::warn!("CAS GPU {ordinal} unavailable: {error}; using CPU");
                continue;
            }
        };
        let exclusive = profile(&gpu.exclusive, gpu.frame_capacity, gpu.frame_bytes)?;
        let shared = gpu
            .shared
            .iter()
            .map(|samples| profile(samples, gpu.frame_capacity, gpu.frame_bytes))
            .collect::<Result<Vec<_>>>()?;
        for _ in 0..gpu.arenas {
            match codec
                .batch(
                    &device,
                    gpu.frame_capacity,
                    gpu.frame_bytes,
                    Workload::Encode,
                    EncodingOutput::Mapped,
                )
                .await
            {
                Ok(batch) => workers.push(Worker {
                    placement: Placement::Gpu {
                        device: usize::try_from(ordinal)?,
                        shared: shared.clone(),
                    },
                    profile: exclusive.clone(),
                    factory: Box::new(move || Ok(Box::new(batch))),
                }),
                Err(error) => {
                    log::warn!("CAS GPU {ordinal} arena allocation failed: {error}");
                    break;
                }
            }
        }
    }
    Ok(workers)
}

/// A bounded shared encoder; a daemon owns one instance, independently of
/// connections and blobs. No compressed input enters the GPU backend.
pub struct CasCodec {
    executor: Executor,
    credits: Arc<Semaphore>,
    queue_frames: usize,
    read_ahead: usize,
    sync_cpu_fallback: AtomicU64,
}

/// Process-wide frame credits, including read-ahead, in-flight work and
/// completed frames not yet consumed by the output stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameCredits {
    pub capacity: usize,
    pub occupied: usize,
    pub read_ahead_limit: usize,
}

static CODEC: OnceLock<Arc<CasCodec>> = OnceLock::new();

/// Install a process-wide codec before accepting traffic.
/// # Errors
/// Invalid configuration, CPU initialization failure or duplicate setup.
pub async fn configure_cas_codec(config: &CasCodecConfig) -> Result<()> {
    ensure!(CODEC.get().is_none(), "CAS codec already configured");
    let codec = CasCodec::new(config).await?;
    CODEC
        .set(Arc::new(codec))
        .map_err(|_| anyhow::anyhow!("CAS codec already configured"))
}

/// Current shared dispatcher statistics, if explicitly configured.
#[must_use = "reports actual CPU/GPU admission and queue residency"]
pub fn cas_codec_statistics() -> Option<dispatch::Statistics> {
    CODEC.get().map(|codec| codec.statistics())
}

/// Shared encoder configured for this daemon, if any.
#[must_use = "use the process-wide instance rather than constructing per-stream workers"]
pub fn configured_cas_codec() -> Option<Arc<CasCodec>> {
    CODEC.get().cloned()
}

impl CasCodec {
    /// Initialize persistent workers with explicitly measured profiles.
    /// Missing CUDA/nvCOMP support leaves the CPU workers available.
    /// # Errors
    /// Invalid configuration or failure to initialize CPU workers.
    pub async fn new(config: &CasCodecConfig) -> Result<Self> {
        let cpu = config.validate()?;
        let mut workers = (0..config.cpu_workers)
            .map(|_| Worker {
                placement: Placement::Cpu,
                profile: cpu.clone(),
                factory: Box::new(|| {
                    Ok(Box::new(Cpu(zstd::bulk::Compressor::new(1).map_err(
                        |error| gpu_coprocessing::Error::Driver(error.to_string()),
                    )?)))
                }),
            })
            .collect::<Vec<_>>();
        workers.extend(gpu_workers(config).await?);
        let executor = Executor::new(
            dispatch::Limits {
                bytes: config.queue_frames * CHUNK,
                frames: config.queue_frames,
                frame_bytes: CHUNK,
                history_weight: 8,
            },
            workers,
        )?;
        Ok(Self {
            executor,
            credits: Arc::new(Semaphore::new(config.queue_frames)),
            queue_frames: config.queue_frames,
            read_ahead: config.read_ahead_frames,
            sync_cpu_fallback: AtomicU64::new(0),
        })
    }

    /// Observe the real admission window independently of dispatcher residency.
    #[must_use = "reports all currently held frame credits"]
    pub fn frame_credits(&self) -> FrameCredits {
        FrameCredits {
            capacity: self.queue_frames,
            occupied: self
                .queue_frames
                .saturating_sub(self.credits.available_permits()),
            read_ahead_limit: self.read_ahead,
        }
    }

    /// Current dispatcher residency and cumulative counts.
    #[must_use = "reports actual CPU/GPU admission and queue residency"]
    pub fn statistics(&self) -> dispatch::Statistics {
        self.executor.statistics()
    }

    /// Frames encoded directly by synchronous callers when shared credits
    /// were occupied (not included in dispatcher CPU counters).
    #[must_use = "reports saturation-induced CPU encoding"]
    pub fn sync_cpu_fallback_frames(&self) -> u64 {
        self.sync_cpu_fallback.load(Ordering::Relaxed)
    }

    /// Encode a blocking raw reader into the canonical CAS file format.
    /// Existing synchronous staging/capture callers retain their I/O and
    /// digest ownership. A full async queue never stalls a blocking reader
    /// waiting for network consumers: after its own pending work retires,
    /// that reader uses the ordinary CPU encoder when no credit is available.
    /// # Errors
    /// Returns I/O, digest size-bound, or codec failures.
    pub fn encode_reader(
        &self,
        reader: impl Read,
        file: &mut File,
        bound: Option<u64>,
    ) -> Result<BlobRef> {
        encode_with(
            reader,
            file,
            bound,
            &mut SyncFrames {
                codec: self,
                pending: VecDeque::new(),
                cpu: FrameEncoder::default(),
            },
        )
    }

    /// Submit a bounded adjacent window of canonical frames from an immutable
    /// raw file. Credits are charged before I/O, and released per consumed
    /// result or retired detached request. Uses the caller's Tokio runtime.
    /// # Errors
    /// Returns I/O, admission, or invalid frame geometry errors.
    pub async fn read_window<T: Send + 'static>(
        &self,
        wire: &mut BlobWireEncoder,
        file: Arc<File>,
        offset: u64,
        retained: T,
        deadline: Option<Instant>,
    ) -> Result<EncodedWindow> {
        let WindowPlan {
            lengths,
            remaining,
            credit,
        } = self.plan_window(wire).await?;
        let (frames, (credit, retained)) =
            crate::disk::read_file_window(file, offset, lengths.clone(), (credit, retained))
                .await?;
        self.submit_window(
            wire,
            frames,
            WindowPlan {
                lengths,
                remaining,
                credit,
            },
            retained,
            deadline,
        )
    }

    /// Submit a bounded window from an owned logical reader, such as a
    /// projected immutable archive. Use the same admission and codec workers
    /// as raw files; the reader advances exactly once per acquired window.
    /// No complete intermediate file is required.
    ///
    /// # Errors
    /// Returns I/O, admission, or invalid frame geometry errors.
    pub async fn read_reader_window<R: Read + Send + 'static, T: Send + 'static>(
        &self,
        wire: &mut BlobWireEncoder,
        mut reader: R,
        retained: T,
        deadline: Option<Instant>,
    ) -> Result<(EncodedWindow, R)> {
        let plan = self.plan_window(wire).await?;
        // Credits and the caller's admission guard remain owned by the
        // blocking read if the network consumer cancels its join.
        let (reader, plan, frames, retained) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut frames = Vec::with_capacity(plan.lengths.len());
            for &length in &plan.lengths {
                let mut bytes = vec![0; length];
                reader.read_exact(&mut bytes)?;
                frames.push(bytes);
            }
            Ok((reader, plan, frames, retained))
        })
        .await??;
        let window = self.submit_window(wire, frames, plan, retained, deadline)?;
        Ok((window, reader))
    }

    async fn plan_window(&self, wire: &BlobWireEncoder) -> Result<WindowPlan> {
        let desired = self
            .read_ahead
            .min(usize::try_from(wire.remaining.div_ceil(CHUNK as u64)).unwrap_or(usize::MAX));
        ensure!(desired > 0, "cannot read an empty CAS window");
        // Wait for only one credit. Use additional currently available
        // capacity for read-ahead rather than waiting behind a slow consumer
        // for the entire preferred window to become available.
        let mut credit = Arc::clone(&self.credits).acquire_owned().await?;
        let extra = (desired - 1).min(self.credits.available_permits());
        if extra > 0
            && let Ok(more) =
                Arc::clone(&self.credits).try_acquire_many_owned(u32::try_from(extra)?)
        {
            credit.merge(more);
        }
        let count = credit.num_permits();
        let mut remaining = wire.remaining;
        let mut lengths = Vec::with_capacity(count);
        for _ in 0..count {
            let size = usize::try_from(remaining.min(CHUNK as u64))?;
            lengths.push(size);
            remaining -= size as u64;
        }
        Ok(WindowPlan {
            lengths,
            remaining,
            credit,
        })
    }

    fn submit_window<T: Send + 'static>(
        &self,
        wire: &mut BlobWireEncoder,
        frames: Vec<Vec<u8>>,
        plan: WindowPlan,
        retained: T,
        deadline: Option<Instant>,
    ) -> Result<EncodedWindow> {
        let WindowPlan {
            lengths,
            remaining,
            mut credit,
        } = plan;
        let count = lengths.len();
        ensure!(
            frames.len() == count
                && frames
                    .iter()
                    .zip(&lengths)
                    .all(|(bytes, &length)| bytes.len() == length),
            "CAS window frame length mismatch"
        );
        let permits = (0..count)
            .map(|_| credit.split(1).context("CAS codec credit mismatch"))
            .collect::<Result<Vec<_>>>()?;
        let requests = frames
            .into_iter()
            .map(|bytes| Request {
                bytes: bytes.into_boxed_slice(),
                deadline,
            })
            .collect();
        let completions = self
            .executor
            .try_submit(requests)
            .map_err(|rejected| rejected.error)?;
        // Cancellation detaches only the consumer; per-frame credits follow
        // submitted requests through completion and ordered result delivery.
        let (send, receive) = mpsc::channel(count);
        tokio::spawn(collect_window(
            completions,
            lengths,
            permits,
            retained,
            send,
        ));
        wire.remaining = remaining;
        Ok(EncodedWindow {
            receive,
            remaining: count,
        })
    }
}

struct WindowPlan {
    lengths: Vec<usize>,
    remaining: u64,
    credit: OwnedSemaphorePermit,
}

struct PendingFrame {
    completion: gpu_coprocessing::Completion<dispatch::FrameResult>,
    width: usize,
    _credit: OwnedSemaphorePermit,
}

struct SyncFrames<'a> {
    codec: &'a CasCodec,
    pending: VecDeque<PendingFrame>,
    cpu: FrameEncoder,
}

fn write_result(file: &mut impl Write, width: usize, frame: &EncodedFrame) -> Result<()> {
    match frame {
        EncodedFrame::Raw(bytes) => write_physical_frame(file, width, bytes, true),
        EncodedFrame::Compressed(bytes) => write_physical_frame(file, width, bytes, false),
    }
}

impl SyncFrames<'_> {
    fn acquire_credit(&mut self, file: &mut File) -> Result<Option<OwnedSemaphorePermit>> {
        if let Ok(credit) = Arc::clone(&self.codec.credits).try_acquire_owned() {
            return Ok(Some(credit));
        }
        // Preserve stream order before any direct CPU frame. Waiting
        // only for our own work cannot depend on another receiver.
        self.finish(file)?;
        Ok(Arc::clone(&self.codec.credits).try_acquire_owned().ok())
    }

    fn retire(&mut self, file: &mut File) -> Result<()> {
        if let Some(frame) = self.pending.pop_front() {
            let result = frame.completion.wait()?;
            write_result(file, frame.width, &result.frame)?;
        }
        Ok(())
    }
}

impl FrameSink for SyncFrames<'_> {
    fn frame(&mut self, file: &mut File, bytes: Vec<u8>) -> Result<Vec<u8>> {
        if self.pending.len() >= self.codec.read_ahead {
            self.retire(file)?;
        }
        let Some(credit) = self.acquire_credit(file)? else {
            self.cpu.write(file, &bytes)?;
            self.codec.sync_cpu_fallback.fetch_add(1, Ordering::Relaxed);
            return Ok(bytes);
        };
        let width = bytes.len();
        let completions = self
            .codec
            .executor
            .try_submit(vec![Request {
                bytes: bytes.into_boxed_slice(),
                deadline: None,
            }])
            .map_err(|rejected| rejected.error)?;
        let completion = completions
            .into_iter()
            .next()
            .context("missing CAS frame completion")?;
        self.pending.push_back(PendingFrame {
            completion,
            width,
            _credit: credit,
        });
        Ok(Vec::new())
    }
    fn finish(&mut self, file: &mut File) -> Result<()> {
        while !self.pending.is_empty() {
            self.retire(file)?;
        }
        Ok(())
    }
}

impl Drop for SyncFrames<'_> {
    fn drop(&mut self) {
        // Synchronous I/O failure/cancellation must not return credits for
        // still-running owned requests. This path is on a blocking caller.
        for frame in self.pending.drain(..) {
            let _ = frame.completion.wait();
        }
    }
}

struct ReadyFrame {
    bytes: WireFrame,
    width: usize,
    credit: OwnedSemaphorePermit,
}

async fn collect_window<T: Send + 'static>(
    completions: Vec<gpu_coprocessing::Completion<dispatch::FrameResult>>,
    lengths: Vec<usize>,
    credits: Vec<OwnedSemaphorePermit>,
    retained: T,
    send: mpsc::Sender<Result<ReadyFrame>>,
) {
    // Publish in blob order without waiting for later frames. On a closed
    // consumer or codec error, still retire all already-admitted requests.
    let mut failed = false;
    for ((completion, size), credit) in completions.into_iter().zip(lengths).zip(credits) {
        let result = completion.await;
        if failed || send.is_closed() {
            continue;
        }
        match result.map_err(anyhow::Error::from).and_then(|result| {
            let frame = match result.frame {
                EncodedFrame::Raw(bytes) => WireFrame::new(size, bytes, true)?,
                EncodedFrame::Compressed(bytes) => WireFrame::new(size, bytes, false)?,
            };
            Ok(ReadyFrame {
                bytes: frame,
                width: size,
                credit,
            })
        }) {
            Ok(frame) => {
                // Channel capacity equals the number of submitted frames;
                // this sole producer can never fill it before its last send.
                let _ = send.try_send(Ok(frame));
            }
            Err(error) => {
                failed = true;
                let _ = send.try_send(Err(error));
            }
        }
    }
    drop(retained);
}

/// Ordered encoded frames whose read-ahead credits follow each frame until
/// completion and consumption. HTTP owns an emitted frame afterwards.
pub struct EncodedWindow {
    receive: mpsc::Receiver<Result<ReadyFrame>>,
    remaining: usize,
}
impl EncodedWindow {
    /// Await the next physical frame and logical width, in original blob order.
    /// # Errors
    /// Returns an encoding error from the shared executor.
    pub async fn next_frame(&mut self) -> Result<Option<(WireFrame, usize)>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let ReadyFrame {
            bytes,
            width,
            credit,
        } = self
            .receive
            .recv()
            .await
            .context("CAS codec window lost before completion")??;
        self.remaining -= 1;
        drop(credit);
        Ok(Some((bytes, width)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlobEncoding, BlobReader};
    use std::io::{Read, Seek, Write};

    fn config(queue_frames: usize, read_ahead_frames: usize) -> CasCodecConfig {
        CasCodecConfig {
            cpu_workers: 2,
            queue_frames,
            read_ahead_frames,
            cpu: vec![Measurement {
                frames: 1,
                frame_bytes: CHUNK,
                service_us: 1000,
            }],
            nvcomp_library: None,
            gpu: Vec::new(),
        }
    }

    #[tokio::test]
    async fn ordered_window_preserves_wire_identity_and_positional_reads() -> Result<()> {
        let codec = CasCodec::new(&config(3, 2)).await?;
        let mut plain = vec![0; 2 * CHUNK + 17];
        blake3::Hasher::new()
            .finalize_xof()
            .fill(&mut plain[..CHUNK]);
        let mut file = tempfile::tempfile()?;
        file.write_all(&plain)?;
        file.seek(std::io::SeekFrom::Start(123))?;
        let file = Arc::new(file);
        let (mut wire, header) = BlobWireEncoder::new(plain.len() as u64)?;
        let mut physical = tempfile::tempfile()?;
        physical.write_all(&header)?;
        let mut offset = 0_u64;
        let mut raw_flags = Vec::new();
        while wire.next_frame_size() != 0 {
            let mut window = codec
                .read_window(&mut wire, Arc::clone(&file), offset, (), None)
                .await?;
            while let Some((frame, width)) = window.next_frame().await? {
                let [header, payload] = frame.into_chunks();
                let stored = u32::from_le_bytes(header[..4].try_into()?);
                raw_flags.push(stored & super::super::RAW_CHUNK != 0);
                physical.write_all(&header)?;
                physical.write_all(&payload)?;
                offset += width as u64;
            }
        }
        assert_eq!(offset, plain.len() as u64);
        let expected_flags = plain
            .chunks(CHUNK)
            .map(|frame| zstd::bulk::compress(frame, 1).map(|encoded| encoded.len() >= frame.len()))
            .collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(raw_flags, expected_flags);
        assert_eq!(&raw_flags[..2], &[true, false]);
        assert_eq!((&*file).stream_position()?, 123);
        physical.rewind()?;
        let mut decoded = Vec::new();
        BlobReader::open(physical, BlobEncoding::ZstdChunks)?.read_to_end(&mut decoded)?;
        assert_eq!(decoded, plain);
        assert_eq!(codec.credits.available_permits(), 3);
        assert_eq!(codec.statistics().cpu_frames, 3);
        Ok(())
    }

    #[tokio::test]
    async fn logical_reader_windows_preserve_content_and_release_failed_read_credits() -> Result<()>
    {
        let codec = CasCodec::new(&config(3, 2)).await?;
        let mut plain = vec![0; 2 * CHUNK + 17];
        blake3::Hasher::new()
            .finalize_xof()
            .fill(&mut plain[..CHUNK]);
        let (mut wire, header) = BlobWireEncoder::new(plain.len() as u64)?;
        let mut physical = tempfile::tempfile()?;
        physical.write_all(&header)?;
        let mut reader = std::io::Cursor::new(plain.clone());
        while wire.next_frame_size() != 0 {
            let (mut window, next) = codec
                .read_reader_window(&mut wire, reader, (), None)
                .await?;
            reader = next;
            while let Some((frame, _)) = window.next_frame().await? {
                for chunk in frame.into_chunks() {
                    physical.write_all(&chunk)?;
                }
            }
        }
        assert_eq!(reader.position(), plain.len() as u64);
        physical.rewind()?;
        let mut decoded = Vec::new();
        BlobReader::open(physical, BlobEncoding::ZstdChunks)?.read_to_end(&mut decoded)?;
        assert_eq!(decoded, plain);
        assert_eq!(codec.credits.available_permits(), 3);
        assert_eq!(codec.statistics().cpu_frames, 3);

        let (mut truncated, _) = BlobWireEncoder::new(CHUNK as u64)?;
        assert!(
            codec
                .read_reader_window(&mut truncated, std::io::Cursor::new(vec![1]), (), None)
                .await
                .is_err()
        );
        assert_eq!(truncated.next_frame_size(), CHUNK);
        assert_eq!(codec.credits.available_permits(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn unread_results_charge_credits_and_truncation_releases_them() -> Result<()> {
        let codec = CasCodec::new(&config(2, 2)).await?;
        let mut file = tempfile::tempfile()?;
        file.write_all(&vec![0; 2 * CHUNK])?;
        let file = Arc::new(file);
        let (mut first, _) = BlobWireEncoder::new(2 * CHUNK as u64)?;
        let mut window = codec
            .read_window(&mut first, Arc::clone(&file), 0, (), None)
            .await?;
        assert_eq!(
            codec.frame_credits(),
            FrameCredits {
                capacity: 2,
                occupied: 2,
                read_ahead_limit: 2
            }
        );
        let (mut second, _) = BlobWireEncoder::new(2 * CHUNK as u64)?;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(10),
                codec.read_window(&mut second, Arc::clone(&file), 0, (), None)
            )
            .await
            .is_err()
        );
        assert_eq!(second.next_frame_size(), CHUNK);
        assert!(window.next_frame().await?.is_some());
        assert_eq!(codec.frame_credits().occupied, 1);
        let mut other = codec
            .read_window(&mut second, Arc::clone(&file), 0, (), None)
            .await?;
        assert!(other.next_frame().await?.is_some());
        assert!(other.next_frame().await?.is_none());
        drop(other);
        assert_eq!(second.next_frame_size(), CHUNK);
        assert!(window.next_frame().await?.is_some());
        assert!(window.next_frame().await?.is_none());
        drop(window);
        let (mut truncated, _) = BlobWireEncoder::new(CHUNK as u64)?;
        assert!(
            codec
                .read_window(&mut truncated, file, 2 * CHUNK as u64, (), None)
                .await
                .is_err()
        );
        assert_eq!(truncated.next_frame_size(), CHUNK);
        assert_eq!(codec.credits.available_permits(), 2);
        Ok(())
    }

    struct Gate(std::sync::mpsc::Receiver<()>);
    impl Encoder for Gate {
        fn encode(&mut self, frames: &[&[u8]]) -> gpu_coprocessing::Result<Vec<Vec<u8>>> {
            self.0
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| gpu_coprocessing::Error::Closed)?;
            Ok(frames.iter().map(|frame| frame.to_vec()).collect())
        }
    }

    #[tokio::test]
    async fn detached_window_keeps_admission_until_running_frame_retires() -> Result<()> {
        let (release, gate) = std::sync::mpsc::channel();
        let profile = profile(&config(1, 1).cpu, 1, CHUNK)?;
        let codec = CasCodec {
            executor: Executor::new(
                dispatch::Limits {
                    bytes: CHUNK,
                    frames: 1,
                    frame_bytes: CHUNK,
                    history_weight: 8,
                },
                vec![Worker {
                    placement: Placement::Cpu,
                    profile,
                    factory: Box::new(move || Ok(Box::new(Gate(gate)))),
                }],
            )?,
            credits: Arc::new(Semaphore::new(1)),
            queue_frames: 1,
            read_ahead: 1,
            sync_cpu_fallback: AtomicU64::new(0),
        };
        let mut file = tempfile::tempfile()?;
        file.write_all(&vec![0; CHUNK])?;
        let (mut wire, _) = BlobWireEncoder::new(CHUNK as u64)?;
        let (retained, mut retired) = tokio::sync::oneshot::channel::<()>();
        let window = codec
            .read_window(&mut wire, Arc::new(file), 0, retained, None)
            .await?;
        drop(window);
        assert_eq!(codec.credits.available_permits(), 0);
        assert_eq!(codec.statistics().frames, 1);
        assert!(matches!(
            retired.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        release.send(())?;
        let permit = tokio::time::timeout(
            Duration::from_secs(3),
            Arc::clone(&codec.credits).acquire_owned(),
        )
        .await??;
        assert_eq!(codec.statistics().frames, 0);
        assert!(
            tokio::time::timeout(Duration::from_secs(3), retired)
                .await?
                .is_err()
        );
        drop(permit);
        Ok(())
    }

    #[tokio::test]
    async fn synchronous_staging_hashes_and_orders_frames_even_when_credits_are_held() -> Result<()>
    {
        let codec = CasCodec::new(&config(3, 3)).await?;
        let mut plain = vec![0; 2 * CHUNK + 17];
        blake3::Hasher::new()
            .finalize_xof()
            .fill(&mut plain[..CHUNK]);
        let expected = BlobRef {
            id: crate::ContentId::of(&plain),
            size: plain.len() as u64,
        };
        for saturated in [false, true] {
            let held = if saturated {
                Some(Arc::clone(&codec.credits).acquire_many_owned(3).await?)
            } else {
                None
            };
            let mut file = tempfile::tempfile()?;
            assert_eq!(
                codec.encode_reader(plain.as_slice(), &mut file, Some(expected.size))?,
                expected
            );
            file.rewind()?;
            let mut decoded = Vec::new();
            BlobReader::open(file, BlobEncoding::ZstdChunks)?.read_to_end(&mut decoded)?;
            assert_eq!(decoded, plain);
            drop(held);
            assert_eq!(codec.credits.available_permits(), 3);
        }
        assert_eq!(codec.statistics().cpu_frames, 3);
        assert_eq!(codec.sync_cpu_fallback_frames(), 3);
        Ok(())
    }

    #[test]
    fn invalid_queue_and_profile_are_rejected_before_device_initialization() {
        assert!(config(1, 2).validate().is_err());
        let mut bad = config(1, 1);
        bad.cpu[0].frame_bytes = CHUNK - 1;
        assert!(bad.validate().is_err());
        bad.cpu[0].frame_bytes = CHUNK;
        bad.cpu[0].service_us = 0;
        assert!(bad.validate().is_err());
    }
}
