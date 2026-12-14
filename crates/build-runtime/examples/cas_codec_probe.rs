//! Measure the actual CAS file/read-ahead/serializer boundary, with the
//! production frame decoder verifying every completed blob outside timing.
#[cfg(target_os = "linux")]
mod linux {
    use anyhow::{Context, Result, ensure};
    use sccache_build::{
        BlobEncoding, BlobRef, BlobWireEncoder, CasCodec, CasCodecConfig, ContentId,
        transfer_native_blob,
    };
    use std::{
        fs::{self, File},
        io::{self, Read, Seek},
        path::{Path, PathBuf},
        sync::Arc,
        time::{Duration, Instant},
    };
    use tokio::task::JoinSet;

    #[derive(Clone)]
    struct Input {
        path: PathBuf,
        file: Arc<File>,
        blob: BlobRef,
    }
    #[derive(Clone, Copy)]
    enum Mode {
        Stream,
        Stage,
    }

    struct Output {
        index: usize,
        wire: Vec<u8>,
        elapsed: Duration,
    }

    fn load(directory: &Path) -> Result<Arc<[Input]>> {
        let mut files = fs::read_dir(directory)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()?;
        files.retain(|path| path.extension().is_some_and(|ext| ext == "bin"));
        files.sort_unstable();
        ensure!(!files.is_empty(), "empty CAS probe corpus");
        files
            .into_iter()
            .map(|path| {
                let bytes = fs::read(&path)?;
                Ok(Input {
                    file: Arc::new(File::open(&path)?),
                    path,
                    blob: BlobRef {
                        id: ContentId::of(&bytes),
                        size: u64::try_from(bytes.len())?,
                    },
                })
            })
            .collect::<Result<Vec<_>>>()
            .map(Arc::from)
    }

    fn cpu_time() -> Result<Duration> {
        let time = rustix::time::clock_gettime(rustix::time::ClockId::ProcessCPUTime);
        Ok(Duration::new(
            u64::try_from(time.tv_sec)?,
            u32::try_from(time.tv_nsec)?,
        ))
    }

    async fn encode(codec: &CasCodec, input: &Input, index: usize) -> Result<Output> {
        let started = Instant::now();
        let (mut encoder, header) = BlobWireEncoder::new(input.blob.size)?;
        let mut wire = header.to_vec();
        let mut offset = 0_u64;
        while encoder.next_frame_size() != 0 {
            let mut window = codec
                .read_window(&mut encoder, Arc::clone(&input.file), offset, (), None)
                .await?;
            while let Some((frame, width)) = window.next_frame().await? {
                for chunk in frame.into_chunks() {
                    wire.extend_from_slice(&chunk);
                }
                offset = offset
                    .checked_add(u64::try_from(width)?)
                    .context("probe file offset overflow")?;
            }
        }
        ensure!(offset == input.blob.size, "incomplete CAS probe output");
        Ok(Output {
            index,
            wire,
            elapsed: started.elapsed(),
        })
    }

    async fn stage(codec: Arc<CasCodec>, input: Input, index: usize) -> Result<Output> {
        let started = Instant::now();
        tokio::task::spawn_blocking(move || {
            let mut file = tempfile::tempfile()?;
            let blob =
                codec.encode_reader(File::open(input.path)?, &mut file, Some(input.blob.size))?;
            ensure!(blob == input.blob, "CAS stage digest mismatch");
            file.rewind()?;
            let mut wire = Vec::new();
            file.read_to_end(&mut wire)?;
            Ok(Output {
                index,
                wire,
                elapsed: started.elapsed(),
            })
        })
        .await?
    }

    async fn run(
        codec: &Arc<CasCodec>,
        inputs: &Arc<[Input]>,
        producers: usize,
        mode: Mode,
    ) -> Result<Vec<Output>> {
        let mut tasks = JoinSet::new();
        for producer in 0..producers.min(inputs.len()) {
            let codec = Arc::clone(codec);
            let inputs = Arc::clone(inputs);
            tasks.spawn(async move {
                let mut output = Vec::new();
                for index in (producer..inputs.len()).step_by(producers) {
                    let blob = match mode {
                        Mode::Stream => encode(&codec, &inputs[index], index).await?,
                        Mode::Stage => {
                            stage(Arc::clone(&codec), inputs[index].clone(), index).await?
                        }
                    };
                    output.push(blob);
                }
                Ok::<_, anyhow::Error>(output)
            });
        }
        let mut output = Vec::new();
        while let Some(result) = tasks.join_next().await {
            output.extend(result??);
        }
        Ok(output)
    }

    fn verify(inputs: &[Input], outputs: &[Output]) -> Result<()> {
        let mut seen = vec![false; inputs.len()];
        for output in outputs {
            let input = inputs
                .get(output.index)
                .context("unknown CAS probe output")?;
            ensure!(
                !std::mem::replace(&mut seen[output.index], true),
                "duplicate CAS probe output"
            );
            transfer_native_blob(
                output.wire.as_slice(),
                io::sink(),
                io::sink(),
                input.blob,
                BlobEncoding::ZstdChunks,
            )?;
        }
        ensure!(seen.into_iter().all(|v| v), "missing CAS probe outputs");
        Ok(())
    }

    async fn benchmark(
        label: &str,
        round: usize,
        codec: &Arc<CasCodec>,
        inputs: &Arc<[Input]>,
        producers: usize,
        mode: Mode,
    ) -> Result<()> {
        let before = codec.statistics();
        let fallback = codec.sync_cpu_fallback_frames();
        let cpu = cpu_time()?;
        let start = Instant::now();
        let output = run(codec, inputs, producers, mode).await?;
        let wall = start.elapsed();
        let cpu = cpu_time()?
            .checked_sub(cpu)
            .context("process CPU clock moved backwards")?;
        let after = codec.statistics();
        verify(inputs, &output)?;
        ensure!(
            after.frames == 0 && after.bytes == 0 && after.failed_frames == 0,
            "CAS probe did not retire all frames"
        );
        let mut latencies = output.iter().map(|o| o.elapsed).collect::<Vec<_>>();
        latencies.sort_unstable();
        let p95 = latencies
            .get((latencies.len() - 1) * 95 / 100)
            .context("empty CAS probe timing")?;
        let raw = inputs.iter().map(|input| input.blob.size).sum::<u64>();
        let wire = output.iter().map(|output| output.wire.len()).sum::<usize>();
        println!(
            "{label},{round},{producers},{},{raw},{wire},{:.6},{:.6},{:.6},{},{},{},{},{},{},{:.6},{},{}",
            inputs.len(),
            wall.as_secs_f64(),
            cpu.as_secs_f64(),
            p95.as_secs_f64(),
            after.cpu_frames - before.cpu_frames,
            after.gpu_frames - before.gpu_frames,
            after.gpu_batches - before.gpu_batches,
            after.shared_gpu_batches - before.shared_gpu_batches,
            after.peak_batch,
            after.peak_bytes,
            after
                .queue_dwell
                .saturating_sub(before.queue_dwell)
                .as_secs_f64(),
            after.gpu_failures - before.gpu_failures,
            codec.sync_cpu_fallback_frames() - fallback
        );
        Ok(())
    }

    pub async fn main() -> Result<()> {
        let mut args = std::env::args_os().skip(1).collect::<Vec<_>>().into_iter();
        let cpu_config = fs::read(args.next().context("CPU profile JSON")?)?;
        let mixed_config = fs::read(args.next().context("mixed profile JSON")?)?;
        let directory = args.next().context("CAS corpus directory")?;
        let producers = args
            .next()
            .context("producer count")?
            .to_str()
            .context("invalid producer count")?
            .parse::<usize>()?;
        let rounds = args
            .next()
            .context("round count")?
            .to_str()
            .context("invalid round count")?
            .parse::<usize>()?;
        let mode = match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
            None | Some("stream") => Mode::Stream,
            Some("stage") => Mode::Stage,
            _ => anyhow::bail!("unknown probe mode"),
        };
        ensure!(
            producers > 0 && rounds > 0 && args.next().is_none(),
            "invalid CAS probe arguments"
        );
        let inputs = load(Path::new(&directory))?;
        let cpu =
            Arc::new(CasCodec::new(&serde_json::from_slice::<CasCodecConfig>(&cpu_config)?).await?);
        let mixed = Arc::new(
            CasCodec::new(&serde_json::from_slice::<CasCodecConfig>(&mixed_config)?).await?,
        );
        verify(&inputs, &run(&cpu, &inputs, producers, mode).await?)?;
        verify(&inputs, &run(&mixed, &inputs, producers, mode).await?)?;
        println!(
            "mode,round,producers,blobs,raw_bytes,wire_bytes,wall_seconds,cpu_seconds,blob_p95_seconds,cpu_frames,gpu_frames,gpu_batches,shared_gpu_batches,peak_batch,peak_bytes,queue_dwell_seconds,gpu_failures,sync_cpu_fallback_frames"
        );
        for round in 0..rounds {
            let modes = if round % 2 == 0 {
                [("cpu", &cpu), ("mixed", &mixed)]
            } else {
                [("mixed", &mixed), ("cpu", &cpu)]
            };
            for (label, codec) in modes {
                benchmark(label, round, codec, &inputs, producers, mode).await?;
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    linux::main().await
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("CAS codec probe requires Linux")
}
