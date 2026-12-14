//! Measure verified, sequential native CAS decoding independently of disk
//! or network delivery. The input corpus is supplied by the caller.
use anyhow::{Context, Result, ensure};
use sccache_build::{BlobEncoding, BlobRef, BlobWireEncoder, ContentId, transfer_native_blob};
use std::{
    fs::File,
    io::{self, Read},
    time::{Duration, Instant},
};

fn cpu_time() -> Result<Duration> {
    let time = rustix::time::clock_gettime(rustix::time::ClockId::ProcessCPUTime);
    Ok(Duration::new(
        u64::try_from(time.tv_sec)?,
        u32::try_from(time.tv_nsec)?,
    ))
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = args
        .next()
        .context("usage: cas_decode_probe INPUT ROUNDS")?;
    let rounds = args
        .next()
        .context("missing round count")?
        .to_string_lossy()
        .parse::<u32>()?;
    ensure!(
        rounds > 0 && args.next().is_none(),
        "invalid round count or extra arguments"
    );
    let mut data = Vec::new();
    File::open(path)?
        .take(64 * 1024 * 1024)
        .read_to_end(&mut data)?;
    ensure!(!data.is_empty(), "empty probe input");
    let blob = BlobRef {
        id: ContentId::of(&data),
        size: u64::try_from(data.len())?,
    };
    let (mut encoder, header) = BlobWireEncoder::new(blob.size)?;
    let mut wire = header.to_vec();
    let mut rest = data.as_slice();
    while !rest.is_empty() {
        let (frame, remaining) = rest.split_at(encoder.next_frame_size());
        for chunk in encoder.frame(&mut frame.to_vec())?.into_chunks() {
            wire.extend_from_slice(&chunk);
        }
        rest = remaining;
    }
    let mut decoded = Vec::new();
    transfer_native_blob(
        wire.as_slice(),
        io::sink(),
        &mut decoded,
        blob,
        BlobEncoding::ZstdChunks,
    )?;
    ensure!(decoded == data, "probe roundtrip mismatch");
    drop(decoded);
    drop(data);
    let cpu = cpu_time()?;
    let start = Instant::now();
    for _ in 0..rounds {
        transfer_native_blob(
            std::hint::black_box(wire.as_slice()),
            io::sink(),
            io::sink(),
            blob,
            BlobEncoding::ZstdChunks,
        )?;
    }
    let elapsed = start.elapsed();
    let cpu = cpu_time()?.saturating_sub(cpu);
    println!(
        "logical_bytes={} encoded_bytes={} rounds={rounds} wall_ms={:.3} cpu_ms={:.3}",
        blob.size,
        wire.len(),
        elapsed.as_secs_f64() * 1000.0,
        cpu.as_secs_f64() * 1000.0
    );
    Ok(())
}
