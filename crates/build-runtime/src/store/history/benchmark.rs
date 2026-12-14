//! Manual metadata benchmark on a disposable copy of a pre-v2 scheduler catalog.
use std::{
    hint::black_box,
    sync::Barrier,
    time::{Duration, Instant},
};

use super::*;

const SAMPLE_COUNT: u64 = 128;
const ITERATIONS: usize = 512;

fn measure(
    label: &str,
    keys: &[ActionKey],
    width: usize,
    lookup: impl Fn(ActionKey) -> Result<()> + Sync,
) -> Result<()> {
    let barrier = Barrier::new(width);
    let (wall, mut latencies) = std::thread::scope(|scope| -> Result<_> {
        let mut jobs = Vec::with_capacity(width);
        let lookup = &lookup;
        let barrier = &barrier;
        for worker in 0..width {
            jobs.push(scope.spawn(move || -> Result<_> {
                let mut samples = Vec::with_capacity(ITERATIONS);
                barrier.wait();
                let started = Instant::now();
                for index in 0..ITERATIONS {
                    let before = Instant::now();
                    lookup(keys[(index + worker) % keys.len()])?;
                    samples.push(before.elapsed());
                }
                Ok((started.elapsed(), samples))
            }));
        }
        let mut wall = Duration::ZERO;
        let mut latencies = Vec::new();
        for job in jobs {
            let (elapsed, samples) = job
                .join()
                .map_err(|_| anyhow::anyhow!("receipt benchmark worker panicked"))??;
            wall = wall.max(elapsed);
            latencies.extend(samples);
        }
        Ok((wall, latencies))
    })?;
    latencies.sort_unstable();
    let micros = |duration: Duration| duration.as_secs_f64() * 1_000_000.0;
    println!(
        "{label} threads={width} lookups={} ops/s={:.0} p50_us={:.2} p95_us={:.2}",
        latencies.len(),
        f64::from(u32::try_from(latencies.len())?) / wall.as_secs_f64(),
        micros(latencies[latencies.len() / 2]),
        micros(latencies[(latencies.len() - 1) * 95 / 100]),
    );
    Ok(())
}

fn legacy_lookup(db: &Database, action: ActionKey) -> Result<ResultReceipt> {
    let read = db.begin_read()?;
    let table = read.open_table(WORKER_MANIFESTS)?;
    let value = table
        .get(&action.0)?
        .context("missing sampled legacy receipt")?;
    let receipt: WorkerReceipt = encoding().decode(value.value())?;
    Ok(ResultReceipt {
        generation: receipt.sequence,
        manifest: VerifiedOwnerManifest::new(receipt.manifest)?,
        producer: receipt.producer.context("missing result producer")?,
    })
}

// A controlled workload for repeatable measurements even without a fleet
// snapshot: small compiler outputs and larger generated trees, four action
// aliases per exact result. Payload bytes are irrelevant to catalog lookup.
fn controlled_catalog(directory: &Path) -> Result<()> {
    use crate::{Artifact, BlobRef, ContentId, TreeEntry, TreeManifest, TreeMetadata, TreePath};
    let catalog = ResultCatalog::open(directory, 18, 64 << 20)?;
    for group in 0..32_u8 {
        let artifact = if group % 4 == 0 {
            let entries = (0..512_u16)
                .map(|index| {
                    let mut data = [group; 4096];
                    data[..2].copy_from_slice(&index.to_le_bytes());
                    let blob = BlobRef {
                        id: ContentId::of(&data),
                        size: 4096,
                    };
                    Ok((
                        TreePath::new(format!("generated-{index:04}.o").into_bytes())?,
                        TreeEntry::File {
                            blob,
                            metadata: TreeMetadata::compiler_file(0o644),
                        },
                    ))
                })
                .collect::<Result<BTreeMap<_, _>>>()?;
            Artifact::Tree(TreeManifest {
                root: TreeMetadata::COMPILER_DIRECTORY,
                entries,
            })
        } else {
            Artifact::File {
                blob: BlobRef {
                    id: ContentId::of(&[group; 8192]),
                    size: 8192,
                },
                mode: None,
            }
        };
        let manifest = VerifiedOwnerManifest::new(ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("output".into(), artifact)]),
            stdout: None,
            stderr: None,
        })?;
        for alias in 0..4 {
            let action = ActionFingerprint {
                schema: format!("receipt-benchmark-{group}-{alias}"),
                components: BTreeMap::new(),
            };
            catalog.publish(
                &action,
                &manifest,
                PeerId::from_digest([group; 32]),
                None,
                ActionMode::Reuse,
            )?;
        }
    }
    let write = catalog.db.begin_write()?;
    let mut total = 0_u64;
    {
        let current = write.open_table(MANIFESTS)?;
        let mut old = write.open_table(WORKER_MANIFESTS)?;
        for entry in current.iter()? {
            let (action, bytes) = entry?;
            let receipt = Receipt::parse(bytes.value())?;
            let legacy = encoding().encode(&WorkerReceipt {
                sequence: receipt.header.sequence,
                manifest: receipt.manifest()?,
                producer: Some(receipt.header.producer),
            })?;
            total = total
                .checked_add(charge(legacy.len())?)
                .context("benchmark catalog charge overflow")?;
            old.insert(action.value(), legacy.as_slice())?;
        }
    }
    write.delete_table(MANIFESTS)?;
    write.open_table(STATE)?.insert(BYTES, total)?;
    write.commit()?;
    Ok(())
}

/// The snapshot must be an offline copy, never the active scheduler database.
/// Sample hash-ordered action keys uniformly; the same catalog and sample are
/// used before and after the migration, with warm page caches in both cases.
#[test]
#[ignore = "manual benchmark; provide a pre-v2 offline catalog path or an empty line on stdin"]
fn benchmark_receipt_catalog_snapshot() -> Result<()> {
    use super::super::{RESULT_EPOCH_KEY, STORE_EPOCH};
    use std::sync::atomic::Ordering;

    let mut source = String::new();
    std::io::stdin().read_line(&mut source)?;
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("result-catalog.redb");
    if source.trim().is_empty() {
        println!("controlled synthetic receipt corpus");
        controlled_catalog(temp.path())?;
    } else {
        println!("offline scheduler receipt corpus");
        fs::copy(source.trim(), &path)?;
    }
    let db = Database::builder()
        .set_cache_size(32 * 1024 * 1024)
        .open(&path)?;
    let (keys, epoch, result_epoch) = {
        let read = db.begin_read()?;
        let table = read.open_table(WORKER_MANIFESTS)?;
        let count = table.len()?;
        ensure!(count > 0, "empty receipt benchmark corpus");
        let stride = usize::try_from(count.div_ceil(SAMPLE_COUNT))?;
        let keys = table
            .iter()?
            .step_by(stride)
            .map(|entry| Ok(ActionKey(*entry?.0.value())))
            .collect::<Result<Vec<_>>>()?;
        let state = read.open_table(STORE_EPOCH)?;
        let epoch = state.get(0)?.context("missing cache epoch")?.value();
        let result_epoch = state
            .get(RESULT_EPOCH_KEY)?
            .context("missing result epoch")?
            .value();
        println!("receipt corpus entries={count} sample={}", keys.len());
        (keys, epoch, result_epoch)
    };
    let expected = keys
        .iter()
        .map(|&key| {
            let receipt = legacy_lookup(&db, key)?;
            Ok((receipt.generation, receipt.result(), receipt.producer))
        })
        .collect::<Result<Vec<_>>>()?;
    let distinct = expected
        .iter()
        .map(|(_, result, _)| *result)
        .collect::<BTreeSet<_>>();
    println!("sample exact result identities={}", distinct.len());
    for width in [1, 8] {
        measure("legacy", &keys, width, |key| {
            black_box(legacy_lookup(&db, key)?);
            Ok(())
        })?;
    }
    drop(db);
    let catalog = ResultCatalog::open_inner(temp.path(), epoch, result_epoch, u64::MAX)?;
    for (&key, &expected) in keys.iter().zip(&expected) {
        let receipt = catalog.lookup(key)?.context("missing migrated receipt")?;
        ensure!(
            (receipt.generation, receipt.result(), receipt.producer) == expected,
            "migration changed sampled receipt"
        );
    }
    for width in [1, 8] {
        let before = catalog.verified.loads.load(Ordering::Relaxed);
        measure("verified", &keys, width, |key| {
            black_box(catalog.lookup(key)?.context("missing sampled receipt")?);
            Ok(())
        })?;
        println!(
            "verified full preparations={}",
            catalog.verified.loads.load(Ordering::Relaxed) - before
        );
        measure("refresh-header", &keys, width, |key| {
            black_box(catalog.previous(key)?.context("missing sampled receipt")?);
            Ok(())
        })?;
    }
    Ok(())
}
