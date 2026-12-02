//! Actual encoded CAS-body accounting for the real mixed Cargo graph.
use anyhow::{Context, Result, ensure};
use sccache::build_runtime::{
    BlobRef, ContentId,
    provenance::{Origin, ProvenanceJournal},
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

#[derive(Default)]
pub(super) struct Traffic {
    scheduler: Vec<Transfer>,
    worker: Vec<Transfer>,
}

struct Transfer {
    direction: String,
    role: String,
    blob: String,
    bytes: u64,
}

fn read_log(path: &Path) -> Result<Vec<Transfer>> {
    fs::read_to_string(path)?
        .lines()
        .filter(|line| line.contains("native_body_transfer"))
        .map(|line| {
            let (_, body) = line
                .split_once("direction=")
                .context("malformed transfer trace")?;
            let mut fields = body.split_whitespace();
            let direction = fields
                .next()
                .context("missing transfer direction")?
                .to_owned();
            let role = fields
                .next()
                .and_then(|field| field.strip_prefix("role="))
                .context("missing transfer role")?
                .to_owned();
            let blob = fields
                .next()
                .and_then(|field| field.strip_prefix("blob="))
                .context("missing transfer identity")?
                .to_owned();
            let bytes = fields
                .next()
                .and_then(|field| field.strip_prefix("bytes="))
                .context("missing transfer byte count")?
                .parse()?;
            Ok(Transfer {
                direction,
                role,
                blob,
                bytes,
            })
        })
        .collect()
}

fn bytes(transfers: &[Transfer], direction: &str, role: &str, blob: Option<&str>) -> u64 {
    transfers
        .iter()
        .filter(|entry| {
            entry.direction == direction
                && entry.role == role
                && blob.is_none_or(|id| id == entry.blob)
        })
        .map(|entry| entry.bytes)
        .sum()
}

impl Traffic {
    pub(super) fn read(root: &Path) -> Result<Self> {
        Ok(Self {
            scheduler: read_log(&root.join("scheduler.log"))?,
            worker: read_log(&root.join("server.log"))?,
        })
    }

    fn totals(&self) -> [u64; 4] {
        [
            bytes(&self.scheduler, "Receive", "worker", None),
            bytes(&self.scheduler, "Send", "client", None),
            bytes(&self.scheduler, "Receive", "client", None),
            bytes(&self.worker, "Send", "client", None),
        ]
    }

    pub(super) fn report(&self, phase: &str, previous: &Self) {
        let [
            worker_to_scheduler,
            scheduler_to_client,
            client_to_scheduler,
            worker_to_client,
        ] = self.totals();
        let [old_ws, old_sc, old_cs, old_wc] = previous.totals();
        println!(
            "Cargo CAS encoded body bytes ({phase}): worker->scheduler={}, scheduler->client={}, client->scheduler={}, worker->client={}",
            worker_to_scheduler - old_ws,
            scheduler_to_client - old_sc,
            client_to_scheduler - old_cs,
            worker_to_client - old_wc,
        );
    }

    fn client_upload_bytes(&self, id: ContentId) -> u64 {
        let id = blake3::Hash::from_bytes(id.0).to_hex();
        bytes(&self.scheduler, "Receive", "client", Some(id.as_str()))
    }

    fn client_download_bytes(&self, id: ContentId) -> u64 {
        let id = blake3::Hash::from_bytes(id.0).to_hex();
        let id = Some(id.as_str());
        bytes(&self.scheduler, "Send", "client", id) + bytes(&self.worker, "Send", "client", id)
    }
}

/// A real final executable must be produced by an executed remote compiler
/// that consumed at least one independently produced CAS reference without
/// either downloading or uploading that content on the client.
pub(super) fn verify_retained_dependency(
    journal: PathBuf,
    binary: &Path,
    traffic: &Traffic,
) -> Result<()> {
    let [
        _,
        scheduler_to_client,
        client_to_scheduler,
        worker_to_client,
    ] = traffic.totals();
    ensure!(
        client_to_scheduler > 0,
        "missing measured cold input transfer"
    );
    ensure!(
        scheduler_to_client + worker_to_client > 0,
        "missing measured result transfer"
    );
    let graph = ProvenanceJournal::open(journal, 64 * 1024 * 1024)?.graph()?;
    let contents = fs::read(binary)?;
    let final_blob = BlobRef {
        id: ContentId::of(&contents),
        size: u64::try_from(contents.len())?,
    };
    // This fixture has no registry packages: all immutable input references
    // must resolve to an independent compiler-produced artifact. Follow them
    // transitively, not merely the final link's immediate dependencies.
    let closure = graph.closure(final_blob, |action, input| {
        input.blob.is_some_and(|blob| action.references_blob(blob))
    })?;
    let mut referenced = BTreeSet::new();
    let mut retained = BTreeSet::new();
    for action_id in closure.actions {
        let action = graph
            .action(action_id)
            .context("missing executable producer")?;
        if action.origin() != Origin::Executed {
            continue;
        }
        graph.visit_inputs(action_id, |input| {
            if let Some(blob) = input.blob
                && blob.size > 0
                && action.references_blob(blob)
            {
                ensure!(
                    traffic.client_upload_bytes(blob.id) == 0,
                    "retained dependency {:?} was unnecessarily uploaded by the client",
                    blob.id,
                );
                referenced.insert((blob.id, blob.size));
                if traffic.client_download_bytes(blob.id) == 0 {
                    retained.insert((blob.id, blob.size));
                }
            }
            Ok(())
        })?;
    }
    ensure!(
        !retained.is_empty(),
        "no independently produced retained input avoided client transfer"
    );
    let logical =
        |blobs: &BTreeSet<(ContentId, u64)>| blobs.iter().map(|(_, size)| size).sum::<u64>();
    println!(
        "Verified {} referenced inputs ({} logical bytes) with no client uploads; {} inputs ({} logical bytes) also required no client download: {retained:?}",
        referenced.len(),
        logical(&referenced),
        retained.len(),
        logical(&retained),
    );
    Ok(())
}
