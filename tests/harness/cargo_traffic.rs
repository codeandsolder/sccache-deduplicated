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
        .filter_map(|line| line.split_once("direction=").map(|(_, body)| body))
        .map(|body| {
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

    fn client_bytes(&self, id: ContentId) -> u64 {
        let id = blake3::Hash::from_bytes(id.0).to_hex();
        let id = Some(id.as_str());
        bytes(&self.scheduler, "Receive", "client", id)
            + bytes(&self.scheduler, "Send", "client", id)
            + bytes(&self.worker, "Send", "client", id)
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
    let closure = graph.closure(final_blob, |_, _| false)?;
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
                && traffic.client_bytes(blob.id) == 0
            {
                let producer = graph.closure(blob, |_, _| false)?;
                if producer.actions.iter().any(|id| *id != action_id) {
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
    println!("Verified retained downstream CAS inputs without client body traffic: {retained:?}");
    Ok(())
}
