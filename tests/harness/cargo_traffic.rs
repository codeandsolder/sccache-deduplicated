//! Actual encoded CAS-body accounting for the real mixed Cargo graph.
use anyhow::{Context, Result, ensure};
use sccache::build_runtime::{
    ActionKey, BlobRef, ContentId,
    provenance::{Origin, ProvenanceJournal},
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

#[derive(Default)]
pub struct Traffic {
    scheduler: Vec<Transfer>,
    worker: Vec<Transfer>,
    origin: Vec<Transfer>,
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
    pub fn read(root: &Path) -> Result<Self> {
        Ok(Self {
            scheduler: read_log(&root.join("scheduler.log"))?,
            worker: read_log(&root.join("server.log"))?,
            origin: read_log(&root.join("node.log"))?,
        })
    }

    // Exactly one origin and one executor. Body observations are recorded
    // on the serving endpoint: a push is recorded by the receiver and a
    // pull by the sender. Include both endpoints without double counting.
    fn totals(&self) -> [u64; 4] {
        [
            bytes(&self.scheduler, "Receive", "node", None),
            bytes(&self.scheduler, "Send", "node", None),
            self.origin_to_worker(None),
            self.worker_to_origin(None),
        ]
    }

    fn origin_to_worker(&self, blob: Option<&str>) -> u64 {
        bytes(&self.worker, "Receive", "node", blob) + bytes(&self.origin, "Send", "node", blob)
    }

    fn worker_to_origin(&self, blob: Option<&str>) -> u64 {
        bytes(&self.worker, "Send", "node", blob) + bytes(&self.origin, "Receive", "node", blob)
    }

    pub fn report(&self, phase: &str, previous: &Self) {
        let current = self.totals();
        let baseline = previous.totals();
        let [
            worker_to_scheduler,
            scheduler_to_client,
            client_to_worker,
            worker_to_client,
        ] = std::array::from_fn(|index| current[index] - baseline[index]);
        println!(
            "Cargo CAS encoded body bytes ({phase}): worker->scheduler={worker_to_scheduler}, scheduler->client={scheduler_to_client}, client->worker={client_to_worker}, worker->client={worker_to_client}"
        );
    }

    fn client_upload_bytes(&self, id: ContentId) -> u64 {
        let id = blake3::Hash::from_bytes(id.0).to_hex();
        self.origin_to_worker(Some(id.as_str()))
            + bytes(&self.scheduler, "Receive", "node", Some(id.as_str()))
    }

    fn client_download_bytes(&self, id: ContentId) -> u64 {
        let id = blake3::Hash::from_bytes(id.0).to_hex();
        let id = Some(id.as_str());
        bytes(&self.scheduler, "Send", "node", id) + self.worker_to_origin(id)
    }
}

/// Distinguish legitimately new action identities from a repeated execution
/// of an already cached action. Rust source may observe its physical `OUT_DIR`
/// or manifest path; a new lease is not necessarily the same compiler input.
pub struct ExecutionEvidence {
    executed: BTreeSet<ActionKey>,
}

impl ExecutionEvidence {
    pub fn read(journal: &Path) -> Result<Self> {
        let graph = ProvenanceJournal::open(journal.to_owned(), 64 * 1024 * 1024)?.graph()?;
        Ok(Self {
            executed: graph
                .records()
                .filter(|record| record.origin() == Origin::Executed)
                .map(sccache::build_runtime::provenance::ActionProvenance::action)
                .collect(),
        })
    }

    pub fn verify_reuse(
        &self,
        previous: &Self,
        new_executions: usize,
        stage_log: &Path,
    ) -> Result<()> {
        let new_identities = self.executed.difference(&previous.executed).count();
        if new_executions != new_identities {
            let stages = fs::read_to_string(stage_log)?;
            let stages = stages
                .lines()
                .filter(|line| line.contains("native stage completed:"))
                .collect::<Vec<_>>()
                .join("\n");
            anyhow::bail!(
                "{new_executions} executions but only {new_identities} new action identities; repeated execution or missing provenance\n{stages}"
            );
        }
        println!("Verified {new_identities} new compiler identities and no repeated executions");
        Ok(())
    }
}

/// A real final executable must be produced by an executed remote compiler
/// that consumed at least one independently produced CAS reference without
/// either downloading or uploading that content on the client.
pub fn verify_retained_dependency(
    journal: PathBuf,
    binary: &Path,
    traffic: &Traffic,
) -> Result<()> {
    let [
        worker_to_scheduler,
        scheduler_to_client,
        client_to_worker,
        worker_to_client,
    ] = traffic.totals();
    ensure!(
        worker_to_scheduler + scheduler_to_client == 0,
        "unexpected scheduler CAS relay"
    );
    ensure!(client_to_worker > 0, "missing measured cold input transfer");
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
