//! Scheduler pulls a revisioned view over each verified duplex link. An edge
//! is confirmed only when both endpoint reports identify the same connection
//! and agree on the two socket perspectives (including asymmetric NAT).
use anyhow::{Context, Result, ensure};
use sccache_cluster_identity::{
    Role,
    mesh::{LinkInfo, Mesh, ServiceRegistration},
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Weak};

const WATCH: u16 = 7;
const PAGE: usize = 128;
#[cfg(feature = "dist-server")]
const MAX_LINKS: usize = 4096;

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Query {
    revision: Option<u64>,
    offset: usize,
}

#[derive(Serialize, Deserialize)]
struct Report {
    revision: u64,
    links: Vec<LinkInfo>,
    next: Option<usize>,
}

pub(super) fn register(mesh: &Arc<Mesh>) -> Result<ServiceRegistration> {
    let owner = Arc::downgrade(mesh);
    mesh.register(WATCH, move |peer, request| {
        let owner = owner.clone();
        async move {
            ensure!(
                peer.role == Role::Scheduler,
                "topology observation requires scheduler identity"
            );
            let query = sccache_cluster_identity::mesh::decode(&request)?;
            let report = page(&owner, query).await?;
            sccache_cluster_identity::mesh::encode(&report)
        }
    })
}

fn verified(mesh: &Mesh) -> Vec<LinkInfo> {
    mesh.links()
        .into_iter()
        .filter(|link| link.round_trip.is_some())
        .collect()
}

async fn page(owner: &Weak<Mesh>, query: Query) -> Result<Report> {
    let mut changes = owner
        .upgrade()
        .context("mesh is shutting down")?
        .subscribe();
    loop {
        let revision = *changes.borrow_and_update();
        if query.revision != Some(revision) || query.offset != 0 {
            let mesh = owner.upgrade().context("mesh is shutting down")?;
            let links = verified(&mesh);
            drop(mesh);
            if changes.has_changed()? {
                continue;
            }
            let offset = if query.revision == Some(revision) {
                query.offset
            } else {
                0
            };
            ensure!(offset <= links.len(), "invalid topology page cursor");
            let next = offset.saturating_add(PAGE);
            let remaining = (next < links.len()).then_some(next);
            return Ok(Report {
                revision,
                links: links.into_iter().skip(offset).take(PAGE).collect(),
                next: remaining,
            });
        }
        changes.changed().await?;
    }
}

#[cfg(feature = "dist-server")]
mod collect;
#[cfg(feature = "dist-server")]
pub(in crate::dist) use collect::Topology;
