use super::{MAX_LINKS, PAGE, Query, Report, WATCH, verified};
use crate::dist::cluster::mesh::PathTask;
use anyhow::{Result, ensure};
use sccache_cluster_identity::{
    PeerId,
    mesh::{Link, LinkInfo, Mesh},
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

const MAX_OBSERVATIONS: usize = 262_144;
type Reports = BTreeMap<PeerId, ([u8; 16], Vec<LinkInfo>)>;

/// The scheduler's verified network graph. A remote report cannot create a
/// confirmed edge by itself, and expires with its exact reporting connection.
pub(in crate::dist) struct Topology {
    #[cfg(feature = "scheduler-dashboard")]
    local: PeerId,
    mesh: Arc<Mesh>,
    reports: Mutex<Reports>,
}

impl Topology {
    pub(in crate::dist) fn new(local: PeerId, mesh: Arc<Mesh>) -> Arc<Self> {
        #[cfg(not(feature = "scheduler-dashboard"))]
        let _ = local;
        Arc::new(Self {
            #[cfg(feature = "scheduler-dashboard")]
            local,
            mesh,
            reports: Mutex::default(),
        })
    }

    pub(in crate::dist) fn start(
        self: &Arc<Self>,
        changed: impl Fn() + Send + Sync + 'static,
    ) -> Result<super::super::PathTask> {
        let topology = Arc::clone(self);
        let changed = Arc::new(changed);
        Ok(PathTask(crate::http_client::io_runtime()?.spawn(
            async move {
                topology.supervise(changed).await;
            },
        )))
    }

    async fn supervise(self: Arc<Self>, changed: Arc<dyn Fn() + Send + Sync>) {
        let mut revisions = self.mesh.subscribe();
        let mut tasks: HashMap<PeerId, ([u8; 16], PathTask)> = HashMap::new();
        loop {
            let _ = revisions.borrow_and_update();
            let links = verified(&self.mesh);
            tasks.retain(|peer, (generation, task)| {
                !task.0.is_finished()
                    && links
                        .iter()
                        .any(|info| info.remote.id == *peer && info.connection == *generation)
            });
            for info in links {
                let peer = info.remote.id;
                if tasks.contains_key(&peer) {
                    continue;
                }
                let Some(link) = self.mesh.best_link(peer, info.remote.role) else {
                    continue;
                };
                let topology = Arc::clone(&self);
                let changed = Arc::clone(&changed);
                let generation = link.info().connection;
                tasks.insert(
                    peer,
                    (
                        generation,
                        PathTask(tokio::spawn(async move {
                            ReportOwner::new(topology, link, changed).run().await;
                        })),
                    ),
                );
            }
            changed();
            if revisions.changed().await.is_err() {
                break;
            }
        }
    }

    fn set(&self, peer: PeerId, generation: [u8; 16], links: Vec<LinkInfo>) -> Result<()> {
        let mut reports = self.reports.lock().unwrap_or_else(PoisonError::into_inner);
        if reports
            .get(&peer)
            .is_some_and(|(current, _)| *current == generation)
        {
            let others = reports
                .iter()
                .filter(|(id, _)| **id != peer)
                .map(|(_, (_, links))| links.len())
                .sum::<usize>();
            ensure!(
                others.saturating_add(links.len()) <= MAX_OBSERVATIONS,
                "mesh topology observation budget exhausted"
            );
            reports.insert(peer, (generation, links));
        }
        drop(reports);
        Ok(())
    }

    /// One edge for each confirmed interface pair. The source and target
    /// observations retain their own local interface and translated address.
    #[cfg(feature = "scheduler-dashboard")]
    #[must_use = "only bilateral live observations establish topology"]
    pub(in crate::dist) fn confirmed(&self) -> Vec<(PeerId, LinkInfo)> {
        let local = verified(&self.mesh);
        let reports = self.reports.lock().unwrap_or_else(PoisonError::into_inner);
        let mut observations = BTreeMap::new();
        observations.insert(self.local, local.as_slice());
        for (&peer, (generation, links)) in reports.iter() {
            if local
                .iter()
                .any(|link| link.remote.id == peer && link.connection == *generation)
            {
                observations.insert(peer, links.as_slice());
            }
        }
        let result = confirmed(&observations);
        drop(reports);
        result
    }
}

#[cfg(any(test, feature = "scheduler-dashboard"))]
fn confirmed(observations: &BTreeMap<PeerId, &[LinkInfo]>) -> Vec<(PeerId, LinkInfo)> {
    let mut reverse = HashMap::new();
    for (&peer, links) in observations {
        for link in *links {
            if link.round_trip.is_some() {
                reverse.insert((peer, link.remote.id, link.connection), link);
            }
        }
    }
    reverse
        .iter()
        .filter_map(|(&(peer, remote, nonce), link)| {
            if peer >= remote {
                return None;
            }
            let other = reverse.get(&(remote, peer, nonce))?;
            (link.remote.local_path == other.remote.remote_path
                && link.remote.remote_path == other.remote.local_path
                && link.initiated_by == other.initiated_by)
                .then_some((peer, **link))
        })
        .collect()
}

struct ReportOwner {
    topology: Arc<Topology>,
    link: Arc<Link>,
    peer: PeerId,
    generation: [u8; 16],
    changed: Arc<dyn Fn() + Send + Sync>,
}

impl ReportOwner {
    fn new(topology: Arc<Topology>, link: Arc<Link>, changed: Arc<dyn Fn() + Send + Sync>) -> Self {
        let info = link.info();
        let peer = info.remote.id;
        let generation = info.connection;
        topology
            .reports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer, (generation, Vec::new()));
        Self {
            topology,
            link,
            peer,
            generation,
            changed,
        }
    }

    async fn run(self) {
        let mut revision = None;
        let mut delay = Duration::from_millis(100);
        while !self.link.closed() {
            match self.read(revision).await {
                Ok((next, links)) => {
                    if let Err(error) = self.topology.set(self.peer, self.generation, links) {
                        warn!("topology report rejected: {error:#}");
                        return;
                    }
                    revision = Some(next);
                    delay = Duration::from_millis(100);
                    (self.changed)();
                }
                Err(error) => {
                    debug!("topology observation interrupted: {error:#}");
                    revision = None;
                    let _ = self.topology.set(self.peer, self.generation, Vec::new());
                    (self.changed)();
                    tokio::select! {
                        () = self.link.disconnected() => break,
                        () = tokio::time::sleep(delay) => {}
                    }
                    delay = (delay * 2).min(Duration::from_secs(5));
                }
            }
        }
    }

    async fn read(&self, since: Option<u64>) -> Result<(u64, Vec<LinkInfo>)> {
        let mut query = Query {
            revision: since,
            offset: 0,
        };
        let mut links = Vec::new();
        loop {
            let reply = self
                .link
                .call(WATCH, sccache_cluster_identity::mesh::encode(&query)?)
                .await?;
            let page: Report = sccache_cluster_identity::mesh::decode(&reply)?;
            if query.revision != Some(page.revision) {
                links.clear();
            }
            ensure!(
                page.links.len() <= PAGE
                    && links.len().saturating_add(page.links.len()) <= MAX_LINKS,
                "oversized topology report"
            );
            ensure!(
                page.links.iter().all(|link| link.remote.id != self.peer
                    && link.remote.local_path.valid()
                    && link.remote.remote_path.valid()
                    && link.round_trip.is_some()
                    && (link.initiated_by == self.peer || link.initiated_by == link.remote.id)),
                "invalid topology observation"
            );
            links.extend(page.links);
            if let Some(offset) = page.next {
                ensure!(offset == links.len(), "invalid topology continuation");
                query = Query {
                    revision: Some(page.revision),
                    offset,
                };
            } else {
                return Ok((page.revision, links));
            }
        }
    }
}

impl Drop for ReportOwner {
    fn drop(&mut self) {
        let mut reports = self
            .topology
            .reports
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if reports
            .get(&self.peer)
            .is_some_and(|(current, _)| *current == self.generation)
        {
            reports.remove(&self.peer);
            drop(reports);
            (self.changed)();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sccache_cluster_identity::{NetworkPath, Role, mesh::RemotePeer};

    #[test]
    fn topology_requires_matching_live_connection_incarnations() -> Result<()> {
        let a = PeerId::from_digest([1; 32]);
        let b = PeerId::from_digest([2; 32]);
        let path_a = NetworkPath::new("10.0.0.1".parse()?, "192.0.2.2".parse()?);
        let path_b = NetworkPath::new("10.0.1.1".parse()?, "192.0.2.1".parse()?);
        let forward = LinkInfo {
            remote: RemotePeer {
                id: b,
                role: Role::Worker,
                local_path: path_a,
                remote_path: path_b,
            },
            initiated_by: a,
            connection: [3; 16],
            round_trip: Some(Duration::from_millis(2)),
        };
        let mut back = LinkInfo {
            remote: RemotePeer {
                id: a,
                role: Role::Worker,
                local_path: path_b,
                remote_path: path_a,
            },
            ..forward
        };
        let first = [forward];
        assert_eq!(
            confirmed(&BTreeMap::from([(a, first.as_slice())])),
            [] as [(PeerId, LinkInfo); 0]
        );
        back.connection = [4; 16];
        assert_eq!(
            confirmed(&BTreeMap::from([
                (a, first.as_slice()),
                (b, [back].as_slice())
            ])),
            [] as [(PeerId, LinkInfo); 0]
        );
        back.connection = forward.connection;
        assert_eq!(
            confirmed(&BTreeMap::from([
                (a, first.as_slice()),
                (b, [back].as_slice())
            ])),
            [(a, forward)]
        );
        back.remote.remote_path = path_b;
        assert_eq!(
            confirmed(&BTreeMap::from([
                (a, first.as_slice()),
                (b, [back].as_slice())
            ])),
            [] as [(PeerId, LinkInfo); 0]
        );
        Ok(())
    }
}
