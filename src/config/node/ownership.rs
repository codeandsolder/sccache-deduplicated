//! Ownership migration inventory for an existing split worker. The output
//! deliberately contains paths only, never enrollment tokens or private keys.
use super::{FileConfig, server};
use crate::{config::scheduler, errors::Result};
use anyhow::{Context, ensure};
use serde::Serialize;
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

#[derive(Debug, Serialize)]
pub struct WorkerStoragePlan {
    pub worker_roots: Vec<PathBuf>,
}

// Resolve missing protected paths through their existing ancestors. Do not
// let an alias in a future trace or credential path evade the overlap test.
fn resolved(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute()
            && !path
                .components()
                .any(|part| matches!(part, Component::ParentDir)),
        "ownership planning requires absolute paths without parent traversal: {}",
        path.display()
    );
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            ensure!(
                !fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_symlink()),
                "dangling symlink in storage plan: {}",
                path.display()
            );
            let parent = path.parent().context("missing storage path parent")?;
            Ok(resolved(parent)?.join(path.file_name().context("missing storage path name")?))
        }
        Err(error) => Err(error).with_context(|| format!("resolve {}", path.display())),
    }
}

fn overlaps(first: &Path, second: &Path) -> bool {
    first.starts_with(second) || second.starts_with(first)
}

impl WorkerStoragePlan {
    /// Inventory worker-owned roots and ensure that none overlap another role's
    /// configured storage or shared immutable administrator inputs.
    ///
    /// # Errors
    /// Missing or aliased worker directories, invalid protected paths, or any
    /// overlap with scheduler/submission storage or administrator inputs.
    pub fn from_roles(
        submission: &FileConfig,
        worker: &server::Config,
        scheduler: Option<&scheduler::Config>,
        config_paths: &[PathBuf],
    ) -> Result<Self> {
        let client = submission
            .dist
            .cluster
            .as_ref()
            .context("missing submission identity")?;
        let native = &worker.native_worker;
        let mut roots = vec![
            &native.directory,
            &native.index_directory,
            &worker.cluster.directory,
        ];
        if let Some(execution) = &native.execution {
            roots.push(&execution.scratch);
        }
        if let Some(trace) = &worker.traces {
            roots.push(&trace.spool_directory);
        }
        let mut protected = vec![
            &client.directory,
            &client.ca_certificate,
            &worker.cluster.ca_certificate,
        ];
        protected.extend(submission.dist.native_installation_catalogs.iter());
        protected.extend(submission.dist.native_provenance_directory.iter());
        protected.extend(submission.dist.cas_codec.iter());
        protected.extend(worker.cas_codec.iter());
        if let Some(execution) = &native.execution {
            protected.push(&execution.bubblewrap);
        }
        if let Some(trace) = &submission.traces {
            protected.push(&trace.spool_directory);
        }
        if let Some(scheduler) = scheduler {
            protected.extend([
                &scheduler.cluster_directory,
                &scheduler.native_cache.index_directory,
            ]);
            protected.extend(scheduler.cas_codec.iter());
            protected.extend(scheduler.maintenance_drain_file.iter());
            if let Some(trace) = &scheduler.traces {
                protected.push(&trace.spool_directory);
            }
            if let Some(dashboard) = &scheduler.dashboard {
                protected.push(&dashboard.assets);
            }
        }
        protected.extend(config_paths.iter());

        let protected = protected
            .into_iter()
            .map(|path| resolved(path))
            .collect::<Result<Vec<_>>>()?;
        let mut worker_roots = Vec::new();
        for root in roots {
            let path = resolved(root)?;
            ensure!(
                &path == root && path.parent().is_some() && path.is_dir(),
                "worker migration requires an existing canonical dedicated directory: {}",
                root.display()
            );
            for other in &protected {
                ensure!(
                    !overlaps(&path, other),
                    "worker directory {} overlaps protected path {}",
                    path.display(),
                    other.display()
                );
            }
            worker_roots.push(path);
        }
        // The native store permits a shared CAS/index directory. Transfer
        // each inode namespace once, even when two configured roots nest.
        worker_roots.sort();
        worker_roots.dedup();
        let mut minimal: Vec<PathBuf> = Vec::new();
        for root in worker_roots {
            if !minimal.iter().any(|parent| root.starts_with(parent)) {
                minimal.push(root);
            }
        }
        Ok(Self {
            worker_roots: minimal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::node::tests::roles;

    #[test]
    fn migration_inventory_resolves_protected_aliases_and_excludes_other_roles() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let (mut client, mut worker) = roles()?;
        let dir = |name: &str| -> Result<PathBuf> {
            let path = root.join(name);
            fs::create_dir_all(&path)?;
            Ok(path)
        };
        let client_identity = dir("client")?;
        let cluster = client
            .config
            .dist
            .cluster
            .as_mut()
            .context("client cluster")?;
        cluster.directory = client_identity.clone();
        let ca = root.join("ca.pem");
        fs::write(&ca, b"fixture CA")?;
        cluster.ca_certificate = ca.clone();
        worker.cluster.ca_certificate = ca;
        worker.cluster.directory = dir("worker")?;
        worker.native_worker.directory = dir("store")?;
        worker.native_worker.index_directory = worker.native_worker.directory.clone();
        let execution = worker
            .native_worker
            .execution
            .as_mut()
            .context("execution")?;
        execution.scratch = dir("scratch")?;
        let expected = vec![
            root.join("scratch"),
            root.join("store"),
            root.join("worker"),
        ];
        let plan = WorkerStoragePlan::from_roles(&client.config, &worker, None, &[])?;
        assert_eq!(plan.worker_roots, expected);
        let mut scheduler: scheduler::Config = toml::from_str(scheduler::tests::BASE)?;
        scheduler.cluster_directory = dir("scheduler")?;
        scheduler.native_cache.index_directory = dir("scheduler-index")?;
        assert_eq!(
            WorkerStoragePlan::from_roles(&client.config, &worker, Some(&scheduler), &[])?
                .worker_roots,
            expected
        );
        scheduler.native_cache.index_directory = worker.native_worker.directory.join("future");
        assert!(
            WorkerStoragePlan::from_roles(&client.config, &worker, Some(&scheduler), &[]).is_err()
        );
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&worker.native_worker.directory, &alias)?;
        client
            .config
            .dist
            .cluster
            .as_mut()
            .context("cluster")?
            .directory = alias.join("future");
        assert!(WorkerStoragePlan::from_roles(&client.config, &worker, None, &[]).is_err());
        client
            .config
            .dist
            .cluster
            .as_mut()
            .context("cluster")?
            .directory = client_identity;
        worker.native_worker.index_directory = alias;
        assert!(WorkerStoragePlan::from_roles(&client.config, &worker, None, &[]).is_err());
        Ok(())
    }
}
