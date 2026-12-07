//! Configuration for a foreground node with submission and worker capabilities.
use super::{Config, EnvConfig, FileConfig, server, try_read_config_file};
use crate::errors::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub socket: PathBuf,
    pub config: FileConfig,
}

impl Submission {
    /// Resolve a daemon configuration without inheriting the caller's environment.
    /// # Errors
    /// Invalid submission socket or compiler configuration.
    pub fn into_config(self) -> Result<(PathBuf, Config)> {
        anyhow::ensure!(
            self.socket.is_absolute(),
            "node submission socket must be absolute"
        );
        anyhow::ensure!(
            !self.config.client_side_mode,
            "node submission cannot use caller-owned compilation"
        );
        let config = Config::from_env_and_file_configs(EnvConfig::default(), self.config)?;
        anyhow::ensure!(
            config.dist.native.is_some(),
            "node submission requires native CAS"
        );
        Ok((self.socket, config))
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub submission: Option<Submission>,
    pub worker: Option<server::Config>,
    pub cas_codec: Option<PathBuf>,
    pub traces: Option<crate::latency_trace::TraceConfig>,
}

impl NodeConfig {
    /// Load a node configuration and validate its process-wide ownership.
    /// # Errors
    /// Invalid config, no enabled capabilities, or incompatible role settings.
    pub fn from_path(path: &Path) -> Result<Option<Self>> {
        let config: Option<Self> = try_read_config_file(path)?;
        if let Some(config) = &config {
            config.validate()?;
        }
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.submission.is_some() || self.worker.is_some(),
            "node must enable submission or worker capability"
        );
        if let Some(submission) = &self.submission {
            anyhow::ensure!(
                submission.config.traces.is_none() && submission.config.dist.cas_codec.is_none(),
                "configure traces and CAS codec at node scope, not submission scope"
            );
        }
        if let Some(worker) = &self.worker {
            worker.validate_native_store()?;
            anyhow::ensure!(
                worker.traces.is_none() && worker.cas_codec.is_none(),
                "configure traces and CAS codec at node scope, not worker scope"
            );
        }
        if let (Some(submission), Some(worker)) = (&self.submission, &self.worker) {
            let client = submission
                .config
                .dist
                .cluster
                .as_ref()
                .context("combined node requires a cluster submission identity")?;
            anyhow::ensure!(
                client.scheduler_id == worker.cluster.scheduler_id,
                "submission and worker must belong to the same cluster"
            );
            // Current certificates authorize exactly one role. Keep the two
            // role-bound credential stores distinct until that protocol changes.
            anyhow::ensure!(
                client.directory != worker.cluster.directory,
                "submission and worker credentials require distinct directories"
            );
        }
        Ok(())
    }
}
