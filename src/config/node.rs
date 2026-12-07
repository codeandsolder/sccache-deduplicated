//! Configuration for a foreground node with submission and worker capabilities.
use super::{Config, EnvConfig, FileConfig, server, try_read_config_file};
use crate::errors::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

mod ownership;
pub use ownership::WorkerStoragePlan;

#[derive(Clone, Debug, Serialize, Deserialize)]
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
        let mut config = Config::from_env_and_file_configs(EnvConfig::default(), self.config)?;
        let native = config
            .dist
            .native
            .as_mut()
            .context("node submission requires native CAS")?;
        native
            .scheduler_recovery_state
            .get_or_insert_with(|| self.socket.with_file_name("scheduler-state"));
        Ok((self.socket, config))
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    #[serde(default)]
    pub timeouts: Option<sccache_timing::Timeouts>,
    pub submission: Option<Submission>,
    pub worker: Option<server::Config>,
    pub cas_codec: Option<PathBuf>,
    pub traces: Option<crate::latency_trace::TraceConfig>,
}

/// Explicit choice when both previously separate processes have different trace settings.
#[derive(Clone, Copy, Debug)]
pub enum TraceSource {
    Submission,
    Worker,
}

impl NodeConfig {
    /// Combine existing role settings, retaining their store and identity paths.
    /// # Errors
    /// Invalid roles, conflicting process-wide codecs or unresolved trace settings.
    pub fn compose(
        mut submission: Submission,
        mut worker: server::Config,
        trace_source: Option<TraceSource>,
    ) -> Result<Self> {
        let client_timeouts = submission.config.timeouts.take();
        let worker_timeouts = worker.timeouts.take();
        anyhow::ensure!(
            client_timeouts.is_none()
                || worker_timeouts.is_none()
                || client_timeouts == worker_timeouts,
            "submission and worker specify different process timeout policies; set them at node scope"
        );
        let client_codec = submission.config.dist.cas_codec.take();
        let worker_codec = worker.cas_codec.take();
        anyhow::ensure!(
            client_codec.is_none() || worker_codec.is_none() || client_codec == worker_codec,
            "submission and worker specify different CAS codecs"
        );
        let client_traces = submission.config.traces.take();
        let worker_traces = worker.traces.take();
        let traces = match trace_source {
            Some(TraceSource::Submission) => client_traces
                .context("submission has no trace configuration")?
                .into(),
            Some(TraceSource::Worker) => worker_traces
                .context("worker has no trace configuration")?
                .into(),
            None => {
                anyhow::ensure!(
                    client_traces.is_none()
                        || worker_traces.is_none()
                        || client_traces == worker_traces,
                    "different trace configurations require an explicit trace source"
                );
                client_traces.or(worker_traces)
            }
        };
        if let Some(execution) = &mut worker.native_worker.execution {
            execution
                .priority
                .get_or_insert(server::ExecutionPriority::BACKGROUND);
        }
        let node = Self {
            timeouts: client_timeouts.or(worker_timeouts),
            submission: Some(submission),
            worker: Some(worker),
            cas_codec: client_codec.or(worker_codec),
            traces,
        };
        node.validate()?;
        Ok(node)
    }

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

    /// Validate the complete configuration without starting services.
    /// # Errors
    /// Invalid or incompatible capability settings.
    pub fn validate(&self) -> Result<()> {
        super::validate_timeouts(self.timeouts.as_ref())?;
        anyhow::ensure!(
            self.submission.is_some() || self.worker.is_some(),
            "node must enable submission or worker capability"
        );
        if let Some(submission) = &self.submission {
            submission.clone().into_config()?;
            anyhow::ensure!(
                submission.config.traces.is_none()
                    && submission.config.dist.cas_codec.is_none()
                    && submission.config.timeouts.is_none(),
                "configure traces, CAS codec and timeouts at node scope, not submission scope"
            );
        }
        if let Some(worker) = &self.worker {
            worker.validate_native_store()?;
            anyhow::ensure!(
                worker.traces.is_none() && worker.cas_codec.is_none() && worker.timeouts.is_none(),
                "configure traces, CAS codec and timeouts at node scope, not worker scope"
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::latency_trace::TraceConfig;

    pub(super) fn roles() -> Result<(Submission, server::Config)> {
        let worker: server::Config = toml::from_str(super::super::WORKER_CONFIG_FIXTURE)?;
        let mut config: FileConfig = toml::from_str(
            r#"
[dist]
scheduler_url = "https://192.168.1.1"
[dist.native]
endpoint = "https://192.168.1.1:10502"
platform_contract = "test-linux"
request_timeout_secs = 120
build_timeout_secs = 600
renewal_interval_secs = 15
max_metadata_bytes = 67108864
max_result_bytes = 1073741824
"#,
        )?;
        let mut cluster = worker.cluster.clone();
        cluster.directory = "/tmp/client-identity".into();
        config.dist.cluster = Some(cluster);
        Ok((
            Submission {
                socket: "/run/sccache/client.sock".into(),
                config,
            },
            worker,
        ))
    }

    fn trace(instance: &str) -> TraceConfig {
        TraceConfig {
            endpoint: "https://localhost:4318".into(),
            instance: instance.into(),
            spool_directory: PathBuf::from("/tmp").join(instance),
            max_spool_bytes: 4096,
        }
    }

    #[test]
    fn node_submission_publishes_recovery_state_beside_socket() -> Result<()> {
        let (mut client, _) = roles()?;
        let (_, config) = client.clone().into_config()?;
        assert_eq!(
            config
                .dist
                .native
                .context("missing native config")?
                .scheduler_recovery_state,
            Some(PathBuf::from("/run/sccache/scheduler-state"))
        );
        let custom = PathBuf::from("/run/custom/recovery");
        client
            .config
            .dist
            .native
            .as_mut()
            .context("missing native config")?
            .scheduler_recovery_state = Some(custom.clone());
        let (_, config) = client.into_config()?;
        assert_eq!(
            config
                .dist
                .native
                .context("missing native config")?
                .scheduler_recovery_state,
            Some(custom)
        );
        Ok(())
    }

    #[test]
    fn composition_retains_role_configuration_and_round_trips() -> Result<()> {
        let (mut client, mut worker) = roles()?;
        let expected_client = client.config.clone();
        let mut expected_worker: server::Config = toml::from_str(&toml::to_string(&worker)?)?;
        expected_worker
            .native_worker
            .execution
            .as_mut()
            .context("missing execution")?
            .priority = Some(server::ExecutionPriority::BACKGROUND);
        let codec = PathBuf::from("/etc/sccache/codec.toml");
        client.config.dist.cas_codec = Some(codec.clone());
        worker.cas_codec = Some(codec.clone());
        worker.traces = Some(trace("worker"));
        let node = NodeConfig::compose(client, worker, None)?;
        let root = tempfile::tempdir()?;
        let path = root.path().join("node.toml");
        std::fs::write(&path, toml::to_string_pretty(&node)?)?;
        let loaded = NodeConfig::from_path(&path)?.context("missing node")?;
        assert_eq!(loaded.cas_codec, Some(codec));
        assert_eq!(loaded.traces, Some(trace("worker")));
        let submission = loaded.submission.context("missing submission")?;
        assert_eq!(submission.socket, PathBuf::from("/run/sccache/client.sock"));
        assert_eq!(submission.config, expected_client);
        assert_eq!(loaded.worker.context("missing worker")?, expected_worker);
        Ok(())
    }

    #[test]
    fn explicit_worker_priority_is_preserved_and_invalid_nice_is_rejected() -> Result<()> {
        let (client, mut worker) = roles()?;
        let priority = server::ExecutionPriority {
            nice: 14,
            batch: false,
            idle_io: true,
        };
        worker
            .native_worker
            .execution
            .as_mut()
            .context("missing execution")?
            .priority = Some(priority);
        let node = NodeConfig::compose(client, worker, None)?;
        assert_eq!(
            node.worker
                .context("missing worker")?
                .native_worker
                .execution
                .context("missing execution")?
                .priority,
            Some(priority)
        );
        let (client, mut worker) = roles()?;
        worker
            .native_worker
            .execution
            .as_mut()
            .context("missing execution")?
            .priority = Some(server::ExecutionPriority {
            nice: 20,
            ..priority
        });
        assert!(NodeConfig::compose(client, worker, None).is_err());
        let (client, mut worker) = roles()?;
        worker
            .native_worker
            .execution
            .as_mut()
            .context("missing execution")?
            .compiler_cgroup = Some(server::CompilerCgroupWeights {
            cpu: 100,
            io: Some(0),
        });
        assert!(NodeConfig::compose(client, worker, None).is_err());
        Ok(())
    }

    #[test]
    fn compiler_cpu_only_and_io_weight_profiles_roundtrip() -> Result<()> {
        for weights in [
            server::CompilerCgroupWeights { cpu: 37, io: None },
            server::CompilerCgroupWeights {
                cpu: 37,
                io: Some(23),
            },
        ] {
            let (client, mut worker) = roles()?;
            worker
                .native_worker
                .execution
                .as_mut()
                .context("missing execution")?
                .compiler_cgroup = Some(weights);
            let config = NodeConfig::compose(client, worker, None)?;
            let temp = tempfile::tempdir()?;
            let path = temp.path().join("node.toml");
            std::fs::write(&path, toml::to_string_pretty(&config)?)?;
            let loaded = NodeConfig::from_path(&path)?.context("missing node")?;
            assert_eq!(
                loaded
                    .worker
                    .context("missing worker")?
                    .native_worker
                    .execution
                    .context("missing execution")?
                    .compiler_cgroup,
                Some(weights)
            );
        }
        Ok(())
    }

    #[test]
    fn composition_rejects_ambiguous_or_incompatible_role_settings() -> Result<()> {
        let (mut client, mut worker) = roles()?;
        client.config.traces = Some(trace("client"));
        worker.traces = Some(trace("worker"));
        let worker_text = toml::to_string(&worker)?;
        assert!(NodeConfig::compose(client.clone(), worker, None).is_err());
        let chosen = NodeConfig::compose(
            client,
            toml::from_str(&worker_text)?,
            Some(TraceSource::Worker),
        )?;
        assert_eq!(chosen.traces, Some(trace("worker")));

        let (mut client, mut worker) = roles()?;
        client.config.dist.cas_codec = Some("/etc/client-codec.toml".into());
        worker.cas_codec = Some("/etc/worker-codec.toml".into());
        assert!(NodeConfig::compose(client, worker, None).is_err());

        let (mut client, worker) = roles()?;
        client.config.dist.cluster = Some(worker.cluster.clone());
        assert!(NodeConfig::compose(client, worker, None).is_err());

        let (mut client, worker) = roles()?;
        client.config.client_side_mode = true;
        assert!(NodeConfig::compose(client, worker, None).is_err());
        Ok(())
    }
}
