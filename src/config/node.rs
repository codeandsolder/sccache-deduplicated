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
    pub submission: Submission,
    pub worker: server::Config,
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
        Self::unify_identity(&mut submission, &worker)?;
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
            submission,
            worker,
            cas_codec: client_codec.or(worker_codec),
            traces,
        };
        node.validate()?;
        Ok(node)
    }

    fn unify_identity(submission: &mut Submission, worker: &server::Config) -> Result<()> {
        // A node enrolls once. Submission configuration contributes compiler
        // policy, not another cluster identity or bootstrap credential.
        if let Some(client) = submission.config.dist.cluster.take() {
            anyhow::ensure!(
                client.scheduler_id == worker.cluster.scheduler_id,
                "submission and node must belong to the same cluster"
            );
        }
        submission.config.dist.auth = super::DistAuth::default();
        submission.config.dist.scheduler_url = Some(worker.scheduler_url.clone());
        Ok(())
    }

    /// Convert a previous combined-process configuration to one node identity.
    /// No legacy credential is read or accepted by the serving runtime.
    /// # Errors
    /// Invalid node settings, incompatible cluster identity or missing worker.
    pub fn migrate(path: &Path) -> Result<Option<String>> {
        let retired = super::migrate_peer_config::<Self>(
            path,
            &[
                &[
                    "submission",
                    "config",
                    "dist",
                    "native",
                    "platform_contract",
                ],
                &["worker", "native_worker", "execution", "platform_contract"],
            ],
            &[],
            |_| Ok(()),
            |_, value| {
                anyhow::ensure!(value.is_string(), "invalid retired platform contract");
                Ok(())
            },
        )?;
        let json = path.extension().is_some_and(|ext| ext == "json");
        let mut node: Self = match &retired {
            Some(replacement) if json => serde_json::from_str(replacement)?,
            Some(replacement) => toml::from_str(replacement)?,
            None => try_read_config_file(path)?.context("missing node configuration")?,
        };
        if node.validate().is_ok() {
            return Ok(retired);
        }
        Self::unify_identity(&mut node.submission, &node.worker)?;
        node.validate()?;
        if json {
            Ok(Some(serde_json::to_string_pretty(&node)?))
        } else {
            Ok(Some(toml::to_string_pretty(&node)?))
        }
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
        self.submission.clone().into_config()?;
        anyhow::ensure!(
            self.submission.config.traces.is_none()
                && self.submission.config.dist.cas_codec.is_none()
                && self.submission.config.dist.cluster.is_none()
                && self.submission.config.dist.auth == super::DistAuth::default()
                && self.submission.config.timeouts.is_none(),
            "configure identity, authorization, traces and CAS codec at node scope"
        );
        anyhow::ensure!(
            self.submission.config.dist.scheduler_url.as_ref() == Some(&self.worker.scheduler_url),
            "submission scheduler must match node scheduler"
        );
        self.worker.validate_native_store()?;
        anyhow::ensure!(
            self.worker.traces.is_none()
                && self.worker.cas_codec.is_none()
                && self.worker.timeouts.is_none(),
            "configure traces and CAS codec at node scope, not worker scope"
        );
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
    fn offline_node_config_migration_preserves_storage_and_execution_capacity() -> Result<()> {
        let (submission, mut worker) = roles()?;
        worker.native_worker.execution_cores = Some(0);
        let identity = worker.cluster.clone();
        let store = worker.native_worker.directory.clone();
        let legacy = NodeConfig {
            timeouts: None,
            submission,
            worker,
            cas_codec: None,
            traces: Some(trace("node")),
        };
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("node.toml");
        let text = toml::to_string_pretty(&legacy)?;
        std::fs::write(&path, &text)?;
        assert!(NodeConfig::from_path(&path).is_err());
        let replacement = NodeConfig::migrate(&path)?.context("missing migration")?;
        assert_eq!(std::fs::read_to_string(&path)?, text);
        std::fs::write(&path, replacement)?;
        let current = NodeConfig::from_path(&path)?.context("missing node")?;
        assert_eq!(current.worker.cluster, identity);
        assert_eq!(current.worker.native_worker.directory, store);
        assert_eq!(current.worker.native_worker.execution_cores(), 0);
        assert!(current.submission.config.dist.cluster.is_none());
        assert_eq!(current.traces, legacy.traces);
        assert!(NodeConfig::migrate(&path)?.is_none());
        Ok(())
    }

    #[test]
    fn retired_platform_contracts_are_removed_by_offline_migration() -> Result<()> {
        let (submission, worker) = roles()?;
        let node = NodeConfig::compose(submission, worker, None)?;
        let directory = tempfile::tempdir()?;
        for extension in ["toml", "json"] {
            let path = directory.path().join(format!("node.{extension}"));
            let text = if extension == "json" {
                let mut value = serde_json::to_value(&node)?;
                value["submission"]["config"]["dist"]["native"]["platform_contract"] =
                    serde_json::json!("old-client");
                value["worker"]["native_worker"]["execution"]["platform_contract"] =
                    serde_json::json!("old-worker");
                serde_json::to_string(&value)?
            } else {
                toml::to_string_pretty(&node)?
                    .replace(
                        "[submission.config.dist.native]",
                        "[submission.config.dist.native]\nplatform_contract = \"old-client\"",
                    )
                    .replace(
                        "[worker.native_worker.execution]",
                        "[worker.native_worker.execution]\nplatform_contract = \"old-worker\"",
                    )
            };
            std::fs::write(&path, &text)?;
            assert!(NodeConfig::from_path(&path).is_err());
            let replacement = NodeConfig::migrate(&path)?.context("missing platform migration")?;
            assert_eq!(std::fs::read_to_string(&path)?, text);
            assert!(!replacement.contains("platform_contract"));
            std::fs::write(&path, replacement)?;
            let current = NodeConfig::from_path(&path)?.context("missing migrated node")?;
            assert_eq!(serde_json::to_value(current)?, serde_json::to_value(&node)?);
            assert!(NodeConfig::migrate(&path)?.is_none());
        }
        Ok(())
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
        let mut expected_client = client.config.clone();
        expected_client.dist.cluster = None;
        expected_client.dist.auth = super::super::DistAuth::default();
        expected_client.dist.scheduler_url = Some(worker.scheduler_url.clone());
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
        let submission = loaded.submission;
        assert_eq!(submission.socket, PathBuf::from("/run/sccache/client.sock"));
        assert_eq!(submission.config, expected_client);
        assert_eq!(loaded.worker, expected_worker);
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
        let node = NodeConfig::compose(client, worker, None)?;
        assert!(node.submission.config.dist.cluster.is_none());
        let mut malformed = toml::Value::try_from(&node)?;
        malformed
            .as_table_mut()
            .context("node table")?
            .remove("worker");
        assert!(malformed.try_into::<NodeConfig>().is_err());

        let (mut client, worker) = roles()?;
        client.config.client_side_mode = true;
        assert!(NodeConfig::compose(client, worker, None).is_err());
        Ok(())
    }
}
