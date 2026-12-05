use std::sync::Arc;

#[cfg(all(feature = "dist-client", target_os = "linux"))]
use anyhow::Context;
use tokio_util::sync::CancellationToken;

use crate::{config::Config, errors::Result};

mod ipc;
pub(crate) use ipc::IpcSession;

/// Native compilation metadata and connection health.
pub struct CompilationSession {
    scheduler_endpoint: String,
    basedirs: Vec<Vec<u8>>,
    health: CancellationToken,
}

impl CompilationSession {
    pub(crate) fn new(
        scheduler_endpoint: String,
        basedirs: Vec<Vec<u8>>,
        health: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            scheduler_endpoint,
            basedirs,
            health,
        })
    }

    /// Reject a compilation if its broker connection has been lost.
    ///
    /// # Errors
    /// The connection-owned session is no longer usable.
    pub fn validate_session(&self) -> Result<()> {
        anyhow::ensure!(
            !self.health.is_cancelled(),
            crate::client::IpcTransportFailure
        );
        Ok(())
    }

    #[must_use = "the endpoint identifies the session scheduler"]
    pub fn scheduler_endpoint(&self) -> &str {
        &self.scheduler_endpoint
    }

    #[must_use = "the base directories determine path normalization"]
    pub fn basedirs(&self) -> &[Vec<u8>] {
        &self.basedirs
    }

    pub(crate) fn from_config(config: &Config) -> Result<Arc<Self>> {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        {
            let native = config
                .dist
                .native
                .as_ref()
                .context("native CAS configuration is required")?;
            Ok(Self::new(
                native.endpoint.to_url().to_string(),
                config.basedirs.clone(),
                CancellationToken::new(),
            ))
        }
        #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
        {
            let _ = config;
            anyhow::bail!("native compiler execution requires a Linux distributed client")
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Arc<Self> {
        Self::new(
            "test scheduler".into(),
            Vec::new(),
            CancellationToken::new(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_cancellation_invalidates_session() {
        let health = CancellationToken::new();
        let session =
            CompilationSession::new("scheduler".into(), vec![b"/src".to_vec()], health.clone());
        assert_eq!(session.scheduler_endpoint(), "scheduler");
        assert_eq!(session.basedirs(), &[b"/src".to_vec()]);
        assert!(session.validate_session().is_ok());
        health.cancel();
        assert!(session.validate_session().is_err());
    }
}
