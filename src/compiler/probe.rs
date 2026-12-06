//! One synchronous native probe policy for filesystem discovery, executable
//! selection and bounded output capture. The actual operation retains its
//! admitted resources and observes the current request's cancellation token.
use crate::build_runtime::{
    DiscoveryMode,
    discovery::{DiscoveryPaths, QueryControl},
};
use anyhow::{Context, Result};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Instant,
};

pub(super) fn run(
    command: Command,
    private: &Path,
    excluded: &BTreeSet<PathBuf>,
    stdin: Option<&[u8]>,
    mode: DiscoveryMode,
) -> Result<(Output, DiscoveryPaths)> {
    #[cfg(feature = "dist-client")]
    let (timeout, limit, token) = super::preparation::discovery_limits();
    #[cfg(not(feature = "dist-client"))]
    let (timeout, limit, token) = (
        std::time::Duration::from_secs(7200),
        1_u64 << 30,
        tokio_util::sync::CancellationToken::new(),
    );
    let control = QueryControl {
        deadline: Instant::now()
            .checked_add(timeout)
            .context("invalid native probe timeout")?,
        output_limit: limit,
        cancelled: &|| token.is_cancelled(),
    };
    crate::build_runtime::discovery::query(command, private, excluded, stdin, mode, &control)
}
