//! One synchronous native probe policy for filesystem discovery, executable
//! selection and bounded output capture. The actual operation retains its
//! admitted resources and observes the current request's cancellation token.
use crate::build_runtime::{DiscoveryMode, discovery::DiscoveryPaths};
use anyhow::Result;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::{Command, Output},
};

pub(super) fn run(
    command: Command,
    private: &Path,
    excluded: &BTreeSet<PathBuf>,
    stdin: Option<&[u8]>,
    mode: DiscoveryMode,
) -> Result<(Output, DiscoveryPaths)> {
    #[cfg(feature = "dist-client")]
    {
        super::preparation::with_discovery_control(|control| {
            let launcher_control;
            let control = if mode == DiscoveryMode::GuardedSelectExecutable {
                launcher_control = crate::build_runtime::QueryControl {
                    deadline: control.deadline.min(
                        std::time::Instant::now() + sccache_timing::timeouts().compiler_launcher(),
                    ),
                    output_limit: control.output_limit,
                    cancelled: control.cancelled,
                };
                &launcher_control
            } else {
                control
            };
            crate::build_runtime::discovery::query(command, private, excluded, stdin, mode, control)
        })
    }
    #[cfg(not(feature = "dist-client"))]
    {
        use anyhow::Context as _;
        let control = crate::build_runtime::QueryControl {
            deadline: std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(7200))
                .context("invalid native probe timeout")?,
            output_limit: 1 << 30,
            cancelled: &|| false,
        };
        crate::build_runtime::discovery::query(command, private, excluded, stdin, mode, &control)
    }
}
