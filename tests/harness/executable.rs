//! Resolve the unified test executable on the execution host, not the producer.

use std::{
    path::{Path, PathBuf},
    sync::LazyLock,
};

/// Resolve the exact Cargo-built subject, honoring Nextest archive remapping.
///
/// # Panics
/// Panics if a Nextest runner does not supply the required executable path.
#[must_use = "the path identifies the exact test subject"]
pub(super) fn sccache() -> &'static Path {
    static PATH: LazyLock<PathBuf> = LazyLock::new(|| {
        std::env::var_os("NEXTEST_BIN_EXE_sccache").map_or_else(
            || {
                assert!(
                    std::env::var_os("NEXTEST").is_none(),
                    "Nextest did not provide the relocated sccache executable"
                );
                PathBuf::from(env!("CARGO_BIN_EXE_sccache"))
            },
            PathBuf::from,
        )
    });
    PATH.as_path()
}
