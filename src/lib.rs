// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![deny(rust_2018_idioms)]
#![recursion_limit = "256"]

#[macro_use]
extern crate log;
// To get macros in scope, this has to be first.
#[cfg(test)]
#[macro_use]
mod test;

#[macro_use]
pub mod errors;

pub use sccache_build as build_runtime;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod action_cli;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod build_namespace;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod build_plan;
mod client;
mod cmdline;
mod commands;
mod compiler;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod output_staging;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod runtime_requirements;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod rust_build;
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    feature = "dist-tests",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[doc(hidden)]
pub use rust_build::qualify_leased_planner;
#[cfg(all(
    target_os = "linux",
    any(feature = "dist-client", feature = "dist-server")
))]
#[doc(hidden)]
pub mod rust_toolchain;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod script_supervisor;
pub mod session;
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use compiler::rust_link;
pub mod config;
pub mod dist;
#[doc(hidden)]
pub mod frontend;
#[cfg(feature = "http-client")]
pub mod http_client;
mod ipc;
mod jobserver;
pub mod latency_trace;
mod mock_command;
mod net;
mod protocol;
pub mod server;
#[cfg(feature = "direct-metrics")]
#[doc(hidden)]
pub mod telemetry;
#[doc(hidden)]
pub mod util;

/// Machine-readable capabilities compiled into this binary.
///
/// Keep this list tied to the modules that implement each capability so release
/// tooling can reject binaries that silently lose required production features.
pub static BUILD_CAPABILITIES: &[&str] = &[
    #[cfg(feature = "dist-server")]
    "peer",
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    "native-command-action-v1",
    #[cfg(feature = "dist-server")]
    "scheduler-config-v3",
    #[cfg(feature = "dist-server")]
    "scheduler-incarnation-v1",
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    "scheduler-recovery-state-v1",
    #[cfg(feature = "dist-server")]
    "worker-config-v2",
    #[cfg(feature = "scheduler-dashboard")]
    "dashboard-embedded-v1",
    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    "node-config-v1",
    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    "node-compiler-cgroup-v2",
    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    "node-ready-notify-v1",
    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    "node-storage-plan-v1",
    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    "node-reclaim-worker-mounts-v1",
    #[cfg(feature = "dist-server")]
    "peer-log-filter-v1",
    #[cfg(feature = "direct-metrics")]
    telemetry::CAPABILITY,
];

/// VERSION is the pkg version of sccache.
///
/// This version is safe to be used in cache services to indicate the version
/// that sccache ie.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Git commit embedded by the build script. Modified source trees are marked
/// dirty; archives without Git provenance report unknown.
pub const BUILD_REVISION: &str = include_str!(concat!(env!("OUT_DIR"), "/source-revision"));

/// Human-readable package version and embedded source revision.
pub const BUILD_VERSION: &str = include_str!(concat!(env!("OUT_DIR"), "/build-version"));

/// Persistent cache identity epoch, independent of coordinated wire upgrades.
pub const CACHE_EPOCH: u64 = include!(concat!(env!("OUT_DIR"), "/cache-epoch.rs"));

/// Used to denote the environment variable that controls
/// logging for the client and peer services.
pub const LOGGING_ENV: &str = "SCCACHE_LOG";

/// Run the executable frontend.
///
/// # Safety
/// Must be called at fresh single-threaded executable startup, before any
/// runtime initialization or acquisition of owned nonstandard descriptors.
pub unsafe fn main() {
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    frontend::exit_requested(
        "sccache build script supervisor",
        script_supervisor::run_if_requested(),
        2,
    );
    #[cfg(target_os = "linux")]
    frontend::exit_requested(
        "sccache shared executor",
        server::shared::run_if_requested().map(|result| result.map(|()| 0)),
        1,
    );
    init_logging();

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    frontend::exit_requested("sccache native action", action_cli::run_if_requested(), 2);
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    frontend::exit_requested(
        "sccache native Rust frontend",
        rust_build::run_if_requested(),
        2,
    );
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    frontend::exit_requested(
        "sccache native Nextest observation",
        dist::native::run_nextest_observation(),
        2,
    );

    let command = frontend::parse_or_exit("sccache", cmdline::try_parse());
    // SAFETY: the startup contract is unchanged by synchronous argument parsing.
    frontend::exit_command("sccache", unsafe { commands::run_command(command) });
}

fn init_logging() {
    let builder =
        env_logger::Builder::from_env(env_logger::Env::new().filter_or(LOGGING_ENV, "warn"));
    if let Err(error) = frontend::initialize_logging(builder) {
        eprintln!("sccache: failed to initialize logging: {error}");
    }
}
