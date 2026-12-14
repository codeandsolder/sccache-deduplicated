// Copyright 2022 <LovecraftianHorror@pm.me>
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

use sccache::{config, dist::ServerId};

mod parse;

pub use parse::{parse_command, parse_options};

#[derive(Clone, Copy, Debug)]
pub enum PeerConfigRole {
    Scheduler,
    Worker,
}

#[derive(Debug)]
pub enum Command {
    #[cfg(feature = "scheduler-dashboard")]
    VerifyDashboard {
        assets: Option<std::path::PathBuf>,
        manifest: bool,
        source: Option<std::path::PathBuf>,
    },
    Auth(AuthSubcommand),
    ClusterInit {
        directory: std::path::PathBuf,
    },
    ClusterId {
        directory: std::path::PathBuf,
    },
    PrintDirectory(std::path::PathBuf),
    ClusterMigrateRegistry {
        directory: std::path::PathBuf,
    },
    ClusterRevoke {
        directory: std::path::PathBuf,
        peer: ServerId,
    },
    ClusterStatus {
        client_config: std::path::PathBuf,
        maintenance: bool,
    },
    MigrateConfig {
        config: std::path::PathBuf,
        role: PeerConfigRole,
    },
    Scheduler(Box<config::scheduler::Config>, Vec<i32>),
    Server(Box<config::server::Config>, Vec<i32>),
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    Node(NodeCommand),
    NativeAudit {
        index: std::path::PathBuf,
        schema: Option<String>,
        without: Vec<String>,
        action_key: Option<String>,
        reclaim_roots: Option<u64>,
    },
    NativeDecodePackage {
        compression: sccache::build_runtime::PackageCompression,
        max_tar_bytes: u64,
        memory_bytes: u64,
    },
    NativeProvisionPackage {
        client_config: std::path::PathBuf,
        archive: Option<std::path::PathBuf>,
        identity: sccache::build_runtime::PackageIdentity,
        expected_size: Option<u64>,
        locator: Option<sccache::dist::native::PackageLocator>,
    },
    NativeProvisionRust {
        client_config: std::path::PathBuf,
        archive: Option<std::path::PathBuf>,
        source: sccache::build_runtime::PackageSource,
        manifest_output: Option<std::path::PathBuf>,
    },
    NativeImportRust {
        store: std::path::PathBuf,
        archive: Option<std::path::PathBuf>,
        source: sccache::build_runtime::PackageSource,
        max_entries: usize,
        max_expanded_bytes: u64,
        max_tar_bytes: u64,
        decoder_timeout_secs: u64,
        manifest_output: Option<std::path::PathBuf>,
    },
    #[cfg(target_os = "linux")]
    NativeSyncSystem {
        client_config: std::path::PathBuf,
        paths: Vec<std::path::PathBuf>,
        cache_dir: std::path::PathBuf,
        jobs: std::num::NonZeroUsize,
    },
    #[cfg(target_os = "linux")]
    NativeComposeInstallation {
        store: std::path::PathBuf,
        specification: std::path::PathBuf,
        output: std::path::PathBuf,
    },
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    NativePackageClippy {
        bundle: std::path::PathBuf,
        manifest: std::path::PathBuf,
        archive: std::path::PathBuf,
        upstream: String,
        path: String,
    },
    #[cfg(target_os = "linux")]
    NativeResolveRust {
        manifest: std::path::PathBuf,
        host: String,
        targets: Vec<String>,
        components: Vec<String>,
        client_config: std::path::PathBuf,
        recipe_output: std::path::PathBuf,
        jobs: std::num::NonZeroUsize,
    },
    #[cfg(target_os = "linux")]
    NativeSyncRust {
        root: std::path::PathBuf,
        client_config: std::path::PathBuf,
        output: std::path::PathBuf,
        recipe_output: std::path::PathBuf,
        full: bool,
        jobs: std::num::NonZeroUsize,
    },
    #[cfg(target_os = "linux")]
    NativeAttestInstallation {
        root: std::path::PathBuf,
        manifests: Vec<std::path::PathBuf>,
        recipe: Option<std::path::PathBuf>,
        local_paths: Vec<std::path::PathBuf>,
        output: std::path::PathBuf,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthSubcommand {
    Base64 {
        num_bytes: usize,
    },
    JwtHS256ServerToken {
        secret_key: String,
        server_id: ServerId,
    },
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
#[derive(Debug)]
pub enum NodeCommand {
    Start(Box<config::node::NodeConfig>, Vec<i32>),
    Compose {
        submission: std::path::PathBuf,
        socket: std::path::PathBuf,
        worker: std::path::PathBuf,
        trace_source: Option<config::node::TraceSource>,
        compiler_cgroup: Option<config::server::CompilerCgroupWeights>,
    },
    StoragePlan {
        reclaim_stopped_views: bool,
        submission: std::path::PathBuf,
        worker: std::path::PathBuf,
        scheduler: Option<std::path::PathBuf>,
    },
    Migrate {
        config: std::path::PathBuf,
    },
    Validate {
        submission: bool,
        worker: bool,
    },
    Status {
        config: Box<config::server::Config>,
        maintenance: bool,
        timeouts: Option<Box<sccache_timing::Timeouts>>,
    },
}
