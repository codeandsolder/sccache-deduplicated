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

use std::{env, ffi::OsString, fmt, path::PathBuf};

use anyhow::{Context, anyhow, bail};
use clap::{Arg, ArgGroup, Command as ClapCommand};
use sccache::{config, dist::ServerId};

use crate::peer::cmdline::{AuthSubcommand, Command, PeerConfigRole};

#[derive(Debug, Clone)]
struct TokenLength(usize);

impl TokenLength {
    const fn as_bytes(&self) -> usize {
        self.0 / 8
    }

    fn from_bits(bits: &str) -> anyhow::Result<Self> {
        let bits: usize = bits.parse()?;

        if bits & 0x7 != 0 {
            Err(anyhow!("Number of bits must be divisible by 8"))
        } else if bits < 64 {
            Err(anyhow!(
                "Number of bits must be greater than or equal to 64"
            ))
        } else if bits > 4_096 {
            Err(anyhow!("Number of bits must be less than or equal to 4096"))
        } else {
            Ok(Self(bits))
        }
    }
}

impl fmt::Display for TokenLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn flag_infer_long(name: &'static str) -> Arg {
    Arg::new(name).long(name)
}

fn get_clap_command() -> ClapCommand {
    let config_with_help_message = |help: &'static str| {
        flag_infer_long("config")
            .help(help)
            .value_name("PATH")
            .value_parser(clap::value_parser!(PathBuf))
    };

    let command = ClapCommand::new(env!("CARGO_PKG_NAME"))
        .bin_name("sccache --peer")
        .display_name(env!("CARGO_PKG_NAME"))
        .arg(
            flag_infer_long("log-filter")
                .global(true)
                .value_name("FILTER")
                .help(
                    "Filter stderr logging by level or target (e.g. warn,native_cas_replay=trace)",
                ),
        );
    let command = installation_commands(command);
    let command = identity_commands(command, &config_with_help_message);
    #[cfg(feature = "scheduler-dashboard")]
    let command = command.subcommand(
        ClapCommand::new("verify-dashboard")
            .about("Verify embedded dashboard generation or explicit build inputs")
            .arg(flag_infer_long("assets").value_parser(clap::value_parser!(PathBuf)))
            .arg(flag_infer_long("source").value_parser(clap::value_parser!(PathBuf)))
            .arg(flag_infer_long("manifest").action(clap::ArgAction::SetTrue)),
    );
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    let command = node_commands(command, &config_with_help_message);
    native_package_commands(command)
        .subcommand(
            ClapCommand::new("scheduler")
                .about(
                    "Launch as a scheduler, to dispatch distributed builds across multiple servers",
                )
                .args(&[
                    config_with_help_message("Use the scheduler config file at PATH")
                        .required(true),
                    listener_fd(),
                ]),
        )
        .subcommand(
            ClapCommand::new("server")
                .about("Launch as a server, to handle distributed builds assigned by the scheduler")
                .args(&[
                    config_with_help_message("Use the server config file at PATH").required(true),
                    listener_fd(),
                ]),
        )
}

fn installation_commands(command: ClapCommand) -> ClapCommand {
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    let command = command.subcommand(
        ClapCommand::new("native-package-clippy")
            .about("Package a qualified native Clippy companion and print its compiler-archive catalog entry")
            .args(["bundle", "manifest", "archive"].map(|name| flag_infer_long(name).value_parser(clap::value_parser!(PathBuf)).required(true)))
            .args(["upstream", "path"].map(|name| flag_infer_long(name).required(true))),
    );
    #[cfg(target_os = "linux")]
    let command = command.subcommand(
        ClapCommand::new("native-sync-system")
            .about("Discover original packages owning selected installed system files using pacman metadata")
            .arg(flag_infer_long("client-config").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("path").value_parser(clap::value_parser!(PathBuf))
                .action(clap::ArgAction::Append).required(true)
                .help("Installed file whose owning package should be provisioned; repeat for the discovered toolchain closure"))
            .arg(flag_infer_long("cache-dir").value_parser(clap::value_parser!(PathBuf))
                .default_value("/var/cache/pacman/pkg"))
            .arg(flag_infer_long("jobs").value_parser(clap::value_parser!(std::num::NonZeroUsize))
                .default_value("2")),
    );
    #[cfg(target_os = "linux")]
    let command = command.subcommand(
        ClapCommand::new("native-compose-installation")
            .about("Compose a managed toolchain from verified local package identities and declared compiler roles")
            .arg(flag_infer_long("store").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("specification").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("output").value_parser(clap::value_parser!(PathBuf)).required(true)),
    );
    #[cfg(target_os = "linux")]
    let command = command.subcommand(
        ClapCommand::new("native-resolve-rust")
            .about("Acquire a selected Rust release and target components through CAS without a local Rustup installation")
            .arg(flag_infer_long("manifest").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("host").value_parser(clap::value_parser!(String)).required(true))
            .arg(flag_infer_long("target").value_parser(clap::value_parser!(String)).action(clap::ArgAction::Append))
            .arg(flag_infer_long("component").value_parser(clap::value_parser!(String)).action(clap::ArgAction::Append))
            .arg(flag_infer_long("client-config").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("recipe-output").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("jobs").value_parser(clap::value_parser!(std::num::NonZeroUsize)).default_value("2")),
    );
    command.subcommand(
        ClapCommand::new("native-sync-rust")
            .about("Acquire original packages for an installed Rustup sysroot and emit its recipe and verified catalog")
            .arg(flag_infer_long("root").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("client-config").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("output").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("recipe-output").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("full").action(clap::ArgAction::SetTrue).help("Include installed non-build components such as documentation"))
            .arg(flag_infer_long("jobs").value_parser(clap::value_parser!(std::num::NonZeroUsize)).default_value("2").help("Maximum parallel package acquisitions")),
    ).subcommand(
        ClapCommand::new("native-attest-installation")
            .about("Attest verified package files or explicitly trusted local installation files")
            .arg(flag_infer_long("root").value_parser(clap::value_parser!(PathBuf)).required(true))
            .arg(flag_infer_long("manifest").value_parser(clap::value_parser!(PathBuf)).action(clap::ArgAction::Append))
            .arg(flag_infer_long("recipe").value_parser(clap::value_parser!(PathBuf)))
            .arg(flag_infer_long("local-path").value_parser(clap::value_parser!(PathBuf)).action(clap::ArgAction::Append)
                .help("Trusted relative file or directory under root; capture actual bytes without package provenance"))
            .group(ArgGroup::new("installation_input").args(["manifest", "recipe", "local-path"]).required(true))
            .arg(flag_infer_long("output").value_parser(clap::value_parser!(PathBuf)).required(true)),
    )
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
fn node_commands(
    command: ClapCommand,
    config_with_help_message: &impl Fn(&'static str) -> Arg,
) -> ClapCommand {
    let command = command.subcommand(
        ClapCommand::new("node")
            .about("Run local submission and worker capabilities in one foreground daemon")
            .args(&[
                config_with_help_message("Use the node config file at PATH").required(true),
                listener_fd(),
            ]),
    );
    command
        .subcommand(
            ClapCommand::new("compose-node-config")
                .about("Convert two role configurations into one node TOML on stdout")
                .args(["submission", "socket", "worker"].map(|name| {
                    flag_infer_long(name)
                        .value_parser(clap::value_parser!(PathBuf))
                        .required(true)
                }))
                .arg(flag_infer_long("traces-from").value_parser(["submission", "worker"]))
                .arg(flag_infer_long("compiler-cgroup").value_parser(["cpu", "cpu-io"]).help("Configure a delegated compiler resource domain with the selected background controllers")),
        )
        .subcommands([
            ("node-storage-plan", "Inventory the dedicated worker ownership roots, excluding other roles"),
            ("node-reclaim-worker-mounts", "Detach abandoned native FUSE views from an exclusively locked stopped worker store"),
        ].map(|(name, help)| {
            ClapCommand::new(name)
                .about(help)
                .args(["submission", "worker"].map(|name| {
                    flag_infer_long(name)
                        .value_parser(clap::value_parser!(PathBuf))
                        .required(true)
                }))
                .arg(flag_infer_long("scheduler").value_parser(clap::value_parser!(PathBuf)))
        }))
        .subcommand(
            ClapCommand::new("migrate-node-config")
                .about("Convert an offline combined-process configuration to a unified node")
                .arg(config_with_help_message("Use the previous node configuration at PATH").required(true)),
        )
        .subcommand(
            ClapCommand::new("validate-node-config")
                .about("Validate node configuration and print enabled capabilities without starting either service")
                .arg(config_with_help_message("Use the node config file at PATH").required(true)),
        )
        .subcommand(
            ClapCommand::new("node-status")
                .about("Read scheduler status using the unified node identity")
                .arg(flag_infer_long("maintenance").action(clap::ArgAction::SetTrue).help("Read the maintenance barrier and live lease counts"))
                .arg(config_with_help_message("Use the node config file at PATH").required(true)),
        )
}

fn listener_fd() -> Arg {
    flag_infer_long("listen-fd")
        .help("Adopt an inherited listening TCP descriptor (repeat for multiple endpoints)")
        .action(clap::ArgAction::Append)
        .value_parser(clap::value_parser!(i32).range(3..))
}

fn listener_fds(matches: &clap::ArgMatches) -> Vec<i32> {
    matches
        .get_many::<i32>("listen-fd")
        .into_iter()
        .flatten()
        .copied()
        .collect()
}

fn identity_commands(
    command: ClapCommand,
    config_with_help_message: &impl Fn(&'static str) -> Arg,
) -> ClapCommand {
    command
        .version(env!("CARGO_PKG_VERSION"))
        .long_version(sccache::BUILD_VERSION)
        .subcommand_required(true)
        .subcommand(
            ClapCommand::new("cluster-init")
                .about(
                    "Initialize persistent scheduler CA and identity; print the scheduler peer ID",
                )
                .arg(
                    flag_infer_long("directory")
                        .value_parser(clap::value_parser!(PathBuf))
                        .required(true),
                ),
        )
        .subcommand(
            ClapCommand::new("cluster-id")
                .about("Initialize a member key and print its stable peer ID")
                .arg(
                    flag_infer_long("directory")
                        .value_parser(clap::value_parser!(PathBuf))
                        .required(true),
                ),
        )
        .subcommand(
            ClapCommand::new("enrollment-directory")
                .about("Print the enrollment directory from a validated service configuration")
                .arg(config_with_help_message("Use the service configuration at PATH").required(true))
                .arg(flag_infer_long("role").value_parser(["scheduler", "worker", "node"]).required(true)),
        )
        .subcommand(
            ClapCommand::new("scheduler-catalog-directory")
                .about("Print the result catalog directory from a validated scheduler configuration")
                .arg(config_with_help_message("Use the scheduler configuration at PATH").required(true)),
        )
        .subcommand(
            ClapCommand::new("cluster-migrate-registry")
                .about("Convert the stopped scheduler registry to the current node metadata format")
                .arg(flag_infer_long("directory").value_parser(clap::value_parser!(PathBuf)).required(true)),
        )
        .subcommand(
            ClapCommand::new("cluster-revoke")
                .about("Permanently revoke a peer in the offline scheduler registry")
                .arg(
                    flag_infer_long("directory")
                        .value_parser(clap::value_parser!(PathBuf))
                        .required(true),
                )
                .arg(
                    flag_infer_long("peer")
                        .value_parser(clap::value_parser!(ServerId))
                        .required(true),
                ),
        )
        .subcommand(
            ClapCommand::new("cluster-status")
                .about("Read scheduler status through authenticated cluster HTTPS")
                .arg(flag_infer_long("maintenance").action(clap::ArgAction::SetTrue).help("Read the maintenance barrier and live lease counts"))
                .arg(
                    flag_infer_long("client-config")
                        .value_parser(clap::value_parser!(PathBuf))
                        .required(true),
                ),
        )
        .subcommand(
            ClapCommand::new("migrate-scheduler-config")
                .about("Validate scheduler configuration and print a replacement only when migration is required")
                .arg(
                    flag_infer_long("config")
                        .value_parser(clap::value_parser!(PathBuf))
                        .required(true),
                ),
        )
        .subcommand(
            ClapCommand::new("migrate-worker-config")
                .about("Validate worker configuration and print a replacement only when migration is required")
                .arg(flag_infer_long("config").value_parser(clap::value_parser!(PathBuf)).required(true)),
        )
        .subcommand(auth_commands(config_with_help_message))
}

fn auth_commands(config_with_help_message: &impl Fn(&'static str) -> Arg) -> ClapCommand {
    ClapCommand::new("auth")
        .about("Helper commands to generate authentication tokens")
        .subcommand_required(true)
        .subcommand(ClapCommand::new("generate-jwt-hs256-key"))
        .subcommand(
            ClapCommand::new("generate-jwt-hs256-server-token")
                .args(&[
                    flag_infer_long("server")
                        .help("Generate a key for the specified server")
                        .value_name("PEER_ID")
                        .value_parser(clap::value_parser!(ServerId))
                        .required(true),
                    flag_infer_long("secret-key")
                        .help("Use specified key to create the token")
                        .value_name("KEY"),
                    config_with_help_message("Use the key from the scheduler config file at PATH"),
                ])
                .group(
                    ArgGroup::new("key_source_mutual_exclusion")
                        .args(["config", "secret-key"])
                        .required(true),
                ),
        )
        .subcommand(
            ClapCommand::new("generate-shared-token").arg(
                flag_infer_long("bits")
                    .help("Use the specified number of bits of randomness")
                    .value_name("BITS")
                    .default_value("256")
                    .value_parser(TokenLength::from_bits),
            ),
        )
}

fn native_package_commands(command: ClapCommand) -> ClapCommand {
    command
        .subcommand(
            ClapCommand::new("native-decode-package").hide(true)
                .arg(flag_infer_long("compression").value_parser(["xz", "gzip", "tar", "zstd"]).required(true))
                .arg(flag_infer_long("max-tar-bytes").value_parser(clap::value_parser!(u64)).required(true))
                .arg(flag_infer_long("memory-bytes").value_parser(clap::value_parser!(u64)).required(true))
        )
        .subcommand(
            installer_args(ClapCommand::new("native-import-rust"))
                .about("Verify an original Rust installer archive in an exclusive offline store")
                .arg(flag_infer_long("store").value_parser(clap::value_parser!(PathBuf)).required(true))
                .arg(flag_infer_long("max-entries").value_parser(clap::value_parser!(usize)).default_value("100000"))
                .arg(flag_infer_long("max-expanded-bytes").value_parser(clap::value_parser!(u64)).default_value("8589934592"))
                .arg(flag_infer_long("max-tar-bytes").value_parser(clap::value_parser!(u64)).default_value("9663676416"))
                .arg(flag_infer_long("decoder-timeout-secs").value_parser(clap::value_parser!(u64).range(1..)).default_value("600"))
        )
        .subcommand(
            package_args(ClapCommand::new("native-provision-package"))
                .about("Provision or resolve an original tar archive for native content transport")
                .arg(flag_infer_long("upstream").requires("path").conflicts_with("archive"))
                .arg(flag_infer_long("path").requires("upstream"))
                .arg(flag_infer_long("client-config").value_parser(clap::value_parser!(PathBuf)).required(true))
        )
        .subcommand(
            installer_args(ClapCommand::new("native-provision-rust"))
                .about("Provision or resolve an original Rust installer through a live scheduler")
                .arg(flag_infer_long("client-config").value_parser(clap::value_parser!(PathBuf)).required(true))
        )
        .subcommand(
            ClapCommand::new("native-audit")
                .about("Inspect a closed native index or consistent offline snapshot without changing it")
                .arg(flag_infer_long("index").value_parser(clap::value_parser!(PathBuf)).required(true))
                .arg(flag_infer_long("schema").requires("without"))
                .arg(flag_infer_long("without").action(clap::ArgAction::Append).requires("schema"))
                .arg(flag_infer_long("action-key").conflicts_with_all(["schema", "without"]))
                .arg(flag_infer_long("reclaim-roots").value_parser(clap::value_parser!(u64).range(1..)).conflicts_with_all(["schema", "without", "action-key"])),
        )
}

/// Parse syntax before configuring the process logger or reading configuration.
pub fn parse_options(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<clap::ArgMatches, clap::Error> {
    get_clap_command().try_get_matches_from(args)
}

/// Load the selected command using the already initialized logger.
pub fn parse_command(matches: &clap::ArgMatches) -> anyhow::Result<Command> {
    Ok(match matches.subcommand() {
        #[cfg(feature = "scheduler-dashboard")]
        Some(("verify-dashboard", matches)) => Command::VerifyDashboard {
            assets: matches.get_one::<PathBuf>("assets").cloned(),
            manifest: matches.get_flag("manifest"),
            source: matches.get_one::<PathBuf>("source").cloned(),
        },
        Some((
            name @ ("cluster-init"
            | "cluster-id"
            | "enrollment-directory"
            | "scheduler-catalog-directory"
            | "cluster-migrate-registry"
            | "cluster-revoke"
            | "cluster-status"
            | "migrate-scheduler-config"
            | "migrate-worker-config"
            | "auth"),
            matches,
        )) => parse_management(name, matches)?,
        Some((
            name @ ("native-decode-package"
            | "native-provision-package"
            | "native-provision-rust"
            | "native-import-rust"),
            matches,
        )) => parse_package(name, matches)?,
        #[cfg(target_os = "linux")]
        Some((
            name @ ("native-sync-system"
            | "native-sync-rust"
            | "native-resolve-rust"
            | "native-attest-installation"
            | "native-compose-installation"),
            matches,
        )) => parse_installation(name, matches)?,
        #[cfg(all(target_os = "linux", feature = "dist-client"))]
        Some(("native-package-clippy", matches)) => parse_clippy_package(matches)?,
        Some(("native-audit", matches)) => parse_installation("native-audit", matches)?,
        Some(("scheduler", matches)) => Command::Scheduler(
            Box::new(load_service_config(matches, config::scheduler::from_path)?),
            listener_fds(matches),
        ),
        #[cfg(all(target_os = "linux", feature = "dist-client"))]
        Some((
            name @ ("node"
            | "compose-node-config"
            | "node-storage-plan"
            | "node-reclaim-worker-mounts"
            | "validate-node-config"
            | "migrate-node-config"
            | "node-status"),
            matches,
        )) => Command::Node(parse_node_command(name, matches)?),
        Some(("server", matches)) => Command::Server(
            Box::new(load_service_config(matches, config::server::from_path)?),
            listener_fds(matches),
        ),
        _ => unreachable!("Subcommand is enforced by clap"),
    })
}

fn parse_management(name: &str, matches: &clap::ArgMatches) -> anyhow::Result<Command> {
    Ok(match name {
        "cluster-init" => Command::ClusterInit {
            directory: matches
                .get_one::<PathBuf>("directory")
                .context("missing cluster directory")?
                .clone(),
        },
        "cluster-id" => Command::ClusterId {
            directory: matches
                .get_one::<PathBuf>("directory")
                .context("missing member directory")?
                .clone(),
        },
        "enrollment-directory" => Command::PrintDirectory(enrollment_directory(matches)?),
        "scheduler-catalog-directory" => Command::PrintDirectory(
            load_service_config(matches, config::scheduler::from_path)?
                .native_cache
                .index_directory,
        ),
        "cluster-migrate-registry" => Command::ClusterMigrateRegistry {
            directory: matches
                .get_one::<PathBuf>("directory")
                .context("missing cluster directory")?
                .clone(),
        },
        "cluster-revoke" => Command::ClusterRevoke {
            directory: matches
                .get_one::<PathBuf>("directory")
                .context("missing cluster directory")?
                .clone(),
            peer: *matches
                .get_one::<ServerId>("peer")
                .context("missing peer ID")?,
        },
        "cluster-status" => Command::ClusterStatus {
            maintenance: matches.get_flag("maintenance"),
            client_config: matches
                .get_one::<PathBuf>("client-config")
                .context("missing client config")?
                .clone(),
        },
        "migrate-scheduler-config" | "migrate-worker-config" => Command::MigrateConfig {
            config: matches
                .get_one::<PathBuf>("config")
                .context("missing peer config")?
                .clone(),
            role: if name == "migrate-scheduler-config" {
                PeerConfigRole::Scheduler
            } else {
                PeerConfigRole::Worker
            },
        },
        "auth" => Command::Auth(parse_auth(matches)?),
        _ => bail!("Unknown management command {name}"),
    })
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
fn parse_node_command(
    name: &str,
    matches: &clap::ArgMatches,
) -> anyhow::Result<super::NodeCommand> {
    use super::NodeCommand;
    use config::node::{NodeConfig, TraceSource};
    Ok(match name {
        "node" => NodeCommand::Start(
            Box::new(load_service_config(matches, NodeConfig::from_path)?),
            listener_fds(matches),
        ),
        "compose-node-config" => {
            let path = |name| {
                matches
                    .get_one::<PathBuf>(name)
                    .cloned()
                    .context("missing path")
            };
            let trace_source = matches.get_one::<String>("traces-from").map(|source| {
                if source == "worker" {
                    TraceSource::Worker
                } else {
                    TraceSource::Submission
                }
            });
            NodeCommand::Compose {
                submission: path("submission")?,
                socket: path("socket")?,
                worker: path("worker")?,
                trace_source,
                compiler_cgroup: matches.get_one::<String>("compiler-cgroup").map(|mode| {
                    if mode == "cpu" {
                        config::server::CompilerCgroupWeights::CPU_BACKGROUND
                    } else {
                        config::server::CompilerCgroupWeights::BACKGROUND
                    }
                }),
            }
        }
        "node-storage-plan" | "node-reclaim-worker-mounts" => NodeCommand::StoragePlan {
            reclaim_stopped_views: name == "node-reclaim-worker-mounts",
            submission: matches
                .get_one::<PathBuf>("submission")
                .cloned()
                .context("missing submission path")?,
            worker: matches
                .get_one::<PathBuf>("worker")
                .cloned()
                .context("missing worker path")?,
            scheduler: matches.get_one::<PathBuf>("scheduler").cloned(),
        },
        "migrate-node-config" => NodeCommand::Migrate {
            config: matches
                .get_one::<PathBuf>("config")
                .context("missing node config")?
                .clone(),
        },
        "validate-node-config" => {
            load_service_config(matches, NodeConfig::from_path)?;
            NodeCommand::Validate {
                submission: true,
                worker: true,
            }
        }
        "node-status" => {
            let node = load_service_config(matches, NodeConfig::from_path)?;
            NodeCommand::Status {
                config: Box::new(node.worker),
                maintenance: matches.get_flag("maintenance"),
                timeouts: node.timeouts.map(Box::new),
            }
        }
        _ => unreachable!("node command name is enforced by clap"),
    })
}

fn package_compression(
    matches: &clap::ArgMatches,
) -> anyhow::Result<sccache::build_runtime::PackageCompression> {
    matches
        .get_one::<String>("compression")
        .context("missing package compression")?
        .parse()
}

fn package_args(command: ClapCommand) -> ClapCommand {
    command
        .arg(flag_infer_long("archive").value_parser(clap::value_parser!(PathBuf)))
        .arg(flag_infer_long("sha256").required(true))
        .arg(flag_infer_long("size").value_parser(clap::value_parser!(u64)))
        .arg(
            flag_infer_long("compression")
                .value_parser(["xz", "gzip", "tar", "zstd"])
                .required(true),
        )
}

fn installer_args(command: ClapCommand) -> ClapCommand {
    package_args(command)
        .mut_arg("size", |arg| arg.required(true))
        .arg(flag_infer_long("manifest-output").value_parser(clap::value_parser!(PathBuf)))
}

fn package_identity(
    matches: &clap::ArgMatches,
) -> anyhow::Result<sccache::build_runtime::PackageIdentity> {
    sccache::build_runtime::PackageIdentity::from_sha256_hex(
        matches
            .get_one::<String>("sha256")
            .context("missing SHA-256")?,
        package_compression(matches)?,
    )
}

fn package_source(
    matches: &clap::ArgMatches,
) -> anyhow::Result<sccache::build_runtime::PackageSource> {
    Ok(sccache::build_runtime::PackageSource {
        identity: package_identity(matches)?,
        size: *matches
            .get_one::<u64>("size")
            .context("missing package size")?,
    })
}

fn enrollment_directory(matches: &clap::ArgMatches) -> anyhow::Result<PathBuf> {
    let directory = match matches.get_one::<String>("role").map(String::as_str) {
        Some("scheduler") => {
            load_service_config(matches, config::scheduler::from_path)?.cluster_directory
        }
        Some("worker") => {
            load_service_config(matches, config::server::from_path)?
                .cluster
                .directory
        }
        #[cfg(all(target_os = "linux", feature = "dist-client"))]
        Some("node") => {
            load_service_config(matches, config::node::NodeConfig::from_path)?
                .worker
                .cluster
                .directory
        }
        _ => bail!("unsupported enrollment configuration role"),
    };
    anyhow::ensure!(
        directory.is_absolute(),
        "enrollment directory must be absolute"
    );
    Ok(directory)
}

fn load_service_config<T>(
    matches: &clap::ArgMatches,
    load: impl FnOnce(&std::path::Path) -> anyhow::Result<Option<T>>,
) -> anyhow::Result<T> {
    let path = matches
        .get_one::<PathBuf>("config")
        .context("missing service configuration")?;
    load(path)?.context("Could not load config")
}

fn parse_auth(matches: &clap::ArgMatches) -> anyhow::Result<AuthSubcommand> {
    Ok(match matches.subcommand() {
        // Size based on https://briansmith.org/rustdoc/ring/hmac/fn.recommended_key_len.html
        Some(("generate-jwt-hs256-key", _)) => AuthSubcommand::Base64 { num_bytes: 256 / 8 },
        Some(("generate-jwt-hs256-server-token", matches)) => {
            let server_id = *matches
                .get_one("server")
                .context("clap did not provide required `server` value")?;

            let secret_key = if matches.contains_id("config") {
                let config_path = matches
                    .get_one::<PathBuf>("config")
                    .context("clap did not provide required `config` value")?;
                if let Some(config) = config::scheduler::from_path(config_path)? {
                    match config.node_identity_auth {
                        config::scheduler::NodeIdentityAuth::JwtHS256 { secret_key } => secret_key,
                        config::scheduler::NodeIdentityAuth::Insecure
                        | config::scheduler::NodeIdentityAuth::Token { .. } => {
                            bail!("Scheduler not configured with JWT HS256")
                        }
                    }
                } else {
                    bail!("Could not load config")
                }
            } else {
                matches
                    .get_one::<String>("secret-key")
                    .context("clap did not provide required `secret-key` value")?
                    .clone()
            };

            AuthSubcommand::JwtHS256ServerToken {
                secret_key,
                server_id,
            }
        }
        Some(("generate-shared-token", matches)) => {
            let token_bits = matches
                .get_one::<TokenLength>("bits")
                .context("clap did not provide default `bits` value")?;

            AuthSubcommand::Base64 {
                num_bytes: token_bits.as_bytes(),
            }
        }
        _ => unreachable!("Subcommand is enforced by clap"),
    })
}

fn parse_package(name: &str, matches: &clap::ArgMatches) -> anyhow::Result<Command> {
    Ok(match name {
        "native-decode-package" => Command::NativeDecodePackage {
            compression: package_compression(matches)?,
            max_tar_bytes: *matches
                .get_one::<u64>("max-tar-bytes")
                .context("missing decoded tar limit")?,
            memory_bytes: *matches
                .get_one::<u64>("memory-bytes")
                .context("missing memory limit")?,
        },
        "native-provision-package" => {
            let identity = package_identity(matches)?;
            let locator = matches
                .get_one::<String>("upstream")
                .map(|upstream| {
                    let locator = sccache::dist::native::PackageLocator {
                        identity,
                        expected_size: matches.get_one::<u64>("size").copied(),
                        upstream: upstream.clone(),
                        path: matches
                            .get_one::<String>("path")
                            .context("missing upstream path")?
                            .clone(),
                    };
                    locator.validate()?;
                    Ok::<_, anyhow::Error>(locator)
                })
                .transpose()?;
            Command::NativeProvisionPackage {
                client_config: matches
                    .get_one::<PathBuf>("client-config")
                    .context("missing client configuration")?
                    .clone(),
                archive: matches.get_one::<PathBuf>("archive").cloned(),
                identity,
                expected_size: matches.get_one::<u64>("size").copied(),
                locator,
            }
        }
        "native-provision-rust" => Command::NativeProvisionRust {
            client_config: matches
                .get_one::<PathBuf>("client-config")
                .context("missing client configuration")?
                .clone(),
            archive: matches.get_one::<PathBuf>("archive").cloned(),
            source: package_source(matches)?,
            manifest_output: matches.get_one::<PathBuf>("manifest-output").cloned(),
        },
        "native-import-rust" => {
            let source = package_source(matches)?;
            Command::NativeImportRust {
                store: matches
                    .get_one::<PathBuf>("store")
                    .context("missing store path")?
                    .clone(),
                archive: matches.get_one::<PathBuf>("archive").cloned(),
                source,
                max_entries: *matches
                    .get_one::<usize>("max-entries")
                    .context("missing entry limit")?,
                max_expanded_bytes: *matches
                    .get_one::<u64>("max-expanded-bytes")
                    .context("missing expansion limit")?,
                max_tar_bytes: *matches
                    .get_one::<u64>("max-tar-bytes")
                    .context("missing decoded tar limit")?,
                decoder_timeout_secs: *matches
                    .get_one::<u64>("decoder-timeout-secs")
                    .context("missing decoder timeout")?,
                manifest_output: matches.get_one::<PathBuf>("manifest-output").cloned(),
            }
        }
        _ => bail!("Unknown package command {name}"),
    })
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
fn parse_clippy_package(matches: &clap::ArgMatches) -> anyhow::Result<Command> {
    let path = |name| {
        matches
            .get_one::<PathBuf>(name)
            .cloned()
            .with_context(|| format!("missing {name}"))
    };
    let text = |name| {
        matches
            .get_one::<String>(name)
            .cloned()
            .with_context(|| format!("missing {name}"))
    };
    Ok(Command::NativePackageClippy {
        bundle: path("bundle")?,
        manifest: path("manifest")?,
        archive: path("archive")?,
        upstream: text("upstream")?,
        path: text("path")?,
    })
}

fn parse_installation(name: &str, matches: &clap::ArgMatches) -> anyhow::Result<Command> {
    Ok(match name {
        #[cfg(target_os = "linux")]
        "native-sync-system" => Command::NativeSyncSystem {
            client_config: matches
                .get_one::<PathBuf>("client-config")
                .context("missing client configuration")?
                .clone(),
            paths: matches
                .get_many::<PathBuf>("path")
                .context("missing selected paths")?
                .cloned()
                .collect(),
            cache_dir: matches
                .get_one::<PathBuf>("cache-dir")
                .context("missing pacman package cache directory")?
                .clone(),
            jobs: *matches
                .get_one::<std::num::NonZeroUsize>("jobs")
                .context("missing acquisition concurrency")?,
        },
        #[cfg(target_os = "linux")]
        "native-compose-installation" => Command::NativeComposeInstallation {
            store: matches
                .get_one::<PathBuf>("store")
                .context("missing local CAS store")?
                .clone(),
            specification: matches
                .get_one::<PathBuf>("specification")
                .context("missing installation specification")?
                .clone(),
            output: matches
                .get_one::<PathBuf>("output")
                .context("missing installation recipe output")?
                .clone(),
        },
        #[cfg(target_os = "linux")]
        "native-resolve-rust" | "native-sync-rust" => parse_rust_installation(name, matches)?,
        #[cfg(target_os = "linux")]
        "native-attest-installation" => Command::NativeAttestInstallation {
            root: matches
                .get_one::<PathBuf>("root")
                .context("missing installation root")?
                .clone(),
            manifests: matches
                .get_many::<PathBuf>("manifest")
                .into_iter()
                .flatten()
                .cloned()
                .collect(),
            recipe: matches.get_one::<PathBuf>("recipe").cloned(),
            local_paths: matches
                .get_many::<PathBuf>("local-path")
                .into_iter()
                .flatten()
                .cloned()
                .collect(),
            output: matches
                .get_one::<PathBuf>("output")
                .context("missing catalog output")?
                .clone(),
        },
        "native-audit" => Command::NativeAudit {
            index: matches
                .get_one::<PathBuf>("index")
                .context("missing native index path")?
                .clone(),
            schema: matches.get_one::<String>("schema").cloned(),
            action_key: matches.get_one::<String>("action-key").cloned(),
            reclaim_roots: matches.get_one::<u64>("reclaim-roots").copied(),
            without: matches
                .get_many::<String>("without")
                .into_iter()
                .flatten()
                .cloned()
                .collect(),
        },
        _ => bail!("Unknown installation command {name}"),
    })
}

#[cfg(target_os = "linux")]
fn parse_rust_installation(name: &str, matches: &clap::ArgMatches) -> anyhow::Result<Command> {
    Ok(match name {
        #[cfg(target_os = "linux")]
        "native-resolve-rust" => Command::NativeResolveRust {
            manifest: matches
                .get_one::<PathBuf>("manifest")
                .context("missing release manifest")?
                .clone(),
            host: matches
                .get_one::<String>("host")
                .context("missing Rust host")?
                .clone(),
            targets: matches
                .get_many::<String>("target")
                .into_iter()
                .flatten()
                .cloned()
                .collect(),
            components: matches
                .get_many::<String>("component")
                .into_iter()
                .flatten()
                .cloned()
                .collect(),
            client_config: matches
                .get_one::<PathBuf>("client-config")
                .context("missing client configuration")?
                .clone(),
            recipe_output: matches
                .get_one::<PathBuf>("recipe-output")
                .context("missing recipe output")?
                .clone(),
            jobs: *matches
                .get_one::<std::num::NonZeroUsize>("jobs")
                .context("missing acquisition concurrency")?,
        },
        #[cfg(target_os = "linux")]
        "native-sync-rust" => Command::NativeSyncRust {
            root: matches
                .get_one::<PathBuf>("root")
                .context("missing installation root")?
                .clone(),
            client_config: matches
                .get_one::<PathBuf>("client-config")
                .context("missing client configuration")?
                .clone(),
            output: matches
                .get_one::<PathBuf>("output")
                .context("missing catalog output")?
                .clone(),
            recipe_output: matches
                .get_one::<PathBuf>("recipe-output")
                .context("missing recipe output")?
                .clone(),
            full: matches.get_flag("full"),
            jobs: *matches
                .get_one::<std::num::NonZeroUsize>("jobs")
                .context("missing acquisition concurrency")?,
        },
        _ => bail!("Unknown Rust installation command {name}"),
    })
}

#[cfg(test)]
fn try_parse_from(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> anyhow::Result<Command> {
    parse_command(&parse_options(args)?)
}

#[test]
fn explicit_log_filter_is_global_and_syslog_is_retired() -> anyhow::Result<()> {
    for args in [
        [
            "sccache",
            "--log-filter",
            "trace",
            "server",
            "--config",
            "worker.toml",
        ],
        [
            "sccache",
            "server",
            "--config",
            "worker.toml",
            "--log-filter",
            "trace",
        ],
    ] {
        let options = parse_options(args)?;
        assert_eq!(
            options.get_one::<String>("log-filter").map(String::as_str),
            Some("trace")
        );
    }
    assert!(
        parse_options([
            "sccache",
            "server",
            "--config",
            "worker.toml",
            "--syslog",
            "info"
        ])
        .is_err()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = "sccache";

    fn auth_generate_shared_tokens_bits(bit_val: &'static str) -> Vec<&'static str> {
        vec![EXE, "auth", "generate-shared-token", "--bits", bit_val]
    }

    fn auth_generate_jwt_hs256_server_token(subcommand_args: &[&'static str]) -> Vec<&'static str> {
        let mut args = vec![EXE, "auth", "generate-jwt-hs256-server-token"];
        args.extend_from_slice(subcommand_args);
        args
    }

    #[test]
    fn reclamation_preview_requires_a_positive_exclusive_root_limit() -> anyhow::Result<()> {
        let base = [
            EXE,
            "native-audit",
            "--index",
            "index.redb",
            "--reclaim-roots",
        ];
        let args = |extra: &[&str]| {
            base.into_iter()
                .chain(extra.iter().copied())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert!(matches!(
            try_parse_from(args(&["128"]))?,
            Command::NativeAudit {
                reclaim_roots: Some(128),
                ..
            }
        ));
        assert!(parse_options(args(&["0"])).is_err());
        assert!(parse_options(args(&["128", "--schema", "test", "--without", "source"])).is_err());
        assert!(parse_options(args(&["128", "--action-key", "digest"])).is_err());
        Ok(())
    }

    #[test]
    fn debug_assert() {
        get_clap_command().debug_assert();
    }

    #[test]
    fn missing_required_subcommands_fails() {
        let args_sets = &[vec![EXE], vec![EXE, "auth"]];

        for args in args_sets {
            assert!(try_parse_from(args).is_err());
        }
    }

    #[test]
    fn invalid_token_bits_fails() {
        let invalid_vals = vec!["not_a_num", "58", "8000", "70"];

        for invalid_val in invalid_vals {
            let args = auth_generate_shared_tokens_bits(invalid_val);
            assert!(try_parse_from(args).is_err());
        }
    }

    #[test]
    fn auth_generate_server_token_needs_key_source() {
        let server_args = &[
            "--server",
            "0101010101010101010101010101010101010101010101010101010101010101",
        ];

        let no_key = auth_generate_jwt_hs256_server_token(server_args);
        assert!(try_parse_from(no_key).is_err());

        let mut too_many_keys = auth_generate_jwt_hs256_server_token(server_args);
        too_many_keys.extend_from_slice(&["--secret-key", "secret", "--config", "some/path.toml"]);
        assert!(try_parse_from(too_many_keys).is_err());
    }

    // This is all just to work around `PartialEq` not being on some of the values used in variants
    // for `Command` yet
    fn assert_args_parse_to_auth(args: &[&str], ideal_auth: &AuthSubcommand) {
        match try_parse_from(args) {
            Ok(Command::Auth(auth)) => assert_eq!(&auth, ideal_auth),
            _ => panic!("Bad parsing for: {args:#?}"),
        }
    }

    #[test]
    fn auth_generate_jwt_hs256_key_good() {
        let args = vec![EXE, "auth", "generate-jwt-hs256-key"];

        assert_args_parse_to_auth(&args, &AuthSubcommand::Base64 { num_bytes: 256 / 8 });
    }

    #[test]
    fn auth_generate_jwt_hs256_server_token_good() {
        let peer = "0101010101010101010101010101010101010101010101010101010101010101";
        let base = auth_generate_jwt_hs256_server_token(&["--server", peer]);
        let server_id: ServerId = peer.parse().unwrap();

        let mut secret_key = base.clone();
        secret_key.extend_from_slice(&["--secret-key", "very secret"]);
        assert_args_parse_to_auth(
            &secret_key,
            &AuthSubcommand::JwtHS256ServerToken {
                server_id,
                secret_key: "very secret".to_owned(),
            },
        );
    }

    #[test]
    fn auth_generate_shared_token_good() {
        let raw_to_expected_bit_vals = &[
            ("64", 64 / 8),
            ("128", 128 / 8),
            ("136", 136 / 8),
            ("4000", 4_000 / 8),
        ];

        for (raw, expected) in raw_to_expected_bit_vals {
            let args = auth_generate_shared_tokens_bits(raw);
            assert_args_parse_to_auth(
                &args,
                &AuthSubcommand::Base64 {
                    num_bytes: *expected,
                },
            );
        }
    }
}
