//! Rustc incremental sessions are advisory execution inputs. Their contents
//! never participate in exact result identity or the delivered output manifest.
use crate::{ContentId, ExecutionSpec, identity::typed_digest};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;

/// Private, worker-owned namespace used for rustc's incremental session root.
pub const RUST_INCREMENTAL_DIRECTORY: &str = "/tmp/sccache-rust-incremental";
/// The frontend selects the private session with an ordinary rustc option.
pub const RUST_INCREMENTAL_ARGUMENT: &str = "-Cincremental=/tmp/sccache-rust-incremental";

/// Retention identity is independent of artifact revision. Rustc's own
/// stable crate ID and toolchain must still match before restoring a previous session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IncrementalIdentity {
    pub(crate) family: ContentId,
    pub(crate) disambiguator: ContentId,
}

impl IncrementalIdentity {
    /// Logical retention family shared by compatible and incompatible revisions.
    #[must_use = "use the logical retention family to locate compatible session heads"]
    pub const fn family(self) -> ContentId {
        self.family
    }
}

/// Exact, node-local incarnation of an incremental head. The generation
/// prevents a delayed retirement from deleting an identical republished tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IncrementalHead {
    /// Durable random identity of the worker CAS instance; a reset can reuse
    /// generation numbers but must never reuse retirement capabilities.
    pub incarnation: [u8; 16],
    pub tree: crate::TreeId,
    pub generation: u64,
}

/// A head observed on a specific authenticated worker before compilation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IncrementalPredecessor {
    pub worker: crate::PeerId,
    pub head: IncrementalHead,
}

/// Causal retirement notice, published only after retaining a successor.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IncrementalSupersession {
    pub identity: IncrementalIdentity,
    pub successor: IncrementalHead,
    pub predecessors: Vec<IncrementalPredecessor>,
}

struct VersionedSource<'a> {
    root: &'a [u8],
    coordinate: Vec<u8>,
}

fn versioned_source_root<'a>(
    dir: &'a [u8],
    environment: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Option<VersionedSource<'a>> {
    // Only canonical Cargo source namespaces have this layout. A normal
    // checkout named crate-1.2.3 is not assumed to be a registry package.
    if let Some(registry) = dir.strip_prefix(b"/cargo/registry/src/") {
        let mut components = registry.splitn(3, |&byte| byte == b'/');
        let index = components.next()?;
        let package = components.next()?;
        let name = environment.get(b"CARGO_PKG_NAME".as_slice())?;
        let version = environment.get(b"CARGO_PKG_VERSION".as_slice())?;
        let mut expected = name.clone();
        expected.push(b'-');
        expected.extend(version);
        if package != expected {
            return None;
        }
        let length = b"/cargo/registry/src/".len() + index.len() + 1 + package.len();
        let mut stable = dir[..=b"/cargo/registry/src/".len() + index.len()].to_vec();
        stable.extend(name);
        return Some(VersionedSource {
            root: &dir[..length],
            coordinate: stable,
        });
    }
    if let Some(git) = dir.strip_prefix(b"/cargo/git/checkouts/") {
        let mut components = git.splitn(3, |&byte| byte == b'/');
        let repo = components.next()?;
        let revision = components.next()?;
        if revision.is_empty() || !revision.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let length = b"/cargo/git/checkouts/".len() + repo.len() + 1 + revision.len();
        return Some(VersionedSource {
            root: &dir[..length],
            coordinate: dir[..length - revision.len() - 1].to_vec(),
        });
    }
    None
}

fn source_coordinate(value: &[u8], root: Option<&VersionedSource<'_>>) -> Vec<u8> {
    if let Some(root) = root
        && let Some(suffix) = value.strip_prefix(root.root)
        && (suffix.is_empty() || suffix.starts_with(b"/"))
    {
        let mut value = root.coordinate.clone();
        value.extend(suffix);
        return value;
    }
    value.to_vec()
}

fn option_value<'a>(
    argument: &'a [u8],
    name: &[u8],
    arguments: &mut impl Iterator<Item = &'a [u8]>,
) -> Result<Option<&'a [u8]>> {
    if argument == name {
        return Ok(Some(
            arguments
                .next()
                .context("missing compiler option operand")?,
        ));
    }
    let Some(suffix) = argument.strip_prefix(name) else {
        return Ok(None);
    };
    if name.starts_with(b"--") {
        return Ok(suffix.strip_prefix(b"="));
    }
    Ok(Some(suffix.strip_prefix(b"=").unwrap_or(suffix)))
}

fn remap_coordinate(value: &[u8], root: Option<&VersionedSource<'_>>) -> Vec<u8> {
    let Some(separator) = value.iter().rposition(|&byte| byte == b'=') else {
        return value.to_vec();
    };
    let mut mapped = source_coordinate(&value[..separator], root);
    mapped.push(b'=');
    mapped.extend(source_coordinate(&value[separator + 1..], root));
    mapped
}

struct StableArguments {
    arguments: Vec<Vec<u8>>,
    metadata: Vec<Vec<u8>>,
    clippy_input: Option<Vec<u8>>,
}

fn stable_arguments(
    arguments: &[Vec<u8>],
    root: Option<&VersionedSource<'_>>,
) -> Result<StableArguments> {
    let mut args = arguments.iter().skip(1).map(Vec::as_slice);
    let mut stable = Vec::new();
    let mut metadata = Vec::new();
    let mut clippy_input = None;
    while let Some(argument) = args.next() {
        ensure!(
            argument != RUST_INCREMENTAL_ARGUMENT.as_bytes(),
            "duplicate native incremental session"
        );
        if let Some(path) = option_value(argument, b"--sccache-clippy-metadata", &mut args)? {
            // The native planner names its lint projection by content digest.
            // A changed projection is a successor, not a second retained family.
            ensure!(
                clippy_input.replace(path.to_vec()).is_none(),
                "duplicate native Clippy input"
            );
            stable.push(b"--sccache-clippy-metadata".to_vec());
            continue;
        }
        let external = option_value(argument, b"--extern", &mut args)?;
        if let Some(external) = external {
            stable.push(b"--extern".to_vec());
            // Preserve binding name, modifiers and pathless-vs-explicit
            // selection. Only the changing artifact filename is advisory.
            let name = external
                .split(|&byte| byte == b'=')
                .next()
                .unwrap_or(external);
            let mut binding = name.to_vec();
            if external.contains(&b'=') {
                binding.push(b'=');
            }
            stable.push(binding);
            continue;
        }
        let codegen = match option_value(argument, b"-C", &mut args)? {
            Some(value) => Some(value),
            None => option_value(argument, b"--codegen", &mut args)?,
        };
        if let Some(option) = codegen {
            let option = option.strip_prefix(b"=").unwrap_or(option);
            if let Some(value) = option.strip_prefix(b"metadata=") {
                metadata.push(value.to_vec());
            } else if !option.starts_with(b"extra-filename=") {
                stable.push(b"-C".to_vec());
                stable.push(option.to_vec());
            }
            continue;
        }
        if let Some(option) = option_value(argument, b"-Z", &mut args)? {
            // An assertion about the seed is not a different seed. rustc
            // treats this option as untracked in its dep-graph identity.
            if !option.starts_with(b"assert-incr-state=") {
                stable.extend([b"-Z".to_vec(), option.to_vec()]);
            }
            continue;
        }
        if option_value(argument, b"--out-dir", &mut args)?.is_some()
            || option_value(argument, b"-o", &mut args)?.is_some()
        {
            // Delivery destinations are not an incremental family coordinate.
            continue;
        }
        if let Some(emit) = option_value(argument, b"--emit", &mut args)? {
            stable.push(b"--emit".to_vec());
            // Preserve each emission role, not its revision-qualified path.
            for role in emit.split(|&byte| byte == b',') {
                stable.push(
                    role.split(|&byte| byte == b'=')
                        .next()
                        .unwrap_or(role)
                        .to_vec(),
                );
            }
            continue;
        }
        if let Some(search) = option_value(argument, b"-L", &mut args)? {
            stable.push(b"-L".to_vec());
            // The search kind remains significant, but versioned locations
            // and generated artifacts are validated by the actual compiler.
            let kind = search
                .iter()
                .position(|&byte| byte == b'=')
                .map_or(b"all".as_slice(), |index| &search[..index]);
            stable.push(kind.to_vec());
            continue;
        }
        if let Some(remap) = option_value(argument, b"--remap-path-prefix", &mut args)? {
            stable.extend([
                b"--remap-path-prefix".to_vec(),
                remap_coordinate(remap, root),
            ]);
            continue;
        }
        stable.push(source_coordinate(argument, root));
    }
    // rustc sorts metadata inputs when computing its stable crate ID.
    metadata.sort();
    metadata.dedup();
    Ok(StableArguments {
        arguments: stable,
        metadata,
        clippy_input,
    })
}

fn stable_environment(environment: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<(Vec<u8>, Vec<u8>)> {
    environment
        .iter()
        .filter_map(|(name, value)| {
            if name.starts_with(b"CARGO_PKG_VERSION")
                || matches!(
                    name.as_slice(),
                    b"OUT_DIR" | b"CARGO_MANIFEST_DIR" | b"CARGO_MANIFEST_PATH"
                )
                || name.starts_with(b"CARGO_BIN_EXE_")
                || name.starts_with(b"DEP_")
            {
                // Generated artifacts, versions, and their paths are actual
                // compiler inputs, not the identity of a retention family.
                return None;
            }
            let value = value.clone();
            Some((name.clone(), value))
        })
        .collect()
}

impl ExecutionSpec {
    pub(crate) fn rust_incremental_enabled(&self) -> bool {
        self.command
            .arguments
            .first()
            .is_some_and(|arg| arg == RUST_INCREMENTAL_ARGUMENT.as_bytes())
    }

    pub(crate) fn rust_incremental_split_link(&self) -> bool {
        self.rust_incremental_enabled()
            && self.rust_argument_offset.is_some()
            && self
                .command
                .arguments
                .get(1)
                .is_some_and(|arg| arg == b"-Z")
            && self
                .command
                .arguments
                .get(2)
                .is_some_and(|arg| arg == b"no-link")
            && self
                .outputs
                .values()
                .any(|output| output.kind == crate::OutputKind::GeneratedTree)
    }

    #[cfg(all(target_os = "linux", feature = "store"))]
    pub(crate) fn normalize_incremental_archives(&self) -> bool {
        self.rust_incremental_enabled()
            && !self.command.arguments.iter().any(|arg| {
                let option = arg
                    .strip_prefix(b"-C")
                    .or_else(|| arg.strip_prefix(b"--codegen="))
                    .unwrap_or(arg);
                option
                    .strip_prefix(b"split-debuginfo=")
                    .is_some_and(|mode| mode != b"off")
                    || option == b"save-temps"
                    || option
                        .strip_prefix(b"save-temps=")
                        .is_some_and(|mode| mode != b"no")
            })
    }

    /// Identify compatible Rust incremental sessions, without identifying
    /// the current source, dependency bytes or candidate snapshot.
    ///
    /// # Errors
    /// The reserved session argument conflicts with a declared path or the
    /// command has no complete compiler toolchain layer.
    pub fn rust_incremental_family(&self) -> Result<Option<ContentId>> {
        Ok(self
            .rust_incremental_identity()?
            .map(|identity| identity.family))
    }

    pub(crate) fn rust_incremental_identity(&self) -> Result<Option<IncrementalIdentity>> {
        if !self.rust_incremental_enabled() {
            return Ok(None);
        }
        let command = &self.command;
        let root =
            versioned_source_root(command.cwd.as_bytes(), &command.environment).or_else(|| {
                versioned_source_root(
                    command.environment.get(b"CARGO_MANIFEST_DIR".as_slice())?,
                    &command.environment,
                )
            });
        let stable = stable_arguments(&command.arguments, root.as_ref())?;
        let environment = stable_environment(&command.environment);
        let cwd = source_coordinate(command.cwd.as_bytes(), root.as_ref());
        let executable = command.executable.as_bytes();
        let driver = executable
            .rsplit(|&byte| byte == b'/')
            .next()
            .unwrap_or(executable);
        ensure!(
            matches!(
                driver,
                b"rustc" | b"clippy-driver" | b"sccache-clippy-driver"
            ) || self
                .source_driver
                .as_ref()
                .is_some_and(|driver| driver.path == command.executable),
            "private incremental session requires a Rust compiler"
        );
        let directory = RUST_INCREMENTAL_DIRECTORY.as_bytes();
        let overlaps = |path: &crate::BuildPath| {
            path.within(directory)
                || directory
                    .strip_prefix(path.as_bytes())
                    .is_some_and(|suffix| suffix.starts_with(b"/"))
        };
        ensure!(
            !self.outputs.values().any(|output| overlaps(&output.path))
                && !self.scratch.iter().any(overlaps)
                && !self.mounts.keys().any(overlaps),
            "private incremental session conflicts with declared filesystem paths"
        );
        let toolchain = self
            .root
            .recipe
            .layers
            .first()
            .filter(|layer| layer.source.is_none() && layer.destination.is_none())
            .context("incremental session requires a complete toolchain layer")?;
        let family = ContentId(typed_digest(
            b"sccache-rust-incremental-family-v2\0",
            &(
                self.platform,
                &command.executable,
                cwd,
                command.umask,
                stable.arguments,
                environment,
            ),
        )?);
        let family = if command.address_space == crate::AddressSpaceLayout::NonRandomized {
            ContentId(typed_digest(
                b"sccache-rust-incremental-nonrandomized-layout-v1\0",
                &family,
            )?)
        } else {
            family
        };
        let disambiguator = ContentId(typed_digest(
            b"sccache-rust-incremental-disambiguator-v4\0",
            &(
                toolchain.tree,
                stable.metadata,
                stable.clippy_input,
                self.runtime_dependencies != crate::wire::RuntimeDependencies::Static,
            ),
        )?);
        let disambiguator = if self.runtime_dependencies == crate::wire::RuntimeDependencies::Static
        {
            disambiguator
        } else {
            ContentId(typed_digest(
                b"sccache-rust-incremental-observed-source-proof-v2\0",
                &(disambiguator, &self.source_driver),
            )?)
        };
        Ok(Some(IncrementalIdentity {
            family,
            disambiguator,
        }))
    }
}
