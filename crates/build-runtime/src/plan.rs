//! In-process frontend-to-executor contract. Plans describe logical actions,
//! not cache keys: compiler inputs can change after prerequisite actions run.

#[cfg(unix)]
use std::path::Path;
use std::{collections::BTreeSet, fs::File, path::PathBuf, sync::Arc};

use anyhow::{Result, ensure};

use crate::{BuildPath, CommandSpec, RegistryProjection};

/// Compiler source root. An ordinary filesystem path is not a proof of
/// immutable contents (including a Git checkout). A registry projection
/// retains the verified archive tree and its build-scoped lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompilerSource {
    Filesystem(PathBuf),
    Registry(Arc<RegistryProjection>),
}

impl CompilerSource {
    #[must_use = "identifies the source root"]
    pub fn path(&self) -> &std::path::Path {
        match self {
            Self::Filesystem(root) => root,
            Self::Registry(projection) => projection.root(),
        }
    }

    #[must_use = "identifies the retained package projection"]
    pub fn registry(&self) -> Option<&RegistryProjection> {
        match self {
            Self::Filesystem(_) => None,
            Self::Registry(projection) => Some(projection),
        }
    }
}

/// Files and directories needed by stock Cargo metadata during Clippy.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CargoMetadataInputs {
    pub cargo_home: BuildPath,
    pub files: BTreeSet<BuildPath>,
    pub directories: BTreeSet<BuildPath>,
}

/// Source and prerequisite artifacts selected by a native compiler frontend.
///
/// The artifact inventory is a candidate closure, not a claim that rustc
/// will read every entry. Additional effects and native library inputs still
/// require execution-time observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompilerInputs {
    pub source: CompilerSource,
    pub cargo_metadata: Option<CargoMetadataInputs>,
    /// Program environment supplied by build configuration and build scripts.
    pub environment_inputs: BTreeSet<Vec<u8>>,
    /// Nested packages own their own source inputs, not their parent's.
    pub source_exclusions: BTreeSet<BuildPath>,
    /// Rust library outputs reachable through this action's crate graph.
    /// Metadata-only consumers may receive early metadata instead of an
    /// unfinished library. Paths describe outputs, not content identities.
    pub artifacts: BTreeSet<BuildPath>,
    /// Graph-owned Rust search directories, including empty ones.
    pub artifact_directories: BTreeSet<BuildPath>,
    /// The completed build script's own generated tree, when present.
    pub generated: Option<BuildPath>,
    pub dep_info: Option<BuildPath>,
}

/// Compact source declaration crossing the caller/executor boundary. The
/// receipt is resolved through the authenticated retained build session,
/// never through a path heuristic or a fresh registry download.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RegistrySourceRef {
    pub session: crate::wire::Ticket,
    pub receipt: crate::PackageReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompilerPlanRequest {
    pub source: BuildPath,
    pub registry: Option<RegistrySourceRef>,
    pub cargo_metadata: Option<CargoMetadataInputs>,
    /// Program environment supplied by build configuration and build scripts.
    pub environment_inputs: BTreeSet<Vec<u8>>,
    /// Nested packages own their own source inputs, not their parent's.
    pub source_exclusions: BTreeSet<BuildPath>,
    pub artifacts: BTreeSet<BuildPath>,
    /// Graph-owned Rust search directories, including empty ones.
    pub artifact_directories: BTreeSet<BuildPath>,
    pub generated: Option<BuildPath>,
    pub dep_info: Option<BuildPath>,
    pub outputs: BTreeSet<BuildPath>,
    pub early_outputs: BTreeSet<BuildPath>,
}

impl CompilerPlanRequest {
    /// Validate the independent action declaration in the receiving executor.
    /// Paths identify caller coordinates; no file content is trusted here.
    /// # Errors
    /// Invalid or conflicting input/output paths and undeclared early outputs.
    pub fn validate(&self, cwd: &BuildPath) -> Result<()> {
        self.source.validate()?;
        for exclusion in &self.source_exclusions {
            exclusion.validate()?;
            ensure!(
                exclusion != &self.source && exclusion.within(self.source.as_bytes()),
                "excluded package must be nested in source root"
            );
        }
        for name in &self.environment_inputs {
            crate::spec::validate_environment_entry(name, b"")?;
        }
        cwd.validate()?;
        ensure!(!self.outputs.is_empty(), "compiler plan has no outputs");
        ensure!(
            self.early_outputs.is_subset(&self.outputs),
            "undeclared early compiler output"
        );
        ensure!(
            self.dep_info
                .as_ref()
                .is_none_or(|path| !self.outputs.contains(path)),
            "duplicate dep-info output"
        );
        for output in self.outputs.iter().chain(self.dep_info.iter()) {
            output.validate()?;
            ensure!(
                output.as_bytes() != b"/",
                "root cannot be a compiler output"
            );
        }
        for directory in &self.artifact_directories {
            directory.validate()?;
            ensure!(
                directory.as_bytes() != b"/",
                "root cannot be a graph-owned search directory"
            );
            if self.registry.is_some() {
                ensure!(
                    !directory.within(self.source.as_bytes())
                        && !self.source.within(directory.as_bytes()),
                    "graph-owned search directory overlaps registry source"
                );
            }
        }
        if let Some(metadata) = &self.cargo_metadata {
            metadata.cargo_home.validate()?;
            ensure!(metadata.cargo_home.as_bytes() != b"/", "invalid Cargo home");
            for path in metadata.files.iter().chain(&metadata.directories) {
                path.validate()?;
                ensure!(path.as_bytes() != b"/", "invalid metadata input root");
                ensure!(
                    !self.outputs.contains(path) && self.dep_info.as_ref() != Some(path),
                    "metadata input overlaps compiler output"
                );
            }
        }
        for artifact in &self.artifacts {
            artifact.validate()?;
            ensure!(
                artifact.as_bytes() != b"/"
                    && !self.outputs.contains(artifact)
                    && self.dep_info.as_ref() != Some(artifact),
                "invalid prerequisite compiler artifact"
            );
        }
        if let Some(generated) = &self.generated {
            generated.validate()?;
            ensure!(
                generated.as_bytes() != b"/"
                    && self
                        .outputs
                        .iter()
                        .chain(self.dep_info.iter())
                        .all(|output| !output.within(generated.as_bytes())),
                "compiler output overlaps generated input"
            );
        }
        if self.registry.is_some() {
            ensure!(
                self.source.as_bytes() != b"/" && cwd.within(self.source.as_bytes()),
                "compiler cwd escapes registry source"
            );
            ensure!(
                self.outputs
                    .iter()
                    .chain(self.dep_info.iter())
                    .all(|output| !output.within(self.source.as_bytes())),
                "compiler output overlaps registry source"
            );
        }
        Ok(())
    }
}

impl CompilerInputs {
    /// Lower only the portable receipt and session reference, not the
    /// potentially large manifest or blob inventory, into a compiler request.
    /// # Errors
    /// Invalid source coordinates or conflicting input/output paths.
    pub fn request(
        &self,
        cwd: &BuildPath,
        outputs: &[BuildPath],
        early: &[BuildPath],
    ) -> Result<CompilerPlanRequest> {
        let request = CompilerPlanRequest {
            source: BuildPath::new(self.source.path().as_os_str().as_encoded_bytes().to_vec())?,
            registry: self.source.registry().map(|projection| RegistrySourceRef {
                session: projection.session(),
                receipt: projection.receipt(),
            }),
            cargo_metadata: self.cargo_metadata.clone(),
            environment_inputs: self.environment_inputs.clone(),
            source_exclusions: self.source_exclusions.clone(),
            artifacts: self.artifacts.clone(),
            artifact_directories: self.artifact_directories.clone(),
            generated: self.generated.clone(),
            dep_info: self.dep_info.clone(),
            outputs: outputs.iter().cloned().collect(),
            early_outputs: early.iter().cloned().collect(),
        };
        request.validate(cwd)?;
        Ok(request)
    }
}

#[derive(Debug, Clone)]
pub struct PlanNode {
    pub label: String,
    /// Indices into this plan, never identifiers in the global action cache.
    pub dependencies: Vec<usize>,
    /// Relative cost estimate for ordering ready requests. Not a CPU quota.
    pub estimated_cost: u64,
    pub directories: Vec<BuildPath>,
    pub required_outputs: Vec<BuildPath>,
    /// Required leased file outputs that may release metadata consumers.
    pub early_outputs: Vec<BuildPath>,
    pub action: PlanAction,
}

#[derive(Debug, Clone)]
pub enum PlanAction {
    /// An explicitly configured result needs a fresh output directory, but
    /// no executable or captured process streams.
    CreateDirectory { path: BuildPath },
    /// Use the managed compiler admission path, preserving the source
    /// identity supplied by the frontend rather than inferring it from argv.
    Compile {
        command: CommandSpec,
        inputs: CompilerInputs,
    },
    /// A build script owns a fresh generated tree and two captured streams.
    /// This declaration describes outputs, not permission to reuse a result.
    BuildScript {
        command: CommandSpec,
        outputs: ScriptOutputs,
    },
    /// A process with effects not covered by a compiler cache key. Execute
    /// locally with inherited output streams.
    Process {
        command: CommandSpec,
        inherit_stdin: bool,
    },
    /// Materialize the final outputs of one completed predecessor.
    Publish { artifacts: Vec<ArtifactPublication> },
}

/// Completion of a validated in-process action. A script transports its
/// actual output descriptors rather than forcing the frontend to reopen paths.
#[derive(Debug)]
pub enum PlanCompletion {
    Finished,
    BuildScript(ScriptCompletion),
}

/// Successful local script execution. These descriptors identify its outputs;
/// they are not yet immutable CAS objects or proof that the script is cacheable.
#[derive(Debug)]
pub struct ScriptCompletion {
    pub tree: File,
    pub stdout: File,
    pub stderr: File,
}

impl ScriptCompletion {
    /// Consume the original stdout from byte zero. Bound the reader to the
    /// observed length and reject detected changes before accepting the parsed
    /// result. The script's process tree must already be quiescent.
    ///
    /// # Errors
    /// Nonregular diagnostic, unreadable/incomplete stream, parse failure,
    /// or detected concurrent mutation.
    pub fn read_stdout<T>(
        self,
        read: impl FnOnce(&mut dyn std::io::Read) -> Result<T>,
    ) -> Result<T> {
        use std::io::{Read, Seek};
        let mut file = self.stdout;
        let before = diagnostic_version(&file)?;
        file.rewind()?;
        let mut bounded = (&mut file).take(before.0);
        let result = read(&mut bounded)?;
        ensure!(bounded.limit() == 0, "incomplete build script stdout");
        ensure!(
            before == diagnostic_version(&file)?,
            "build script stdout changed during parsing"
        );
        Ok(result)
    }
}

#[cfg(target_os = "linux")]
fn diagnostic_version(file: &File) -> Result<(u64, crate::file_version::FileVersion)> {
    let stat = rustix::fs::fstat(file)?;
    ensure!(
        rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::RegularFile,
        "build script stdout is not a regular file"
    );
    Ok((u64::try_from(stat.st_size)?, (&stat).into()))
}

#[cfg(not(target_os = "linux"))]
fn diagnostic_version(file: &File) -> Result<(u64, std::time::SystemTime)> {
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file(),
        "build script stdout is not a regular file"
    );
    Ok((metadata.len(), metadata.modified()?))
}

/// Complete generated-output contract of a native build script.
#[derive(Debug, Clone)]
pub struct ScriptOutputs {
    pub tree: BuildPath,
    pub stdout: BuildPath,
    pub stderr: BuildPath,
}

impl ScriptOutputs {
    /// The generated directory is the only named artifact; stdout and
    /// stderr use the ordinary `ResultManifest` diagnostic slots.
    pub const GENERATED: &'static str = "generated";

    /// Output declaration for isolated execution of the same script.
    #[must_use = "use the exact generated tree declaration"]
    pub fn result_outputs(&self) -> std::collections::BTreeMap<String, crate::OutputSpec> {
        std::collections::BTreeMap::from([(
            Self::GENERATED.into(),
            crate::OutputSpec {
                path: self.tree.clone(),
                required: true,
                kind: crate::OutputKind::Tree,
            },
        )])
    }

    fn validate(&self, command: &CommandSpec, node: &PlanNode) -> Result<()> {
        let paths = [&self.tree, &self.stdout, &self.stderr];
        for (index, output) in paths.iter().enumerate() {
            for other in &paths[index + 1..] {
                ensure!(
                    !output.within(other.as_bytes()) && !other.within(output.as_bytes()),
                    "build script outputs overlap"
                );
            }
            ensure!(
                !command.executable.within(output.as_bytes())
                    && !command.cwd.within(output.as_bytes()),
                "build script command depends on an uninitialized output"
            );
            ensure!(
                node.required_outputs.contains(output),
                "build script output is not declared"
            );
            ensure!(
                node.directories
                    .iter()
                    .all(|directory| !directory.within(output.as_bytes())),
                "build script output must not be precreated"
            );
        }
        ensure!(
            node.required_outputs.len() == paths.len(),
            "build script must declare exactly its generated tree and captured streams"
        );
        ensure!(
            command
                .environment
                .get(b"OUT_DIR".as_slice())
                .map(Vec::as_slice)
                == Some(self.tree.as_bytes()),
            "build script OUT_DIR differs from its declared generated tree"
        );
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ArtifactPublication {
    pub source: BuildPath,
    pub destination: BuildPath,
}

/// GNU Make and Cargo resource-control variables describe an execution
/// session, not a transferable compiler or declared plan input. A local
/// executor may inject its own jobserver when launching a process.
pub const JOBSERVER_ENV: [&str; 4] = ["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"];

impl CommandSpec {
    /// Validate an in-process frontend command before it enters the managed
    /// execution session. Stdin inheritance is an explicit Process action
    /// policy; a CAS-backed stdin belongs to the isolated worker contract.
    ///
    /// # Errors
    /// Invalid operands, declared jobserver resources, or CAS-backed stdin.
    pub fn validate_plan(&self) -> Result<()> {
        self.validate()?;
        ensure!(
            self.address_space == crate::AddressSpaceLayout::Inherited,
            "in-process plan requires inherited process address layout"
        );
        ensure!(
            self.stdin.is_none(),
            "in-process plan cannot declare CAS-backed stdin"
        );
        ensure!(
            JOBSERVER_ENV
                .iter()
                .all(|name| !self.environment.contains_key(name.as_bytes())),
            "plan command must not declare jobserver resources"
        );
        Ok(())
    }
}

#[cfg(unix)]
impl BuildPath {
    /// Borrow the native POSIX path without allocating.
    #[must_use = "use the borrowed execution path"]
    pub fn as_path(&self) -> &Path {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};
        Path::new(OsStr::from_bytes(self.as_bytes()))
    }
}

impl PlanNode {
    /// Validate a materialized action before execution.
    ///
    /// # Errors
    /// Returns an error for an invalid command or undeclared output.
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.label.is_empty(), "empty action label");
        for path in &self.directories {
            path.validate()?;
        }
        let mut outputs = BTreeSet::new();
        for output in &self.required_outputs {
            output.validate()?;
            ensure!(output.as_bytes() != b"/", "root cannot be an output");
            ensure!(
                outputs.insert(output),
                "duplicate declared output: {output:?}"
            );
        }
        let mut early = BTreeSet::new();
        for path in &self.early_outputs {
            ensure!(
                matches!(self.action, PlanAction::Compile { .. })
                    && outputs.contains(path)
                    && early.insert(path),
                "invalid early compiler output"
            );
        }
        match &self.action {
            PlanAction::CreateDirectory { path } => {
                ensure!(
                    outputs.len() == 1 && outputs.contains(path),
                    "directory action must declare exactly its directory"
                );
                ensure!(
                    self.directories
                        .iter()
                        .all(|directory| !directory.within(path.as_bytes())),
                    "directory action must not be precreated"
                );
            }
            PlanAction::Compile { command, inputs } => {
                command.validate_plan()?;
                inputs.request(&command.cwd, &self.required_outputs, &self.early_outputs)?;
            }
            PlanAction::Process { command, .. } => command.validate_plan()?,
            PlanAction::BuildScript { command, outputs } => {
                command.validate_plan()?;
                outputs.validate(command, self)?;
            }
            PlanAction::Publish { artifacts } => {
                ensure!(!artifacts.is_empty(), "empty artifact publication");
                let mut destinations = BTreeSet::new();
                for artifact in artifacts {
                    artifact.source.validate()?;
                    ensure!(
                        artifact.source != artifact.destination,
                        "publication source equals destination"
                    );
                    ensure!(
                        destinations.insert(&artifact.destination),
                        "duplicate publication destination"
                    );
                }
                ensure!(
                    destinations == outputs,
                    "publication destinations must match declared outputs"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn path(bytes: &[u8]) -> Result<BuildPath> {
        BuildPath::new(bytes.to_vec())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn completed_stdout_is_read_from_zero_and_rejects_mutation() -> Result<()> {
        use std::{
            fs,
            io::{Seek, SeekFrom},
        };
        let root = tempfile::tempdir()?;
        let path = root.path().join("stdout");
        fs::write(&path, b"original")?;
        let completion = || -> Result<ScriptCompletion> {
            let mut stdout = File::open(&path)?;
            stdout.seek(SeekFrom::Start(3))?;
            Ok(ScriptCompletion {
                tree: File::open(root.path())?,
                stdout,
                stderr: File::open(&path)?,
            })
        };
        let captured = completion()?;
        fs::rename(&path, root.path().join("old"))?;
        fs::write(&path, b"replacement")?;
        let bytes = captured.read_stdout(|reader| {
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes)?;
            Ok(bytes)
        })?;
        assert_eq!(bytes, b"original");
        assert!(completion()?.read_stdout(|_| Ok(())).is_err());
        let mutated = completion()?.read_stdout(|reader| {
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes)?;
            fs::write(&path, b"longer replacement")?;
            Ok(bytes)
        });
        assert!(mutated.is_err_and(|error| error.to_string().contains("changed")));
        fs::write(&path, b"")?;
        assert_eq!(
            completion()?.read_stdout(|reader| {
                let mut bytes = Vec::new();
                reader.read_to_end(&mut bytes)?;
                Ok(bytes)
            })?,
            b""
        );
        Ok(())
    }

    #[test]
    fn directory_action_requires_one_fresh_output() -> Result<()> {
        let directory = path(b"/lease/out")?;
        let mut node = PlanNode {
            early_outputs: Vec::new(),
            label: "configured script output".into(),
            dependencies: vec![],
            estimated_cost: 1,
            directories: vec![path(b"/lease")?],
            required_outputs: vec![directory.clone()],
            action: PlanAction::CreateDirectory {
                path: directory.clone(),
            },
        };
        node.validate()?;
        node.directories.push(directory);
        assert!(node.validate().is_err());
        node.directories.pop();
        node.required_outputs.push(path(b"/other")?);
        assert!(node.validate().is_err());
        Ok(())
    }

    #[test]
    fn publication_requires_exact_nonempty_destination_set() -> Result<()> {
        let first = ArtifactPublication {
            source: path(b"/intermediate/first")?,
            destination: path(b"/final/first")?,
        };
        let second = ArtifactPublication {
            source: path(b"/intermediate/second")?,
            destination: path(b"/final/second")?,
        };
        let mut node = PlanNode {
            early_outputs: Vec::new(),
            label: "publish".into(),
            dependencies: vec![0],
            estimated_cost: 1,
            directories: Vec::new(),
            required_outputs: vec![first.destination.clone(), second.destination.clone()],
            action: PlanAction::Publish {
                artifacts: vec![first.clone(), second.clone()],
            },
        };
        node.validate()?;
        for artifacts in [
            vec![],
            vec![first.clone()],
            vec![first.clone(), first.clone()],
            vec![
                first,
                ArtifactPublication {
                    source: second.source.clone(),
                    destination: second.source,
                },
            ],
        ] {
            node.action = PlanAction::Publish { artifacts };
            assert!(node.validate().is_err());
        }
        Ok(())
    }

    fn script_node() -> Result<PlanNode> {
        let outputs = ScriptOutputs {
            tree: path(b"/lease/script/out")?,
            stdout: path(b"/lease/script/stdout")?,
            stderr: path(b"/lease/script/stderr")?,
        };
        let command = CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o027,
            stdin: None,
            executable: path(b"/lease/build-script")?,
            cwd: path(b"/source")?,
            arguments: Vec::new(),
            environment: BTreeMap::from([(b"OUT_DIR".to_vec(), outputs.tree.as_bytes().to_vec())]),
        };
        Ok(PlanNode {
            early_outputs: Vec::new(),
            label: "build script".into(),
            dependencies: vec![0],
            estimated_cost: 1,
            directories: vec![path(b"/lease/script")?],
            required_outputs: vec![
                outputs.tree.clone(),
                outputs.stdout.clone(),
                outputs.stderr.clone(),
            ],
            action: PlanAction::BuildScript { command, outputs },
        })
    }

    #[test]
    fn build_script_contract_binds_exact_output_set_and_environment() -> Result<()> {
        let node = script_node()?;
        node.validate()?;
        let mut missing = node.clone();
        missing.required_outputs.pop();
        assert!(missing.validate().is_err());
        let mut extra = node.clone();
        extra.required_outputs.push(path(b"/lease/unrelated")?);
        assert!(extra.validate().is_err());
        let mut precreated = node.clone();
        precreated
            .directories
            .push(path(b"/lease/script/out/nested")?);
        assert!(precreated.validate().is_err());
        let mut wrong = node.clone();
        let PlanAction::BuildScript { command, .. } = &mut wrong.action else {
            anyhow::bail!("invalid fixture");
        };
        command
            .environment
            .insert(b"OUT_DIR".to_vec(), b"/other".to_vec());
        assert!(wrong.validate().is_err());
        for name in JOBSERVER_ENV {
            let mut inherited = node.clone();
            let PlanAction::BuildScript { command, .. } = &mut inherited.action else {
                anyhow::bail!("invalid fixture");
            };
            command
                .environment
                .insert(name.as_bytes().to_vec(), b"stale".to_vec());
            assert!(inherited.validate().is_err(), "{name}");
        }
        let mut nested = node;
        let PlanAction::BuildScript { outputs, .. } = &mut nested.action else {
            anyhow::bail!("invalid fixture");
        };
        outputs.stdout = path(b"/lease/script/out/stdout")?;
        nested.required_outputs[1] = outputs.stdout.clone();
        assert!(nested.validate().is_err());
        Ok(())
    }

    #[test]
    fn validates_exact_in_process_action() -> Result<()> {
        let mut node = PlanNode {
            early_outputs: Vec::new(),
            label: "compile".into(),
            dependencies: vec![],
            estimated_cost: 1,
            directories: vec![],
            required_outputs: vec![path(b"/output")?],
            action: PlanAction::Compile {
                inputs: CompilerInputs {
                    cargo_metadata: None,
                    environment_inputs: BTreeSet::new(),
                    source_exclusions: BTreeSet::new(),
                    source: CompilerSource::Filesystem(PathBuf::from("/source")),
                    artifacts: BTreeSet::new(),
                    artifact_directories: BTreeSet::new(),
                    generated: None,
                    dep_info: None,
                },
                command: CommandSpec {
                    address_space: crate::AddressSpaceLayout::Inherited,
                    argv0: None,
                    umask: 0o022,
                    stdin: None,
                    executable: path(b"/tool/rustc")?,
                    cwd: path(b"/source")?,
                    arguments: vec![vec![0xff]],
                    environment: BTreeMap::from([(b"EXACT".to_vec(), vec![0xff])]),
                },
            },
        };
        node.validate()?;
        let mut invalid_mask = node.clone();
        let PlanAction::Compile { command, .. } = &mut invalid_mask.action else {
            anyhow::bail!("invalid fixture");
        };
        command.umask = 0o1000;
        assert!(invalid_mask.validate().is_err());
        let mut stdin = node.clone();
        let PlanAction::Compile { command, .. } = &mut stdin.action else {
            anyhow::bail!("invalid fixture");
        };
        command.stdin = Some(crate::CommandInput {
            tree: crate::TreeId([1; 32]),
            blob: crate::BlobRef {
                id: crate::ContentId([2; 32]),
                size: 1,
            },
        });
        assert!(stdin.validate().is_err());
        let mut malformed = node.clone();
        let PlanAction::Compile { command, .. } = &mut malformed.action else {
            anyhow::bail!("invalid fixture");
        };
        command
            .environment
            .insert(b"INVALID=NAME".to_vec(), b"value".to_vec());
        assert!(malformed.validate().is_err());
        node.required_outputs.push(path(b"/output")?);
        assert!(node.validate().is_err());
        Ok(())
    }
}
