//! In-process frontend-to-executor contract. Plans describe logical actions,
//! not cache keys: compiler inputs can change after prerequisite actions run.

#[cfg(unix)]
use std::path::Path;
use std::{collections::BTreeSet, fs::File};

use anyhow::{Result, ensure};

use crate::{BuildPath, CommandSpec};

#[derive(Debug, Clone)]
pub struct PlanNode {
    pub label: String,
    /// Indices into this plan, never identifiers in the global action cache.
    pub dependencies: Vec<usize>,
    /// Relative cost estimate for ordering ready requests. Not a CPU quota.
    pub estimated_cost: u64,
    pub directories: Vec<BuildPath>,
    pub required_outputs: Vec<BuildPath>,
    pub action: PlanAction,
}

#[derive(Debug, Clone)]
pub enum PlanAction {
    /// An explicitly configured result needs a fresh output directory, but
    /// no executable or captured process streams.
    CreateDirectory { path: BuildPath },
    /// Use the normal sccache compiler frontend and admission path.
    Compile { command: CommandSpec },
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

/// Complete generated-output contract of a native build script.
#[derive(Debug, Clone)]
pub struct ScriptOutputs {
    pub tree: BuildPath,
    pub stdout: BuildPath,
    pub stderr: BuildPath,
}

impl ScriptOutputs {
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

/// Session-owned resource controls are injected at process launch, never
/// supplied by the frontend's declared command environment.
pub const PLAN_JOBSERVER_ENV: [&str; 3] = ["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS"];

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
            self.stdin.is_none(),
            "in-process plan cannot declare CAS-backed stdin"
        );
        ensure!(
            PLAN_JOBSERVER_ENV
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
            PlanAction::Compile { command } | PlanAction::Process { command, .. } => {
                command.validate_plan()?;
            }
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

    #[test]
    fn directory_action_requires_one_fresh_output() -> Result<()> {
        let directory = path(b"/lease/out")?;
        let mut node = PlanNode {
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
            umask: 0o027,
            stdin: None,
            executable: path(b"/lease/build-script")?,
            cwd: path(b"/source")?,
            arguments: Vec::new(),
            environment: BTreeMap::from([(b"OUT_DIR".to_vec(), outputs.tree.as_bytes().to_vec())]),
        };
        Ok(PlanNode {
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
        let mut inherited = node.clone();
        let PlanAction::BuildScript { command, .. } = &mut inherited.action else {
            anyhow::bail!("invalid fixture");
        };
        command
            .environment
            .insert(b"CARGO_MAKEFLAGS".to_vec(), b"stale".to_vec());
        assert!(inherited.validate().is_err());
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
            label: "compile".into(),
            dependencies: vec![],
            estimated_cost: 1,
            directories: vec![],
            required_outputs: vec![path(b"/output")?],
            action: PlanAction::Compile {
                command: CommandSpec {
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
        let PlanAction::Compile { command } = &mut invalid_mask.action else {
            anyhow::bail!("invalid fixture");
        };
        command.umask = 0o1000;
        assert!(invalid_mask.validate().is_err());
        let mut stdin = node.clone();
        let PlanAction::Compile { command } = &mut stdin.action else {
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
        let PlanAction::Compile { command } = &mut malformed.action else {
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
