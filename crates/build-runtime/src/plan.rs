//! In-process frontend-to-executor contract. Plans describe logical actions,
//! not cache keys: compiler inputs can change after prerequisite actions run.

#[cfg(unix)]
use std::path::Path;
use std::{collections::BTreeSet, fs::File};

use anyhow::{Result, ensure};

use crate::BuildPath;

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
    /// A logical dependency with no process (for example an overridden
    /// build script whose outputs are already supplied by configuration).
    Noop,
    /// Use the normal sccache compiler frontend and admission path.
    Compile { command: PlanCommand },
    /// A build script owns a fresh generated tree and two captured streams.
    /// This declaration describes outputs, not permission to reuse a result.
    BuildScript {
        command: PlanCommand,
        outputs: ScriptOutputs,
    },
    /// A process with effects not covered by a compiler cache key. Execute
    /// locally with inherited output streams.
    Process {
        command: PlanCommand,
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
    fn validate(&self, command: &PlanCommand, node: &PlanNode) -> Result<()> {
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
            !command.inherit_environment,
            "build script requires an explicit environment"
        );
        let out_dir = command
            .environment
            .iter()
            .find(|change| change.name == b"OUT_DIR");
        ensure!(
            out_dir.and_then(|change| change.value.as_deref()) == Some(self.tree.as_bytes()),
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

#[derive(Debug, Clone)]
pub struct PlanCommand {
    pub executable: BuildPath,
    pub cwd: BuildPath,
    pub arguments: Vec<Vec<u8>>,
    /// Overlay on the invoking environment, or on an empty environment when
    /// inheritance is false. Byte arrays preserve non-UTF-8 POSIX strings.
    pub inherit_environment: bool,
    pub environment: Vec<EnvironmentChange>,
}

#[derive(Debug, Clone)]
pub struct EnvironmentChange {
    pub name: Vec<u8>,
    /// None removes a variable.
    pub value: Option<Vec<u8>>,
}

impl PlanCommand {
    fn validate(&self) -> Result<()> {
        self.executable.validate()?;
        self.cwd.validate()?;
        ensure!(
            self.executable.as_bytes() != b"/",
            "root is not an executable"
        );
        ensure!(
            self.arguments.iter().all(|arg| !arg.contains(&0)),
            "NUL in plan argument"
        );
        let mut names = BTreeSet::new();
        for change in &self.environment {
            ensure!(
                !change.name.is_empty()
                    && !change.name.contains(&0)
                    && !change.name.contains(&b'='),
                "invalid plan environment name"
            );
            ensure!(names.insert(&change.name), "duplicate environment change");
            ensure!(
                change
                    .value
                    .as_ref()
                    .is_none_or(|value| !value.contains(&0)),
                "NUL in plan environment value"
            );
        }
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
            PlanAction::Noop => {}
            PlanAction::Compile { command } | PlanAction::Process { command, .. } => {
                command.validate()?;
            }
            PlanAction::BuildScript { command, outputs } => {
                command.validate()?;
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

    fn path(bytes: &[u8]) -> Result<BuildPath> {
        BuildPath::new(bytes.to_vec())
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
        let command = PlanCommand {
            executable: path(b"/lease/build-script")?,
            cwd: path(b"/source")?,
            arguments: Vec::new(),
            inherit_environment: false,
            environment: vec![EnvironmentChange {
                name: b"OUT_DIR".to_vec(),
                value: Some(outputs.tree.as_bytes().to_vec()),
            }],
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
        command.environment[0].value = Some(b"/other".to_vec());
        assert!(wrong.validate().is_err());
        let mut inherited = node.clone();
        let PlanAction::BuildScript { command, .. } = &mut inherited.action else {
            anyhow::bail!("invalid fixture");
        };
        command.inherit_environment = true;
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
                command: PlanCommand {
                    executable: path(b"/tool/rustc")?,
                    cwd: path(b"/source")?,
                    arguments: vec![vec![0xff]],
                    inherit_environment: true,
                    environment: vec![EnvironmentChange {
                        name: b"REMOVED".to_vec(),
                        value: None,
                    }],
                },
            },
        };
        node.validate()?;
        node.required_outputs.push(path(b"/output")?);
        assert!(node.validate().is_err());
        Ok(())
    }
}
