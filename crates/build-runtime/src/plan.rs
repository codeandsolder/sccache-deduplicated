//! In-process frontend-to-executor contract. Plans describe logical actions,
//! not cache keys: compiler inputs can change after prerequisite actions run.

use std::collections::BTreeSet;
#[cfg(unix)]
use std::path::Path;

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
    /// A process with effects not covered by a compiler cache key. Execute
    /// locally; no result cache entry is inferred from this declaration.
    Process {
        command: PlanCommand,
        stdout: Option<BuildPath>,
        stderr: Option<BuildPath>,
        inherit_stdin: bool,
    },
    /// Materialize the final outputs of one completed predecessor.
    Publish { artifacts: Vec<ArtifactPublication> },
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
    pub fn validate_action(&self, action: &PlanAction) -> Result<()> {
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
        match action {
            PlanAction::Noop => {}
            PlanAction::Compile { command } => command.validate()?,
            PlanAction::Process {
                command,
                stdout,
                stderr,
                ..
            } => {
                command.validate()?;
                for path in stdout.iter().chain(stderr) {
                    ensure!(
                        self.required_outputs.contains(path),
                        "captured stream must be a declared output"
                    );
                }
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
        node.validate_action(&node.action)?;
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
            assert!(node.validate_action(&node.action).is_err());
        }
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
        node.validate_action(&node.action)?;
        node.required_outputs.push(path(b"/output")?);
        assert!(node.validate_action(&node.action).is_err());
        Ok(())
    }
}
