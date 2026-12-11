//! Stock Cargo's mtime freshness is not a content cache. A publication scope
//! retains materialized outputs, but each build starts a fresh generation at
//! the same literal coordinate. Compiler CAS identity remains authoritative.
use super::{ProcessLease, exit_code};
use anyhow::{Context, Result};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

const CURRENT: &str = "current";
const PREVIOUS: &str = "previous";
const PENDING: &str = ".pending";

pub(super) fn current(root: &Path) -> PathBuf {
    root.join(CURRENT)
}

fn remove_tree(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("reclaim Cargo generation {}", path.display()))
        }
    }
}

/// Transitions take place beneath a live process lease. The pending marker
/// distinguishes a partially built generation from a committed one whose
/// previous generation has not yet been reclaimed. A failed or interrupted
/// build restores the preceding intermediate tree, not the separate
/// caller-owned final aliases.
struct Generation {
    current: PathBuf,
    previous: PathBuf,
    pending: PathBuf,
}

impl Generation {
    fn recover(&self) -> Result<()> {
        if self.pending.try_exists()? {
            remove_tree(&self.current)?;
            // Clear the marker before restoring the old tree. An interruption
            // before the rename is recoverable from the previous tree alone.
            fs::remove_file(&self.pending)?;
        }
        if self.current.try_exists()? {
            remove_tree(&self.previous)?;
        } else if self.previous.try_exists()? {
            fs::rename(&self.previous, &self.current)?;
        }
        Ok(())
    }

    fn at(root: &Path) -> Self {
        Self {
            current: current(root),
            previous: root.join(PREVIOUS),
            pending: root.join(PENDING),
        }
    }

    fn begin(root: &Path) -> Result<Self> {
        let generation = Self::at(root);
        generation.recover()?;
        if generation.current.try_exists()? {
            fs::rename(&generation.current, &generation.previous)?;
        }
        // Never create a new current tree until the pending marker exists.
        fs::File::create_new(&generation.pending)?;
        fs::create_dir(&generation.current)?;
        Ok(generation)
    }

    fn finish(self, success: bool) -> Result<()> {
        if success {
            // Removing the marker commits the current generation. A crash
            // during subsequent reclamation cannot resurrect the old tree.
            fs::remove_file(&self.pending)?;
            remove_tree(&self.previous)?;
        } else {
            self.recover()?;
        }
        Ok(())
    }
}

pub(super) enum Operation {
    Build(PathBuf),
    Clean(PathBuf),
}

impl Operation {
    pub(super) fn execute(self, mut command: Command) -> Result<i32> {
        match self {
            Self::Build(root) => execute(root, command),
            Self::Clean(root) if root.try_exists()? => clean(root, command),
            // Cleaning an unused scope must not create retained state.
            Self::Clean(_) => exit_code(command.status().context("wait for Cargo clean")?),
        }
    }
}

fn run(lease: &ProcessLease, command: Command) -> Result<i32> {
    exit_code(
        lease
            .spawn(command)?
            .wait()
            .context("wait for Cargo publication")?,
    )
}

fn clean(root: PathBuf, command: Command) -> Result<i32> {
    let mut lease = ProcessLease::open_publication(root)?;
    // The pending build was never published. Let Cargo clean the last
    // committed generation, including its independent nested build tree.
    // Dry-run and metadata queries never enter this mutating operation.
    Generation::at(&lease.path).recover()?;
    let result = run(&lease, command);
    // If the caller-owned target contains the complete retention scope,
    // a full Cargo clean removes the scope and its lock inode together.
    // The caller must not concurrently clean/recreate that shared target.
    if lease.path.try_exists()? {
        lease.wait_for_descendants()?;
    }
    result
}

fn execute(root: PathBuf, command: Command) -> Result<i32> {
    let mut lease = ProcessLease::open_publication(root)?;
    let generation = Generation::begin(&lease.path)?;
    let result = run(&lease, command);
    // Do not rotate or reclaim any path while a surviving descendant
    // still owns it, including on an unsuccessful Cargo invocation.
    lease.wait_for_descendants()?;
    generation.finish(result.as_ref().is_ok_and(|status| *status == 0))?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    #[test]
    fn successful_publication_replaces_state_and_failed_publication_restores_it() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("scope");
        let run = |body: &str| {
            let mut command = Command::new("/bin/sh");
            command
                .args(["-eu", "-c", body])
                .env("GENERATION", current(&root));
            execute(root.clone(), command)
        };
        assert_eq!(run("printf old > \"$GENERATION/value\"")?, 0);
        assert_eq!(
            run("test ! -e \"$GENERATION/value\"; printf new > \"$GENERATION/value\"")?,
            0
        );
        assert_eq!(fs::read(current(&root).join("value"))?, b"new");
        assert_eq!(
            run("test ! -e \"$GENERATION/value\"; printf failed > \"$GENERATION/value\"; exit 17")?,
            17
        );
        assert_eq!(fs::read(current(&root).join("value"))?, b"new");
        assert!(!root.join(PREVIOUS).exists());
        Ok(())
    }

    #[test]
    fn interrupted_rotation_restores_the_last_committed_generation() -> Result<()> {
        for boundary in 0..5 {
            let temp = tempfile::tempdir()?;
            let root = temp.path();
            let original = current(root);
            fs::create_dir(&original)?;
            fs::write(original.join("value"), b"committed")?;
            // Model interruption after rotation, marker creation, partial
            // build, commit, and reclamation, without normal unwinding.
            fs::rename(&original, root.join(PREVIOUS))?;
            if boundary >= 1 {
                fs::File::create_new(root.join(PENDING))?;
            }
            if boundary >= 2 {
                fs::create_dir(&original)?;
                fs::write(original.join("value"), b"replacement")?;
            }
            if boundary >= 3 {
                fs::remove_file(root.join(PENDING))?;
            }
            if boundary >= 4 {
                remove_tree(&root.join(PREVIOUS))?;
            }
            // The next build starts empty. If it fails, it must restore the
            // last committed tree even if its predecessor died mid-build.
            let generation = Generation::begin(root)?;
            assert!(!generation.current.join("value").exists());
            generation.finish(false)?;
            let expected: &[u8] = if boundary < 3 {
                b"committed"
            } else {
                b"replacement"
            };
            assert_eq!(fs::read(original.join("value"))?, expected);
            assert!(!root.join(PREVIOUS).exists());
            assert!(!root.join(PENDING).exists());
        }
        Ok(())
    }

    #[test]
    fn a_new_publication_waits_for_surviving_descendants() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("scope");
        let lease = ProcessLease::open_publication(root.clone())?;
        let generation = Generation::begin(&root)?;
        fs::write(generation.current.join("live"), b"old")?;
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "read value"])
            .stdin(std::process::Stdio::piped());
        let mut child = lease.spawn(command)?;
        // Simulate the launcher disappearing before its child exits.
        drop(lease);
        let (ready, entered) = mpsc::channel();
        let (finished, observed) = mpsc::channel();
        std::thread::scope(|scope| -> Result<()> {
            let replacement = scope.spawn(|| -> Result<()> {
                ready.send(())?;
                let mut command = Command::new("/bin/sh");
                command
                    .args([
                        "-eu",
                        "-c",
                        "test ! -e \"$GENERATION/live\"; printf new > \"$GENERATION/live\"",
                    ])
                    .env("GENERATION", current(&root));
                let status = execute(root.clone(), command)?;
                finished.send(status)?;
                Ok(())
            });
            let while_running = (|| -> Result<()> {
                entered.recv()?;
                anyhow::ensure!(
                    observed.recv_timeout(Duration::from_millis(100)).is_err(),
                    "replacement publication entered a live scope"
                );
                anyhow::ensure!(
                    fs::read(generation.current.join("live"))? == b"old",
                    "live publication was replaced"
                );
                Ok(())
            })();
            drop(child.stdin.take());
            child.wait()?;
            let status = observed.recv_timeout(Duration::from_secs(5));
            replacement
                .join()
                .map_err(|_| anyhow::anyhow!("publication waiter panicked"))??;
            while_running?;
            assert_eq!(status?, 0);
            Ok(())
        })?;
        assert_eq!(fs::read(current(&root).join("live"))?, b"new");
        assert!(!root.join(PREVIOUS).exists());
        Ok(())
    }
}
