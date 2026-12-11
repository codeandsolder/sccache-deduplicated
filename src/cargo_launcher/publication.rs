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

/// All transitions take place beneath a live process lease. An interrupted
/// publication may leave two generations; the next owner never trusts either
/// as a freshness input. A failed build restores the preceding intermediate
/// tree, not the separate caller-owned final aliases.
struct Generation {
    current: PathBuf,
    previous: PathBuf,
}

impl Generation {
    fn begin(root: &Path) -> Result<Self> {
        let current = current(root);
        let previous = root.join(PREVIOUS);
        if current.try_exists()? {
            remove_tree(&previous)?;
            fs::rename(&current, &previous)?;
        }
        fs::create_dir(&current)?;
        Ok(Self { current, previous })
    }

    fn finish(self, success: bool) -> Result<()> {
        if success {
            remove_tree(&self.previous)?;
        } else {
            remove_tree(&self.current)?;
            if self.previous.try_exists()? {
                fs::rename(&self.previous, &self.current)?;
            }
        }
        Ok(())
    }
}

pub(super) fn execute(root: PathBuf, command: Command) -> Result<i32> {
    let mut lease = ProcessLease::open_publication(root)?;
    let generation = Generation::begin(&lease.path)?;
    let result = lease
        .spawn(command)
        .and_then(|mut child| exit_code(child.wait().context("wait for Cargo publication")?));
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
