//! Coordinate process creation with publication of immediately executable files.
//!
//! CLOEXEC does not prevent inheritance during fork: until the new child
//! execs (or exits), its copy can keep a closed writer alive and cause
//! ETXTBSY in a consumer. All managed subprocess launches participate in
//! this process-local fence. It is not held while the command runs.
use std::{io, sync::RwLock};

static SPAWNS: RwLock<()> = RwLock::new(());

/// Start a process and retain the shared gate until its spawn handshake ends.
/// The closure must return once the child has execed or failed to start, not
/// wait for its subsequent execution. It must not publish files or recursively
/// enter this gate.
/// # Errors
/// Returns the launch error or an error if the process gate is poisoned.
pub fn launch<T>(start: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let _guard = SPAWNS
        .read()
        .map_err(|_| io::Error::other("process launch gate poisoned"))?;
    start()
}

/// After dropping all local writers, wait for any child that could have
/// inherited them to finish its exec handshake. New launches cannot inherit
/// those already-closed descriptors.
/// # Errors
/// Returns an error if the process launch gate is poisoned.
pub fn settle() -> io::Result<()> {
    drop(
        SPAWNS
            .write()
            .map_err(|_| io::Error::other("process launch gate poisoned"))?,
    );
    Ok(())
}
