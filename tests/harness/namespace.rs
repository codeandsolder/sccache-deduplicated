//! Test caller namespaces contain only the selected runtime, fixture and
//! instrumented test client. Never recursively import the runner's /tmp
//! or container mounts: those can disappear during Bubblewrap startup.
use anyhow::{Context, Result, ensure};
use std::path::Path;
use std::process::Command;

pub(crate) fn isolate(
    mut command: Command,
    rustc: &Path,
    fixture: &Path,
    client: Option<&Path>,
) -> Result<Command> {
    let sysroot = rustc
        .parent()
        .and_then(Path::parent)
        .context("missing Rust sysroot")?;
    command.args([
        "--die-with-parent",
        "--tmpfs",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--perms",
        "1777",
        "--dir",
        "/tmp",
    ]);
    for system in ["/usr", "/etc", "/bin", "/lib", "/lib64"] {
        let path = Path::new(system);
        match path.symlink_metadata() {
            Ok(metadata) if metadata.is_symlink() => {
                // Preserve merged-/usr aliases; replacing them with
                // independent directory mounts changes compiler path identity.
                command.arg("--symlink").arg(path.read_link()?).arg(path);
            }
            Ok(_) => {
                command.args(["--ro-bind", system, system]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    command
        .arg("--ro-bind")
        .arg(sysroot)
        .arg(sysroot)
        .arg(if client.is_some() {
            "--bind"
        } else {
            "--ro-bind"
        })
        .arg(fixture)
        .arg(fixture);
    if let Some(client) = client {
        command.arg("--ro-bind").arg(client).arg(client);
        // Keep the coverage collector's already-created, test-specific
        // directory writable, rather than exposing the entire build tree.
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE")
            && let Some(directory) = Path::new(&profile).parent()
            && directory.is_absolute()
            && !directory.starts_with(fixture)
        {
            ensure!(directory.parent().is_some(), "invalid coverage directory");
            command.arg("--bind").arg(directory).arg(directory);
        }
    }
    Ok(command)
}
