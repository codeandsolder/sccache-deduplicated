//! Stock Clippy resolves workspace metadata in its own Cargo subprocess.
//! Only the opt-in Cargo lint takes this path. Sibling target files are
//! metadata *names*, not Rust source inputs to the current compilation.
use super::{ArgData, Argument, Path, PathBuf, Result, clippy, directory_members};

pub(super) fn requested(args: &[Argument<ArgData>], invocation: &clippy::Invocation) -> bool {
    invocation.enabled()
        && args
            .iter()
            .flat_map(Argument::iter_os_strings)
            .chain(invocation.arguments().iter().cloned())
            .filter_map(|arg| arg.into_string().ok())
            .any(|arg| {
                let lint = [
                    "--warn=",
                    "--deny=",
                    "--forbid=",
                    "--force-warn=",
                    "-W",
                    "-D",
                    "-F",
                ]
                .iter()
                .find_map(|prefix| arg.strip_prefix(prefix))
                .unwrap_or(&arg);
                matches!(
                    lint,
                    "clippy::cargo"
                        | "clippy::cargo_common_metadata"
                        | "clippy::cargo-common-metadata"
                )
            })
}

pub(super) fn declare(
    manifest: &Path,
    files: &mut Vec<PathBuf>,
    mut members: directory_members::Members,
) -> Result<directory_members::Members> {
    let workspace = sccache_rust_build::Workspace::discover(manifest)?;
    files.push(workspace.root.join("Cargo.toml"));
    for root in &workspace.members {
        files.push(root.join("Cargo.toml"));
        for target in &workspace.package(root)?.targets {
            members
                .entry(target.source.clone())
                .or_insert(directory_members::Member::Regular);
        }
    }
    Ok(members)
}
