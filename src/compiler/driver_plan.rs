//! Non-executing compiler driver stage selection shared by compile and link preparation.
use super::discovery::DiscoveryPaths;
use anyhow::{Result, ensure};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

fn linker_program(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    name == "collect2"
        || name == "ld"
        || name == "ld.bfd"
        || name == "ld.gold"
        || name == "ld.lld"
        || name == "mold"
        || name == "rust-lld"
        || name.ends_with("-ld")
        || name.ends_with("-ld.bfd")
        || name.ends_with("-ld.gold")
        || name.ends_with("-ld.lld")
}

pub(super) type DriverCommand = (PathBuf, Vec<OsString>);

pub(super) fn dry_commands(stderr: &[u8]) -> Result<(Option<DriverCommand>, Vec<DriverCommand>)> {
    let mut stages = Vec::new();
    let mut link = None;
    for line in stderr.split(|byte| *byte == b'\n') {
        if !line.first().is_some_and(u8::is_ascii_whitespace) {
            continue;
        }
        // Clang prints this annotation before an integrated cc1/cc1as
        // command. It is not an executable stage.
        if line.trim_ascii() == b"(in-process)" {
            continue;
        }
        let words = super::response_files::gnu_response_words(line)?;
        let Some((program, arguments)) = words.split_first() else {
            continue;
        };
        let command = (PathBuf::from(program), arguments.to_vec());
        if linker_program(&command.0) {
            ensure!(
                link.replace(command).is_none(),
                "multiple driver link commands"
            );
        } else {
            ensure!(link.is_none(), "unsupported driver stage after linking");
            stages.push(command);
        }
    }
    ensure!(
        link.is_some() || !stages.is_empty(),
        "driver dry run identified no executable stages"
    );
    Ok((link, stages))
}

/// Execute the driver's non-compiling planning query and retain its exact
/// filesystem observations for later toolchain packaging.
pub(super) fn query_driver(
    driver: &Path,
    arguments: &[OsString],
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    private: &Path,
) -> Result<(std::process::Output, DiscoveryPaths)> {
    let query = std::iter::once(OsString::from("-###"))
        .chain(arguments.iter().cloned())
        .collect::<Vec<_>>();
    let (output, discovery) =
        DiscoveryPaths::query(driver, &query, cwd, environment, private, None)?;
    if !output.status.success() {
        return Err(crate::errors::ProcessError(output).into());
    }
    Ok((output, discovery))
}
