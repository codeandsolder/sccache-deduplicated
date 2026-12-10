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
    for record in super::driver_transcript::records(stderr) {
        let record = record?;
        if record.kind != super::driver_transcript::RecordKind::Stage {
            continue;
        }
        let words = super::response_files::gnu_response_words(record.bytes)?;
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

fn stage_output(arguments: &[OsString]) -> Option<usize> {
    let mut outputs = arguments
        .iter()
        .enumerate()
        .filter(|(_, argument)| *argument == "-o");
    let (index, _) = outputs.next()?;
    (outputs.next().is_none() && arguments.get(index + 1).is_some()).then_some(index + 1)
}

/// Canonicalize only the actual GCC frontend-to-assembler temporary edge.
/// The selected programs and all other operands remain exact.
pub(super) fn gcc_codegen_stages(
    mut stages: Vec<DriverCommand>,
    output: &OsStr,
) -> Option<Vec<DriverCommand>> {
    let frontend = stages.first()?;
    if !matches!(
        frontend.0.file_name()?.to_str()?,
        "cc1" | "cc1plus" | "cc1obj" | "cc1objplus"
    ) {
        return None;
    }
    let frontend_output = stage_output(&frontend.1)?;
    if stages.len() == 1 {
        return (frontend.1[frontend_output] == output).then_some(stages);
    }
    let [frontend, assembler] = stages.as_mut_slice() else {
        return None;
    };
    if !assembler
        .0
        .file_name()?
        .to_str()
        .is_some_and(|name| name == "as" || name.ends_with("-as"))
    {
        return None;
    }
    let assembler_output = stage_output(&assembler.1)?;
    if assembler.1[assembler_output] != output {
        return None;
    }
    // GCC's -pipe plan represents the assembly edge as "-o - |" on
    // cc1 and implicit stdin on as. Preserve that transport explicitly;
    // no temporary path needs to be removed in this case.
    if frontend.1[frontend_output] == "-" {
        return (frontend_output + 2 == frontend.1.len()
            && frontend.1.last().is_some_and(|arg| arg == "|"))
        .then_some(stages);
    }
    let scratch = &frontend.1[frontend_output];
    let input = assembler.1.len().checked_sub(1)?;
    if input == assembler_output
        || &assembler.1[input] != scratch
        || !Path::new(scratch).is_absolute()
        || Path::new(scratch).extension().is_none_or(|ext| ext != "s")
        || frontend.1.iter().filter(|arg| *arg == scratch).count() != 1
        || assembler.1.iter().filter(|arg| *arg == scratch).count() != 1
    {
        return None;
    }
    frontend.1[frontend_output] = "/out/driver-assembly.s".into();
    assembler.1[input].clone_from(&frontend.1[frontend_output]);
    Some(stages)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_plan_preserves_newline_inside_argv() -> Result<()> {
        let transcript = b"COLLECT_GCC_OPTIONS='-o' 'out\n object.o'\n /usr/bin/cc1 \"source\n fake-stage.c\" -o temp.s\n as -o \"out\n object.o\" temp.s\n";
        let (link, stages) = dry_commands(transcript)?;
        assert!(link.is_none());
        assert_eq!(stages.len(), 2);
        assert_eq!(stages[0].0, Path::new("/usr/bin/cc1"));
        assert_eq!(stages[0].1, ["source\n fake-stage.c", "-o", "temp.s"]);
        assert_eq!(stages[1].0, Path::new("as"));
        assert_eq!(stages[1].1, ["-o", "out\n object.o", "temp.s"]);
        Ok(())
    }
}
