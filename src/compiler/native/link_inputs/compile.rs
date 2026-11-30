//! Discover the code-generation inputs and generated edges of a compound
//! driver invocation. No compiler code generation or linker execution occurs.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
    process::Command,
};

use crate::compiler::{
    args::{ArgsIter, Argument},
    clang,
    gcc::{self, ArgData},
};
use anyhow::{Context, Result, ensure};

const DEP_TARGET: &str = "__sccache_compound_input__";

#[derive(Default)]
pub(super) struct CompileGraph {
    pub generated: BTreeSet<PathBuf>,
    pub outputs: BTreeSet<PathBuf>,
    pub inputs: BTreeSet<PathBuf>,
    pub tools: BTreeSet<PathBuf>,
}

fn output_paths(args: &[OsString]) -> Result<Vec<PathBuf>> {
    let mut outputs = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if matches!(
            arg.to_str(),
            Some("-o" | "-MF" | "-dependency-file" | "-serialize-diagnostic-file")
        ) {
            let path = args.next().context("missing driver stage output operand")?;
            if !matches!(path.to_str(), Some("-" | "/dev/null")) {
                outputs.push(PathBuf::from(path));
            }
        }
    }
    Ok(outputs)
}

fn make_dependencies(bytes: &[u8]) -> Result<BTreeSet<PathBuf>> {
    let mut paths = BTreeSet::new();
    let mut word = Vec::new();
    let mut in_rule = false;
    let mut bytes = bytes.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' if matches!(bytes.peek(), Some(b'\n')) => {
                bytes.next();
                if in_rule && !word.is_empty() {
                    paths.insert(PathBuf::from(OsString::from_vec(std::mem::take(&mut word))));
                }
            }
            b'\\' if matches!(bytes.peek(), Some(b' ' | b'\t' | b'#' | b':' | b'\\')) => {
                word.push(bytes.next().context("truncated dependency escape")?);
            }
            b'$' if bytes.peek() == Some(&b'$') => {
                bytes.next();
                word.push(b'$');
            }
            b':' if !in_rule => {
                ensure!(
                    word == DEP_TARGET.as_bytes(),
                    "unexpected make dependency target"
                );
                word.clear();
                in_rule = true;
            }
            b'\n' => {
                if in_rule && !word.is_empty() {
                    paths.insert(PathBuf::from(OsString::from_vec(std::mem::take(&mut word))));
                }
                ensure!(word.is_empty(), "invalid dependency rule");
                in_rule = false;
            }
            b' ' | b'\t' | b'\r' => {
                if in_rule && !word.is_empty() {
                    paths.insert(PathBuf::from(OsString::from_vec(std::mem::take(&mut word))));
                }
            }
            _ => word.push(byte),
        }
    }
    if in_rule && !word.is_empty() {
        paths.insert(PathBuf::from(OsString::from_vec(word)));
    } else {
        ensure!(word.is_empty(), "unterminated dependency rule");
    }
    Ok(paths)
}

fn dependency_arguments(
    arguments: &[OsString],
    cwd: &Path,
) -> Result<(Vec<OsString>, BTreeSet<PathBuf>)> {
    let mut result = vec![
        OsString::from("-M"),
        "-MF".into(),
        "-".into(),
        "-MT".into(),
        DEP_TARGET.into(),
    ];
    let mut inputs = BTreeSet::new();
    for arg in ArgsIter::new(
        arguments.iter().cloned(),
        (&gcc::ARGS[..], &clang::ARGS[..]),
    )
    .with_double_dashes()
    {
        let arg = arg?;
        match arg.get_data() {
            Some(
                ArgData::Output(_)
                | ArgData::NeedDepTarget
                | ArgData::DepTarget(_)
                | ArgData::DepArgumentPath(_),
            ) => continue,
            Some(ArgData::ExtraHashFile(path)) => {
                inputs.insert(cwd.join(path));
            }
            _ => {}
        }
        if matches!(
            arg.flag_str(),
            Some(
                "-save-temps"
                    | "-save-temps=cwd"
                    | "-save-temps=obj"
                    | "--save-temps"
                    | "--save-temps=cwd"
                    | "--save-temps=obj"
            )
        ) {
            continue;
        }
        if let Argument::Raw(path) = &arg {
            let path = cwd.join(path);
            if path.is_file() {
                inputs.insert(path);
            }
        }
        result.extend(arg.iter_os_strings());
    }
    Ok((result, inputs))
}

impl CompileGraph {
    pub(super) fn discover(
        driver: &Path,
        stages: &[(PathBuf, Vec<OsString>)],
        arguments: &[OsString],
        cwd: &Path,
        environment: &BTreeMap<OsString, OsString>,
        private: &Path,
    ) -> Result<Self> {
        if stages.is_empty() {
            return Ok(Self::default());
        }
        let mut graph = Self::default();
        for (program, args) in stages {
            graph.tools.insert(program.clone());
            for path in output_paths(args)? {
                let path = cwd.join(path);
                if !path.starts_with(private) {
                    graph.outputs.insert(path.clone());
                }
                graph.generated.insert(path);
            }
        }
        // GCC and Clang resolve header search and conditional preprocessing
        // themselves, including system headers and forced includes.
        let (query, inputs) = dependency_arguments(arguments, cwd)?;
        let result = Command::new(driver)
            .current_dir(cwd)
            .env_clear()
            .envs(environment)
            .args(query)
            .output()?;
        ensure!(
            result.status.success(),
            "compound compiler dependency discovery failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        graph.inputs.extend(inputs);
        graph.inputs.extend(
            make_dependencies(&result.stdout)?
                .into_iter()
                .map(|path| cwd.join(path)),
        );
        graph.inputs.retain(|path| !graph.generated.contains(path));
        ensure!(
            !graph.inputs.is_empty(),
            "compound compiler has no declared source inputs"
        );
        Ok(graph)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dependency_rules_preserve_escaped_paths_and_multiple_sources() -> Result<()> {
        let paths = make_dependencies(b"__sccache_compound_input__: a.c a\\ b.h \\\n dollar$$name.h hash\\#name.h\n__sccache_compound_input__: b.c\n")?;
        assert_eq!(
            paths,
            ["a.c", "a b.h", "dollar$name.h", "hash#name.h", "b.c"]
                .into_iter()
                .map(PathBuf::from)
                .collect()
        );
        Ok(())
    }
}
