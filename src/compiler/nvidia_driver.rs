//! Shared NVIDIA driver preprocessing and dependency-only invocation.
use std::{borrow::Cow, ffi::OsString, path::Path, process::Output};

use super::{
    CompilerArguments, Language,
    args::ArgInfo,
    c::{CCompilerKind, CPreprocessContext, ParsedArguments},
    gcc,
    nvcc::NvccHostCompiler,
};
use crate::{
    errors::{Result, anyhow},
    mock_command::{CommandCreatorSync, RunCommand},
    util::{resolve_compiler_avoiding_wrapper, run_input_output},
};

pub(super) fn parse_arguments(
    arguments: &[OsString],
    cwd: &Path,
    vendor_args: &'static [ArgInfo<gcc::ArgData>],
    plusplus: bool,
    kind: CCompilerKind,
) -> CompilerArguments<ParsedArguments> {
    let arguments = try_or_cannot_cache!(
        super::response_files::expand_driver_arguments(
            arguments,
            cwd,
            super::response_files::Dialect::Vendor
        ),
        "@"
    );
    gcc::parse_arguments(&arguments, cwd, (gcc::ARGS, vendor_args), plusplus, kind)
}

#[derive(Clone, Copy)]
pub(super) enum Driver<'a> {
    Nvcc(&'a NvccHostCompiler),
    Nvhpc,
}

impl Driver<'_> {
    fn language(self, language: Language) -> Result<&'static str> {
        match (self, language) {
            (_, Language::C | Language::Cxx | Language::ObjectiveC | Language::ObjectiveCxx)
            | (Self::Nvcc(_), Language::Cuda) => language
                .to_gcc_arg()
                .ok_or_else(|| anyhow!("invalid NVIDIA source language")),
            (Self::Nvhpc, Language::Cuda) => {
                Err(anyhow!("CUDA compilation not supported by nvhpc"))
            }
            (Self::Nvcc(_), _) => Err(anyhow!("PCH not supported by nvcc")),
            (Self::Nvhpc, _) => Err(anyhow!("PCH not supported by nvhpc")),
        }
    }

    const fn line_suppression(self) -> Option<&'static str> {
        match self {
            Self::Nvcc(NvccHostCompiler::Gcc) => Some("-Xcompiler=-P"),
            Self::Nvcc(NvccHostCompiler::Msvc) => Some("-Xcompiler=-EP"),
            Self::Nvcc(NvccHostCompiler::Nvhpc) | Self::Nvhpc => None,
        }
    }

    fn dependency_arguments(self, arguments: &[OsString]) -> Vec<OsString> {
        let nvcc = matches!(self, Self::Nvcc(_));
        let mut result = Vec::with_capacity(arguments.len());
        let mut seen = [false; 2];
        let mut arguments = arguments.iter();
        while let Some(argument) = arguments.next() {
            // Operands are not options, even if a filename or make target
            // happens to spell another option. Keep native OS strings.
            if matches!(
                argument.to_str(),
                Some("-MF" | "-MT" | "-MQ" | "--dependency-output")
            ) {
                result.push(argument.clone());
                result.extend(arguments.next().cloned());
                continue;
            }
            let flag = match argument.to_str() {
                Some("-MD") => Some((0, "-M")),
                Some("-MMD") => Some((1, "-MM")),
                Some("--generate-dependencies-with-compile" | "-M") if nvcc => Some((0, "-M")),
                Some("--generate-nonsystem-dependencies-with-compile" | "-MM") if nvcc => {
                    Some((1, "-MM"))
                }
                _ => None,
            };
            if let Some((index, flag)) = flag {
                if !nvcc || !seen[index] {
                    result.push(flag.into());
                    seen[index] = true;
                }
            } else {
                result.push(argument.clone());
            }
        }
        result
    }

    pub(super) async fn preprocess<T: CommandCreatorSync>(
        self,
        context: CPreprocessContext<'_, T>,
    ) -> Result<Output> {
        let CPreprocessContext {
            creator,
            executable,
            parsed_args,
            cwd,
            env_vars,
            ..
        } = context;
        let language = self.language(parsed_args.language)?;
        // NVCC environment options were already incorporated during argument
        // parsing. Do not apply them again in the subprocess.
        let (environment, executable) = if matches!(self, Self::Nvcc(_)) {
            let environment = env_vars
                .iter()
                .filter(|(key, _)| key != "NVCC_PREPEND_FLAGS" && key != "NVCC_APPEND_FLAGS")
                .cloned()
                .collect::<Vec<_>>();
            let executable = resolve_compiler_avoiding_wrapper(executable, &environment);
            (Cow::Owned(environment), Cow::Owned(executable))
        } else {
            (Cow::Borrowed(env_vars), Cow::Borrowed(executable))
        };
        let initialize = || {
            let mut command = creator.clone().new_command_sync(executable.as_ref());
            command
                .current_dir(cwd)
                .env_clear()
                .envs(environment.iter().cloned())
                .args(&parsed_args.preprocessor_args)
                .args(&parsed_args.common_args)
                .arg("-x")
                .arg(language)
                .arg(&parsed_args.input);
            command
        };
        let preprocessor = || {
            let mut command = initialize();
            // The NVIDIA drivers require -E after common/preprocessor flags.
            command.arg("-E");
            if let Some(flag) = self.line_suppression() {
                command.arg(flag);
            }
            trace!("NVIDIA preprocess: {command:?}");
            command
        };
        if parsed_args.dependency_args.is_empty() {
            return run_input_output(preprocessor(), None).await;
        }
        let mut dependency = initialize();
        dependency.args(&self.dependency_arguments(&parsed_args.dependency_args));
        trace!("NVIDIA dependencies: {dependency:?}");
        // Preserve the established driver-specific ordering: NVCC runs its
        // dependency pass first; NVHPC permits independent concurrent passes.
        let dependencies = run_input_output(dependency, None);
        match self {
            Self::Nvcc(_) => {
                dependencies.await?;
                run_input_output(preprocessor(), None).await
            }
            Self::Nvhpc => {
                let (_, output) =
                    futures::future::try_join(dependencies, run_input_output(preprocessor(), None))
                        .await?;
                Ok(output)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvcc_dependency_pass_preserves_operands_and_deduplicates_only_mode_flags() {
        let arguments = [
            "-MD",
            "--generate-dependencies-with-compile",
            "-MT",
            "-MD",
            "-MF",
            "same",
            "-MQ",
            "same",
            "-MMD",
            "-MM",
        ]
        .map(OsString::from);
        assert_eq!(
            Driver::Nvcc(&NvccHostCompiler::Gcc).dependency_arguments(&arguments),
            ["-M", "-MT", "-MD", "-MF", "same", "-MQ", "same", "-MM"].map(OsString::from),
        );
        assert_eq!(
            Driver::Nvhpc.dependency_arguments(&["-MD", "-MMD", "-MF", "-MD"].map(OsString::from)),
            ["-M", "-MM", "-MF", "-MD"].map(OsString::from),
        );
    }

    #[test]
    fn both_nvidia_drivers_produce_independent_dependency_and_preprocess_passes() -> Result<()> {
        use crate::compiler::{c::PreprocessMode, nvcc, nvhpc};
        use crate::mock_command::MockChild;
        use crate::test::utils::{
            exit_status, new_creator, next_command_calls, single_threaded_runtime,
        };
        for (driver, vendor, kind, suppression) in [
            (
                Driver::Nvcc(&NvccHostCompiler::Gcc),
                nvcc::ARGS,
                CCompilerKind::Nvcc,
                Some("-Xcompiler=-P"),
            ),
            (
                Driver::Nvcc(&NvccHostCompiler::Msvc),
                nvcc::ARGS,
                CCompilerKind::Nvcc,
                Some("-Xcompiler=-EP"),
            ),
            (
                Driver::Nvcc(&NvccHostCompiler::Nvhpc),
                nvcc::ARGS,
                CCompilerKind::Nvcc,
                None,
            ),
            (Driver::Nvhpc, nvhpc::ARGS, CCompilerKind::Nvhpc, None),
        ] {
            let arguments = [
                "-c",
                "-MD",
                "-MF",
                "same",
                "-MT",
                "same",
                "-DVALUE=3",
                "source.c",
            ]
            .map(OsString::from);
            let CompilerArguments::Ok(parsed) =
                parse_arguments(&arguments, Path::new("."), vendor, false, kind)
            else {
                anyhow::bail!("NVIDIA dependency fixture was not cacheable");
            };
            let creator = new_creator();
            next_command_calls(&creator, |args| {
                assert!(args.contains(&OsString::from("-M")));
                assert!(args.windows(2).any(|pair| pair == ["-MF", "same"]));
                assert!(args.windows(2).any(|pair| pair == ["-MT", "same"]));
                assert!(!args.iter().any(|arg| arg == "-MD" || arg == "-E"));
                Ok(MockChild::new(exit_status(0), "dependencies", ""))
            });
            next_command_calls(&creator, move |args| {
                assert!(args.windows(2).any(|pair| pair == ["-x", "c"]));
                assert!(
                    args.iter().any(|arg| arg == "-DVALUE=3")
                        || args.windows(2).any(|pair| pair == ["-D", "VALUE=3"])
                );
                assert!(args.iter().any(|arg| arg == "-E"));
                assert!(
                    !args
                        .iter()
                        .any(|arg| arg == "-M" || arg == "-MF" || arg.is_empty())
                );
                for flag in ["-Xcompiler=-P", "-Xcompiler=-EP"] {
                    assert_eq!(
                        args.iter().any(|arg| arg == flag),
                        suppression == Some(flag)
                    );
                }
                Ok(MockChild::new(exit_status(0), "preprocessed", ""))
            });
            let output =
                single_threaded_runtime().block_on(driver.preprocess(CPreprocessContext {
                    stdin: None,
                    creator: &creator,
                    executable: Path::new("compiler"),
                    parsed_args: &parsed,
                    cwd: Path::new("."),
                    env_vars: &[],
                    mode: PreprocessMode::NormalizeForKey,
                }))?;
            assert_eq!(output.stdout, b"preprocessed");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dependency_pass_preserves_non_utf8_paths() {
        use std::os::unix::ffi::OsStringExt as _;
        let path = OsString::from_vec(vec![b'd', 0xff]);
        assert_eq!(
            Driver::Nvcc(&NvccHostCompiler::Msvc).dependency_arguments(&[
                "-MD".into(),
                "-MF".into(),
                path.clone()
            ]),
            vec![OsString::from("-M"), OsString::from("-MF"), path],
        );
    }
}
