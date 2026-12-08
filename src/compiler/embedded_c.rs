//! Shared single-input embedded C driver implementation. Dialect-specific
//! option grammars and response-file expansion remain in their own modules.
use crate::compiler::{
    ColorMode, CompilerArguments, Language,
    args::{ArgInfo, ArgToStringResult, ArgsIter, Argument, IntoArg, PathTransformerFn},
    c::{
        ArtifactDescriptor, CCompileContext, CCompilerImpl, CCompilerKind, CPreprocessContext,
        ParsedArguments,
    },
    diab, tasking_vx,
};
use crate::errors::Result;
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::util::run_input_output;
use async_trait::async_trait;
use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process,
};

#[derive(Clone, Debug)]
pub(super) enum EmbeddedC {
    Diab { version: Option<String> },
    TaskingVx,
}

ArgData! { pub
    DoCompilation,
    NotCompilationFlag,
    NotCompilation(OsString),
    Output(PathBuf),
    PassThrough(OsString),
    PreprocessorArgument(OsString),
    PreprocessorArgumentPath(PathBuf),
    DepArgumentFlag,
    DepArgument(OsString),
    DepArgumentPath(PathBuf),
    DepFile(PathBuf),
    TooHardFlag,
    TooHard(OsString),
}

use ArgData::{
    DepArgument, DepArgumentFlag, DepArgumentPath, DepFile, DoCompilation, NotCompilation,
    NotCompilationFlag, Output, PassThrough, PreprocessorArgument, PreprocessorArgumentPath,
    TooHard, TooHardFlag,
};

fn parse(
    arguments: impl Iterator<Item = OsString>,
    grammar: &'static [ArgInfo<ArgData>],
    reject_response_values: bool,
) -> CompilerArguments<ParsedArguments> {
    let mut common_args = Vec::new();
    let mut preprocessor_args = Vec::new();
    let mut dependency_args = Vec::new();
    let mut compilation_flag = None;
    let mut input = None;
    let mut multiple_inputs = false;
    let mut output = None;
    let mut depfile = None;
    for arg in ArgsIter::new(arguments, grammar) {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        if reject_response_values && arg.has_at_prefixed_separable_value() {
            cannot_cache!("@");
        }
        let destination = match arg.get_data() {
            Some(TooHardFlag | TooHard(_)) => {
                cannot_cache!(arg.flag_str().unwrap_or("unsupported compiler option"));
            }
            Some(NotCompilationFlag | NotCompilation(_)) => {
                return CompilerArguments::NotCompilation;
            }
            Some(DoCompilation) => {
                let Some(flag) = arg.flag_str() else {
                    cannot_cache!("compilation flag missing");
                };
                compilation_flag = Some(OsString::from(flag));
                continue;
            }
            Some(Output(path)) => {
                output = Some(path.clone());
                continue;
            }
            Some(DepFile(path)) => {
                depfile = Some(path.clone());
                continue;
            }
            Some(PassThrough(_)) => &mut common_args,
            Some(DepArgument(_) | DepArgumentFlag | DepArgumentPath(_)) => &mut dependency_args,
            Some(PreprocessorArgument(_) | PreprocessorArgumentPath(_)) => &mut preprocessor_args,
            None => match &arg {
                Argument::Raw(value) => {
                    multiple_inputs |= input.replace(value.clone()).is_some();
                    continue;
                }
                Argument::UnknownFlag(_) => &mut common_args,
                _ => cannot_cache!("unexpected embedded compiler argument"),
            },
        };
        destination.extend(arg.normalize_short_option().iter_os_strings());
    }
    let Some(compilation_flag) = compilation_flag else {
        return CompilerArguments::NotCompilation;
    };
    if multiple_inputs {
        cannot_cache!("multiple input files");
    }
    let Some(input) = input.map(PathBuf::from) else {
        cannot_cache!("no input file");
    };
    let Some(language) = Language::from_file_name(&input) else {
        cannot_cache!("unknown source language");
    };
    let output = output.unwrap_or_else(|| input.with_extension("o"));
    // TASKING accepts an empty dependency operand as a request for the
    // input's default .d path; Diab's grammar never produces DepFile.
    let depfile = depfile.map(|path| {
        if path.as_os_str().is_empty() {
            input.with_extension("d")
        } else {
            path
        }
    });
    CompilerArguments::Ok(ParsedArguments {
        input,
        double_dash_input: false,
        language,
        compilation_flag,
        depfile,
        outputs: HashMap::from([(
            "obj",
            ArtifactDescriptor {
                path: output,
                optional: false,
            },
        )]),
        dependency_args,
        preprocessor_args,
        common_args,
        arch_args: Vec::new(),
        unhashed_args: Vec::new(),
        extra_dist_files: Vec::new(),
        extra_hash_files: Vec::new(),
        uses_external_assembler: false,
        msvc_show_includes: false,
        msvc_explicit_language: false,
        profile_generate: false,
        color_mode: ColorMode::Auto,
    })
}

fn preprocess_command<T: CommandCreatorSync>(
    context: &CPreprocessContext<'_, T>,
    prefix: &[&OsStr],
) -> T::Cmd {
    let mut command = context.creator.clone().new_command_sync(context.executable);
    command
        .args(prefix)
        .arg(&context.parsed_args.input)
        .args(&context.parsed_args.dependency_args)
        .args(&context.parsed_args.preprocessor_args)
        .args(&context.parsed_args.common_args)
        .env_clear()
        .envs(context.env_vars.iter().map(|(key, value)| (key, value)))
        .current_dir(context.cwd);
    trace!("embedded preprocessor: {command:?}");
    command
}

#[async_trait]
impl CCompilerImpl for EmbeddedC {
    fn kind(&self) -> CCompilerKind {
        match self {
            Self::Diab { .. } => CCompilerKind::Diab,
            Self::TaskingVx => CCompilerKind::TaskingVX,
        }
    }

    fn plusplus(&self) -> bool {
        false
    }

    fn version(&self) -> Option<String> {
        match self {
            Self::Diab { version } => version.clone(),
            Self::TaskingVx => None,
        }
    }

    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        _env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<ParsedArguments> {
        match self {
            Self::Diab { .. } => parse(diab::ExpandAtArgs::new(cwd, arguments), diab::ARGS, true),
            Self::TaskingVx => parse(arguments.iter().cloned(), tasking_vx::ARGS, false),
        }
    }

    async fn preprocess<T>(&self, context: CPreprocessContext<'_, T>) -> Result<process::Output>
    where
        T: CommandCreatorSync,
    {
        if let Some(depfile) = &context.parsed_args.depfile {
            // TASKING's makefile mode discards preprocessor output.
            // Generate dependencies first, then obtain the source bytes.
            let dependencies = preprocess_command(
                &context,
                &[OsStr::new("-Em"), OsStr::new("-o"), depfile.as_os_str()],
            );
            run_input_output(dependencies, None).await?;
        }
        run_input_output(preprocess_command(&context, &[OsStr::new("-E")]), None).await
    }

    fn generate_native_command(
        &self,
        _context: CCompileContext<'_>,
    ) -> Result<crate::compiler::NativeCommand> {
        Err(crate::errors::anyhow!(
            "compiler has no native worker planner"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::c::PreprocessMode;
    use crate::mock_command::{MockChild, exit_status};
    use crate::test::utils::{new_creator, next_command_calls};

    #[tokio::test]
    async fn tasking_generates_dependencies_before_expansion_and_propagates_failure() -> Result<()>
    {
        let compiler = EmbeddedC::TaskingVx;
        let args = ovec![
            "-c",
            "source.c",
            "--dep-file=source.d",
            "-I",
            "headers",
            "-fabc"
        ];
        let CompilerArguments::Ok(parsed) = compiler.parse_arguments(&args, Path::new("."), &[])
        else {
            anyhow::bail!("TASKING input not accepted");
        };
        for success in [true, false] {
            let creator = new_creator();
            next_command_calls(&creator, move |arguments| {
                assert_eq!(
                    arguments,
                    ovec!["-Em", "-o", "source.d", "source.c", "-Iheaders", "-fabc"]
                );
                Ok(MockChild::new(
                    exit_status(if success { 0 } else { 1 }),
                    "",
                    "",
                ))
            });
            if success {
                next_command_calls(&creator, |arguments| {
                    assert_eq!(arguments, ovec!["-E", "source.c", "-Iheaders", "-fabc"]);
                    Ok(MockChild::new(exit_status(0), "expanded", ""))
                });
            }
            let result = compiler
                .preprocess(CPreprocessContext {
                    stdin: None,
                    creator: &creator,
                    executable: Path::new("cctc"),
                    parsed_args: &parsed,
                    cwd: Path::new("."),
                    env_vars: &[],
                    mode: PreprocessMode::NormalizeForKey,
                })
                .await;
            if success {
                assert_eq!(result?.stdout, b"expanded");
            } else {
                assert!(result.is_err());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn diab_preserves_dependency_arguments_in_its_single_preprocessor_invocation()
    -> Result<()> {
        let compiler = EmbeddedC::Diab { version: None };
        let args = ovec![
            "-c",
            "source.c",
            "-Xmake-dependency",
            "-Xmake-dependency-savefile=source.d",
            "-I",
            "headers"
        ];
        let CompilerArguments::Ok(parsed) = compiler.parse_arguments(&args, Path::new("."), &[])
        else {
            anyhow::bail!("Diab input not accepted");
        };
        let creator = new_creator();
        next_command_calls(&creator, |arguments| {
            assert_eq!(
                arguments,
                ovec![
                    "-E",
                    "source.c",
                    "-Xmake-dependency",
                    "-Xmake-dependency-savefile=source.d",
                    "-Iheaders"
                ]
            );
            Ok(MockChild::new(exit_status(0), "expanded", ""))
        });
        let result = compiler
            .preprocess(CPreprocessContext {
                stdin: None,
                creator: &creator,
                executable: Path::new("dcc"),
                parsed_args: &parsed,
                cwd: Path::new("."),
                env_vars: &[],
                mode: PreprocessMode::NormalizeForKey,
            })
            .await?;
        assert_eq!(result.stdout, b"expanded");
        Ok(())
    }

    #[test]
    fn embedded_drivers_do_not_invent_native_worker_plans() {
        let parsed = ParsedArguments::test_compile("source.c", "source.o", Language::C);
        for compiler in [EmbeddedC::Diab { version: None }, EmbeddedC::TaskingVx] {
            let command = compiler.generate_native_command(CCompileContext {
                path_transformer: &mut crate::dist::PathTransformer::new(),
                executable: Path::new("compiler"),
                parsed_args: &parsed,
                cwd: Path::new("."),
                env_vars: &[],
                native_resolution: None,
                native_source: false,
            });
            assert!(command.is_err());
        }
    }
}
