// Copyright 2016 Mozilla Foundation
// SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::compiler::args::{
    ArgDisposition, ArgInfo, ArgToStringResult, ArgsIter, Argument, FromArg, IntoArg,
    PathTransformerFn, SearchableArgInfo,
};
use crate::compiler::c::{ArtifactDescriptor, CCompileContext, CCompilerKind, ParsedArguments};
use crate::compiler::{ColorMode, CompilerArguments, Language};
use crate::dist;

use std::collections::HashMap;
#[cfg(test)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process;

use crate::errors::{Result, anyhow};

/// A unit struct on which to implement `CCompilerImpl`.
#[derive(Clone, Debug)]
pub struct Cicc {
    pub version: Option<String>,
}

#[cfg(test)]
pub const CICC_INPUT_SUFFIX: &str = ".cpp1.ii";
#[cfg(test)]
pub const PTXAS_INPUT_SUFFIX: &str = ".ptx";

#[cfg(test)]
pub fn is_cicc_input(arg: impl AsRef<OsStr>) -> bool {
    arg.as_ref().to_string_lossy().ends_with(CICC_INPUT_SUFFIX)
}

#[cfg(test)]
pub fn is_ptxas_input(arg: impl AsRef<OsStr>) -> bool {
    arg.as_ref().to_string_lossy().ends_with(PTXAS_INPUT_SUFFIX)
}

// Three CUDA compiler frontends share the same CCompilerImpl lifecycle.
// Only their compiler kind, input syntax and output style differ. Keep the
// complete lifecycle in one place rather than duplicating trait impls.
macro_rules! impl_cuda_stage_compiler {
    ($stage:ident, $kind:expr, $language:expr, $args:expr, $style:expr $(,)?) => {
        #[async_trait::async_trait]
        impl crate::compiler::c::CCompilerImpl for $stage {
            fn kind(&self) -> crate::compiler::c::CCompilerKind {
                $kind
            }
            fn plusplus(&self) -> bool {
                true
            }
            fn version(&self) -> Option<String> {
                self.version.clone()
            }
            fn parse_prepared_arguments(
                &self,
                arguments: &[std::ffi::OsString],
                cwd: &std::path::Path,
                _env_vars: &[(std::ffi::OsString, std::ffi::OsString)],
            ) -> crate::compiler::CompilerArguments<crate::compiler::c::ParsedArguments> {
                crate::compiler::cicc::parse_arguments(arguments, cwd, $language, $args)
            }
            async fn preprocess<T>(
                &self,
                context: crate::compiler::c::CPreprocessContext<'_, T>,
            ) -> crate::errors::Result<std::process::Output>
            where
                T: crate::mock_command::CommandCreatorSync,
            {
                crate::compiler::cicc::preprocess(context.cwd, context.parsed_args)
            }
            fn generate_native_command(
                &self,
                context: crate::compiler::c::CCompileContext<'_>,
            ) -> crate::errors::Result<crate::compiler::NativeCommand> {
                crate::compiler::cicc::generate_native_command(context, $style)
            }
        }
    };
}
impl_cuda_stage_compiler!(
    Cicc,
    CCompilerKind::Cicc,
    Language::Ptx,
    ARGS,
    OutputStyle::ObjectFile,
);

#[expect(
    clippy::too_many_lines,
    reason = "single-pass argument parser keeps interdependent flag state and ordering visible; splitting would require a state bag threaded through helpers"
)]
pub fn parse_arguments<S>(
    arguments: &[OsString],
    cwd: &Path,
    language: Language,
    arg_info: S,
) -> CompilerArguments<ParsedArguments>
where
    S: SearchableArgInfo<ArgData>,
{
    let mut input = None;
    // Unknown options can have a separate value or be valueless. Infer an
    // input only when the one-positional-input contract makes it unique.
    let mut ambiguous_operands = Vec::new();
    let mut take_next = false;
    let mut outputs = HashMap::new();
    let mut extra_dist_files = vec![];
    let mut gen_module_id_file = false;
    let mut module_id_file_name = Option::<PathBuf>::None;

    let mut common_args = vec![];
    let mut unhashed_args = vec![];

    for arg in ArgsIter::new(arguments.iter().cloned(), arg_info) {
        let arg = match arg {
            Ok(arg) => arg,
            Err(error) => {
                return CompilerArguments::CannotCache("argument parse", Some(error.to_string()));
            }
        };
        let args = match arg.get_data() {
            Some(PassThrough(_) | PassThroughFlag) => {
                take_next = false;
                &mut common_args
            }
            Some(Output(o)) => {
                take_next = false;
                let path = cwd.join(o);
                outputs.insert(
                    "obj",
                    ArtifactDescriptor {
                        path,
                        optional: false,
                    },
                );
                continue;
            }
            Some(GenModuleIdFileFlag) => {
                take_next = false;
                gen_module_id_file = true;
                &mut common_args
            }
            Some(ModuleIdFileName(o)) => {
                take_next = false;
                module_id_file_name = Some(cwd.join(o));
                &mut common_args
            }
            Some(UnhashedPassThrough(_)) => {
                take_next = false;
                &mut unhashed_args
            }
            Some(UnhashedOutput(o)) => {
                take_next = false;
                let path = cwd.join(o);
                if let Some(flag) = arg.flag_str() {
                    outputs.insert(
                        flag,
                        ArtifactDescriptor {
                            path,
                            optional: false,
                        },
                    );
                }
                &mut unhashed_args
            }
            None => match arg {
                Argument::Raw(ref operand) => {
                    if take_next {
                        take_next = false;
                        ambiguous_operands.push(common_args.len());
                        &mut common_args
                    } else {
                        take_next = false;
                        if input.replace(PathBuf::from(operand)).is_some() {
                            return CompilerArguments::CannotCache(
                                "unexpected positional compiler argument",
                                Some(operand.to_string_lossy().into_owned()),
                            );
                        }
                        continue;
                    }
                }
                Argument::UnknownFlag(ref p) => {
                    let s = p.to_string_lossy();
                    take_next = !s.contains('=');
                    &mut common_args
                }
                _ => unreachable!(),
            },
        };
        args.extend(arg.iter_os_strings());
    }

    if let Some(module_id_path) = module_id_file_name {
        if gen_module_id_file {
            outputs.insert(
                "--module_id_file_name",
                ArtifactDescriptor {
                    path: module_id_path,
                    optional: true,
                },
            );
        } else {
            extra_dist_files.push(module_id_path);
        }
    }

    let input = match (input, ambiguous_operands.as_slice()) {
        (Some(input), _) => input,
        (None, &[index]) => PathBuf::from(common_args.remove(index)),
        (None, []) => return CompilerArguments::CannotCache("missing compiler input", None),
        (None, _) => {
            return CompilerArguments::CannotCache(
                "ambiguous compiler input after unknown CUDA options",
                None,
            );
        }
    };

    if !outputs.contains_key("obj") {
        return CompilerArguments::CannotCache("missing compiler output", None);
    }

    CompilerArguments::Ok(ParsedArguments {
        input,
        outputs,
        double_dash_input: false,
        language,
        compilation_flag: OsString::new(),
        depfile: None,
        dependency_args: vec![],
        preprocessor_args: vec![],
        common_args,
        arch_args: vec![],
        unhashed_args,
        extra_dist_files: extra_dist_files.clone(),
        extra_hash_files: extra_dist_files,
        named_module_files: Vec::new(),
        uses_external_assembler: false,
        msvc_show_includes: false,
        msvc_explicit_language: false,
        profile_generate: false,
        color_mode: ColorMode::Off,
    })
}

pub fn preprocess(cwd: &Path, parsed_args: &ParsedArguments) -> Result<process::Output> {
    // cicc and ptxas expect input to be an absolute path
    let input = if parsed_args.input.is_absolute() {
        parsed_args.input.clone()
    } else {
        cwd.join(&parsed_args.input)
    };
    std::fs::read(input)
        .map_err(anyhow::Error::new)
        .map(|s| process::Output {
            status: process::ExitStatus::default(),
            stdout: s,
            stderr: vec![],
        })
}

/// Output operands used by the CUDA device compilation stages.
/// The two forms differ only in the order and spelling of the last three arguments.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputStyle {
    ObjectFile,
    ModuleIdFile,
}

impl OutputStyle {
    fn dist_args(
        self,
        transformer: &mut dist::PathTransformer,
        input: &Path,
        output: &Path,
    ) -> Option<[String; 3]> {
        match self {
            Self::ObjectFile => Some([
                transformer.as_dist(input)?,
                "-o".into(),
                transformer.as_dist(output)?,
            ]),
            Self::ModuleIdFile => Some([
                "--module_id_file_name".into(),
                transformer.as_dist(output)?,
                transformer.as_dist(input)?,
            ]),
        }
    }
}

/// Construct a native worker command for a CUDA device compiler stage.
pub fn generate_native_command(
    context: CCompileContext<'_>,
    output_style: OutputStyle,
) -> Result<crate::compiler::NativeCommand> {
    let parsed_args = context.parsed_args;
    let executable = context.executable;
    let cwd = context.cwd;
    let lang_str = &parsed_args.language.as_str();
    let out_file = match parsed_args.outputs.get("obj") {
        Some(obj) => &obj.path,
        None => return Err(anyhow!("Missing {lang_str:?} file output")),
    };

    let CCompileContext {
        path_transformer,
        env_vars,
        ..
    } = context;
    let command = (|| {
        let mut arguments: Vec<String> = vec![];
        arguments.extend(dist::osstrings_to_strings(&parsed_args.common_args)?);
        arguments.extend(dist::osstrings_to_strings(&parsed_args.unhashed_args)?);
        arguments.extend(output_style.dist_args(path_transformer, &parsed_args.input, out_file)?);
        Some(crate::compiler::NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: path_transformer.as_dist(&executable.canonicalize().ok()?)?,
            arguments,
            env_vars: dist::osstring_tuples_to_strings(env_vars)?,
            cwd: path_transformer.as_dist_abs(cwd)?,
        })
    })();

    command.ok_or_else(|| {
        anyhow!("CUDA stage arguments cannot be represented in native worker paths or environment")
    })
}

ArgData! { pub
    Output(PathBuf),
    PassThrough(OsString),
    PassThroughFlag,
    GenModuleIdFileFlag,
    ModuleIdFileName(PathBuf),
    UnhashedPassThrough(OsString),
    UnhashedOutput(PathBuf),
}

use self::ArgData::{
    GenModuleIdFileFlag, ModuleIdFileName, Output, PassThrough, PassThroughFlag, UnhashedOutput,
    UnhashedPassThrough,
};

pub static ARGS: &[ArgInfo<ArgData>] = &[
    flag!("--device-c", PassThroughFlag),
    take_arg!("--gen_c_file_name", PathBuf, Separated, UnhashedOutput),
    take_arg!("--gen_device_file_name", PathBuf, Separated, UnhashedOutput),
    flag!("--gen_module_id_file", GenModuleIdFileFlag),
    take_arg!("--include_file_name", OsString, Separated, PassThrough),
    take_arg!(
        "--module_id_file_name",
        PathBuf,
        Separated,
        ModuleIdFileName
    ),
    flag!("--simt-only", PassThroughFlag),
    take_arg!("--stub_file_name", PathBuf, Separated, UnhashedOutput),
    take_arg!("-arch", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("-o", PathBuf, Separated, Output),
];

#[cfg(test)]
mod test {
    use super::*;
    use crate::compiler::ptxas;

    fn os_strings(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn cuda_stage_trait_dispatch_keeps_compiler_specific_semantics() {
        use crate::compiler::c::CCompilerImpl;
        use crate::compiler::cudafe::CudaFE;
        use crate::compiler::ptxas::Ptxas;

        fn verify<C: CCompilerImpl>(
            compiler: &C,
            kind: CCompilerKind,
            language: Language,
            arguments: &[&str],
            input: &str,
            output: &str,
        ) {
            assert_eq!(compiler.kind(), kind);
            assert!(compiler.plusplus());
            assert_eq!(compiler.version().as_deref(), Some("device stage"));
            let parsed = compiler.parse_arguments(&os_strings(arguments), Path::new("."), &[]);
            let CompilerArguments::Ok(parsed) = parsed else {
                panic!("stage {kind:?} rejected valid arguments: {parsed:?}");
            };
            assert_eq!(parsed.language, language);
            assert_eq!(parsed.input, PathBuf::from(input));
            let expected_output = Path::new(".").join(output);
            assert_eq!(
                parsed
                    .outputs
                    .get("obj")
                    .map(|descriptor| descriptor.path.as_path()),
                Some(expected_output.as_path()),
            );
        }

        verify(
            &Cicc {
                version: Some("device stage".into()),
            },
            CCompilerKind::Cicc,
            Language::Ptx,
            &["kernel.cpp1.ii", "-o", "kernel.ptx"],
            "kernel.cpp1.ii",
            "kernel.ptx",
        );
        verify(
            &CudaFE {
                version: Some("device stage".into()),
            },
            CCompilerKind::CudaFE,
            Language::CudaFE,
            &[
                "--module_id_file_name",
                "kernel.module_id",
                "--simt-only",
                "kernel.cpp4.ii",
            ],
            "kernel.cpp4.ii",
            "kernel.module_id",
        );
        verify(
            &Ptxas {
                version: Some("device stage".into()),
            },
            CCompilerKind::Ptxas,
            Language::Cubin,
            &["kernel.ptx", "-o=kernel.cubin"],
            "kernel.ptx",
            "kernel.cubin",
        );
    }

    #[test]
    fn cuda_output_styles_preserve_distributed_argument_order() {
        let root = std::env::current_dir().expect("current directory");
        let input = root.join("kernel.cpp1.ii");
        let output = root.join("kernel.ptx");
        let mut transformer = dist::PathTransformer::new();
        transformer.add_root_mapping(root, "/build");
        assert_eq!(
            OutputStyle::ObjectFile.dist_args(&mut transformer, &input, &output),
            Some([
                "/build/kernel.cpp1.ii".to_owned(),
                "-o".to_owned(),
                "/build/kernel.ptx".to_owned(),
            ])
        );
        assert_eq!(
            OutputStyle::ModuleIdFile.dist_args(&mut transformer, &input, &output),
            Some([
                "--module_id_file_name".to_owned(),
                "/build/kernel.ptx".to_owned(),
                "/build/kernel.cpp1.ii".to_owned(),
            ])
        );
    }

    #[test]
    fn test_parse_cicc_input_before_simt_only() {
        let args = os_strings(&[
            "--device-c",
            "-arch",
            "compute_80",
            "--module_id_file_name",
            "kernel.module_id",
            "kernel.cpp1.ii",
            "--simt-only",
            "-o",
            "kernel.ptx",
        ]);

        let parsed = match parse_arguments(&args, ".".as_ref(), Language::Ptx, ARGS) {
            CompilerArguments::Ok(parsed) => parsed,
            other => panic!("Got unexpected parse result: {other:?}"),
        };

        assert_eq!(PathBuf::from("kernel.cpp1.ii"), parsed.input);
        assert_eq!(
            Some(&ArtifactDescriptor {
                path: PathBuf::from(".").join("kernel.ptx"),
                optional: false
            }),
            parsed.outputs.get("obj")
        );
    }

    #[test]
    fn test_parse_ptxas_input_by_ptx_extension() {
        for output_args in [
            vec!["-o", "kernel.cubin"],
            vec!["-o=kernel.cubin"],
            vec!["--output-file", "kernel.cubin"],
            vec!["--output-file=kernel.cubin"],
        ] {
            let mut args = os_strings(&["-arch=sm_80", "kernel.ptx", "--some-new-flag"]);
            args.extend(os_strings(&output_args));

            let parsed = match parse_arguments(&args, ".".as_ref(), Language::Cubin, ptxas::ARGS) {
                CompilerArguments::Ok(parsed) => parsed,
                other => panic!("Got unexpected parse result: {other:?}"),
            };

            assert_eq!(PathBuf::from("kernel.ptx"), parsed.input);
            assert_eq!(
                Some(&ArtifactDescriptor {
                    path: PathBuf::from(".").join("kernel.cubin"),
                    optional: false
                }),
                parsed.outputs.get("obj")
            );
        }
    }

    #[test]
    fn truncated_cuda_arguments_never_select_invalid_input() {
        for (arguments, language, arg_info) in [
            (os_strings(&[]), Language::Ptx, ARGS),
            (os_strings(&["-arch"]), Language::Cubin, ptxas::ARGS),
            (
                os_strings(&["--output-file=kernel.cubin"]),
                Language::Cubin,
                ptxas::ARGS,
            ),
            (os_strings(&[]), Language::CudaFE, ARGS),
        ] {
            let parsed = parse_arguments(&arguments, Path::new("."), language, arg_info);
            assert!(
                matches!(parsed, CompilerArguments::CannotCache(_, _)),
                "truncated argument list unexpectedly cacheable: {arguments:?} -> {parsed:?}"
            );
        }
    }

    #[test]
    fn short_cuda_invocation_selects_the_positional_input() {
        let arguments = os_strings(&["kernel.ptx", "-o=kernel.cubin"]);
        let parsed = parse_arguments(&arguments, Path::new("."), Language::Cubin, ptxas::ARGS);
        let CompilerArguments::Ok(parsed) = parsed else {
            panic!("short valid PTX invocation was rejected: {parsed:?}");
        };
        assert_eq!(parsed.input, PathBuf::from("kernel.ptx"));
        assert_eq!(
            parsed
                .outputs
                .get("obj")
                .map(|output| output.path.as_path()),
            Some(Path::new("./kernel.cubin"))
        );
    }

    #[test]
    fn cuda_input_is_a_positional_operand_not_an_output_or_flag_value() {
        for (arguments, language, arg_info, source, output) in [
            (
                os_strings(&["-o", "output.ptx", "-arch=sm_80", "input"]),
                Language::Cubin,
                ptxas::ARGS,
                "input",
                "output.ptx",
            ),
            (
                os_strings(&[
                    "--include_file_name",
                    "header.cpp1.ii",
                    "-o",
                    "out.ptx",
                    "actual.cpp1.ii",
                ]),
                Language::Ptx,
                ARGS,
                "actual.cpp1.ii",
                "out.ptx",
            ),
            (
                os_strings(&[
                    "--output-file=output.cubin",
                    "--vendor-option=value",
                    "input",
                ]),
                Language::Cubin,
                ptxas::ARGS,
                "input",
                "output.cubin",
            ),
        ] {
            let parsed = parse_arguments(&arguments, Path::new("."), language, arg_info);
            let CompilerArguments::Ok(parsed) = parsed else {
                panic!("valid CUDA input was rejected: {parsed:?}");
            };
            assert_eq!(parsed.input, Path::new(source));
            assert_eq!(parsed.outputs["obj"].path, Path::new(".").join(output));
        }
        // Filename suffixes are not authoritative for an unknown option's
        // value, and a unique positional operand need not have an extension.
        for arguments in [
            os_strings(&["--vendor-flag", "input", "-o=output.cubin"]),
            os_strings(&[
                "--vendor-option",
                "not-the-source.ptx",
                "input",
                "-o=output.cubin",
            ]),
        ] {
            let CompilerArguments::Ok(parsed) =
                parse_arguments(&arguments, Path::new("."), Language::Cubin, ptxas::ARGS)
            else {
                panic!("uniquely determined input rejected: {arguments:?}");
            };
            assert_eq!(parsed.input, Path::new("input"));
        }
        let ambiguous = os_strings(&[
            "--unknown-a",
            "value",
            "--unknown-b",
            "kernel.ptx",
            "-o=output.cubin",
        ]);
        assert!(matches!(
            parse_arguments(&ambiguous, Path::new("."), Language::Cubin, ptxas::ARGS),
            CompilerArguments::CannotCache(
                "ambiguous compiler input after unknown CUDA options",
                None
            )
        ));
        let arguments = os_strings(&["--vendor-option", "-o", "out.cubin"]);
        assert!(matches!(
            parse_arguments(&arguments, Path::new("."), Language::Cubin, ptxas::ARGS),
            CompilerArguments::CannotCache("missing compiler input", None)
        ));
    }

    #[test]
    fn malformed_cuda_flags_and_missing_outputs_are_not_cacheable() {
        let trailing_missing_value =
            os_strings(&["kernel.ptx", "--output-file=kernel.cubin", "-arch"]);
        assert!(matches!(
            parse_arguments(
                &trailing_missing_value,
                Path::new("."),
                Language::Cubin,
                ptxas::ARGS
            ),
            CompilerArguments::CannotCache("argument parse", Some(_))
        ));

        for (arguments, language, arg_info) in [
            (os_strings(&["kernel.ptx"]), Language::Cubin, ptxas::ARGS),
            (
                os_strings(&["kernel.cpp1.ii", "--gen_module_id_file"]),
                Language::Ptx,
                ARGS,
            ),
        ] {
            assert!(matches!(
                parse_arguments(&arguments, Path::new("."), language, arg_info),
                CompilerArguments::CannotCache("missing compiler output", None)
            ));
        }
    }

    #[test]
    fn additional_positional_cuda_inputs_cannot_disappear_from_cache_keys() {
        for (arguments, language, arg_info) in [
            (
                os_strings(&["kernel.ptx", "second.ptx", "-o=kernel.cubin"]),
                Language::Cubin,
                ptxas::ARGS,
            ),
            (
                os_strings(&["extra-file", "kernel.ptx", "-o=kernel.cubin"]),
                Language::Cubin,
                ptxas::ARGS,
            ),
            (
                os_strings(&["kernel.cpp1.ii", "other.cpp1.ii", "-o", "kernel.ptx"]),
                Language::Ptx,
                ARGS,
            ),
        ] {
            assert!(
                matches!(
                    parse_arguments(&arguments, Path::new("."), language, arg_info),
                    CompilerArguments::CannotCache(
                        "unexpected positional compiler argument",
                        Some(_)
                    )
                ),
                "extra source was silently discarded: {arguments:?}"
            );
        }

        // An unknown flag's following value is not an extra source: the
        // frontend must preserve both tokens in its pass-through argument list.
        let arguments = os_strings(&[
            "--vendor-flag",
            "vendor-option-value",
            "kernel.ptx",
            "-o=kernel.cubin",
        ]);
        let parsed = parse_arguments(&arguments, Path::new("."), Language::Cubin, ptxas::ARGS);
        let CompilerArguments::Ok(parsed) = parsed else {
            panic!("flag value incorrectly classified as a second input: {parsed:?}");
        };
        assert_eq!(
            parsed.common_args,
            os_strings(&["--vendor-flag", "vendor-option-value"])
        );
    }
}
