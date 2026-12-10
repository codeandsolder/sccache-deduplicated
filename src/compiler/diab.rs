// Copyright 2018 Mozilla Foundation
// Copyright 2018 Felix Obenhuber <felix@obenhuber.de>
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

use crate::compiler::args::{ArgDisposition, ArgInfo, FromArg};
use crate::compiler::embedded_c::ArgData;
use crate::compiler::embedded_c::ArgData::{
    DepArgument, DepArgumentFlag, DepArgumentPath, DoCompilation, Output, PassThrough,
    PreprocessorArgument, PreprocessorArgumentPath, TooHard, TooHardFlag,
};
use crate::compiler::response_files::ResponseFileExpansion;
use crate::util::OsStrExt;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub static ARGS: &[ArgInfo<ArgData>] = &[
    flag!("-", TooHardFlag),
    flag!("-##", TooHardFlag),
    flag!("-###", TooHardFlag),
    take_arg!("-@", OsString, Concatenated, TooHard),
    take_arg!("-D", OsString, CanBeSeparated, PreprocessorArgument),
    flag!("-E", TooHardFlag),
    take_arg!("-I", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-L", OsString, Separated, PassThrough),
    flag!("-P", TooHardFlag),
    flag!("-S", TooHardFlag),
    take_arg!("-U", OsString, CanBeSeparated, PreprocessorArgument),
    flag!("-V", TooHardFlag),
    flag!("-VV", TooHardFlag),
    take_arg!("-W", OsString, Separated, PassThrough),
    flag!("-Xmake-dependency", DepArgumentFlag),
    flag!("-Xmake-dependency-canonicalize-path-off", DepArgumentFlag),
    take_arg!(
        "-Xmake-dependency-savefile",
        PathBuf,
        Concatenated(b'='),
        DepArgumentPath
    ),
    take_arg!(
        "-Xmake-dependency-target",
        OsString,
        Concatenated(b'='),
        DepArgument
    ),
    flag!("-c", DoCompilation),
    take_arg!(
        "-include",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!("-l", OsString, Separated, PassThrough),
    take_arg!("-o", PathBuf, Separated, Output),
    take_arg!("-t", OsString, Separated, PassThrough),
];

pub struct ExpandAtArgs<'a> {
    cwd: &'a Path,
    expansion: ResponseFileExpansion,
}

impl<'a> ExpandAtArgs<'a> {
    pub fn new(cwd: &'a Path, args: &[OsString]) -> Self {
        Self {
            cwd,
            expansion: ResponseFileExpansion::new(args),
        }
    }
}

impl Iterator for ExpandAtArgs<'_> {
    type Item = OsString;

    fn next(&mut self) -> Option<OsString> {
        loop {
            let arg = self.expansion.next_argument()?;

            // Just return non @ arguments
            if !arg.starts_with("-@") {
                return Some(arg);
            }

            let Some(value) = arg.split_prefix("-@") else {
                return Some(arg);
            };

            // Return options that produce additional output and are not cacheable
            if value.starts_with("E") || value.starts_with("O") || value.starts_with("@") {
                return Some(arg);
            }

            // According to diab [1], @file means:
            // Read command line options from either a file or an environment
            // variable. When -@name is encountered on the command line, the
            // driver first looks for an environment variable with the given
            // name and substitutes its value. If an environment variable is
            // not found then the driver tries to open a file with given name
            // and substitutes the contents of the file. If neither an
            // environment variable or a file can be found, an error message
            // is issued and the driver terminates.
            //
            // [1]: http://www.vxdev.com/docs/vx55man/diab5.0ppc/c-invoke.htm#3000619
            //
            // The environment variable feature is *not* supported by sccache
            // since this would raise the need for the clients environment
            // and not just env::var. This is technically possible, but
            // considered as a unneeded edge case for now.

            let file = self.cwd.join(&value);
            if !self.expansion.expand(&file, |contents, budget| {
                let contents = std::str::from_utf8(contents)?;
                anyhow::ensure!(
                    !contents.contains(['"', '\'']),
                    "unsupported Diab response-file quoting"
                );
                budget.collect_arguments(contents.split_whitespace().map(OsString::from))
            }) {
                // If the file cannot be expanded, let the compiler parse it
                // itself and mark the request as uncacheable.
                return Some(arg);
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::OsString;
    use crate::compiler::c::{ArtifactDescriptor, CCompilerImpl, ParsedArguments};
    use crate::compiler::embedded_c::EmbeddedC;
    use crate::compiler::*;
    use fs::File;
    use fs_err as fs;
    use std::io::Write;

    fn parse_arguments_(arguments: Vec<String>) -> CompilerArguments<ParsedArguments> {
        let args = arguments
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        EmbeddedC::Diab { version: None }.parse_arguments(&args, ".".as_ref(), &[])
    }

    #[test_case::test_case(true; "explicit output")]
    #[test_case::test_case(false; "default output")]
    fn test_parse_arguments_simple(explicit_output: bool) {
        let mut args = stringvec!["-c", "foo.c"];
        if explicit_output {
            args.extend(stringvec!["-o", "foo.o"]);
        }
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_extra() {
        let args = stringvec!["-c", "foo.cc", "-fabc", "-o", "foo.o", "-mxyz"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.cc"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(ovec!["-fabc", "-mxyz"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_values() {
        let args = stringvec![
            "-c", "foo.cxx", "-fabc", "-I", "include", "-o", "foo.o", "-include", "file"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.cxx"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-Iinclude", "-include", "file"], preprocessor_args);
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_preprocessor_args() {
        let args = stringvec![
            "-c",
            "foo.c",
            "-fabc",
            "-Xmake-dependency",
            "-Xmake-dependency-canonicalize-path-off",
            "-Xmake-dependency-savefile=bar",
            "-Xmake-dependency-target=foo",
            "-o",
            "foo.o"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(
            ovec![
                "-Xmake-dependency",
                "-Xmake-dependency-canonicalize-path-off",
                "-Xmake-dependency-savefile=bar",
                "-Xmake-dependency-target=foo"
            ],
            dependency_args
        );
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_empty_args() {
        assert_eq!(CompilerArguments::NotCompilation, parse_arguments_(vec![]));
    }

    #[test]
    fn test_parse_arguments_not_compile() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_arguments_(stringvec!["-o", "foo"])
        );
    }

    #[test]
    fn test_parse_arguments_too_many_inputs() {
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", None),
            parse_arguments_(stringvec!["-c", "foo.c", "-o", "foo.o", "bar.c"])
        );
    }

    #[test]
    fn test_parse_arguments_link() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_arguments_(stringvec!["-shared", "foo.o", "-o", "foo.so", "bar.o"])
        );
    }

    #[test]
    fn test_parse_dry_run() {
        assert_eq!(
            CompilerArguments::CannotCache("-##", None),
            parse_arguments_(stringvec!["-##", "-c", "foo.c"])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-###", None),
            parse_arguments_(stringvec!["-###", "-c", "foo.c"])
        );
    }

    #[test]
    fn test_at_signs() {
        let cannot_cache = CompilerArguments::CannotCache("-@", None);
        assert_eq!(parse_arguments_(vec!["-@@foo".into()]), cannot_cache);
        assert_eq!(parse_arguments_(vec!["-@E=foo".into()]), cannot_cache);
        assert_eq!(parse_arguments_(vec!["-@E+foo".into()]), cannot_cache);
        assert_eq!(parse_arguments_(vec!["-@O=foo".into()]), cannot_cache);
        assert_eq!(parse_arguments_(vec!["-@O+foo".into()]), cannot_cache);
    }

    #[test]
    fn recursive_response_files_fall_back_without_hanging() -> crate::errors::Result<()> {
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("self.rsp"), b"-@self.rsp")?;
        let args = [OsString::from("-@self.rsp")];
        assert_eq!(
            super::ExpandAtArgs::new(temp.path(), &args).collect::<Vec<_>>(),
            args
        );
        assert_eq!(
            EmbeddedC::Diab { version: None }.parse_arguments(&args, temp.path(), &[]),
            CompilerArguments::CannotCache("-@", None)
        );

        fs::write(temp.path().join("first.rsp"), b"-@second.rsp")?;
        fs::write(temp.path().join("second.rsp"), b"-@first.rsp")?;
        assert_eq!(
            super::ExpandAtArgs::new(temp.path(), &[OsString::from("-@first.rsp")])
                .collect::<Vec<_>>(),
            [OsString::from("-@first.rsp")]
        );
        Ok(())
    }

    #[test]
    fn nested_and_repeated_response_files_remain_supported() -> crate::errors::Result<()> {
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("leaf.rsp"), b"-DVALUE=1")?;
        fs::write(temp.path().join("outer.rsp"), b"-@leaf.rsp -c source.c")?;
        assert_eq!(
            super::ExpandAtArgs::new(
                temp.path(),
                &[OsString::from("-@outer.rsp"), OsString::from("-@leaf.rsp"),],
            )
            .collect::<Vec<_>>(),
            [
                OsString::from("-DVALUE=1"),
                OsString::from("-c"),
                OsString::from("source.c"),
                OsString::from("-DVALUE=1"),
            ]
        );
        fs::write(temp.path().join("empty.rsp"), b"")?;
        assert_eq!(
            super::ExpandAtArgs::new(
                temp.path(),
                &[OsString::from("-@empty.rsp"), OsString::from("tail")],
            )
            .collect::<Vec<_>>(),
            [OsString::from("tail")]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn response_file_symlink_cycles_are_detected() -> crate::errors::Result<()> {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("actual.rsp"), b"-@alias.rsp")?;
        symlink("actual.rsp", temp.path().join("alias.rsp"))?;
        assert_eq!(
            super::ExpandAtArgs::new(temp.path(), &[OsString::from("-@actual.rsp")])
                .collect::<Vec<_>>(),
            [OsString::from("-@alias.rsp")]
        );
        Ok(())
    }

    #[test]
    fn test_at_signs_file_not_readable() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        let arg = format!("-@{}", td.path().join("foo").display());
        // File foo doesn't exist.
        assert_eq!(
            parse_arguments_(vec![arg]),
            CompilerArguments::CannotCache("-@", None)
        );
    }

    #[test]
    fn test_at_signs_file() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        File::create(td.path().join("foo"))
            .unwrap()
            .write_all(b"-c foo.c -o foo.o")
            .unwrap();
        let arg = format!("-@{}", td.path().join("foo").display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(vec![arg]) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
        assert!(!msvc_show_includes);
    }
}
