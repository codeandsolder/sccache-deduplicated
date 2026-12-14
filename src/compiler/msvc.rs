// Copyright 2016 Mozilla Foundation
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
    NormalizedDisposition, PathTransformerFn,
};
use crate::compiler::c::{
    ArtifactDescriptor, CCompileContext, CCompilerImpl, CCompilerKind, CPreprocessContext,
    ParsedArguments, PreprocessMode,
};
use crate::compiler::{ColorMode, CompilerArguments, Language, clang, gcc, write_temp_file};
use crate::dist;
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::util::{OsStrExt, encode_path, run_input_output};
use async_trait::async_trait;
use fs::File;
use fs_err as fs;
use log::Level::Debug;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process;

use crate::errors::{Context, Result, bail};

/// A struct on which to implement `CCompilerImpl`.
///
/// Needs a little bit of state just to persist `includes_prefix`.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Msvc {
    /// The prefix used in the output of `-showIncludes`.
    pub includes_prefix: String,
    pub is_clang: bool,
    pub version: Option<String>,
}

#[async_trait]
impl CCompilerImpl for Msvc {
    fn kind(&self) -> CCompilerKind {
        CCompilerKind::Msvc
    }
    fn plusplus(&self) -> bool {
        false
    }
    fn version(&self) -> Option<String> {
        self.version.clone()
    }
    fn parse_prepared_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<ParsedArguments> {
        parse_arguments(arguments, cwd, self.is_clang, env_vars)
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn clang_cl_includes_prefix(&self) -> Option<&str> {
        self.is_clang.then_some(&self.includes_prefix)
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn native_toolchain_kind(&self) -> CCompilerKind {
        if self.is_clang {
            CCompilerKind::Clang
        } else {
            CCompilerKind::Msvc
        }
    }

    async fn preprocess<T>(&self, context: CPreprocessContext<'_, T>) -> Result<process::Output>
    where
        T: CommandCreatorSync,
    {
        let CPreprocessContext {
            creator,
            executable,
            parsed_args,
            cwd,
            env_vars,
            mode,
            ..
        } = context;
        preprocess(
            creator,
            executable,
            parsed_args,
            cwd,
            env_vars,
            mode,
            MsvcPreprocessConfig {
                includes_prefix: &self.includes_prefix,
                is_clang: self.is_clang,
            },
        )
        .await
    }

    fn generate_native_command(
        &self,
        context: CCompileContext<'_>,
    ) -> Result<crate::compiler::NativeCommand> {
        generate_native_command(context)
    }
}

#[cfg(not(windows))]
fn from_local_codepage(multi_byte_str: &[u8]) -> io::Result<String> {
    String::from_utf8(multi_byte_str.to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

#[cfg(windows)]
pub fn from_local_codepage(multi_byte_str: &[u8]) -> io::Result<String> {
    use crate::util::multi_byte_to_wide_char;
    use windows_sys::Win32::Globalization::{CP_OEMCP, MB_ERR_INVALID_CHARS};

    let wide = multi_byte_to_wide_char(CP_OEMCP, MB_ERR_INVALID_CHARS, multi_byte_str)?;
    String::from_utf16(&wide).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

/// Detect the prefix included in the output of MSVC's -showIncludes output.
pub async fn detect_showincludes_prefix<T>(
    creator: &T,
    exe: &OsStr,
    is_clang: bool,
    env: Vec<(OsString, OsString)>,
    pool: &tokio::runtime::Handle,
) -> Result<String>
where
    T: CommandCreatorSync,
{
    let (tempdir, input) =
        write_temp_file(pool, "test.c".as_ref(), b"#include \"test.h\"\n".to_vec()).await?;

    let exe = exe.to_os_string();
    let mut creator = creator.clone();
    let pool = pool.clone();

    let header = tempdir.path().join("test.h");
    let tempdir = pool
        .spawn_blocking(move || {
            let mut file = File::create(&header)?;
            file.write_all(b"/* empty */\n")?;
            Ok::<_, std::io::Error>(tempdir)
        })
        .await?
        .context("Failed to write temporary file")?;

    let mut cmd = creator.new_command_sync(&exe);
    // clang.exe on Windows reports the same set of built-in preprocessor defines as clang-cl,
    // but it doesn't accept MSVC commandline arguments unless you pass --driver-mode=cl.
    // clang-cl.exe will accept this argument as well, so always add it in this case.
    if is_clang {
        cmd.arg("--driver-mode=cl");
    }
    cmd.args(&["-nologo", "-showIncludes", "-c", "-Fonul", "-I.", "-E"])
        .arg(&input)
        .current_dir(tempdir.path());
    for (k, v) in env {
        cmd.env(k, v);
    }
    trace!("detect_showincludes_prefix: {cmd:?}");

    let output = run_input_output(cmd, None).await?;

    if !output.status.success() {
        warn!(
            "Failed to detect showIncludes prefix (status: {:?})",
            output.status.code().unwrap_or(-1)
        );
    }

    let process::Output {
        stderr: stderr_bytes,
        ..
    } = output;
    let preprocessor_output = from_local_codepage(&stderr_bytes)
        .context("Failed to convert compiler stderr while detecting showIncludes prefix")?;

    for line in preprocessor_output.lines() {
        if !line.ends_with("test.h") {
            continue;
        }
        for (i, c) in line.char_indices().rev() {
            if c != ' ' {
                continue;
            }
            let path = tempdir.path().join(&line[i + 1..]);
            // See if the rest of this line is a full pathname.
            if path.exists() {
                // Everything from the beginning of the line
                // to this index is the prefix.
                return Ok(line[..=i].to_owned());
            }
        }
    }
    drop(tempdir);

    debug!("failed to detect showIncludes prefix with output: {preprocessor_output}");

    bail!("Failed to detect showIncludes prefix")
}

ArgData! {
    TooHardFlag,
    TooHard(OsString),
    TooHardPath(PathBuf),
    PreprocessorArgument(OsString),
    PreprocessorArgumentPath(PathBuf),
    SuppressCompilation,
    DoCompilation,
    ShowIncludes,
    Output(PathBuf),
    DepFile(PathBuf),
    ProgramDatabase(PathBuf),
    DebugInfo,
    PassThrough, // Miscellaneous flags that don't prevent caching.
    PassThroughWithPath(PathBuf), // As above, recognised by prefix.
    PassThroughWithSuffix(OsString), // As above, recognised by prefix.
    Ignore, // The flag is not passed to the compiler.
    IgnoreWithSuffix(OsString), // As above, recognized by prefix.
    ExtraHashFile(PathBuf),
    XClang(OsString), // -Xclang ...
    Clang(OsString), // -clang:...
    ExternalIncludePath(PathBuf),
    DirectClangProfileUse(PathBuf),
    CInput(PathBuf), // /Tc
    CxxInput(PathBuf), // /Tp
    ClangModuleFile(OsString),
    ClangModuleOutput(OsString),
    ClangLanguage(OsString),
}

use self::ArgData::{
    CInput, Clang, ClangLanguage, ClangModuleFile, ClangModuleOutput, CxxInput, DebugInfo, DepFile,
    DirectClangProfileUse, DoCompilation, ExternalIncludePath, ExtraHashFile, Ignore,
    IgnoreWithSuffix, Output, PassThrough, PassThroughWithPath, PassThroughWithSuffix,
    PreprocessorArgument, PreprocessorArgumentPath, ProgramDatabase, ShowIncludes,
    SuppressCompilation, TooHard, TooHardFlag, TooHardPath, XClang,
};

macro_rules! msvc_args {
    (static ARGS: [$t:ty; _] = [$($macro:ident ! ($($v:tt)*),)*]) => {
        static ARGS: &[$t] = &[$(msvc_args!(@one "-", $macro!($($v)*)),)*];
        static SLASH_ARGS: &[$t] = &[$(msvc_args!(@one "/", $macro!($($v)*)),)*];
    };
    (@one $prefix:expr, msvc_take_arg!($s:expr, $($t:tt)*)) => {
        take_arg!(concat!($prefix, $s), $($t)+)
    };
    (@one $prefix:expr, msvc_flag!($s:expr, $($t:tt)+)) => {
        flag!(concat!($prefix, $s), $($t)+)
    };
    (@one $prefix:expr, $other:expr) => { $other };
}

// Reference:
// https://docs.microsoft.com/en-us/cpp/build/reference/compiler-options-listed-alphabetically?view=vs-2019
msvc_args!(static ARGS: [ArgInfo<ArgData>; _] = [
    msvc_flag!("?", SuppressCompilation),
    msvc_flag!("Brepro", PassThrough),
    msvc_flag!("C", PassThrough), // Ignored unless a preprocess-only flag is specified.
    msvc_take_arg!("D", OsString, CanBeSeparated, PreprocessorArgument),
    msvc_flag!("E", SuppressCompilation),
    msvc_take_arg!("EH", OsString, Concatenated, PassThroughWithSuffix), // /EH[acsr\-]+ - TODO: use a regex?
    msvc_flag!("EP", SuppressCompilation),
    msvc_take_arg!("F", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("FA", OsString, Concatenated, TooHard),
    msvc_flag!("FC", PassThrough), // Use absolute paths in error messages, does not affect caching, only the debug output of the build
    msvc_take_arg!("FI", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    msvc_take_arg!("FR", PathBuf, Concatenated, TooHardPath),
    msvc_flag!("FS", Ignore),
    msvc_take_arg!("FU", PathBuf, CanBeSeparated, TooHardPath),
    msvc_take_arg!("Fa", PathBuf, Concatenated, TooHardPath),
    msvc_take_arg!("Fd", PathBuf, Concatenated, ProgramDatabase),
    msvc_take_arg!("Fe", PathBuf, Concatenated, TooHardPath),
    msvc_take_arg!("Fi", PathBuf, Concatenated, TooHardPath),
    msvc_take_arg!("Fm", PathBuf, Concatenated, PassThroughWithPath), // No effect if /c is specified.
    msvc_take_arg!("Fo", PathBuf, Concatenated, Output),
    msvc_take_arg!("Fp", PathBuf, Concatenated, TooHardPath), // allows users to specify the name for a PCH (when using /Yu or /Yc), PCHs are not supported in sccache.
    msvc_take_arg!("Fr", PathBuf, Concatenated, TooHardPath),
    msvc_take_arg!("Ft", PathBuf, Concatenated, TooHardPath), // #import include paths - not yet supported.
    msvc_flag!("Fx", TooHardFlag),
    msvc_flag!("GA", PassThrough),
    msvc_flag!("GF", PassThrough),
    msvc_flag!("GH", PassThrough),
    msvc_flag!("GL", PassThrough),
    msvc_flag!("GL-", PassThrough),
    msvc_flag!("GR", PassThrough),
    msvc_flag!("GR-", PassThrough),
    msvc_flag!("GS", PassThrough),
    msvc_flag!("GS-", PassThrough),
    msvc_flag!("GT", PassThrough),
    msvc_flag!("GX", PassThrough),
    msvc_flag!("GX-", PassThrough),
    msvc_flag!("GZ", PassThrough),
    msvc_flag!("Gd", PassThrough),
    msvc_flag!("Ge", PassThrough),
    msvc_flag!("Gh", PassThrough),
    msvc_flag!("Gm", TooHardFlag), // enable minimal rebuild, we do not support this
    msvc_flag!("Gm-", PassThrough), // disable minimal rebuild; we prefer no minimal rebuild, so marking it as disabled is fine
    msvc_flag!("Gr", PassThrough),
    msvc_take_arg!("Gs", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("Gu", PassThrough),
    msvc_flag!("Gu-", PassThrough),
    msvc_flag!("Gv", PassThrough),
    msvc_flag!("Gw", PassThrough),
    msvc_flag!("Gw-", PassThrough),
    msvc_flag!("Gy", PassThrough),
    msvc_flag!("Gy-", PassThrough),
    msvc_flag!("Gz", PassThrough),
    msvc_take_arg!("H", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("HELP", SuppressCompilation),
    msvc_take_arg!("I", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    msvc_flag!("J", PassThrough),
    msvc_flag!("JMC", PassThrough),
    msvc_flag!("JMC-", PassThrough),
    msvc_flag!("LD", PassThrough),
    msvc_flag!("LDd", PassThrough),
    msvc_flag!("LN", PassThrough),
    msvc_flag!("MD", PassThrough),
    msvc_flag!("MDd", PassThrough),
    msvc_take_arg!("MP", OsString, Concatenated, IgnoreWithSuffix),
    msvc_flag!("MT", PassThrough),
    msvc_flag!("MTd", PassThrough),
    msvc_flag!("O1", PassThrough),
    msvc_flag!("O2", PassThrough),
    msvc_flag!("Ob0", PassThrough),
    msvc_flag!("Ob1", PassThrough),
    msvc_flag!("Ob2", PassThrough),
    msvc_flag!("Ob3", PassThrough),
    msvc_flag!("Od", PassThrough),
    msvc_flag!("Og", PassThrough),
    msvc_flag!("Oi", PassThrough),
    msvc_flag!("Oi-", PassThrough),
    msvc_flag!("Os", PassThrough),
    msvc_flag!("Ot", PassThrough),
    msvc_flag!("Ox", PassThrough),
    msvc_flag!("Oy", PassThrough),
    msvc_flag!("Oy-", PassThrough),
    msvc_flag!("P", SuppressCompilation),
    msvc_flag!("PD", PassThrough),
    msvc_flag!("PH", PassThrough),
    msvc_flag!("QIfist", PassThrough),
    msvc_flag!("QIntel-jcc-erratum", PassThrough),
    msvc_flag!("Qfast_transcendentals", PassThrough),
    msvc_flag!("Qimprecise_fwaits", PassThrough),
    msvc_flag!("Qpar", PassThrough),
    msvc_flag!("Qpar-", PassThrough),
    msvc_flag!("Qpar-report:1", PassThrough),
    msvc_flag!("Qpar-report:2", PassThrough),
    msvc_flag!("Qsafe_fp_loads", PassThrough),
    msvc_flag!("Qspectre", PassThrough),
    msvc_flag!("Qspectre-", PassThrough),
    msvc_flag!("Qspectre-load", PassThrough),
    msvc_flag!("Qspectre-load-cf", PassThrough),
    msvc_flag!("Qvec-report:1", PassThrough),
    msvc_flag!("Qvec-report:2", PassThrough),
    msvc_take_arg!("RTC", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("TC", PassThrough), // TODO: disable explicit language check, hope for the best for now?
    msvc_flag!("TP", PassThrough), // As above.
    msvc_take_arg!("Tc", PathBuf, CanBeSeparated, CInput),
    msvc_take_arg!("Tp", PathBuf, CanBeSeparated, CxxInput),
    msvc_take_arg!("U", OsString, Concatenated, PreprocessorArgument),
    msvc_take_arg!("V", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("W0", PassThrough),
    msvc_flag!("W1", PassThrough),
    msvc_flag!("W2", PassThrough),
    msvc_flag!("W3", PassThrough),
    msvc_flag!("W4", PassThrough),
    msvc_flag!("WL", PassThrough),
    msvc_flag!("WX", PassThrough),
    msvc_flag!("WX-", PassThrough),
    msvc_flag!("Wall", PassThrough),
    msvc_take_arg!("Wv:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("X", PassThrough),
    msvc_take_arg!("Xclang", OsString, Separated, XClang),
    msvc_flag!("Y-", PassThrough), // Disable another PCH options
    msvc_take_arg!("YI", OsString, Concatenated, PassThroughWithSuffix), // Has no effect without /Yc
    msvc_flag!("YI-", PassThrough), // Has no effect without /Yc
    msvc_take_arg!("Yc", PathBuf, Concatenated, TooHardPath), // Compile PCH - not yet supported.
    msvc_flag!("Yd", PassThrough),
    msvc_flag!("Z7", PassThrough), // Add debug info to .obj files.
    msvc_take_arg!("ZH:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("ZI", DebugInfo), // Implies /FC, which puts absolute paths in error messages -> TooHardFlag?
    msvc_flag!("ZW", PassThrough),
    msvc_flag!("Za", PassThrough),
    msvc_take_arg!("Zc:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("Ze", PassThrough),
    msvc_flag!("Zf", PassThrough),
    msvc_flag!("Zi", DebugInfo),
    msvc_take_arg!("Zm", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("Zo", PassThrough),
    msvc_flag!("Zo-", PassThrough),
    msvc_flag!("Zp1", PassThrough),
    msvc_flag!("Zp16", PassThrough),
    msvc_flag!("Zp2", PassThrough),
    msvc_flag!("Zp4", PassThrough),
    msvc_flag!("Zp8", PassThrough),
    msvc_flag!("Zs", SuppressCompilation),
    msvc_flag!("analyze", PassThrough),
    msvc_flag!("analyze-", PassThrough),
    msvc_take_arg!("analyze:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("arch:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("arm64EC", PassThrough),
    msvc_flag!("await", PassThrough),
    msvc_flag!("await:strict", PassThrough),
    msvc_flag!("bigobj", PassThrough),
    msvc_flag!("c", DoCompilation),
    msvc_take_arg!("cgthreads", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("clang:", OsString, Concatenated, Clang),
    msvc_flag!("clr", PassThrough),
    msvc_take_arg!("clr:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("constexpr:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("d1nodatetime", PassThrough),
    msvc_flag!("d20bforceinline", PassThrough),
    msvc_take_arg!("deps", PathBuf, Concatenated, DepFile),
    msvc_take_arg!("diagnostics:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("doc", PathBuf, Concatenated, TooHardPath), // Creates an .xdc file.
    msvc_flag!("dynamicdeopt", TooHardFlag), // Dynamic deoptimization is not supported.
    msvc_take_arg!("dynamicdeopt:suffix", OsString, Separated, TooHard), // Dynamic deoptimization is not supported.
    msvc_flag!("dynamicdeopt:sync", TooHardFlag), // Dynamic deoptimization is not supported.
    msvc_take_arg!("errorReport:", OsString, Concatenated, PassThroughWithSuffix), // Deprecated.
    msvc_take_arg!("execution-charset:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("experimental:deterministic", PassThrough),
    msvc_flag!("experimental:external", PassThrough),
    msvc_take_arg!("experimental:log", PathBuf, Concatenated, TooHardPath), // SARIF logging is not supported.
    msvc_flag!("experimental:module", TooHardFlag),
    msvc_flag!("experimental:module-", PassThrough), // Explicitly disabled modules.
    msvc_take_arg!("experimental:preprocessor", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("external:I", PathBuf, CanBeSeparated, ExternalIncludePath),
    msvc_flag!("external:W0", PassThrough),
    msvc_flag!("external:W1", PassThrough),
    msvc_flag!("external:W2", PassThrough),
    msvc_flag!("external:W3", PassThrough),
    msvc_flag!("external:W4", PassThrough),
    msvc_flag!("external:anglebrackets", PassThrough),
    msvc_flag!("external:templates-", PassThrough),
    msvc_flag!("fastfail", PassThrough),
    msvc_take_arg!("favor:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("feature:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("fmodule-file", OsString, Concatenated(b'='), ClangModuleFile),
    msvc_take_arg!("fmodule-output", OsString, Concatenated, ClangModuleOutput),
    msvc_flag!("fno-sanitize-address-asan-compat-lib", PassThrough),
    msvc_flag!("fno-sanitize-address-vcasan-lib", PassThrough),
    msvc_take_arg!("fno-sanitize-coverage", OsString, Concatenated(b'='), PassThroughWithSuffix),
    msvc_flag!("forceInterlockedFunctions", PassThrough),
    msvc_flag!("forceInterlockedFunctions-", PassThrough),
    msvc_take_arg!("fp:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("fpcvt:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("fprofile-instr-use", PathBuf, Concatenated(b'='), DirectClangProfileUse),
    msvc_take_arg!("fprofile-use", PathBuf, Concatenated(b'='), DirectClangProfileUse),
    msvc_flag!("fsanitize-address-asan-compat-lib", PassThrough),
    msvc_flag!("fsanitize-address-use-after-return", PassThrough),
    msvc_take_arg!("fsanitize-blacklist", PathBuf, Concatenated(b'='), ExtraHashFile),
    msvc_take_arg!("fsanitize-coverage", OsString, Concatenated(b'='), PassThroughWithSuffix),
    msvc_take_arg!("fsanitize=", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("fsyntax-only", SuppressCompilation),
    msvc_take_arg!("guard:cf", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("guard:ehcont", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("homeparams", PassThrough),
    msvc_flag!("hotpatch", PassThrough),
    // New: C++20 msvc modules flags.
    // TODO: Add support for msvc modules
    // See https://github.com/mozilla/sccache/issues/2629
    msvc_take_arg!("ifcMap", PathBuf, Separated, TooHardPath),
    msvc_flag!("ifcOnly", TooHardFlag),
    msvc_take_arg!("ifcOutput", PathBuf, Separated, TooHardPath),
    msvc_take_arg!("ifcSearchDir", PathBuf, Separated, TooHardPath),
    msvc_take_arg!("imsvc", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    msvc_flag!("interface", TooHardFlag),
    msvc_flag!("internalPartition", TooHardFlag),
    msvc_flag!("jumptablerdata", PassThrough),
    msvc_flag!("kernel", PassThrough),
    msvc_flag!("kernel-", PassThrough),
    msvc_flag!("nologo", PassThrough),
    msvc_take_arg!("o", PathBuf, Separated, Output), // Deprecated but valid
    msvc_flag!("openmp", PassThrough),
    msvc_flag!("openmp-", PassThrough),
    msvc_take_arg!("openmp:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("options:strict", PassThrough),
    msvc_flag!("permissive", PassThrough),
    msvc_flag!("permissive-", PassThrough),
    msvc_flag!("presetPadding", PassThrough),
    msvc_take_arg!("reference", OsString, Separated, TooHard),
    msvc_flag!("sdl", PassThrough),
    msvc_flag!("sdl-", PassThrough),
    msvc_flag!("showIncludes", ShowIncludes),
    msvc_take_arg!("source-charset:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("sourceDependencies", PathBuf, CanBeSeparated, DepFile),
    msvc_take_arg!("std:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("stdIfcDir", PathBuf, Separated, TooHardPath),
    msvc_flag!("u", PassThrough),
    msvc_flag!("utf-8", PassThrough),
    msvc_flag!("validate-charset", PassThrough),
    msvc_flag!("validate-charset-", PassThrough),
    msvc_flag!("vd0", PassThrough),
    msvc_flag!("vd1", PassThrough),
    msvc_flag!("vd2", PassThrough),
    msvc_flag!("vlen", PassThrough),
    msvc_take_arg!("vlen=", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("vmb", PassThrough),
    msvc_flag!("vmg", PassThrough),
    msvc_flag!("vmm", PassThrough),
    msvc_flag!("vms", PassThrough),
    msvc_flag!("vmv", PassThrough),
    msvc_flag!("volatile:iso", PassThrough),
    msvc_flag!("volatile:ms", PassThrough),
    msvc_flag!("volatileMetadata", PassThrough),
    msvc_flag!("volatileMetadata-", PassThrough),
    msvc_flag!("w", PassThrough),
    msvc_take_arg!("w1", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("w2", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("w3", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("w4", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("wd", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("we", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("winsysroot", PathBuf, CanBeSeparated, PassThroughWithPath),
    msvc_take_arg!("wo", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("x", OsString, CanBeSeparated, ClangLanguage),
    take_arg!("@", PathBuf, Concatenated, TooHardPath),
]);

// TODO: what to do with precompiled header flags? eg: /Yc, /YI, /Yu

// TODO: appending these after parsing reorders the arguments; keep the two
// transformations centralized so their ordering is explicit and testable.
fn xclang_append(arg: OsString, args: &mut Vec<OsString>) {
    args.push("-Xclang".into());
    args.push(arg);
}

fn dash_clang_append(arg: OsString, args: &mut Vec<OsString>) {
    let mut a = OsString::from("-clang:");
    a.push(arg);
    args.push(a);
}

fn cl_environment_matches(key: &OsStr, name: &str) -> bool {
    if cfg!(windows) {
        key.eq_ignore_ascii_case(name)
    } else {
        key == name
    }
}

pub(super) fn cl_environment_name(key: &OsStr) -> bool {
    cl_environment_matches(key, "CL") || cl_environment_matches(key, "_CL_")
}

fn cl_environment_arguments(
    environment: &[(OsString, OsString)],
    name: &str,
    is_clang: bool,
    budget: &mut super::response_files::ResponseBudget,
) -> Result<Vec<OsString>> {
    let Some((_, value)) = environment
        .iter()
        .rev()
        .find(|(key, _)| cl_environment_matches(key, name))
    else {
        return Ok(Vec::new());
    };
    let mut arguments = if is_clang {
        super::response_files::Dialect::windows_environment_words(value, budget)?
    } else {
        let value = value
            .to_str()
            .context("invalid CL or _CL_ environment encoding")?;
        SplitMsvcResponseFileArgs {
            file_content: value,
        }
        .map(OsString::from)
        .collect()
    };
    // The driver accepts the first '#' in each environment token as '='.
    // ASCII delimiter boundaries are also valid platform-encoded boundaries;
    // preserve non-Unicode Unix path operands instead of lossy conversion.
    for argument in &mut arguments {
        if let Some(index) = argument
            .as_encoded_bytes()
            .iter()
            .position(|&byte| byte == b'#')
        {
            let mut encoded = std::mem::take(argument).into_encoded_bytes();
            encoded[index] = b'=';
            // SAFETY: the bytes originate from this platform's OsString.
            // Replacing an ASCII '#' with ASCII '=' preserves every
            // surrounding encoded sequence and all encoding boundaries.
            *argument = unsafe { OsString::from_encoded_bytes_unchecked(encoded) };
        }
    }
    Ok(arguments)
}

fn effective_arguments<'a>(
    arguments: &'a [OsString],
    environment: &[(OsString, OsString)],
    is_clang: bool,
) -> Result<std::borrow::Cow<'a, [OsString]>> {
    let mut budget = super::response_files::ResponseBudget::default();
    let mut prefix = cl_environment_arguments(environment, "CL", is_clang, &mut budget)?;
    let suffix = cl_environment_arguments(environment, "_CL_", is_clang, &mut budget)?;
    if prefix.is_empty() && suffix.is_empty() {
        return Ok(std::borrow::Cow::Borrowed(arguments));
    }
    prefix.extend_from_slice(arguments);
    prefix.extend(suffix);
    Ok(std::borrow::Cow::Owned(prefix))
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass argument parser keeps interdependent flag state and ordering visible; splitting would require a state bag threaded through helpers"
)]
pub fn parse_arguments(
    arguments: &[OsString],
    cwd: &Path,
    is_clang: bool,
    env_vars: &[(OsString, OsString)],
) -> CompilerArguments<ParsedArguments> {
    // LLVM expands raw argv before inserting CL and _CL_ environment
    // arguments. These environment tokens must not change its response
    // quoting selection or themselves be recursively expanded.
    let expanded;
    let arguments = if is_clang {
        use super::response_files::{Dialect, expand_driver_arguments};
        expanded = try_or_cannot_cache!(
            expand_driver_arguments(arguments, cwd, Dialect::clang(arguments, true)),
            "@"
        );
        expanded.as_ref()
    } else {
        arguments
    };
    let arguments = try_or_cannot_cache!(
        effective_arguments(arguments, env_vars, is_clang),
        "CL or _CL_ environment"
    );
    let mut output_arg = None;
    let mut input_arg = None;
    let mut explicit_language = None;
    let mut clang_language = None;
    let mut module_output = None;
    let mut double_dash_input = false;
    let mut common_args = vec![];
    let mut unhashed_args = vec![];
    let mut preprocessor_args = vec![];
    let mut dependency_args = vec![];
    let mut extra_hash_files = vec![];
    let mut compilation = false;
    let mut compilation_flag = OsString::new();
    let mut debug_info = false;
    let mut pdb = None;
    let mut depfile = None;
    let mut show_includes = false;
    let mut xclangs: Vec<OsString> = vec![];
    let mut clangs: Vec<OsString> = vec![];
    let mut profile_generate = false;
    let mut multiple_input = false;
    let mut multiple_input_files = Vec::new();

    // Stock MSVC expands its effective argv nonrecursively. LLVM has
    // already expanded the raw driver argv above.
    let it = if is_clang {
        // /link consumes tokens through the end of its response-file line;
        // the ordinary compilation planner cannot preserve that boundary.
        if arguments.iter().any(|arg| {
            let bytes = arg.as_encoded_bytes();
            bytes.eq_ignore_ascii_case(b"/link") || bytes.eq_ignore_ascii_case(b"-link")
        }) {
            cannot_cache!("clang-cl /link requires exact driver planning");
        }
        itertools::Either::Left(arguments.iter().cloned())
    } else {
        itertools::Either::Right(ExpandIncludeFile::new(cwd, &arguments))
    };
    let mut it = ArgsIter::new(it, (ARGS, SLASH_ARGS));
    if is_clang {
        it = it.with_double_dashes();
    }
    for arg in it {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        match arg.get_data() {
            Some(TooHardFlag | TooHard(_) | TooHardPath(_)) => {
                let Some(flag) = arg.flag_str() else {
                    cannot_cache!("unsupported compiler option", format!("{arg:?}"));
                };
                cannot_cache!(flag)
            }
            Some(DoCompilation) => {
                let Some(flag) = arg.flag_str() else {
                    cannot_cache!("compilation flag was not representable", format!("{arg:?}"));
                };
                compilation = true;
                compilation_flag = OsString::from(flag);
            }
            Some(ShowIncludes) => {
                show_includes = true;
                dependency_args.push(arg.flag_or_raw().to_owned());
            }
            Some(Output(out)) => {
                output_arg = Some(out.clone());
                // Can't usefully cache output that goes to nul anyway,
                // and it breaks reading entries from cache.
                if out.as_os_str() == "nul" {
                    cannot_cache!("output to nul")
                }
            }
            Some(DepFile(p)) => depfile = Some(p.clone()),
            Some(ProgramDatabase(p)) => pdb = Some(p.clone()),
            Some(DebugInfo) => debug_info = true,
            Some(
                PassThrough
                | PassThroughWithPath(_)
                | PassThroughWithSuffix(_)
                | PreprocessorArgument(_)
                | PreprocessorArgumentPath(_)
                | ExtraHashFile(_)
                | Ignore
                | IgnoreWithSuffix(_)
                | ExternalIncludePath(_),
            ) => {}
            Some(SuppressCompilation) => {
                return CompilerArguments::NotCompilation;
            }
            Some(XClang(s)) => xclangs.push(s.clone()),
            Some(Clang(s)) => clangs.push(s.clone()),
            Some(DirectClangProfileUse(path)) if is_clang => {
                extra_hash_files.push(clang::resolve_profile_use_path(path, cwd));
            }
            Some(DirectClangProfileUse(_)) => {
                cannot_cache!(arg.flag_str().unwrap_or("profile-use"))
            }
            Some(ClangLanguage(value)) if is_clang => {
                if input_arg.is_some() {
                    continue;
                }
                clang_language = match value.to_str() {
                    Some("c") => Some(Language::C),
                    Some("c++") => Some(Language::Cxx),
                    Some("c++-module") => Some(Language::CxxModule),
                    _ => cannot_cache!("-x"),
                };
            }
            Some(ClangModuleFile(value)) if is_clang && !value.is_empty() => {
                let path = gcc::clang_module_file_path(cwd, value);
                if path == cwd {
                    cannot_cache!("-fmodule-file");
                }
                extra_hash_files.push(path);
            }
            Some(ClangModuleOutput(value)) if is_clang => {
                module_output = if value.is_empty() {
                    None
                } else if let Some(path) = value.split_prefix("=") {
                    if path.is_empty() {
                        cannot_cache!("-fmodule-output");
                    }
                    Some(PathBuf::from(path))
                } else {
                    cannot_cache!("-fmodule-output");
                };
            }
            Some(ClangLanguage(_) | ClangModuleFile(_) | ClangModuleOutput(_)) => {
                cannot_cache!(
                    arg.flag_str()
                        .unwrap_or("unsupported clang-cl module option")
                );
            }
            Some(CInput(path) | CxxInput(path)) => {
                if path.as_os_str().is_empty() {
                    cannot_cache!("no input file");
                }
                if input_arg.is_some() {
                    multiple_input = true;
                    multiple_input_files.push(path.clone().into_os_string());
                }
                input_arg = Some(path.clone().into_os_string());
            }
            None => {
                match arg {
                    Argument::Raw(ref val) if val == "--" => {
                        if input_arg.is_none() {
                            double_dash_input = true;
                        }
                    }
                    Argument::Raw(ref val) => {
                        if input_arg.is_some() {
                            // Can't cache compilations with multiple inputs.
                            multiple_input = true;
                            multiple_input_files.push(val.clone());
                        }
                        input_arg = Some(val.clone());
                    }
                    Argument::UnknownFlag(ref flag) => common_args.push(flag.clone()),
                    _ => cannot_cache!("unexpected MSVC argument variant", format!("{arg:?}")),
                }
            }
        }
        match arg.get_data() {
            Some(PreprocessorArgument(_) | PreprocessorArgumentPath(_)) => preprocessor_args
                .extend(
                    arg.normalize(NormalizedDisposition::Concatenated)
                        .iter_os_strings(),
                ),
            Some(
                ProgramDatabase(_)
                | DirectClangProfileUse(_)
                | ClangLanguage(_)
                | ClangModuleFile(_)
                | ClangModuleOutput(_)
                | DebugInfo
                | PassThrough
                | PassThroughWithPath(_)
                | PassThroughWithSuffix(_),
            ) => common_args.extend(
                arg.normalize(NormalizedDisposition::Concatenated)
                    .iter_os_strings(),
            ),
            Some(ExtraHashFile(path)) => {
                extra_hash_files.push(cwd.join(path));
                common_args.extend(
                    arg.normalize(NormalizedDisposition::Concatenated)
                        .iter_os_strings(),
                );
            }
            Some(ExternalIncludePath(_)) => common_args.extend(
                arg.normalize(NormalizedDisposition::Separated)
                    .iter_os_strings(),
            ),
            // We ignore -MP and -FS and never pass them down to the compiler.
            //
            // -MP tells the compiler to build with multiple processes and is used
            // to spread multiple compilations when there are multiple inputs.
            // Either we have multiple inputs on the command line, and we're going
            // to bail out and not cache, or -MP is not going to be useful.
            // -MP also implies -FS.
            //
            // -FS forces synchronous access to PDB files via a MSPDBSRV process.
            // This option is only useful when multiple compiler invocations are going
            // to share the same PDB file, which is not supported by sccache. So either
            // -Fd was passed with a pdb that is not shared and sccache is going to
            // handle the compile, in which case -FS is not needed, or -Fd was not passed
            // and we're going to bail out and not cache.
            //
            // In both cases, the flag is not going to be useful if we are going to cache,
            // so we just skip them entirely. -FS may also have a side effect of creating
            // race conditions in which we may try to read the PDB before MSPDBSRC is done
            // writing it, so we're better off ignoring the flags.
            Some(CInput(_)) => explicit_language = Some(Language::C),
            Some(CxxInput(_)) => explicit_language = Some(Language::Cxx),
            _ => {}
        }
    }

    {
        use crate::compiler::gcc::ArgData::{
            Arch, ClangModuleOutput, ClangProfileUse, Coverage, DepArgumentPath, DepTarget,
            DiagnosticsColor, DiagnosticsColorFlag, DoCompilation, ExtraHashFile,
            ExtraHashFileClangModuleFile, IntegratedAs, Language, ModuleOnlyFlag, NeedDepTarget,
            NoDiagnosticsColorFlag, NoIntegratedAs, Output, PassThrough, PassThroughFlag,
            PassThroughPath, PedanticFlag, PreprocessorArgument, PreprocessorArgumentFlag,
            PreprocessorArgumentPath, ProfileGenerate, SerializeDiagnostics, SplitDwarf, Standard,
            StdinInput, TestCoverage, TooHard, TooHardFlag, Unhashed, UnhashedFlag, XClang,
        };

        for (args, append_fn) in Iterator::zip(
            [xclangs, clangs].iter(),
            &[xclang_append, dash_clang_append],
        ) {
            let it = args.iter().cloned();
            for arg in ArgsIter::new(it, (gcc::ARGS, clang::ARGS)) {
                let arg = try_or_cannot_cache!(arg, "argument parse");
                // Eagerly bail if it looks like we need to do more complicated work
                let args = match arg.get_data() {
                    Some(
                        SplitDwarf | TestCoverage | Coverage | DoCompilation | StdinInput
                        | Language(_) | Output(_) | TooHardFlag | XClang(_) | ClangModuleOutput(_)
                        | ModuleOnlyFlag | IntegratedAs | NoIntegratedAs | TooHard(_),
                    ) => cannot_cache!(
                        arg.flag_str()
                            .unwrap_or("Can't handle complex arguments through clang",)
                    ),
                    None => match arg {
                        Argument::Raw(_) | Argument::UnknownFlag(_) => &mut common_args,
                        _ => cannot_cache!(
                            "unexpected clang-cl argument variant",
                            format!("{arg:?}")
                        ),
                    },
                    Some(
                        DiagnosticsColor(_)
                        | DiagnosticsColorFlag
                        | NoDiagnosticsColorFlag
                        | Arch(_)
                        | PassThroughFlag
                        | PassThrough(_)
                        | PassThroughPath(_)
                        | PedanticFlag
                        | Standard(_)
                        | SerializeDiagnostics(_),
                    ) => &mut common_args,
                    Some(UnhashedFlag | Unhashed(_)) => &mut unhashed_args,

                    Some(ProfileGenerate) => {
                        profile_generate = true;
                        &mut common_args
                    }

                    Some(ClangProfileUse(path)) => {
                        extra_hash_files.push(clang::resolve_profile_use_path(path, cwd));
                        &mut common_args
                    }

                    Some(ExtraHashFile(path)) => {
                        extra_hash_files.push(cwd.join(path));
                        &mut common_args
                    }
                    Some(ExtraHashFileClangModuleFile(value)) => {
                        let path = gcc::clang_module_file_path(cwd, value);
                        if value.is_empty() || path == cwd {
                            cannot_cache!("-fmodule-file");
                        }
                        extra_hash_files.push(path);
                        &mut common_args
                    }
                    Some(
                        PreprocessorArgumentFlag
                        | PreprocessorArgument(_)
                        | PreprocessorArgumentPath(_),
                    ) => &mut preprocessor_args,
                    Some(DepArgumentPath(_) | DepTarget(_) | NeedDepTarget) => &mut dependency_args,
                };
                for arg in arg.normalize_short_option().iter_os_strings() {
                    append_fn(arg, args);
                }
            }
        }
    }

    // We only support compilation.
    if !compilation {
        return CompilerArguments::NotCompilation;
    }
    // Can't cache compilations with multiple inputs.
    if multiple_input {
        cannot_cache!(
            "multiple input files",
            format!("{:?}", multiple_input_files)
        );
    }
    if explicit_language.is_some() && clang_language.is_some() {
        cannot_cache!("conflicting clang-cl and MSVC input language selectors");
    }
    let (input, language) = match input_arg {
        Some(i) => match explicit_language
            .or(clang_language)
            .or_else(|| Language::from_file_name(Path::new(&i)))
        {
            Some(l) => (i, l),
            None => cannot_cache!("unknown source language"),
        },
        // We can't cache compilation without an input.
        None => cannot_cache!("no input file"),
    };
    let mut outputs = HashMap::new();
    match output_arg {
        // If output file name is not given, use default naming rule
        None => {
            outputs.insert(
                "obj",
                ArtifactDescriptor {
                    path: if is_clang {
                        Path::new(Path::new(&input).file_name().unwrap_or(input.as_os_str()))
                            .with_extension("obj")
                    } else {
                        Path::new(&input).with_extension("obj")
                    },
                    optional: false,
                },
            );
        }
        Some(o) => {
            if o.as_os_str()
                .to_string_lossy()
                // On Windows, both '\' and '/' are valid path separators
                // and accepted by `cl.exe` as a delimiter
                .ends_with(['\\', '/'])
            {
                match Path::new(&input).file_name() {
                    Some(i) => outputs.insert(
                        "obj",
                        ArtifactDescriptor {
                            path: o.join(Path::new(i)).with_extension("obj"),
                            optional: false,
                        },
                    ),
                    None => cannot_cache!("invalid input file"),
                };
            } else if o.extension().is_none() {
                outputs.insert(
                    "obj",
                    ArtifactDescriptor {
                        path: o.with_extension("obj"),
                        optional: false,
                    },
                );
            } else {
                outputs.insert(
                    "obj",
                    ArtifactDescriptor {
                        path: o,
                        optional: false,
                    },
                );
            }
        }
    }
    if language == Language::CxxModule {
        if !is_clang {
            cannot_cache!("MSVC IFC module output");
        }
        let Some(name) = Path::new(&input).file_name() else {
            cannot_cache!("invalid input file");
        };
        // Clang-CL's implicit BMI is in the invocation cwd, independent of
        // the source directory and /Fo. Explicit -fmodule-output overrides it.
        outputs.insert(
            "module",
            ArtifactDescriptor {
                path: module_output.unwrap_or_else(|| Path::new(name).with_extension("pcm")),
                optional: false,
            },
        );
    }
    if language == Language::Cxx
        && let Some(obj) = outputs.get("obj")
    {
        // MSVC can produce "type library headers"[1], with the extensions "tlh" and "tli".
        // These files can be used in later compilation steps to interact with COM interfaces.
        //
        // These files are only created when the `#import` directive is used.
        // Figuring out if an import directive is used would require parsing C++, which would be a lot of work.
        // To avoid that problem, we just optionally cache these headers if they happen to be produced.
        // This isn't perfect, but it is easy!
        //
        // [1]: https://learn.microsoft.com/en-us/cpp/preprocessor/hash-import-directive-cpp?view=msvc-170#_predir_the_23import_directive_header_files_created_by_import
        let tlh = obj.path.with_extension("tlh");
        let tli = obj.path.with_extension("tli");

        // Primary type library header
        outputs.insert(
            "tlh",
            ArtifactDescriptor {
                path: tlh,
                optional: true,
            },
        );

        // Secondary type library header
        outputs.insert(
            "tli",
            ArtifactDescriptor {
                path: tli,
                optional: true,
            },
        );
    }
    // -Fd is not taken into account unless -Zi or -ZI are given
    // Clang is currently unable to generate PDB files
    if debug_info && !is_clang {
        match pdb {
            Some(p) => {
                // A trailing separator makes cl.exe write a shared vc<NNN>.pdb
                // inside that directory, like the -Fd-less case below, so the
                // program database cannot be tracked as a per-compilation
                // artifact.
                if p.as_os_str().to_string_lossy().ends_with(['\\', '/']) {
                    cannot_cache!("shared pdb");
                }
                // Append the default .pdb prefix if none was given, like how MSVC does.
                let path = if p.extension().is_none() {
                    let mut path = p;
                    path.set_extension("pdb");
                    path
                } else {
                    p
                };

                outputs.insert(
                    "pdb",
                    ArtifactDescriptor {
                        path,
                        optional: false,
                    },
                )
            }
            None => {
                // -Zi and -ZI without -Fd defaults to vcxxx.pdb (where xxx depends on the
                // MSVC version), and that's used for all compilations with the same
                // working directory. We can't cache such a pdb.
                cannot_cache!("shared pdb");
            }
        };
    }

    CompilerArguments::Ok(ParsedArguments {
        input: input.into(),
        double_dash_input,
        language,
        compilation_flag,
        depfile,
        outputs,
        dependency_args,
        preprocessor_args,
        common_args,
        arch_args: vec![],
        unhashed_args,
        extra_dist_files: vec![],
        extra_hash_files,
        named_module_files: Vec::new(),
        uses_external_assembler: false,
        msvc_show_includes: show_includes,
        msvc_explicit_language: explicit_language.is_some(),
        profile_generate,
        // FIXME: implement color_mode for msvc.
        color_mode: ColorMode::Auto,
    })
}

// Canonicalization uses the standard library's checked Windows handle API;
// only recognized absolute disk/UNC prefixes are converted to depfile syntax.
#[cfg(any(windows, test))]
fn normalize_windows_final_path(path: &str) -> Option<String> {
    use typed_path::{Utf8WindowsComponent, Utf8WindowsPath, Utf8WindowsPrefix};

    let typed = Utf8WindowsPath::new(path);
    if path.contains('\0') || !typed.is_absolute() {
        return None;
    }
    let Utf8WindowsComponent::Prefix(prefix) = typed.components().next()? else {
        return None;
    };
    let suffix = path.strip_prefix(prefix.as_str())?.replace('\\', "/");
    match prefix.kind() {
        Utf8WindowsPrefix::Disk(drive) | Utf8WindowsPrefix::VerbatimDisk(drive)
            if suffix.starts_with('/') =>
        {
            Some(format!("{drive}:{suffix}"))
        }
        Utf8WindowsPrefix::UNC(server, share) | Utf8WindowsPrefix::VerbatimUNC(server, share)
            if !server.is_empty() && !share.is_empty() =>
        {
            Some(format!("//{server}/{share}{suffix}"))
        }
        _ => None,
    }
}

#[cfg(windows)]
fn normpath(path: &str) -> String {
    std::fs::canonicalize(path)
        .ok()
        .and_then(|resolved| normalize_windows_final_path(resolved.to_str()?))
        .unwrap_or_else(|| path.replace('\\', "/"))
}

#[cfg(not(windows))]
fn normpath(path: &str) -> String {
    path.to_owned()
}

// An input given with /Tc or /Tp has to keep the flag attached, otherwise
// cl.exe falls back to guessing the language from the extension.
fn msvc_input_arg(parsed_args: &ParsedArguments, input: &OsStr) -> OsString {
    let mut arg = OsString::new();
    if parsed_args.msvc_explicit_language {
        match parsed_args.language {
            Language::C => arg.push("-Tc"),
            Language::Cxx => arg.push("-Tp"),
            _ => {}
        }
    }
    arg.push(input);
    arg
}

fn preprocessing_arguments(
    parsed_args: &ParsedArguments,
    mode: PreprocessMode,
    is_clang: bool,
) -> Vec<OsString> {
    let mut args = vec![
        if mode.preserves_locations(parsed_args.profile_generate) {
            "-E".into()
        } else {
            "-EP".into()
        },
        "-nologo".into(),
    ];
    args.extend(parsed_args.preprocessor_args.iter().cloned());
    args.extend(parsed_args.dependency_args.iter().cloned());
    args.extend(parsed_args.common_args.iter().cloned());
    if is_clang {
        if parsed_args.depfile.is_some() && !parsed_args.msvc_show_includes {
            args.push("-showIncludes".into());
        }
    } else {
        if let Some(depfile) = &parsed_args.depfile {
            args.extend(["/sourceDependencies".into(), depfile.as_os_str().to_owned()]);
        }
        args.push("/WX-".into());
    }
    if parsed_args.double_dash_input {
        args.push("--".into());
    }
    args.push(msvc_input_arg(parsed_args, parsed_args.input.as_os_str()));
    args
}

pub fn preprocess_cmd<T: RunCommand>(
    cmd: &mut T,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    mode: PreprocessMode,
    is_clang: bool,
) {
    cmd.args(&preprocessing_arguments(parsed_args, mode, is_clang))
        .env_clear()
        .envs(
            env_vars
                .iter()
                .filter(|(name, _)| !cl_environment_name(name))
                .cloned(),
        )
        .current_dir(cwd);
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn trace_source_preprocessing(
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    environment: &[(OsString, OsString)],
    includes_prefix: &str,
) -> Result<(process::Output, super::discovery::DiscoveryPaths)> {
    let private = tempfile::tempdir()?;
    let excluded = parsed_args
        .outputs
        .values()
        .map(|output| cwd.join(&output.path))
        .collect();
    let mut environment: std::collections::BTreeMap<_, _> = environment
        .iter()
        .filter(|(name, _)| !cl_environment_name(name))
        .cloned()
        .collect();
    environment.insert("TMPDIR".into(), private.path().as_os_str().to_owned());
    // This is the identity observation, not the actual compilation.
    environment.insert("SOURCE_DATE_EPOCH".into(), "0".into());
    let args = preprocessing_arguments(parsed_args, PreprocessMode::PreserveSourceLocations, true);
    let interval = crate::server::activity::TraceInterval::new(
        crate::server::activity::IntervalKind::CPreprocessor,
    );
    let (output, mut paths) = super::discovery::DiscoveryPaths::query_native(
        executable,
        &args,
        cwd,
        &environment,
        private.path(),
        &excluded,
        None,
        crate::build_runtime::DiscoveryMode::NormalizeAndObserve,
    )?;
    drop(interval);
    paths.files.insert(cwd.join(&parsed_args.input));
    let output = if output.status.success() {
        process_preprocessor_output(output, parsed_args, cwd, includes_prefix)?
    } else {
        output
    };
    Ok((output, paths))
}

pub struct MsvcPreprocessConfig<'a> {
    pub includes_prefix: &'a str,
    pub is_clang: bool,
}

pub async fn preprocess<T>(
    creator: &T,
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    mode: PreprocessMode,
    config: MsvcPreprocessConfig<'_>,
) -> Result<process::Output>
where
    T: CommandCreatorSync,
{
    let MsvcPreprocessConfig {
        includes_prefix,
        is_clang,
    } = config;
    let mut cmd = creator.clone().new_command_sync(executable);
    preprocess_cmd(&mut cmd, parsed_args, cwd, env_vars, mode, is_clang);

    if log_enabled!(Debug) {
        debug!("preprocess: {cmd:?}");
    }

    let parsed_args = parsed_args.clone();
    let includes_prefix = includes_prefix.to_string();
    let cwd = cwd.to_owned();

    let output = run_input_output(cmd, None).await?;

    if !is_clang {
        return Ok(output);
    }

    process_preprocessor_output(output, &parsed_args, &cwd, &includes_prefix)
}

fn process_preprocessor_output(
    output: process::Output,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    includes_prefix: &str,
) -> Result<process::Output> {
    if let (Some(obj), Some(depfile)) = (parsed_args.outputs.get("obj"), &parsed_args.depfile) {
        let objfile = &obj.path;
        let f = File::create(cwd.join(depfile))?;
        let mut f = BufWriter::new(f);

        encode_path(&mut f, objfile).with_context(|| {
            format!(
                "Couldn't encode objfile filename: '{}'",
                crate::util::debug_display(objfile)
            )
        })?;
        write!(f, ": ")?;
        encode_path(&mut f, &parsed_args.input).with_context(|| {
            format!(
                "Couldn't encode input filename: '{}'",
                crate::util::debug_display(objfile)
            )
        })?;
        write!(f, " ")?;
        let process::Output {
            status,
            stdout,
            stderr: stderr_bytes,
        } = output;
        let stderr =
            from_local_codepage(&stderr_bytes).context("Failed to convert preprocessor stderr")?;
        let mut deps = HashSet::new();
        let mut stderr_bytes = vec![];
        for line in stderr.lines() {
            if let Some(dependency) = line.strip_prefix(includes_prefix) {
                let dep = normpath(dependency.trim());
                trace!("included: {dep}");
                if deps.insert(dep.clone()) && !dep.contains(' ') {
                    write!(f, "{dep} ")?;
                }
                if !parsed_args.msvc_show_includes {
                    continue;
                }
            }
            stderr_bytes.extend_from_slice(line.as_bytes());
            stderr_bytes.push(b'\n');
        }
        writeln!(f)?;
        // Write extra rules for each dependency to handle
        // removed files.
        encode_path(&mut f, &parsed_args.input).with_context(|| {
            format!(
                "Couldn't encode filename: '{}'",
                crate::util::debug_display(&parsed_args.input)
            )
        })?;
        writeln!(f, ":")?;
        let mut sorted = deps.into_iter().collect::<Vec<_>>();
        sorted.sort();
        for dep in sorted {
            if !dep.contains(' ') {
                writeln!(f, "{dep}:")?;
            }
        }
        Ok(process::Output {
            status,
            stdout,
            stderr: stderr_bytes,
        })
    } else {
        Ok(output)
    }
}

fn generate_native_command(context: CCompileContext<'_>) -> Result<crate::compiler::NativeCommand> {
    let parsed_args = context.parsed_args;
    let cwd = context.cwd;
    trace!("compile");
    let out_file = match parsed_args.outputs.get("obj") {
        Some(obj) => &obj.path,
        None => bail!("Missing object file output"),
    };

    anyhow::ensure!(
        !parsed_args
            .outputs
            .get("pdb")
            .is_some_and(|pdb| cwd.join(&pdb.path).exists()),
        "existing PDB may be shared with another compilation"
    );
    let CCompileContext {
        path_transformer,
        executable,
        env_vars,
        ..
    } = context;
    let command = (|| {
        // http://releases.llvm.org/6.0.0/tools/clang/docs/UsersManual.html#clang-cl
        // TODO: Use /T... for language?
        let mut fo = String::from("-Fo");
        fo.push_str(&path_transformer.as_dist(out_file)?);

        let mut arguments: Vec<String> =
            vec![parsed_args.compilation_flag.clone().into_string().ok()?, fo];
        // It's important to avoid preprocessor_args because of things like /FI which
        // forcibly includes another file. This does mean we're potentially vulnerable
        // to misidentification of flags like -DYNAMICBASE (though in that specific
        // case we're safe as it only applies to link time, which sccache avoids).
        if context.native_source {
            arguments.extend(dist::osstrings_to_strings(&parsed_args.preprocessor_args)?);
        }
        arguments.extend(dist::osstrings_to_strings(&parsed_args.common_args)?);

        if parsed_args.double_dash_input {
            arguments.push("--".into());
        }
        let input = path_transformer.as_dist(&parsed_args.input)?;
        arguments.push(
            msvc_input_arg(parsed_args, input.as_ref())
                .into_string()
                .ok()?,
        );

        Some(crate::compiler::NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: path_transformer.as_dist(executable)?,
            arguments,
            env_vars: dist::osstring_tuples_to_strings(
                &env_vars
                    .iter()
                    .filter(|(name, _)| !cl_environment_name(name))
                    .cloned()
                    .collect::<Vec<_>>(),
            )?,
            cwd: path_transformer.as_dist(cwd)?,
        })
    })();

    command
        .context("compiler arguments cannot be represented in native worker paths or environment")
}

/// Iterator that expands @response files in-place.
///
/// According to MSDN [1], @file means:
///
/// ```text
///   A text file containing compiler commands.
///
///   A response file can contain any commands that you would specify on the
///   command line. This can be useful if your command-line arguments exceed
///   127 characters.
///
///   It is not possible to specify the @ option from within a response file.
///   That is, a response file cannot embed another response file.
///
///   From the command line you can specify as many response file options (for
///   example, @respfile.1 @respfile.2) as you want.
/// ```
///
/// Per Microsoft [2], response files are used by `MSBuild`:
///
/// ```text
///   Response (.rsp) files are text files that contain MSBuild.exe
///   command-line switches. Each switch can be on a separate line or all
///   switches can be on one line. Comment lines are prefaced with a # symbol.
///   The @ switch is used to pass another response file to MSBuild.exe.
///
///   The autoresponse file is a special .rsp file that MSBuild.exe automatically
///   uses when building a project. This file, MSBuild.rsp, must be in the same
///   directory as MSBuild.exe, otherwise it will not be found. You can edit
///   this file to specify default command-line switches to MSBuild.exe.
///   For example, if you use the same logger every time you build a project,
///   you can add the -logger switch to MSBuild.rsp, and MSBuild.exe will
///   use the logger every time a project is built.
/// ```
///
/// Note that, in order to conform to the spec, response files are not
/// recursively expanded.
///
/// [1]: https://docs.microsoft.com/en-us/cpp/build/reference/at-specify-a-compiler-response-file
/// [2]: https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild-response-files?view=vs-2019
struct ExpandIncludeFile<'a> {
    cwd: &'a Path,
    /// Arguments provided during initialization, which may include response-file directives (@).
    /// Order is reversed from the iterator provided,
    /// so they can be visited in front-to-back order by popping from the end.
    args: Vec<OsString>,
    /// Arguments found in provided response-files.
    /// These are also reversed compared to the order in the response file,
    /// so they can be visited in front-to-back order by popping from the end.
    stack: Vec<OsString>,
    budget: super::response_files::ResponseBudget,
}

impl<'a> ExpandIncludeFile<'a> {
    pub fn new(cwd: &'a Path, args: &[OsString]) -> Self {
        ExpandIncludeFile {
            // Reverse the provided iterator so we can pop from end to visit in the original order.
            args: args
                .iter()
                .rev()
                .map(std::borrow::ToOwned::to_owned)
                .collect(),
            stack: Vec::new(),
            budget: super::response_files::ResponseBudget::default(),
            cwd,
        }
    }
}

impl Iterator for ExpandIncludeFile<'_> {
    type Item = OsString;

    fn next(&mut self) -> Option<OsString> {
        loop {
            // Visit all arguments found in the most recently read response file.
            // Since response files are not recursive, we do not need to worry
            // about these containing additional @ directives.
            if let Some(response_file_arg) = self.stack.pop() {
                return Some(response_file_arg);
            }

            // Visit the next argument provided by the original command iterator.
            let arg = self.args.pop()?;
            let Some(file_arg) = arg.split_prefix("@") else {
                return Some(arg);
            };
            let file_path = self.cwd.join(file_arg);
            // Read the contents of the response file, accounting for non-utf8 encodings.
            let content = match self
                .budget
                .read(&file_path)
                .and_then(|bytes| decode_response_text(&bytes).map_err(Into::into))
            {
                Ok(content) => content,
                Err(err) => {
                    debug!("failed to read @-file `{}`: {err}", file_path.display());
                    // If we failed to read the file content, return the original arg (including the `@` directive).
                    return Some(arg);
                }
            };

            trace!(
                "Expanded response file {} to {content:?}",
                crate::util::debug_display(&file_path)
            );

            // Parse the response file contents, taking into account quote-wrapped strings and new-line separators.
            // Special implementation to account for MSVC response file format.
            let response_args = match self
                .budget
                .collect_arguments(SplitMsvcResponseFileArgs::from(&content).map(OsString::from))
            {
                Ok(arguments) => arguments,
                Err(error) => {
                    debug!(
                        "failed to expand @-file `{}`: {error:#}",
                        file_path.display()
                    );
                    return Some(arg);
                }
            };
            // Pump arguments back to the stack in reverse order.
            self.stack.extend(response_args.into_iter().rev());
        }
    }
}

/// Decode BOM-marked UTF-8/UTF-16, otherwise use Windows-1252.
fn decode_response_text(bytes: &[u8]) -> io::Result<String> {
    let (result, _, has_error) = encoding_rs::WINDOWS_1252.decode(bytes);

    if has_error {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "failed to decode text",
        ))
    } else {
        Ok(result.to_string())
    }
}

/// An iterator over the arguments in a Windows command line.
///
/// This produces results identical to `CommandLineToArgvW` except in the
/// following cases:
///
///  1. When passed an empty string, `CommandLineToArgvW` returns the path to the
///     current executable file. Here, the iterator will simply be empty.
///  2. `CommandLineToArgvW` interprets the first argument differently than the
///     rest. Here, all arguments are treated in identical fashion.
///
/// Parsing rules:
///
///  - Arguments are delimited by whitespace (either a space or tab).
///  - A string surrounded by double quotes is interpreted as a single argument.
///  - Backslashes are interpreted literally unless followed by a double quote.
///  - 2n backslashes followed by a double quote reduce to n backslashes and we
///    enter the "in quote" state.
///  - 2n+1 backslashes followed by a double quote reduces to n backslashes,
///    we do *not* enter the "in quote" state, and the double quote is
///    interpreted literally.
///
/// References:
///  - <https://msdn.microsoft.com/en-us/library/windows/desktop/bb776391(v=vs.85).aspx>
///  - <https://msdn.microsoft.com/en-us/library/windows/desktop/17w5ykft(v=vs.85).aspx>
#[derive(Clone, Debug)]
struct SplitMsvcResponseFileArgs<'a> {
    /// String slice of the file content that is being parsed.
    /// Slice is mutated as this iterator is executed.
    file_content: &'a str,
}

impl<'a, T> From<&'a T> for SplitMsvcResponseFileArgs<'a>
where
    T: AsRef<str> + 'static,
{
    fn from(file_content: &'a T) -> Self {
        Self {
            file_content: file_content.as_ref(),
        }
    }
}

impl SplitMsvcResponseFileArgs<'_> {
    /// Appends backslashes to `target` by decrementing `count`.
    /// If `step` is >1, then `count` is decremented by `step`, resulting in 1 backslash appended for every `step`.
    fn append_backslashes_to(target: &mut String, count: &mut usize, step: usize) {
        while *count >= step {
            target.push('\\');
            *count -= step;
        }
    }
}

impl Iterator for SplitMsvcResponseFileArgs<'_> {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        let mut in_quotes = false;
        let mut backslash_count: usize = 0;

        // Strip any leading whitespace before relevant characters
        let is_whitespace = |c| matches!(c, ' ' | '\t' | '\n' | '\r');
        self.file_content = self.file_content.trim_start_matches(is_whitespace);

        if self.file_content.is_empty() {
            return None;
        }

        // The argument string to return, built by analyzing the current slice in the iterator.
        let mut arg = String::new();
        // All characters still in the string slice. Will be mutated by consuming
        // values until the current arg is built.
        let mut chars = self.file_content.chars();
        // Build the argument by evaluating each character in the string slice.
        for c in &mut chars {
            match c {
                // In order to handle the escape character based on the char(s) which come after it,
                // they are counted instead of appended literally, until a non-backslash character is encountered.
                '\\' => backslash_count += 1,
                // Either starting or ending a quoted argument, or appending a literal character (if the quote was escaped).
                '"' => {
                    // Only append half the number of backslashes encountered, because this is an escaped string.
                    // This will reduce `backslash_count` to either 0 or 1.
                    Self::append_backslashes_to(&mut arg, &mut backslash_count, 2);
                    if backslash_count == 0 {
                        in_quotes = !in_quotes;
                    } else {
                        backslash_count = 0;
                        arg.push('"');
                    }
                }
                // If whitespace is encountered, only preserve it if we are currently in quotes.
                // Otherwise it marks the end of the current argument.
                ' ' | '\t' | '\n' | '\r' => {
                    Self::append_backslashes_to(&mut arg, &mut backslash_count, 1);
                    // If not in a quoted string, then this is the end of the argument.
                    if !in_quotes {
                        break;
                    }
                    // Otherwise, the whitespace must be preserved in the argument.
                    arg.push(c);
                }
                // All other characters treated as is
                _ => {
                    Self::append_backslashes_to(&mut arg, &mut backslash_count, 1);
                    arg.push(c);
                }
            }
        }

        // Flush any backslashes at the end of the string.
        Self::append_backslashes_to(&mut arg, &mut backslash_count, 1);
        // Save the current remaining characters for the next step in the iterator.
        self.file_content = chars.as_str();

        Some(arg)
    }
}

#[cfg(test)]
mod test {
    use std::str::FromStr;

    use super::*;
    use crate::compiler::*;
    use crate::mock_command::*;
    use crate::test::utils::*;

    macro_rules! oarray {
        ($($value:expr),* $(,)?) => { [$(OsString::from($value)),*] };
    }

    fn parse_arguments(arguments: &[OsString]) -> CompilerArguments<ParsedArguments> {
        super::parse_arguments(arguments, &std::env::current_dir().unwrap(), false, &[])
    }

    fn parse_arguments_clang(arguments: &[OsString]) -> CompilerArguments<ParsedArguments> {
        super::parse_arguments(arguments, &std::env::current_dir().unwrap(), true, &[])
    }

    #[test]
    fn windows_final_path_normalizes_only_valid_disk_and_unc_roots() {
        for (path, expected) in [
            (r"\\?\C:\dir\café.h", "C:/dir/café.h"),
            (r"C:\dir\café.h", "C:/dir/café.h"),
            (
                r"\\?\UNC\server\share\include\file.h",
                "//server/share/include/file.h",
            ),
            (r"\\server\share\file.h", "//server/share/file.h"),
        ] {
            assert_eq!(
                normalize_windows_final_path(path).as_deref(),
                Some(expected),
                "{path}"
            );
        }
        for invalid in [
            "",
            "C:",
            "C:relative",
            r"\\?\",
            r"\\?\C:",
            r"\\?\UNC\server",
            r"\\.\COM1",
            r"\\?\Volume{guid}\file.h",
            "C:\\bad\0path",
        ] {
            assert!(
                normalize_windows_final_path(invalid).is_none(),
                "{invalid:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_final_path_resolves_real_unicode_file() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("café.h");
        File::create(&path)?;
        let input = path.to_str().context("test path not UTF-8")?;
        let normalized = normpath(input);
        assert!(normalized.ends_with("/café.h"));
        assert!(!normalized.starts_with("//?/"));
        assert!(Path::new(&normalized).is_file());
        Ok(())
    }

    #[test]
    fn test_detect_showincludes_prefix() {
        drop(env_logger::try_init());
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();
        let f = TestFixture::new();
        let srcfile = f.touch("test.h").unwrap();
        let mut s = srcfile.to_str().unwrap();
        if s.starts_with("\\\\?\\") {
            s = &s[4..];
        }
        let stderr = format!("blah: {s}\r\n");
        let stdout = String::from("some\r\nstdout\r\n");
        next_command(&creator, Ok(MockChild::new(exit_status(0), stdout, stderr)));
        assert_eq!(
            "blah: ",
            detect_showincludes_prefix(&creator, "cl.exe".as_ref(), false, Vec::new(), &pool)
                .wait()
                .unwrap()
        );
    }

    #[test]
    fn test_parse_arguments_simple() {
        for flag in ["-c", "/c"] {
            let args = ovec![flag, "foo.c", "-Fofoo.obj"];
            let ParsedArguments {
                input,
                language,
                compilation_flag,
                outputs,
                preprocessor_args,
                msvc_show_includes,
                common_args,
                ..
            } = match parse_arguments(&args) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {o:?}"),
            };
            assert_eq!(Some("foo.c"), input.to_str());
            assert_eq!(Language::C, language);
            assert_eq!(Some(flag), compilation_flag.to_str());
            assert_map_contains!(
                outputs,
                (
                    "obj",
                    ArtifactDescriptor {
                        path: PathBuf::from("foo.obj"),
                        optional: false
                    }
                )
            );
            assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
            assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
            assert!(!msvc_show_includes);
        }
    }

    #[test]
    fn test_cpp_parse_arguments_collects_type_library_headers() {
        let args = ovec!["-c", "foo.cpp", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            ..
        } = match parse_arguments(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.cpp"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            ),
            (
                "tlh",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.tlh"),
                    optional: true
                }
            ),
            (
                "tli",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.tli"),
                    optional: true
                }
            )
        );
    }

    #[test]
    fn test_c_parse_arguments_does_not_collect_type_library_headers() {
        let args = ovec!["-c", "foo.c", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            ..
        } = match parse_arguments(&args) {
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
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
    }

    #[test]
    fn test_parse_arguments_default_name() {
        for args in [ovec!["-c", "foo.c"], ovec!["-c", "foo.c", "/Fofoo.obj"]] {
            let ParsedArguments {
                input,
                language,
                outputs,
                preprocessor_args,
                msvc_show_includes,
                common_args,
                ..
            } = match parse_arguments(&args) {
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
                        path: PathBuf::from("foo.obj"),
                        optional: false
                    }
                )
            );
            assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
            assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
            assert!(!msvc_show_includes);
        }
    }

    #[test]
    fn test_parse_arguments_explicit_language_input() {
        for (args, expected_input, expected_language) in [
            (ovec!["-c", "-Tp", "foo.cc"], "foo.cc", Language::Cxx),
            (ovec!["/c", "/Tp", "foo.cc"], "foo.cc", Language::Cxx),
            (ovec!["-c", "-Tpfoo.cc"], "foo.cc", Language::Cxx),
            (ovec!["/c", "/Tpsrc/foo.cpp"], "src/foo.cpp", Language::Cxx),
            (ovec!["-c", "-Tp", "foo.c"], "foo.c", Language::Cxx),
            (ovec!["-c", "-Tc", "foo.cpp"], "foo.cpp", Language::C),
            (ovec!["/c", "/Tcfoo.cpp"], "foo.cpp", Language::C),
            (ovec!["-c", "-Tcfoo.inc"], "foo.inc", Language::C),
        ] {
            let ParsedArguments {
                input,
                language,
                common_args,
                ..
            } = match parse_arguments(&args) {
                CompilerArguments::Ok(parsed) => parsed,
                o => panic!("Got unexpected parse result for {args:?}: {o:?}"),
            };
            assert_eq!(Some(expected_input), input.to_str(), "{args:?}");
            assert_eq!(expected_language, language, "{args:?}");
            assert!(common_args.is_empty(), "{args:?}");
        }
    }

    #[test]
    fn test_parse_arguments_explicit_language_input_not_cacheable() {
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_arguments(&oarray!["-c", "-Tp", "foo.cc", "bar.c"])
        );
        assert_eq!(
            CompilerArguments::CannotCache("no input file", None),
            parse_arguments(&oarray!["-c", "-Tp"])
        );
    }

    #[test]
    fn test_parse_arguments_double_dash() {
        let args = ovec!["-c", "-Fofoo.obj", "--", "foo.c"];
        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        // MSVC doesn't support double dashes. If we got one, we'll pass them
        // through to MSVC for it to error out.
        assert!(!double_dash_input);
        assert_eq!(ovec!["--"], common_args);

        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments_clang(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert!(double_dash_input);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);

        let args = ovec!["-c", "-Fofoo.obj", "foo.c", "--"];
        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments_clang(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        // Double dash after input file is ignored.
        assert!(!double_dash_input);
        assert_eq!(common_args, [] as [std::ffi::OsString; 0]);

        let args = ovec!["-c", "-Fofoo.obj", "foo.c", "--", "bar.c"];
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_arguments_clang(&args)
        );

        let args = ovec!["-c", "-Fofoo.obj", "foo.c", "--", "-fPIC"];
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"-fPIC\"]".to_string())),
            parse_arguments_clang(&args)
        );
    }

    #[test]
    fn parse_deps_arguments() {
        let arg_sets = vec![
            ovec!["-c", "foo.c", "/Fofoo.obj", "/depsfoo.obj.json"],
            ovec![
                "-c",
                "foo.c",
                "/Fofoo.obj",
                "/sourceDependenciesfoo.obj.json"
            ],
            ovec![
                "-c",
                "foo.c",
                "/Fofoo.obj",
                "/sourceDependencies",
                "foo.obj.json"
            ],
        ];

        for args in arg_sets {
            let ParsedArguments {
                input,
                language,
                outputs,
                preprocessor_args,
                msvc_show_includes,
                common_args,
                depfile,
                ..
            } = match parse_arguments(&args) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {o:?}"),
            };
            assert_eq!(Some("foo.c"), input.to_str());
            assert_eq!(Language::C, language);
            assert_eq!(Some(PathBuf::from_str("foo.obj.json").unwrap()), depfile);
            assert_map_contains!(
                outputs,
                (
                    "obj",
                    ArtifactDescriptor {
                        path: PathBuf::from("foo.obj"),
                        optional: false
                    }
                )
            );
            assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
            assert_eq!(common_args, [] as [std::ffi::OsString; 0]);
            assert!(!msvc_show_includes);
        }
    }

    #[test]
    fn test_parse_arguments_clang_profile_use() {
        let cwd = std::env::current_dir().unwrap();
        for flag in ["-fprofile-instr-use", "-fprofile-use"] {
            let option = format!("{flag}=profile.profdata");
            let args = ovec!["-c", "foo.c", option.clone()];
            let parsed = match parse_arguments_clang(&args) {
                CompilerArguments::Ok(parsed) => parsed,
                other => panic!("Unexpected parse result: {other:?}"),
            };
            assert_eq!(parsed.common_args, ovec![option]);
            assert_eq!(parsed.extra_hash_files, vec![cwd.join("profile.profdata")]);
            assert!(matches!(
                parse_arguments(&args),
                CompilerArguments::CannotCache(..)
            ));
        }
    }

    #[test]
    fn test_parse_arguments_clang_passthrough() {
        let args = ovec![
            "-Fohost_dictionary.obj",
            "-c",
            "-Xclang",
            "-MP",
            "-Xclang",
            "-dependency-file",
            "-Xclang",
            ".deps/host_dictionary.obj.pp",
            "-Xclang",
            "-MT",
            "-Xclang",
            "host_dictionary.obj",
            "-clang:-fprofile-generate",
            "-clang:-fprofile-use=xyz.profdata",
            "dictionary.c"
        ];
        let ParsedArguments {
            dependency_args,
            preprocessor_args,
            common_args,
            profile_generate,
            extra_hash_files,
            ..
        } = match parse_arguments(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert!(profile_generate);
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(
            dependency_args,
            ovec!(
                "-Xclang",
                "-MP",
                "-Xclang",
                "-dependency-file",
                "-Xclang",
                ".deps/host_dictionary.obj.pp",
                "-Xclang",
                "-MT",
                "-Xclang",
                "host_dictionary.obj"
            )
        );
        assert_eq!(
            common_args,
            ovec!(
                "-clang:-fprofile-generate",
                "-clang:-fprofile-use=xyz.profdata"
            )
        );
        assert_eq!(
            extra_hash_files,
            ovec!(std::env::current_dir().unwrap().join("xyz.profdata"))
        );
    }

    #[test]
    fn test_parse_arguments_extra() {
        let args = ovec!["-c", "foo.c", "-foo", "-Fofoo.obj", "-bar"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(&args) {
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
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(common_args, ovec!["-foo", "-bar"]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_values() {
        let args = ovec![
            "-c",
            "foo.c",
            "-FI",
            "file",
            "-imsvc",
            "/a/b/c",
            "-Fofoo.obj",
            "/showIncludes",
            "/winsysroot../../some/dir"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            dependency_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(&args) {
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
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, ovec!["-FIfile", "-imsvc/a/b/c"]);
        assert_eq!(dependency_args, ovec!["/showIncludes"]);
        assert_eq!(common_args, ovec!["/winsysroot../../some/dir"]);
        assert!(msvc_show_includes);
    }

    #[cfg(windows)]
    fn assert_trailing_output_file(
        compilation_flag: &str,
        input_file: &str,
        output_arg: &str,
        expected_output: &str,
    ) {
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(&oarray![compilation_flag, input_file, output_arg]) {
            CompilerArguments::Ok(args) => args,
            other => panic!("Got unexpected parse result: {other:?}"),
        };
        assert_eq!(Some(input_file), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from(expected_output),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    #[cfg(windows)]
    fn parse_argument_output_file_trailing_backslash() {
        assert_trailing_output_file(
            "-c",
            "foo.c",
            "/Fomyrelease\\folder\\",
            "myrelease/folder/foo.obj",
        );
    }

    #[test]
    #[cfg(windows)]
    fn parse_argument_output_file_trailing_slash_multi_extension() {
        assert_trailing_output_file(
            "/c",
            "foo.pb.c",
            "-Fomyrelease\\folder/",
            "myrelease/folder/foo.pb.obj",
        );
    }

    // All PDB variants must preserve the same compiler arguments and produce
    // both the object and PDB cache artifacts; only the PDB path varies.
    fn assert_pdb_outputs(fd_arg: &str, expected_path: &str) {
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(&oarray!["-c", "foo.c", "-Zi", fd_arg, "-Fofoo.obj"]) {
            CompilerArguments::Ok(args) => args,
            other => panic!("Got unexpected parse result: {other:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            ),
            (
                "pdb",
                ArtifactDescriptor {
                    path: PathBuf::from(expected_path),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(common_args, ovec!["-Zi", fd_arg]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_pdb() {
        assert_pdb_outputs("-Fdfoo.pdb", "foo.pdb");
    }

    #[test]
    fn test_parse_arguments_pdb_no_extension() {
        // The .pdb extension is added when /Fd lacks an extension.
        assert_pdb_outputs("-Fdfoo", "foo.pdb");
    }

    #[test]
    fn test_parse_arguments_pdb_with_extension() {
        // The .pdb extension must not be duplicated.
        assert_pdb_outputs("-Fdfoo.pdb", "foo.pdb");
    }

    #[test]
    fn test_parse_arguments_pdb_custom_extension() {
        // Custom extensions must be preserved.
        assert_pdb_outputs("-Fdfoo.db", "foo.db");
    }

    #[test]
    fn test_parse_arguments_pdb_path_with_extension() {
        // The .pdb extension applies to the basename within a directory.
        assert_pdb_outputs("-Fdoutput/foo", "output/foo.pdb");
    }

    #[test]
    fn test_parse_arguments_pdb_custom_extension_in_directory() {
        assert_pdb_outputs("-Fdoutput/foo.db", "output/foo.db");
    }

    #[test]
    fn test_parse_arguments_external_include() {
        // Parsing -external:I relies on -experimental:external being parsed
        // and placed into common_args.
        let args = ovec![
            "-c",
            "foo.c",
            "-Fofoo.obj",
            "-experimental:external",
            "-external:templates-",
            "-external:I",
            "path/to/system/includes"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(&args) {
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
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
        assert_eq!(1, outputs.len());
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(
            common_args,
            ovec![
                "-experimental:external",
                "-external:templates-",
                "-external:I",
                "path/to/system/includes"
            ]
        );
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_external_warning_suppression_forward_slashes() {
        // Parsing /external:W relies on /experimental:external being parsed
        // and placed into common_args.
        for n in 0..5 {
            let args = ovec![
                "-c",
                "foo.c",
                "/Fofoo.obj",
                "/experimental:external",
                format!("/external:W{}", n)
            ];
            let ParsedArguments {
                input,
                language,
                outputs,
                preprocessor_args,
                msvc_show_includes,
                common_args,
                ..
            } = match parse_arguments(&args) {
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
                        path: PathBuf::from("foo.obj"),
                        optional: false
                    }
                )
            );
            assert_eq!(1, outputs.len());
            assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
            assert_eq!(
                common_args,
                ovec!["/experimental:external", format!("/external:W{n}")]
            );
            assert!(!msvc_show_includes);
        }
    }

    #[test]
    fn test_parse_arguments_feature() {
        for flag in ["/feature:rcpc", "/openmp:llvm"] {
            let args = ovec![flag, "-c", "foo.c", "/Fofoo.obj"];
            let ParsedArguments {
                input,
                language,
                outputs,
                preprocessor_args,
                common_args,
                ..
            } = match parse_arguments(&args) {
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
                        path: PathBuf::from("foo.obj"),
                        optional: false,
                    }
                )
            );
            assert_eq!(1, outputs.len());
            assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
            assert_eq!(common_args, ovec![flag]);
        }
    }

    #[test]
    fn test_parse_arguments_empty_args() {
        assert_eq!(CompilerArguments::NotCompilation, parse_arguments(&[]));
    }

    #[test]
    fn test_parse_arguments_not_compile() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_arguments(&oarray!["-Fofoo", "foo.c"])
        );
    }

    #[test]
    fn test_parse_arguments_passthrough() {
        let args = ovec![
            "-Oy",
            "-Qpar",
            "-Qpar-",
            "-Gw",
            "/arm64EC",
            "/fastfail",
            "/d1nodatetime",
            "/d20bforceinline",
            "-EHa",
            "-await:strict",
            "/YI",
            "-Y-",
            "/YI-",
            "-Zf",
            "-Fmdictionary-map",
            "-c",
            "-Fohost_dictionary.obj",
            "dictionary.c"
        ];
        let ParsedArguments {
            input,
            common_args,
            dependency_args,
            preprocessor_args,
            ..
        } = match parse_arguments(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("dictionary.c"), input.to_str());
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(dependency_args, [] as [std::ffi::OsString; 0]);
        assert_ne!(common_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(
            common_args,
            ovec!(
                "-Oy",
                "-Qpar",
                "-Qpar-",
                "-Gw",
                "/arm64EC",
                "/fastfail",
                "/d1nodatetime",
                "/d20bforceinline",
                "-EHa",
                "-await:strict",
                "/YI",
                "-Y-",
                "/YI-",
                "-Zf",
                "-Fmdictionary-map"
            )
        );
    }

    #[test]
    fn test_parse_arguments_passthrough_additional() {
        let args = ovec![
            "-GX-",
            "-Gu",
            "-Gu-",
            "-LN",
            "-PD",
            "-PH",
            "-Qpar-report:1",
            "-Qpar-report:2",
            "-Qspectre-",
            "-external:templates-",
            "-forceInterlockedFunctions",
            "-forceInterlockedFunctions-",
            "-fpcvt:IA",
            "/fpcvt:BC",
            "-guard:ehcont",
            "/guard:ehcont-",
            "-jumptablerdata",
            "-options:strict",
            "-presetPadding",
            "-vlen",
            "-vlen=256",
            "-volatileMetadata",
            "-volatileMetadata-",
            "-c",
            "-Fofoo.obj",
            "foo.c"
        ];
        let ParsedArguments {
            input,
            common_args,
            dependency_args,
            preprocessor_args,
            ..
        } = match parse_arguments(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(preprocessor_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(dependency_args, [] as [std::ffi::OsString; 0]);
        assert_eq!(
            common_args,
            ovec!(
                "-GX-",
                "-Gu",
                "-Gu-",
                "-LN",
                "-PD",
                "-PH",
                "-Qpar-report:1",
                "-Qpar-report:2",
                "-Qspectre-",
                "-external:templates-",
                "-forceInterlockedFunctions",
                "-forceInterlockedFunctions-",
                "-fpcvt:IA",
                "/fpcvt:BC",
                "-guard:ehcont",
                "/guard:ehcont-",
                "-jumptablerdata",
                "-options:strict",
                "-presetPadding",
                "-vlen",
                "-vlen=256",
                "-volatileMetadata",
                "-volatileMetadata-"
            )
        );
    }

    #[test]
    fn test_parse_arguments_dynamicdeopt() {
        assert_eq!(
            CompilerArguments::CannotCache("-dynamicdeopt", None),
            parse_arguments(&oarray!["-c", "foo.c", "-Fofoo.obj", "-dynamicdeopt"])
        );
    }

    #[test]
    fn test_parse_arguments_dynamicdeopt_suffix() {
        assert_eq!(
            CompilerArguments::CannotCache("-dynamicdeopt:suffix", None),
            parse_arguments(&oarray![
                "-c",
                "foo.c",
                "-Fofoo.obj",
                "-dynamicdeopt:suffix",
                "foo"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_dynamicdeopt_sync() {
        assert_eq!(
            CompilerArguments::CannotCache("-dynamicdeopt:sync", None),
            parse_arguments(&oarray!["-c", "foo.c", "-Fofoo.obj", "-dynamicdeopt:sync"])
        );
    }

    #[test]
    fn test_parse_arguments_experimental_log_file() {
        assert_eq!(
            CompilerArguments::CannotCache("-experimental:log", None),
            parse_arguments(&oarray![
                "-c",
                "foo.c",
                "-Fofoo.obj",
                "-experimental:log",
                "foo"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_experimental_log_directory() {
        assert_eq!(
            CompilerArguments::CannotCache("-experimental:log", None),
            parse_arguments(&oarray![
                "-c",
                "foo.c",
                "-Fofoo.obj",
                "-experimental:log",
                "foo\\"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_ft() {
        assert_eq!(
            CompilerArguments::CannotCache("-Ft", None),
            parse_arguments(&oarray!["-c", "foo.c", "-Fofoo.obj", "-Ft/hello/world"])
        );
    }

    #[test]
    fn test_parse_arguments_too_many_inputs_single() {
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_arguments(&oarray!["-c", "foo.c", "-Fofoo.obj", "bar.c"])
        );
    }

    #[test]
    fn test_parse_arguments_too_many_inputs_multiple() {
        assert_eq!(
            CompilerArguments::CannotCache(
                "multiple input files",
                Some("[\"bar.c\", \"baz.c\"]".to_string())
            ),
            parse_arguments(&oarray!["-c", "foo.c", "-Fofoo.obj", "bar.c", "baz.c"])
        );
    }

    #[test]
    fn test_parse_arguments_unsupported() {
        assert_eq!(
            CompilerArguments::CannotCache("-FA", None),
            parse_arguments(&oarray!["-c", "foo.c", "-Fofoo.obj", "-FA"])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-Fa", None),
            parse_arguments(&oarray!["-Fa", "-c", "foo.c", "-Fofoo.obj"])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-FR", None),
            parse_arguments(&oarray!["-c", "foo.c", "-FR", "-Fofoo.obj"])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-Fp", None),
            parse_arguments(&oarray!["-c", "-Fpfoo.h", "foo.c"])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-Yc", None),
            parse_arguments(&oarray!["-c", "-Ycfoo.h", "foo.c"])
        );
    }

    #[test]
    fn test_parse_arguments_cxx20_modules_unsupported() {
        // C++20 modules are not yet supported in MSVC mode

        // /interface - indicates the input is a module interface
        assert_eq!(
            CompilerArguments::CannotCache("-interface", None),
            parse_arguments(&oarray!["-c", "foo.ixx", "-Fofoo.obj", "-interface"])
        );

        // /internalPartition - indicates the input is an internal partition
        assert_eq!(
            CompilerArguments::CannotCache("-internalPartition", None),
            parse_arguments(&oarray![
                "-c",
                "foo.ixx",
                "-Fofoo.obj",
                "-internalPartition"
            ])
        );

        // /ifcOutput - specifies output path for IFC (module interface)
        assert_eq!(
            CompilerArguments::CannotCache("-ifcOutput", None),
            parse_arguments(&oarray![
                "-c",
                "foo.ixx",
                "-Fofoo.obj",
                "-ifcOutput",
                "foo.ifc"
            ])
        );

        // /ifcOnly - only produce IFC, no object file
        assert_eq!(
            CompilerArguments::CannotCache("-ifcOnly", None),
            parse_arguments(&oarray!["-c", "foo.ixx", "-ifcOnly"])
        );

        // /ifcSearchDir - directory to search for IFC files
        assert_eq!(
            CompilerArguments::CannotCache("-ifcSearchDir", None),
            parse_arguments(&oarray![
                "-c",
                "foo.cpp",
                "-Fofoo.obj",
                "-ifcSearchDir",
                "/path/to/ifcs"
            ])
        );

        // /reference - reference a named module IFC
        assert_eq!(
            CompilerArguments::CannotCache("-reference", None),
            parse_arguments(&oarray![
                "-c",
                "foo.cpp",
                "-Fofoo.obj",
                "-reference",
                "mymodule=mymodule.ifc"
            ])
        );

        // /stdIfcDir - directory for standard library IFCs
        assert_eq!(
            CompilerArguments::CannotCache("-stdIfcDir", None),
            parse_arguments(&oarray![
                "-c",
                "foo.cpp",
                "-Fofoo.obj",
                "-stdIfcDir",
                "/path/to/std/ifcs"
            ])
        );

        // /ifcMap - specifies a module map file
        assert_eq!(
            CompilerArguments::CannotCache("-ifcMap", None),
            parse_arguments(&oarray![
                "-c",
                "foo.cpp",
                "-Fofoo.obj",
                "-ifcMap",
                "module.map"
            ])
        );
    }

    #[test]
    fn test_responsefile_missing() {
        assert_eq!(
            CompilerArguments::CannotCache("@", None),
            parse_arguments(&oarray!["-c", "foo.c", "@foo", "-Fofoo.obj"])
        );
    }

    // Keep response-file decoding, path resolution and quoting cases independent,
    // but test them against the same set of compiler-argument invariants.
    fn assert_response_file_parses(content: &[u8], expected_input: &str, relative: bool) {
        let mut builder = tempfile::Builder::new();
        builder.prefix("sccache");
        let td = if relative {
            // MSVC accepts response-file paths relative to the working directory.
            builder.tempdir_in("./").unwrap()
        } else {
            builder.tempdir().unwrap()
        };
        let cmd_file_path = if relative {
            td.path()
                .strip_prefix(std::env::current_dir().unwrap())
                .unwrap()
                .join("foo")
        } else {
            td.path().join("foo")
        };
        std::fs::write(&cmd_file_path, content).unwrap();

        let arg = format!("@{}", cmd_file_path.display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(&oarray![arg]) {
            CompilerArguments::Ok(args) => args,
            other => panic!("Failed to parse @-file, err: {other:?}"),
        };
        assert_eq!(Some(expected_input), input.to_str());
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
    fn test_responsefile_absolute_path() {
        assert_response_file_parses(b"-c foo.c -o foo.o", "foo.c", false);
    }

    #[test]
    fn test_responsefile_relative_path() {
        assert_response_file_parses(b"-c foo.c -o foo.o", "foo.c", true);
    }

    #[test]
    fn test_responsefile_with_quotes() {
        assert_response_file_parses(b"-c \"Foo Bar.c\" -o foo.o", "Foo Bar.c", false);
    }

    #[test]
    fn test_responsefile_multiline() {
        assert_response_file_parses(b"\n-c foo.c\n-o foo.o", "foo.c", false);
    }

    #[test]
    fn test_responsefile_multiline_cr() {
        assert_response_file_parses(b"\r-c foo.c\r-o foo.o", "foo.c", false);
    }

    #[test]
    fn test_responsefile_encoding_utf16le() {
        // Pre-encoded UTF-16LE with BOM: -c foo€.c -o foo.o.
        let content: [u8; 0x26] = [
            0xFF, 0xFE, 0x2D, 0x00, 0x63, 0x00, 0x20, 0x00, 0x66, 0x00, 0x6F, 0x00, 0x6F, 0x00,
            0xAC, 0x20, 0x2E, 0x00, 0x63, 0x00, 0x20, 0x00, 0x2D, 0x00, 0x6F, 0x00, 0x20, 0x00,
            0x66, 0x00, 0x6F, 0x00, 0x6F, 0x00, 0x2E, 0x00, 0x6F, 0x00,
        ];
        assert_response_file_parses(&content, "foo€.c", false);
    }

    #[test]
    fn test_responsefile_encoding_win1252() {
        // Windows-1252 uses 0x80 for €, unlike ISO-8859-1.
        let content: [u8; 0x12] = [
            0x2D, 0x63, 0x20, 0x66, 0x6F, 0x6F, 0x80, 0x2E, 0x63, 0x20, 0x2D, 0x6F, 0x20, 0x66,
            0x6F, 0x6F, 0x2E, 0x6F,
        ];
        assert_response_file_parses(&content, "foo€.c", false);
    }

    #[test]
    fn test_parse_arguments_missing_pdb() {
        assert_eq!(
            CompilerArguments::CannotCache("shared pdb", None),
            parse_arguments(&oarray!["-c", "foo.c", "-Zi", "-Fofoo.obj"])
        );
    }

    #[test]
    fn test_parse_arguments_missing_edit_and_continue_pdb() {
        assert_eq!(
            CompilerArguments::CannotCache("shared pdb", None),
            parse_arguments(&oarray!["-c", "foo.c", "-ZI", "-Fofoo.obj"])
        );
    }

    #[test]
    fn test_parse_arguments_pdb_directory() {
        // A trailing separator makes cl.exe write a shared vc<NNN>.pdb in that
        // directory, which cannot be cached as part of this compilation.
        for args in [
            ovec!["-c", "foo.c", "-Zi", "-Fdpdb\\", "-Fofoo.obj"],
            ovec!["-c", "foo.c", "-Zi", "-Fdpdb/", "-Fofoo.obj"],
        ] {
            assert_eq!(
                CompilerArguments::CannotCache("shared pdb", None),
                parse_arguments(&args)
            );
        }

        // Without debug information cl.exe ignores -Fd entirely.
        let a = match parse_arguments(&oarray!["-c", "foo.c", "-Fdpdb\\", "-Fofoo.obj"]) {
            CompilerArguments::Ok(a) => a,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert!(!a.outputs.contains_key("pdb"));

        // An explicit file name is a per-compilation artifact and can be cached.
        let a = match parse_arguments(&oarray![
            "-c",
            "foo.c",
            "-Zi",
            "-Fdpdb\\foo.pdb",
            "-Fofoo.obj"
        ]) {
            CompilerArguments::Ok(a) => a,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Path::new("pdb\\foo.pdb"), a.outputs["pdb"].path);
    }

    #[test_case::test_case(PreprocessMode::NormalizeForKey, false, "-EP"; "key only")]
    #[test_case::test_case(PreprocessMode::NormalizeForKey, true, "-E"; "profile overrides normalization")]
    #[test_case::test_case(PreprocessMode::PreserveSourceLocations, false, "-E"; "native plan")]
    fn preprocessing_location_policy(mode: PreprocessMode, profile: bool, expected: &str) {
        let mut parsed = match parse_arguments(&["-c", "foo.c", "-Fofoo.obj"].map(OsString::from)) {
            CompilerArguments::Ok(parsed) => parsed,
            other => panic!("unexpected parse result: {other:?}"),
        };
        parsed.profile_generate = profile;
        let mut cmd = MockCommand {
            child: None,
            args: vec![],
        };
        preprocess_cmd(&mut cmd, &parsed, Path::new(""), &[], mode, false);
        assert_eq!(
            cmd.args.first().map(OsString::as_os_str),
            Some(OsStr::new(expected))
        );
    }

    #[test]
    fn test_preprocess_double_dash_input() {
        let args = ovec!["-c", "-Fofoo.o.bj", "--", "foo.c"];
        let parsed_args = match parse_arguments_clang(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        let mut cmd = MockCommand {
            child: None,
            args: vec![],
        };
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            Path::new(""),
            &[],
            PreprocessMode::PreserveSourceLocations,
            true,
        );
        let expected_args = ovec!["-E", "-nologo", "--", "foo.c"];
        assert_eq!(cmd.args, expected_args);
    }

    #[test_case::test_case(false; "ordinary")]
    #[test_case::test_case(true; "existing pdb")]
    fn test_compile_simple(existing_pdb: bool) -> Result<()> {
        let f = TestFixture::new();
        let mut parsed_args = ParsedArguments::test_compile("foo.c", "foo.obj", Language::C);
        if existing_pdb {
            parsed_args.compilation_flag = "/c".into();
            parsed_args.outputs.insert(
                "pdb",
                ArtifactDescriptor {
                    path: f.touch("foo.pdb")?,
                    optional: false,
                },
            );
        }
        let compiler = &f.bins[0];
        let mut path_transformer = dist::PathTransformer::new();
        let command = generate_native_command(CCompileContext {
            path_transformer: &mut path_transformer,
            executable: compiler,
            parsed_args: &parsed_args,
            cwd: f.tempdir.path(),
            env_vars: &[],
            native_resolution: None,
            native_source: false,
        });
        if existing_pdb {
            assert!(command.unwrap_err().to_string().contains("PDB"));
        } else {
            assert_compile_command_declared(&command?)?;
        }
        Ok(())
    }

    #[test]
    fn clang_cl_response_dialect_is_selected_before_environment_arguments() -> Result<()> {
        let f = TestFixture::new();
        let cwd = f.tempdir.path();
        std::fs::write(
            cwd.join("args.rsp"),
            r#"/c "/DVALUE=c\d" sample.c /Fosample.obj"#,
        )?;
        let env = vec![("CL".into(), "--rsp-quoting=posix".into())];
        let direct = ovec!["/c", r"/DVALUE=c\d", "sample.c", "/Fosample.obj"];
        let expected = super::parse_arguments(&direct, cwd, true, &env);
        assert!(matches!(expected, CompilerArguments::Ok(_)));
        assert_eq!(
            super::parse_arguments(&[OsString::from("@args.rsp")], cwd, true, &env),
            expected
        );
        Ok(())
    }

    #[test]
    fn clang_cl_environment_uses_llvm_windows_quoting() {
        // Observed with Clang 23.1.5 --driver-mode=cl -###. Adjacent
        // quotes inside a quoted token represent a literal quote, unlike
        // the stock MSVC response parser.
        let f = TestFixture::new();
        let env = [
            ("CL".into(), r#"/DVALUE#"a""b" /DOTHER#c#d"#.into()),
            ("_CL_".into(), r#"/DVALUE#"c""d""#.into()),
        ];
        let argv = ovec!["/c", "sample.c", "/Fosample.obj"];
        let expected = ovec![
            "/DVALUE=a\"b",
            "/DOTHER=c#d",
            "/c",
            "sample.c",
            "/Fosample.obj",
            "/DVALUE=c\"d"
        ];
        let parsed = super::parse_arguments(&argv, f.tempdir.path(), true, &env);
        assert!(matches!(parsed, CompilerArguments::Ok(_)));
        assert_eq!(
            parsed,
            super::parse_arguments(&expected, f.tempdir.path(), true, &[])
        );
    }

    #[test]
    fn cl_environment_is_folded_once_with_driver_precedence() -> Result<()> {
        let f = TestFixture::new();
        let msvc = Msvc {
            includes_prefix: String::new(),
            is_clang: true,
            version: None,
        };
        let env = vec![
            (
                "CL".into(),
                r#"/DVALUE#1 /DOTHER#2#3 /I"some path" /O1"#.into(),
            ),
            ("_CL_".into(), "/DVALUE#5 /Foother.obj /O2".into()),
            ("INCLUDE".into(), "sdk".into()),
        ];
        let args = ovec!["/c", "/DVALUE=9", "/Fofoo.obj", "foo.c"];
        let expected = ovec![
            "/DVALUE=1",
            "/DOTHER=2#3",
            "/Isome path",
            "/O1",
            "/c",
            "/DVALUE=9",
            "/Fofoo.obj",
            "foo.c",
            "/DVALUE=5",
            "/Foother.obj",
            "/O2"
        ];
        let CompilerArguments::Ok(parsed) = msvc.parse_arguments(&args, f.tempdir.path(), &env)
        else {
            bail!("CL environment was not parsed");
        };
        assert_eq!(
            CompilerArguments::Ok(parsed.clone()),
            super::parse_arguments(&expected, f.tempdir.path(), true, &[])
        );
        assert_eq!(parsed.outputs["obj"].path, Path::new("other.obj"));
        let mut transformer = dist::PathTransformer::new();
        let native = generate_native_command(CCompileContext {
            path_transformer: &mut transformer,
            executable: &f.bins[0],
            parsed_args: &parsed,
            cwd: f.tempdir.path(),
            env_vars: &env,
            native_resolution: None,
            native_source: false,
        })?;
        assert_eq!(
            native.env_vars,
            vec![("INCLUDE".to_owned(), "sdk".to_owned())]
        );
        assert!(
            native
                .arguments
                .windows(2)
                .any(|args| args == ["/O1", "/O2"])
        );
        Ok(())
    }

    #[test]
    fn clang_cl_named_modules_declare_bmi_and_import_inputs() -> Result<()> {
        let cwd = std::env::current_dir()?;
        for arguments in [
            ovec![
                "/c",
                "/std:c++20",
                "-x",
                "c++-module",
                "-fmodule-file=dep=dep.pcm",
                "/Foout.obj",
                "src/m.cpp"
            ],
            ovec![
                "/c",
                "/std:c++20",
                "-xc++-module",
                "-fmodule-file=dep=dep.pcm",
                "/Foout.obj",
                "src/m.cpp"
            ],
            ovec![
                "/c",
                "/std:c++20",
                "-fmodule-file=dep=dep.pcm",
                "/Foout.obj",
                "src/m.cppm"
            ],
        ] {
            let CompilerArguments::Ok(parsed) = super::parse_arguments(&arguments, &cwd, true, &[])
            else {
                bail!("clang-cl module interface rejected: {arguments:?}");
            };
            assert_eq!(parsed.language, Language::CxxModule);
            assert_eq!(parsed.outputs["module"].path, Path::new("m.pcm"));
            assert!(!parsed.outputs["module"].optional);
            assert_eq!(parsed.outputs["obj"].path, Path::new("out.obj"));
            assert_eq!(parsed.extra_hash_files, vec![cwd.join("dep.pcm")]);
        }
        let CompilerArguments::Ok(parsed) = parse_arguments_clang(&oarray![
            "/c",
            "/std:c++20",
            "-fmodule-output=custom.pcm",
            "-fmodule-file=dep.pcm",
            "m.cppm"
        ]) else {
            bail!("explicit module output rejected");
        };
        assert_eq!(parsed.outputs["module"].path, Path::new("custom.pcm"));
        assert_eq!(parsed.extra_hash_files, vec![cwd.join("dep.pcm")]);
        let CompilerArguments::Ok(ordinary) = parse_arguments_clang(&oarray![
            "/c",
            "-xc++",
            "-fmodule-file=dep=dep.pcm",
            "m.cppm"
        ]) else {
            bail!("explicit ordinary C++ rejected");
        };
        assert!(!ordinary.outputs.contains_key("module"));
        assert_eq!(ordinary.extra_hash_files, vec![cwd.join("dep.pcm")]);
        Ok(())
    }

    #[test]
    fn test_compile_double_dash_input() {
        let args = ovec!["-c", "-Fofoo.obj", "--", "foo.c"];
        let parsed_args = match parse_arguments_clang(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        let f = TestFixture::new();
        let compiler = &f.bins[0];
        let mut path_transformer = dist::PathTransformer::new();
        let command = generate_native_command(CCompileContext {
            path_transformer: &mut path_transformer,
            executable: compiler,
            parsed_args: &parsed_args,
            cwd: f.tempdir.path(),
            env_vars: &[],
            native_resolution: None,
            native_source: false,
        })
        .unwrap();
        let expected_args = ["-c", "-Fofoo.obj", "--", "foo.c"];
        assert_eq!(command.arguments, expected_args);
    }

    #[test]
    fn test_preprocess_explicit_language_input() {
        for (args, expected_input) in [
            (ovec!["-c", "-Fofoo.obj", "-Tp", "foo.cc"], "-Tpfoo.cc"),
            (ovec!["/c", "/Fofoo.obj", "/Tpfoo.cc"], "-Tpfoo.cc"),
            (ovec!["-c", "-Fofoo.obj", "-Tc", "foo.cpp"], "-Tcfoo.cpp"),
        ] {
            let parsed_args = match parse_arguments(&args) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {o:?}"),
            };
            let mut cmd = MockCommand {
                child: None,
                args: vec![],
            };
            preprocess_cmd(
                &mut cmd,
                &parsed_args,
                Path::new(""),
                &[],
                PreprocessMode::NormalizeForKey,
                false,
            );
            let expected_args = ovec!["-EP", "-nologo", "/WX-", expected_input];
            assert_eq!(cmd.args, expected_args);
        }
    }

    #[test]
    fn test_compile_explicit_language_input() {
        let args = ovec!["-c", "-Fofoo.obj", "-Tp", "foo.cc"];
        let parsed_args = match parse_arguments(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        let f = TestFixture::new();
        let compiler = &f.bins[0];
        let mut path_transformer = dist::PathTransformer::new();
        let command = generate_native_command(CCompileContext {
            path_transformer: &mut path_transformer,
            executable: compiler,
            parsed_args: &parsed_args,
            cwd: f.tempdir.path(),
            env_vars: &[],
            native_resolution: None,
            native_source: false,
        })
        .unwrap();
        let expected_args = ["-c", "-Fofoo.obj", "-Tpfoo.cc"];
        assert_eq!(command.arguments, expected_args);
    }

    #[test]
    fn test_parse_fsanitize() {
        let args = ovec![
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-fsanitize=address",
            "-fsanitize=kernel-address",
            "/fsanitize=fuzzer",
            "/fsanitize-coverage=edge",
            "/fno-sanitize-coverage=inline-8bit-counters"
        ];
        let ParsedArguments { common_args, .. } = match parse_arguments(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(
            ovec![
                "-fsanitize=address",
                "-fsanitize=kernel-address",
                "/fsanitize=fuzzer",
                "/fsanitize-coverage=edge",
                "/fno-sanitize-coverage=inline-8bit-counters"
            ],
            common_args
        );
    }

    #[test]
    fn test_parse_fsanitize_blacklist() {
        let args = ovec![
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-fsanitize-blacklist=list.txt"
        ];
        let ParsedArguments {
            common_args,
            extra_hash_files,
            ..
        } = match parse_arguments(&args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(ovec!["-fsanitize-blacklist=list.txt"], common_args);
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("list.txt")],
            extra_hash_files
        );
    }

    #[test]
    #[cfg(windows)]
    fn local_oem_codepage_conversions() {
        use crate::util::wide_char_to_multi_byte;
        use windows_sys::Win32::Globalization::GetOEMCP;

        // SAFETY: GetOEMCP takes no pointers and has no caller-managed preconditions.
        let current_oemcp = unsafe { GetOEMCP() };
        // We don't control the local OEM codepage so test only if it is one of:
        // United Stats, Latin-1 and Latin-1 + euro symbol
        if current_oemcp == 437 || current_oemcp == 850 || current_oemcp == 858 {
            // Non-ASCII characters
            const INPUT_STRING: &str = "ÇüéâäàåçêëèïîìÄÅ";

            // The characters in INPUT_STRING encoded per the OEM codepage
            const INPUT_BYTES: [u8; 16] = [
                128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
            ];

            // Test the conversion from the OEM codepage to UTF-8
            assert_eq!(from_local_codepage(&INPUT_BYTES).unwrap(), INPUT_STRING);

            // The characters in INPUT_STRING encoded in UTF-16
            const INPUT_WORDS: [u16; 16] = [
                199, 252, 233, 226, 228, 224, 229, 231, 234, 235, 232, 239, 238, 236, 196, 197,
            ];

            // Test the conversion from UTF-16 to the OEM codepage
            assert_eq!(wide_char_to_multi_byte(&INPUT_WORDS).unwrap(), INPUT_BYTES);
        }
    }
}

#[test]
fn argument_table_matches_grammar() {
    super::args::tests::assert_table_grammar(ARGS);
    super::args::tests::assert_table_grammar(SLASH_ARGS);
}
