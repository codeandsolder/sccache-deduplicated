//! Caller CPU lowering is a typed fact of an immutable compiler generation.
//! A driver dry run is needed only for a new semantic target/stage shape.
use super::{CCompilerKind, DirectTargetArguments, resolve_direct_target_flags};
use crate::compiler::{
    args::{ArgsIter, Argument},
    clang,
    gcc::{self, ArgData},
};
use anyhow::Result;
use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

struct Projection {
    arguments: Vec<OsString>,
    inputs: Vec<PathBuf>,
}

// Preserve the driver-visible suffix (including case), not the name of the
// source or object. The dry run must still select the right frontend, assembler
// and LTO/link stages. No actual source is consumed.
fn coordinate(prefix: &str, path: &OsStr) -> OsString {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let name = Path::new(path).file_name().unwrap_or(path).as_bytes();
    let mut result = prefix.as_bytes().to_vec();
    if let Some(dot) = name.iter().rposition(|&byte| byte == b'.') {
        result.extend_from_slice(&name[dot..]);
    }
    OsString::from_vec(result)
}

fn project(arguments: &[OsString]) -> Result<Option<Projection>> {
    // Explicit alternative toolchains/configurations can change the driver
    // itself. They are real project inputs, not facts of the managed base.
    if super::super::c_driver_environment::opaque_driver_extension(arguments)
        || arguments.iter().any(|arg| {
            let bytes = arg.as_encoded_bytes();
            [
                b"--config".as_slice(),
                b"--sysroot",
                b"-isysroot",
                b"-B",
                b"-gcc-toolchain",
                b"--gcc-toolchain",
                b"--gcc-install-dir",
                b"-resource-dir",
                b"--resource-dir",
                b"--ld-path",
                b"-ivfsoverlay",
                b"-ivfsstatcache",
            ]
            .iter()
            .any(|prefix| bytes.starts_with(prefix))
                || bytes.starts_with(b"-fuse-ld=/")
                || bytes.starts_with(b"-fuse-ld=.")
        })
    {
        return Ok(None);
    }
    let mut projected = Vec::new();
    let mut inputs = Vec::new();
    for arg in
        ArgsIter::new(arguments.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes()
    {
        let arg = arg?;
        if let Argument::Raw(path) = &arg
            && path != "--"
            && path != "-"
            && path != "/dev/null"
        {
            let name = coordinate(&format!("input{}", inputs.len()), path);
            inputs.push(PathBuf::from(&name));
            projected.push(name);
            continue;
        }
        match arg.get_data() {
            Some(ArgData::Output(path)) => {
                let value = path.as_os_str();
                projected.push("-o".into());
                projected.push(if value == "-" || value == "/dev/null" {
                    value.to_owned()
                } else {
                    coordinate("output", value)
                });
                continue;
            }
            // These operands select source, diagnostic or dependency
            // coordinates, never the driver target/stage selection.
            Some(
                ArgData::DepArgumentPath(_)
                | ArgData::DepTarget(_)
                | ArgData::SerializeDiagnostics(_),
            ) => {
                projected.extend([arg.flag_or_raw().to_owned(), "output.dep".into()]);
                continue;
            }
            Some(ArgData::PreprocessorArgumentPath(_)) => {
                // -I- is a search-mode switch, not a path.
                if !arg
                    .iter_os_strings()
                    .any(|value| value == "-I-" || value == "-")
                {
                    continue;
                }
            }
            _ => {}
        }
        if matches!(
            arg.flag_str(),
            Some("-dumpbase" | "-dumpbase-ext" | "-dumpdir")
        ) || [
            b"-fdebug-prefix-map=".as_slice(),
            b"-ffile-prefix-map=",
            b"-fmacro-prefix-map=",
            b"-fdebug-compilation-dir=",
            b"-fcoverage-prefix-map=",
            b"-fprofile-prefix-map=",
            b"-frandom-seed=",
        ]
        .iter()
        .any(|prefix| arg.flag_or_raw().as_encoded_bytes().starts_with(prefix))
        {
            continue;
        }
        projected.extend(arg.iter_os_strings());
    }
    Ok(Some(Projection {
        arguments: projected,
        inputs,
    }))
}

pub(super) fn lower(
    executable: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    kind: CCompilerKind,
) -> Result<Option<Vec<OsString>>> {
    let Some(memo) = super::super::preparation::probe_memo() else {
        return Ok(None);
    };
    let Some((generation, environment)) =
        super::super::native::native_target_environment(&memo, executable, environment)?
    else {
        return Ok(None);
    };
    let Some(projected) = project(arguments)? else {
        return Ok(None);
    };
    let key = sccache_binary_codec::encoding().digest(
        b"managed-c-native-target-v1",
        &(
            generation,
            executable,
            super::super::invocation_argv0(executable.as_os_str()),
            &environment,
            &projected.arguments,
        ),
    )?;
    // The local memo is tied to the submitting CPU, unlike the globally
    // shared compiler generation. No temporary path is part of the key.
    memo.host_facts()
        .memo_value(key, || {
            let directory = tempfile::tempdir()?;
            for input in &projected.inputs {
                std::fs::write(directory.path().join(input), [])?;
            }
            let parsed = DirectTargetArguments::parse(projected.arguments)?;
            resolve_direct_target_flags(
                &parsed,
                executable,
                directory.path(),
                &environment,
                kind,
                super::super::compiler_query::Reuse::CaptureOnly,
            )
        })
        .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(args: &[&str]) -> Result<Vec<OsString>> {
        Ok(
            project(&args.iter().map(OsString::from).collect::<Vec<_>>())?
                .ok_or_else(|| anyhow::anyhow!("expected a managed target projection"))?
                .arguments,
        )
    }

    #[test]
    fn relocation_does_not_change_native_target_query() -> Result<()> {
        let first = query(&[
            "-c",
            "-march=native",
            "-mno-avx2",
            "-I",
            "/first/include",
            "-ffile-prefix-map=/first=/src",
            "/first/one.c",
            "-o",
            "/first/one.o",
        ])?;
        let second = query(&[
            "-c",
            "-march=native",
            "-mno-avx2",
            "-I",
            "/second/include",
            "-ffile-prefix-map=/second=/src",
            "/second/two.c",
            "-o",
            "/second/two.o",
        ])?;
        assert_eq!(first, second);
        assert_ne!(
            first,
            query(&["-c", "-march=native", "-mavx2", "one.c", "-o", "one.o"])?
        );
        assert_ne!(
            first,
            query(&["-c", "-march=native", "-mno-avx2", "one.S", "-o", "one.o"])?
        );
        Ok(())
    }

    #[test]
    fn stage_and_forwarded_target_options_survive_projection() -> Result<()> {
        let args = query(&[
            "-flto",
            "-march=native",
            "-Xclang",
            "-target-feature",
            "-Xclang",
            "-avx2",
            "first.cpp",
            "second.S",
            "lib.o",
            "-o",
            "program",
        ])?;
        assert_eq!(
            args,
            [
                "-flto",
                "-march=native",
                "-Xclang",
                "-target-feature",
                "-Xclang",
                "-avx2",
                "input0.cpp",
                "input1.S",
                "input2.o",
                "-o",
                "output",
            ]
            .map(OsString::from)
        );
        assert!(project(&["-march=native".into(), "--config=custom.cfg".into()])?.is_none());
        Ok(())
    }
}
