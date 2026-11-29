//! Driver environment is relevant only where the actual compiler consumes it.
//! Keep target-specific driver settings out of unrelated compilation keys.
use std::ffi::{OsStr, OsString};
use std::path::Path;

use super::c::{CCompilerKind, ParsedArguments};
use crate::errors::{Context, Result};
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::util::run_input_output;

pub(super) const DARWIN_ENVIRONMENT: &[&str] = &[
    "SDKROOT",
    "MACOSX_DEPLOYMENT_TARGET",
    "IPHONEOS_DEPLOYMENT_TARGET",
    "TVOS_DEPLOYMENT_TARGET",
    "WATCHOS_DEPLOYMENT_TARGET",
    "DRIVERKIT_DEPLOYMENT_TARGET",
    "XROS_DEPLOYMENT_TARGET",
    "RC_DEBUG_OPTIONS",
    "RC_DEBUG_PREFIX_MAP",
];

pub(super) fn darwin_variable(name: &OsStr) -> bool {
    name.to_str()
        .is_some_and(|name| DARWIN_ENVIRONMENT.contains(&name))
}

fn darwin_target(triple: &str) -> bool {
    // GCC reports its configured triple. Clang normalizes its effective
    // driver target, including `CCC_OVERRIDE_OPTIONS`. Darwin OS names can
    // carry a version suffix, and the vendor is not necessarily "apple".
    triple.split('-').any(|component| {
        [
            "darwin",
            "macos",
            "ios",
            "tvos",
            "watchos",
            "xros",
            "driverkit",
        ]
        .iter()
        .any(|os| {
            component.strip_prefix(os).is_some_and(|suffix| {
                suffix.is_empty()
                    || suffix.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    || (*os == "macos" && suffix.starts_with('x'))
            })
        })
    })
}

fn reduce_environment(
    kind: CCompilerKind,
    darwin: bool,
    environment: &mut Vec<(OsString, OsString)>,
) {
    environment.retain(|(name, _)| {
        (kind != CCompilerKind::Gcc || name != "CCC_OVERRIDE_OPTIONS")
            && (darwin || !darwin_variable(name))
    });
}

/// Query only when a Darwin-specific setting is present. The ordinary
/// Linux compile has no additional process launch. Use the same reduced
/// environment for preprocessing, key generation, and worker execution.
pub(super) async fn normalize<T: CommandCreatorSync>(
    creator: &T,
    executable: &Path,
    kind: CCompilerKind,
    parsed: &ParsedArguments,
    cwd: &Path,
    mut environment: Vec<(OsString, OsString)>,
) -> Result<Vec<(OsString, OsString)>> {
    let query = match kind {
        CCompilerKind::Gcc => "-dumpmachine",
        CCompilerKind::Clang => "-print-target-triple",
        _ => return Ok(environment),
    };
    if environment.iter().any(|(name, _)| darwin_variable(name)) {
        let mut command = creator.clone().new_command_sync(executable);
        command
            .args(&parsed.preprocessor_args)
            .args(&parsed.common_args)
            .args(&parsed.arch_args)
            .arg(query)
            .current_dir(cwd)
            .env_clear()
            .envs(environment.clone());
        let output = run_input_output(command, None).await?;
        let triple = std::str::from_utf8(&output.stdout)
            .context("compiler target was not UTF-8")?
            .trim();
        anyhow::ensure!(
            !triple.is_empty() && triple.split_whitespace().count() == 1,
            "compiler did not report one target triple"
        );
        reduce_environment(kind, darwin_target(triple), &mut environment);
    } else {
        reduce_environment(kind, false, &mut environment);
    }
    Ok(environment)
}

/// Construct the native driver contract before dependency discovery.
/// Preserve documented compiler, assembler and linker inputs (including
/// diagnostics and search options); build orchestration is not an input.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn link_environment(
    arguments: &[OsString],
    environment: Vec<(OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    // External driver specifications, wrappers and plugins are arbitrary
    // programs. Keep their exact declared environment rather than assuming
    // the built-in driver contract applies to them.
    if arguments.iter().any(|arg| {
        let bytes = arg.as_encoded_bytes();
        bytes.starts_with(b"@")
            || [
                b"-specs".as_slice(),
                b"--specs",
                b"-wrapper",
                b"-fplugin",
                b"-fpass-plugin",
                b"-Xclang",
                b"-Xlinker",
                b"-B",
                b"-Wl,-plugin",
                b"-Wl,--plugin",
            ]
            .iter()
            .any(|prefix| bytes.starts_with(prefix))
    }) {
        return environment;
    }
    let mut result = environment
        .into_iter()
        .filter(|(name, _)| {
            let Some(name) = name.to_str() else {
                return false;
            };
            name.starts_with("LC_")
                || name.starts_with("LD_")
                || name.starts_with("GCC_")
                || name.starts_with("COLLECT_")
                || name.starts_with("COMPILER_")
                || name.starts_with("CLANG_")
                || name.starts_with("RC_")
                || name.starts_with("LTO_")
                || DARWIN_ENVIRONMENT.contains(&name)
                || matches!(
                    name,
                    "PATH"
                        | "LIBRARY_PATH"
                        | "CPATH"
                        | "C_INCLUDE_PATH"
                        | "CPLUS_INCLUDE_PATH"
                        | "OBJC_INCLUDE_PATH"
                        | "CCC_OVERRIDE_OPTIONS"
                        | "SOURCE_DATE_EPOCH"
                        | "LANG"
                        | "LANGUAGE"
                        | "TZ"
                        | "HOME"
                        | "XDG_CONFIG_HOME"
                        | "XDG_DATA_HOME"
                        | "DEPENDENCIES_OUTPUT"
                        | "SUNPRO_DEPENDENCIES"
                        | "GNUTARGET"
                        | "LDEMULATION"
                        | "TERM"
                        | "COLORTERM"
                        | "NO_COLOR"
                        | "AS"
                        | "LD"
                        | "AR"
                        | "NM"
                        | "RANLIB"
                        | "COMPILER_RT_PATH"
                )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    // Private writable scratch is supplied by the worker. The discovery
    // driver uses its own private temporary directory.
    result.insert("TMPDIR".into(), "/tmp".into());
    result.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn native_link_environment_excludes_orchestration_and_keeps_real_inputs() {
        let env = [
            ("GITHUB_RUN_ID", "123"),
            ("CARGO_BUILD_BUILD_DIR", "/build/lease"),
            ("INVOCATION_ID", "42"),
            ("PATH", "/tool/bin:/usr/bin"),
            ("LIBRARY_PATH", "/sdk/lib"),
            ("CPATH", "/sdk/include"),
            ("LD_RUN_PATH", "/runtime/lib"),
            ("GCC_EXEC_PREFIX", "/tool/libexec/"),
            ("SOURCE_DATE_EPOCH", "12"),
            ("TMPDIR", "/caller/private"),
            ("LC_ALL", "C"),
        ]
        .map(|(k, v)| (k.into(), v.into()))
        .to_vec();
        let normalized = link_environment(&[], env.clone());
        assert_eq!(
            link_environment(&["-fplugin=custom.so".into()], env.clone()),
            env
        );
        for name in ["GITHUB_RUN_ID", "CARGO_BUILD_BUILD_DIR", "INVOCATION_ID"] {
            assert!(!normalized.iter().any(|(key, _)| key == name));
        }
        for (name, value) in [
            ("PATH", "/tool/bin:/usr/bin"),
            ("LIBRARY_PATH", "/sdk/lib"),
            ("CPATH", "/sdk/include"),
            ("LD_RUN_PATH", "/runtime/lib"),
            ("GCC_EXEC_PREFIX", "/tool/libexec/"),
            ("SOURCE_DATE_EPOCH", "12"),
            ("TMPDIR", "/tmp"),
            ("LC_ALL", "C"),
        ] {
            assert!(
                normalized
                    .iter()
                    .any(|(key, val)| key == name && val == value)
            );
        }
    }

    #[test]
    fn driver_environment_follows_the_selected_target() {
        for target in [
            "x86_64-pc-linux-gnu",
            "aarch64-unknown-linux-musl",
            "x86_64-w64-mingw32",
            "wasm32-unknown-unknown",
        ] {
            assert!(!darwin_target(target));
        }
        for target in [
            "arm64-apple-darwin",
            "x86_64-apple-macosx14.0",
            "arm64-apple-ios17.0-simulator",
            "arm64-apple-xros2.0",
            "aarch64-unknown-driverkit23.0",
        ] {
            assert!(darwin_target(target));
        }
        let environment = [
            ("SDKROOT", "/sdk"),
            ("XROS_DEPLOYMENT_TARGET", "2.0"),
            ("CCC_OVERRIDE_OPTIONS", "^--target=x86_64-linux-gnu"),
            ("SOURCE_DATE_EPOCH", "1"),
        ]
        .map(|(key, value)| (key.into(), value.into()))
        .to_vec();
        let mut gcc = environment.clone();
        reduce_environment(CCompilerKind::Gcc, false, &mut gcc);
        assert_eq!(gcc, [("SOURCE_DATE_EPOCH".into(), "1".into())]);
        let mut clang = environment.clone();
        reduce_environment(CCompilerKind::Clang, false, &mut clang);
        assert_eq!(clang, environment[2..]);
        let mut darwin = environment.clone();
        reduce_environment(CCompilerKind::Clang, true, &mut darwin);
        assert_eq!(darwin, environment);
    }
}
