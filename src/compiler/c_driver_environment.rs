//! Driver environment is relevant only where the actual compiler consumes it.
//! Keep target-specific driver settings out of unrelated compilation keys.
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::Path;

use super::c::{CCompilerKind, ParsedArguments};
use crate::errors::{Context, Result};
use crate::mock_command::CommandCreatorSync;
#[cfg(not(all(feature = "dist-client", target_os = "linux")))]
use {crate::mock_command::RunCommand, crate::util::run_input_output};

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

/// The native compiler has a reproducible clock and diagnostic environment.
/// A supplied epoch remains a deliberate build input. Equivalent decimal
/// spellings are canonicalized; invalid values are left for the compiler to
/// diagnose, rather than silently replacing them with a valid epoch.
pub(super) fn normalize_epoch(value: Option<&OsStr>) -> OsString {
    value.map_or_else(
        || "0".into(),
        |value| {
            value
                .to_str()
                .filter(|value| {
                    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                })
                .and_then(|value| value.parse::<u64>().ok())
                .map_or_else(|| value.to_owned(), |epoch| epoch.to_string().into())
        },
    )
}

/// Candidate clocks are strictly earlier canonical representatives. The
/// compiler must establish equivalence before either is used for execution.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn source_epoch_candidates(
    environment: &[(OsString, OsString)],
) -> Option<(usize, [Option<u64>; 2])> {
    let (index, (_, value)) = environment
        .iter()
        .enumerate()
        .find(|(_, (name, _))| name == "SOURCE_DATE_EPOCH")?;
    let epoch = value.to_str()?.parse::<u64>().ok()?;
    let day = epoch - epoch % 86_400;
    (epoch != 0).then_some((index, [Some(0), (day != 0 && day < epoch).then_some(day)]))
}

/// Qualify a real source-replay clock, not just its hash. If the compiler
/// observes a different expansion, diagnostics or dependency closure, the
/// original epoch remains the actual execution input.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn qualify_source_epoch(
    mut environment: Vec<(OsString, OsString)>,
    mut equivalent: impl FnMut(&[(OsString, OsString)]) -> Result<bool>,
) -> Vec<(OsString, OsString)> {
    let Some((index, candidates)) = source_epoch_candidates(&environment) else {
        return environment;
    };
    let original = environment[index].1.clone();
    for candidate in candidates.into_iter().flatten() {
        environment[index].1 = candidate.to_string().into();
        match equivalent(&environment) {
            Ok(true) => return environment,
            Ok(false) => {}
            Err(error) => {
                log::debug!("source clock qualification unavailable: {error:#}");
                break;
            }
        }
    }
    environment[index].1 = original;
    environment
}

fn deterministic_environment(
    environment: Vec<(OsString, OsString)>,
) -> BTreeMap<OsString, OsString> {
    let mut result = environment.into_iter().collect::<BTreeMap<_, _>>();
    let epoch = normalize_epoch(
        result
            .get(OsStr::new("SOURCE_DATE_EPOCH"))
            .map(OsString::as_os_str),
    );
    result.insert("SOURCE_DATE_EPOCH".into(), epoch);
    // LC_ALL overrides the individual locale categories; retaining the
    // shadowed assignments would only fragment exact driver actions.
    // Make jobserver descriptors and FIFO paths belong to the caller's
    // process/session, not an isolated compiler action. GCC LTO can invoke
    // make even through an opaque specs file; never advertise an unusable
    // caller endpoint to that nested make or lto-wrapper. Preserve the
    // selected MAKE executable and the compiler's own parallelism flags.
    result.retain(|name, _| {
        !name.as_encoded_bytes().starts_with(b"LC_")
            && !sccache_build::JOBSERVER_ENV.iter().any(|key| name == *key)
            && !matches!(
                name.to_str(),
                Some(
                    "LANGUAGE"
                        | "TERM"
                        | "COLORTERM"
                        | "NO_COLOR"
                        | "GCC_COLORS"
                        | "CLANG_FORCE_COLOR_DIAGNOSTICS"
                )
            )
    });
    for (name, value) in [("LANG", "C"), ("LC_ALL", "C"), ("TZ", "UTC")] {
        result.insert(name.into(), value.into());
    }
    result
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
    environment = deterministic_environment(environment).into_iter().collect();
    if environment.iter().any(|(name, _)| darwin_variable(name)) {
        let arguments = parsed
            .preprocessor_args
            .iter()
            .chain(&parsed.common_args)
            .chain(&parsed.arch_args)
            .cloned()
            .chain(std::iter::once(OsString::from(query)))
            .collect::<Vec<_>>();
        let output = target_information(creator, executable, cwd, &environment, arguments).await?;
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

async fn target_information<T: CommandCreatorSync>(
    creator: &T,
    executable: &Path,
    cwd: &Path,
    environment: &[(OsString, OsString)],
    arguments: Vec<OsString>,
) -> Result<std::process::Output> {
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    {
        let reuse = if opaque_driver_extension(&arguments)
            || environment
                .iter()
                .any(|(key, value)| key == "CCC_OVERRIDE_OPTIONS" && !value.is_empty())
        {
            super::native_query::Reuse::CaptureOnly
        } else {
            super::native_query::Reuse::Verified
        };
        let output = super::native_query::run(
            creator,
            executable,
            cwd,
            environment,
            arguments,
            &tokio::runtime::Handle::current(),
            reuse,
        )
        .await?;
        if !output.status.success() {
            return Err(crate::errors::ProcessError(output).into());
        }
        Ok(output)
    }
    #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
    {
        let mut command = creator.clone().new_command_sync(executable);
        command
            .args(&arguments)
            .current_dir(cwd)
            .env_clear()
            .envs(environment.to_vec());
        run_input_output(command, None).await
    }
}

// These are actual extension-loading controls, not general forwarding or
// executable search options. Preserve extra environment only where arbitrary
// extension code can consume it. A linker-owned response file still needs
// its own expansion before its extension options can be inspected.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn opaque_driver_extension(arguments: &[OsString]) -> bool {
    fn extension_option(bytes: &[u8]) -> bool {
        bytes.starts_with(b"@")
            || [
                b"-specs".as_slice(),
                b"--specs",
                b"-wrapper",
                b"-fplugin",
                b"-fpass-plugin",
                b"-load",
                b"-load-pass-plugin",
                b"-plugin",
                b"--plugin",
                b"-add-plugin",
                b"-plugin-opt",
                b"--plugin-opt",
            ]
            .iter()
            .any(|name| {
                bytes == *name
                    || bytes
                        .strip_prefix(*name)
                        .is_some_and(|tail| tail.starts_with(b"="))
            })
            || bytes.starts_with(b"-fplugin-arg-")
    }
    arguments.iter().any(|arg| {
        let bytes = arg.as_encoded_bytes();
        extension_option(bytes)
            || [b"-Wl,".as_slice(), b"-Wp,", b"-Wa,"].iter().any(|prefix| {
                bytes
                    .strip_prefix(*prefix)
                    .is_some_and(|tokens| tokens.split(|byte| *byte == b',').any(extension_option))
            })
    })
}

/// Construct the native driver contract before dependency discovery.
/// Preserve documented compiler, assembler and linker inputs (including
/// diagnostics and search options); build orchestration is not an input.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn link_environment(
    arguments: &[OsString],
    environment: Vec<(OsString, OsString)>,
    opaque_executable: bool,
) -> Vec<(OsString, OsString)> {
    let mut environment = deterministic_environment(environment);
    // Private writable scratch belongs to the worker. A caller's temporary
    // path is not a dependency, including when a plugin is selected.
    environment.insert("TMPDIR".into(), "/tmp".into());
    // Loader tracing/profiling is a host diagnostic facility, not part of
    // the native compiler action contract.
    environment.retain(|name, _| {
        !matches!(
            name.to_str(),
            Some(
                "LD_DEBUG"
                    | "LD_DEBUG_OUTPUT"
                    | "LD_PROFILE"
                    | "LD_PROFILE_OUTPUT"
                    | "LD_SHOW_AUXV"
                    | "LD_TRACE_LOADED_OBJECTS"
            )
        )
    });
    // External specifications, wrappers and plugins are arbitrary code.
    // Ordinary -B, -Xlinker and -Xclang options alone do not imply that
    // arbitrary environment is a compiler input.
    if opaque_executable || opaque_driver_extension(arguments) {
        return environment.into_iter().collect();
    }
    // AS, LD, AR, NM and RANLIB select commands in build systems, not
    // in the ordinary GCC/Clang driver. Its actual selected tools and
    // search inputs are discovered independently. Retain MAKE for GCC LTO.
    environment
        .into_iter()
        .filter(|(name, _)| link_variable(name))
        .collect()
}

/// Inputs shared by native C driver execution and Rust's external linker.
/// Deterministic clock, locale and scratch assignments are handled separately.
fn link_variable(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    if matches!(
        name,
        "LD_DEBUG"
            | "LD_DEBUG_OUTPUT"
            | "LD_PROFILE"
            | "LD_PROFILE_OUTPUT"
            | "LD_SHOW_AUXV"
            | "LD_TRACE_LOADED_OBJECTS"
    ) {
        return false;
    }
    name.starts_with("LD_")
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
                | "GLIBC_TUNABLES"
                | "LIBRARY_PATH"
                | "CPATH"
                | "C_INCLUDE_PATH"
                | "CPLUS_INCLUDE_PATH"
                | "OBJC_INCLUDE_PATH"
                | "CCC_OVERRIDE_OPTIONS"
                | "SOURCE_DATE_EPOCH"
                | "LANG"
                | "LC_ALL"
                | "TZ"
                | "TMPDIR"
                | "HOME"
                | "XDG_CONFIG_HOME"
                | "XDG_DATA_HOME"
                | "DEPENDENCIES_OUTPUT"
                | "SUNPRO_DEPENDENCIES"
                | "GNUTARGET"
                | "LDEMULATION"
                | "MAKE"
                | "COMPILER_RT_PATH"
                | "STAGING_DIR"
                | "LIB"
                | "LLD_REPRODUCE"
                | "LINK"
                | "_LINK_"
        )
}

/// The Rust frontend already owns the normalized compiler clock, locale
/// and scratch environment. Forward the remaining driver inputs only to
/// actions that can actually invoke an external linker.
pub(super) fn link_caller_variable(name: &OsStr) -> bool {
    link_variable(name)
        && !matches!(
            name.to_str(),
            Some(
                "SOURCE_DATE_EPOCH"
                    | "LANG"
                    | "LC_ALL"
                    | "TZ"
                    | "TMPDIR"
                    | "HOME"
                    | "LD_PRELOAD"
                    | "LD_AUDIT"
                    | "DEPENDENCIES_OUTPUT"
                    | "SUNPRO_DEPENDENCIES"
            )
        )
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
            ("LLD_REPRODUCE", "report.tar"),
            ("LINK", "/debug"),
            ("_LINK_", "/noimplib"),
            ("CPATH", "/sdk/include"),
            ("LD_RUN_PATH", "/runtime/lib"),
            ("GCC_EXEC_PREFIX", "/tool/libexec/"),
            ("STAGING_DIR", "/target/staging"),
            ("SOURCE_DATE_EPOCH", "12"),
            ("TMPDIR", "/caller/private"),
            ("LC_ALL", "C"),
        ]
        .map(|(k, v)| (k.into(), v.into()))
        .to_vec();
        let normalized = link_environment(&[], env.clone(), false);
        assert_eq!(
            link_environment(&[], env.clone(), true),
            link_environment(&["-fplugin=custom.so".into()], env.clone(), false)
        );
        assert_eq!(
            link_environment(&["-fplugin=custom.so".into()], env.clone(), false),
            {
                let mut expected = deterministic_environment(env);
                expected.insert("TMPDIR".into(), "/tmp".into());
                expected.into_iter().collect::<Vec<_>>()
            },
        );
        for name in ["GITHUB_RUN_ID", "CARGO_BUILD_BUILD_DIR", "INVOCATION_ID"] {
            assert!(!normalized.iter().any(|(key, _)| key == name));
        }
        for (name, value) in [
            ("PATH", "/tool/bin:/usr/bin"),
            ("LIBRARY_PATH", "/sdk/lib"),
            ("LLD_REPRODUCE", "report.tar"),
            ("LINK", "/debug"),
            ("_LINK_", "/noimplib"),
            ("CPATH", "/sdk/include"),
            ("LD_RUN_PATH", "/runtime/lib"),
            ("GCC_EXEC_PREFIX", "/tool/libexec/"),
            ("STAGING_DIR", "/target/staging"),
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

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn driver_forwarding_does_not_make_ambient_environment_an_input() {
        let env = [
            ("PATH", "/tool/bin"),
            ("CPATH", "/sdk/include"),
            ("GITHUB_RUN_ID", "one"),
            ("CUSTOM_PLUGIN_INPUT", "value"),
            ("TMPDIR", "/caller/private"),
            ("LD_DEBUG", "all"),
        ]
        .map(|(key, value)| (key.into(), value.into()))
        .to_vec();
        let normalize = |args: &[&str]| {
            link_environment(
                &args.iter().map(OsString::from).collect::<Vec<_>>(),
                env.clone(),
                false,
            )
        };
        let base = normalize(&[]);
        for args in [
            vec!["-B", "/sdk/bin"],
            vec!["-B/sdk/bin"],
            vec!["-Xlinker", "--gc-sections"],
            vec!["-Xclang", "-fdebug-compilation-dir", "-Xclang", "/src"],
            vec!["-Wl,--as-needed,-z,now"],
        ] {
            assert_eq!(normalize(&args), base, "{args:?}");
        }
        for args in [
            vec!["-fplugin=custom.so"],
            vec!["-specs", "custom.specs"],
            vec!["-Xclang", "-load", "-Xclang", "plugin.so"],
            vec!["-Xlinker", "--plugin", "-Xlinker", "plugin.so"],
            vec!["-Wl,--plugin=plugin.so"],
            vec!["-Wl,@linker.rsp"],
        ] {
            let extended = normalize(&args);
            assert!(
                extended
                    .iter()
                    .any(|(name, _)| name == "CUSTOM_PLUGIN_INPUT"),
                "{args:?}"
            );
            assert!(
                extended
                    .iter()
                    .any(|(name, value)| name == "TMPDIR" && value == "/tmp")
            );
            assert!(!extended.iter().any(|(name, _)| name == "LD_DEBUG"));
        }
    }

    #[test]
    fn caller_jobserver_transport_is_not_a_driver_input() {
        let baseline = vec![
            ("MAKE".into(), "/toolchain/bin/make".into()),
            ("CUSTOM_PLUGIN_INPUT".into(), "explicit".into()),
        ];
        let expected = deterministic_environment(baseline.clone());
        for transport in [
            "-j6 --jobserver-auth=fifo:/caller/pipe",
            "-j6 --jobserver-auth=99,100",
        ] {
            let mut environment = baseline.clone();
            environment
                .extend(sccache_build::JOBSERVER_ENV.map(|name| (name.into(), transport.into())));
            assert_eq!(deterministic_environment(environment.clone()), expected);
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            assert_eq!(
                link_environment(&["-specs=custom.specs".into()], environment, true),
                link_environment(&["-specs=custom.specs".into()], baseline.clone(), true),
            );
        }
        assert_eq!(
            expected.get(OsStr::new("MAKE")),
            Some(&"/toolchain/bin/make".into())
        );
    }

    #[test]
    fn compiler_clock_and_locale_are_effective_inputs() {
        let env = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect::<Vec<_>>()
        };
        let first = env(&[
            ("LANG", "pl_PL.UTF-8"),
            ("LC_TIME", "de_DE"),
            ("TZ", "Europe/Warsaw"),
            ("TERM", "xterm"),
        ]);
        let second = env(&[
            ("LANG", "C"),
            ("SOURCE_DATE_EPOCH", "000"),
            ("TZ", "UTC"),
            ("LC_ALL", "C"),
            ("NO_COLOR", "1"),
        ]);
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        assert_eq!(
            link_environment(&[], first.clone(), false),
            link_environment(&[], second.clone(), false)
        );
        assert_eq!(
            deterministic_environment(first.clone()),
            deterministic_environment(second)
        );
        assert_eq!(normalize_epoch(None), "0");
        assert_eq!(normalize_epoch(Some(OsStr::new("000123"))), "123");
        assert_eq!(normalize_epoch(Some(OsStr::new("invalid"))), "invalid");
        assert_ne!(
            deterministic_environment(first),
            deterministic_environment(env(&[("SOURCE_DATE_EPOCH", "1")]))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn normalized_clock_is_consumed_by_real_preprocessors() -> Result<()> {
        use std::{
            io::Write as _,
            process::{Command, Stdio},
        };
        for (compiler, timestamp_is_epoch) in [("/usr/bin/gcc", false), ("/usr/bin/clang", true)] {
            if !Path::new(compiler).is_file() {
                continue;
            }
            let run =
                |epoch: Option<&str>| -> Result<Vec<u8>> {
                    let environment = deterministic_environment(
                        epoch
                            .into_iter()
                            .map(|value| ("SOURCE_DATE_EPOCH".into(), value.into()))
                            .collect(),
                    );
                    let mut child = Command::new(compiler)
                        .args(["-E", "-P", "-x", "c", "-"])
                        .env_clear()
                        .envs(environment)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()?;
                    child.stdin.take().context("missing preprocessor stdin")?
                    .write_all(if timestamp_is_epoch {
                        b"const char *date = __DATE__, *time = __TIME__, *stamp = __TIMESTAMP__;\n"
                    } else {
                        b"const char *date = __DATE__, *time = __TIME__;\n"
                    })?;
                    let output = child.wait_with_output()?;
                    anyhow::ensure!(
                        output.status.success(),
                        "{}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    Ok(output.stdout)
                };
            let default = run(None)?;
            assert_eq!(default, run(Some("000"))?);
            assert_ne!(default, run(Some("1234567890"))?);
            let default = String::from_utf8(default)?;
            assert!(default.contains("Jan  1 1970"));
            assert!(default.contains("00:00:00"));
            if timestamp_is_epoch {
                assert!(default.contains("Thu Jan  1 00:00:00 1970"));
            }
        }
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn source_clock_qualification_uses_compiler_expansion_not_timestamp_spelling() -> Result<()> {
        use std::{
            io::Write as _,
            process::{Command, Stdio},
        };
        for compiler in ["/usr/bin/gcc", "/usr/bin/clang"] {
            if !Path::new(compiler).is_file() {
                continue;
            }
            let run = |source: &[u8], environment: &[(OsString, OsString)]| -> Result<Vec<u8>> {
                let mut child = Command::new(compiler)
                    .args(["-E", "-P", "-x", "c", "-"])
                    .env_clear()
                    .envs(environment.iter().cloned())
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;
                child
                    .stdin
                    .take()
                    .context("missing stdin")?
                    .write_all(source)?;
                let output = child.wait_with_output()?;
                anyhow::ensure!(
                    output.status.success(),
                    "compiler rejected clock: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                Ok(output.stdout)
            };
            for (source, epoch, expected) in [
                (b"const char *stamp = __DATE__;".as_slice(), "1", "0"),
                (b"const char *stamp = __DATE__;", "86401", "86400"),
                (b"const char *stamp = __TIME__;", "86401", "86401"),
                (b"int value = 42;", "86401", "0"),
            ] {
                let original =
                    deterministic_environment(vec![("SOURCE_DATE_EPOCH".into(), epoch.into())])
                        .into_iter()
                        .collect::<Vec<_>>();
                let before = run(source, &original)?;
                let qualified = qualify_source_epoch(original, |candidate| {
                    Ok(run(source, candidate)? == before)
                });
                assert_eq!(
                    qualified
                        .iter()
                        .find(|(name, _)| name == "SOURCE_DATE_EPOCH")
                        .map(|(_, value)| value.as_os_str()),
                    Some(OsStr::new(expected)),
                );
                assert_eq!(before, run(source, &qualified)?);
            }
        }
        Ok(())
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
