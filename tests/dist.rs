#![cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
#![recursion_limit = "256"]

extern crate assert_cmd;
extern crate log;
extern crate sccache;
extern crate serde_json;

use crate::harness::{
    WarmDistCase, WarmDistFixture, cargo_command, get_stats, init_cargo, read_stats,
    run_warm_regressions, sccache_command, start_local_daemon, stop_local_daemon, write_json_cfg,
    write_source,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use anyhow::ensure;
use assert_cmd::prelude::*;
use sccache::dist::{AssignJobResult, JobId, ServerIncoming, ServerOutgoing};
use std::env;
use std::ffi::OsStr;
use std::path::Path;
use std::process::Output;

use sccache::errors::*;

pub mod harness;
#[path = "harness/namespace.rs"]
mod namespace;
fn basic_compile(tmpdir: &Path, sccache_cfg_path: &Path, sccache_cached_cfg_path: &Path) -> Output {
    let envs: Vec<(_, &OsStr)> = vec![
        ("RUST_BACKTRACE", "1".as_ref()),
        ("SCCACHE_LOG", "debug".as_ref()),
        ("SCCACHE_CONF", sccache_cfg_path.as_ref()),
        ("SCCACHE_CACHED_CONF", sccache_cached_cfg_path.as_ref()),
    ];
    let source_file = "x.c";
    let obj_file = "x.o";
    write_source(
        tmpdir,
        source_file,
        "#if !defined(SCCACHE_TEST_DEFINE)\n#error SCCACHE_TEST_DEFINE is not defined\n#endif\nint x() { return 5; }",
    );
    sccache_command()
        .args([
            std::env::var("CC")
                .unwrap_or_else(|_| "gcc".to_string())
                .as_str(),
            "-c",
            "-DSCCACHE_TEST_DEFINE",
        ])
        .arg(tmpdir.join(source_file))
        .arg("-o")
        .arg(tmpdir.join(obj_file))
        .envs(envs)
        .output()
        .unwrap()
}

#[must_use = "the returned configuration is required by the test client"]
pub fn dist_test_sccache_client_cfg(system: &harness::DistSystem) -> sccache::config::FileConfig {
    let mut sccache_cfg = harness::sccache_client_cfg();
    system.configure_client(&mut sccache_cfg);
    sccache_cfg
}

#[test]
#[cfg_attr(not(feature = "dist-tests"), ignore)]
fn test_dist_basic() {
    let tmpdir = tempfile::Builder::new()
        .prefix("sccache_dist_test")
        .tempdir()
        .unwrap();
    let tmpdir = tmpdir.path();
    let sccache_dist = harness::sccache_path();

    let mut system = harness::DistSystem::new_cold(&sccache_dist, tmpdir);
    system.add_scheduler();

    let sccache_cfg = dist_test_sccache_client_cfg(&system);
    let sccache_cfg_path = tmpdir.join("sccache-cfg.json");
    write_json_cfg(tmpdir, "sccache-cfg.json", &sccache_cfg);
    let sccache_cached_cfg_path = tmpdir.join("sccache-cached-cfg");

    let node = system.add_node(sccache_cfg.clone(), 0);
    // The origin is a complete node even when it cannot execute a job.
    let status = system.scheduler_status().unwrap();
    assert_eq!(
        (
            status.num_servers,
            status.num_cpus,
            status.max_jobs,
            status.available_jobs
        ),
        (1, 0, 0, 0)
    );
    let _executor = system.add_node(sccache_cfg, 1);
    let status = system.scheduler_status().unwrap();
    assert_eq!(status.num_servers, 2);
    assert!(status.max_jobs > 0);
    basic_compile(tmpdir, &sccache_cfg_path, &sccache_cached_cfg_path)
        .assert()
        .success();

    let object = std::fs::read(tmpdir.join("x.o")).unwrap();
    std::fs::remove_file(tmpdir.join("x.o")).unwrap();
    basic_compile(tmpdir, &sccache_cfg_path, &sccache_cached_cfg_path)
        .assert()
        .success();
    assert_eq!(object, std::fs::read(tmpdir.join("x.o")).unwrap());

    get_stats(|info| {
        assert_eq!(1, info.stats.dist_compiles.values().sum::<usize>());
        assert_eq!(0, info.stats.dist_errors);
        assert_eq!(2, info.stats.compile_requests);

        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });
    assert!(stop_local_daemon());
    system.wait_service_exit(&node);
}

/// Managed C builds canonicalize ordinary DWARF checkout coordinates.
/// Prove cross-directory reuse against independent remote executions and
/// honor explicit debug mappings on real executions without partitioning warm
/// results solely for different DWARF strings.
#[cfg(target_os = "linux")]
fn dist_c_debug_compilation_directory_reuse(fixture: &mut WarmDistFixture) -> Result<()> {
    let case = fixture.case()?;
    let root = case.root.path();

    for compiler in ["gcc", "clang"] {
        let compiler_path = which::which(compiler)?;
        let first = root.join(compiler).join("a");
        let second = root.join(compiler).join("b");
        for cwd in [&first, &second] {
            std::fs::create_dir_all(cwd)?;
            write_source(cwd, "probe.c", "int multiply(int x) { return x * 7; }\n");
        }
        let compile = |cwd: &Path, refresh: bool, explicit: Option<&str>| -> Result<Vec<u8>> {
            let output = cwd.join("probe.o");
            if output.exists() {
                std::fs::remove_file(&output)?;
            }
            let mut command = sccache_command();
            command
                .arg(&compiler_path)
                .args(["-g", "-O2", "-c", "probe.c", "-o", "probe.o"])
                .current_dir(cwd)
                .env("SCCACHE_CONF", &case.config)
                .env("SCCACHE_CACHED_CONF", &case.cached_config);
            if let Some(explicit) = explicit {
                command.arg(format!("-fdebug-prefix-map={}={explicit}", cwd.display()));
            }
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
            let result = command.output()?;
            assert!(
                result.status.success(),
                "{compiler}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            Ok(std::fs::read(output)?)
        };
        let cold = compile(&first, false, None)?;
        assert_eq!(cold, compile(&second, false, None)?);
        get_stats(|info| {
            assert_eq!(1, info.stats.cache_misses.all());
            assert_eq!(1, info.stats.cache_hits.all());
        });
        assert_eq!(cold, compile(&second, true, None)?);
        use object::{Object as _, ObjectSection as _};
        let text = |bytes: &[u8]| -> Result<Vec<u8>> {
            Ok(object::File::parse(bytes)?
                .section_by_name(".text")
                .context("missing executable text section")?
                .data()?
                .to_vec())
        };
        let code = text(&cold)?;
        let mut previous = None;
        for (cwd, explicit) in [(&first, "/explicit/a"), (&second, "/explicit/b")] {
            if let Some(previous) = previous.take() {
                // A differing DWARF-only string is intentionally a hit, not
                // a new action. Replaying a different machine program is not.
                assert_eq!(compile(cwd, false, Some(explicit))?, previous);
            }
            let object = compile(cwd, true, Some(explicit))?;
            assert!(
                object
                    .windows(explicit.len())
                    .any(|bytes| bytes == explicit.as_bytes()),
                "{compiler} failed to apply the requested map on actual execution: {explicit}"
            );
            assert_eq!(text(&object)?, code);
            assert_eq!(object, compile(cwd, false, Some(explicit))?);
            previous = Some(object);
        }
        get_stats(|info| {
            assert_eq!(0, info.stats.dist_errors);
            assert_eq!(4, info.stats.cache_hits.all());
            assert_eq!(4, info.stats.cache_misses.all());
            assert_eq!(4, info.stats.dist_compiles.values().sum::<usize>());
        });
        crate::harness::zero_stats();
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn write_cpu_target_sources(root: &Path) {
    write_source(
        root,
        "native_target.c",
        r"
unsigned native_target_has_avx2(void) {
#if defined(__AVX2__)
    return 1;
#else
    return 0;
#endif
}
unsigned long native_target(unsigned long x, unsigned long y) {
    return (x * 17UL + y) ^ (y >> 7);
}
",
    );
    write_source(
        root,
        "specific_target.c",
        r"
#include <immintrin.h>
#if !defined(__AVX512F__)
#error explicit x86-64-v4 target must enable AVX-512 codegen
#endif
void specific_target(int *dst, const int *a, const int *b) {
    __m512i va = _mm512_loadu_si512((const void *)a);
    __m512i vb = _mm512_loadu_si512((const void *)b);
    _mm512_storeu_si512((void *)dst, _mm512_add_epi32(va, vb));
}
",
    );
    write_source(
        root,
        "native_target.cpp",
        r#"
extern "C" unsigned native_target_cpp_has_avx2(void) {
#if defined(__AVX2__)
    return 1;
#else
    return 0;
#endif
}
template<unsigned N> constexpr unsigned scale(unsigned x) { return x * N; }
static_assert(scale<3>(7) == 21);
extern "C" unsigned long native_target_cpp(unsigned long x, unsigned long y) {
    return (x * 17UL + y) ^ (y >> 7);
}
"#,
    );
    write_source(
        root,
        "specific_target.cpp",
        r#"
#include <immintrin.h>
#if !defined(__AVX512F__)
#error explicit x86-64-v4 must enable AVX-512 in C++ too
#endif
static_assert(2 * 3 == 6);
extern "C" void specific_target_cpp(int *dst, const int *a, const int *b) {
    __m512i va = _mm512_loadu_si512((const void *)a);
    __m512i vb = _mm512_loadu_si512((const void *)b);
    _mm512_storeu_si512((void *)dst, _mm512_add_epi32(va, vb));
}
"#,
    );
}

// Native is whatever the requesting compiler considers its CPU. Compare the
// complete object against its direct invocation rather than assuming a CPU's
// ISA feature dependencies or compiler-specific feature state.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn direct_cpu_target_reference(
    compiler: &std::path::Path,
    flags: &[&str],
    is_cxx: bool,
    source: &std::path::Path,
    output: &std::path::Path,
) -> Result<Vec<u8>> {
    let mut reference = std::process::Command::new(compiler);
    reference.args(flags);
    if is_cxx {
        reference.arg("-std=c++20");
    }
    let result = reference
        .arg("-c")
        .arg(source)
        .arg("-o")
        .arg(output)
        .output()?;
    ensure!(
        result.status.success(),
        "{} direct reference compilation failed: {}",
        compiler.display(),
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(std::fs::read(output)?)
}

/// GCC/Clang C and C++ jobs targeting native and explicit v4 must match the
/// initiating compiler's exact codegen even on a different worker CPU, and
/// every repeat must hit cache.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn dist_c_native_target_codegen_and_cache(fixture: &mut WarmDistFixture) -> Result<()> {
    let case = fixture.case()?;
    let root = case.root.path();
    let config_path = &case.config;
    let cached_config = &case.cached_config;

    write_cpu_target_sources(root);
    for (index, compiler) in ["gcc", "clang", "g++", "clang++"].into_iter().enumerate() {
        let compiler_path = which::which(compiler)?;
        let is_cxx = compiler.ends_with("++");
        for (case, flags, source) in [
            (
                "native",
                &["-O2", "-march=native", "-mno-avx2", "-mtune=native"][..],
                if is_cxx {
                    "native_target.cpp"
                } else {
                    "native_target.c"
                },
            ),
            (
                "v4",
                &["-O2", "-march=x86-64-v4"][..],
                if is_cxx {
                    "specific_target.cpp"
                } else {
                    "specific_target.c"
                },
            ),
        ] {
            let output = root.join(format!("{case}-{index}.o"));
            let compile_object = || {
                let mut command = sccache_command();
                command.arg(&compiler_path).args(flags);
                if is_cxx {
                    command.arg("-std=c++20");
                }
                let result = command
                    .arg("-c")
                    .arg(root.join(source))
                    .arg("-o")
                    .arg(&output)
                    .env("SCCACHE_CONF", config_path)
                    .env("SCCACHE_CACHED_CONF", cached_config)
                    .output()?;
                ensure!(
                    result.status.success(),
                    "{} {case} compilation failed: {}",
                    compiler_path.display(),
                    String::from_utf8_lossy(&result.stderr)
                );
                Ok::<_, anyhow::Error>(std::fs::read(&output)?)
            };
            let before = read_stats()?.stats;
            let first = compile_object()?;
            let cold = read_stats()?.stats;
            let misses = cold.cache_misses.all() - before.cache_misses.all();
            let hits = cold.cache_hits.all() - before.cache_hits.all();
            assert!(misses > 0, "cold {compiler} {case} did not execute");
            assert_eq!(cold.dist_errors, before.dist_errors);
            assert_eq!(
                cold.dist_compiles.values().sum::<usize>()
                    - before.dist_compiles.values().sum::<usize>(),
                usize::try_from(misses)?
            );
            ensure!(!first.is_empty(), "distributed compile produced no object");
            let reference_output = root.join(format!("reference-{case}-{index}.o"));
            assert_eq!(
                first,
                direct_cpu_target_reference(
                    &compiler_path,
                    flags,
                    is_cxx,
                    &root.join(source),
                    &reference_output
                )?,
                "{} {case} distributed codegen differs from requesting compiler",
                compiler_path.display()
            );
            std::fs::remove_file(&output)?;
            assert_eq!(compile_object()?, first);
            let warm = read_stats()?.stats;
            assert_eq!(
                warm.cache_misses.all(),
                cold.cache_misses.all(),
                "warm {compiler} {case} executed a worker"
            );
            assert_eq!(warm.dist_compiles, cold.dist_compiles);
            assert_eq!(warm.cache_hits.all() - cold.cache_hits.all(), misses + hits);
            assert_eq!(warm.dist_errors, cold.dist_errors);
        }
    }
    get_stats(|info| {
        assert_eq!(0, info.stats.dist_errors);
        assert_eq!(16, info.stats.compile_requests);
        assert_eq!(16, info.stats.requests_executed);
        assert_eq!(0, info.stats.compile_fails);
    });
    Ok(())
}

/// The daemon sees deliberately different sources at the exact paths used by
/// the caller. Cold misses must execute on a worker, not on the host.
#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(not(feature = "dist-tests"), ignore)]
fn test_dist_namespace_broker() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let mut system = harness::DistSystem::new(&harness::sccache_path(), &root);
    system.add_scheduler();
    let _worker = system.add_server(&[]);
    let mut cfg = harness::sccache_client_cfg();
    system.configure_client(&mut cfg);
    let config = root.join("sccache-cfg.json");
    write_json_cfg(&root, "sccache-cfg.json", &cfg);
    let cached_config = root.join("sccache-cached-cfg");
    let _ = stop_local_daemon();
    start_local_daemon(&config, &cached_config);

    let visible = root.join("visible");
    let private = root.join("private");
    let hidden_config = root.join("hidden-config");
    prepare_namespace_broker_sources(&visible, &private, &hidden_config)?;
    let script = r#"
set -eu
: <>/dev/null
"$2" --version >/dev/null
"$3" --version >/dev/null
"$1" "$2" -c probe.c -o probe.o
"$1" "$3" --crate-name probe --crate-type rlib --edition=2021 --emit=metadata,dep-info --out-dir . probe.rs
cp probe.o initial.o
cp libprobe.rmeta initial.rmeta
rm probe.o libprobe.rmeta
"$1" "$2" -c probe.c -o probe.o
"$1" "$3" --crate-name probe --crate-type rlib --edition=2021 --emit=metadata,dep-info --out-dir . probe.rs
cmp initial.o probe.o
cmp initial.rmeta libprobe.rmeta
"#;
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let sysroot = std::process::Command::new(rustc)
        .args(["--print", "sysroot"])
        .output()?;
    assert!(sysroot.status.success());
    let rustc =
        std::path::PathBuf::from(String::from_utf8(sysroot.stdout)?.trim()).join("bin/rustc");
    let gcc = which::which("gcc")?;
    let client = harness::sccache_path();
    let mut command = namespace::isolate(
        harness::prune_command(std::process::Command::new("bwrap")),
        &rustc,
        &root,
        Some(&client),
    )?;
    let output = command
        .arg("--bind")
        .arg(&private)
        .arg(&visible)
        .arg("--ro-bind")
        .arg(&hidden_config)
        .arg(&config)
        .arg("--tmpfs")
        .arg(root.join("client-cache"))
        .arg("--chdir")
        .arg(&visible)
        .args(["--", "/bin/sh", "-c", script, "namespace-test"])
        .arg(harness::sccache_path())
        .arg(gcc)
        .arg(rustc)
        .env("SCCACHE_CLIENT_SIDE", "1")
        .env("SCCACHE_CONF", visible.join("config.json"))
        .env("SCCACHE_CACHED_CONF", visible.join("cached-config"))
        .env_remove("SCCACHE_ERROR_LOG")
        .env("SCCACHE_LOG", "sccache=debug")
        .env_remove("CARGO_INCREMENTAL")
        .env_remove("CARGO_BUILD_INCREMENTAL")
        .env("CARGO_PKG_NAME", "probe")
        .output()?;
    eprintln!(
        "namespace compiler stdout:\n{}\nnamespace compiler stderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success());
    assert!(private.join("probe.o").is_file());
    assert!(private.join("libprobe.rmeta").is_file());
    assert!(!visible.join("probe.o").exists());
    assert!(!visible.join("libprobe.rmeta").exists());
    get_stats(|info| {
        assert_eq!(2, info.stats.dist_compiles.values().sum::<usize>());
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(0, info.stats.dist_errors);
    });
    Ok(())
}

#[cfg(target_os = "linux")]
fn prepare_namespace_broker_sources(
    visible: &Path,
    private: &Path,
    hidden_config: &Path,
) -> Result<()> {
    use std::fs;
    fs::create_dir(visible)?;
    fs::create_dir(private)?;
    fs::write(visible.join("probe.c"), "#error wrong host source")?;
    fs::write(
        visible.join("probe.rs"),
        "compile_error!(\"wrong host source\");",
    )?;
    fs::write(
        private.join("probe.c"),
        "int namespace_probe(void) { return 42; }",
    )?;
    fs::write(
        private.join("probe.rs"),
        "pub fn namespace_probe() -> u32 { 42 }",
    )?;
    fs::write(private.join("config.json"), "{}")?;
    fs::write(hidden_config, "{}")?;
    Ok(())
}

/// Actual compiler scripts: only an explicitly attested transparent launcher
/// shares the real GCC cache identity and remote toolchain. An arbitrary
/// script that changes flags must retain its exact remote compilation semantics.
#[cfg(unix)]
fn dist_c_compiler_aliases(fixture: &mut WarmDistFixture) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let gcc = which::which("gcc")?;
    let script = format!("#!/bin/sh\nexec '{}' \"$@\"\n", gcc.display());
    let modified = format!(
        "#!/bin/sh\nexec '{}' -DWRAPPER_VALUE=42 \"$@\"\n",
        gcc.display()
    );
    let case = fixture.case_configured(|root, cfg| {
        let root = root.canonicalize()?;
        let transparent = root.join("cc");
        let modifying = root.join("other-cc");
        for (file, contents) in [(&transparent, &script), (&modifying, &modified)] {
            std::fs::write(file, contents)?;
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755))?;
        }
        cfg.compiler_aliases.0.insert(
            transparent,
            sccache::config::CompilerAlias {
                compiler: gcc.clone(),
                blake3: blake3::hash(script.as_bytes()).to_hex().to_string(),
            },
        );
        Ok(())
    })?;
    let root = case.root.path().canonicalize()?;
    let transparent = root.join("cc");
    let modifying = root.join("other-cc");
    let config = &case.config;
    let cached_config = &case.cached_config;
    let source = root.join("probe.c");
    let object = root.join("probe.o");
    std::fs::write(
        &source,
        "#ifndef WRAPPER_VALUE\n#define WRAPPER_VALUE 11\n#endif\nint marker(void) { return WRAPPER_VALUE; }\n",
    )?;
    let compile = |compiler: &Path| -> Result<Output> {
        Ok(sccache_command()
            .arg(compiler)
            .arg("-c")
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .env("SCCACHE_CONF", config)
            .env("SCCACHE_CACHED_CONF", cached_config)
            .current_dir(&root)
            .output()?)
    };
    let first = compile(&transparent)?;
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let ordinary = std::fs::read(&object)?;
    std::fs::remove_file(&object)?;
    let direct = compile(&gcc)?;
    assert!(
        direct.status.success(),
        "{}",
        String::from_utf8_lossy(&direct.stderr)
    );
    assert_eq!(ordinary, std::fs::read(&object)?);
    std::fs::remove_file(&object)?;
    let reference = root.join("reference.o");
    let reference_result = std::process::Command::new(&modifying)
        .arg("-c")
        .arg(&source)
        .arg("-o")
        .arg(&reference)
        .current_dir(&root)
        .output()?;
    assert!(reference_result.status.success());
    let expected = std::fs::read(&reference)?;
    assert_ne!(ordinary, expected);
    // An unlisted wrapper is a distinct exact driver, not a transparent alias.
    for _ in 0..2 {
        let altered = compile(&modifying)?;
        assert!(
            altered.status.success(),
            "{}",
            String::from_utf8_lossy(&altered.stderr)
        );
        assert_eq!(expected, std::fs::read(&object)?);
        std::fs::remove_file(&object)?;
    }
    // A changed formerly transparent wrapper must never reuse the alias.
    std::fs::write(&transparent, modified)?;
    let changed = compile(&transparent)?;
    assert!(!changed.status.success());
    assert!(String::from_utf8_lossy(&changed.stderr).contains("alias digest mismatch"));
    assert!(!object.exists());
    get_stats(|info| {
        assert_eq!(2, info.stats.dist_compiles.values().sum::<usize>());
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(0, info.stats.dist_errors);
    });
    Ok(())
}

// A successful assembler diagnostic may intentionally leave the object
// absent or retain an existing file. Cache its diagnostic stream, not an object.
fn dist_c_success_without_object(fixture: &mut WarmDistFixture) -> Result<()> {
    let case = fixture.case()?;
    let root = case.root.path().canonicalize()?;
    let config = &case.config;
    let cached_config = &case.cached_config;

    let source = root.join("probe.S");
    let object = root.join("probe.o");
    std::fs::write(&source, ".text\n.globl probe\nprobe:\nret\n")?;
    let compile = |diagnostic: bool| -> Result<Output> {
        let mut command = sccache_command();
        command
            .arg("gcc")
            .args(["-c", "-x", "assembler-with-cpp"])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .env("SCCACHE_CONF", config)
            .env("SCCACHE_CACHED_CONF", cached_config)
            .current_dir(&root);
        if diagnostic {
            command.arg("-Wa,--version");
        }
        Ok(command.output()?)
    };
    let first = compile(true)?;
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(String::from_utf8_lossy(&first.stdout).contains("GNU assembler"));
    assert!(!object.exists());
    std::fs::write(&object, b"previous object")?;
    let second = compile(true)?;
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(first.stderr, second.stderr);
    assert_eq!(std::fs::read(&object)?, b"previous object");
    let ordinary = compile(false)?;
    assert!(
        ordinary.status.success(),
        "{}",
        String::from_utf8_lossy(&ordinary.stderr)
    );
    let expected = std::fs::read(&object)?;
    assert_ne!(expected, b"previous object");
    std::fs::remove_file(&object)?;
    assert!(compile(false)?.status.success());
    assert_eq!(std::fs::read(&object)?, expected);
    get_stats(|info| {
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.dist_compiles.values().sum::<usize>());
    });
    Ok(())
}

#[test]
#[cfg_attr(not(feature = "dist-tests"), ignore)]
fn test_dist_restartedserver() {
    let tmpdir = tempfile::Builder::new()
        .prefix("sccache_dist_test")
        .tempdir()
        .unwrap();
    let tmpdir = tmpdir.path();
    let sccache_dist = harness::sccache_path();

    let mut system = harness::DistSystem::new_cold(&sccache_dist, tmpdir);
    system.add_scheduler();
    let notify_path = tmpdir.join("worker-ready.sock");
    let notification = std::os::unix::net::UnixDatagram::bind(&notify_path).unwrap();
    notification
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let wait_ready = || {
        let mut message = [0; 128];
        let count = notification.recv(&mut message).unwrap();
        assert!(
            std::str::from_utf8(&message[..count])
                .unwrap()
                .lines()
                .any(|line| line == "READY=1")
        );
    };
    let server_handle = system.add_server(&[("NOTIFY_SOCKET", notify_path.to_str().unwrap())]);
    wait_ready();

    let sccache_cfg = dist_test_sccache_client_cfg(&system);
    let sccache_cfg_path = tmpdir.join("sccache-cfg.json");
    write_json_cfg(tmpdir, "sccache-cfg.json", &sccache_cfg);
    let sccache_cached_cfg_path = tmpdir.join("sccache-cached-cfg");

    let _ = stop_local_daemon();
    start_local_daemon(&sccache_cfg_path, &sccache_cached_cfg_path);
    basic_compile(tmpdir, &sccache_cfg_path, &sccache_cached_cfg_path)
        .assert()
        .success();

    system.restart_server(&server_handle);
    wait_ready();
    basic_compile(tmpdir, &sccache_cfg_path, &sccache_cached_cfg_path)
        .assert()
        .success();

    get_stats(|info| {
        assert_eq!(1, info.stats.dist_compiles.values().sum::<usize>());
        assert_eq!(0, info.stats.dist_errors);
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });
    system.terminate_worker(&server_handle);
}

#[test]
#[cfg_attr(not(feature = "dist-tests"), ignore)]
fn test_dist_nobuilder() {
    let tmpdir = tempfile::Builder::new()
        .prefix("sccache_dist_test")
        .tempdir()
        .unwrap();
    let tmpdir = tmpdir.path();
    let sccache_dist = harness::sccache_path();

    let mut system = harness::DistSystem::new_cold(&sccache_dist, tmpdir);
    system.add_scheduler();

    let sccache_cfg = dist_test_sccache_client_cfg(&system);
    let sccache_cfg_path = tmpdir.join("sccache-cfg.json");
    write_json_cfg(tmpdir, "sccache-cfg.json", &sccache_cfg);
    let sccache_cached_cfg_path = tmpdir.join("sccache-cached-cfg");

    let _ = stop_local_daemon();
    start_local_daemon(&sccache_cfg_path, &sccache_cached_cfg_path);
    basic_compile(tmpdir, &sccache_cfg_path, &sccache_cached_cfg_path)
        .assert()
        .failure();
    assert!(!tmpdir.join("x.o").exists());

    get_stats(|info| {
        assert_eq!(0, info.stats.dist_compiles.values().sum::<usize>());
        assert_eq!(0, info.stats.cache_hits.all());
    });
}

struct FailingServer {
    ingress: std::sync::Arc<sccache::build_runtime::TreeIngress>,
}
impl ServerIncoming for FailingServer {
    fn executing_jobs(&self) -> usize {
        0
    }
    fn native_metadata_limit(&self) -> usize {
        64 * 1024 * 1024
    }

    fn handle_native_blob(
        &self,
        _blob: sccache::build_runtime::BlobRef,
    ) -> Result<Option<sccache::dist::WorkerBlobSource>> {
        Ok(None)
    }

    fn handle_owner_lease(
        &self,
        _request: sccache::build_runtime::wire::OwnerLeaseRequest,
    ) -> Result<sccache::build_runtime::wire::OwnerLeaseReply> {
        anyhow::bail!("mock has no resident results")
    }

    fn handle_package_catalog(
        &self,
        _missing: &[sccache::build_runtime::BlobRef],
    ) -> Result<sccache::build_runtime::PackageCatalog> {
        Ok(sccache::build_runtime::PackageCatalog::default())
    }

    fn package_service(&self) -> Option<std::sync::Arc<sccache::dist::http::PackageService>> {
        None
    }

    #[cfg(target_os = "linux")]
    fn replica_receiver(&self) -> Option<std::sync::Arc<sccache::dist::native::ReplicaReceiver>> {
        None
    }

    fn tree_ingress(&self) -> std::sync::Arc<sccache::build_runtime::TreeIngress> {
        std::sync::Arc::clone(&self.ingress)
    }

    fn capabilities(&self) -> sccache::dist::WorkerCapabilities {
        sccache::dist::WorkerCapabilities {
            native_platform: Some(sccache::build_runtime::ContentId::of(
                harness::TEST_PLATFORM.as_bytes(),
            )),
            nonrandomized_address_space: false,
            native_placement: sccache::dist::NativePlacement {
                queue: sccache::dist::NativeQueueSnapshot {
                    capacity: 4,
                    compiler_slots: 1,
                    staging_slots: 4,
                    publication_slots: 4,
                    receipt_credits: 65536,
                    ..Default::default()
                },
                ..Default::default()
            },
        }
    }
    fn sample_worker_report(&self) -> sccache::dist::WorkerCapabilities {
        self.capabilities()
    }

    fn take_worker_queue_delta(&self) -> Option<sccache::dist::NativeQueueDelta> {
        None
    }

    fn handle_reconcile_delta(&self, _: u64, _: &[JobId], _: std::time::Instant) -> Result<usize> {
        Ok(0)
    }

    fn handle_assign_native_job(
        &self,
        _requester: std::sync::Arc<dyn ServerOutgoing>,
        _job_id: JobId,
        _assignment: sccache::dist::NativeAssignment,
    ) -> Result<AssignJobResult> {
        anyhow::bail!("synthetic native assignment failure")
    }
    fn handle_run_native_job(
        &self,
        _job_id: JobId,
        _request: sccache::build_runtime::wire::NativeRunRequest,
    ) -> Result<sccache::build_runtime::wire::NativeRunResult> {
        anyhow::bail!("mock does not execute native assignments")
    }
    fn watch_native_job(
        &self,
        _job_id: JobId,
        _after: Option<sccache::build_runtime::wire::NativeJobPhase>,
    ) -> impl std::future::Future<Output = Option<sccache::build_runtime::wire::NativeJobPhase>> + Send
    {
        std::future::ready(None)
    }
    fn handle_reconcile_assignments(
        &self,
        _scheduler_incarnation: u64,
        _assigned_job_ids: &[JobId],
        _heartbeat_started_at: std::time::Instant,
    ) -> Result<usize> {
        // This mock stores no pending assignments.
        Ok(0)
    }
}

#[test]
fn failing_server_process() -> Result<()> {
    let Some(listener_fd) = env::var_os(harness::CUSTOM_SERVER_LISTENER_ENV) else {
        return Ok(());
    };
    let fd = listener_fd
        .to_string_lossy()
        .parse::<i32>()
        .context("custom server listener descriptor")?;
    // SAFETY: the fixture launcher passes an unowned inherited socket.
    let mut activation =
        unsafe { sccache::dist::http::activation::ListenerActivation::from_inherited_fds(&[fd]) }?;
    let server_addr = activation
        .addresses()
        .next()
        .context("missing custom listener")?;
    let socket = activation.take(server_addr);
    activation.finish()?;
    let scheduler_url = env::var(harness::CUSTOM_SERVER_SCHEDULER_ENV)
        .context("custom server scheduler URL should be provided")?;
    let token = env::var(harness::CUSTOM_SERVER_TOKEN_ENV)
        .context("custom server token should be provided")?;
    let cluster: sccache_peer_identity::PeerConfig =
        serde_json::from_str(&env::var(harness::CUSTOM_SERVER_CLUSTER_ENV)?)?;
    // The parent fixture owns the entire directory, including this store.
    let store = sccache::build_runtime::NativeStore::open(&cluster.directory.join("cas"))?;
    let ingress = std::sync::Arc::new(sccache::build_runtime::TreeIngress::new(
        store,
        sccache::build_runtime::TreeIngressLimits {
            idle_timeout: std::time::Duration::from_secs(60),
            metadata_bytes: 64 * 1024 * 1024,
            concurrent_uploads: 4,
            uploads_per_tree: 4,
        },
    )?);
    let runtime = sccache::http_client::initialize_node_runtime(
        sccache::dist::http::Server::<FailingServer>::required_blocking_threads() + 512,
    )?;
    let server = sccache::dist::http::Server::new(
        server_addr,
        Some(server_addr),
        None,
        sccache::dist::cluster::PeerTransport::new(sccache::dist::cluster::open_peer(
            cluster,
            &url::Url::parse(&scheduler_url)?,
            sccache_cluster_identity::Role::Node,
            move || Ok(token.clone()),
        )?),
        None,
        FailingServer { ingress },
    )
    .context("custom failing server should initialize")?;
    env_logger::try_init().ok();
    let mut service = server.prepare(socket, tokio_util::sync::CancellationToken::new())?;
    runtime
        .block_on(service.run())
        .context("custom failing server should run")
}

#[test]
#[cfg_attr(not(feature = "dist-tests"), ignore)]
fn test_dist_failingserver() {
    let tmpdir = tempfile::Builder::new()
        .prefix("sccache_dist_test")
        .tempdir()
        .unwrap();
    let tmpdir = tmpdir.path();
    let sccache_dist = harness::sccache_path();

    let mut system = harness::DistSystem::new_cold(&sccache_dist, tmpdir);
    system.add_scheduler();
    system.add_custom_server_process("failing_server_process");

    let sccache_cfg = dist_test_sccache_client_cfg(&system);
    let sccache_cfg_path = tmpdir.join("sccache-cfg.json");
    write_json_cfg(tmpdir, "sccache-cfg.json", &sccache_cfg);
    let sccache_cached_cfg_path = tmpdir.join("sccache-cached-cfg");

    let _ = stop_local_daemon();
    start_local_daemon(&sccache_cfg_path, &sccache_cached_cfg_path);
    basic_compile(tmpdir, &sccache_cfg_path, &sccache_cached_cfg_path)
        .assert()
        .failure();
    assert!(!tmpdir.join("x.o").exists());

    get_stats(|info| {
        assert_eq!(0, info.stats.dist_compiles.values().sum::<usize>());
        assert_eq!(0, info.stats.cache_hits.all());
    });
}

fn dist_stock_cargo_build(fixture: &mut WarmDistFixture) -> Result<()> {
    let case = fixture.case()?;
    let project = init_cargo(case.root.path(), "sccache-dist-test");
    let dependency = init_cargo(&project, "dependency");
    // Real stock Cargo dependency and build-script edges, without downloading
    // or compiling an unrelated registry package just to exercise them.
    write_source(
        &project,
        "Cargo.toml",
        r#"[package]
name = "sccache-dist-test"
version = "0.1.0"
edition = "2021"
[dependencies]
fixture-dependency = { path = "dependency" }
"#,
    );
    write_source(
        &dependency,
        "Cargo.toml",
        r#"[package]
name = "fixture-dependency"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_source(
        &dependency,
        "build.rs",
        r#"fn main() { println!("cargo::rustc-env=FIXTURE_VALUE=42"); }"#,
    );
    write_source(
        &dependency,
        "src/lib.rs",
        r#"pub fn value() -> &'static str { env!("FIXTURE_VALUE") }"#,
    );
    write_source(
        &project,
        "src/main.rs",
        r#"fn main() { println!("{}", fixture_dependency::value()); }"#,
    );
    let output = cargo_command()
        .current_dir(&project)
        .args(["build", "--offline"])
        .env("RUSTC_WRAPPER", harness::sccache_path())
        .env("RUSTC", harness::fixture_rustc()?)
        .env("CARGO_TARGET_DIR", "target")
        .env("SCCACHE_CONF", &case.config)
        .env("SCCACHE_CACHED_CONF", &case.cached_config)
        .output()?;
    assert!(
        !String::from_utf8_lossy(&output.stderr)
            .contains("warning: failed to connect to jobserver from environment variable")
    );
    output.assert().success();
    std::process::Command::new(project.join("target/debug/sccache-dist-test"))
        .assert()
        .success()
        .stdout("42\n");
    get_stats(|info| {
        assert!(info.stats.dist_compiles.values().sum::<usize>() >= 3);
        assert_eq!(0, info.stats.dist_errors);
        assert!(info.stats.compile_requests >= 2);
        assert!(info.stats.requests_executed >= 2);
        assert_eq!(0, info.stats.cache_hits.all());
        assert!(info.stats.cache_misses.all() >= 3);
    });
    Ok(())
}

// Explicitly observed environment values are caller-visible program data.
// Both layout preferences must preserve the physical value and the files
// actually read during compilation.
#[test]
#[cfg(unix)]
#[cfg_attr(not(feature = "dist-tests"), ignore)]
fn test_dist_rust_observed_environment() -> Result<()> {
    let mut fixture = WarmDistFixture::new(&[("SCCACHE_OBSERVED_MISSING", "worker-only")])?;
    let case = fixture.case()?;
    let root = case.root.path();
    let cfg_path = &case.config;
    let cached_cfg = &case.cached_config;

    let project = init_cargo(root, "observed_env");
    write_source(
        &project,
        "Cargo.toml",
        "[package]\nname = \"observed_env\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_source(&project, "payload.txt", "physical input");
    write_source(
        &project,
        "src/lib.rs",
        r#"
pub const ROOT: &str = env!("CARGO_MANIFEST_DIR");
pub const PAYLOAD: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/payload.txt"));
pub const EMPTY: Option<&str> = option_env!("SCCACHE_OBSERVED_EMPTY");
pub const MISSING: Option<&str> = option_env!("SCCACHE_OBSERVED_MISSING");
pub const EPOCH: Option<&str> = option_env!("SOURCE_DATE_EPOCH");
"#,
    );
    write_source(
        &project,
        "src/main.rs",
        r#"
fn main() {
    let expected = std::env::args_os().nth(1).expect("expected manifest directory");
    assert_eq!(std::path::Path::new(observed_env::ROOT), std::path::Path::new(&expected));
    assert_eq!(observed_env::PAYLOAD, "physical input");
    assert_eq!(observed_env::EMPTY, Some(""));
    assert_eq!(observed_env::MISSING, None);
    assert_eq!(observed_env::EPOCH, Some("86400"));
}
"#,
    );
    for canonical in [true, false] {
        let target = root.join(if canonical { "canonical" } else { "physical" });
        let mut command = cargo_command();
        command
            .current_dir(&project)
            .args(["run", "--quiet", "--"])
            .arg(&project)
            .env("RUSTC_WRAPPER", harness::sccache_path())
            .env("RUSTC", harness::fixture_rustc()?)
            .env("SCCACHE_CONF", cfg_path)
            .env("SCCACHE_CACHED_CONF", cached_cfg)
            .env(
                "SCCACHE_EXPERIMENTAL_CANONICAL_RUST",
                if canonical { "1" } else { "0" },
            )
            .env("SCCACHE_CANONICAL_BUILD_ROOT", &project)
            .env("CARGO_TARGET_DIR", target)
            .env("SCCACHE_OBSERVED_EMPTY", "")
            .env("SOURCE_DATE_EPOCH", "86400")
            .env_remove("SCCACHE_OBSERVED_MISSING")
            .assert()
            .success();
    }
    get_stats(|info| {
        // Two libraries and two executables completed. The executable's
        // live-link route may use a different number of actions per layout;
        // the program above verifies the actual observed environment.
        assert_eq!(4, info.stats.requests_executed);
        assert_eq!(0, info.stats.requests_not_cacheable);
        assert_eq!(0, info.stats.compile_fails);
        assert_eq!(0, info.stats.dist_errors);
        let workers = info.stats.dist_compiles.values().sum::<usize>();
        assert_eq!(workers as u64, info.stats.cache_misses.all());
        assert!(workers as u64 + info.stats.cache_hits.all() >= 4);
    });
    Ok(())
}

/// The policy directory is tracked by Clippy itself and can also be observed
/// by user source. The worker must resolve the original spelling, not a
/// rewritten environment value, with the exact policy contents.
#[cfg(unix)]
fn rust_clippy_observed_paths(fixture: &mut WarmDistFixture) -> Result<()> {
    use std::fs;
    let case = fixture.case()?;
    let root = case.root.path().canonicalize()?;
    let cfg_path = &case.config;
    let cached_cfg = &case.cached_config;

    let project = root.join("source");
    let target = root.join("target");
    let cases = prepare_clippy_policy_cases(&root, &project, &target)?;
    let clippy = fixture_clippy_driver()?;
    let tmpdir = root.join("scripts/../tempdir");
    for (name, spelling) in &cases {
        let source = project.join(format!("{name}.rs"));
        let metadata = target.join(format!("lib{name}.rmeta"));
        let observed = spelling.to_str().context("non-UTF8 config path")?;
        let observed_tmp = tmpdir.to_str().context("non-UTF8 temporary path")?;
        fs::write(&source, observed_clippy_source(observed, observed_tmp))?;
        let compile = || {
            let mut command = sccache_command();
            for (key, _) in env::vars_os() {
                if key.to_string_lossy().starts_with("CARGO") || key == "OUT_DIR" {
                    command.env_remove(key);
                }
            }
            command
                .current_dir(&project)
                .arg(&clippy)
                .args([
                    "rustc",
                    "--edition=2024",
                    "--crate-name",
                    name,
                    "--crate-type",
                    "lib",
                    "--emit=metadata,dep-info",
                    "-Wclippy::disallowed_names",
                ])
                .arg("--out-dir")
                .arg(&target)
                .arg(&source)
                .env("CLIPPY_CONF_DIR", spelling)
                .env_remove("CLIPPY_ARGS")
                .env("TMPDIR", &tmpdir)
                .env("SCCACHE_CONF", cfg_path)
                .env("SCCACHE_CACHED_CONF", cached_cfg)
                .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                .env("SCCACHE_CANONICAL_BUILD_ROOT", &project)
                .env("SCCACHE_CANONICAL_TARGET_ROOT", &target);
            command
        };
        let first = compile().output()?;
        assert!(
            first.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&first.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&first.stderr)
                .contains("use of a disallowed/placeholder name")
        );
        let initial = fs::read(&metadata)?;
        assert_ne!(initial, [] as [u8; 0]);
        fs::remove_file(&metadata)?;
        let cached = compile().output()?;
        assert!(cached.status.success());
        assert_eq!(cached.stderr, first.stderr);
        assert_eq!(fs::read(&metadata)?, initial);

        // Changing only the resolved policy must invalidate the cache, run
        // on the worker, and enforce the new lint rather than reuse success.
        let resolved = project.join(spelling).canonicalize()?.join("clippy.toml");
        fs::write(&resolved, CLIPPY_DENY_POLICY)?;
        fs::remove_file(&metadata)?;
        let result = compile().output()?;
        assert!(
            result.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains("use of a disallowed/placeholder name"),
            "{name}: unexpected diagnostic: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_ne!(
            fs::read(&metadata)?,
            initial,
            "changed policy must change embedded metadata"
        );
        fs::write(&resolved, CLIPPY_ALLOW_POLICY)?;
    }
    let count = cases.len();
    let expected_hits = u64::try_from(count)?;
    get_stats(move |info| {
        assert_eq!(count * 2, info.stats.dist_compiles.values().sum::<usize>());
        assert_eq!(expected_hits, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.dist_errors);
    });
    Ok(())
}

#[cfg(unix)]
fn fixture_clippy_driver() -> Result<std::path::PathBuf> {
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let sysroot = std::process::Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()?;
    assert!(sysroot.status.success());
    let clippy = Path::new(std::str::from_utf8(&sysroot.stdout)?.trim()).join("bin/clippy-driver");
    assert!(clippy.is_file(), "Install the toolchain's Clippy component");
    Ok(clippy)
}

#[cfg(unix)]
const CLIPPY_ALLOW_POLICY: &str = "disallowed-names = []\n";
#[cfg(unix)]
const CLIPPY_DENY_POLICY: &str = "disallowed-names = [\"policy_denied_name\"]\n";

#[cfg(unix)]
fn prepare_clippy_policy_cases(
    root: &Path,
    project: &Path,
    target: &Path,
) -> Result<[(&'static str, std::path::PathBuf); 5]> {
    use std::{fs, os::unix::fs::symlink};
    let policy = root.join("policy");
    let other_policy = root.join("other/policy");
    for path in [
        project,
        target,
        &policy,
        &other_policy,
        &root.join("other/traversal"),
        &root.join("scripts"),
        &root.join("tempdir"),
        &project.join("policy"),
    ] {
        fs::create_dir_all(path)?;
    }
    fs::write(policy.join("clippy.toml"), CLIPPY_ALLOW_POLICY)?;
    fs::write(other_policy.join("actual.toml"), CLIPPY_ALLOW_POLICY)?;
    symlink("actual.toml", other_policy.join("clippy.toml"))?;
    // Flattening the link/.. pair would select source/policy (the decoy),
    // whereas the kernel enters other/traversal and then selects other/policy.
    fs::write(project.join("policy/clippy.toml"), CLIPPY_DENY_POLICY)?;
    symlink("../other/traversal", project.join("hop"))?;
    symlink("hop", project.join("link"))?;
    symlink(&policy, root.join("absolute-alias"))?;

    Ok([
        ("normalized", policy),
        ("lexical", root.join("scripts/../policy")),
        ("relative", Path::new("../policy").to_owned()),
        ("symlink_parent", Path::new("link/../policy").to_owned()),
        ("absolute_alias", root.join("absolute-alias")),
    ])
}

#[cfg(unix)]
fn observed_clippy_source(observed: &str, observed_tmp: &str) -> String {
    format!(
        r#"
pub const OBSERVED: &str = env!("CLIPPY_CONF_DIR");
pub const TEMP: &str = env!("TMPDIR");
pub const POLICY: &str = include_str!(concat!(env!("CLIPPY_CONF_DIR"), "/clippy.toml"));
const fn equal(a: &[u8], b: &[u8]) -> bool {{
    if a.len() != b.len() {{ return false; }}
    let mut i = 0;
    while i < a.len() {{
        if a[i] != b[i] {{ return false; }}
        i += 1;
    }}
    true
}}
const _: () = assert!(equal(OBSERVED.as_bytes(), {observed:?}.as_bytes()));
const _: () = assert!(equal(TEMP.as_bytes(), {observed_tmp:?}.as_bytes()));
pub fn marker() -> u32 {{ let policy_denied_name = 11; policy_denied_name + 1 }}
"#
    )
}

// MinGW's raw-dylib import library is generated during rlib compilation.
#[cfg(target_os = "linux")]
fn rust_windows_gnu_dlltool(fixture: &mut WarmDistFixture) -> Result<()> {
    use std::io::Write;
    let case = fixture.case()?;
    let root = case.root.path();
    let cfg_path = &case.config;
    let cached_cfg = &case.cached_config;

    let tools = root.join("auxiliary tools");
    std::fs::create_dir(&tools)?;
    let dlltool = tools.join("x86_64-w64-mingw32-dlltool");
    let assembler = tools.join("x86_64-w64-mingw32-as");
    std::fs::copy(
        which::which("x86_64-w64-mingw32-dlltool").context("MinGW dlltool test prerequisite")?,
        &dlltool,
    )?;
    std::fs::copy(
        which::which("x86_64-w64-mingw32-as").context("MinGW assembler test prerequisite")?,
        &assembler,
    )?;
    write_source(
        root,
        "raw.rs",
        r#"
#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" { fn GetTickCount() -> u32; }
pub fn ticks() -> u32 { unsafe { GetTickCount() } }
"#,
    );
    let compiler = harness::fixture_rustc()?;
    let output = root.join("libraw.rlib");
    let compile = |explicit: bool| {
        let mut command = sccache_command();
        for (key, _) in env::vars_os() {
            if key.to_string_lossy().starts_with("CARGO") || key == "OUT_DIR" {
                command.env_remove(key);
            }
        }
        command.current_dir(root).arg(&compiler).args([
            "--edition=2024",
            "--crate-name=raw",
            "--crate-type=rlib",
            "--target=x86_64-pc-windows-gnu",
            "--emit=link,dep-info",
            "--out-dir",
            ".",
        ]);
        if explicit {
            command
                .arg("-C")
                .arg(format!("dlltool={}", dlltool.display()));
        }
        command
            .arg("raw.rs")
            .env("SCCACHE_CONF", cfg_path)
            .env("SCCACHE_CACHED_CONF", cached_cfg)
            .assert()
            .success();
    };
    for explicit in [false, true] {
        compile(explicit);
        let expected = std::fs::read(&output)?;
        assert!(expected.starts_with(b"!<arch>\n"));
        std::fs::remove_file(&output)?;
        compile(explicit);
        assert_eq!(std::fs::read(&output)?, expected);
    }
    // A byte-identical result from a changed tool still needs a new key.
    // Trailing data does not change ELF execution.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&assembler)?
        .write_all(b"identity mutation")?;
    std::fs::remove_file(&output)?;
    compile(true);
    get_stats(|info| {
        assert_eq!(3, info.stats.dist_compiles.values().sum::<usize>());
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.dist_errors);
    });
    Ok(())
}

// Check the real worker and cache restoration, including zero-length rmeta
// marker files required by Cargo for executable and test targets.
#[cfg(unix)]
fn rust_metadata_outputs(fixture: &mut WarmDistFixture) -> Result<()> {
    let case = fixture.case()?;
    let root = case.root.path();
    let cfg_path = &case.config;
    let cached_cfg = &case.cached_config;

    let source = root.join("source");
    std::fs::create_dir(&source)?;
    let output = root.join("output");
    std::fs::create_dir(&output)?;
    write_source(&source, "common.rs", "pub fn marker() {} fn main() {}");
    write_source(
        &source,
        "macro.rs",
        r"
extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro] pub fn identity(input: TokenStream) -> TokenStream { input }
",
    );
    let compiler = harness::fixture_rustc()?;
    let cases: &[(&str, &[&str])] = &[
        ("executable", &["--crate-type", "bin"]),
        ("implicit", &[]),
        ("unit_test", &["--test"]),
        ("lib_test", &["--crate-type", "lib", "--test"]),
        ("rlib", &["--crate-type", "rlib"]),
        ("dylib", &["--crate-type", "dylib"]),
        ("staticlib", &["--crate-type", "staticlib"]),
        ("cdylib", &["--crate-type", "cdylib"]),
        ("proc_macro", &["--crate-type", "proc-macro"]),
    ];
    for (name, flags) in cases {
        let src = if *name == "proc_macro" {
            "macro.rs"
        } else {
            "common.rs"
        };
        let metadata = output.join(format!("lib{name}-regression.rmeta"));
        let dep_info = output.join(format!("{name}-regression.d"));
        let compile = || {
            let mut command = sccache_command();
            for (key, _) in env::vars_os() {
                if key.to_string_lossy().starts_with("CARGO") || key == "OUT_DIR" {
                    command.env_remove(key);
                }
            }
            command
                .current_dir(&source)
                .arg(&compiler)
                .args([
                    "--crate-name",
                    name,
                    "--emit",
                    "metadata,dep-info",
                    "-C",
                    "extra-filename=-regression",
                ])
                .args(*flags)
                .arg("--out-dir")
                .arg(&output)
                .arg(src)
                .env("SCCACHE_CONF", cfg_path)
                .env("SCCACHE_CACHED_CONF", cached_cfg)
                .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                .env("SCCACHE_CANONICAL_BUILD_ROOT", &source)
                .env("SCCACHE_CANONICAL_TARGET_ROOT", &output)
                .assert()
                .success();
        };
        compile();
        let expected = std::fs::read(&metadata)?;
        let deps = std::fs::read(&dep_info)?;
        std::fs::remove_file(&metadata)?;
        std::fs::remove_file(&dep_info)?;
        compile();
        assert_eq!(std::fs::read(metadata)?, expected, "{name}");
        assert_eq!(std::fs::read(dep_info)?, deps, "{name}");
    }
    let expected = cases.len();
    get_stats(move |info| {
        assert_eq!(expected, info.stats.dist_compiles.values().sum::<usize>());
        assert_eq!(
            u64::try_from(expected).unwrap(),
            info.stats.cache_hits.all()
        );
        assert_eq!(0, info.stats.dist_errors);
    });
    Ok(())
}

// rustc must resolve a transitive metadata dependency through -L dependency
// even when the client command explicitly names only the immediate extern.
#[cfg(unix)]
fn dist_rust_dependency_chain(
    case: &WarmDistCase<'_>,
    root: &Path,
    relative: Option<&str>,
) -> Result<()> {
    let before = read_stats()?.stats;
    std::fs::create_dir(root)?;
    let cfg_path = &case.config;
    let cached_cfg = &case.cached_config;

    let source = root.join("source");
    let target = if relative == Some("out") {
        source.join("out")
    } else {
        root.join("target")
    };
    let operand = relative.map_or(target.as_path(), Path::new);
    let extension = if relative.is_some() { "rlib" } else { "rmeta" };
    let emit = if relative.is_some() {
        "--emit=link,dep-info"
    } else {
        "--emit=metadata,dep-info"
    };
    prepare_dependency_chain(&source, &target)?;
    let compiler = harness::fixture_rustc()?;
    for name in ["first", "second", "third"] {
        let metadata = target.join(format!("lib{name}-regression.{extension}"));
        let predecessor = match name {
            "second" => Some("first"),
            "third" => Some("second"),
            _ => None,
        };
        let compile = || {
            let mut command = sccache_command();
            for (key, _) in env::vars_os() {
                if key.to_string_lossy().starts_with("CARGO") || key == "OUT_DIR" {
                    command.env_remove(key);
                }
            }
            command
                .current_dir(&source)
                .arg(&compiler)
                .args([
                    "--edition=2021",
                    "--crate-name",
                    name,
                    "--crate-type",
                    "rlib",
                    emit,
                    "-C",
                    "extra-filename=-regression",
                ])
                .arg("--out-dir")
                .arg(operand)
                .arg("-L")
                .arg(format!("dependency={}", operand.display()))
                .arg(format!("{name}.rs"))
                .env("CARGO_PKG_NAME", name)
                .env("SCCACHE_CONF", cfg_path)
                .env("SCCACHE_CACHED_CONF", cached_cfg)
                .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
                .env("SCCACHE_CANONICAL_BUILD_ROOT", &source)
                .env("SCCACHE_CANONICAL_TARGET_ROOT", &target);
            if let Some(dep) = predecessor {
                command.arg("--extern").arg(format!(
                    "{dep}={}",
                    operand
                        .join(format!("lib{dep}-regression.{extension}"))
                        .display()
                ));
            }
            command.assert().success();
        };
        compile();
        let initial = std::fs::read(&metadata)?;
        assert_ne!(initial, [] as [u8; 0]);
        let depfile = target.join(format!("{name}-regression.d"));
        let dep_info = std::fs::read_to_string(&depfile)?;
        assert!(dep_info.contains(
            &format!("{}:", operand.join(format!("lib{name}-regression.{extension}")).display())
        ));
        let hits = read_stats()?.stats.cache_hits.all();
        std::fs::remove_file(&metadata)?;
        std::fs::remove_file(&depfile)?;
        compile();
        assert_eq!(hits + 1, read_stats()?.stats.cache_hits.all());
        assert_eq!(std::fs::read(&metadata)?, initial);
        assert_eq!(std::fs::read_to_string(&depfile)?, dep_info);
    }
    let after = read_stats()?.stats;
    let workers =
        |stats: &sccache::server::ServerStats| stats.dist_compiles.values().sum::<usize>();
    let cold = workers(&after) - workers(&before);
    assert!(cold <= 3);
    assert_eq!(
        6,
        u64::try_from(cold)? + after.cache_hits.all() - before.cache_hits.all()
    );
    assert_eq!(after.dist_errors, before.dist_errors);
    Ok(())
}

#[cfg(unix)]
fn prepare_dependency_chain(source: &Path, target: &Path) -> Result<()> {
    std::fs::create_dir(source)?;
    std::fs::create_dir(target)?;
    write_source(
        source,
        "first.rs",
        "pub struct Value; impl Value { pub fn get(&self) -> u32 { 42 } }",
    );
    write_source(
        source,
        "second.rs",
        "pub fn value() -> first::Value { first::Value }",
    );
    write_source(
        source,
        "third.rs",
        "pub fn result() -> u32 { second::value().get() }",
    );
    Ok(())
}

#[cfg(unix)]
fn rust_dependency_chain_layouts(fixture: &mut WarmDistFixture) -> Result<()> {
    let case = fixture.case()?;
    for (name, relative) in [
        ("absolute", None),
        ("nested", Some("out")),
        ("sibling", Some("../target")),
    ] {
        let start = std::time::Instant::now();
        dist_rust_dependency_chain(&case, &case.root.path().join(name), relative)
            .with_context(|| format!("dependency chain {name}"))?;
        eprintln!("dependency chain {name}: {:.2?}", start.elapsed());
    }
    assert_eq!(read_stats()?.stats.dist_errors, 0);
    Ok(())
}

/// Cargo's real split build root contains target metadata and sibling host
/// proc macro artifacts. Compile a consumer of a re-exported proc macro
/// through a transitive metadata dependency in two independent build roots.
#[cfg(target_os = "linux")]
fn rust_cargo_split_root_proc_macro(fixture: &mut WarmDistFixture) -> Result<()> {
    let case = fixture.case()?;
    let root = case.root.path();
    let cfg_path = &case.config;
    let cached_cfg = &case.cached_config;

    let project = root.join("consumer");
    for (name, manifest, source) in [
        (
            "",
            "[package]\nname='consumer'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nsecond={path='second'}\n",
            "#[second::identity]\npub fn answer() -> second::Value { second::Value }",
        ),
        (
            "second",
            "[package]\nname='second'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nfirst={path='../first'}\n",
            "pub use first::{identity, Value};",
        ),
        (
            "first",
            "[package]\nname='first'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nmacro_dep={path='../macro_dep'}\n",
            "pub use macro_dep::identity; pub struct Value;",
        ),
        (
            "macro_dep",
            "[package]\nname='macro_dep'\nversion='0.1.0'\nedition='2024'\n[lib]\nproc-macro=true\n",
            "extern crate proc_macro; #[proc_macro_attribute] pub fn identity(_: proc_macro::TokenStream, item: proc_macro::TokenStream) -> proc_macro::TokenStream { item }",
        ),
    ] {
        let dir = project.join(name);
        std::fs::create_dir_all(dir.join("src"))?;
        write_source(&dir, "Cargo.toml", manifest);
        write_source(&dir, "src/lib.rs", source);
    }
    let compiler = harness::fixture_rustc()?;
    let version = std::process::Command::new(&compiler).arg("-vV").output()?;
    assert!(version.status.success());
    let version = String::from_utf8(version.stdout)?;
    let host = version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .context("rustc did not report its host triple")?;

    for session in ["one", "two"] {
        let target = root.join(session).join("target");
        let intermediate = root.join(session).join("intermediate");
        cargo_command()
            .current_dir(&project)
            .args(["check", "--offline", "--target", host, "--config"])
            .arg(format!("build.build-dir='{}'", intermediate.display()))
            .arg("--target-dir")
            .arg(&target)
            .env("RUSTC_WRAPPER", harness::sccache_path())
            .env("RUSTC", harness::fixture_rustc()?)
            .env("SCCACHE_CONF", cfg_path)
            .env("SCCACHE_CACHED_CONF", cached_cfg)
            .env("SCCACHE_EXPERIMENTAL_CANONICAL_RUST", "1")
            .env("SCCACHE_CANONICAL_TARGET_ROOT", &target)
            .env("CARGO_BUILD_EPHEMERAL_INTERMEDIATES", "false")
            .env("CARGO_INCREMENTAL", "0")
            .assert()
            .success();
        assert!(intermediate.join("CACHEDIR.TAG").is_file());
        assert!(intermediate.join(host).join("CACHEDIR.TAG").is_file());
    }
    get_stats(|info| {
        assert!(info.stats.dist_compiles.values().sum::<usize>() >= 3);
        assert!(info.stats.cache_hits.all() >= 3);
        assert_eq!(info.stats.dist_errors, 0);
    });
    Ok(())
}

#[test]
#[cfg(unix)]
#[cfg_attr(not(feature = "dist-tests"), ignore)]
fn test_dist_rust_warm_frontends() -> Result<()> {
    run_warm_regressions(&[
        ("stock Cargo dependency build", dist_stock_cargo_build),
        #[cfg(target_os = "linux")]
        (
            "cargo split-root proc macro",
            rust_cargo_split_root_proc_macro,
        ),
        ("Clippy observed paths", rust_clippy_observed_paths),
    ])
}

#[test]
#[cfg(unix)]
#[cfg_attr(not(feature = "dist-tests"), ignore)]
fn test_dist_rust_warm_artifacts() -> Result<()> {
    run_warm_regressions(&[
        ("dependency chain layouts", rust_dependency_chain_layouts),
        ("metadata outputs", rust_metadata_outputs),
        #[cfg(target_os = "linux")]
        ("Windows GNU dlltool", rust_windows_gnu_dlltool),
    ])
}

#[test]
#[cfg_attr(not(feature = "dist-tests"), ignore)]
fn test_dist_c_driver_contracts() -> Result<()> {
    run_warm_regressions(&[
        #[cfg(target_arch = "x86_64")]
        (
            "native and explicit CPU codegen",
            dist_c_native_target_codegen_and_cache,
        ),
        ("compiler aliases", dist_c_compiler_aliases),
    ])
}

#[test]
#[cfg_attr(not(feature = "dist-tests"), ignore)]
fn test_dist_c_warm_output_contracts() -> Result<()> {
    run_warm_regressions(&[
        (
            "debug compilation directory reuse",
            dist_c_debug_compilation_directory_reuse,
        ),
        (
            "successful diagnostic without object",
            dist_c_success_without_object,
        ),
    ])
}
