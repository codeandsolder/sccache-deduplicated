#![cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
// System tests for compiling C code.
//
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
#![deny(rust_2018_idioms)]

#[macro_use]
extern crate log;
use crate::harness::{
    WarmDistFixture, get_stats, run_warm_regressions, sccache_client_cfg, sccache_command,
    start_local_daemon, stop_local_daemon, write_json_cfg, write_source, zero_stats,
};
use assert_cmd::prelude::*;
use fs::File;
use fs_err as fs;
use predicates::prelude::*;
use serial_test::serial;
use std::env;
use std::ffi::{OsStr, OsString};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs as unix_fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};
use which::{which, which_in};

pub mod harness;

#[derive(Clone)]
struct Compiler {
    pub name: &'static str,
    pub exe: OsString,
    pub env_vars: Vec<(OsString, OsString)>,
}

// Test GCC + clang on non-OS X platforms.
#[cfg(all(unix, not(target_os = "macos")))]
const COMPILERS: &[&str] = &["gcc", "clang", "clang++", "nvc", "nvc++"];

// OS X ships a `gcc` that's just a clang wrapper, so only test clang there.
#[cfg(target_os = "macos")]
const COMPILERS: &[&str] = &["clang", "clang++"];

const CUDA_COMPILERS: &[&str] = &["nvcc", "clang++"];

fn adv_key_kind(lang: &str, compiler: &str) -> String {
    let language = lang.to_owned();
    match compiler {
        "clang" | "clang++" => language + " [clang]",
        "gcc" | "g++" => language + " [gcc]",
        "cl.exe" => language + " [msvc]",
        "nvc" | "nvc++" => language + " [nvhpc]",
        "nvcc" => match lang {
            "cudafe++" => "cuda [cudafe++]".to_owned(),
            "ptx" => language + " [cicc]",
            "cubin" => language + " [ptxas]",
            _ => language + " [nvcc]",
        },
        _ => {
            trace!("Unknown compiler type: {compiler}");
            language + "unknown"
        }
    }
}

//TODO: could test gcc when targeting mingw.

macro_rules! vec_from {
    ( $t:ty, $( $x:expr ),* ) => {
        vec![$( Into::<$t>::into(&$x), )*]
    };
}

// TODO: This will fail if gcc/clang is actually a ccache wrapper, as it is the
// default case on Fedora, e.g.
fn compile_cmdline<T: AsRef<OsStr>>(
    compiler: &str,
    exe: T,
    input: &str,
    output: &str,
    mut extra_args: Vec<OsString>,
) -> Vec<OsString> {
    let mut arg = match compiler {
        "gcc" | "clang" | "clang++" | "nvc" | "nvc++" | "nvcc" => {
            vec_from!(OsString, exe.as_ref(), "-c", input, "-o", output)
        }
        "cl.exe" => vec_from!(OsString, exe, "-c", input, format!("-Fo{}", output)),
        _ => panic!("Unsupported compiler: {compiler}"),
    };
    if !extra_args.is_empty() {
        arg.append(&mut extra_args);
    }
    arg
}

// TODO: This will fail if gcc/clang is actually a ccache wrapper, as it is the
// default case on Fedora, e.g.
fn compile_cuda_cmdline<T: AsRef<OsStr>>(
    compiler: &str,
    exe: T,
    compile_flag: &str,
    input: &str,
    output: &str,
    mut extra_args: Vec<OsString>,
) -> Vec<OsString> {
    let mut arg = match compiler {
        "nvcc" => vec_from!(OsString, exe.as_ref(), compile_flag, input, "-o", output),
        "clang++" => {
            vec_from!(
                OsString,
                exe,
                compile_flag,
                input,
                "--cuda-gpu-arch=sm_70",
                format!(
                    "--cuda-path={}",
                    env::var_os("CUDA_PATH")
                        .or_else(|| env::var_os("CUDA_HOME"))
                        .unwrap_or_else(|| "/usr/local/cuda".into())
                        .to_string_lossy()
                ),
                "--no-cuda-version-check",
                // work around for clang-cuda on windows-2019 (https://github.com/microsoft/STL/issues/2359)
                "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                "-o",
                output
            )
        }
        _ => panic!("Unsupported compiler: {compiler}"),
    };
    if !extra_args.is_empty() {
        arg.append(&mut extra_args);
    }
    arg
}

// TODO: This will fail if gcc/clang is actually a ccache wrapper, as it is the
// default case on Fedora, e.g.
//
// archs is a list of GPU architectures to compile for.
fn compile_hip_cmdline<T: AsRef<OsStr>>(
    compiler: &str,
    exe: T,
    input: &str,
    output: &str,
    archs: &Vec<String>,
    mut extra_args: Vec<OsString>,
) -> Vec<OsString> {
    let mut arg = match compiler {
        "clang" => {
            vec_from!(OsString, exe, "-x", "hip", "-c", input, "-o", output)
        }
        _ => panic!("Unsupported compiler: \"{compiler}\""),
    };
    for arch in archs {
        arg.push(format!("--offload-arch={arch}").into());
    }
    if !extra_args.is_empty() {
        arg.append(&mut extra_args);
    }
    arg
}

const INPUT: &str = "test.c";
const INPUT_CLANG_MULTICALL: &str = "test_clang_multicall.c";
const INPUT_WITH_WHITESPACE: &str = "test_whitespace.c";
const INPUT_WITH_WHITESPACE_ALT: &str = "test_whitespace_alt.c";
const INPUT_ERR: &str = "test_err.c";
const INPUT_MACRO_EXPANSION: &str = "test_macro_expansion.c";
const INPUT_WITH_DEFINE: &str = "test_with_define.c";
const INPUT_FOR_CUDA_A: &str = "test_a.cu";
const INPUT_FOR_CUDA_B: &str = "test_b.cu";
const INPUT_FOR_CUDA_C: &str = "test_c.cu";
const INPUT_FOR_HIP_A: &str = "test_a.hip";
const INPUT_FOR_HIP_B: &str = "test_b.hip";
const OUTPUT: &str = "test.o";
#[cfg(unix)]
const NULL_PATH: &str = "/dev/null";
#[cfg(windows)]
const NULL_PATH: &str = "NUL";
#[cfg(unix)]
const DEV_STDOUT: &str = "/dev/stdout";

// Copy the source files into the tempdir so we can compile with relative paths, since the commandline winds up in the hash key.
fn copy_to_tempdir(inputs: &[&str], tempdir: &Path) {
    for f in inputs {
        let original_source_file = Path::new("tests").join(f);
        let source_file = tempdir.join(f);
        trace!("fs::copy({original_source_file:?}, {source_file:?})");
        fs::copy(&original_source_file, &source_file).unwrap();
        // Preprocessor cache will not cache files that are too recent.
        // Certain OS/FS combinations have a slow resolution (up to 2s for NFS),
        // leading to flaky tests.
        // We set the times for the new file to 10 seconds ago, to be safe.
        let new_time = SystemTime::now() - Duration::from_secs(10);
        File::options()
            .write(true)
            .open(source_file)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_accessed(new_time)
                    .set_modified(new_time),
            )
            .unwrap();
    }
}

// A single cold compilation supplies the reference for all three replay
// destinations. Each distinct delivery mode is exercised once; repeating a
// successful discard or stream request cannot test a new cache transition.
fn test_basic_output_replay(compiler: &Compiler, tempdir: &Path) {
    let name = compiler.name;
    println!("test_basic_output_replay: {name}");
    copy_to_tempdir(&[INPUT, INPUT_ERR], tempdir);
    let compile = |destination| {
        sccache_command()
            .args(compile_cmdline(
                name,
                &compiler.exe,
                INPUT,
                destination,
                Vec::new(),
            ))
            .current_dir(tempdir)
            .envs(compiler.env_vars.clone())
            .assert()
            .success()
    };
    compile(OUTPUT);
    let out_file = tempdir.join(OUTPUT);
    let expected = fs::read(&out_file).unwrap();
    assert_ne!(expected, [] as [u8; 0]);
    verify_basic_output_stats(name, 0);

    fs::remove_file(&out_file).unwrap();
    compile(OUTPUT);
    assert_eq!(fs::read(&out_file).unwrap(), expected);
    verify_basic_output_stats(name, 1);

    // Discard must not create or alter any caller-owned regular output.
    compile(NULL_PATH);
    assert_eq!(fs::read(&out_file).unwrap(), expected);
    verify_basic_output_stats(name, 2);

    #[cfg(unix)]
    {
        compile(DEV_STDOUT).stdout(expected);
        verify_basic_output_stats(name, 3);
    }
}

fn verify_basic_output_stats(compiler: &'static str, hits: u64) {
    get_stats(move |info| {
        let stats = info.stats;
        assert_eq!(hits + 1, stats.compile_requests);
        assert_eq!(hits + 1, stats.requests_executed);
        assert_eq!(hits, stats.cache_hits.all());
        assert_eq!(1, stats.cache_misses.all());
        assert_eq!(Some(&1), stats.cache_misses.get("C/C++"));
        let advanced = adv_key_kind("c", compiler);
        assert_eq!(Some(&1), stats.cache_misses.get_adv(&advanced));
        assert_eq!(
            hits,
            stats.cache_hits.get("C/C++").copied().unwrap_or_default()
        );
        assert_eq!(
            hits,
            stats
                .cache_hits
                .get_adv(&advanced)
                .copied()
                .unwrap_or_default()
        );
        assert_eq!(0, stats.dist_errors);
    });
}

fn test_msvc_deps(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    // Check that -deps works.
    trace!("compile with /sourceDependencies");
    let mut args = compile_cmdline(name, exe, INPUT, OUTPUT, Vec::new());
    args.push("/sourceDependenciestest.o.json".into());
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    // Check the contents
    let f = File::open(tempdir.join("test.o.json")).expect("Failed to open dep file");
    // MSVC deps files are JSON, which we can validate properties of, but will be
    // subtly different on different systems (Windows SDK version, for example)
    let deps: serde_json::Value = serde_json::from_reader(f).expect("Failed to read dep file");
    let source = deps["Data"]["Source"].as_str().expect("No source found");
    let source = Path::new(source).file_name().expect("No source file name");
    assert_eq!(source, INPUT);

    let includes = deps["Data"]["Includes"]
        .as_array()
        .expect("No includes found");
    assert_ne!(includes.len(), 0);
}

fn test_msvc_responsefile(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name: _,
        exe,
        env_vars,
    } = compiler;

    let out_file = tempdir.join(OUTPUT);
    let cmd_file_name = "test_msvc.rsp";
    {
        let mut file = File::create(tempdir.join(cmd_file_name)).unwrap();
        let content = format!("-c {INPUT} -Fo{OUTPUT}");
        file.write_all(content.as_bytes()).unwrap();
    }

    let args = vec_from!(OsString, exe, &format!("@{cmd_file_name}"));
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();

    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    fs::remove_file(&out_file).unwrap();
}

fn test_gcc_mp_werror(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    trace!("test -MP with -Werror");
    let mut args = compile_cmdline(name, exe, INPUT_ERR, OUTPUT, Vec::new());
    args.extend(vec_from!(
        OsString, "-MD", "-MP", "-MF", "foo.pp", "-Werror"
    ));
    // This should fail, but the error should be from the #error!
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .failure()
        .stderr(
            predicates::str::contains("to generate dependencies you must specify either -M or -MM")
                .from_utf8()
                .not(),
        );
}

fn test_gcc_fprofile_generate_source_changes(compiler: Compiler, tempdir: &Path) {
    const SRC: &str = "source.c";
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    trace!("test -fprofile-generate with different source inputs");
    zero_stats();
    write_source(
        tempdir,
        SRC,
        "/*line 1*/
#ifndef UNDEFINED
/*unused line 1*/
#endif

int main(int argc, char** argv) {
  return 0;
}
",
    );
    let mut args = compile_cmdline(name, exe, SRC, OUTPUT, Vec::new());
    args.extend(vec_from!(OsString, "-fprofile-generate"));
    trace!("compile source.c (1)");
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    // Compile the same source again to ensure we can get a cache hit.
    trace!("compile source.c (2)");
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    // Now write out a slightly different source file that will preprocess to the same thing,
    // modulo line numbers. This should not be a cache hit because line numbers are important
    // with -fprofile-generate.
    write_source(
        tempdir,
        SRC,
        "/*line 1*/
#ifndef UNDEFINED
/*unused line 1*/
/*unused line 2*/
#endif

int main(int argc, char** argv) {
  return 0;
}
",
    );
    trace!("compile source.c (3)");
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("C/C++").unwrap());
    });
}

/* test case like this:
    echo "int test(){}" > test.cc
    mkdir o1 o2
    sccache g++ -c -g -gsplit-dwarf test.cc -o test1.o
    sccache g++ -c -g -gsplit-dwarf test.cc -o test1.o   --- > cache hit
    sccache g++ -c -g -gsplit-dwarf test.cc -o test2.o   --- > cache miss
    strings test2.o |grep test2.dwo
*/
fn test_split_dwarf_object_generate_output_dir_changes(compiler: Compiler, tempdir: &Path) {
    const SRC: &str = "source.c";
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    trace!("test -g -gsplit-dwarf with different output");
    zero_stats();
    write_source(tempdir, SRC, "int test(void) { return 0; }");
    for name in ["test1.o", "test1.dwo", "test2.o", "test2.dwo"] {
        let path = tempdir.join(name);
        if path.exists() {
            fs::remove_file(path).unwrap();
        }
    }
    let mut args = compile_cmdline(name, exe.clone(), SRC, "test1.o", Vec::new());
    args.extend(vec_from!(OsString, "-g"));
    args.extend(vec_from!(OsString, "-gsplit-dwarf"));
    trace!("compile source.c (1)");
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    let reference = ["test1.o", "test1.dwo"].map(|name| {
        let path = tempdir.join(name);
        let bytes = fs::read(&path).unwrap();
        assert_ne!(bytes.len(), 0);
        fs::remove_file(path).unwrap();
        bytes
    });
    // Compile the same source again to ensure we can get a cache hit.
    trace!("compile source.c (2)");
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    for (name, bytes) in ["test1.o", "test1.dwo"].into_iter().zip(reference) {
        assert_eq!(fs::read(tempdir.join(name)).unwrap(), bytes);
    }
    // Compile the same source again with different output
    // to ensure we can force generate new object file.
    let mut args2 = compile_cmdline(name, exe, SRC, "test2.o", Vec::new());
    args2.extend(vec_from!(OsString, "-g"));
    args2.extend(vec_from!(OsString, "-gsplit-dwarf"));
    trace!("compile source.c (2)");
    sccache_command()
        .args(&args2)
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("C/C++").unwrap());
    });
    assert_ne!(fs::metadata(tempdir.join("test2.dwo")).unwrap().len(), 0);
    let relocated = fs::read(tempdir.join("test2.o")).unwrap();
    assert!(
        relocated
            .windows(b"test2.dwo".len())
            .any(|name| name == b"test2.dwo")
    );
    assert!(
        !relocated
            .windows(b"test1.dwo".len())
            .any(|name| name == b"test1.dwo")
    );
}

fn test_compile_with_define(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_compile_with_define: {name}");
    // Compile a source file.
    copy_to_tempdir(&[INPUT_WITH_DEFINE], tempdir);

    trace!("compile");
    sccache_command()
        .args(
            [
                &compile_cmdline(name, exe, INPUT_WITH_DEFINE, OUTPUT, Vec::new())[..],
                &vec_from!(OsString, "-DSCCACHE_TEST_DEFINE")[..],
            ]
            .concat(),
        )
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success()
        .stderr(predicates::str::contains("warning:").from_utf8().not());
}

// A single source exercises the explicit define and unreachable macro
// diagnostic contracts while the same-content alias tests depfile coordinates.
fn test_gcc_clang_defines_diagnostics_and_depfiles(compiler: &Compiler, tempdir: &Path) {
    println!(
        "test_gcc_clang_defines_diagnostics_and_depfiles: {}",
        compiler.name
    );
    copy_to_tempdir(&[INPUT_MACRO_EXPANSION], tempdir);
    fs::copy(
        tempdir.join(INPUT_MACRO_EXPANSION),
        tempdir.join("same-content.c"),
    )
    .unwrap();
    for (source, object, depfile, other_source) in [
        (INPUT_MACRO_EXPANSION, OUTPUT, "first.d", "same-content.c"),
        (
            "same-content.c",
            "same-content.o",
            "second.d",
            INPUT_MACRO_EXPANSION,
        ),
    ] {
        let destination = tempdir.join(object);
        for path in [&destination, &tempdir.join(depfile)] {
            if path.exists() {
                fs::remove_file(path).unwrap();
            }
        }
        sccache_command()
            .args(compile_cmdline(
                compiler.name,
                &compiler.exe,
                source,
                object,
                Vec::new(),
            ))
            .args([
                "-DSCCACHE_TEST_DEFINE",
                "-Wunreachable-code",
                "-MD",
                "-MF",
                depfile,
            ])
            .current_dir(tempdir)
            .envs(compiler.env_vars.clone())
            .assert()
            .success()
            .stderr(predicates::str::contains("warning:").from_utf8().not());
        assert_ne!(fs::metadata(destination).unwrap().len(), 0);
        let dependencies = fs::read_to_string(tempdir.join(depfile)).unwrap();
        let (target, prerequisites) = dependencies.split_once(':').unwrap();
        assert_eq!(target.trim(), object);
        assert!(prerequisites.split_whitespace().any(|name| name == source));
        assert!(
            !prerequisites
                .split_whitespace()
                .any(|name| name == other_source)
        );
    }
}

fn run_sccache_command_tests(compiler: Compiler, tempdir: &Path) {
    if compiler.name != "clang++" {
        test_basic_output_replay(&compiler, tempdir);
    }
    if !matches!(compiler.name, "gcc" | "clang" | "clang++") {
        test_compile_with_define(compiler.clone(), tempdir);
    }
    if compiler.name == "cl.exe" {
        test_msvc_deps(compiler.clone(), tempdir);
        test_msvc_responsefile(compiler.clone(), tempdir);
    }
    if compiler.name == "gcc" {
        test_gcc_mp_werror(compiler.clone(), tempdir);
        test_gcc_fprofile_generate_source_changes(compiler.clone(), tempdir);
    }
    if compiler.name == "clang" || compiler.name == "gcc" {
        test_split_dwarf_object_generate_output_dir_changes(compiler.clone(), tempdir);
        test_gcc_clang_defines_diagnostics_and_depfiles(&compiler, tempdir);
    }
    if compiler.name == "clang++" {
        test_clang_multicall(compiler.clone(), tempdir);
    }

    // Native source replay preserves source positions for diagnostics and
    // macros. Reformatting therefore changes the source identity even when
    // the emitted object happens to be identical.
    test_source_location_cache_contract(compiler, tempdir);
}

#[derive(Clone, Copy)]
struct CudaCounters {
    requests: u64,
    executed: u64,
    hits: [u64; 4],
    misses: [u64; 4],
}

fn verify_cuda_counters(compiler: &'static str, expected: CudaCounters) {
    get_stats(move |info| {
        assert_eq!(expected.requests, info.stats.compile_requests);
        assert_eq!(expected.executed, info.stats.requests_executed);
        for (counters, values) in [
            (&info.stats.cache_hits, expected.hits),
            (&info.stats.cache_misses, expected.misses),
        ] {
            assert_eq!(counters.all(), values.iter().sum::<u64>());
            for ((language, advanced), value) in [
                ("CUDA", "cuda"),
                ("CUDA (Device code)", "cudafe++"),
                ("PTX", "ptx"),
                ("CUBIN", "cubin"),
            ]
            .into_iter()
            .zip(values)
            {
                if value != 0 {
                    assert_eq!(counters.get(language), Some(&value), "{language}");
                    assert_eq!(
                        counters.get_adv(&adv_key_kind(advanced, compiler)),
                        Some(&value),
                        "{advanced}"
                    );
                }
            }
        }
        assert!(info.stats.cache_misses.get("C/C++").is_none());
    });
}

fn compile_cuda_witness(
    compiler: &Compiler,
    directory: &Path,
    flag: &str,
    input: &str,
    output: &Path,
    absolute_output: bool,
) {
    let argument = if absolute_output {
        output.as_os_str()
    } else {
        output.file_name().unwrap()
    };
    sccache_command()
        .args(compile_cuda_cmdline(
            compiler.name,
            &compiler.exe,
            flag,
            input,
            argument.to_string_lossy().as_ref(),
            Vec::new(),
        ))
        .current_dir(directory)
        .envs(compiler.env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(output).map(|m| m.len() > 0).unwrap());
    fs::remove_file(output).unwrap();
}

fn test_nvcc_cuda_compiles(compiler: &Compiler, tempdir: &Path) {
    println!("test_nvcc_cuda_compiles: {}", compiler.name);
    copy_to_tempdir(&[INPUT_FOR_CUDA_A, INPUT_FOR_CUDA_B], tempdir);
    let input_b = tempdir.join(INPUT_FOR_CUDA_B);
    let input_b = input_b.to_string_lossy();
    for (flag, input, output, absolute, expected) in [
        (
            "-c",
            INPUT_FOR_CUDA_A,
            OUTPUT,
            false,
            CudaCounters {
                requests: 1,
                executed: 5,
                hits: [0, 0, 0, 0],
                misses: [1, 1, 1, 1],
            },
        ),
        (
            "-c",
            INPUT_FOR_CUDA_A,
            OUTPUT,
            true,
            CudaCounters {
                requests: 2,
                executed: 10,
                hits: [1, 1, 1, 1],
                misses: [1, 1, 1, 1],
            },
        ),
        (
            "-c",
            input_b.as_ref(),
            OUTPUT,
            true,
            CudaCounters {
                requests: 3,
                executed: 15,
                hits: [1, 1, 1, 2],
                misses: [2, 2, 2, 1],
            },
        ),
        (
            "-ptx",
            INPUT_FOR_CUDA_A,
            "test.ptx",
            false,
            CudaCounters {
                requests: 4,
                executed: 17,
                hits: [1, 1, 1, 2],
                misses: [2, 2, 3, 1],
            },
        ),
        (
            "-cubin",
            INPUT_FOR_CUDA_A,
            "test.cubin",
            true,
            CudaCounters {
                requests: 5,
                executed: 20,
                hits: [1, 1, 1, 3],
                misses: [2, 2, 4, 1],
            },
        ),
    ] {
        trace!("compile {input} {flag}");
        compile_cuda_witness(
            compiler,
            tempdir,
            flag,
            input,
            &tempdir.join(output),
            absolute,
        );
        verify_cuda_counters(compiler.name, expected);
    }
    verify_nvcc_host_only_changes(compiler, tempdir);
}

// Regression for #2299: host-only source changes must not invalidate device stages.
fn verify_nvcc_host_only_changes(compiler: &Compiler, tempdir: &Path) {
    let first = "
#ifndef __CUDA_ARCH__
static const auto x = 5;
#endif
int main(int argc, char** argv) {
  return 0;
}
";
    let second = "
#ifndef __CUDA_ARCH__
static const auto x = \"5\";
#endif
int main(int argc, char** argv) {
  return 0;
}
";
    let output = tempdir.join("test_2299.cu.o");
    for (source, expected) in [
        (
            first,
            CudaCounters {
                requests: 6,
                executed: 25,
                hits: [1, 1, 1, 3],
                misses: [3, 3, 5, 2],
            },
        ),
        (
            second,
            CudaCounters {
                requests: 7,
                executed: 30,
                hits: [1, 1, 2, 4],
                misses: [4, 4, 5, 2],
            },
        ),
        (
            first,
            CudaCounters {
                requests: 8,
                executed: 35,
                hits: [2, 2, 3, 5],
                misses: [4, 4, 5, 2],
            },
        ),
    ] {
        write_source(tempdir, "test_2299.cu", source);
        compile_cuda_witness(compiler, tempdir, "-c", "test_2299.cu", &output, false);
        verify_cuda_counters(compiler.name, expected);
    }
}

fn test_nvcc_proper_lang_stat_tracking(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    zero_stats();

    println!("test_nvcc_proper_lang_stat_tracking: {name}");
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_C, INPUT], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile CUDA A");
    sccache_command()
        .args(compile_cmdline(
            name,
            &exe,
            INPUT_FOR_CUDA_C,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile CUDA A");
    sccache_command()
        .args(compile_cmdline(
            name,
            &exe,
            INPUT_FOR_CUDA_C,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile C++ A");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile C++ A");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();

    trace!("request stats");
    get_stats(|info| {
        assert_eq!(4, info.stats.compile_requests);
        assert_eq!(14, info.stats.requests_executed);
        assert_eq!(6, info.stats.cache_hits.all());
        assert_eq!(4, info.stats.cache_misses.all());
        assert!(info.stats.cache_hits.get("C/C++").is_none());
        assert_eq!(&2, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA (Device code)").unwrap());
        assert_eq!(&2, info.stats.cache_hits.get("CUBIN").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        assert_eq!(&2, info.stats.cache_misses.get("CUDA").unwrap());
        assert_eq!(
            &1,
            info.stats.cache_misses.get("CUDA (Device code)").unwrap()
        );
        assert_eq!(&1, info.stats.cache_misses.get("PTX").unwrap());
    });
}

fn run_sccache_nvcc_cuda_command_tests(compiler: Compiler, tempdir: &Path) {
    test_nvcc_cuda_compiles(&compiler, tempdir);
    test_nvcc_proper_lang_stat_tracking(compiler, tempdir);
}

fn test_clang_cuda_compiles(compiler: &Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_clang_cuda_compiles: {name}");
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_A, INPUT_FOR_CUDA_B], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            INPUT_FOR_CUDA_A,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("CUDA").unwrap());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
    });
    trace!("compile A");
    fs::remove_file(&out_file).unwrap();
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            INPUT_FOR_CUDA_A,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("CUDA").unwrap());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
    });
    // By compiling another input source we verify that the pre-processor
    // phase is correctly running and outputting text
    trace!("compile B");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            INPUT_FOR_CUDA_B,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(3, info.stats.compile_requests);
        assert_eq!(3, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("CUDA").unwrap());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
    });
}

fn test_clang_proper_lang_stat_tracking(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    zero_stats();

    println!("test_clang_proper_lang_stat_tracking: {name}");
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_C, INPUT], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile CUDA A");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            &exe,
            "-c",
            INPUT_FOR_CUDA_C,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile CUDA A");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            &exe,
            "-c",
            INPUT_FOR_CUDA_C,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile C++ A");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile C++ A");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();

    trace!("request stats");
    get_stats(|info| {
        assert_eq!(4, info.stats.compile_requests);
        assert_eq!(4, info.stats.requests_executed);
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("CUDA").unwrap());
    });
}

fn run_sccache_clang_cuda_command_tests(compiler: Compiler, tempdir: &Path) {
    test_clang_cuda_compiles(&compiler, tempdir);
    test_clang_proper_lang_stat_tracking(compiler, tempdir);
}

fn test_hip_compiles(compiler: &Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_hip_compiles: {name}");
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_HIP_A, INPUT_FOR_HIP_B], tempdir);

    let target_arch = vec!["gfx900".to_string()];

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A");
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_A,
            OUTPUT,
            &target_arch,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });
    trace!("compile A");
    fs::remove_file(&out_file).unwrap();
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_A,
            OUTPUT,
            &target_arch,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("HIP").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_hip_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });
    // By compiling another input source we verify that the pre-processor
    // phase is correctly running and outputting text
    trace!("compile B");
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_B,
            OUTPUT,
            &target_arch,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(3, info.stats.compile_requests);
        assert_eq!(3, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("HIP").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_hip_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });
}

fn test_hip_compiles_multi_targets(compiler: &Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_hip_compiles_multi_targets: {name}");
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_HIP_A, INPUT_FOR_HIP_B], tempdir);

    let target_arches: Vec<String> = vec!["gfx900".to_string(), "gfx1030".to_string()];

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A with gfx900 and gfx1030");
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_A,
            OUTPUT,
            &target_arches,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });

    trace!("compile A with with gfx900 and gfx1030 again");
    fs::remove_file(&out_file).unwrap();
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_A,
            OUTPUT,
            &target_arches,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("HIP").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_hip_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });

    // By compiling another input source we verify that the pre-processor
    // phase is correctly running and outputting text
    trace!("compile B with gfx900 and gfx1030");
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_B,
            OUTPUT,
            &target_arches,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(3, info.stats.compile_requests);
        assert_eq!(3, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("HIP").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_hip_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });
}

fn run_sccache_hip_command_tests(compiler: &Compiler, tempdir: &Path) {
    zero_stats();
    test_hip_compiles(compiler, tempdir);
    zero_stats();
    test_hip_compiles_multi_targets(compiler, tempdir);
    // test_proper_lang_stat_tracking(compiler, tempdir);
}

fn test_clang_multicall(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_clang_multicall: {name}");
    // Compile a source file.
    copy_to_tempdir(&[INPUT_CLANG_MULTICALL], tempdir);

    println!("compile clang_multicall");
    sccache_command()
        .args(compile_cmdline(
            name,
            exe,
            INPUT_CLANG_MULTICALL,
            OUTPUT,
            vec!["-DSCCACHE_TEST_DEFINE".into()],
        ))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success()
        .stderr(predicates::str::contains("warning:").from_utf8().not());
}

fn test_source_location_cache_contract(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_source_location_cache_contract: {name}");
    // Compile a source file.
    copy_to_tempdir(&[INPUT_WITH_WHITESPACE, INPUT_WITH_WHITESPACE_ALT], tempdir);
    zero_stats();

    debug!("compile whitespace");
    sccache_command()
        .args(compile_cmdline(
            name,
            &exe,
            INPUT_WITH_WHITESPACE,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    debug!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });

    let reference = fs::read(tempdir.join(OUTPUT)).unwrap();
    // Reformat the source without changing the emitted instructions.
    debug!("compile whitespace_alt");
    fs::copy(
        tempdir.join(INPUT_WITH_WHITESPACE_ALT),
        tempdir.join(INPUT_WITH_WHITESPACE),
    )
    .unwrap();
    sccache_command()
        .args(compile_cmdline(
            name,
            &exe,
            INPUT_WITH_WHITESPACE,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert_eq!(fs::read(tempdir.join(OUTPUT)).unwrap(), reference);
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });

    // An identical source must still reuse the cached result.
    fs::remove_file(tempdir.join(OUTPUT)).unwrap();
    sccache_command()
        .args(compile_cmdline(
            name,
            &exe,
            INPUT_WITH_WHITESPACE,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    assert_eq!(fs::read(tempdir.join(OUTPUT)).unwrap(), reference);
    get_stats(|info| {
        assert_eq!(3, info.stats.compile_requests);
        assert_eq!(3, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });
}

#[cfg(unix)]
fn find_compilers() -> Vec<Compiler> {
    let cwd = env::current_dir().unwrap();
    COMPILERS
        .iter()
        .filter_map(|c| {
            which_in(c, env::var_os("PATH"), &cwd)
                .ok()
                .map(|full_path| Compiler {
                    name: c,
                    exe: full_path.into(),
                    env_vars: vec![],
                })
        })
        .collect::<Vec<_>>()
}

#[cfg(target_env = "msvc")]
fn find_compilers() -> Vec<Compiler> {
    let tool = cc::Build::new()
        .opt_level(1)
        .host("x86_64-pc-windows-msvc")
        .target("x86_64-pc-windows-msvc")
        .debug(false)
        .get_compiler();
    vec![Compiler {
        name: "cl.exe",
        exe: tool.path().as_os_str().to_os_string(),
        env_vars: tool.env().to_vec(),
    }]
}

fn find_cuda_compilers() -> Vec<Compiler> {
    let cwd = env::current_dir().unwrap();

    let candidates = env::var_os("NOTEST_CUDA_COMPILERS").map_or_else(
        || CUDA_COMPILERS.iter().collect::<Vec<_>>(),
        |nc| {
            let ncs = nc.into_string().unwrap();
            let not_candidates = ncs.split(':').collect::<Vec<_>>();
            CUDA_COMPILERS
                .iter()
                .filter(|&c| !not_candidates.contains(c))
                .collect::<Vec<_>>()
        },
    );

    // CUDA compilers like clang don't come with all of the components for compilation.
    // To consider a machine to have any cuda compilers we rely on the existence of `nvcc`

    if which("nvcc").is_ok() {
        candidates
            .iter()
            .filter_map(|c| {
                which_in(c, env::var_os("PATH"), &cwd)
                    .ok()
                    .map(|full_path| Compiler {
                        name: c,
                        exe: full_path.into(),
                        env_vars: vec![],
                    })
            })
            .collect::<Vec<_>>()
    } else {
        eprintln!(
            "unable to find `nvcc` in PATH={:?}",
            env::var_os("PATH").unwrap_or_default()
        );
        vec![]
    }
}

// We detect the HIP Clang compiler through 2 methods:
// 1. If the env var HIP_CLANG_PATH is set, try $HIP_CLANG_PATH/clang. This is the same behavior as
//    hipcc, but is rarely know, so we have another option.
// 2. If the env var ROCM_PATH is set, try $ROCM_PATH/llvm/bin/clang. This is the location in
//    AMD's official debian packages.
// 3. Otherwise, just bail.
fn find_hip_compiler() -> Option<Compiler> {
    let env_vars: Vec<(OsString, OsString)> = env::vars_os().collect();

    if let Ok(hip_clang_path) = env::var("HIP_CLANG_PATH") {
        let clang_path = Path::new(&hip_clang_path).join("clang");

        if matches!(clang_path.try_exists(), Ok(true)) {
            return Some(Compiler {
                name: "clang",
                exe: clang_path.into_os_string(),
                env_vars,
            });
        }
    }
    if let Ok(rocm_path) = env::var("ROCM_PATH") {
        let clang_path = Path::new(&rocm_path).join("llvm").join("bin").join("clang");

        if matches!(clang_path.try_exists(), Ok(true)) {
            return Some(Compiler {
                name: "hip",
                exe: clang_path.into_os_string(),
                env_vars,
            });
        }
    }
    None
}

// Keep driver alias resolution and the real compiler matrix on the same
// worker while giving each contract independent client state and paths.
#[test]
#[serial]
fn test_sccache_command() -> anyhow::Result<()> {
    run_warm_regressions(&[
        ("system compiler matrix", verify_system_compiler_commands),
        ("compiler symlink aliases", verify_symlinked_exe),
    ])
}

fn verify_system_compiler_commands(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let _ = env_logger::try_init();
    let compilers = find_compilers();
    if compilers.is_empty() {
        warn!("No compilers found, skipping test");
        return Ok(());
    }
    let case = fixture.case()?;
    for compiler in compilers {
        let start = std::time::Instant::now();
        let name = compiler.name;
        run_sccache_command_tests(compiler, case.root.path());
        eprintln!("system compiler {name}: {:.2?}", start.elapsed());
        zero_stats();
    }
    Ok(())
}

#[test]
#[serial]
fn test_system_native_output_contracts() -> anyhow::Result<()> {
    run_warm_regressions(&[
        (
            "assembler identity invalidation",
            verify_assembler_affects_cache,
        ),
        (
            "relocated Cargo objects and depfiles",
            verify_cargo_native_relocated_objects_and_depfiles,
        ),
        (
            "independent source and build roots",
            verify_native_source_coordinates,
        ),
        (
            "nested CMake scratch roots",
            verify_native_probe_coordinates,
        ),
        (
            "GCC coverage reproducibility",
            verify_gcc_coverage_reproducibility,
        ),
        ("GCC effective tuning", verify_gcc_effective_tuning),
        (
            "C frontend option aliases",
            verify_c_frontend_option_aliases,
        ),
        (
            "Clang recorded and assembler coordinates",
            verify_clang_recorded_coordinates,
        ),
        (
            "compiler provenance defaults",
            verify_compiler_provenance_defaults,
        ),
        (
            "relocatable split DWARF companions",
            verify_native_split_dwarf_companions,
        ),
        (
            "Clang deterministic COFF timestamps",
            verify_clang_coff_timestamps,
        ),
        (
            "relocated compiler diagnostics",
            verify_native_relocated_diagnostics,
        ),
        (
            "canonical builtin file names",
            verify_canonical_builtin_file,
        ),
        (
            "serialized compiler source coordinates",
            verify_native_serialized_coordinates,
        ),
    ])
}

#[test]
#[serial]
fn test_system_native_pch_contracts() -> anyhow::Result<()> {
    run_warm_regressions(&[(
        "content-validated Clang PCH",
        verify_clang_pch_content_validation,
    )])
}

#[test]
#[serial]
fn test_system_native_serialized_ir_contracts() -> anyhow::Result<()> {
    run_warm_regressions(&[
        (
            "serialized compiler source coordinates",
            verify_native_serialized_coordinates,
        ),
        (
            "serialized IR link and source contracts",
            verify_native_ir_link_contracts,
        ),
        (
            "serialized IR explicit prefix maps",
            verify_native_ir_explicit_maps,
        ),
        (
            "serialized IR diagnostic cache reuse",
            verify_native_ir_diagnostics,
        ),
    ])
}

#[test]
#[serial]
fn test_system_native_rust_parallelism() -> anyhow::Result<()> {
    run_warm_regressions(&[("Rust frontend/backend parallelism", verify_rust_parallelism)])
}

fn verify_rust_parallelism(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    let compiler = harness::fixture_rustc()?;
    let mut source = File::create(cwd.join("parallel.rs"))?;
    writeln!(source, "pub struct A; impl A {{")?;
    for index in 0..32 {
        writeln!(
            source,
            "pub fn f{index}(&self) -> impl Iterator<Item=()> + '_ {{ core::iter::once(()) }}"
        )?;
    }
    writeln!(source, "}}")?;
    let compile = |options: &[&str], refresh| -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        let mut command = sccache_command();
        command
            .arg(&compiler)
            .current_dir(cwd)
            .args([
                "-Zunstable-options",
                "--edition=2024",
                "--crate-type=rlib",
                "--crate-name=parallel",
                "--emit=metadata,link",
                "--out-dir",
                ".",
                "-Cdebuginfo=2",
                "-Ccodegen-units=4",
                "parallel.rs",
            ])
            .args(options);
        if refresh {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        Ok((
            fs::read(cwd.join("libparallel.rmeta"))?,
            fs::read(cwd.join("libparallel.rlib"))?,
        ))
    };
    zero_stats();
    let baseline = compile(&["--jobs-frontend=1", "--jobs-backend=1"], false)?;
    assert_eq!(
        baseline,
        compile(&["--jobs-frontend", "4", "--jobs-backend=2"], false)?
    );
    assert_eq!(baseline, compile(&["-j", "2"], false)?);
    assert_eq!(baseline, compile(&["-Zthreads=2"], false)?);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(3, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.dist_errors);
    });
    assert_eq!(baseline, compile(&["--jobs=4", "--jobs-backend=1"], true)?);
    assert_eq!(
        baseline,
        compile(&["--jobs-frontend=1", "--jobs-backend=4"], true)?
    );
    // Codegen partition count is a real artifact option, unlike job limits.
    assert_ne!(baseline, compile(&["-Ccodegen-units=1"], false)?);
    Ok(())
}

#[test]
#[serial]
fn test_system_native_lto_link_projection() -> anyhow::Result<()> {
    run_warm_regressions(&[
        ("GCC LTO link projection", |fixture| {
            verify_lto_link_projection(fixture, "gcc", "gcc-ar", ("-flto", &["-flto=1"]), "rcs")
        }),
        ("LLVM LTO link projection", |fixture| {
            verify_lto_link_projection(
                fixture,
                "clang",
                "llvm-ar",
                ("-flto", &["-flto", "-fuse-ld=lld"]),
                "rcs",
            )
        }),
        ("GCC implicit thin archive LTO", |fixture| {
            verify_lto_link_projection(fixture, "gcc", "gcc-ar", ("-flto", &[]), "rcsT")
        }),
        ("LLVM ThinLTO thin archive", |fixture| {
            verify_lto_link_projection(
                fixture,
                "clang",
                "llvm-ar",
                ("-flto=thin", &["-flto=thin", "-fuse-ld=lld"]),
                "rcsT",
            )
        }),
        (
            "GCC LTO caller jobserver isolation",
            verify_lto_jobserver_isolation,
        ),
    ])
}

fn verify_lto_link_projection(
    fixture: &mut WarmDistFixture,
    compiler: &str,
    archiver: &str,
    (compile_flag, link_flags): (&str, &[&str]),
    archive_mode: &str,
) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let compiler = which(compiler)?;
    let archiver = which(archiver)?;
    let first = case.root.path().join("first");
    let second = case.root.path().join("second");
    fs::create_dir_all(&first)?;
    fs::create_dir_all(&second)?;
    fs::write(
        first.join("main.c"),
        "extern int value(void); int main(void) { return value(); }\n",
    )?;
    sccache_command()
        .arg(&compiler)
        .current_dir(&first)
        .args(["-g", "-O2", compile_flag, "-c", "main.c", "-o", "main.o"])
        .assert()
        .success();
    compile_lto_archive(
        &compiler,
        &archiver,
        &first,
        (compile_flag, archive_mode),
        42,
    )?;
    for file in ["main.o", "value.o", "libvalue.a"] {
        fs::copy(first.join(file), second.join(file))?;
    }

    let link = |cwd: &Path, absolute: bool, refresh: bool| -> anyhow::Result<Vec<u8>> {
        let path = |name| {
            if absolute {
                cwd.join(name)
            } else {
                std::path::PathBuf::from(name)
            }
        };
        let mut command = sccache_command();
        command
            .arg(&compiler)
            .current_dir(cwd)
            .args(["-g", "-O2"])
            .args(link_flags)
            .arg(path("main.o"))
            .arg("-L")
            .arg(path("."))
            .arg("-lvalue")
            .arg("-o")
            .arg(path("program"));
        if refresh {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        Ok(fs::read(cwd.join("program"))?)
    };
    zero_stats();
    let baseline = link(&first, false, false)?;
    assert_eq!(baseline, link(&second, true, false)?);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.dist_errors);
    });
    assert_eq!(baseline, link(&second, false, true)?);
    for cwd in [&first, &second] {
        Command::new(cwd.join("program"))
            .current_dir(cwd)
            .assert()
            .code(42);
    }

    compile_lto_archive(
        &compiler,
        &archiver,
        &second,
        (compile_flag, archive_mode),
        43,
    )?;
    zero_stats();
    assert_ne!(baseline, link(&second, true, false)?);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(0, info.stats.cache_hits.all());
    });
    Command::new(second.join("program"))
        .current_dir(&second)
        .assert()
        .code(43);
    Ok(())
}

fn compile_lto_archive(
    compiler: &Path,
    archiver: &Path,
    cwd: &Path,
    (compile_flag, archive_mode): (&str, &str),
    value: i32,
) -> anyhow::Result<()> {
    fs::write(
        cwd.join("value.c"),
        format!("int value(void) {{ return {value}; }}\n"),
    )?;
    sccache_command()
        .arg(compiler)
        .current_dir(cwd)
        .args(["-g", "-O2", compile_flag, "-c", "value.c", "-o", "value.o"])
        .assert()
        .success();
    Command::new(archiver)
        .current_dir(cwd)
        .args([archive_mode, "libvalue.a", "value.o"])
        .assert()
        .success();
    Ok(())
}

fn write_partitioned_lto_fixture(cwd: &Path) -> anyhow::Result<()> {
    let mut source = File::create(cwd.join("partitioned.c"))?;
    for index in 0..128 {
        writeln!(
            source,
            "__attribute__((noinline,noclone,used)) int f{index}(int x) {{ return (x+{index})*{}; }}",
            2 * index + 1
        )?;
    }
    write!(
        source,
        "int main(int argc, char **argv) {{ (void)argv; return (0"
    )?;
    for index in 0..128 {
        write!(source, "+f{index}(argc)")?;
    }
    writeln!(source, ") == 0; }}")?;
    // A real, valid specs file exercises the opaque driver path where
    // retaining unrelated environment used to leak the caller's jobserver.
    fs::write(cwd.join("empty.specs"), b"")?;
    Ok(())
}

fn verify_lto_jobserver_isolation(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    let compiler = which("gcc")?;
    write_partitioned_lto_fixture(cwd)?;
    sccache_command()
        .arg(&compiler)
        .current_dir(cwd)
        .args([
            "-g",
            "-O2",
            "-flto",
            "-c",
            "partitioned.c",
            "-o",
            "partitioned.o",
        ])
        .assert()
        .success();

    let link = |transport: Option<&str>, refresh: bool| -> anyhow::Result<Vec<u8>> {
        let mut command = sccache_command();
        command.arg(&compiler).current_dir(cwd).args([
            "-specs=empty.specs",
            "-g",
            "-O2",
            "-flto=auto",
            "--param=lto-min-partition=0",
            "--param=lto-max-partition=1000",
            "--param=lto-partitions=8",
            "partitioned.o",
            "-o",
            "partitioned",
        ]);
        for name in ["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"] {
            command.env_remove(name);
            if let Some(transport) = transport {
                command.env(name, transport);
            }
        }
        if refresh {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        Command::new(cwd.join("partitioned"))
            .current_dir(cwd)
            .assert()
            .success();
        Ok(fs::read(cwd.join("partitioned"))?)
    };
    let fifo = format!(
        "--jobserver-auth=fifo:{}",
        cwd.join("missing-fifo").display()
    );
    zero_stats();
    let expected = link(None, false)?;
    assert_eq!(expected, link(Some(&fifo), false)?);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.dist_errors);
    });
    // The cold path must work too; a hit alone would hide the compiler ICE.
    assert_eq!(expected, link(Some(&fifo), true)?);
    assert_eq!(expected, link(Some("--jobserver-auth=99,100"), true)?);
    Ok(())
}

/// The assembler is what turns the compiler's output into the object file, so a
/// different assembler reporting the same version still has to be a cache miss.
/// Preprocessor cache mode is the interesting half of this: a hit there hands
/// back the object cache key stored with the entry, so the assembler has to be
/// part of that key too.
fn verify_assembler_affects_cache(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let _ = env_logger::try_init();

    // GCC always assembles by spawning `as`, so it needs no flag to opt into
    // this, unlike clang.
    let Some(compiler) = find_compilers().into_iter().find(|c| c.name == "gcc") else {
        warn!("No gcc found, skipping test");
        return Ok(());
    };
    let assembler = Command::new(&compiler.exe)
        .arg("-print-prog-name=as")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .and_then(|name| which_in(name, env::var_os("PATH"), env::current_dir().unwrap()).ok());
    let Some(assembler) = assembler else {
        warn!("No assembler found, skipping test");
        return Ok(());
    };

    // Something that assembles identically and reports the same version, but
    // isn't the same file, the way a distro rebuild wouldn't be.
    let case = fixture.case()?;
    let root = case.root.path();
    let bindir = root.join("bin");
    fs::create_dir_all(&bindir).unwrap();
    // Use a real ELF helper, not a script with an undeclared transitive
    // execution closure. ELF loaders ignore bytes after the mapped image.
    let alternate = bindir.join("as");
    fs::copy(&assembler, &alternate).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&alternate)
        .unwrap()
        .write_all(b"sccache assembler identity regression")
        .unwrap();
    let version = |path: &Path| {
        let output = Command::new(path).arg("--version").output().unwrap();
        assert!(output.status.success());
        output.stdout
    };
    assert_eq!(version(&assembler), version(&alternate));
    assert_ne!(fs::read(&assembler).unwrap(), fs::read(&alternate).unwrap());

    // GCC's built-in target-specific search directories may precede PATH.
    // COMPILER_PATH is the actual explicit helper search override, and this
    // assertion proves that the second invocation selects a different file.
    let original_search = env::var_os("COMPILER_PATH");
    let selected = Command::new(&compiler.exe)
        .env("COMPILER_PATH", &bindir)
        .arg("-print-prog-name=as")
        .output()
        .unwrap();
    assert!(selected.status.success());
    assert_eq!(
        Path::new(String::from_utf8_lossy(&selected.stdout).trim()),
        bindir.join("as")
    );

    copy_to_tempdir(&[INPUT], root);
    // The compiler is only looked at once per server, so anything that wants a
    // fresh look at the assembler needs a fresh server.
    let compile = |search: Option<&OsStr>, expected_hits: u64, restart: bool| {
        if restart {
            let _ = stop_local_daemon();
            start_local_daemon(&case.config, &case.cached_config);
        }
        zero_stats();
        fs::remove_file(root.join(OUTPUT)).ok();
        let mut command = sccache_command();
        match search {
            Some(search) => {
                command.env("COMPILER_PATH", search);
            }
            None => {
                command.env_remove("COMPILER_PATH");
            }
        }
        command
            .args(compile_cmdline(
                compiler.name,
                &compiler.exe,
                INPUT,
                OUTPUT,
                Vec::new(),
            ))
            .current_dir(root)
            .assert()
            .success();
        get_stats(move |info| {
            assert_eq!(expected_hits, info.stats.cache_hits.all());
            assert_eq!(1 - expected_hits, info.stats.cache_misses.all());
        });
    };

    compile(original_search.as_deref(), 0, false);
    compile(Some(bindir.as_os_str()), 0, true);
    // Back to the assembler the cache was populated with.
    compile(original_search.as_deref(), 1, true);
    Ok(())
}

#[test]
#[serial]
fn test_stats_no_server() {
    let _ = stop_local_daemon();
    sccache_command().arg("--show-stats").assert().failure();
    assert!(
        !stop_local_daemon(),
        "stats must not start an unmanaged daemon"
    );
}

#[test]
#[serial]
#[cfg(any(unix, target_env = "msvc"))]
fn test_cuda_sccache_command() {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();
    let compilers = find_cuda_compilers();
    println!(
        "CUDA compilers: {:?}",
        compilers
            .iter()
            .map(|c| c.exe.to_string_lossy())
            .collect::<Vec<_>>()
    );
    if compilers.is_empty() {
        warn!("No compilers found, skipping test");
    } else {
        // Ensure there's no existing sccache server running.
        let _ = stop_local_daemon();
        // Create the configurations
        let mut system = harness::DistSystem::new(&harness::sccache_path(), tempdir.path());
        system.add_scheduler();
        system.add_server(&[]);
        let mut sccache_cfg = sccache_client_cfg();
        system.configure_client(&mut sccache_cfg);
        write_json_cfg(tempdir.path(), "sccache-cfg.json", &sccache_cfg);
        let sccache_cached_cfg_path = tempdir.path().join("sccache-cached-cfg");
        // Start a server.
        trace!("start server");
        start_local_daemon(
            &tempdir.path().join("sccache-cfg.json"),
            &sccache_cached_cfg_path,
        );
        for compiler in compilers {
            match compiler.name {
                "nvcc" => run_sccache_nvcc_cuda_command_tests(compiler, tempdir.path()),
                "clang++" => run_sccache_clang_cuda_command_tests(compiler, tempdir.path()),
                _ => {}
            }
            zero_stats();
        }
        let _ = stop_local_daemon();
    }
}

#[test]
#[serial]
#[cfg(any(unix, target_env = "msvc"))]
fn test_hip_sccache_command() {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    if let Some(compiler) = find_hip_compiler() {
        let _ = stop_local_daemon();
        // Create the configurations
        let mut system = harness::DistSystem::new(&harness::sccache_path(), tempdir.path());
        system.add_scheduler();
        system.add_server(&[]);
        let mut sccache_cfg = sccache_client_cfg();
        system.configure_client(&mut sccache_cfg);
        write_json_cfg(tempdir.path(), "sccache-cfg.json", &sccache_cfg);
        let sccache_cached_cfg_path = tempdir.path().join("sccache-cached-cfg");
        // Start a server.
        trace!("start server");
        start_local_daemon(
            &tempdir.path().join("sccache-cfg.json"),
            &sccache_cached_cfg_path,
        );
        run_sccache_hip_command_tests(&compiler, tempdir.path());
        zero_stats();
        let _ = stop_local_daemon();
    }
}

// Test that invoking (e.g.) a symlink called "gcc" to "sccache" results in sccache invoking gcc
fn verify_symlinked_exe(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let compilers = find_compilers();
    if compilers.is_empty() {
        warn!("No compilers found, skipping test");
        return Ok(());
    }

    let case = fixture.case()?;
    let root = case.root.path();

    let get_version = |compiler: &mut Command| {
        let output = compiler
            .arg("--version")
            .current_dir(root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "version command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };

    let mut sc_cmd = sccache_command();
    let sccache_path = sc_cmd.get_program().to_os_string();
    let sc_ver_stdout = get_version(&mut sc_cmd);

    for compiler in compilers {
        trace!(
            "Testing sccache symlink to {} ({:?})",
            compiler.name, compiler.exe
        );
        let compiler_ver_stdout =
            get_version(Command::new(&compiler.exe).envs(compiler.env_vars.clone()));
        assert_ne!(compiler_ver_stdout, sc_ver_stdout);

        let exe_filename = Path::new(&compiler.exe).file_name().unwrap();
        let sccache_compiler_alias = root.join(exe_filename);
        unix_fs::symlink(&sccache_path, &sccache_compiler_alias).unwrap();

        let compiler_alias_ver_stdout = get_version(
            harness::prune_command(Command::new(&sccache_compiler_alias)).envs(compiler.env_vars),
        );
        assert_eq!(compiler_ver_stdout, compiler_alias_ver_stdout);

        fs::remove_file(&sccache_compiler_alias).unwrap();
    }
    Ok(())
}

fn verify_cargo_native_relocated_objects_and_depfiles(
    fixture: &mut WarmDistFixture,
) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let root = case.root.path();

    for compiler_name in ["gcc", "clang"] {
        let compiler = which(compiler_name)?;
        for (extension, debug, contents) in [
            ("cc", true, "extern const char *const path = __FILE__;\n"),
            ("S", false, ".section .rodata\n.ascii __FILE__\n"),
            ("S", true, ".section .rodata\n.ascii __FILE__\n"),
        ] {
            zero_stats();
            let mut objects = Vec::new();
            for (i, name) in ["pkg-first", "pkg-first", "pkg-second", "pkg-third"]
                .iter()
                .enumerate()
            {
                let target = root.join(name).join("target");
                let out = target.join("debug/build").join(name).join("out");
                let cwd = out.join("build");
                fs::create_dir_all(&cwd)?;
                fs::write(target.join("CACHEDIR.TAG"), b"")?;
                let source = out.join(format!("native.{extension}"));
                fs::write(&source, contents)?;
                let mut command = sccache_command();
                command
                    .arg(&compiler)
                    .current_dir(&cwd)
                    .args(["-c", "-MD", "-MF", "native.d"])
                    .arg(&source)
                    .args(["-o", "native.o"])
                    .env("OUT_DIR", &out)
                    .env("SCCACHE_CANONICAL_TARGET_ROOT", &target);
                if debug {
                    command.arg("-g");
                }
                if i == 3 {
                    // A fresh build in another root must match the cached bytes
                    // whenever the compiler does not observe physical identity.
                    command.env("SCCACHE_RECACHE", "1");
                }
                command.assert().success();
                let depfile = fs::read_to_string(cwd.join("native.d"))?;
                assert!(depfile.contains(source.to_str().unwrap()), "{depfile}");
                let object = fs::read(cwd.join("native.o"))?;
                assert!(
                    object
                        .windows(b"/__sccache/cargo/out/native.".len())
                        .any(|w| w == b"/__sccache/cargo/out/native."),
                    "{compiler:?} {extension}: expected remapped __FILE__"
                );
                objects.push(object);
                if i == 1 {
                    get_stats(|info| {
                        assert_eq!(1, info.stats.cache_misses.all());
                        assert_eq!(1, info.stats.cache_hits.all());
                    });
                } else if i == 2 {
                    get_stats(|info| {
                        assert_eq!(1, info.stats.cache_misses.all());
                        assert_eq!(2, info.stats.cache_hits.all());
                    });
                }
            }
            assert_eq!(objects[0], objects[1]);
            assert_eq!(objects[0], objects[2]);
            assert_eq!(objects[0], objects[3]);
        }
    }
    Ok(())
}

#[test]
fn configured_ipc_connection_deadline_bounds_real_cli() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let socket_path = directory.path().join("saturated.sock");
    let config_path = directory.path().join("config.toml");
    fs::write(&config_path, "[timeouts]\nipc_connect_ms = 50\n")?;
    let listener = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    listener.bind(&socket2::SockAddr::unix(&socket_path)?)?;
    listener.listen(0)?;
    let _queued = std::os::unix::net::UnixStream::connect(&socket_path)?;
    let mut child = sccache_command()
        .arg("--active-compiles")
        .env("SCCACHE_CONF", config_path)
        .env("SCCACHE_SERVER_UDS", socket_path)
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        if child.try_wait()?.is_some() {
            let output = child.wait_with_output()?;
            assert!(!output.status.success());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.to_lowercase().contains("timed out"), "{stderr}");
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            anyhow::bail!("client ignored configured connection deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn verify_native_source_coordinates(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    for compiler in ["gcc", "clang"] {
        let compiler = which(compiler)?;
        zero_stats();
        let mut objects = Vec::new();
        for (index, checkout) in ["first", "second", "third", "changed"].iter().enumerate() {
            let root = case.root.path().join(checkout);
            let source = root.join("source");
            let build = root.join("build");
            fs::create_dir_all(&source)?;
            fs::create_dir_all(&build)?;
            let input = source.join("native.c");
            let header = source.join("value.h");
            fs::write(
                &input,
                "#include <value.h>\nconst char *name = __FILE__;\nconst char *builtin_name = __builtin_FILE();\nint value(void) { return VALUE; }\n",
            )?;
            fs::write(
                &header,
                if index == 3 {
                    "#define VALUE 11\n"
                } else {
                    "#define VALUE 7\n"
                },
            )?;
            let mut command = sccache_command();
            command
                .arg(&compiler)
                .current_dir(&build)
                .arg(format!("-fmacro-prefix-map={}/=", source.display()))
                .args(["-g", "-c", "-MD", "-MF", "native.d", "-I"])
                .arg(&source)
                .arg(&input)
                .args(["-o", "native.o"]);
            if index == 2 {
                command.env("SCCACHE_RECACHE", "1");
            }
            command.assert().success();
            let depfile = fs::read_to_string(build.join("native.d"))?;
            assert!(depfile.contains(input.to_str().unwrap()), "{depfile}");
            assert!(depfile.contains(header.to_str().unwrap()), "{depfile}");
            let object = fs::read(build.join("native.o"))?;
            assert!(
                !object
                    .windows(root.as_os_str().as_encoded_bytes().len())
                    .any(|bytes| bytes == root.as_os_str().as_encoded_bytes())
            );
            assert!(
                object
                    .windows(b"native.c\0".len())
                    .any(|bytes| bytes == b"native.c\0")
            );
            objects.push(object);
            if index == 1 {
                get_stats(|info| {
                    assert_eq!(1, info.stats.cache_misses.all());
                    assert_eq!(1, info.stats.cache_hits.all());
                });
            }
        }
        assert_eq!(objects[0], objects[1]);
        assert_eq!(objects[0], objects[2]);
        assert_ne!(objects[0], objects[3]);
    }
    Ok(())
}

#[test]
#[serial]
fn test_system_native_prefix_map_dialects() -> anyhow::Result<()> {
    run_warm_regressions(&[(
        "compiler-specific prefix-map delimiters",
        verify_prefix_map_dialects,
    )])
}

fn verify_prefix_map_dialects(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    for (name, checkouts, mapped) in [
        (
            "gcc",
            ["checkout=one", "checkout=two", "checkout=three"],
            "/mapped",
        ),
        (
            "clang",
            ["checkout-one", "checkout-two", "checkout-three"],
            "/mapped=target",
        ),
    ] {
        verify_prefix_map_reuse(case.root.path(), name, &checkouts, mapped)?;
    }
    // GCC delegates assembly debug maps to GNU as: this is the first
    // equals delimiter even though the same driver uses the last for C.
    let compiler = which("gcc")?;
    let cwd = case.root.path().join("assembly=source");
    fs::create_dir_all(&cwd)?;
    let source = cwd.join("unit.S");
    fs::write(&source, ".text\n.globl probe\nprobe:\n nop\n")?;
    sccache_command()
        .arg(&compiler)
        .current_dir(&cwd)
        .arg(format!("-fdebug-prefix-map={}=/canonical", cwd.display()))
        .args(["-g", "-c"])
        .arg(&source)
        .args(["-o", "unit.o"])
        .assert()
        .success();
    let object = fs::read(cwd.join("unit.o"))?;
    let expected = b"source=/canonical=source";
    assert!(
        object
            .windows(expected.len())
            .any(|bytes| bytes == expected)
    );
    Ok(())
}

fn verify_prefix_map_reuse(
    root: &Path,
    name: &str,
    checkouts: &[&str],
    mapped: &str,
) -> anyhow::Result<()> {
    let compiler = which(name)?;
    zero_stats();
    let mut objects = Vec::new();
    for (index, checkout) in checkouts.iter().enumerate() {
        let cwd = root.join(name).join(checkout);
        fs::create_dir_all(&cwd)?;
        let source = cwd.join("unit.c");
        fs::write(
            &source,
            "const char *name = __FILE__; const char *builtin = __builtin_FILE(); int f(void) { return 7; }\n",
        )?;
        let mut command = sccache_command();
        command
            .arg(&compiler)
            .current_dir(&cwd)
            .arg(format!("-fmacro-prefix-map={}={mapped}", cwd.display()))
            .args(["-g", "-c"])
            .arg(&source)
            .args(["-o", "unit.o"]);
        if index == 2 {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        let object = fs::read(cwd.join("unit.o"))?;
        let expected = format!("{mapped}/unit.c");
        assert!(
            object
                .windows(expected.len())
                .any(|bytes| bytes == expected.as_bytes())
        );
        assert!(
            !object
                .windows(cwd.as_os_str().as_encoded_bytes().len())
                .any(|bytes| bytes == cwd.as_os_str().as_encoded_bytes())
        );
        objects.push(object);
        if index == 1 {
            get_stats(|info| {
                assert_eq!(1, info.stats.cache_misses.all());
                assert_eq!(1, info.stats.cache_hits.all());
            });
        }
    }
    assert_eq!(objects[0], objects[1]);
    assert_eq!(objects[0], objects[2]);
    Ok(())
}

#[test]
#[serial]
fn test_system_native_escaped_prefix_maps() -> anyhow::Result<()> {
    run_warm_regressions(&[("escaped compiler filename coordinates", |fixture| {
        let case = fixture.case()?;
        for name in ["gcc", "clang"] {
            verify_prefix_map_reuse(
                case.root.path(),
                name,
                &["quote\"one", "backslash\\two", "tab\tthree"],
                "/escaped-mapped",
            )?;
        }
        Ok(())
    })])
}

#[test]
#[serial]
fn test_system_native_multiline_driver_arguments() -> anyhow::Result<()> {
    run_warm_regressions(&[("quoted multiline driver arguments", |fixture| {
        let case = fixture.case()?;
        for name in ["gcc", "clang"] {
            let compiler = which(name)?;
            let cwd = case.root.path().join(name).join("checkout\n fake-stage");
            fs::create_dir_all(&cwd)?;
            let source = cwd.join("unit.c");
            fs::write(
                &source,
                "const char *name = __FILE__; const char *builtin = __builtin_FILE(); int f(void) { return 7; }\n",
            )?;
            zero_stats();
            let compile = || {
                let mut command = sccache_command();
                command
                    .arg(&compiler)
                    .current_dir(&cwd)
                    .arg(format!("-fmacro-prefix-map={}=/canonical", cwd.display()))
                    .arg(format!("-fdebug-prefix-map={}=/canonical", cwd.display()))
                    .args(["-g", "-c"])
                    .arg(&source)
                    .args(["-o", "unit.o"]);
                command.assert().success();
            };
            compile();
            let first = fs::read(cwd.join("unit.o"))?;
            let expected = b"/canonical/unit.c";
            assert!(first.windows(expected.len()).any(|bytes| bytes == expected));
            fs::remove_file(cwd.join("unit.o"))?;
            compile();
            assert_eq!(first, fs::read(cwd.join("unit.o"))?);
            get_stats(|info| {
                assert_eq!(1, info.stats.cache_misses.all());
                assert_eq!(1, info.stats.cache_hits.all());
            });
        }
        Ok(())
    })])
}

fn verify_canonical_builtin_file(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    for compiler in ["gcc", "clang"] {
        let compiler = which(compiler)?;
        let mut objects = Vec::new();
        zero_stats();
        for name in ["physical-first", "physical-second"] {
            let cwd = case.root.path().join(name);
            fs::create_dir_all(&cwd)?;
            let input = cwd.join("source.c");
            fs::write(&input, "const char *name = __builtin_FILE();\n")?;
            sccache_command()
                .arg(&compiler)
                .current_dir(&cwd)
                .args(["-g", "-c"])
                .arg(&input)
                .args(["-o", "source.o"])
                .assert()
                .success();
            let object = fs::read(cwd.join("source.o"))?;
            let canonical = b"/__sccache/native/build/source.c";
            assert!(
                object
                    .windows(canonical.len())
                    .any(|bytes| bytes == canonical)
            );
            objects.push(object);
        }
        assert_eq!(objects[0], objects[1]);
        get_stats(|info| {
            assert_eq!(1, info.stats.cache_misses.all());
            assert_eq!(1, info.stats.cache_hits.all());
        });
    }
    Ok(())
}

fn verify_native_probe_coordinates(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let compiler = which("gcc")?;
    let root = case.root.path();
    let target = root.join("target");
    let out = target.join("debug/build/probe/out");
    fs::create_dir_all(&out)?;
    fs::write(target.join("CACHEDIR.TAG"), b"")?;
    zero_stats();
    let mut objects = Vec::new();
    for (index, suffix) in ["First1", "Second", "Third3"].iter().enumerate() {
        let probe = out.join(format!("CMakeFiles/CMakeScratch/TryCompile-{suffix}"));
        let build = probe.join("nested");
        fs::create_dir_all(&build)?;
        fs::write(
            probe.join("CMakeLists.txt"),
            "cmake_minimum_required(VERSION 3.20)\nproject(probe C)\n",
        )?;
        let source = probe.join("src.c");
        fs::write(
            &source,
            "const char *name = __FILE__;\nconst char *builtin_name = __builtin_FILE();\nint probe(void) { return 7; }\n",
        )?;
        let mut command = sccache_command();
        command
            .arg(&compiler)
            .current_dir(&build)
            .args(["-g", "-c"])
            .arg(&source)
            .args(["-o", "src.o"])
            .env("OUT_DIR", &out)
            .env("SCCACHE_CANONICAL_TARGET_ROOT", &target);
        if index == 2 {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        objects.push(fs::read(build.join("src.o"))?);
        if index == 1 {
            get_stats(|info| {
                assert_eq!(1, info.stats.cache_misses.all());
                assert_eq!(1, info.stats.cache_hits.all());
            });
        }
    }
    assert_eq!(objects[0], objects[1]);
    assert_eq!(objects[0], objects[2]);
    Ok(())
}

fn verify_gcc_coverage_reproducibility(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let compiler = which("gcc")?;
    let cwd = case.root.path();
    fs::write(cwd.join("native.c"), "int main(void) { return 0; }\n")?;
    let compile = |refresh, frame_pointer: &str, seed: Option<&str>| {
        let mut command = sccache_command();
        command.arg(&compiler).current_dir(cwd).args([
            "--coverage",
            "-O2",
            frame_pointer,
            "-c",
            "native.c",
            "-o",
            "native.o",
        ]);
        if let Some(seed) = seed {
            command.arg(seed);
        }
        if refresh {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        Ok::<_, anyhow::Error>((
            fs::read(cwd.join("native.o"))?,
            fs::read(cwd.join("native.gcno"))?,
        ))
    };
    let first = compile(false, "-fomit-frame-pointer", None)?;
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(first, compile(true, "-fomit-frame-pointer", None)?);
    assert_eq!(first, compile(true, "-fno-omit-frame-pointer", None)?);
    sccache_command()
        .arg(&compiler)
        .current_dir(cwd)
        .args(["--coverage", "native.o", "-o", "native"])
        .assert()
        .success();
    Command::new(cwd.join("native"))
        .current_dir(cwd)
        .assert()
        .success();
    assert!(cwd.join("native.gcda").is_file());
    Command::new(which("gcov")?)
        .current_dir(cwd)
        .arg("native.c")
        .assert()
        .success();
    // Explicit user seeds remain compiler-observable in DWARF.
    for seed in ["-frandom-seed=0x1234", "-frandom-seed=0x5678"] {
        sccache_command()
            .arg(&compiler)
            .current_dir(cwd)
            .args([
                "-g",
                "-grecord-gcc-switches",
                "-c",
                "native.c",
                "-o",
                "explicit.o",
                seed,
            ])
            .assert()
            .success();
        let object = fs::read(cwd.join("explicit.o"))?;
        assert!(
            object
                .windows(seed.len())
                .any(|bytes| bytes == seed.as_bytes())
        );
    }
    Ok(())
}

#[test]
#[serial]
fn test_system_native_gcov_relocation() -> anyhow::Result<()> {
    run_warm_regressions(&[
        ("GCC coverage relocation", |fixture| {
            verify_gcov_relocation(fixture, &["--coverage", "-O0"])
        }),
        (
            "GCC coverage absolute notes and split sections",
            |fixture| {
                verify_gcov_relocation(
                    fixture,
                    &[
                        "--coverage",
                        "-O2",
                        "-fprofile-abs-path",
                        "-fdata-sections",
                        "-ffunction-sections",
                    ],
                )
            },
        ),
        ("GCC coverage notes only", |fixture| {
            verify_gcov_relocation(fixture, &["-ftest-coverage", "-O0"])
        }),
        ("GCC coverage arcs only", |fixture| {
            verify_gcov_relocation(fixture, &["-fprofile-arcs", "-O0"])
        }),
        ("GCC default PGO generation", |fixture| {
            verify_gcov_relocation(fixture, &["-fprofile-generate", "-O2"])
        }),
    ])
}

fn verify_gcov_relocation(fixture: &mut WarmDistFixture, flags: &[&str]) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let compiler = which("gcc")?;
    let root = case.root.path();
    let notes = flags.contains(&"--coverage") || flags.contains(&"-ftest-coverage");
    let pgo = flags.contains(&"-fprofile-generate");
    let arcs = flags.contains(&"--coverage") || flags.contains(&"-fprofile-arcs") || pgo;
    zero_stats();
    for (index, name) in ["short", "a-much-longer-checkout", "a-much-longer-checkout"]
        .iter()
        .enumerate()
    {
        let cwd = root.join(name);
        fs::create_dir_all(cwd.join("build"))?;
        fs::write(
            cwd.join("unit.c"),
            "static __attribute__((noinline)) int f(int x) { return x + 1; }\nint main(int argc, char **argv) { (void)argv; return f(argc) != 2; }\n",
        )?;
        let arguments = [
            "-g",
            "-frandom-seed=42",
            "-c",
            "unit.c",
            "-o",
            "build/unit.o",
        ];
        // The reference compiler sees the same relative operands. Its
        // physical note file is an independent witness for both filename
        // restoration and the untouched profile IDs/checksums.
        Command::new(&compiler)
            .current_dir(&cwd)
            .args(flags)
            .args(arguments)
            .assert()
            .success();
        let note = cwd.join("build/unit.gcno");
        let reference = notes.then(|| fs::read(&note)).transpose()?;
        fs::remove_file(cwd.join("build/unit.o"))?;
        if notes {
            fs::remove_file(&note)?;
        }
        let mut command = sccache_command();
        command
            .arg(&compiler)
            .current_dir(&cwd)
            .args(flags)
            .args(arguments);
        if index != 0 {
            command
                .env("SCCACHE_CONF", &case.config)
                .env("SCCACHE_CLIENT_SIDE", "true");
        }
        if index == 2 {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        if let Some(reference) = reference {
            assert_eq!(reference, fs::read(&note)?);
        }
        if index == 1 {
            get_stats(|info| {
                assert_eq!(1, info.stats.cache_misses.all());
                assert_eq!(1, info.stats.cache_hits.all());
                assert_eq!(0, info.stats.dist_errors);
            });
        }
        verify_gcov_runtime(&compiler, root, &cwd, notes, arcs, pgo)?;
    }
    Ok(())
}

fn verify_gcov_runtime(
    compiler: &Path,
    root: &Path,
    cwd: &Path,
    notes: bool,
    arcs: bool,
    pgo: bool,
) -> anyhow::Result<()> {
    Command::new(compiler)
        .current_dir(cwd)
        .args([
            if pgo {
                "-fprofile-generate"
            } else {
                "--coverage"
            },
            "build/unit.o",
            "-o",
            "program",
        ])
        .assert()
        .success();
    let runtime = cwd.join("build/unit.gcda");
    if runtime.exists() {
        fs::remove_file(&runtime)?;
    }
    for _ in 0..2 {
        Command::new(cwd.join("program"))
            .current_dir(root)
            .assert()
            .success();
    }
    assert_eq!(runtime.exists(), arcs);
    assert!(!root.join("build/unit.gcda").exists());
    if notes && arcs {
        Command::new(which("gcov")?)
            .current_dir(cwd)
            .args(["-o", "build/unit.o", "unit.c"])
            .assert()
            .success()
            .stdout(predicates::str::contains("Lines executed:100.00%"));
        let listing = fs::read_to_string(cwd.join("unit.c.gcov"))?;
        assert!(
            listing
                .lines()
                .any(|line| line.trim_start().starts_with("2:") && line.contains("return x + 1")),
            "{listing}"
        );
    }
    if pgo {
        // A stock compiler consuming the generated profile must accept the
        // original IDs: no PGO mismatch or missing data after relocation.
        Command::new(compiler)
            .current_dir(cwd)
            .args([
                "-g",
                "-O2",
                "-frandom-seed=42",
                "-fprofile-use",
                "-Werror=coverage-mismatch",
                "-Werror=missing-profile",
                "-c",
                "unit.c",
                "-o",
                "build/unit.o",
            ])
            .assert()
            .success();
        Command::new(compiler)
            .current_dir(cwd)
            .args(["build/unit.o", "-o", "optimized"])
            .assert()
            .success();
        Command::new(cwd.join("optimized"))
            .current_dir(root)
            .assert()
            .success();
    }
    Ok(())
}

fn verify_gcc_effective_tuning(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    if !cfg!(target_arch = "x86_64") {
        return Ok(());
    }
    let case = fixture.case()?;
    let compiler = which("gcc")?;
    let cwd = case.root.path();
    fs::write(cwd.join("native.c"), "int value(int x) { return x * 7; }\n")?;
    zero_stats();
    let compile = |tuning: Option<&str>, refresh| {
        let mut command = sccache_command();
        command.arg(&compiler).current_dir(cwd).args([
            "-march=x86-64",
            "-g",
            "-O2",
            "-c",
            "native.c",
            "-o",
            "native.o",
        ]);
        if let Some(tuning) = tuning {
            command.arg(tuning);
        }
        if refresh {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        Ok::<_, anyhow::Error>(fs::read(cwd.join("native.o"))?)
    };
    let implicit = compile(None, false)?;
    assert_eq!(implicit, compile(Some("-mtune=generic"), false)?);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.cache_hits.all());
    });
    assert_eq!(implicit, compile(Some("-mtune=generic"), true)?);
    // Distinct tuning policies must still execute separately even if this
    // particular translation unit produces identical machine instructions.
    zero_stats();
    compile(Some("-mtune=haswell"), false)?;
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(0, info.stats.cache_hits.all());
    });
    Ok(())
}

fn verify_clang_recorded_coordinates(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    use object::{Object as _, ObjectSection as _};
    let case = fixture.case()?;
    let compiler = which("clang")?;
    for (name, source, flags) in [
        (
            "record.c",
            "int f(int x) { return x * 7 + 1; }\n",
            &["-frecord-gcc-switches", "-grecord-gcc-switches"][..],
        ),
        (
            "record.S",
            ".text\n.globl sample\nsample:\n.byte 0x90\n",
            &[][..],
        ),
    ] {
        zero_stats();
        let mut objects = Vec::new();
        for (index, checkout) in ["first", "second", "third"].iter().enumerate() {
            let cwd = case.root.path().join(checkout);
            fs::create_dir_all(&cwd)?;
            let input = cwd.join(name);
            fs::write(&input, source)?;
            let mut command = sccache_command();
            command
                .arg(&compiler)
                .current_dir(&cwd)
                .args(["-g", "-gdwarf-5", "-c"]);
            if index == 1 && !flags.is_empty() {
                command.args(["-frecord-command-line", "-grecord-command-line"]);
            } else {
                command.args(flags);
            }
            command.arg(&input).args(["-o", "record.o"]);
            if index == 2 {
                command.env("SCCACHE_RECACHE", "1");
            }
            command.assert().success();
            let bytes = fs::read(cwd.join("record.o"))?;
            if !flags.is_empty() {
                let file = object::File::parse(bytes.as_slice())?;
                let section = file
                    .section_by_name(".GCC.command.line")
                    .ok_or_else(|| anyhow::anyhow!("missing recorded command"))?;
                let metadata = std::str::from_utf8(section.data()?)?;
                assert!(
                    metadata.contains("record.c") && metadata.contains("/out/object.o"),
                    "{metadata}"
                );
                assert!(!metadata.contains(cwd.to_str().unwrap()), "{metadata}");
            }
            objects.push(bytes);
            if index == 1 {
                get_stats(|info| {
                    assert_eq!(1, info.stats.cache_misses.all());
                    assert_eq!(1, info.stats.cache_hits.all());
                });
            }
        }
        assert_eq!(objects[0], objects[1]);
        assert_eq!(objects[0], objects[2]);
    }
    Ok(())
}

/// Capture actual native action accounting, not an assumed one action per
/// compiler command. A coordinate projection and its exact replay are both
/// real work. A warm replay must execute no worker and recover every stage.
fn native_action_counts() -> (u64, u64) {
    let mut counts = (0, 0);
    get_stats(|info| {
        assert_eq!(0, info.stats.dist_errors);
        counts = (info.stats.cache_misses.all(), info.stats.cache_hits.all());
        assert_eq!(
            counts.0,
            info.stats.dist_compiles.values().sum::<usize>() as u64
        );
    });
    counts
}

fn assert_native_cold() -> u64 {
    let (misses, hits) = native_action_counts();
    assert!(misses > 0, "cold or changed invocation did not execute");
    misses + hits
}

fn assert_native_warm(stages: u64) {
    assert_eq!(
        (0, stages),
        native_action_counts(),
        "warm invocation executed a worker or lost a stage"
    );
}

fn verify_c_frontend_option_aliases(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    fs::write(
        cwd.join("aliases.c"),
        "int f(int x) { int unused; return x * 7 + 1; }\n",
    )?;
    for compiler in ["gcc", "clang"] {
        let compiler = which(compiler)?;
        for (first, second) in [
            (&[][..], &["-O0", "-g0", "-fdiagnostics-show-option"][..]),
            (&["-O", "-g"][..], &["-O1", "-g2"][..]),
            (
                &["-fno-diagnostics-show-option"][..],
                &["-fdiagnostics-show-option", "-fno-diagnostics-show-option"][..],
            ),
        ] {
            let compile = |flags: &[&str], refresh: bool| -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
                let mut command = sccache_command();
                command.arg(&compiler).current_dir(cwd).args(flags).args([
                    "-frecord-gcc-switches",
                    "-Wall",
                    "-c",
                    "aliases.c",
                    "-o",
                    "aliases.o",
                ]);
                if refresh {
                    command.env("SCCACHE_RECACHE", "1");
                }
                let output = command.output()?;
                anyhow::ensure!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                // The actual warning and its selected display policy survive
                // both a verified hit and an independent refresh.
                let diagnostic = String::from_utf8_lossy(&output.stderr);
                assert!(diagnostic.contains("unused"), "{diagnostic}");
                let show_option = flags.last() != Some(&"-fno-diagnostics-show-option");
                assert_eq!(
                    diagnostic.contains("-Wunused-variable"),
                    show_option,
                    "{diagnostic}"
                );
                Ok((fs::read(cwd.join("aliases.o"))?, output.stderr))
            };
            zero_stats();
            let original = compile(first, false)?;
            let stages = assert_native_cold();
            fs::remove_file(cwd.join("aliases.o"))?;
            zero_stats();
            assert_eq!(original, compile(second, false)?);
            assert_native_warm(stages);
            assert_eq!(original, compile(second, true)?);
        }
    }
    Ok(())
}

fn verify_native_relocated_diagnostics(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let compiler = which("gcc")?;
    let mut previous = None;
    for (name, client_side, expected_worker) in [
        ("warning-first", false, true),
        ("warning-first", false, false),
        ("warning-second", false, false),
        ("warning-second", false, false),
        ("warning-third", true, false),
        ("warning-third", true, false),
    ] {
        let cwd = case.root.path().join(name);
        fs::create_dir_all(&cwd)?;
        let input = cwd.join("warning.c");
        fs::write(&input, "int f(void) { int unused = 0; return 7; }\n")?;
        if cwd.join("warning.o").exists() {
            fs::remove_file(cwd.join("warning.o"))?;
        }
        zero_stats();
        let mut command = sccache_command();
        command
            .arg(&compiler)
            .current_dir(&cwd)
            .args(["-g", "-Wall", "-c"])
            .arg(&input)
            .args(["-o", "warning.o"]);
        if client_side {
            command
                .env("SCCACHE_CONF", &case.config)
                .env("SCCACHE_CLIENT_SIDE", "true");
        }
        let output = command.output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let diagnostics = String::from_utf8_lossy(&output.stderr);
        assert!(diagnostics.contains("unused"), "{diagnostics}");
        let object = fs::read(cwd.join("warning.o"))?;
        if expected_worker {
            previous = Some((object, output.stderr));
        } else {
            assert_eq!(previous.as_ref(), Some(&(object, output.stderr)));
        }
        if expected_worker {
            assert_eq!(native_action_counts(), (1, 0));
        } else {
            assert_native_warm(1);
        }
    }
    Ok(())
}

fn verify_native_serialized_coordinates(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    for compiler in ["gcc", "clang"] {
        let compiler = which(compiler)?;
        let mut objects = Vec::new();
        zero_stats();
        for (index, name) in ["lto-first", "lto-second", "lto-second"].iter().enumerate() {
            let cwd = case.root.path().join(name);
            fs::create_dir_all(&cwd)?;
            let input = cwd.join("source.c");
            fs::write(&input, "int f(int x) { return x * 7; }\n")?;
            let mut command = sccache_command();
            command
                .arg(&compiler)
                .current_dir(&cwd)
                .args(["-g", "-O2", "-flto", "-c"])
                .arg(format!("-fmacro-prefix-map={}/=", cwd.display()))
                .arg(&input)
                .args(["-o", "source.o"]);
            if index == 2 {
                command.env("SCCACHE_RECACHE", "1");
            }
            command.assert().success();
            objects.push(fs::read(cwd.join("source.o"))?);
            if index == 1 {
                get_stats(|info| {
                    assert_eq!(1, info.stats.cache_misses.all());
                    assert_eq!(1, info.stats.cache_hits.all());
                });
            }
        }
        // The actual execution namespace must be identical across roots.
        assert_eq!(objects[0], objects[1]);
        assert_eq!(objects[1], objects[2]);
    }
    Ok(())
}

/// Exercise the delivered IR through a real linker. This is a compiler
/// oracle, independent of the separately qualified managed link planner.
fn link_ir_oracle(compiler: &Path, cwd: &Path, expected: i32, argument: Option<&Path>) {
    let mut link = Command::new(compiler);
    link.current_dir(cwd)
        .args(["-flto", "unit.o", "-o", "unit"]);
    if compiler
        .file_name()
        .is_some_and(|name| name.to_string_lossy().contains("clang"))
    {
        link.arg("-fuse-ld=lld");
    }
    link.assert().success();
    let mut program = Command::new(cwd.join("unit"));
    if let Some(argument) = argument {
        program.arg(argument);
    }
    program.assert().code(expected);
}

fn verify_native_ir_link_contracts(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    for compiler in ["gcc", "clang"] {
        let compiler = which(compiler)?;
        let mut objects = Vec::new();
        zero_stats();
        for (index, root_name, value) in [
            (0, "ir-a", 42),
            (1, "ir-b", 42),
            (2, "ir-b", 42),
            (3, "ir-b", 43),
        ] {
            let root = case.root.path().join(root_name);
            let cwd = root.join("build");
            let input = root.join("src/unit.c");
            let includes = root.join("include");
            for dir in [&cwd, &root.join("src"), &includes] {
                fs::create_dir_all(dir)?;
            }
            fs::write(includes.join("value.h"), format!("#define VALUE {value}\n"))?;
            fs::write(
                &input,
                r#"#include "value.h"
int main(void) {
    if (__builtin_strcmp(__FILE__, "src/unit.c")) return 101;
    if (__builtin_strcmp(__builtin_FILE(), "src/unit.c")) return 102;
    return VALUE;
}
"#,
            )?;
            let mut command = sccache_command();
            command
                .arg(&compiler)
                .current_dir(&cwd)
                .args(["-g", "-O2", "-flto", "-MMD", "-MF", "unit.d", "-I"])
                .arg(&includes)
                .arg(format!("-fmacro-prefix-map={}/=", root.display()))
                .arg("-c")
                .arg(&input)
                .args(["-o", "unit.o"]);
            if index == 2 {
                command.env("SCCACHE_RECACHE", "1");
            }
            command.assert().success();
            objects.push(fs::read(cwd.join("unit.o"))?);
            let depfile = fs::read_to_string(cwd.join("unit.d"))?;
            assert!(depfile.contains(input.to_str().unwrap()), "{depfile}");
            assert!(
                depfile.contains(includes.join("value.h").to_str().unwrap()),
                "{depfile}"
            );
            if index == 1 {
                get_stats(|info| {
                    assert_eq!(1, info.stats.cache_misses.all());
                    assert_eq!(1, info.stats.cache_hits.all());
                });
            }
            link_ir_oracle(&compiler, &cwd, value, None);
        }
        assert_eq!(objects[0], objects[1]);
        assert_eq!(objects[1], objects[2]);
        assert_ne!(objects[2], objects[3]);
        verify_ir_canonical_builtin(&compiler, case.root.path())?;
    }
    Ok(())
}

fn verify_ir_canonical_builtin(compiler: &Path, root: &Path) -> anyhow::Result<()> {
    zero_stats();
    for name in ["unmapped-ir-a", "unmapped-ir-b"] {
        let cwd = root.join(name);
        fs::create_dir_all(&cwd)?;
        let input = cwd.join("unit.c");
        fs::write(
            &input,
            r"int main(int argc, char **argv) {
    return argc != 2 || __builtin_strcmp(__builtin_FILE(), argv[1]);
}
",
        )?;
        sccache_command()
            .arg(compiler)
            .current_dir(&cwd)
            .args(["-O2", "-flto", "-c"])
            .arg(&input)
            .args(["-o", "unit.o"])
            .assert()
            .success();
        link_ir_oracle(
            compiler,
            &cwd,
            0,
            Some(Path::new("/__sccache/native/build/unit.c")),
        );
    }
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.cache_hits.all());
    });
    Ok(())
}

fn verify_native_ir_explicit_maps(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    for compiler in ["gcc", "clang"] {
        let compiler = which(compiler)?;
        let mut objects = Vec::new();
        zero_stats();
        for (index, name) in ["explicit-a", "explicit-b", "explicit-b"]
            .iter()
            .enumerate()
        {
            let cwd = case.root.path().join(name);
            fs::create_dir_all(&cwd)?;
            let input = cwd.join("unit.c");
            fs::write(
                &input,
                r#"int main(void) {
    return __builtin_strcmp(__FILE__, "/canonical/unit.c")
        || __builtin_strcmp(__builtin_FILE(), "/canonical/unit.c");
}
"#,
            )?;
            let mut command = sccache_command();
            command
                .arg(&compiler)
                .current_dir(&cwd)
                .args(["-g", "-O2", "-flto", "-c"])
                .arg(format!("-ffile-prefix-map={}=/canonical", cwd.display()))
                .arg(&input)
                .args(["-o", "unit.o"]);
            if index == 2 {
                command.env("SCCACHE_RECACHE", "1");
            }
            command.assert().success();
            objects.push(fs::read(cwd.join("unit.o"))?);
            if index == 1 {
                get_stats(|info| {
                    assert_eq!(1, info.stats.cache_misses.all());
                    assert_eq!(1, info.stats.cache_hits.all());
                });
            }
            link_ir_oracle(&compiler, &cwd, 0, None);
        }
        assert_eq!(objects[0], objects[1]);
        assert_eq!(objects[1], objects[2]);
    }
    Ok(())
}

fn verify_native_ir_diagnostics(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    for compiler in ["gcc", "clang"] {
        let compiler = which(compiler)?;
        let mut previous = None;
        for (name, client_side, expected_worker) in [
            ("ir-warning-a", false, true),
            ("ir-warning-a", false, false),
            ("ir-warning-b", true, false),
            ("ir-warning-b", true, false),
        ] {
            let cwd = case.root.path().join(name);
            fs::create_dir_all(&cwd)?;
            let input = cwd.join("warning.c");
            fs::write(&input, "int f(void) { int unused = 0; return 7; }\n")?;
            let command = |fatal| {
                let mut command = sccache_command();
                command
                    .arg(&compiler)
                    .current_dir(&cwd)
                    .args(["-g", "-O2", "-flto", "-Wall", "-c"])
                    .arg(format!("-fmacro-prefix-map={}/=", cwd.display()))
                    .arg(&input)
                    .args(["-o", "warning.o"]);
                if fatal {
                    command.arg("-Werror");
                }
                if client_side {
                    command
                        .env("SCCACHE_CONF", &case.config)
                        .env("SCCACHE_CLIENT_SIDE", "true");
                }
                command
            };
            if cwd.join("warning.o").exists() {
                fs::remove_file(cwd.join("warning.o"))?;
            }
            zero_stats();
            let output = command(false).output()?;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let diagnostics = String::from_utf8_lossy(&output.stderr);
            assert!(diagnostics.contains("unused"), "{diagnostics}");
            let object = fs::read(cwd.join("warning.o"))?;
            if expected_worker {
                previous = Some((object, output.stderr));
            } else {
                assert_eq!(previous.as_ref(), Some(&(object, output.stderr)));
            }
            if expected_worker {
                assert_eq!(native_action_counts(), (1, 0));
            } else {
                assert_native_warm(1);
            }
            if !expected_worker {
                let output = command(true).output()?;
                assert!(!output.status.success());
                let diagnostics = String::from_utf8_lossy(&output.stderr);
                assert!(diagnostics.contains("unused"), "{diagnostics}");
            }
        }
    }
    Ok(())
}

fn verify_compiler_provenance_defaults(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    fs::write(cwd.join("producer.c"), "int f(int x) { return x * 7; }\n")?;
    for compiler in ["gcc", "clang"] {
        let compiler = which(compiler)?;
        zero_stats();
        let compile = |flags: &[&str], refresh| {
            let mut command = sccache_command();
            command
                .arg(&compiler)
                .current_dir(cwd)
                .args([
                    "-g",
                    "-O2",
                    "-Werror",
                    "-c",
                    "producer.c",
                    "-o",
                    "producer.o",
                ])
                .args(flags);
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
            command.assert().success();
            Ok::<_, anyhow::Error>(fs::read(cwd.join("producer.o"))?)
        };
        let default = compile(&[], false)?;
        assert!(!default.windows(b"-O2".len()).any(|bytes| bytes == b"-O2"));
        let disabled = ["-gno-record-gcc-switches", "-fno-record-gcc-switches"];
        assert_eq!(default, compile(&disabled, false)?);
        get_stats(|info| {
            assert_eq!(1, info.stats.cache_misses.all());
            assert_eq!(1, info.stats.cache_hits.all());
        });
        assert_eq!(default, compile(&disabled, true)?);
        assert_eq!(
            default,
            compile(
                &["-grecord-gcc-switches", "-gno-record-gcc-switches"],
                false
            )?
        );
        let recorded = compile(&["-grecord-gcc-switches"], false)?;
        assert_ne!(default, recorded);
        assert!(recorded.windows(b"-O2".len()).any(|bytes| bytes == b"-O2"));
        let recorded = compile(&["-frecord-gcc-switches"], false)?;
        assert!(recorded.windows(b"-O2".len()).any(|bytes| bytes == b"-O2"));
        // On this leaf, frame-pointer options can change the GCC producer
        // without changing the instructions or source-level debug data.
        if compiler.file_name().is_some_and(|name| name == "gcc") && cfg!(target_arch = "x86_64") {
            assert_eq!(
                compile(&["-fomit-frame-pointer"], true)?,
                compile(&["-fno-omit-frame-pointer"], true)?,
            );
        }
    }
    Ok(())
}

fn verify_clang_coff_timestamps(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let compiler = which("clang")?;
    let cwd = case.root.path();
    fs::write(cwd.join("coff.c"), "int f(int x) { return x * 7; }\n")?;
    let compile = |flags: &[&str], refresh| {
        let mut command = sccache_command();
        command
            .arg(&compiler)
            .current_dir(cwd)
            .args([
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-c",
                "coff.c",
                "-o",
                "coff.obj",
            ])
            .args(flags);
        if refresh {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        Ok::<_, anyhow::Error>(fs::read(cwd.join("coff.obj"))?)
    };
    let timestamp = |bytes: &[u8]| u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    zero_stats();
    let default = compile(&[], false)?;
    assert_eq!(&default[..2], &0x8664_u16.to_le_bytes());
    assert_eq!(timestamp(&default), 0);
    assert_eq!(
        default,
        compile(&["-mno-incremental-linker-compatible"], false)?
    );
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.cache_hits.all());
    });
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(default, compile(&[], true)?);
    // The caller can still intentionally request MS incremental-linker
    // compatibility; its timestamp contract is distinct.
    let incremental = compile(&["-mincremental-linker-compatible"], false)?;
    assert_ne!(timestamp(&incremental), 0);
    assert_ne!(default, incremental);
    fs::write(cwd.join("coff.obj"), &default)?;
    Command::new(which("lld-link")?)
        .current_dir(cwd)
        .args([
            "/entry:f",
            "/subsystem:console",
            "/nodefaultlib",
            "/out:coff.exe",
            "coff.obj",
        ])
        .assert()
        .success();
    assert!(cwd.join("coff.exe").is_file());
    Ok(())
}

#[test]
#[serial]
fn test_system_native_codeview_provenance() -> anyhow::Result<()> {
    run_warm_regressions(&[("CodeView provenance", verify_native_codeview_provenance)])
}

fn verify_native_codeview_provenance(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let compiler = which("clang")?;
    let linker = which("lld-link")?;
    let mut objects = Vec::new();
    let mut executables = Vec::new();
    let mut databases = Vec::new();
    zero_stats();
    for (index, root) in ["cv-a", "cv-b", "cv-b"].iter().enumerate() {
        let cwd = case.root.path().join(root);
        fs::create_dir_all(&cwd)?;
        fs::write(cwd.join("unit.c"), "int f(void) { return 7; }\n")?;
        let mut command = sccache_command();
        command.arg(&compiler).current_dir(&cwd).args([
            "--target=x86_64-pc-windows-msvc",
            "-g",
            "-O2",
            "-Werror",
            "-c",
            "unit.c",
            "-o",
            "unit.obj",
        ]);
        if index == 1 {
            command.arg("-gno-codeview-command-line");
        }
        if index == 2 {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        objects.push(fs::read(cwd.join("unit.obj"))?);
        if index == 1 {
            get_stats(|info| {
                assert_eq!(1, info.stats.cache_misses.all());
                assert_eq!(1, info.stats.cache_hits.all());
            });
        }
        Command::new(&linker)
            .current_dir(&cwd)
            .env("SOURCE_DATE_EPOCH", "0")
            .args([
                "/entry:f",
                "/subsystem:console",
                "/nodefaultlib",
                "/debug",
                "/pdbaltpath:%_PDB%",
                "/pdbsourcepath:/canonical",
                "/out:unit.exe",
                "/pdb:unit.pdb",
                "unit.obj",
            ])
            .assert()
            .success();
        executables.push(fs::read(cwd.join("unit.exe"))?);
        databases.push(fs::read(cwd.join("unit.pdb"))?);
    }
    assert!(objects.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(executables.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(databases.windows(2).all(|pair| pair[0] == pair[1]));
    Ok(())
}

#[test]
#[serial]
fn test_system_native_coff_link_delivery() -> anyhow::Result<()> {
    run_warm_regressions(&[(
        "managed PE/PDB companion delivery",
        verify_native_coff_link_delivery,
    )])
}

/// Read the actual PE debug record and the independently parsed PDB
/// information stream; checking only the existence of both files would
/// not establish that a cached executable refers to its delivered symbols.
fn verify_pe_pdb(executable: &[u8], pdb: &Path, expected_path: &Path) -> anyhow::Result<()> {
    use anyhow::Context as _;
    use object::Object as _;
    let pe = object::File::parse(executable)?;
    let record = pe.pdb_info()?.context("PE has no CodeView record")?;
    let recorded = std::str::from_utf8(record.path())?.replace('\\', "/");
    assert_eq!(Path::new(&recorded), expected_path);
    let summary = Command::new(which("llvm-pdbutil")?)
        .args(["dump", "-summary"])
        .arg(pdb)
        .output()?;
    assert!(
        summary.status.success(),
        "{}",
        String::from_utf8_lossy(&summary.stderr)
    );
    let summary = std::str::from_utf8(&summary.stdout)?;
    let field = |name: &str| {
        summary.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    let guid = uuid::Uuid::parse_str(field("GUID").context("PDB GUID missing")?)?;
    assert_eq!(guid, uuid::Uuid::from_bytes_le(record.guid()));
    assert_eq!(
        field("Age").context("PDB age missing")?.parse::<u32>()?,
        record.age()
    );
    Ok(())
}

fn verify_coff_debug_disabled(compiler: &Path, cwd: &Path) -> anyhow::Result<()> {
    use object::Object as _;

    // PDB-specific selectors do not enable PDB production. The final
    // debug mode disables it, even with inactive missing source files.
    let mut disabled = sccache_command();
    disabled.arg(compiler).current_dir(cwd).args([
        "--target=x86_64-pc-windows-msvc",
        "-fuse-ld=lld",
        "-nostdlib",
        "-Wl,/entry:f,/subsystem:console,/nodefaultlib,/debug",
        "-Xlinker",
        "/pdb:symbols/disabled.pdb",
        "-Xlinker",
        "/natvis:absent.natvis",
        "-Xlinker",
        "/pdbstream:inactive=absent.txt",
        "-Xlinker",
        "/debug:none",
        "-o",
        "bin/disabled.exe",
        "unit.obj",
    ]);
    disabled.assert().success();
    let exe = fs::read(cwd.join("bin/disabled.exe"))?;
    assert!(object::File::parse(exe.as_slice())?.pdb_info()?.is_none());
    assert!(!cwd.join("symbols/disabled.pdb").exists());
    Ok(())
}

#[test]
#[serial]
fn test_system_native_coff_input_closure() -> anyhow::Result<()> {
    run_warm_regressions(&[("COFF transitive inputs", verify_coff_input_closure)])
}

fn compile_coff_fixture(compiler: &Path, cwd: &Path, source: &str, output: &str) {
    sccache_command()
        .arg(compiler)
        .current_dir(cwd)
        .args([
            "--target=x86_64-pc-windows-msvc",
            "-g",
            "-O2",
            "-c",
            source,
            "-o",
            output,
        ])
        .assert()
        .success();
}

fn coff_closure_link(compiler: &Path, cwd: &Path) -> Command {
    let mut command = sccache_command();
    command
        .arg(compiler)
        .current_dir(cwd)
        .env("LIB", "libraries")
        .args([
            "--target=x86_64-pc-windows-msvc",
            "-fuse-ld=lld",
            "-nostdlib",
            "-Wl,/entry:f,/subsystem:console,/debug,/pdbaltpath:%_PDB%,/pdbsourcepath:/canonical",
            "-Xlinker",
            "/libpath:libraries",
            "-o",
            "unit.exe",
            "objects/entry.lib",
        ]);
    command
}

fn verify_coff_input_closure(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    let compiler = which("clang")?;
    let ar = which("llvm-ar")?;
    fs::create_dir_all(cwd.join("objects"))?;
    fs::create_dir_all(cwd.join("libraries"))?;
    for (name, source) in [
        (
            "entry",
            "#pragma comment(lib, \"support one.lib\")\nextern int dep(void); int f(void) { return dep(); }",
        ),
        (
            "dep",
            "#pragma comment(lib, \"tail\")\nextern int tail(void); int dep(void) { return tail(); }",
        ),
        (
            "unused",
            "#pragma comment(lib, \"absent\")\nint unused(void) { return 13; }",
        ),
        ("tail", "int tail(void) { return 7; }"),
    ] {
        let input = format!("{name}.c");
        fs::write(cwd.join(&input), source)?;
        compile_coff_fixture(&compiler, cwd, &input, &format!("objects/{name}.obj"));
    }
    Command::new(&ar)
        .current_dir(cwd)
        .args(["crT", "objects/entry.lib", "objects/entry.obj"])
        .assert()
        .success();
    Command::new(&ar)
        .current_dir(cwd)
        .args([
            "cr",
            "libraries/support one.lib",
            "objects/dep.obj",
            "objects/unused.obj",
        ])
        .assert()
        .success();
    Command::new(&ar)
        .current_dir(cwd)
        .args(["cr", "libraries/tail.lib", "objects/tail.obj"])
        .assert()
        .success();
    zero_stats();
    coff_closure_link(&compiler, cwd).assert().success();
    let stages = assert_native_cold();
    let original = fs::read(cwd.join("unit.exe"))?;
    let original_pdb = fs::read(cwd.join("unit.pdb"))?;
    verify_pe_pdb(&original, &cwd.join("unit.pdb"), Path::new("unit.pdb"))?;
    fs::remove_file(cwd.join("unit.exe"))?;
    fs::remove_file(cwd.join("unit.pdb"))?;
    zero_stats();
    coff_closure_link(&compiler, cwd).assert().success();
    assert_eq!(original, fs::read(cwd.join("unit.exe"))?);
    assert_eq!(original_pdb, fs::read(cwd.join("unit.pdb"))?);
    assert_native_warm(stages);
    fs::write(cwd.join("tail.c"), "int tail(void) { return 9; }")?;
    compile_coff_fixture(&compiler, cwd, "tail.c", "objects/tail.obj");
    Command::new(&ar)
        .current_dir(cwd)
        .args(["cr", "libraries/tail.lib", "objects/tail.obj"])
        .assert()
        .success();
    zero_stats();
    coff_closure_link(&compiler, cwd).assert().success();
    let changed = fs::read(cwd.join("unit.exe"))?;
    let changed_pdb = fs::read(cwd.join("unit.pdb"))?;
    assert_ne!(original, changed);
    verify_pe_pdb(&changed, &cwd.join("unit.pdb"), Path::new("unit.pdb"))?;
    let stages = assert_native_cold();
    fs::remove_file(cwd.join("unit.exe"))?;
    fs::remove_file(cwd.join("unit.pdb"))?;
    zero_stats();
    coff_closure_link(&compiler, cwd).assert().success();
    assert_eq!(changed, fs::read(cwd.join("unit.exe"))?);
    assert_eq!(changed_pdb, fs::read(cwd.join("unit.pdb"))?);
    verify_pe_pdb(&changed, &cwd.join("unit.pdb"), Path::new("unit.pdb"))?;
    assert_native_warm(stages);
    fs::remove_file(cwd.join("libraries/tail.lib"))?;
    coff_closure_link(&compiler, cwd)
        .assert()
        .failure()
        .stderr(predicate::str::contains("tail.lib"));
    Ok(())
}

#[test]
#[serial]
fn test_system_native_coff_import_library_contract() -> anyhow::Result<()> {
    run_warm_regressions(&[
        (
            "conditional COFF import libraries",
            verify_coff_import_libraries,
        ),
        (
            "definition-only COFF import libraries",
            verify_coff_definition_only,
        ),
    ])
}

fn cached_coff_artifacts(
    compiler: &Path,
    cwd: &Path,
    arguments: &[&str],
    expected: &[&str],
    absent: &[&str],
) -> anyhow::Result<Vec<Vec<u8>>> {
    let run = || {
        sccache_command()
            .arg(compiler)
            .current_dir(cwd)
            .args([
                "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld",
                "-nostdlib",
            ])
            .args(arguments)
            .assert()
            .success();
        for path in absent {
            assert!(!cwd.join(path).exists(), "unexpected output {path}");
        }
        let mut files = Vec::new();
        for path in expected {
            files.push(fs::read(cwd.join(path))?);
            fs::remove_file(cwd.join(path))?;
        }
        Ok::<_, anyhow::Error>(files)
    };
    zero_stats();
    let first = run()?;
    assert_eq!(first, run()?);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.cache_hits.all());
    });
    Ok(first)
}

fn verify_coff_import_libraries(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    let compiler = which("clang")?;
    let ar = which("llvm-ar")?;
    for (name, source) in [
        ("plain", "int f(void) { return 7; }"),
        ("caller", "extern int g(void); int f(void) { return g(); }"),
        (
            "exported",
            "__declspec(dllexport) int g(void) { return 9; }",
        ),
    ] {
        let input = format!("{name}.c");
        fs::write(cwd.join(&input), source)?;
        compile_coff_fixture(&compiler, cwd, &input, &format!("{name}.obj"));
    }
    Command::new(ar)
        .current_dir(cwd)
        .args(["cr", "exports.lib", "exported.obj"])
        .assert()
        .success();
    // A DLL always gets its import library, even without any exports.
    cached_coff_artifacts(
        &compiler,
        cwd,
        &[
            "-Wl,/dll,/noentry,/nodefaultlib",
            "-o",
            "plain.dll",
            "plain.obj",
        ],
        &["plain.dll", "plain.lib"],
        &[],
    )?;
    // Merely naming an import library does not produce one. The member
    // carrying /EXPORT is present in the archive but not extracted.
    cached_coff_artifacts(
        &compiler,
        cwd,
        &[
            "-Wl,/entry:f,/subsystem:console,/nodefaultlib,/implib:unused.lib",
            "-o",
            "unused.exe",
            "plain.obj",
            "exports.lib",
        ],
        &["unused.exe"],
        &["unused.lib"],
    )?;
    cached_coff_artifacts(
        &compiler,
        cwd,
        &[
            "-Wl,/entry:f,/subsystem:console,/nodefaultlib,/implib:missing/unused.lib",
            "-o",
            "missing-parent.exe",
            "plain.obj",
            "exports.lib",
        ],
        &["missing-parent.exe"],
        &["missing"],
    )?;
    sccache_command()
        .arg(&compiler)
        .current_dir(cwd)
        .args([
            "--target=x86_64-pc-windows-msvc",
            "-fuse-ld=lld",
            "-nostdlib",
            "-Wl,/entry:f,/subsystem:console,/nodefaultlib,/implib:missing/required.lib",
            "-o",
            "missing-required.exe",
            "caller.obj",
            "exports.lib",
        ])
        .assert()
        .failure();
    assert!(!cwd.join("missing").exists());
    verify_coff_selected_exports(&compiler, cwd)
}

fn verify_coff_selected_exports(compiler: &Path, cwd: &Path) -> anyhow::Result<()> {
    // Pulling that same member changes the actual output set.
    let artifacts = cached_coff_artifacts(
        compiler,
        cwd,
        &[
            "-Wl,/entry:f,/subsystem:console,/nodefaultlib",
            "-o",
            "selected.exe",
            "caller.obj",
            "exports.lib",
        ],
        &["selected.exe", "selected.lib"],
        &[],
    )?;
    fs::write(cwd.join("selected.lib"), &artifacts[1])?;
    // The returned archive must be usable by a subsequent managed link,
    // not just have the right extension or magic.
    fs::write(
        cwd.join("consumer.c"),
        "__declspec(dllimport) int g(void); int f(void) { return g(); }",
    )?;
    compile_coff_fixture(compiler, cwd, "consumer.c", "consumer.obj");
    cached_coff_artifacts(
        compiler,
        cwd,
        &[
            "-Wl,/entry:f,/subsystem:console,/nodefaultlib",
            "-o",
            "consumer.exe",
            "consumer.obj",
            "selected.lib",
        ],
        &["consumer.exe"],
        &["consumer.lib"],
    )?;
    // Suppression wins even over an explicit destination and actual export.
    fs::write(cwd.join("untouched.lib"), b"caller-owned file")?;
    cached_coff_artifacts(
        compiler,
        cwd,
        &[
            "-Wl,/entry:f,/subsystem:console,/nodefaultlib,/implib:untouched.lib,/noimplib",
            "-o",
            "suppressed.exe",
            "caller.obj",
            "exports.lib",
        ],
        &["suppressed.exe"],
        &["suppressed.lib"],
    )?;
    assert_eq!(fs::read(cwd.join("untouched.lib"))?, b"caller-owned file");
    Ok(())
}

fn verify_coff_definition_only(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    let compiler = which("clang")?;
    fs::create_dir(cwd.join("bin"))?;
    fs::write(
        cwd.join("module.def"),
        b"LIBRARY \"bin/named target\"\nEXPORTS\n g\n",
    )?;
    // The empty /out overrides clang's default image name; LLD uses
    // the definition's quoted name and writes only the import archive.
    let args = [
        "-Xlinker",
        "/machine:x64",
        "-Xlinker",
        "/def:module.def",
        "-Xlinker",
        "/out:",
        "-o",
        "ignored.exe",
    ];
    let result = cached_coff_artifacts(
        &compiler,
        cwd,
        &args,
        &["bin/named target.lib"],
        &["ignored.exe", "bin/named target.dll"],
    )?;
    let oracle = Command::new(which("lld-link")?)
        .current_dir(cwd)
        .args(["/machine:x64", "/def:module.def"])
        .output()?;
    assert!(
        oracle.status.success(),
        "{}",
        String::from_utf8_lossy(&oracle.stderr)
    );
    assert_eq!(fs::read(cwd.join("bin/named target.lib"))?, result[0]);
    fs::remove_file(cwd.join("bin/named target.lib"))?;
    fs::write(cwd.join("module.def"), b"EXPORTS\n g\n")?;
    cached_coff_artifacts(
        &compiler,
        cwd,
        &args,
        &[".lib"],
        &["ignored.exe", "bin/named target.lib"],
    )?;
    Ok(())
}

#[test]
#[serial]
fn test_system_native_coff_link_relocation() -> anyhow::Result<()> {
    run_warm_regressions(&[(
        "COFF link namespace relocation",
        verify_coff_link_relocation,
    )])
}

fn link_coff_coordinates(
    compiler: &Path,
    cwd: &Path,
    explicit: bool,
    refresh: bool,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let mut command = sccache_command();
    command.arg(compiler).current_dir(cwd).args([
        "--target=x86_64-pc-windows-msvc",
        "-fuse-ld=lld",
        "-nostdlib",
        "-Wl,/entry:f,/subsystem:console,/nodefaultlib,/debug",
        "-o",
        "bin/linked.exe",
        "objects/unit.obj",
    ]);
    if explicit {
        command.args([
            "-Xlinker",
            "/pdbsourcepath:/canonical",
            "-Xlinker",
            "/pdbaltpath:%_PDB%",
        ]);
    }
    if refresh {
        command.env("SCCACHE_RECACHE", "1");
    }
    command.assert().success();
    let exe = fs::read(cwd.join("bin/linked.exe"))?;
    let pdb = cwd.join("bin/linked.pdb");
    let recorded = if explicit {
        Path::new("linked.pdb")
    } else {
        pdb.as_path()
    };
    verify_pe_pdb(&exe, &pdb, recorded)?;
    let symbols = fs::read(&pdb)?;
    fs::remove_file(cwd.join("bin/linked.exe"))?;
    fs::remove_file(pdb)?;
    Ok((exe, symbols))
}

fn verify_coff_link_relocation(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let compiler = which("clang")?;
    let first = case.root.path().join("checkout");
    let second = case.root.path().join("another checkout with longer path");
    for cwd in [&first, &second] {
        fs::create_dir_all(cwd.join("objects"))?;
        fs::create_dir_all(cwd.join("bin"))?;
        fs::write(cwd.join("unit.c"), "int f(void) { return 7; }")?;
        compile_coff_fixture(&compiler, cwd, "unit.c", "objects/unit.obj");
    }
    assert_eq!(
        fs::read(first.join("objects/unit.obj"))?,
        fs::read(second.join("objects/unit.obj"))?,
    );
    zero_stats();
    let expected = link_coff_coordinates(&compiler, &first, true, false)?;
    assert_eq!(
        expected,
        link_coff_coordinates(&compiler, &second, true, false)?
    );
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.cache_hits.all());
    });
    assert_eq!(
        expected,
        link_coff_coordinates(&compiler, &second, true, true)?
    );
    // Without explicit path policies the PDB and embedded PE record
    // retain the caller's actual directory, not the synthetic root.
    zero_stats();
    let physical_first = link_coff_coordinates(&compiler, &first, false, false)?;
    let physical_second = link_coff_coordinates(&compiler, &second, false, false)?;
    assert_ne!(physical_first.0, physical_second.0);
    assert_ne!(physical_first.1, physical_second.1);
    get_stats(|info| {
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(0, info.stats.cache_hits.all());
    });
    Ok(())
}

fn verify_native_coff_link_delivery(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let compiler = which("clang")?;
    for explicit_pdb in [false, true] {
        let cwd = case
            .root
            .path()
            .join(if explicit_pdb { "explicit" } else { "default" });
        fs::create_dir_all(cwd.join("bin"))?;
        fs::create_dir_all(cwd.join("symbols"))?;
        fs::write(cwd.join("unit.c"), "int f(void) { return 7; }\n")?;
        sccache_command()
            .arg(&compiler)
            .current_dir(&cwd)
            .args([
                "--target=x86_64-pc-windows-msvc",
                "-g",
                "-O2",
                "-c",
                "unit.c",
                "-o",
                "unit.obj",
            ])
            .assert()
            .success();
        let executable = cwd.join("bin/unit.exe");
        let pdb = cwd.join(if explicit_pdb {
            "symbols/custom.pdb"
        } else {
            "bin/unit.pdb"
        });
        let recorded = if explicit_pdb {
            std::path::PathBuf::from("custom.pdb")
        } else {
            pdb.clone()
        };
        zero_stats();
        let link = |refresh| -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
            let mut command = sccache_command();
            command.arg(&compiler).current_dir(&cwd).args([
                "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld",
                "-nostdlib",
                "-Wl,/entry:f,/subsystem:console,/nodefaultlib,/debug",
                "-o",
                "bin/unit.exe",
                "unit.obj",
            ]);
            if explicit_pdb {
                command.args([
                    "-Xlinker",
                    "/pdb:symbols/custom.pdb",
                    "-Xlinker",
                    "/pdbaltpath:%_PDB%",
                    "-Xlinker",
                    "/pdbsourcepath:/canonical",
                ]);
            }
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
            command.assert().success();
            let exe = fs::read(&executable)?;
            verify_pe_pdb(&exe, &pdb, &recorded)?;
            let symbols = fs::read(&pdb)?;
            fs::remove_file(&executable)?;
            fs::remove_file(&pdb)?;
            Ok((exe, symbols))
        };
        let first = link(false)?;
        assert_eq!(first, link(false)?);
        get_stats(|info| {
            assert_eq!(1, info.stats.cache_misses.all());
            assert_eq!(1, info.stats.cache_hits.all());
            assert_eq!(0, info.stats.dist_errors);
        });
        assert_eq!(first, link(true)?);
        assert!(!cwd.join("bin/unit.pdb").exists());

        verify_coff_debug_disabled(&compiler, &cwd)?;
    }
    Ok(())
}

#[test]
#[serial]
fn test_system_native_coff_link_environment() -> anyhow::Result<()> {
    run_warm_regressions(&[(
        "COFF environment-injected options",
        verify_coff_link_environment,
    )])
}

fn verify_coff_link_environment(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    use object::Object as _;

    let case = fixture.case()?;
    let cwd = case.root.path();
    let compiler = which("clang")?;
    fs::write(cwd.join("unit.c"), "int f(void) { return 7; }\n")?;
    sccache_command()
        .arg(&compiler)
        .current_dir(cwd)
        .args([
            "--target=x86_64-pc-windows-msvc",
            "-g",
            "-O2",
            "-c",
            "unit.c",
            "-o",
            "unit.obj",
        ])
        .assert()
        .success();

    let response = cwd.join("ambient options.rsp");
    let command = |ignore: bool| {
        let mut command = sccache_command();
        command
            .arg(&compiler)
            .current_dir(cwd)
            .env("_LINK_", "/pdb:shadowed.pdb")
            .env("LINK", r#"@"ambient options.rsp""#)
            .args([
                "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld",
                "-nostdlib",
                "-Wl,/entry:f,/subsystem:console,/nodefaultlib,/brepro",
                "-o",
                "unit.exe",
                "unit.obj",
            ]);
        if ignore {
            command.args(["-Xlinker", "/lldignoreenv"]);
        }
        command
    };
    let link = |name: &str| -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        command(false).assert().success();
        let executable = cwd.join("unit.exe");
        let pdb = cwd.join(name);
        let exe = fs::read(&executable)?;
        verify_pe_pdb(&exe, &pdb, Path::new(name))?;
        let symbols = fs::read(&pdb)?;
        fs::remove_file(executable)?;
        fs::remove_file(pdb)?;
        Ok((exe, symbols))
    };
    fs::write(
        &response,
        r#"/debug /pdb:"first symbols.pdb" /pdbaltpath:%_PDB% /pdbsourcepath:/canonical"#,
    )?;
    zero_stats();
    let first = link("first symbols.pdb")?;
    assert_eq!(first, link("first symbols.pdb")?);
    fs::write(
        &response,
        r#"/debug /pdb:"second symbols.pdb" /pdbaltpath:%_PDB% /pdbsourcepath:/canonical /lldignoreenv"#,
    )?;
    let second = link("second symbols.pdb")?;
    assert_ne!(first, second);
    assert_eq!(second, link("second symbols.pdb")?);
    get_stats(|info| {
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.dist_errors);
    });
    assert!(!cwd.join("shadowed.pdb").exists());

    // A raw ignore option suppresses even an absent environment response.
    fs::remove_file(response)?;
    command(true).assert().success();
    let exe = fs::read(cwd.join("unit.exe"))?;
    assert!(object::File::parse(exe.as_slice())?.pdb_info()?.is_none());
    assert!(!cwd.join("unit.pdb").exists());
    Ok(())
}

#[test]
#[serial]
fn test_system_native_lld_reproduction_outputs() -> anyhow::Result<()> {
    run_warm_regressions(&[
        (
            "ELF reproduction preserves archive bytes",
            verify_elf_reproduction,
        ),
        (
            "COFF effective reproduction output",
            verify_coff_reproduction,
        ),
    ])
}

fn reproduction_member(report: &Path, name: &str) -> anyhow::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut archive = tar::Archive::new(File::open(report)?);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.path()?.ends_with(name) {
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            return Ok(bytes);
        }
    }
    anyhow::bail!("missing reproduction member {name}");
}

fn verify_elf_reproduction(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    let compiler = which("clang")?;
    fs::write(cwd.join("unit.c"), "int f(void) { return 7; }\n")?;
    sccache_command()
        .arg(&compiler)
        .current_dir(cwd)
        .args(["-c", "-O2", "unit.c", "-o", "unit.o"])
        .assert()
        .success();
    let library = cwd.join("libunit.a");
    Command::new(which("llvm-ar")?)
        .current_dir(cwd)
        .args(["cr", "libunit.a", "unit.o"])
        .assert()
        .success();
    let original = fs::read(&library)?;
    let report = cwd.join("ambient report.tar");
    let image = cwd.join("unit.elf");
    let run = |expected: &[u8]| -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        sccache_command()
            .arg(&compiler)
            .current_dir(cwd)
            .env("LLD_REPRODUCE", "ambient report.tar")
            .args([
                "-fuse-ld=lld",
                "-nostdlib",
                "-Wl,-e,f,-u,f",
                "-o",
                "unit.elf",
                "libunit.a",
            ])
            .assert()
            .success();
        assert_eq!(reproduction_member(&report, "libunit.a")?, expected);
        let result = (fs::read(&image)?, fs::read(&report)?);
        fs::remove_file(&image)?;
        fs::remove_file(&report)?;
        Ok(result)
    };
    zero_stats();
    let first = run(&original)?;
    assert_eq!(first, run(&original)?);
    // Alter only a valid archive header timestamp. The link still
    // selects identical object bytes, but a reproducer must carry the
    // exact archive, not a normalized substitute or a prior result.
    let mut updated = original;
    assert_eq!(&updated[..8], b"!<arch>\n");
    updated[24..36].copy_from_slice(b"1234567890  ");
    fs::write(&library, &updated)?;
    let second = run(&updated)?;
    assert_eq!(first.0, second.0);
    assert_ne!(first.1, second.1);
    assert_eq!(second, run(&updated)?);
    get_stats(|info| {
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.dist_errors);
    });
    Ok(())
}

fn verify_coff_reproduction(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    let compiler = which("clang")?;
    fs::write(cwd.join("unit.c"), "int f(void) { return 7; }\n")?;
    fs::create_dir(cwd.join("reports"))?;
    sccache_command()
        .arg(&compiler)
        .current_dir(cwd)
        .args([
            "--target=x86_64-pc-windows-msvc",
            "-c",
            "-O2",
            "unit.c",
            "-o",
            "unit.obj",
        ])
        .assert()
        .success();
    let object = fs::read(cwd.join("unit.obj"))?;
    let run = |options: &[&str], name: &str| -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        let mut command = sccache_command();
        command
            .arg(&compiler)
            .current_dir(cwd)
            .env("LLD_REPRODUCE", "ambient.tar")
            .args([
                "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld",
                "-nostdlib",
                "-Wl,/entry:f,/subsystem:console,/nodefaultlib,/brepro,/lldignoreenv",
                "-o",
                "unit.exe",
                "unit.obj",
            ]);
        for option in options {
            command.args(["-Xlinker", option]);
        }
        command.assert().success();
        let image = cwd.join("unit.exe");
        let report = cwd.join(name);
        assert_eq!(reproduction_member(&report, "unit.obj")?, object);
        let result = (fs::read(&image)?, fs::read(&report)?);
        fs::remove_file(image)?;
        fs::remove_file(report)?;
        for absent in [
            "ambient.tar",
            "explicit.tar",
            "old.tar",
            "reports/repro.tar",
        ] {
            assert!(!cwd.join(absent).exists());
        }
        Ok(result)
    };
    zero_stats();
    for (options, name) in [
        (&[][..], "ambient.tar"),
        (&["/linkrepro:reports"][..], "reports/repro.tar"),
        (
            &[
                "/reproduce:old.tar",
                "/reproduce:explicit.tar",
                "/linkrepro:reports",
            ][..],
            "explicit.tar",
        ),
    ] {
        let first = run(options, name)?;
        assert_eq!(first, run(options, name)?);
    }
    get_stats(|info| {
        assert_eq!(3, info.stats.cache_misses.all());
        assert_eq!(3, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.dist_errors);
    });
    Ok(())
}

#[test]
#[serial]
fn test_system_native_split_dwarf_companions() -> anyhow::Result<()> {
    run_warm_regressions(&[(
        "relocatable split DWARF companions",
        verify_native_split_dwarf_companions,
    )])
}

fn verify_native_split_dwarf_companions(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    for name in ["gcc", "clang"] {
        let compiler = which(name)?;
        zero_stats();
        let mut artifacts = Vec::new();
        for (root, directory, absolute, refresh) in [
            ("first", "out", false, false),
            ("second", "out", false, false),
            ("second", "out", false, true),
            ("second", "other", false, false),
            ("second", "out", true, false),
        ] {
            let cwd = case.root.path().join(name).join(root);
            fs::create_dir_all(cwd.join(directory))?;
            fs::write(
                cwd.join("unit.c"),
                "#ifdef _gsplit_dwarf_path\n#error synthetic macro leaked\n#endif\nint f(int x) { return x * 7; }\n",
            )?;
            let relative = Path::new(directory).join("unit.o");
            let output = if absolute {
                cwd.join(&relative)
            } else {
                relative.clone()
            };
            let mut command = sccache_command();
            command
                .arg(&compiler)
                .current_dir(&cwd)
                .args(["-g", "-O2", "-gsplit-dwarf", "-c", "unit.c", "-o"])
                .arg(&output);
            if refresh {
                command.env("SCCACHE_RECACHE", "1");
            }
            command.assert().success();
            let object = fs::read(cwd.join(&relative))?;
            let dwo = fs::read(cwd.join(relative.with_extension("dwo")))?;
            let companion = output.with_extension("dwo");
            let companion = companion.as_os_str().as_encoded_bytes();
            assert!(
                object
                    .windows(companion.len())
                    .any(|bytes| bytes == companion)
            );
            assert_eq!(dwo.get(..4), Some(b"\x7fELF".as_slice()));
            artifacts.push((object, dwo));
        }
        assert_eq!(artifacts[0], artifacts[1]);
        assert_eq!(artifacts[0], artifacts[2]);
        assert_ne!(artifacts[0].0, artifacts[3].0);
        assert_ne!(artifacts[0].0, artifacts[4].0);
        get_stats(|info| {
            assert_eq!(1, info.stats.cache_hits.all());
            assert_eq!(4, info.stats.cache_misses.all());
        });
    }
    Ok(())
}

#[test]
#[serial]
fn test_system_native_unencodable_source_roots() -> anyhow::Result<()> {
    run_warm_regressions(&[(
        "verified source namespace for unencodable maps",
        |fixture| {
            let case = fixture.case()?;
            // Clang's C frontend and both assembly implementations need a
            // physical projection when a source prefix contains an equals sign.
            for (name, filename, contents, relative) in [
                ("clang", "unit.c", "int f(void) { return 7; }\n", false),
                (
                    "clang",
                    "relative.c",
                    "const char *name = __FILE__; const char *builtin = __builtin_FILE(); int f(void) { return 7; }\n",
                    true,
                ),
                (
                    "gcc",
                    "unit.S",
                    ".text\n.globl probe\nprobe:\n nop\n",
                    false,
                ),
                (
                    "clang",
                    "unit.S",
                    ".text\n.globl probe\nprobe:\n nop\n",
                    false,
                ),
            ] {
                verify_projected_root_reuse(case.root.path(), name, filename, contents, relative)?;
            }
            // The projected compiler emits the canonical source coordinate
            // for ordinary filename macros. Frontend-only builtins retain
            // their separate unmapped filename contract.
            verify_projection_filename_contract(
                &case.root.path().join("macro"),
                "const char *name = __FILE__;\n",
                true,
            )?;
            verify_projection_filename_contract(
                &case.root.path().join("builtin"),
                "const char *name = __builtin_FILE();\n",
                false,
            )?;
            Ok(())
        },
    )])
}

fn verify_projected_root_reuse(
    root: &Path,
    name: &str,
    filename: &str,
    contents: &str,
    relative: bool,
) -> anyhow::Result<()> {
    let compiler = which(name)?;
    zero_stats();
    let mut objects = Vec::new();
    for (index, checkout) in [
        "checkout=one",
        "checkout=two",
        "checkout=three",
        "checkout=changed",
    ]
    .iter()
    .enumerate()
    {
        let cwd = root.join(name).join(filename).join(checkout);
        fs::create_dir_all(&cwd)?;
        let source = cwd.join(filename);
        let changed = if Path::new(filename)
            .extension()
            .is_some_and(|ext| ext == "S")
        {
            ".byte 7\n"
        } else {
            "int changed(void) { return 11; }\n"
        };
        if index == 3 {
            fs::write(&source, format!("{contents}{changed}"))?;
        } else {
            fs::write(&source, contents)?;
        }
        let mut command = sccache_command();
        command
            .arg(&compiler)
            .current_dir(&cwd)
            .args(["-g", "-c"])
            .arg(if relative {
                Path::new(filename)
            } else {
                &source
            })
            .args(["-o", "unit.o"]);
        if index == 2 {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        let object = fs::read(cwd.join("unit.o"))?;
        let canonical = b"/__sccache/native/build";
        assert!(
            object
                .windows(canonical.len())
                .any(|bytes| bytes == canonical)
        );
        assert!(
            !object
                .windows(cwd.as_os_str().as_encoded_bytes().len())
                .any(|bytes| bytes == cwd.as_os_str().as_encoded_bytes())
        );
        if relative {
            assert!(object_string_data_contains(&object, filename.as_bytes())?);
        }
        objects.push(object);
        if index == 1 {
            get_stats(|info| {
                assert_eq!(1, info.stats.cache_misses.all());
                assert_eq!(1, info.stats.cache_hits.all());
            });
        }
    }
    assert_eq!(objects[0], objects[1]);
    assert_eq!(objects[0], objects[2]);
    assert_ne!(objects[0], objects[3]);
    Ok(())
}

fn verify_projection_filename_contract(
    root: &Path,
    contents: &str,
    canonical: bool,
) -> anyhow::Result<()> {
    let compiler = which("clang")?;
    zero_stats();
    let mut objects = Vec::new();
    for checkout in ["checkout=one", "checkout=two"] {
        let cwd = root.join(checkout);
        fs::create_dir_all(&cwd)?;
        let source = cwd.join("unit.c");
        fs::write(&source, contents)?;
        let compile = || {
            sccache_command()
                .arg(&compiler)
                .current_dir(&cwd)
                .args(["-g", "-c"])
                .arg(&source)
                .args(["-o", "unit.o"])
                .assert()
                .success();
        };
        compile();
        let object = fs::read(cwd.join("unit.o"))?;
        let physical = source.as_os_str().as_encoded_bytes();
        if canonical {
            assert!(object_string_data_contains(
                &object,
                b"/__sccache/native/build/unit.c",
            )?);
            assert!(!object_string_data_contains(&object, physical)?);
        } else {
            assert!(object_string_data_contains(&object, physical)?);
        }
        // Repeat the exact request with no existing output. The cache must
        // deliver the same observable filename without executing again.
        fs::remove_file(cwd.join("unit.o"))?;
        compile();
        assert_eq!(fs::read(cwd.join("unit.o"))?, object);
        objects.push(object);
    }
    if canonical {
        assert_eq!(objects[0], objects[1]);
        get_stats(|info| {
            assert_eq!(
                4,
                info.stats.cache_hits.all() + info.stats.cache_misses.all()
            );
            assert!(info.stats.cache_hits.all() >= 2);
        });
    } else {
        assert_ne!(objects[0], objects[1]);
        get_stats(|info| {
            assert_eq!(2, info.stats.cache_misses.all());
            assert_eq!(2, info.stats.cache_hits.all());
        });
    }
    Ok(())
}

// DWARF may contain the same spelling independently of a program's
// filename macro or builtin. Only inspect the actual read-only data.
fn object_string_data_contains(bytes: &[u8], expected: &[u8]) -> anyhow::Result<bool> {
    use object::{Object as _, ObjectSection as _, SectionKind};
    let file = object::File::parse(bytes)?;
    for section in file.sections() {
        if matches!(
            section.kind(),
            SectionKind::ReadOnlyData | SectionKind::ReadOnlyString
        ) && section
            .data()?
            .split(|byte| *byte == 0)
            .any(|value| value == expected)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[test]
#[serial]
fn test_system_native_absolute_dwo_relocation() -> anyhow::Result<()> {
    run_warm_regressions(&[(
        "absolute split DWARF delivery",
        verify_native_absolute_dwo_relocation,
    )])
}

fn verify_native_absolute_dwo_relocation(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    for compiler in ["gcc", "clang"] {
        let compiler = which(compiler)?;
        for version in ["-gdwarf-4", "-gdwarf-5"] {
            // Include the real unencodable source-root case from #1124.
            for compression in ["none", "zlib"] {
                let compression_option = format!("-gz={compression}");
                zero_stats();
                for (root, object_directory) in [
                    ("first", "build/objects/first"),
                    ("second", "different/deep/objects/second"),
                ] {
                    let cwd = case
                        .root
                        .path()
                        .join(compiler.file_name().unwrap())
                        .join(version)
                        .join(&compression_option)
                        .join(root);
                    fs::create_dir_all(cwd.join(object_directory))?;
                    fs::create_dir_all(cwd.join("delivery/bin"))?;
                    fs::write(
                        cwd.join("unit.c"),
                        "struct payload { int value; };\nint main(void) {\n    struct payload item = {42};\n    return item.value != 42;\n}\n",
                    )?;
                    let output = cwd.join(object_directory).join("unit.o");
                    let dwo = output.with_extension("dwo");
                    sccache_command()
                        .arg(&compiler)
                        .current_dir(&cwd)
                        .args([
                            "-g",
                            "-O0",
                            "-gsplit-dwarf",
                            version,
                            compression_option.as_str(),
                            "-c",
                            "unit.c",
                            "-o",
                        ])
                        .arg(&output)
                        .assert()
                        .success();
                    let executable = cwd.join("delivery/bin/unit");
                    Command::new(&compiler)
                        .arg(&output)
                        .arg("-o")
                        .arg(&executable)
                        .assert()
                        .success();
                    Command::new(&executable).assert().success();
                    let debug = Command::new("readelf")
                        .current_dir(case.root.path())
                        .args(["--debug-dump=info"])
                        .arg(&executable)
                        .output()?;
                    assert!(debug.status.success());
                    assert!(
                        String::from_utf8_lossy(&debug.stdout).contains(dwo.to_str().unwrap()),
                        "missing relocated companion for {compiler:?} {version} {compression} {root}: {}\n{}",
                        String::from_utf8_lossy(&debug.stdout),
                        String::from_utf8_lossy(&debug.stderr)
                    );
                    // Readelf can misdecode GCC DWARF5 split-unit indexed
                    // strings even for an unmodified compiler output. Check
                    // the actual debugger's type resolution instead.
                    let debugger = Command::new("gdb")
                        .current_dir(case.root.path())
                        .args(["-nx", "-batch"])
                        .arg(&executable)
                        .args([
                            "-ex",
                            "set disable-randomization off",
                            "-ex",
                            "start",
                            "-ex",
                            "next",
                            "-ex",
                            "ptype item",
                            "-ex",
                            "print item.value",
                        ])
                        .output()?;
                    assert!(
                        debugger.status.success()
                            && String::from_utf8_lossy(&debugger.stdout).contains("struct payload")
                            && String::from_utf8_lossy(&debugger.stdout).contains("int value;")
                            && String::from_utf8_lossy(&debugger.stdout).contains("$1 = 42"),
                        "missing split debug local variable for {compiler:?} {version} {compression} {root}: {}\n{}",
                        String::from_utf8_lossy(&debugger.stdout),
                        String::from_utf8_lossy(&debugger.stderr)
                    );
                }
                get_stats(|info| {
                    assert_eq!(1, info.stats.cache_hits.all());
                    assert_eq!(1, info.stats.cache_misses.all());
                });
            }
        }
    }
    Ok(())
}

fn verify_clang_pch_content_validation(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    let compiler = which("clang")?;
    fs::create_dir(cwd.join("system"))?;
    fs::write(
        cwd.join("pch.h"),
        "#if __INCLUDE_LEVEL__ != 0\n#error PCH root must not be re-included\n#endif\n#include <system.h>\n#include \"user.h\"\n",
    )?;
    fs::write(
        cwd.join("consumer.c"),
        "int main(void) { return system_value() + user_value(); }\n",
    )?;
    let system = cwd.join("system/system.h");
    let user = cwd.join("user.h");
    let fixed = SystemTime::UNIX_EPOCH + Duration::from_secs(12_345_678);
    let write = |path: &Path, contents: &str| write_pch_header(path, contents, fixed);
    write(
        &system,
        "static inline int system_value(void) { return 20; }\n",
    )?;
    write(&user, "static inline int user_value(void) { return 22; }\n")?;
    let produce = |refresh| -> anyhow::Result<Vec<u8>> {
        let mut command = sccache_command();
        command.arg(&compiler).current_dir(cwd).args([
            "-Werror", "-O2", "-isystem", "system", "-x", "c-header", "-c", "pch.h", "-o",
            "pch.pch",
        ]);
        if refresh {
            command.env("SCCACHE_RECACHE", "1");
        }
        command.assert().success();
        Ok(fs::read(cwd.join("pch.pch"))?)
    };
    let consumer = || {
        let mut command = sccache_command();
        command.arg(&compiler).current_dir(cwd).args([
            "-Werror",
            "-O2",
            "-isystem",
            "system",
            "-include-pch",
            "pch.pch",
            "-c",
            "consumer.c",
            "-o",
            "consumer.o",
            "-MD",
            "-MF",
            "consumer.d",
        ]);
        command
    };
    let run_consumer = |expected| -> anyhow::Result<()> {
        consumer().assert().success();
        verify_pch_consumer_output(cwd, &compiler, expected)
    };

    let first = produce(false)?;
    run_consumer(42)?;
    zero_stats();
    for path in [&system, &user] {
        File::options()
            .write(true)
            .open(path)?
            .set_times(std::fs::FileTimes::new().set_modified(fixed + Duration::from_secs(1)))?;
    }
    assert_eq!(first, produce(false)?);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.cache_misses.all());
    });
    assert_eq!(first, produce(true)?);
    run_consumer(42)?;

    // Change the serialized inline body but retain the input length and
    // mtime. The PCH is intentionally stale, including in the cache case.
    write(
        &system,
        "static inline int system_value(void) { return 21; }\n",
    )?;
    consumer()
        .assert()
        .failure()
        .stderr(predicate::str::contains("content changed"));
    assert_ne!(first, produce(false)?);
    run_consumer(43)?;

    write(&user, "static inline int user_value(void) { return 23; }\n")?;
    consumer()
        .assert()
        .failure()
        .stderr(predicate::str::contains("content changed"));
    produce(false)?;
    run_consumer(44)?;
    Ok(())
}

fn verify_pch_consumer_output(cwd: &Path, compiler: &Path, expected: i32) -> anyhow::Result<()> {
    let depfile = fs::read_to_string(cwd.join("consumer.d"))?;
    for input in ["pch.h", "system.h", "user.h", "consumer.c"] {
        assert!(
            depfile.contains(input),
            "missing PCH dependency {input}: {depfile}"
        );
    }
    Command::new(compiler)
        .current_dir(cwd)
        .args(["consumer.o", "-o", "consumer"])
        .assert()
        .success();
    Command::new(cwd.join("consumer"))
        .current_dir(cwd)
        .assert()
        .code(expected);
    Ok(())
}

fn write_pch_header(path: &Path, contents: &str, modified: SystemTime) -> anyhow::Result<()> {
    fs::write(path, contents)?;
    File::options()
        .write(true)
        .open(path)?
        .set_times(std::fs::FileTimes::new().set_modified(modified))?;
    Ok(())
}

#[test]
#[serial]
fn test_system_native_coff_read_before_write() -> anyhow::Result<()> {
    run_warm_regressions(&[("COFF archive replacement", verify_coff_read_before_write)])
}

fn verify_coff_read_before_write(fixture: &mut WarmDistFixture) -> anyhow::Result<()> {
    let case = fixture.case()?;
    let cwd = case.root.path();
    let compiler = which("clang")?;
    let ar = which("llvm-ar")?;
    for (name, source) in [
        ("caller", "extern int g(void); int f(void) { return g(); }"),
        ("first", "__declspec(dllexport) int g(void) { return 7; }"),
        ("second", "__declspec(dllexport) int g(void) { return 19; }"),
    ] {
        let input = format!("{name}.c");
        fs::write(cwd.join(&input), source)?;
        sccache_command()
            .arg(&compiler)
            .current_dir(cwd)
            .args([
                "--target=x86_64-pc-windows-msvc",
                "-O2",
                "-c",
                &input,
                "-o",
                &format!("{name}.obj"),
            ])
            .assert()
            .success();
    }
    let archive = cwd.join("in-place.lib");
    let image = cwd.join("in-place.exe");
    let initial_archive = |member: &str| -> anyhow::Result<Vec<u8>> {
        if archive.exists() {
            fs::remove_file(&archive)?;
        }
        Command::new(&ar)
            .current_dir(cwd)
            .args(["cr", "in-place.lib", member])
            .assert()
            .success();
        Ok(fs::read(&archive)?)
    };
    let run = |before: &[u8]| -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        fs::write(&archive, before)?;
        sccache_command()
            .arg(&compiler)
            .current_dir(cwd)
            .args([
                "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld",
                "-nostdlib",
                "-Wl,/entry:f,/subsystem:console,/nodefaultlib,/brepro,/implib:in-place.lib",
                "-o",
                "in-place.exe",
                "caller.obj",
                "in-place.lib",
            ])
            .assert()
            .success();
        let executable = fs::read(&image)?;
        let import = fs::read(&archive)?;
        assert_ne!(before, import);
        fs::remove_file(&image)?;
        Ok((executable, import))
    };
    let first = initial_archive("first.obj")?;
    zero_stats();
    let expected = run(&first)?;
    assert_eq!(expected, run(&first)?);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.cache_hits.all());
    });
    let second = initial_archive("second.obj")?;
    zero_stats();
    let changed = run(&second)?;
    assert_ne!(expected.0, changed.0);
    get_stats(|info| assert_eq!(1, info.stats.cache_misses.all()));

    // Independently verify the exact linker output for the new input.
    fs::write(&archive, &second)?;
    Command::new(which("lld-link")?)
        .current_dir(cwd)
        .args([
            "/entry:f",
            "/subsystem:console",
            "/nodefaultlib",
            "/brepro",
            "/implib:in-place.lib",
            "/out:in-place.exe",
            "caller.obj",
            "in-place.lib",
        ])
        .assert()
        .success();
    assert_eq!(changed, (fs::read(&image)?, fs::read(&archive)?));
    Ok(())
}
