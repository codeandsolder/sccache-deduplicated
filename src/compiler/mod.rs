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

#[macro_use]
mod args;
mod c;
mod c_driver_environment;
mod c_reproducibility;
mod c_tokens;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod c_toolchain;
mod canonical_native;
pub mod canonical_paths;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod static_probe;
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod static_probe_artifact;
#[macro_use]
mod cicc;
mod clang;
mod clippy_policy;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod discovery;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod driver_plan;
mod driver_transcript;
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) mod inspection_facts;
/// Pinned Cargo inspection's selection hint. This is not an authority: the
/// credential-isolated executor must prove the selected mount and compiler.
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) const CARGO_INSPECTION_ROOT: &str = "SCCACHE_CARGO_INSPECTION_ROOT";

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod probe;
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod probe_memo;
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod wrapper;
#[path = "compiler.rs"]
#[macro_use]
mod core;
mod compiler_query;
mod cudafe;
mod diab;
#[cfg(target_os = "linux")]
pub mod dynamic_dependencies;
mod embedded_c;
mod gcc;
mod input_evidence;
mod msvc;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod native;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub mod preparation;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod source_preprocessing;
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use native::DriverProbe;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub use native::{NativeCompilerClient, PlannedDepInfo};
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod packaging;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub use packaging::NativePackaging;
mod native_archive;
#[cfg(all(
    test,
    feature = "dist-client",
    feature = "dist-server",
    target_os = "linux"
))]
pub use native_archive::projection_archive_fixture;
mod native_command;
pub use native_command::NativeCommand;
mod nvcc;
mod nvhpc;
mod nvidia_driver;
mod ptxas;
mod response_files;
mod rust;
mod rust_dlltool;
mod rust_key_arguments;
mod rust_key_cfg;
#[cfg(target_os = "linux")]
pub mod rust_link;
mod rust_native_library;
mod rust_response;
mod rust_target;
mod tasking_vx;

pub use crate::compiler::c::CCompilerKind;
pub use crate::compiler::core::*;

/// Only compiler information queries and explicit preprocessing may run in
/// the caller namespace. Unsupported compilation/link commands are not queries.
pub fn is_compiler_query(
    kind: &CompilerKind,
    args: &[std::ffi::OsString],
    cwd: &std::path::Path,
) -> bool {
    match kind {
        CompilerKind::Rust => rust::is_compiler_query(args, cwd),
        CompilerKind::C(kind) => c::is_driver_query(*kind, args),
    }
}

#[test]
fn unsupported_compilation_is_not_a_query() {
    use std::{ffi::OsString, path::Path};
    let cwd = Path::new("/");
    let args = |values: &[&str]| values.iter().map(OsString::from).collect::<Vec<_>>();
    assert!(is_compiler_query(
        &CompilerKind::Rust,
        &args(&["--print", "cfg"]),
        cwd
    ));
    assert!(!is_compiler_query(
        &CompilerKind::Rust,
        &args(&["--print", "native-static-libs", "main.rs"]),
        cwd
    ));
    assert!(!is_compiler_query(
        &CompilerKind::Rust,
        &args(&["--emit=asm", "main.rs"]),
        cwd
    ));
}

#[test]
fn c_driver_query_classification() {
    use std::{ffi::OsString, path::Path};
    let cwd = Path::new("/");
    let args = |values: &[&str]| values.iter().map(OsString::from).collect::<Vec<_>>();
    for kind in [CCompilerKind::Gcc, CCompilerKind::Clang] {
        let kind = CompilerKind::C(kind);
        for command in [
            &["-E", "probe.c"][..],
            &["-Wpacked", "-E", "-x", "c", "-"],
            &[
                "-Wpointer-arith",
                "-Wparentheses",
                "-Wpadded",
                "-Wpedantic",
                "-E",
                "-x",
                "c",
                "-",
            ],
            &["-Wp,-MMD,./.missing-syscalls.d", "-E", "-x", "c", "-"],
            &["-Wp,-MT,probe.o", "-Wp,-MD,probe.d", "-E", "probe.c"],
            &["-Wp,-MMD,probe.d,-MP", "-E", "probe.c"],
            &["-Wp,-MMD,-load", "-E", "-x", "c", "-"],
            &[
                "-Wp,-MMD,probe.d",
                "-Xpreprocessor",
                "-MT",
                "-Xpreprocessor",
                "probe.o",
                "-E",
                "probe.c",
            ],
            &["-I", "headers", "-E", "-x", "c++", "probe.cc"],
            &["-M", "probe.c"],
            &["-###", "probe.c", "-o", "probe"],
            &["-V"],
            &["-qversion"],
            &["-version"],
            &["-qversion", "-m32"],
            &["--target=aarch64-linux-gnu", "-version"],
            &["-target", "aarch64-linux-gnu", "-v"],
            &["-V", "-mcpu=cortex-a53"],
            &["-dumpmachine", "-m32"],
            &["-print-prog-name=ld", "-B/usr/bin/"],
            &["-print-resource-dir", "--target=aarch64-linux-gnu"],
        ] {
            assert!(is_compiler_query(&kind, &args(command), cwd), "{command:?}");
        }
        for command in [
            &["-o", "-E", "probe.c"][..],
            &["-o", "-dumpmachine", "probe.c"],
            &["-c", "--", "-print-resource-dir"],
            &["-v", "-c", "probe.c"],
            &["-qversion", "-c", "probe.c"],
            &["-target", "-version"],
            &["-v", "-x", "c", "-"],
            &["-qversion", "@opaque.rsp"],
            &["-v", "-mllvm", "arbitrary"],
            &["-version", "-c", "probe.c"],
            &["-o", "-qversion", "probe.c"],
            &["-Xclang", "-version", "probe.c"],
            &["-c", "--", "-version"],
            &["-Xclang", "-E", "probe.c"],
            &["-E", "@opaque.rsp"],
            &["-E", "-fplugin=plugin.so", "probe.c"],
            &["-Wp,-MD,side-effect.d", "-c", "probe.c"],
            &["-print-resource-dir", "-Wp,-MD,side-effect.d"],
            &["-E", "-Wp,-MD", "probe.c"],
            &["-E", "-Wp,-MMD,", "probe.c"],
            &["-E", "-Wp,-MMD,@opaque.rsp", "probe.c"],
            &[
                "-E",
                "-Wp,-MMD,probe.d",
                "-Xpreprocessor",
                "-load",
                "probe.c",
            ],
            &["-E", "-Wp,-MMD,-load,plugin.so", "probe.c"],
            &["-E", "-Wp,-MMD,probe.d,-load,plugin.so", "probe.c"],
            &["-E", "-Wp,-MMD,probe.d", "-fplugin=plugin.so", "probe.c"],
            &["-E", "-Wp", "probe.c"],
            &["-E", "-Xpreprocessor", "-load", "probe.c"],
            &["-E", "-Wp,-DTEST", "probe.c"],
            &["-c", "--", "-E"],
        ] {
            assert!(
                !is_compiler_query(&kind, &args(command), cwd),
                "{command:?}"
            );
        }
    }
}

#[test]
fn compiler_specific_dependency_forwarding_queries() {
    use std::{ffi::OsString, path::Path};
    let cwd = Path::new("/");
    let args = |values: &[&str]| values.iter().map(OsString::from).collect::<Vec<_>>();
    for command in [
        &["-Wp,-MMD", "-Wp,probe.d", "-E", "-x", "c", "-"][..],
        &[
            "-Xpreprocessor",
            "-MMD",
            "-Xpreprocessor",
            "probe.d",
            "-E",
            "probe.c",
        ],
    ] {
        assert!(
            is_compiler_query(&CompilerKind::C(CCompilerKind::Gcc), &args(command), cwd),
            "{command:?}"
        );
    }
    assert!(is_compiler_query(
        &CompilerKind::C(CCompilerKind::Clang),
        &args(&[
            "-Xpreprocessor",
            "-dependency-file",
            "-Xpreprocessor",
            "probe.d",
            "-MMD",
            "-E",
            "probe.c"
        ]),
        cwd
    ));
    assert!(!is_compiler_query(
        &CompilerKind::C(CCompilerKind::Gcc),
        &args(&["main.c", "-o", "main"]),
        cwd
    ));
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub mod artifact_relocation;

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub use artifact_relocation::gcov::CoverageDelivery;

/// Preserve a guarded compiler's process name through origin discovery.
pub fn process_command(executable: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let executable = executable.as_ref();
    let command = std::process::Command::new(executable);
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let command = {
        use std::os::unix::process::CommandExt as _;
        let mut command = command;
        if let Some(argv0) = wrapper::argv0(executable) {
            command.arg0(argv0);
        }
        command
    };
    command
}

fn invocation_argv0(executable: &std::ffi::OsStr) -> Option<std::ffi::OsString> {
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        wrapper::argv0(executable)
    }
    #[cfg(not(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = executable;
        None
    }
}
