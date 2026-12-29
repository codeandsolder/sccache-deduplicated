//! Source-free queries from pinned Cargo inspection. Eligibility is a scheduling
//! hint, not proof: only a credential-isolated child admits the actual rustc.
use super::{
    probe_memo::{Invocation, ProbeInput, ProbeMemo},
    rust,
};
use crate::{
    compiler::CARGO_INSPECTION_ROOT,
    protocol::{Compile, CompileFinished},
    server::shared::installations::{VerifiedRoot, compiler_descriptor},
};
use anyhow::{Context as _, Result, ensure};
use std::{ffi::OsStr, os::unix::process::ExitStatusExt as _, path::Path};

mod closure;

fn selected(request: &Compile) -> Option<&Path> {
    let mut hints = request
        .env_vars
        .iter()
        .filter(|(k, _)| k == CARGO_INSPECTION_ROOT);
    let root = Path::new(&hints.next()?.1);
    (hints.next().is_none()
        && root.is_absolute()
        && Path::new(&request.exe) == root.join("bin/rustc"))
    .then_some(root)
}

fn verbose(request: &Compile) -> bool {
    matches!(&request.args[..], [flag] if flag == "-vV")
}

fn target_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

fn ambient_override(key: &OsStr, value: &OsStr) -> bool {
    !value.is_empty()
        && (key.as_encoded_bytes().starts_with(b"LD_")
            || key.as_encoded_bytes().starts_with(b"DYLD_")
            || matches!(
                key.to_str(),
                Some("GLIBC_TUNABLES" | "RUST_TARGET_PATH" | "RUSTC_LOG" | "RUSTC_FORCE_UNSTABLE")
            ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Ordinary,
    Facts,
    CallerDependent,
    Reject,
}

/// Lexical only: the supervisor never opens caller paths or expands response
/// files. A marked request cannot feed source compilation to either lane.
pub fn route(request: &Compile) -> Route {
    if !request
        .env_vars
        .iter()
        .any(|(k, _)| k == CARGO_INSPECTION_ROOT)
    {
        return Route::Ordinary;
    }
    if request.planned.is_some() || selected(request).is_none() {
        return Route::Reject;
    }
    let closed = if verbose(request) {
        true
    } else {
        if request.args.len() > 128
            || request
                .args
                .iter()
                .any(|arg| arg.as_encoded_bytes().starts_with(b"@"))
            || !rust::closed_query(&request.args, target_name, Some(true))
        {
            return Route::Reject;
        }
        rust::closed_query(&request.args, target_name, Some(false))
            && !rust::planner_query_uses_native_cpu(&request.args)
    };
    if closed && !request.env_vars.iter().any(|(k, v)| ambient_override(k, v)) {
        Route::Facts
    } else {
        Route::CallerDependent
    }
}

pub fn eligible(request: &Compile) -> bool {
    route(request) == Route::Facts
}

/// Never assume "-" means empty input. Even a memo hit must see actual EOF on
/// the authenticated peer descriptor, before any compiler runs.
fn empty_stdin(input: &impl std::os::fd::AsFd) -> Result<()> {
    use rustix::event::{PollFd, PollFlags, poll};
    let mut fds = [PollFd::new(input, PollFlags::IN)];
    let timeout =
        rustix::time::Timespec::try_from(sccache_timing::timeouts().compiler_discovery())?;
    ensure!(
        poll(&mut fds, Some(&timeout))? != 0,
        "Cargo compiler fact stdin did not close"
    );
    let mut byte = [0_u8; 1];
    ensure!(
        rustix::io::read(input, &mut byte)? == 0,
        "Cargo compiler facts require empty stdin"
    );
    Ok(())
}

pub fn answer(request: &Compile, memo: &ProbeMemo) -> Result<CompileFinished> {
    let route = route(request);
    ensure!(
        matches!(route, Route::Facts | Route::CallerDependent),
        "not a source-free Cargo compiler fact"
    );
    let selected = selected(request).context("missing pinned Cargo compiler root")?;
    let executable = Path::new(&request.exe);
    let compiler = compiler_descriptor(executable, |fd| memo.installation(fd))?
        .context("Cargo compiler is not in an authenticated installation")?;
    ensure!(
        compiler.root == selected
            && compiler.executable == executable
            && matches!(
                compiler.driver,
                crate::build_runtime::CompilerDriver::Rust { .. }
            ),
        "Cargo compiler does not match the selected Rust release"
    );
    let file = std::fs::File::open(selected)?;
    let proof = memo
        .installation(&file)?
        .context("missing pinned Rust release")?;
    let root = VerifiedRoot::new(selected.to_owned(), file, proof)?;
    let input = if verbose(request) {
        None
    } else {
        // A built-in target need not have its std component installed for
        // rustc to answer --print. Let the authenticated rustc decide using
        // the original named target; file targets and RUST_TARGET_PATH keep
        // the ordinary route. No guessed list or target substitution.
        empty_stdin(&std::io::stdin())?;
        Some(ProbeInput::Stdin(Vec::new()))
    };
    // Capture the real status and byte streams once; the broker validates
    // observed dependencies (including the real loader) in this UID/namespace.
    // In particular, --print=sysroot is path-bearing; do not share by rustc
    // hash alone or manufacture a partial version from the release index.
    let invocation = Invocation::new(
        executable,
        Path::new(&request.cwd),
        &request.env_vars,
        request.args.clone(),
        input,
    )
    .capture_only(route == Route::CallerDependent);
    let (output, hit) = if route == Route::Facts
        && let Some(identity) = closure::Identity::select(request, &root)
    {
        memo.run_inspection(&invocation, identity.id, || identity.current())?
    } else {
        memo.run_sync_observed(&invocation)?
    };
    debug!(
        "pinned Cargo compiler fact {}: {}",
        if verbose(request) { "version" } else { "print" },
        if hit { "hit" } else { "executed" }
    );
    root.validate()?;
    Ok(CompileFinished {
        retcode: output.status.code(),
        signal: output.status.signal(),
        stdout: output.stdout,
        stderr: output.stderr,
        ..CompileFinished::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsString, io::Write as _, os::unix::net::UnixStream};

    fn request(args: &[&str]) -> Compile {
        Compile {
            client_pid: 1,
            exe: "/release/bin/rustc".into(),
            cwd: "/project".into(),
            args: args.iter().map(OsString::from).collect(),
            env_vars: vec![(CARGO_INSPECTION_ROOT.into(), "/release".into())],
            planned: None,
        }
    }

    #[test]
    fn exact_cargo_info_is_not_a_compile_or_extension_lane() {
        let facts = [
            "-",
            "--crate-name",
            "___",
            "--print=file-names",
            "-C",
            "target-cpu=x86-64-v2",
            "--crate-type",
            "bin",
            "--crate-type",
            "rlib",
            "--crate-type",
            "dylib",
            "--crate-type",
            "cdylib",
            "--crate-type",
            "staticlib",
            "--crate-type",
            "proc-macro",
            "--print=sysroot",
            "--print=split-debuginfo",
            "--print=crate-name",
            "--print=cfg",
            "-Wwarnings",
        ];
        for args in [&facts[..], &["-vV"][..]] {
            assert!(eligible(&request(args)));
        }
        let mut cross = request(&facts);
        cross.args.push("--target=thumbv7em-none-eabihf".into());
        assert!(eligible(&cross));
        for arg in [
            "--target=../caller",
            "input.rs",
            "--emit=obj",
            "@query",
            "-Ctarget-cpu=native",
            "--print=cfg=out",
            "--sysroot=/tmp/other",
            "--target=caller.json",
            "-Zcodegen-backend=other",
        ] {
            let mut query = request(&facts);
            query.args.push(arg.into());
            assert!(!eligible(&query), "{arg}");
        }
        let mut query = request(&facts);
        query.exe = "/other/bin/rustc".into();
        assert!(!eligible(&query));
        let mut query = request(&facts);
        query.env_vars.push(("LD_AUDIT".into(), "caller".into()));
        assert!(!eligible(&query));
        let mut query = request(&facts);
        query.env_vars.clear();
        assert!(!eligible(&query));
        assert!(route(&request(&["-vV", "source.rs"])) == Route::Reject);
        assert!(route(&request(&["-C", "opt-level=3", "build.rs"])) == Route::Reject);
        let mut custom = request(&facts);
        custom.args.push("--target=caller.json".into());
        assert!(route(&custom) == Route::CallerDependent);
        assert!(route(&request(&["-vV"])) == Route::Facts);
        assert!(!eligible(&request(&["--print=cfg"])));
    }

    #[test]
    fn mutable_or_mismatched_release_is_not_compiler_authority() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        std::fs::create_dir(root.join("bin"))?;
        let compiler = root.join("bin/rustc");
        std::fs::write(&compiler, b"not an executable")?;
        let mut req = request(&["-vV"]);
        req.exe = compiler.into_os_string();
        req.env_vars[0].1 = root.as_os_str().to_owned();
        assert!(eligible(&req)); // lexical scheduling is not authority
        let error = answer(&req, &ProbeMemo::default())
            .err()
            .context("unexpected non-CAS compiler fact")?;
        assert!(
            error
                .to_string()
                .contains("not in an authenticated installation")
        );
        req.env_vars
            .push((CARGO_INSPECTION_ROOT.into(), "/different".into()));
        assert!(route(&req) == Route::Reject);
        Ok(())
    }

    #[test]
    fn verifies_empty_stdin_even_for_repeated_queries() -> Result<()> {
        let (reader, writer) = UnixStream::pair()?;
        drop(writer);
        empty_stdin(&reader)?;
        let (reader, mut writer) = UnixStream::pair()?;
        writer.write_all(b"fn main() {}")?;
        drop(writer);
        assert!(empty_stdin(&reader).is_err());
        Ok(())
    }
}
