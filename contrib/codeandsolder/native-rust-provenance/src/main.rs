#![feature(rustc_private)]

extern crate rustc_driver;
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_span;

#[path = "../../../../crates/build-runtime/src/runtime_receipt/source_protocol.rs"]
mod source_protocol;

use rustc_driver::{Callbacks, Compilation};
use rustc_interface::interface::Config;
use rustc_middle::ty::TyCtxt;
use rustc_session::{EarlyDiagCtxt, output::ErrorOutputType};
use rustc_span::{
    FileName,
    source_map::{FileLoader, RealFileLoader},
};
use source_protocol::{
    ANALYSIS_COMPLETE, ANALYZED_SOURCE, CAPABILITY, COMPILATION_COMPLETE, END_SOURCE_ACCESS,
    SOURCE_PRCTL, SourceAccess,
};
use std::{
    collections::BTreeSet,
    io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, Mutex},
};

// Put the actual marker syscall in the driver executable, rather than a
// libc wrapper. The observer can bind the syscall IP to the admitted image.
#[inline(never)]
fn marker(operation: u64, path: &[u8]) {
    let _ = SourceAccess::decode(operation);
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Linux prctl with an unallocated option has no side effects.
    // The path is borrowed for the synchronous syscall only.
    unsafe {
        let result = 157_u64;
        core::arch::asm!(
            "syscall",
            inlateout("rax") result => _,
            in("rdi") u64::from(SOURCE_PRCTL),
            in("rsi") operation,
            in("rdx") path.as_ptr(),
            in("r10") path.len(),
            in("r8") 0_u64,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: same prctl contract as above.
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") 167_u64,
            inlateout("x0") u64::from(SOURCE_PRCTL) => _,
            in("x1") operation,
            in("x2") path.as_ptr(),
            in("x3") path.len(),
            in("x4") 0_u64,
            options(nostack),
        );
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("unsupported Linux source provenance ABI");
}

struct Scope;

impl Scope {
    fn enter(access: SourceAccess, path: &Path) -> Self {
        marker(access as u64, path.as_os_str().as_bytes());
        Self
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        marker(END_SOURCE_ACCESS, &[]);
    }
}

type LoadedSources = Arc<Mutex<BTreeSet<PathBuf>>>;

fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir().unwrap().join(path)
    }
}

struct ObservedLoader(LoadedSources);

impl ObservedLoader {
    fn loaded<T>(&self, path: &Path, result: io::Result<T>) -> io::Result<T> {
        if result.is_ok() {
            self.0.lock().unwrap().insert(absolute(path));
        }
        result
    }
}

impl FileLoader for ObservedLoader {
    fn file_exists(&self, path: &Path) -> bool {
        let _scope = Scope::enter(SourceAccess::Exists, path);
        RealFileLoader.file_exists(path)
    }

    fn read_file(&self, path: &Path) -> io::Result<String> {
        let _scope = Scope::enter(SourceAccess::Text, path);
        self.loaded(path, RealFileLoader.read_file(path))
    }

    fn read_binary_file(&self, path: &Path) -> io::Result<Arc<[u8]>> {
        let _scope = Scope::enter(SourceAccess::Binary, path);
        self.loaded(path, RealFileLoader.read_binary_file(path))
    }

    fn current_directory(&self) -> io::Result<PathBuf> {
        RealFileLoader.current_directory()
    }
}

#[derive(Default)]
struct ProvenanceCallbacks {
    driver: rustc_driver::TimePassesCallbacks,
    loaded: LoadedSources,
    analyzed: bool,
}

impl Callbacks for ProvenanceCallbacks {
    fn config(&mut self, config: &mut Config) {
        self.driver.config(config);
        config.file_loader = Some(Box::new(ObservedLoader(self.loaded.clone())));
    }

    fn after_analysis<'tcx>(
        &mut self,
        compiler: &rustc_interface::interface::Compiler,
        tcx: TyCtxt<'tcx>,
    ) -> Compilation {
        if !tcx.dep_graph.is_fully_enabled() || compiler.codegen_backend.name() != "llvm" {
            return Compilation::Continue;
        }
        let loaded = self.loaded.lock().unwrap();
        let mut inventory = BTreeSet::new();
        for file in tcx.sess.source_map().files().iter() {
            if file.is_imported() {
                continue;
            }
            if let FileName::Real(name) = &file.name
                && let Some(local) = name.local_path()
            {
                let path = absolute(local);
                if loaded.contains(&path) {
                    inventory.insert(path);
                }
            }
        }
        for path in inventory {
            marker(ANALYZED_SOURCE, path.as_os_str().as_bytes());
        }
        marker(ANALYSIS_COMPLETE, &[]);
        self.analyzed = true;
        Compilation::Continue
    }
}

fn main() -> ExitCode {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--sccache-source-access-version")
    {
        println!("{CAPABILITY}");
        return ExitCode::SUCCESS;
    }
    let early_dcx = EarlyDiagCtxt::new(ErrorOutputType::default());
    rustc_driver::init_rustc_env_logger(&early_dcx);
    rustc_driver::install_ice_hook(rustc_driver::DEFAULT_BUG_REPORT_URL, |_| ());
    rustc_driver::install_ctrlc_handler();
    let mut callbacks = ProvenanceCallbacks::default();
    let result = rustc_driver::catch_with_exit_code(|| {
        rustc_driver::compiler_entrypoint(
            &rustc_driver::args::raw_args(&early_dcx),
            &mut callbacks,
        );
    });
    if result == ExitCode::SUCCESS && callbacks.analyzed {
        marker(COMPILATION_COMPLETE, &[]);
    }
    result
}
