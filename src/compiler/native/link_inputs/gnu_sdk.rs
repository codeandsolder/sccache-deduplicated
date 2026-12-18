//! Native GNU system defaults in stripped caller images without dpkg status.
//! No host mounts or compiler probes; enumerate GCC's private runtime and
//! the standard system libraries, never an entire /usr/lib tree.
use anyhow::Result;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
};

fn runtime_file(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    // GCC supplies its wrapper path to the LLVM linker even when the final
    // link contains only native objects; a missing wrapper becomes an empty
    // -plugin-opt= argument which the stock linker correctly rejects.
    if bytes.starts_with(b"ld-linux-")
        || matches!(bytes, b"collect2" | b"lto-wrapper" | b"liblto_plugin.so")
    {
        return true;
    }
    if bytes.ends_with(b".o")
        && [b"crt".as_slice(), b"Scrt", b"rcrt", b"gcrt", b"grcrt"]
            .iter()
            .any(|p| bytes.starts_with(p))
    {
        return true;
    }
    [
        b"libc".as_slice(),
        b"libc_nonshared",
        b"libm",
        b"libmvec",
        b"libpthread",
        b"libpthread_nonshared",
        b"librt",
        b"libdl",
        b"libutil",
        b"libgcc",
        b"libgcc_s",
        b"libgcc_eh",
        b"libunwind",
        b"libatomic",
        b"libstdc++",
        b"libresolv",
        b"libssp_nonshared",
    ]
    .iter()
    .any(|p| {
        bytes
            .strip_prefix(*p)
            .is_some_and(|s| s == b".a" || s == b".so" || s.starts_with(b".so."))
    })
}

pub(super) fn base_files() -> Result<Vec<PathBuf>> {
    let tuple = format!("{}-linux-gnu", std::env::consts::ARCH);
    let mut directories = ["/lib", "/lib64", "/usr/lib", "/usr/lib64"]
        .map(PathBuf::from)
        .to_vec();
    directories.extend(["/lib", "/usr/lib"].map(|p| Path::new(p).join(&tuple)));
    for root in ["/usr/lib/gcc", "/usr/libexec/gcc"] {
        let target = Path::new(root).join(&tuple);
        if target.is_dir() {
            for entry in std::fs::read_dir(target)? {
                let p = entry?.path();
                if p.is_dir() {
                    directories.push(p);
                }
            }
        }
    }
    let mut files = BTreeSet::new();
    for dir in directories {
        if !dir.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if runtime_file(&entry.file_name()) && entry.path().is_file() {
                files.insert(entry.path());
            }
        }
    }
    Ok(files.into_iter().collect())
}
