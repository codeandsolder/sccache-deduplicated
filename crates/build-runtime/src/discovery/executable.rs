//! Observe files the kernel opened while installing a process image.
use crate::executable::script_interpreter;
use anyhow::{Context, Result, ensure};
use nix::unistd::Pid;
use object::read::ReadCache;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

pub(super) fn elf_interpreter(pid: Pid) -> Result<Option<PathBuf>> {
    let cache = ReadCache::new(fs::File::open(format!("/proc/{pid}/exe"))?);
    let file = object::File::parse(&cache).context("invalid installed ELF executable image")?;
    crate::executable::elf_interpreter(&file, &cache)
}

/// The actual image is the final interpreter, but intermediate script
/// interpreters and the invoked aliases must be preserved too.
pub(super) fn script_chain(invoked: &Path, image: &Path, cwd: &Path) -> Result<BTreeSet<PathBuf>> {
    let mut chain = BTreeSet::new();
    let mut path = invoked.to_owned();
    loop {
        ensure!(
            chain.insert(path.clone()),
            "cyclic executed interpreter chain"
        );
        if path.canonicalize()? == image {
            return Ok(chain);
        }
        let interpreter = script_interpreter(&path)?
            .context("kernel executable selection is not an ELF or shebang chain")?;
        path = cwd.join(interpreter);
    }
}
