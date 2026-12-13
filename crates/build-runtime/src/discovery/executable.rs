//! Observe files the kernel opened while installing a process image.
use anyhow::{Context, Result};
use nix::unistd::Pid;
use object::read::ReadCache;
use std::{fs, path::PathBuf};

pub(super) fn elf_interpreter(pid: Pid) -> Result<Option<PathBuf>> {
    let cache = ReadCache::new(fs::File::open(format!("/proc/{pid}/exe"))?);
    let file = object::File::parse(&cache).context("invalid installed ELF executable image")?;
    crate::executable::elf_interpreter(&file, &cache)
}
