//! Pin executable selection at syscall entry, before CLOEXEC and procfs aliases
//! can change. Only the successful exec event authorizes the captured chain.

use super::{
    CallKind, Receipt, SyscallArguments, kernel_entries, openat2, path_bytes, topology_entry,
};
use crate::{
    BuildPath,
    runtime_receipt::{
        LookupKind, ObservedPath, RuntimeObservation,
        namespace::{NamespaceLookup, ResolutionPolicy, resolve_path},
        overlay::PathKind,
        validation::lookup_policy,
    },
};
use anyhow::{Context, Result, ensure};
use nix::unistd::Pid;
use rustix::fs::{Mode, OFlags, ResolveFlags, open, openat};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Seek,
    os::{
        fd::{AsFd, AsRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

type Aliases = BTreeMap<BuildPath, PathKind>;

#[derive(Clone, Copy, Default)]
pub(super) enum Operand {
    #[default]
    Ordinary,
    Empty,
    CloseOnExec,
}

impl Operand {
    pub(super) const fn is_empty(self) -> bool {
        matches!(self, Self::Empty)
    }
}

/// Empty execveat names select the descriptor itself. Represent that inode
/// through the same attempt-local magic-link evidence used by linkat.
pub(super) fn normalize_operand(
    pid: Pid,
    number: libc::c_long,
    args: &SyscallArguments,
    path: &mut Result<Option<PathBuf>>,
    kind: &mut CallKind,
) -> Result<Operand> {
    let CallKind::Lookup(LookupKind::Execute {
        flags,
        by_descriptor,
        ..
    }) = kind
    else {
        return Ok(Operand::Ordinary);
    };
    let at = number == libc::SYS_execveat;
    let Ok(name) = super::super::read_path(pid, args.address(usize::from(at))) else {
        return Ok(Operand::Ordinary);
    };
    if name.is_absolute() {
        return Ok(Operand::Ordinary);
    }
    let empty = name.as_os_str().is_empty();
    if empty && (!at || *flags & libc::AT_EMPTY_PATH as u64 == 0) {
        return Ok(Operand::Empty);
    }
    if !at {
        return Ok(Operand::Ordinary);
    }
    let fd = args.descriptor(0);
    if empty {
        *path = Ok(Some(if fd == libc::AT_FDCWD {
            PathBuf::from("/proc/thread-self/cwd")
        } else {
            PathBuf::from(format!("/proc/thread-self/fd/{fd}"))
        }));
        // NOFOLLOW constrains the selected descriptor inode, not the
        // synthetic procfs name. Preserve the actual syscall flags.
        *by_descriptor = true;
    }
    if fd == libc::AT_FDCWD {
        return Ok(Operand::Ordinary);
    }
    let info = match fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")) {
        Ok(info) => info,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Operand::Ordinary),
        Err(error) => return Err(error.into()),
    };
    let flags = info
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .context("missing executable descriptor flags")?;
    let flags = u64::from_str_radix(flags.trim(), 8)?;
    Ok(if flags & libc::O_CLOEXEC as u64 != 0 {
        Operand::CloseOnExec
    } else {
        Operand::Ordinary
    })
}

pub(super) struct Selection {
    chain: Vec<ObservedPath>,
    aliases: Aliases,
    outcome: Outcome,
}

enum Outcome {
    Missing,
    InaccessibleScript,
    Installed {
        image: File,
        interpreter: Option<ObservedPath>,
    },
}

impl Selection {
    pub(super) fn capture(
        receipt: &Receipt,
        pid: Pid,
        operand: &Path,
        kind: &LookupKind,
        aliases: &Result<Aliases>,
        operand_kind: Operand,
    ) -> Result<Self> {
        let root = open(
            format!("/proc/{pid}/root"),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let cwd = super::directory_descriptor(pid, libc::AT_FDCWD)?;
        let mut path = operand.to_owned();
        let mut chain = Vec::new();
        let mut aliases = aliases
            .as_ref()
            .map_err(|error| anyhow::anyhow!("{error:#}"))?
            .clone();
        let mut policy = lookup_policy(kind)?;
        let outcome = loop {
            let entry = path_bytes(&path)?;
            ensure!(
                !chain.contains(&entry) && chain.len() < 8,
                "invalid executable interpreter chain"
            );
            if !chain.is_empty() {
                extend_aliases(&mut aliases, receipt, pid, &path)?;
            }
            chain.push(entry);
            let Some(mut file) = open_operand(receipt, &root, &path, policy, &aliases)? else {
                break Outcome::Missing;
            };
            let (interpreter, elf) = executable_interpreter(&mut file)?;
            if elf {
                let interpreter = if let Some(interpreter) = interpreter {
                    let loader = cwd.join(interpreter);
                    extend_aliases(&mut aliases, receipt, pid, &loader)?;
                    let loader_path = path_bytes(&loader)?;
                    if open_operand(
                        receipt,
                        &root,
                        &loader,
                        ResolutionPolicy::ordinary(true),
                        &aliases,
                    )?
                    .is_none()
                    {
                        chain.push(loader_path);
                        break Outcome::Missing;
                    }
                    Some(loader_path)
                } else {
                    None
                };
                break Outcome::Installed {
                    image: file,
                    interpreter,
                };
            }
            if chain.len() == 1 && matches!(operand_kind, Operand::CloseOnExec) {
                break Outcome::InaccessibleScript;
            }
            path = cwd.join(interpreter.context("missing script interpreter")?);
            policy = ResolutionPolicy::ordinary(true);
        };
        Ok(Self {
            chain,
            aliases,
            outcome,
        })
    }

    pub(super) fn missing(self) -> Result<(Aliases, Vec<ObservedPath>, bool)> {
        let Self {
            chain,
            aliases,
            outcome,
        } = self;
        match outcome {
            Outcome::Missing => Ok((aliases, chain.into_iter().skip(1).collect(), false)),
            Outcome::InaccessibleScript => Ok((aliases, Vec::new(), true)),
            Outcome::Installed { .. } => {
                anyhow::bail!("exec ENOENT contradicts captured executable chain")
            }
        }
    }

    pub(super) fn installed(self, receipt: &Receipt, pid: Pid) -> Result<RuntimeObservation> {
        let Self {
            chain,
            aliases,
            outcome,
        } = self;
        let Outcome::Installed { image, interpreter } = outcome else {
            anyhow::bail!("successful exec contradicts captured executable chain");
        };
        let proc_image = format!("/proc/{pid}/exe");
        let actual = fs::metadata(&proc_image)?;
        let selected = image.metadata()?;
        ensure!(
            actual.dev() == selected.dev() && actual.ino() == selected.ino(),
            "installed executable differs from pinned selection"
        );
        let path = chain.first().context("missing executed operand")?.clone();
        Ok(RuntimeObservation::Executed {
            path,
            image: path_bytes(&fs::read_link(proc_image)?)?,
            chain,
            interpreter,
            opened: receipt.register_inode(&actual)?,
            kernel_entries: aliases,
        })
    }
}

fn extend_aliases(aliases: &mut Aliases, receipt: &Receipt, pid: Pid, path: &Path) -> Result<()> {
    let kind = LookupKind::Execute {
        flags: 0,
        by_descriptor: false,
        missing_interpreters: Vec::new(),
        inaccessible_script: false,
    };
    for (name, entry) in kernel_entries(receipt, pid, path, &kind)? {
        if let Some(previous) = aliases.insert(name, entry.clone()) {
            ensure!(
                previous == entry,
                "executable chain saw different kernel aliases"
            );
        }
    }
    Ok(())
}

fn open_operand(
    receipt: &Receipt,
    root: &impl AsFd,
    path: &Path,
    policy: ResolutionPolicy<'_>,
    aliases: &Aliases,
) -> Result<Option<File>> {
    // O_PATH cannot block opening a FIFO or device on a failing exec.
    let flags = OFlags::PATH
        | OFlags::CLOEXEC
        | if policy.follow_final {
            OFlags::empty()
        } else {
            OFlags::NOFOLLOW
        };
    let result = if aliases.is_empty() {
        openat2(
            root,
            path,
            flags,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
        )
    } else {
        let lookup = resolve_path(&path_bytes(path)?, policy, |logical| {
            if let Some(entry) = aliases.get(logical) {
                return Ok(Some(entry.clone()));
            }
            if let Some(entry) = crate::runtime_receipt::kernel::fixed_entry(logical) {
                return Ok(Some(entry));
            }
            topology_entry(receipt, root, logical)
        })?;
        let NamespaceLookup::Present { path, object } = lookup else {
            return Ok(None);
        };
        ensure!(
            object == PathKind::File,
            "executable operand is not a regular file"
        );
        let name = Path::new(std::ffi::OsStr::from_bytes(path.as_bytes()));
        // A direct descriptor target is represented by its canonical
        // numeric procfs name, not by the link's potentially stale text.
        if aliases
            .get(&path)
            .is_some_and(|entry| matches!(entry, PathKind::DescriptorLink { .. }))
        {
            openat(
                root,
                Path::new(std::ffi::OsStr::from_bytes(&path.as_bytes()[1..])),
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
            )
        } else {
            openat2(
                root,
                name,
                flags,
                Mode::empty(),
                ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
            )
        }
    };
    let fd = match result {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error).context("pin executable operand"),
    };
    let file = File::from(fd);
    ensure!(
        file.metadata()?.is_file(),
        "executable operand is not a regular file"
    );
    // Open the pinned inode, not its name, to read its executable format.
    Ok(Some(File::open(format!(
        "/proc/self/fd/{}",
        file.as_raw_fd()
    ))?))
}

fn executable_interpreter(file: &mut File) -> Result<(Option<PathBuf>, bool)> {
    if let Some(script) = crate::executable::script_interpreter_reader(&mut *file)? {
        return Ok((Some(script), false));
    }
    file.rewind()?;
    let cache = object::read::ReadCache::new(file);
    let image = object::File::parse(&cache).context("invalid executable ELF image")?;
    Ok((crate::executable::elf_interpreter(&image, &cache)?, true))
}
