//! Inspect linker operands in the original, live compiler namespace.

use std::{
    cell::OnceCell,
    fs::{self, File},
    os::unix::{ffi::OsStrExt, fs::FileExt},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{FileType, Mode, OFlags, ResolveFlags, fstat, open, openat, openat2},
    io::Errno,
};

use crate::{
    BlobRef, BuildPath, Checkpoint, ContentId, TreeEntry,
    checkpoint::CheckedReader,
    source::{descriptor_path, hash_file, open_pinned_data, unchanged},
    wire::{LinkProbe, LinkProbeKind, LinkProbeOutcome, LinkResponseSnapshot},
};

/// Only the already-admitted contents of a writable pathname can be
/// superseded by code generation. Newly created files are classified by
/// their absence from the admitted manifest at the origin.
enum Baseline {
    Untracked,
    NonRegular,
    File(BlobRef),
}

impl super::PreparedBuild {
    fn missing_link_operand(
        &self,
        path: &crate::runtime_receipt::ObservedPath,
    ) -> Result<LinkProbeOutcome> {
        use crate::runtime_receipt::namespace::{
            ManifestNamespace, ManifestObject, NamespaceLookup,
        };
        if !self.observed {
            return Ok(LinkProbeOutcome::Missing);
        }
        let root = self
            .views
            .get(&BuildPath::new(b"/".to_vec())?)
            .context("missing live namespace root")?;
        let mounts = self
            .views
            .iter()
            .filter(|(point, _)| point.as_bytes() != b"/")
            .map(|(point, view)| (point.clone(), view.manifest()))
            .collect();
        let namespace = ManifestNamespace::new(root.manifest(), mounts)?;
        let admitted = matches!(
            namespace.resolve(path, true)?,
            NamespaceLookup::Present {
                object: ManifestObject::Entry(TreeEntry::File { .. }),
                ..
            }
        );
        Ok(if admitted {
            LinkProbeOutcome::Shadowed
        } else {
            LinkProbeOutcome::Missing
        })
    }

    fn link_operand_baseline(&self, path: &BuildPath) -> Result<Baseline> {
        if !self.observed {
            return Ok(Baseline::Untracked);
        }
        let (point, view) = super::backing(&self.views, path)?;
        if !self
            .writable
            .iter()
            .any(|root| root.within(point.as_bytes()) && path.within(root.as_bytes()))
        {
            return Ok(Baseline::Untracked);
        }
        let relative = super::relative(path, point)?.as_os_str().as_bytes();
        let manifest = view.manifest();
        let mut entry = manifest.entries.get(relative);
        if let Some(TreeEntry::Hardlink(target)) = entry {
            entry = manifest.entries.get(target);
        }
        Ok(match entry {
            None => Baseline::Untracked,
            Some(TreeEntry::File { blob, .. }) => Baseline::File(*blob),
            Some(_) => Baseline::NonRegular,
        })
    }
}

impl Baseline {
    fn modified(
        self,
        pinned: &File,
        stat: &rustix::fs::Stat,
        bytes: Option<&[u8]>,
        check: &mut Checkpoint<'_>,
    ) -> Result<bool> {
        let expected = match self {
            Self::Untracked => return Ok(false),
            Self::NonRegular => return Ok(true),
            Self::File(blob) => blob,
        };
        if u64::try_from(stat.st_size)? != expected.size {
            return Ok(true);
        }
        let actual = if let Some(bytes) = bytes {
            BlobRef {
                id: ContentId::of(bytes),
                size: u64::try_from(bytes.len())?,
            }
        } else {
            // The object stays on its worker. Only hash an independently
            // selected, already-admitted mutable input, never a directory.
            hash_file(&open_pinned_data(pinned, stat)?, stat, check)?
        };
        Ok(expected != actual)
    }
}

pub(super) struct LinkNamespace<'a> {
    status: &'a File,
    root: OnceCell<File>,
}

impl<'a> LinkNamespace<'a> {
    pub(super) const fn new(status: &'a File) -> Self {
        Self {
            status,
            root: OnceCell::new(),
        }
    }

    fn root(&self) -> Result<&File> {
        if let Some(root) = self.root.get() {
            return Ok(root);
        }
        // The launcher writes this record before the compiler starts.
        // Only pin its root after the compiler has requested a link.
        let mut bytes = vec![0; 64 * 1024];
        let count = self.status.read_at(&mut bytes, 0)?;
        let started = serde_json::Deserializer::from_slice(&bytes[..count])
            .into_iter::<serde_json::Value>()
            .next()
            .context("missing live compiler start record")??;
        let pid = started["child-pid"]
            .as_u64()
            .filter(|pid| *pid != 0)
            .context("missing live compiler PID")?;
        let mount_id = started["mnt-namespace"]
            .as_u64()
            .context("missing live compiler mount namespace")?;
        let flags = OFlags::PATH | OFlags::CLOEXEC;
        let process = open(
            format!("/proc/{pid}"),
            flags | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        let namespace = openat(&process, "ns/mnt", flags, Mode::empty())?;
        ensure!(
            fstat(&namespace)?.st_ino == mount_id,
            "live compiler mount namespace changed"
        );
        let root = File::from(openat(
            &process,
            "root",
            flags | OFlags::DIRECTORY,
            Mode::empty(),
        )?);
        ensure!(
            fs::read_link(descriptor_path(&root))? == Path::new("/"),
            "live compiler root is not the sandbox root"
        );
        ensure!(
            self.root.set(root).is_ok(),
            "live compiler root already pinned"
        );
        self.root.get().context("missing pinned compiler root")
    }

    pub(super) fn snapshot(
        &self,
        probe: &LinkProbe,
        build: &super::PreparedBuild,
        limit: u64,
        check: &mut Checkpoint<'_>,
    ) -> Result<LinkProbeOutcome> {
        check()?;
        let root = self.root()?;
        let path = Path::new(std::ffi::OsStr::from_bytes(probe.path.as_bytes()));
        let Some(pinned) = pin(root, path, check)? else {
            return build.missing_link_operand(&probe.path);
        };
        let before = fstat(&pinned)?;
        if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile {
            return Ok(if build.observed {
                LinkProbeOutcome::Shadowed
            } else {
                LinkProbeOutcome::Missing
            });
        }
        let resolved = BuildPath::new(
            fs::read_link(descriptor_path(&pinned))?
                .as_os_str()
                .as_bytes()
                .to_vec(),
        )?;
        let remaining = limit
            .checked_sub(u64::try_from(resolved.as_bytes().len())?)
            .context("linker probe exceeds metadata limit")?;
        let bytes = if probe.kind == LinkProbeKind::Contents {
            let file = File::from(open(
                descriptor_path(&pinned),
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            unchanged(&before, &fstat(&file)?)?;
            let size = u64::try_from(before.st_size)?;
            ensure!(size <= remaining, "linker metadata exceeds metadata limit");
            let bytes = sccache_bounded_io::read(CheckedReader::new(&file, check), remaining)?;
            ensure!(
                u64::try_from(bytes.len())? == size,
                "linker metadata size changed"
            );
            Some(bytes)
        } else {
            None
        };
        let modified_input = build.link_operand_baseline(&resolved)?.modified(
            &pinned,
            &before,
            bytes.as_deref(),
            check,
        )?;
        let current = pin(root, path, check)?.context("linker operand disappeared")?;
        unchanged(&before, &fstat(&current)?)?;
        ensure!(
            fs::read_link(descriptor_path(&current))?
                .as_os_str()
                .as_bytes()
                == resolved.as_bytes(),
            "linker operand resolution changed"
        );
        Ok(LinkProbeOutcome::Present(LinkResponseSnapshot {
            resolved,
            modified_input,
            bytes,
        }))
    }
}

fn pin(root: &File, path: &Path, check: &mut Checkpoint<'_>) -> Result<Option<File>> {
    for _ in 0..16 {
        check()?;
        match openat2(
            root,
            path,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
        ) {
            Ok(fd) => return Ok(Some(File::from(fd))),
            Err(Errno::NOENT | Errno::NOTDIR) => return Ok(None),
            Err(Errno::AGAIN) => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("resolve linker operand {}", path.display()));
            }
        }
    }
    anyhow::bail!(
        "linker operand resolution did not stabilize: {}",
        path.display()
    )
}
