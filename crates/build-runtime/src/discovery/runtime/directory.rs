//! Canonical writable-directory enumeration. The actual open file
//! description owns the logical cursor, including across dup and fork.
use super::DirectoryFormat;
use anyhow::{Context, Result, ensure};
use nix::{
    sys::{
        ptrace,
        uio::{RemoteIoVec, process_vm_writev},
    },
    unistd::Pid,
};
use rustix::{
    fd::OwnedFd,
    fs::{FileType, OFlags, RawDir, SeekFrom, fcntl_getfl, fstat, seek},
    process::{PidfdFlags, PidfdGetfdFlags, pidfd_getfd, pidfd_open},
};
use std::{io::IoSlice, mem::MaybeUninit, sync::Arc};

struct Entry {
    name: Vec<u8>,
    kind: u8,
    ino: u64,
}

type CachedDirectory = ((u64, u64), Arc<Vec<Entry>>);

#[derive(Default)]
pub(super) struct Snapshot {
    current: Option<CachedDirectory>,
}

impl Snapshot {
    pub(super) fn invalidate(&mut self) {
        self.current = None;
    }

    fn entries(&mut self, fd: &OwnedFd, limit: u64) -> Result<Arc<Vec<Entry>>> {
        let metadata = fstat(fd)?;
        let key = (metadata.st_dev, metadata.st_ino);
        if let Some((existing, entries)) = &self.current
            && *existing == key
        {
            return Ok(Arc::clone(entries));
        }
        let start = seek(fd, SeekFrom::Current(0))?;
        seek(fd, SeekFrom::Start(0))?;
        let result = collect(fd, limit);
        seek(fd, SeekFrom::Start(start))?;
        let entries = Arc::new(result?);
        self.current = Some((key, Arc::clone(&entries)));
        Ok(entries)
    }
}

fn collect(fd: &OwnedFd, mut limit: u64) -> Result<Vec<Entry>> {
    let mut buffer = vec![MaybeUninit::uninit(); 32 * 1024];
    let mut dir = RawDir::new(fd, &mut buffer);
    let mut entries = Vec::new();
    while let Some(entry) = dir.next() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        limit = limit
            .checked_sub(u64::try_from(name.len() + size_of::<Entry>())?)
            .context("runtime directory snapshot exceeds budget")?;
        let kind = match entry.file_type() {
            FileType::Unknown => libc::DT_UNKNOWN,
            kind => u8::try_from(kind.as_raw_mode() >> 12)?,
        };
        entries.push(Entry {
            name: name.to_vec(),
            kind,
            ino: entry.ino(),
        });
    }
    entries.sort_unstable_by(|a, b| {
        let rank = |name: &[u8]| match name {
            b"." => 0,
            b".." => 1,
            _ => 2,
        };
        rank(&a.name)
            .cmp(&rank(&b.name))
            .then_with(|| a.name.cmp(&b.name))
    });
    ensure!(
        entries.windows(2).all(|pair| pair[0].name != pair[1].name),
        "duplicate directory entry"
    );
    Ok(entries)
}

fn pin_directory(pid: Pid, descriptor: i32) -> Result<Option<OwnedFd>> {
    let pidfd = pidfd_open(
        rustix::process::Pid::from_raw(pid.as_raw()).context("invalid tracee PID")?,
        PidfdFlags::from_bits_retain(libc::PIDFD_THREAD),
    )?;
    let fd = match pidfd_getfd(&pidfd, descriptor, PidfdGetfdFlags::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::BADF) => return Ok(None),
        Err(error) => return Err(error).context("pin runtime directory description"),
    };
    if FileType::from_raw_mode(fstat(&fd)?.st_mode) != FileType::Directory
        || fcntl_getfl(&fd)?.contains(OFlags::PATH)
    {
        return Ok(None);
    }
    Ok(Some(fd))
}

/// `SEEK_END` is relative to the canonical entry stream, not the host
/// filesystem's opaque directory-cookie maximum or inode size.
pub(super) struct SeekEnd {
    extent: u64,
    expected: i64,
    offset: u64,
}

impl SeekEnd {
    pub(super) fn prepare(
        pid: Pid,
        descriptor: i32,
        offset: u64,
        cache: &mut Snapshot,
        limit: u64,
    ) -> Result<Option<Self>> {
        let Some(fd) = pin_directory(pid, descriptor)? else {
            return Ok(None);
        };
        let extent = u64::try_from(cache.entries(&fd, limit)?.len())?;
        let expected = i64::try_from(extent)?
            .checked_add(offset.cast_signed())
            .filter(|position| *position >= 0)
            .unwrap_or_else(|| -i64::from(libc::EINVAL));
        // Let the real kernel update the shared open-file-description
        // position. A negative SET offset leaves it unchanged on error.
        let position = if expected < 0 { -1 } else { expected };
        let mut regs = ptrace::getregs(pid)?;
        #[cfg(target_arch = "x86_64")]
        {
            regs.rsi = position.cast_unsigned();
            regs.rdx = libc::SEEK_SET as u64;
        }
        #[cfg(target_arch = "aarch64")]
        {
            regs.regs[1] = position.cast_unsigned();
            regs.regs[2] = libc::SEEK_SET as u64;
        }
        ptrace::setregs(pid, regs)?;
        Ok(Some(Self {
            extent,
            expected,
            offset,
        }))
    }

    pub(super) fn complete(self, pid: Pid, result: i64) -> Result<u64> {
        ensure!(
            result == self.expected,
            "backing directory cannot represent canonical seek: expected {}, got {result}",
            self.expected
        );
        let mut regs = ptrace::getregs(pid)?;
        #[cfg(target_arch = "x86_64")]
        {
            regs.rsi = self.offset;
            regs.rdx = libc::SEEK_END as u64;
        }
        #[cfg(target_arch = "aarch64")]
        {
            regs.regs[1] = self.offset;
            regs.regs[2] = libc::SEEK_END as u64;
        }
        ptrace::setregs(pid, regs)?;
        Ok(self.extent)
    }
}

pub(super) struct Read {
    fd: OwnedFd,
    entries: Arc<Vec<Entry>>,
    start: u64,
    count: u64,
}

impl Read {
    pub(super) fn prepare(
        pid: Pid,
        descriptor: i32,
        count: u64,
        cache: &mut Snapshot,
        limit: u64,
    ) -> Result<Option<Self>> {
        let Some(fd) = pin_directory(pid, descriptor)? else {
            return Ok(None);
        };
        let start = seek(&fd, SeekFrom::Current(0))?;
        let entries = cache.entries(&fd, limit)?;
        // Let the original syscall run with a zero-length buffer. It
        // cannot expose physical order or write to the compiler's memory.
        let mut regs = ptrace::getregs(pid)?;
        #[cfg(target_arch = "x86_64")]
        {
            regs.rdx = 0;
        }
        #[cfg(target_arch = "aarch64")]
        {
            regs.regs[2] = 0;
        }
        ptrace::setregs(pid, regs)?;
        Ok(Some(Self {
            fd,
            entries,
            start,
            count,
        }))
    }

    pub(super) fn complete(
        self,
        pid: Pid,
        buffer: usize,
        format: DirectoryFormat,
    ) -> Result<(i64, i64, Vec<u8>)> {
        let mut bytes = Vec::new();
        let mut ends = Vec::new();
        let start = usize::try_from(self.start)?;
        let count = usize::try_from(self.count & u64::from(u32::MAX))?;
        let remaining = self.entries.get(start..).unwrap_or_default();
        for (index, entry) in remaining.iter().enumerate() {
            let length = (20 + entry.name.len()).next_multiple_of(8);
            if bytes.len() + length > count {
                break;
            }
            let at = bytes.len();
            bytes.resize(at + length, 0);
            let record = &mut bytes[at..];
            record[..8].copy_from_slice(&entry.ino.to_ne_bytes());
            record[8..16].copy_from_slice(&i64::try_from(start + index + 1)?.to_ne_bytes());
            record[16..18].copy_from_slice(&u16::try_from(length)?.to_ne_bytes());
            match format {
                DirectoryFormat::Native64 => {
                    record[18] = entry.kind;
                    record[19..19 + entry.name.len()].copy_from_slice(&entry.name);
                }
                #[cfg(target_arch = "x86_64")]
                DirectoryFormat::Legacy => {
                    record[length - 1] = entry.kind;
                    record[18..18 + entry.name.len()].copy_from_slice(&entry.name);
                }
            }
            ends.push(bytes.len());
        }
        let result = if bytes.is_empty() {
            if remaining.is_empty() {
                0
            } else {
                -i64::from(libc::EINVAL)
            }
        } else {
            // A fault after one or more complete records is a short read;
            // only those complete records advance the logical cursor.
            let written = match process_vm_writev(
                pid,
                &[IoSlice::new(&bytes)],
                &[RemoteIoVec {
                    base: buffer,
                    len: bytes.len(),
                }],
            ) {
                Ok(written) => written,
                Err(nix::errno::Errno::EFAULT) => 0,
                Err(error) => return Err(error.into()),
            };
            let complete = ends.partition_point(|end| *end <= written);
            bytes.truncate(complete.checked_sub(1).map_or(0, |index| ends[index]));
            ends.truncate(complete);
            if complete == 0 {
                -i64::from(libc::EFAULT)
            } else {
                i64::try_from(bytes.len())?
            }
        };
        seek(
            &self.fd,
            SeekFrom::Start(self.start + u64::try_from(ends.len())?),
        )?;
        let mut regs = ptrace::getregs(pid)?;
        #[cfg(target_arch = "x86_64")]
        {
            regs.rdx = self.count;
            regs.rax = result.cast_unsigned();
        }
        #[cfg(target_arch = "aarch64")]
        {
            regs.regs[2] = self.count;
            regs.regs[0] = result.cast_unsigned();
        }
        ptrace::setregs(pid, regs)?;
        Ok((i64::try_from(self.start)?, result, bytes))
    }
}
