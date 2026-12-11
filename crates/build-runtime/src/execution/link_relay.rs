//! Worker-owned, live linker handoff. The compiler stays in its original
//! namespace while the executor resolves and executes its linker invocation.
//! Neither request nor response paths may escape the private control directory.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    os::fd::AsFd,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, mkfifoat, open, openat2};

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
const RESOLUTION: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

pub use crate::wire::LinkRequest;

/// Linker exit status and diagnostics, or a provisional attempt restart.
///
/// The compiler remains responsible for its final status and output
/// handling (including post-link processing). A restart cannot publish
/// the current attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkReply {
    pub status: LinkExit,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Portable linker continuation result.
pub enum LinkExit {
    Code(u8),
    Signal(u8),
    /// Runtime discovery expanded the root. Do not execute a linker in
    /// the old namespace; end the provisional compiler attempt instead.
    Restart,
}

fn fields(bytes: &[u8]) -> Result<Vec<&[u8]>> {
    ensure!(bytes.last() == Some(&0), "incomplete linker capture");
    Ok(bytes[..bytes.len() - 1].split(|byte| *byte == 0).collect())
}

fn regular_file(dir: &File, name: &str) -> Result<Option<File>> {
    let fd = match openat2(dir, name, FILE_FLAGS, Mode::empty(), RESOLUTION) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        FileType::from_raw_mode(fstat(&fd)?.st_mode) == FileType::RegularFile,
        "link capture entry is not a regular file"
    );
    Ok(Some(fd.into()))
}

fn read_optional(dir: &File, name: &str, remaining: &mut u64) -> Result<Option<Vec<u8>>> {
    let Some(file) = regular_file(dir, name)? else {
        return Ok(None);
    };
    let bytes =
        sccache_bounded_io::read_file(file, *remaining).context("read link capture metadata")?;
    let length = u64::try_from(bytes.len())?;
    *remaining -= length;
    Ok(Some(bytes))
}

fn read_required(dir: &File, name: &str, remaining: &mut u64) -> Result<Vec<u8>> {
    read_optional(dir, name, remaining)?.with_context(|| format!("missing linker capture {name}"))
}

impl LinkRequest {
    /// Read only bounded regular files beneath the pinned request directory.
    /// No path provided by the compiler is opened in the worker's host root.
    ///
    /// # Errors
    /// Malformed, incomplete, oversized, or non-regular request data.
    pub fn read(dir: &File, limit: u64) -> Result<Self> {
        let mut budget = limit;
        let remaining = &mut budget;
        ensure!(
            regular_file(dir, "duplicate")?.is_none(),
            "ambiguous linker capture"
        );
        let marker = read_required(dir, "complete", remaining)?;
        ensure!(marker.is_empty(), "invalid completion marker");
        let raw = read_required(dir, "argv", remaining)?;
        let arguments = fields(&raw)?;
        let (count, arguments) = arguments
            .split_first()
            .context("missing linker argument count")?;
        ensure!(
            std::str::from_utf8(count)?.parse::<usize>()? == arguments.len(),
            "linker argument count mismatch"
        );
        let arguments = arguments.iter().map(|arg| arg.to_vec()).collect::<Vec<_>>();
        let mut cwd = read_required(dir, "cwd", remaining)?;
        ensure!(cwd.pop() == Some(b'\n'), "incomplete linker cwd");
        let cwd = crate::BuildPath::new(cwd)?;
        let raw = read_required(dir, "environment", remaining)?;
        let mut environment = BTreeMap::new();
        if !raw.is_empty() {
            for field in fields(&raw)? {
                let split = field
                    .iter()
                    .position(|byte| *byte == b'=')
                    .context("invalid linker environment")?;
                ensure!(
                    split != 0
                        && environment
                            .insert(field[..split].to_vec(), field[split + 1..].to_vec())
                            .is_none(),
                    "duplicate or empty linker environment name"
                );
            }
        }
        let mut responses = BTreeMap::new();
        for (index, arg) in arguments.iter().enumerate() {
            if arg.starts_with(b"@")
                && let Some(bytes) = read_optional(dir, &format!("response-{index}"), remaining)?
            {
                responses.insert(index, bytes);
            }
        }
        let raw = read_required(dir, "existing-paths", remaining)?;
        let resolved = read_required(dir, "resolved-paths", remaining)?;
        let mut existing_paths = BTreeMap::new();
        if !raw.is_empty() || !resolved.is_empty() {
            let raw = fields(&raw)?;
            let resolved = fields(&resolved)?;
            ensure!(
                raw.len() == resolved.len(),
                "linker path resolution count mismatch"
            );
            for (name, target) in raw.into_iter().zip(resolved) {
                let target = crate::BuildPath::new(target.to_vec())?;
                let previous = existing_paths.insert(name.to_vec(), target.clone());
                ensure!(
                    previous.is_none_or(|previous| previous == target),
                    "linker path resolution changed during capture"
                );
            }
        }
        let request = Self {
            arguments,
            cwd,
            environment,
            responses,
            snapshots: BTreeMap::new(),
            existing_paths,
        };
        request.validate()?;
        Ok(request)
    }
}

/// A notification FIFO is opened by the executor before rustc starts.
/// Notifications are bounded decimal request indices followed by a newline.
/// Each linker process owns a distinct reply FIFO, so parallel invocations
/// cannot consume each other's status.
pub struct LinkRelay {
    directory: File,
    notifications: File,
    pending: Vec<u8>,
    seen: BTreeSet<u64>,
    limit: u64,
    max_requests: usize,
}

impl LinkRelay {
    pub(crate) fn new(directory: &Path, limit: u64, max_requests: usize) -> Result<Self> {
        ensure!(limit > 0 && max_requests > 0, "invalid linker relay budget");
        let directory = File::from(open(
            directory,
            DIRECTORY_FLAGS | OFlags::NOFOLLOW,
            Mode::empty(),
        )?);
        mkfifoat(&directory, "requests", Mode::RUSR | Mode::WUSR)?;
        let notifications = File::from(openat2(
            &directory,
            "requests",
            OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLUTION,
        )?);
        ensure!(
            FileType::from_raw_mode(fstat(&notifications)?.st_mode) == FileType::Fifo,
            "invalid linker notification channel"
        );
        Ok(Self {
            directory,
            notifications,
            pending: Vec::new(),
            seen: BTreeSet::new(),
            limit,
            max_requests,
        })
    }

    pub(crate) fn notifications(&self) -> impl AsFd + '_ {
        &self.notifications
    }

    pub(crate) fn next(&mut self) -> Result<Option<PendingLink>> {
        loop {
            if let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
                ensure!(end <= 20, "oversized linker notification");
                let line = self.pending.drain(..=end).collect::<Vec<_>>();
                let index = std::str::from_utf8(&line[..end])?.parse::<u64>()?;
                ensure!(
                    self.seen.len() < self.max_requests,
                    "linker request budget exceeded"
                );
                ensure!(self.seen.insert(index), "repeated linker notification");
                let directory = File::from(openat2(
                    &self.directory,
                    format!("invocation-{index}").as_str(),
                    DIRECTORY_FLAGS,
                    Mode::empty(),
                    RESOLUTION,
                )?);
                let request = LinkRequest::read(&directory, self.limit)?;
                return Ok(Some(PendingLink {
                    directory,
                    request,
                    index,
                    limit: self.limit,
                }));
            }
            ensure!(self.pending.len() <= 20, "oversized linker notification");
            let mut buffer = [0; 4096];
            match self.notifications.read(&mut buffer) {
                Ok(0) => return Ok(None),
                Ok(count) => self.pending.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

pub struct PendingLink {
    directory: File,
    pub(crate) request: LinkRequest,
    index: u64,
    limit: u64,
}

impl PendingLink {
    pub(crate) fn reply(
        self,
        result: &LinkReply,
        created: &mut dyn FnMut(u64, &str) -> Result<()>,
    ) -> Result<()> {
        let length = result
            .stdout
            .len()
            .checked_add(result.stderr.len())
            .context("linker diagnostic size overflow")?;
        ensure!(
            u64::try_from(length)? <= self.limit,
            "linker diagnostics exceed budget"
        );
        for (name, bytes) in [("stdout", &result.stdout), ("stderr", &result.stderr)] {
            let mut file = File::from(openat2(
                &self.directory,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
                RESOLUTION,
            )?);
            file.write_all(bytes)?;
            created(self.index, name)?;
        }
        // The relay opens its private FIFO RDWR before notifying us; this
        // open must never block if the compiler has already exited.
        let mut fifo = File::from(openat2(
            &self.directory,
            "reply",
            OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLUTION,
        )?);
        ensure!(
            FileType::from_raw_mode(fstat(&fifo)?.st_mode) == FileType::Fifo,
            "invalid linker response channel"
        );
        match result.status {
            LinkExit::Code(code) => writeln!(fifo, "exit {code}")?,
            LinkExit::Signal(signal) => writeln!(fifo, "signal {signal}")?,
            LinkExit::Restart => writeln!(fifo, "restart")?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    fn request(root: &Path) -> Result<()> {
        fs::create_dir(root)?;
        for (name, bytes) in [
            ("argv", b"2\0/tmp/generated.o\0@/tmp/args\0".as_slice()),
            ("cwd", b"/src\n"),
            ("environment", b"PATH=/bin\0"),
            ("existing-paths", b"/tmp/generated.o\0"),
            ("resolved-paths", b"/tmp/generated.o\0"),
            ("response-1", b"-o /out/program"),
            ("complete", b""),
        ] {
            fs::write(root.join(name), bytes)?;
        }
        Ok(())
    }

    #[test]
    fn live_link_request_round_trip() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut relay = LinkRelay::new(temp.path(), 4096, 2)?;
        let directory = temp.path().join("invocation-0");
        request(&directory)?;
        let dir = File::open(&directory)?;
        mkfifoat(&dir, "reply", Mode::RUSR | Mode::WUSR)?;
        let mut response = File::from(openat2(
            &dir,
            "reply",
            OFlags::RDWR | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLUTION,
        )?);
        fs::write(temp.path().join("requests"), b"0\n")?;
        let pending = relay.next()?.context("missing request")?;
        assert_eq!(
            pending.request.arguments,
            [b"/tmp/generated.o".to_vec(), b"@/tmp/args".to_vec()]
        );
        assert_eq!(pending.request.responses[&1], b"-o /out/program");
        assert_eq!(
            pending.request.existing_paths[b"/tmp/generated.o".as_slice()].as_bytes(),
            b"/tmp/generated.o"
        );
        let mut recorded = Vec::new();
        pending.reply(
            &LinkReply {
                status: LinkExit::Code(17),
                stdout: b"link output".to_vec(),
                stderr: b"link error".to_vec(),
            },
            &mut |index, name| {
                assert_eq!(index, 0);
                assert!(directory.join(name).is_file());
                recorded.push(name.to_owned());
                Ok(())
            },
        )?;
        assert_eq!(recorded, ["stdout", "stderr"]);
        let mut status = [0; 8];
        response.read_exact(&mut status)?;
        assert_eq!(&status, b"exit 17\n");
        assert_eq!(fs::read(directory.join("stdout"))?, b"link output");
        assert_eq!(fs::read(directory.join("stderr"))?, b"link error");
        assert!(relay.next()?.is_none());
        fs::write(temp.path().join("requests"), b"0\n")?;
        assert!(relay.next().is_err());
        Ok(())
    }

    #[test]
    fn live_link_request_rejects_unbounded_or_escaping_metadata() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("invocation-0");
        request(&directory)?;
        let dir = File::open(&directory)?;
        assert!(LinkRequest::read(&dir, 8).is_err());
        fs::remove_file(directory.join("argv"))?;
        symlink("/etc/passwd", directory.join("argv"))?;
        assert!(LinkRequest::read(&dir, 4096).is_err());
        Ok(())
    }
}
