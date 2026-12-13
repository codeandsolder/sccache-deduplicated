//! Owned FUSE service lifetime, independent of external mount references.
use std::{
    ffi::OsStr,
    io,
    path::Path,
    thread::{self, JoinHandle},
    time::Duration,
};

// fuser may spawn a mount helper during teardown. Keep that operation
// inside the same descriptor gate as mount, even on event-loop failure.
struct OwnedUnmount(fuser::SessionUnmounter);

impl Drop for OwnedUnmount {
    fn drop(&mut self) {
        if let Err(error) = crate::process_spawn::launch(|_| self.0.unmount()) {
            log::warn!("FUSE unmount failed: {error}");
        }
    }
}

pub struct FuseSession {
    shutdown: Option<io::PipeWriter>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl FuseSession {
    pub(crate) fn mount(
        filesystem: impl fuser::Filesystem + 'static,
        mountpoint: &Path,
        config: &fuser::Config,
    ) -> io::Result<Self> {
        let (reader, writer) = io::pipe()?;
        let (session, unmount) = crate::process_spawn::launch(|_| -> io::Result<_> {
            let mut session = fuser::Session::new(filesystem, mountpoint, config)?;
            let unmount = OwnedUnmount(session.take_unmounter());
            Ok((session, unmount))
        })?;
        let thread = thread::Builder::new()
            .name("sccache-fuse".into())
            .spawn(move || {
                let _unmount = unmount;
                session.run_until(reader.into())
            })?;
        Ok(Self {
            shutdown: Some(writer),
            thread: Some(thread),
        })
    }
}

impl Drop for FuseSession {
    fn drop(&mut self) {
        // A lazy unmount alone cannot terminate a FUSE connection retained
        // by another mount namespace or an open descriptor. Close the
        // shutdown pipe so every reader exits; join before releasing the
        // backing storage, leases or mountpoint directory.
        drop(self.shutdown.take());
        if let Some(thread) = self.thread.take() {
            match thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => log::warn!("FUSE service failed: {error}"),
                Err(_) => log::error!("FUSE service panicked"),
            }
        }
    }
}

// The FUSE cookie is the index of the next entry, not a byte offset. Resolve
// entries only for the requested page, without cloning names or scanning the
// skipped prefix. Both mutable snapshots and immutable manifests use this.
fn directory_page<'a>(
    offset: u64,
    len: usize,
    mut entry: impl FnMut(usize) -> Result<(fuser::INodeNo, fuser::FileType, &'a OsStr), fuser::Errno>,
    mut add: impl FnMut(fuser::INodeNo, u64, fuser::FileType, &'a OsStr) -> bool,
) -> Result<(), fuser::Errno> {
    let offset = usize::try_from(offset).map_err(|_| fuser::Errno::EOVERFLOW)?;
    for index in offset..len {
        let (ino, kind, name) = entry(index)?;
        let cookie = u64::try_from(index)
            .ok()
            .and_then(|index| index.checked_add(1))
            .ok_or(fuser::Errno::EOVERFLOW)?;
        if add(ino, cookie, kind, name) {
            break;
        }
    }
    Ok(())
}

pub(super) fn reply_directory<'a>(
    mut reply: fuser::ReplyDirectory,
    offset: u64,
    len: usize,
    entry: impl FnMut(usize) -> Result<(fuser::INodeNo, fuser::FileType, &'a OsStr), fuser::Errno>,
) {
    match directory_page(offset, len, entry, |ino, cookie, kind, name| {
        reply.add(ino, cookie, kind, name)
    }) {
        Ok(()) => reply.ok(),
        Err(error) => reply.error(error),
    }
}

pub(super) fn reply_attr(
    reply: fuser::ReplyAttr,
    ttl: Duration,
    result: Result<fuser::FileAttr, fuser::Errno>,
) {
    match result {
        Ok(attr) => reply.attr(&ttl, &attr),
        Err(error) => reply.error(error),
    }
}

pub(super) fn reply_statx(
    reply: fuser::ReplyStatx,
    ttl: Duration,
    result: Result<fuser::FileAttr, fuser::Errno>,
) {
    match result {
        Ok(attr) => reply.statx(&ttl, &attr.into()),
        Err(error) => reply.error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_cookies_resume_without_skipping_unaccepted_entries() {
        let names = [".", "..", "one", "two", "three"];
        let mut visited = Vec::new();
        let mut cursor = 0;
        let mut actual = Vec::new();
        loop {
            let previous = cursor;
            let mut accepted = 0;
            assert!(
                directory_page(
                    cursor,
                    names.len(),
                    |index| {
                        visited.push(index);
                        Ok((
                            fuser::INodeNo(1),
                            fuser::FileType::Directory,
                            OsStr::new(names[index]),
                        ))
                    },
                    |_, cookie, _, name| {
                        if accepted == 2 {
                            return true;
                        }
                        accepted += 1;
                        actual.push(name);
                        cursor = cookie;
                        false
                    }
                )
                .is_ok()
            );
            if cursor == previous {
                break;
            }
        }
        assert_eq!(actual, names.map(OsStr::new));
        assert_eq!(visited, [0, 1, 2, 2, 3, 4, 4]);
    }
}
