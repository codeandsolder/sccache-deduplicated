//! Observe atomic publication on the private build mount. A pathname event
//! alone is not readiness: the inode must contain an authorized immutable
//! intermediate reference belonging to that mount's build lease.
use anyhow::{Context, Result};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fd::OwnedFd,
    fs::inotify,
    io::Errno,
};
use sccache_build::{
    BuildPath, PinnedInput,
    intermediate_fs::{intermediate_reference, intermediate_session},
    wire::Ticket,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::net::UnixStream,
    path::Path,
    thread,
};

struct Watch {
    fd: OwnedFd,
    pending: BTreeMap<BuildPath, Ticket>,
}

impl Watch {
    fn new(paths: &[BuildPath]) -> Result<Self> {
        let fd = inotify::init(inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC)?;
        let mut pending = BTreeMap::new();
        let mut parents = BTreeSet::new();
        for path in paths {
            let parent = path
                .as_path()
                .parent()
                .context("early output has no parent")?;
            let Some(session) = intermediate_session(parent)? else {
                continue;
            };
            // Only observe a fresh output in this build's private mount.
            if path.as_path().try_exists()? {
                continue;
            }
            if parents.insert(parent) {
                inotify::add_watch(
                    &fd,
                    parent,
                    inotify::WatchFlags::MOVED_TO | inotify::WatchFlags::CREATE,
                )?;
            }
            pending.insert(path.clone(), session);
        }
        Ok(Self { fd, pending })
    }

    fn wait(
        mut self,
        done: &UnixStream,
        ready: &(dyn Fn(&BuildPath) -> Result<()> + Sync),
    ) -> Result<()> {
        let mut buffer = [0_u8; 4096];
        while !self.pending.is_empty() {
            let mut fds = [
                PollFd::new(&self.fd, PollFlags::IN),
                PollFd::new(done, PollFlags::IN),
            ];
            match poll(&mut fds, None) {
                Err(Errno::INTR) => continue,
                result => {
                    result?;
                }
            }
            if !fds[1].revents().is_empty() {
                // Terminal completion releases all remaining artifact edges.
                break;
            }
            // The event payload is only a wakeup, not artifact evidence.
            // Consume one bounded kernel batch, then check the paths and
            // repoll completion. A continuously replenished queue must not
            // delay readiness or terminal completion until it becomes empty.
            match rustix::io::read(&self.fd, &mut buffer[..]) {
                Ok(_) | Err(Errno::WOULDBLOCK) => {}
                Err(Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
            // Queue overflow is harmless: recheck all requested output paths.
            let mut delivered = Vec::new();
            for (path, session) in &self.pending {
                if verified_reference(path.as_path(), *session) {
                    ready(path)?;
                    delivered.push(path.clone());
                }
            }
            for path in delivered {
                self.pending.remove(&path);
            }
        }
        Ok(())
    }
}

fn verified_reference(path: &Path, session: Ticket) -> bool {
    PinnedInput::open(path, false)
        .and_then(|input| intermediate_reference(&input))
        .is_ok_and(|reference| reference.is_some_and(|reference| reference.session == session))
}

// Compiler dispatch already has an outstanding synchronous request. The
// observer is scoped to it and wakes on publication or terminal completion;
// it never performs speculative reads of artifact bytes.
pub(super) fn with_artifact_watch<T>(
    paths: &[BuildPath],
    ready: &(dyn Fn(&BuildPath) -> Result<()> + Sync),
    compile: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if paths.is_empty() {
        return compile();
    }
    let watch = match Watch::new(paths) {
        Ok(watch) if !watch.pending.is_empty() => watch,
        Ok(_) => return compile(),
        Err(error) => {
            debug!("early artifact watch unavailable: {error:#}");
            return compile();
        }
    };
    thread::scope(|scope| {
        let (done, completion) = UnixStream::pair()?;
        let watcher =
            thread::Builder::new().spawn_scoped(scope, move || watch.wait(&done, ready))?;
        let result = compile();
        drop(completion);
        let observation = watcher
            .join()
            .map_err(|_| anyhow::anyhow!("early artifact observer panicked"))?;
        if let Err(error) = observation {
            debug!("early artifact observation unavailable: {error:#}");
        }
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sccache_build::{
        BlobRef, ContentId,
        intermediate_fs::{
            IntermediateContent, IntermediateReference, create_intermediate, mount_intermediates,
        },
    };
    use std::{
        fs,
        io::Write,
        os::unix::fs::PermissionsExt,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        time::Duration,
    };

    struct Content(IntermediateReference, AtomicUsize);

    impl IntermediateContent for Content {
        fn authorize(&self, reference: IntermediateReference) -> Result<()> {
            anyhow::ensure!(reference == self.0, "unexpected artifact reference");
            Ok(())
        }

        fn fetch(&self, reference: IntermediateReference, output: &mut dyn Write) -> Result<()> {
            self.authorize(reference)?;
            self.1.fetch_add(1, Ordering::SeqCst);
            output.write_all(b"metadata")?;
            Ok(())
        }
    }

    #[test]
    fn completion_does_not_require_a_quiescent_notification_queue() -> Result<()> {
        use std::sync::atomic::AtomicBool;
        let root = tempfile::tempdir()?;
        let path = root.path().join("not-produced");
        let fd = inotify::init(inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC)?;
        inotify::add_watch(&fd, root.path(), inotify::WatchFlags::MOVED_TO)?;
        let watch = Watch {
            fd,
            pending: BTreeMap::from([(
                BuildPath::new(path.into_os_string().into_encoded_bytes())?,
                Ticket([3; 32]),
            )]),
        };
        let (done, completion) = UnixStream::pair()?;
        let (started, churn_started) = mpsc::sync_channel(1);
        let (finished, observed) = mpsc::sync_channel(1);
        let stop = AtomicBool::new(false);
        let first = root.path().join("first");
        let second = root.path().join("second");
        fs::write(&first, [])?;
        thread::scope(|scope| -> Result<()> {
            let producer = scope.spawn(|| -> Result<()> {
                // Keep the directory active until observation completes.
                fs::rename(&first, &second)?;
                fs::rename(&second, &first)?;
                started.send(())?;
                while !stop.load(Ordering::Acquire) {
                    fs::rename(&first, &second)?;
                    fs::rename(&second, &first)?;
                }
                Ok(())
            });
            let watcher = scope.spawn(move || {
                let result = watch.wait(&done, &|_| anyhow::bail!("unexpected artifact"));
                let _ = finished.send(result);
            });
            // Ensure real kernel events exist before completing the request.
            let started = churn_started.recv_timeout(Duration::from_secs(5));
            drop(completion);
            let result = observed.recv_timeout(Duration::from_secs(5));
            stop.store(true, Ordering::Release);
            producer
                .join()
                .map_err(|_| anyhow::anyhow!("notification producer panicked"))??;
            watcher
                .join()
                .map_err(|_| anyhow::anyhow!("artifact observer panicked"))?;
            started?;
            result??;
            Ok(())
        })
    }

    #[test]
    #[ignore = "requires a real /dev/fuse mount and fusermount3"]
    fn leased_artifact_rename_releases_consumer_before_compile_returns() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mount = root.path().join("mount");
        let backing = root.path().join("backing");
        let spool = root.path().join("spool");
        for path in [&mount, &backing, &spool] {
            fs::create_dir(path)?;
        }
        let reference = IntermediateReference {
            session: Ticket([3; 32]),
            blob: BlobRef {
                id: ContentId::of(b"metadata"),
                size: 8,
            },
        };
        let content = Arc::new(Content(reference, AtomicUsize::new(0)));
        let filesystem =
            mount_intermediates(&mount, &backing, &spool, reference.session, content.clone())?;
        let destination = BuildPath::new(
            mount
                .join("lib.rmeta")
                .into_os_string()
                .into_encoded_bytes(),
        )?;
        let (send, receive) = mpsc::channel();
        with_artifact_watch(
            std::slice::from_ref(&destination),
            &|path| {
                assert!(verified_reference(path.as_path(), reference.session));
                send.send(path.clone())?;
                Ok(())
            },
            || {
                // Real installation is an atomic rename of an authorized
                // reference, not a notification that a file might exist.
                let staged = mount.join("staged");
                create_intermediate(&staged, reference)?;
                fs::rename(staged, destination.as_path())?;
                assert_eq!(receive.recv_timeout(Duration::from_secs(5))?, destination);
                Ok(())
            },
        )?;
        assert_eq!(content.1.load(Ordering::SeqCst), 0);
        fs::set_permissions(destination.as_path(), fs::Permissions::from_mode(0o751))?;
        let final_path = root.path().join("final");
        let copier = filesystem.publication_copier(&mount)?;
        super::super::publish(
            &[sccache_build::ArtifactPublication {
                source: destination.clone(),
                destination: BuildPath::new(
                    final_path.clone().into_os_string().into_encoded_bytes(),
                )?,
            }],
            Some(&copier),
        )?;
        assert_eq!(fs::read(&final_path)?, b"metadata");
        assert_eq!(
            fs::metadata(&final_path)?.permissions().mode() & 0o777,
            0o751
        );
        fs::write(&final_path, b"changed")?;
        assert_eq!(fs::read(destination.as_path())?, b"metadata");
        assert_eq!(content.1.load(Ordering::SeqCst), 1);
        Ok(())
    }
}
