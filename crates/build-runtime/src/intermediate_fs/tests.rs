use super::*;
use std::{
    io::{Read, Seek, Write},
    os::fd::AsRawFd,
    sync::{
        Condvar,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
};

struct Content {
    session: Ticket,
    fetches: AtomicUsize,
    unavailable: AtomicBool,
    gate: Mutex<Option<Arc<FetchGate>>>,
}

struct FetchGate {
    only: Option<BlobRef>,
    started: mpsc::Sender<()>,
    released: Mutex<bool>,
    ready: Condvar,
}

impl FetchGate {
    fn wait(&self) -> Result<()> {
        self.started.send(())?;
        let guard = lock(&self.released)?;
        drop(
            self.ready
                .wait_while(guard, |released| !*released)
                .map_err(|_| anyhow::anyhow!("fetch gate poisoned"))?,
        );
        Ok(())
    }

    fn release(&self) {
        if let Ok(mut released) = self.released.lock() {
            *released = true;
            self.ready.notify_all();
        }
    }
}
const GOOD: &[u8] = b"compiled artifact";
const OTHER: &[u8] = b"other artifact";
const BAD: &[u8] = b"unavailable artifact";
const THIRD: &[u8] = b"third artifact";
const WARM: &[u8] = b"warm artifact";
const EXECUTABLE: &[u8] = b"#!/bin/sh\nexit 37\n";
impl IntermediateContent for Content {
    fn authorize(&self, reference: IntermediateReference) -> Result<()> {
        ensure!(reference.session == self.session, "wrong test session");
        ensure!(
            [GOOD, OTHER, BAD, THIRD, EXECUTABLE, WARM]
                .iter()
                .any(|bytes| reference.blob == blob(bytes)),
            "unknown test content"
        );
        Ok(())
    }
    fn fetch(&self, reference: IntermediateReference, destination: &mut dyn Write) -> Result<()> {
        self.authorize(reference)?;
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let gate = lock(&self.gate)?.clone();
        if let Some(gate) = gate
            && gate.only.is_none_or(|blob| blob == reference.blob)
        {
            gate.wait()?;
        }
        if self.unavailable.load(Ordering::SeqCst) || reference.blob == blob(BAD) {
            destination.write_all(b"partial")?;
            anyhow::bail!("lost test lease");
        }
        let bytes = [GOOD, OTHER, THIRD, EXECUTABLE, WARM]
            .into_iter()
            .find(|bytes| reference.blob == blob(bytes))
            .context("unknown test content")?;
        destination.write_all(bytes)?;
        Ok(())
    }
}
#[test]
fn queued_remote_content_cannot_starve_local_completion() -> Result<()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(3)
        .enable_time()
        .build()?;
    runtime.block_on(async {
        let lane = ContentLane::new(2);
        let (started, waiting) = mpsc::channel();
        let gate = Arc::new(FetchGate {
            only: None,
            started,
            released: Mutex::new(false),
            ready: Condvar::new(),
        });
        let owners = (0..2)
            .map(|_| {
                let lane = lane.clone();
                let gate = Arc::clone(&gate);
                tokio::spawn(async move { lane.run(move || gate.wait()).await })
            })
            .collect::<Vec<_>>();
        let outcome = async {
            // Waiting for these two actual blocking operations to start
            // establishes full remote occupancy, not just a queued task.
            let wait = tokio::task::spawn_blocking(move || -> Result<()> {
                for _ in 0..2 {
                    waiting.recv_timeout(Duration::from_secs(5))?;
                }
                Ok(())
            });
            wait.await??;
            let mut queued = (0..8)
                .map(|_| Box::pin(lane.run(|| Ok(()))))
                .collect::<Vec<_>>();
            for request in &mut queued {
                poll_fn(|cx| {
                    Poll::Ready(match request.as_mut().poll(cx) {
                        Poll::Pending => Ok(()),
                        Poll::Ready(_) => {
                            Err(anyhow::anyhow!("remote request admitted over limit"))
                        }
                    })
                })
                .await?;
            }
            // The same blocking pool completes a verified inode operation
            // even while all remote slots are occupied and work is queued.
            let local =
                tokio::time::timeout(Duration::from_secs(5), tokio::task::spawn_blocking(|| 37))
                    .await
                    .context("queued remote work starved local completion")??;
            assert_eq!(local, 37);
            drop(queued);
            Ok::<_, anyhow::Error>(())
        }
        .await;
        gate.release();
        for owner in owners {
            owner.await??;
        }
        outcome
    })
}

#[test]
fn directory_snapshot_handle_survives_concurrent_final_forget() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let fd: File = rfs::open(temp.path(), OFlags::PATH | OFlags::DIRECTORY, Mode::empty())?.into();
    let metadata = fd.metadata()?;
    let mut namespace = Namespace {
        root_inode: 0,
        nodes: BTreeMap::new(),
        handles: BTreeMap::new(),
        next: 1,
    };
    let (ino, node) = namespace.register(fd, &metadata)?;
    namespace.forget(ino, 1);
    assert!(!namespace.nodes.contains_key(&ino));
    // The pinned snapshot descriptor still owns the inode after forget.
    let handle =
        namespace.directory_handle(ino, node, vec![(ino, FileType::Directory, ".".into())])?;
    let entry = namespace
        .nodes
        .get(&ino)
        .context("missing pinned directory")?;
    assert_eq!(entry.lookups, 0);
    assert_eq!(entry.opens, 1);
    namespace.release(handle);
    assert!(!namespace.nodes.contains_key(&ino));
    assert!(namespace.handles.is_empty());
    Ok(())
}

fn blob(bytes: &[u8]) -> BlobRef {
    BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    }
}
fn publish(path: &Path, session: Ticket, bytes: &[u8]) -> Result<()> {
    create_intermediate(
        path,
        IntermediateReference {
            session,
            blob: blob(bytes),
        },
    )
}

fn read_mapping(file: &File, len: usize) -> Result<Vec<u8>> {
    // SAFETY: the file is opened for reading, len is its verified size,
    // and the mapping is only read before being unmapped.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if address == libc::MAP_FAILED {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: mmap succeeded for this entire readable range.
    let bytes = unsafe { std::slice::from_raw_parts(address.cast::<u8>(), len) }.to_vec();
    // SAFETY: this is the exact live mapping returned above.
    if unsafe { libc::munmap(address, len) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(bytes)
}

fn verify_metadata_only_access(
    moved: &Path,
    alias: &Path,
    b: &Path,
    content: &Content,
) -> Result<(crate::PinnedInput, crate::PreparedTree)> {
    fs::set_permissions(moved, fs::Permissions::from_mode(0o640))?;
    assert_eq!(fs::metadata(alias)?.mode() & 0o777, 0o640);
    assert_eq!(fs::metadata(alias)?.ino(), fs::metadata(moved)?.ino());
    assert_eq!(fs::metadata(moved)?.nlink(), 2);
    assert_eq!(fs::metadata(b)?.len(), GOOD.len() as u64);
    let metadata = rfs::statx(
        rfs::CWD,
        alias,
        AtFlags::empty(),
        rfs::StatxFlags::BASIC_STATS,
    )?;
    assert_eq!(metadata.stx_size, GOOD.len() as u64);
    assert_eq!(metadata.stx_ino, fs::metadata(moved)?.ino());
    assert_eq!(metadata.stx_nlink, 2);
    assert_eq!(metadata.stx_mode & 0o777, 0o640);
    assert_eq!(
        intermediate_reference(&crate::PinnedInput::open(alias, false)?)?
            .context("missing reference")?
            .blob,
        blob(GOOD)
    );
    // Metadata-only access must not bypass read permissions, even when
    // the inode is already pinned and its CAS reference is known.
    let pinned = crate::PinnedInput::open(alias, false)?;
    fs::set_permissions(moved, fs::Permissions::from_mode(0o000))?;
    if rustix::process::geteuid().as_raw() != 0 {
        assert!(intermediate_reference(&pinned).is_err());
    }
    fs::set_permissions(moved, fs::Permissions::from_mode(0o640))?;
    let pinned = crate::PinnedInput::open(alias, false)?;
    assert_eq!(
        intermediate_reference(&pinned)?
            .context("missing reference after permission restoration")?
            .blob,
        blob(GOOD)
    );
    assert_eq!(content.fetches.load(Ordering::SeqCst), 0);
    let mut mapped = crate::MappedTree::new(crate::TreeMetadata {
        mode: 0o755,
        modified: crate::TreeTimestamp {
            seconds: 0,
            nanoseconds: 0,
        },
    });
    mapped.add_file(
        crate::TreePath::new(b"artifact".to_vec())?,
        moved.to_path_buf(),
        crate::MappedMetadata::Preserve,
    )?;
    let prepared = mapped.prepare_with_references(
        &|file, _| {
            let reference = intermediate_reference(file)?.context("missing mapped reference")?;
            Ok(Some((
                reference.blob,
                crate::ReferenceBlobProvider::new(|_| anyhow::bail!("unexpected content read")),
            )))
        },
        None,
    )?;
    assert_eq!(
        prepared.manifest().blobs()?.get(&blob(GOOD).id),
        Some(&blob(GOOD).size)
    );
    assert_eq!(content.fetches.load(Ordering::SeqCst), 0);
    Ok((pinned, prepared))
}

fn verify_dangling_symlink_hardlink(mount: &Path) -> Result<()> {
    let dangling = mount.join("dangling");
    let dangling_alias = mount.join("dangling-alias");
    std::os::unix::fs::symlink("absent-target", &dangling)?;
    fs::hard_link(&dangling, &dangling_alias)?;
    assert_eq!(fs::read_link(&dangling_alias)?, Path::new("absent-target"));
    assert_eq!(
        fs::symlink_metadata(&dangling)?.ino(),
        fs::symlink_metadata(&dangling_alias)?.ino()
    );
    assert_eq!(fs::symlink_metadata(&dangling_alias)?.nlink(), 2);
    Ok(())
}

fn mount_fixture(
    session: Ticket,
) -> Result<(tempfile::TempDir, PathBuf, Arc<Content>, IntermediateMount)> {
    mount_fixture_with_limits(session, None)
}

fn mount_fixture_with_limits(
    session: Ticket,
    limits: Option<spool::Limits>,
) -> Result<(tempfile::TempDir, PathBuf, Arc<Content>, IntermediateMount)> {
    let scratch = tempfile::tempdir()?;
    let mount = scratch.path().join("mount");
    let backing = scratch.path().join("backing");
    let spool = scratch.path().join("spool");
    for path in [&mount, &backing, &spool] {
        fs::create_dir(path)?;
    }
    let content = Arc::new(Content {
        session,
        fetches: AtomicUsize::new(0),
        unavailable: AtomicBool::new(false),
        gate: Mutex::default(),
    });
    let filesystem = mount_with_limits(
        &mount,
        &backing,
        &spool,
        session,
        Arc::clone(&content) as Arc<dyn IntermediateContent>,
        limits.map_or_else(|| spool::Limits::for_scratch(&spool), Ok)?,
    )?;
    Ok((scratch, mount, content, filesystem))
}

fn verify_publish_while_fetches_wait(mount: &Path, session: Ticket) -> Result<()> {
    // Publishing a new reference must not wait for blocked
    // data transfers, even though it requires authorization.
    let published = mount.join("new-retained-reference");
    publish(&published, session, WARM)?;
    let pinned = crate::PinnedInput::open(&published, false)?;
    ensure!(
        intermediate_reference(&pinned)?
            == Some(IntermediateReference {
                session,
                blob: blob(WARM)
            })
    );
    ensure!(fs::read(&published)? == WARM);
    let rejected = mount.join("foreign-reference");
    ensure!(publish(&rejected, Ticket([99; 32]), WARM).is_err());
    let pinned = crate::PinnedInput::open(&rejected, false)?;
    ensure!(intermediate_reference(&pinned)?.is_none());
    Ok(())
}

#[test]
#[ignore = "requires a real /dev/fuse mount and fusermount3"]
fn mounted_local_operations_progress_while_all_content_workers_wait() -> Result<()> {
    let session = Ticket([29; 32]);
    let (_scratch, mount, content, filesystem) = mount_fixture(session)?;
    let inputs = [GOOD, OTHER, THIRD, EXECUTABLE];
    for (index, bytes) in inputs.iter().enumerate() {
        publish(&mount.join(format!("pending-{index}")), session, bytes)?;
    }
    let metadata_path = mount.join("metadata-only");
    publish(&metadata_path, session, BAD)?;
    let warm_path = mount.join("warm");
    publish(&warm_path, session, WARM)?;
    let mut warm = File::open(&warm_path)?;
    let ordinary_path = mount.join("ordinary");
    fs::write(&ordinary_path, b"local data")?;

    let (started, waiting) = mpsc::channel();
    let gate = Arc::new(FetchGate {
        only: None,
        started,
        released: Mutex::new(false),
        ready: Condvar::new(),
    });
    *lock(&content.gate)? = Some(Arc::clone(&gate));
    std::thread::scope(|scope| -> Result<()> {
        let readers: Vec<_> = inputs
            .iter()
            .enumerate()
            .map(|(index, expected)| {
                let path = mount.join(format!("pending-{index}"));
                scope.spawn(move || -> Result<()> {
                    ensure!(fs::read(path)? == *expected, "incorrect fetched bytes");
                    Ok(())
                })
            })
            .collect();

        // Establish saturation before attempting an unrelated metadata request.
        // On the old mount this request cannot be serviced until a fetch finishes.
        let outcome = (|| -> Result<()> {
            for _ in inputs {
                waiting.recv_timeout(Duration::from_secs(10))?;
            }
            let (send, receive) = mpsc::channel();
            let mount = &mount;
            let metadata_path = &metadata_path;
            let warm_path = &warm_path;
            let ordinary_path = &ordinary_path;
            scope.spawn(move || {
                let result = (|| -> Result<()> {
                    ensure!(fs::metadata(metadata_path)?.len() == BAD.len() as u64);
                    let pinned = crate::PinnedInput::open(metadata_path, false)?;
                    ensure!(
                        intermediate_reference(&pinned)?
                            .context("missing reference")?
                            .blob
                            == blob(BAD)
                    );
                    ensure!(intermediate_session(mount)? == Some(session));
                    // Even the inode of a blocked open remains inspectable.
                    let pending = mount.join("pending-0");
                    let pinned = crate::PinnedInput::open(&pending, false)?;
                    ensure!(
                        intermediate_reference(&pinned)?
                            .context("missing pending reference")?
                            .blob
                            == blob(GOOD)
                    );
                    let mut bytes = Vec::new();
                    warm.read_to_end(&mut bytes)?;
                    ensure!(bytes == WARM);
                    ensure!(fs::read(warm_path)? == WARM);
                    verify_publish_while_fetches_wait(mount, session)?;
                    ensure!(fs::read(ordinary_path)? == b"local data");
                    fs::write(ordinary_path, b"updated local data")?;
                    let new = mount.join("new");
                    fs::write(&new, b"new data")?;
                    ensure!(fs::read(&new)? == b"new data");
                    ensure!(fs::read(ordinary_path)? == b"updated local data");
                    Ok(())
                })();
                let _ = send.send(result);
            });
            receive
                .recv_timeout(Duration::from_secs(5))
                .context("local operations starved by retained content retrieval")??;
            Ok(())
        })();
        // Always release the gate before joining, even when the regression fails.
        gate.release();
        for reader in readers {
            reader
                .join()
                .map_err(|_| anyhow::anyhow!("reader panicked"))??;
        }
        outcome
    })?;
    assert_eq!(content.fetches.load(Ordering::SeqCst), inputs.len() + 1);
    drop(filesystem);
    Ok(())
}

#[test]
#[ignore = "requires a real /dev/fuse mount and fusermount3"]
fn mounted_cold_aliases_do_not_starve_unrelated_cold_reads() -> Result<()> {
    let session = Ticket([30; 32]);
    let (_scratch, mount, content, filesystem) = mount_fixture(session)?;
    for index in 0..12 {
        publish(&mount.join(format!("alias-{index}")), session, GOOD)?;
    }
    let other = mount.join("independent");
    publish(&other, session, OTHER)?;
    let (started, waiting) = mpsc::channel();
    let gate = Arc::new(FetchGate {
        only: Some(blob(GOOD)),
        started,
        released: Mutex::new(false),
        ready: Condvar::new(),
    });
    *lock(&content.gate)? = Some(Arc::clone(&gate));
    std::thread::scope(|scope| -> Result<()> {
        let first = mount.join("alias-0");
        let mut readers = vec![scope.spawn(move || -> Result<()> {
            ensure!(fs::read(first)? == GOOD);
            Ok(())
        })];
        let outcome = (|| -> Result<()> {
            waiting.recv_timeout(Duration::from_secs(5))?;
            let (started, waiting) = mpsc::channel();
            for index in 1..12 {
                let path = mount.join(format!("alias-{index}"));
                let started = started.clone();
                readers.push(scope.spawn(move || -> Result<()> {
                    started.send(())?;
                    ensure!(fs::read(path)? == GOOD);
                    Ok(())
                }));
            }
            drop(started);
            for _ in 1..12 {
                waiting.recv_timeout(Duration::from_secs(5))?;
            }
            let (done, receive) = mpsc::channel();
            scope.spawn(move || {
                let result = fs::read(other)
                    .map_err(anyhow::Error::from)
                    .and_then(|bytes| {
                        ensure!(bytes == OTHER);
                        Ok(())
                    });
                let _ = done.send(result);
            });
            receive
                .recv_timeout(Duration::from_secs(5))
                .context("unrelated cold read starved behind aliases")??;
            Ok(())
        })();
        gate.release();
        for reader in readers {
            reader
                .join()
                .map_err(|_| anyhow::anyhow!("alias reader panicked"))??;
        }
        outcome
    })?;
    assert_eq!(content.fetches.load(Ordering::SeqCst), 2);
    drop(filesystem);
    Ok(())
}

#[test]
#[ignore = "requires a real /dev/fuse mount and fusermount3"]
fn mounted_reference_can_execute_with_publication_descriptor_still_open() -> Result<()> {
    let session = Ticket([23; 32]);
    let (_scratch, mount, content, filesystem) = mount_fixture(session)?;
    let staging = mount.join("staging");
    let destination = mount.join("executable");
    let reference = IntermediateReference {
        session,
        blob: blob(EXECUTABLE),
    };
    let mut writer = File::create_new(&staging)?;
    assert!(attach_intermediate(&writer, reference).is_err());
    writer.write_all(EXECUTABLE)?;
    writer.set_permissions(fs::Permissions::from_mode(0o700))?;
    let error = std::process::Command::new(&staging)
        .status()
        .expect_err("writable logical inode must not execute");
    assert_eq!(error.raw_os_error(), Some(libc::ETXTBSY));
    drop(writer);
    fs::remove_file(&staging)?;
    let publication = File::from(rfs::open(
        &staging,
        OFlags::RDONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    attach_intermediate(&publication, reference)?;
    publication.set_permissions(fs::Permissions::from_mode(0o700))?;
    fs::rename(&staging, &destination)?;
    for _ in 0..2 {
        assert_eq!(
            rustix::termios::tcgetattr(&publication).unwrap_err(),
            rustix::io::Errno::NOTTY
        );
    }
    assert_eq!(content.fetches.load(Ordering::SeqCst), 0);
    // Keep the publication descriptor alive across exec. A write-open
    // descriptor on the same logical inode would produce ETXTBSY.
    let status = std::process::Command::new(&destination).status()?;
    assert_eq!(status.code(), Some(37));
    assert_eq!(publication.metadata()?.len(), reference.blob.size);
    assert_eq!(content.fetches.load(Ordering::SeqCst), 1);
    drop(publication);
    drop(filesystem);
    verify_publication_copier_reuses_verified_spool_and_preserves_independent_files()?;
    verify_publication_copier_rejects_attachment_mutation_before_finishing()?;
    Ok(())
}

fn verify_retained_directory_capture(mount: &Path, content: &Content) -> Result<()> {
    let directory =
        crate::PreparedTree::capture_directory(&File::open(mount)?, &mut || Ok(()), |file, _| {
            let reference = intermediate_reference(file)?.context("missing retained reference")?;
            Ok(Some((
                reference.blob,
                crate::ReferenceBlobProvider::retained(reference.session, |_| {
                    anyhow::bail!("unexpected content read")
                }),
            )))
        })?;
    assert_eq!(directory.referenced_blobs().count(), 2);
    assert_eq!(
        directory.manifest().entries[b"dangling-alias".as_slice()],
        crate::TreeEntry::Hardlink(crate::TreePath::new(b"dangling".to_vec())?)
    );
    assert_eq!(content.fetches.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
#[ignore = "requires a real /dev/fuse mount and fusermount3"]
fn mounted_intermediates_preserve_inode_semantics_and_fetch_only_on_demand() -> Result<()> {
    let session = Ticket([7; 32]);
    let (scratch, mount, content, filesystem) = mount_fixture(session)?;
    assert_eq!(intermediate_session(&mount)?, Some(session));
    // Both ordinary and leased files on a private userspace filesystem
    // have the same credential-sensitive descriptor classification.
    let ordinary = mount.join("ordinary");
    fs::write(&ordinary, b"local data")?;
    assert!(is_fuse(&File::open(&ordinary)?)?);
    assert!(!is_fuse(&File::open(
        scratch.path().join("backing/ordinary")
    )?)?);
    fs::remove_file(ordinary)?;
    let a = mount.join("a");
    let b = mount.join("b");
    let c = mount.join("c");
    publish(&a, session, GOOD)?;
    publish(&b, session, GOOD)?;
    publish(&c, session, OTHER)?;
    let alias = mount.join("alias");
    fs::hard_link(&a, &alias)?;
    let subdir = mount.join("subdir");
    fs::create_dir(&subdir)?;
    let moved = subdir.join("moved");
    fs::rename(&a, &moved)?;
    let symlink = mount.join("symlink");
    std::os::unix::fs::symlink("subdir/moved", &symlink)?;
    verify_dangling_symlink_hardlink(&mount)?;

    let _metadata_guards = verify_metadata_only_access(&moved, &alias, &b, &content)?;
    verify_retained_directory_capture(&mount, &content)?;
    let stamp = SystemTime::UNIX_EPOCH + Duration::from_secs(1_234_567);
    let data = File::open(&moved)?;
    assert_eq!(content.fetches.load(Ordering::SeqCst), 1);
    data.set_times(fs::FileTimes::new().set_modified(stamp))?;
    assert_eq!(fs::metadata(&alias)?.modified()?, stamp);
    // Loss of the remote lease after open must not turn a later page fault
    // into SIGBUS. Other aliases of the same content share the local spool.
    content.unavailable.store(true, Ordering::SeqCst);
    assert_eq!(read_mapping(&data, GOOD.len())?, GOOD);
    drop(data);
    assert!(File::open(&c).is_err());
    assert_eq!(content.fetches.load(Ordering::SeqCst), 2);
    assert!(intermediate_reference(&crate::PinnedInput::open(&c, false)?)?.is_some());
    std::thread::scope(|scope| -> Result<()> {
        let left = scope.spawn(|| fs::read(&symlink));
        let right = scope.spawn(|| fs::read(&b));
        assert_eq!(
            left.join()
                .map_err(|_| anyhow::anyhow!("reader panicked"))??,
            GOOD
        );
        assert_eq!(
            right
                .join()
                .map_err(|_| anyhow::anyhow!("reader panicked"))??,
            GOOD
        );
        Ok(())
    })?;
    assert_eq!(content.fetches.load(Ordering::SeqCst), 2);
    content.unavailable.store(false, Ordering::SeqCst);
    // A partial failed fetch is not reusable. A later successful open
    // verifies and supplies the entire artifact.
    assert_eq!(fs::read(&c)?, OTHER);
    assert_eq!(content.fetches.load(Ordering::SeqCst), 3);
    let mut writable = fs::OpenOptions::new().append(true).open(&alias)?;
    writable.write_all(b"!")?;
    drop(writable);
    assert_eq!(
        intermediate_reference(&crate::PinnedInput::open(&moved, false)?)?,
        None
    );
    assert_eq!(fs::read(&moved)?, [GOOD, b"!"].concat());
    assert_eq!(fs::read(&b)?, GOOD);
    File::create(&c)?.write_all(b"replacement")?;
    assert_eq!(fs::read(&c)?, b"replacement");
    assert_eq!(content.fetches.load(Ordering::SeqCst), 3);
    let bad = mount.join("bad");
    publish(&bad, session, BAD)?;
    assert!(File::open(&bad).is_err());
    assert!(intermediate_reference(&crate::PinnedInput::open(&bad, false)?)?.is_some());
    // Truncating a leased artifact does not read unavailable old content.
    File::create(&bad)?.write_all(b"replacement")?;
    assert_eq!(fs::read(&bad)?, b"replacement");
    assert_eq!(content.fetches.load(Ordering::SeqCst), 4);
    // Metadata is observed afresh, including across inode aliases; only
    // immutable descriptor properties are reused.
    let mutable = mount.join("mutable");
    let mutable_alias = mount.join("mutable-alias");
    fs::write(&mutable, b"old")?;
    fs::hard_link(&mutable, &mutable_alias)?;
    let old_inode = fs::metadata(&mutable)?.ino();
    fs::write(&mutable_alias, b"longer contents")?;
    assert_eq!(fs::metadata(&mutable)?.len(), 15);
    fs::remove_file(&mutable)?;
    fs::create_dir(&mutable)?;
    assert!(fs::metadata(&mutable)?.is_dir());
    assert_eq!(fs::metadata(&mutable_alias)?.ino(), old_inode);
    assert!(fs::metadata(&mutable_alias)?.is_file());
    assert_eq!(fs::read(&mutable_alias)?, b"longer contents");

    let open = File::open(&b)?;
    fs::remove_file(&b)?;
    let mut contents = Vec::new();
    (&open).read_to_end(&mut contents)?;
    assert_eq!(contents, GOOD);
    drop(open);
    drop(filesystem);
    assert_eq!(fs::read_dir(&mount)?.count(), 0);
    Ok(())
}

fn verify_publication_copier_reuses_verified_spool_and_preserves_independent_files() -> Result<()> {
    let session = Ticket([33; 32]);
    let (scratch, mount, content, filesystem) = mount_fixture(session)?;
    let copier = filesystem.publication_copier(&mount)?;
    let source = mount.join("result");
    let alias = mount.join("result-alias");
    publish(&source, session, GOOD)?;
    fs::hard_link(&source, &alias)?;
    assert_eq!(fs::read(&source)?, GOOD);
    let pinned = crate::PinnedInput::open(&alias, false)?;
    let mut output = tempfile::tempfile_in(scratch.path())?;
    assert!(copier.copy_retained(&pinned, &output)?.is_some());
    let mut bytes = vec![0; GOOD.len()];
    output.read_exact_at(&mut bytes, 0)?;
    assert_eq!(bytes, GOOD);
    assert_eq!(content.fetches.load(Ordering::SeqCst), 1);
    // The final destination must be independent even after a successful clone.
    output.write_all(b"changed")?;
    assert_eq!(fs::read(&source)?, GOOD);

    // A cold direct copy populates the very same spool a subsequent FUSE
    // consumer reads. It neither needs a second fetch nor a private FUSE copy.
    let cold = mount.join("cold");
    publish(&cold, session, OTHER)?;
    let pinned = crate::PinnedInput::open(&cold, false)?;
    assert!(copier.copy_retained(&pinned, &output)?.is_some());
    assert_eq!(fs::read(&cold)?, OTHER);
    assert_eq!(content.fetches.load(Ordering::SeqCst), 2);

    let ordinary = mount.join("ordinary");
    fs::write(&ordinary, OTHER)?;
    let pinned = crate::PinnedInput::open(&ordinary, false)?;
    assert!(copier.copy_retained(&pinned, &output)?.is_none());
    let foreign = scratch.path().join("foreign");
    fs::write(&foreign, OTHER)?;
    let pinned = crate::PinnedInput::open(&foreign, false)?;
    assert!(copier.copy_retained(&pinned, &output)?.is_none());
    assert_eq!(content.fetches.load(Ordering::SeqCst), 2);
    Ok(())
}

fn verify_publication_copier_rejects_attachment_mutation_before_finishing() -> Result<()> {
    let session = Ticket([34; 32]);
    let (scratch, mount, content, filesystem) = mount_fixture(session)?;
    let copier = filesystem.publication_copier(&mount)?;
    let source = mount.join("result");
    publish(&source, session, GOOD)?;
    let pinned = crate::PinnedInput::open(&source, false)?;
    let before = intermediate_observation(&pinned)?.context("missing initial attachment")?;
    let stage = tempfile::tempfile_in(scratch.path())?;
    let (started, waiting) = mpsc::channel();
    let gate = Arc::new(FetchGate {
        only: Some(blob(GOOD)),
        started,
        released: Mutex::new(false),
        ready: Condvar::new(),
    });
    *lock(&content.gate)? = Some(Arc::clone(&gate));
    std::thread::scope(|scope| -> Result<()> {
        let copy = scope.spawn(|| copier.copy_retained(&pinned, &stage));
        let changed = (|| -> Result<()> {
            waiting.recv_timeout(Duration::from_secs(5))?;
            // A truncating writer detaches the actual shared inode without
            // fetching the old content and invalidates the attachment.
            drop(fs::File::create(&source)?);
            let publication = fs::File::open(&source)?;
            attach_intermediate(&publication, before.reference)?;
            let fresh = crate::PinnedInput::open(&source, false)?;
            assert_ne!(intermediate_observation(&fresh)?, Some(before));
            Ok(())
        })();
        gate.release();
        changed?;
        let result = copy
            .join()
            .map_err(|_| anyhow::anyhow!("publication copier panicked"))?;
        assert!(result.is_err());
        assert_eq!(fs::read(&source)?, GOOD);
        Ok(())
    })
}

struct DescriptorContent {
    reference: IntermediateReference,
    physical: PathBuf,
    opens: AtomicUsize,
}

impl IntermediateContent for DescriptorContent {
    fn authorize(&self, reference: IntermediateReference) -> Result<()> {
        ensure!(
            reference == self.reference,
            "unexpected benchmark attachment"
        );
        Ok(())
    }

    fn open_verified(&self, reference: IntermediateReference) -> Result<Option<File>> {
        self.authorize(reference)?;
        self.opens.fetch_add(1, Ordering::SeqCst);
        Ok(Some(File::open(&self.physical)?))
    }

    fn fetch(&self, _: IntermediateReference, _: &mut dyn Write) -> Result<()> {
        anyhow::bail!("descriptor fixture should not fall back to another fetch")
    }
}

fn benchmark_destination(root: &Path, cross_device: bool) -> Result<File> {
    if cross_device {
        Ok(File::from(rfs::memfd_create(
            "publication-copy",
            rfs::MemfdFlags::CLOEXEC,
        )?))
    } else {
        Ok(tempfile::tempfile_in(root)?)
    }
}

fn benchmark_bytes(file: &mut File, expected: &[u8]) -> Result<u64> {
    file.rewind()?;
    let mut actual = Vec::new();
    file.read_to_end(&mut actual)?;
    assert_eq!(actual, expected);
    Ok(file.metadata()?.blocks() * 512)
}

fn publication_copy_trial(
    copier: &PublicationCopier,
    leased: &Path,
    root: &Path,
    expected: &[u8],
    cross_device: bool,
    direct: bool,
) -> Result<()> {
    let mut output = benchmark_destination(root, cross_device)?;
    let start = Instant::now();
    let pinned = crate::PinnedInput::open(leased, false)?;
    let cloned = if direct {
        copier
            .copy_retained(&pinned, &output)?
            .context("missing retained copy")?
            .cloned
    } else {
        let mut reader = pinned.open_data()?;
        ensure!(io::copy(&mut (&mut reader).take(pinned.size()?), &mut output)? == pinned.size()?);
        pinned.verify()?;
        false
    };
    let elapsed = start.elapsed();
    let allocated = benchmark_bytes(&mut output, expected)?;
    eprintln!(
        "publication_copy cross_device={cross_device} direct={direct} cloned={cloned} logical={} allocated={allocated} elapsed={elapsed:?}",
        expected.len()
    );
    Ok(())
}

#[test]
#[ignore = "controlled warm FUSE publication microbenchmark; requires /dev/fuse"]
fn publication_copy_benchmark() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mount = root.path().join("mount");
    let backing = root.path().join("backing");
    let spool = root.path().join("spool");
    for path in [&mount, &backing, &spool] {
        fs::create_dir(path)?;
    }
    let mut expected = vec![0; 32 * 1024 * 1024];
    blake3::Hasher::new()
        .update(b"publication fixture")
        .finalize_xof()
        .fill(&mut expected[..8 * 1024 * 1024]);
    let tail = expected.len() - 7;
    expected[tail..].copy_from_slice(b"fixture");
    let physical = root.path().join("verified");
    let file = File::create_new(&physical)?;
    file.set_len(expected.len() as u64)?;
    file.write_all_at(&expected[..8 * 1024 * 1024], 0)?;
    file.write_all_at(&expected[tail..], tail as u64)?;
    drop(file);
    let reference = IntermediateReference {
        session: Ticket([35; 32]),
        blob: blob(&expected),
    };
    let content = Arc::new(DescriptorContent {
        reference,
        physical,
        opens: AtomicUsize::new(0),
    });
    let filesystem =
        mount_intermediates(&mount, &backing, &spool, reference.session, content.clone())?;
    let leased = mount.join("artifact");
    create_intermediate(&leased, reference)?;
    let copier = filesystem.publication_copier(&mount)?;
    // Establish a warm verified spool before comparing identical copies.
    let mut warm = File::open(&leased)?;
    let mut first = [0; 1];
    warm.read_exact(&mut first)?;
    drop(warm);
    let pinned = crate::PinnedInput::open(&leased, false)?;
    let mut alias = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&content.physical)?;
    let error = copier
        .copy_retained(&pinned, &alias)
        .expect_err("cannot overwrite the verified spool");
    assert!(error.to_string().contains("independent regular inode"));
    benchmark_bytes(&mut alias, &expected)?;
    drop(alias);
    for trial in 0..3 {
        for cross_device in [false, true] {
            for direct in [trial % 2 == 0, trial % 2 != 0] {
                publication_copy_trial(
                    &copier,
                    &leased,
                    root.path(),
                    &expected,
                    cross_device,
                    direct,
                )?;
            }
        }
    }
    assert_eq!(content.opens.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
#[ignore = "requires a real /dev/fuse mount and fusermount3"]
fn mounted_spool_eviction_preserves_live_mmap_after_file_close() -> Result<()> {
    struct Mapping {
        address: *mut libc::c_void,
        len: usize,
    }
    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: this mapping owns the exact range returned by mmap.
            unsafe { libc::munmap(self.address, self.len) };
        }
    }

    let session = Ticket([19; 32]);
    let (_scratch, mount, content, _filesystem) =
        mount_fixture_with_limits(session, Some(spool::Limits::testing(1 << 24, 2)))?;
    let a = mount.join("a");
    let b = mount.join("b");
    let c = mount.join("c");
    publish(&a, session, GOOD)?;
    publish(&b, session, OTHER)?;
    publish(&c, session, THIRD)?;
    assert_eq!(content.fetches.load(Ordering::SeqCst), 0);
    let file = File::open(&a)?;
    // SAFETY: the verified read-only backing file remains immutable throughout
    // this test. The successful mmap owns a readable range until munmap.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            GOOD.len(),
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if address == libc::MAP_FAILED {
        return Err(io::Error::last_os_error().into());
    }
    let mapping = Mapping {
        address,
        len: GOOD.len(),
    };
    drop(file);
    // FUSE RELEASE can occur asynchronously. Keep the second file open
    // through the admission check so the descriptor bound is deterministic.
    let second = File::open(&b)?;
    let error = File::open(&c).expect_err("both spools pinned");
    assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
    drop(second);
    // Closing a file lets the kernel issue RELEASE, which may run after
    // close returns. Retry only the explicit pinned-capacity refusal.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        match fs::read(&c) {
            Ok(bytes) => {
                assert_eq!(bytes, THIRD);
                break;
            }
            Err(error)
                if error.raw_os_error() == Some(libc::EMFILE)
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::yield_now();
            }
            Err(error) => return Err(error.into()),
        }
    }
    assert_eq!(content.fetches.load(Ordering::SeqCst), 3);
    content.unavailable.store(true, Ordering::SeqCst);
    // The first page fault takes place after eviction and remote failure.
    // SAFETY: mapping is still live and immutable, with the verified length.
    let bytes = unsafe { std::slice::from_raw_parts(mapping.address.cast::<u8>(), mapping.len) };
    assert_eq!(bytes, GOOD);
    drop(mapping);
    Ok(())
}

#[test]
#[ignore = "requires a real /dev/fuse mount and fusermount3"]
fn leased_registry_projection_is_atomic_lazy_and_private() -> Result<()> {
    use crate::{
        PackageCompression, PackageIdentity, PackageReceipt, PackageSource, RetainedPackage,
        TreeEntry, TreeManifest, TreeMetadata, TreePath,
    };
    let session = Ticket([42; 32]);
    let (scratch, mount, content, filesystem) = mount_fixture(session)?;
    let root = scratch.path().join("registry");
    fs::create_dir(&root)?;
    let registry = filesystem.mount_registry(&root)?;
    let publisher = registry.publisher();
    let manifest = TreeManifest {
        root: TreeMetadata::COMPILER_DIRECTORY,
        entries: BTreeMap::from([
            (
                TreePath::new(b"crate-1.0.0".to_vec())?,
                TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
            ),
            (
                TreePath::new(b"crate-1.0.0/Cargo.toml".to_vec())?,
                TreeEntry::File {
                    blob: blob(GOOD),
                    metadata: TreeMetadata::compiler_file(0o644),
                },
            ),
        ]),
    };
    let identity = PackageIdentity {
        sha256: [17; 32],
        compression: PackageCompression::Gzip,
    };
    let package = RetainedPackage {
        receipt: PackageReceipt {
            source: PackageSource { identity, size: 12 },
            tree: manifest.id()?,
        },
        manifest,
    };
    let projection = |name: &str, ticket| {
        crate::RegistryProjection::new(
            publisher.root().join(name).join("crate-1.0.0"),
            ticket,
            package.clone(),
            identity,
            "crate-1.0.0",
        )
    };
    assert!(
        publisher
            .publish(&projection("invalid", Ticket([0; 32]))?)
            .is_err()
    );
    assert!(!root.join("invalid").exists());
    let first = projection("first", session)?;
    let second = projection("second", session)?;
    publisher.publish(&first)?;
    publisher.publish(&second)?;
    assert_eq!(content.fetches.load(Ordering::SeqCst), 0);
    let a = first.root().join("Cargo.toml");
    let b = second.root().join("Cargo.toml");
    let observation = |path: &Path| {
        super::intermediate_observation(&crate::PinnedInput::open(path, false)?)?
            .context("missing source reference observation")
    };
    let original = observation(&a)?;
    assert_eq!(original.reference.blob, blob(GOOD));
    assert_eq!(original, observation(&a)?);
    let other = observation(&b)?;
    assert_eq!(other.reference, original.reference);
    assert_ne!(other, original);
    assert!(publisher.publish(&first).is_err());
    assert!(fs::write(&a, b"private mutation").is_err());
    assert!(fs::remove_file(&a).is_err());
    assert!(fs::rename(&a, first.root().join("renamed")).is_err());
    assert!(fs::create_dir(first.root().join("new")).is_err());
    assert!(fs::set_permissions(&a, fs::Permissions::from_mode(0o600)).is_err());
    let artifact = mount.join("artifact");
    create_intermediate(
        &artifact,
        IntermediateReference {
            session,
            blob: blob(GOOD),
        },
    )?;
    assert_eq!(fs::read(&artifact)?, GOOD);
    assert_eq!(fs::read(&a)?, GOOD);
    assert_eq!(fs::read(&b)?, GOOD);
    assert_eq!(content.fetches.load(Ordering::SeqCst), 1);
    Ok(())
}
