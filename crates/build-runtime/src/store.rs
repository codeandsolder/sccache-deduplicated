use sccache_binary_codec::encoding;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};

use redb::{
    Database, MultimapTableDefinition, ReadTransaction, ReadableDatabase, ReadableMultimapTable,
    ReadableTable, ReadableTableMetadata, TableDefinition, TableHandle, WriteTransaction,
};
use serde::{Deserialize, Serialize};
use tempfile::{NamedTempFile, TempPath};

use super::{
    ActionFingerprint, ActionKey, ActionMode, BlobDestinationError, BlobEncoding, BlobReader,
    BlobRef, ContentId, ResultId, ResultManifest, TreeId, blob_codec,
};

mod allocation;
mod regret;
pub use regret::EvictionRegret;
// This is an application-level page cache, in addition to the filesystem
// cache/ARC. Keep the durable index useful without pinning a GiB per store.
const INDEX_PAGE_CACHE_BYTES: usize = 128 * 1024 * 1024;

const STORE_ROOT: TableDefinition<'static, u8, &[u8]> = TableDefinition::new("store_root_v1");
// Separate local metadata encoding revision: unmanaged stores and callers
// providing their own cache epoch must also reject the previous index layout.
const STORE_CODEC_EPOCH: u64 = 2;
// Separate durable generation of result lookup state, not the physical CAS.
const RESULT_EPOCH_KEY: u8 = 2;
const DEMAND_EPOCH_START_KEY: u8 = 3;
const DEMAND_GENERATION_KEY: u8 = 4;
const STORE_EPOCH: TableDefinition<'static, u8, u64> = TableDefinition::new("store_epoch_v1");
const STORE_PATH_FORMAT: TableDefinition<'static, u8, u8> =
    TableDefinition::new("store_path_format");
type ResultRecordTable = TableDefinition<'static, &'static [u8; 32], &'static [u8]>;
const ACTIONS: ResultRecordTable = TableDefinition::new("actions_v1");
const RESULTS: ResultRecordTable = TableDefinition::new("results_v2");
const PACKAGES: ResultRecordTable = TableDefinition::new("packages_v1");
const PACKAGE_ORIGINS: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("package_origins_v1");
const BLOB_PACKAGES: MultimapTableDefinition<'static, &[u8; 32], &[u8; 32]> =
    MultimapTableDefinition::new("blob_packages_v1");
const TREE_PACKAGES: MultimapTableDefinition<'static, &[u8; 32], &[u8; 32]> =
    MultimapTableDefinition::new("tree_packages_v1");
const TREES: TableDefinition<'static, &[u8; 32], &[u8]> = TableDefinition::new("trees_v1");
// A canonical one-file retention root requires only its blob reference.
// Its public TreeId and ownership semantics are unchanged.
const SINGLETON_TREES: TableDefinition<'static, &[u8; 32], (&[u8; 32], u64)> =
    TableDefinition::new("singleton_trees_v1");
const BLOBS: TableDefinition<'static, &[u8; 32], u64> = TableDefinition::new("blobs_v1");
const USAGE: TableDefinition<'static, &[u8; 33], &[u8]> = TableDefinition::new("usage_v2");
// Advisory policy observations are independent of content, result identity,
// and the existing demand counters. Checkpoint them in the same transaction.
const RETENTION_HINTS: TableDefinition<'static, &[u8; 33], (u64, u64)> =
    TableDefinition::new("retention_hints_v1");
// Content demand is independent of root publication/lookup counters and of
// the result namespace. Its rows disappear only when content is collected.
const BLOB_DEMAND: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("blob_demand_v1");
const BLOB_DELIVERY: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("blob_delivery_v1");
// Missing entries belong to content already present when tracking was installed.
const BLOB_BIRTH: TableDefinition<'static, &[u8; 32], u64> = TableDefinition::new("blob_birth_v1");
// The physical shape is recorded at publication, not learned on reads.
type LayoutRecord = (u8, u64, i64, i64);
const BLOB_LAYOUTS: TableDefinition<'static, &[u8; 32], LayoutRecord> =
    TableDefinition::new("blob_layouts_v2");
const LEGACY_BLOB_LAYOUTS: TableDefinition<'static, &[u8; 32], u8> =
    TableDefinition::new("blob_layouts_v1");

#[derive(Clone, Copy)]
struct BlobLayout {
    encoding: BlobEncoding,
    physical_len: u64,
    mtime: (i64, i64),
}

impl BlobLayout {
    fn new(encoding: BlobEncoding, metadata: &fs::Metadata) -> Self {
        Self {
            encoding,
            physical_len: metadata.len(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
        }
    }

    fn from_record(record: LayoutRecord) -> Result<Self> {
        Ok(Self {
            encoding: BlobEncoding::try_from(record.0)?,
            physical_len: record.1,
            mtime: (record.2, record.3),
        })
    }

    const fn record(self) -> LayoutRecord {
        (
            self.encoding as u8,
            self.physical_len,
            self.mtime.0,
            self.mtime.1,
        )
    }

    fn matches(self, metadata: &fs::Metadata, logical_len: u64) -> bool {
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o222 == 0
            && metadata.len() == self.physical_len
            && (metadata.mtime(), metadata.mtime_nsec()) == self.mtime
            && (self.encoding != BlobEncoding::Raw || logical_len == self.physical_len)
    }
}

// Local storage policy is independent of wire encoding.
fn physical_encoding_for(path: &Path) -> Result<BlobEncoding> {
    Ok(if is_native_zfs(path)? {
        BlobEncoding::Raw
    } else {
        BlobEncoding::ZstdChunks
    })
}

#[cfg(target_os = "linux")]
fn is_native_zfs(path: &Path) -> Result<bool> {
    Ok(rustix::fs::statfs(path)?.f_type == 0x2fc1_2fc1)
}

#[cfg(not(target_os = "linux"))]
const fn is_native_zfs(_path: &Path) -> Result<bool> {
    Ok(false)
}

// Tests asserting immediate st_blocks accounting must use a filesystem with
// immediate allocation. ZFS settlement is exercised separately against a
// simulated TXG clock and a real pool, not disabled in the store.
#[cfg(test)]
pub fn immediate_allocation_tempdir() -> Result<tempfile::TempDir> {
    #[cfg(target_os = "linux")]
    if is_native_zfs(&std::env::temp_dir())? {
        let directory = tempfile::tempdir_in("/dev/shm")?;
        ensure!(
            !is_native_zfs(directory.path())?,
            "immediate allocation test needs a non-ZFS filesystem"
        );
        return Ok(directory);
    }
    Ok(tempfile::tempdir()?)
}

// Linux mountinfo encodes spaces, tabs, newlines, and backslashes with octal
// escapes. Parse as bytes so non-UTF-8 mountpoint names remain representable.
/// Decode a Linux mountinfo path, including non-UTF-8 names.
/// # Errors
/// Returns an error for an invalid octal escape.
#[cfg(target_os = "linux")]
pub fn mountinfo_path(raw: &[u8]) -> Result<PathBuf> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let mut decoded = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' {
            ensure!(
                i + 3 < raw.len()
                    && raw[i + 1..i + 4]
                        .iter()
                        .all(|digit| (b'0'..=b'7').contains(digit)),
                "invalid octal escape in Linux mountinfo path"
            );
            let octet = u16::from(raw[i + 1] - b'0') * 64
                + u16::from(raw[i + 2] - b'0') * 8
                + u16::from(raw[i + 3] - b'0');
            decoded.push(u8::try_from(octet).context("mountinfo escape exceeds one byte")?);
            i += 4;
        } else {
            decoded.push(raw[i]);
            i += 1;
        }
    }
    Ok(PathBuf::from(OsStr::from_bytes(&decoded)))
}

/// Detach abandoned FUSE mounts before deleting their directories.
///
/// An abrupt worker exit can leave its kernel FUSE mounts in the caller's
/// mount namespace. chmod(2) on the FUSE root then returns EROFS (even after
/// the daemon has exited), preventing store reopening and garbage recovery.
/// Only the store's own build-fuse-*/root mountpoints are considered. The
/// exclusive store root lock is held by the caller before this function runs.
#[cfg(target_os = "linux")]
fn detach_orphan_fuse_mounts(directory: &Path) -> Result<()> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, process::Command};

    let mountinfo = fs::read("/proc/self/mountinfo")?;
    let mut stale = Vec::new();
    for line in mountinfo.split(|&byte| byte == b'\n') {
        let Some(split) = line.windows(3).position(|window| window == b" - ") else {
            continue;
        };
        let mut fields = line[split + 3..].split(|&byte| byte == b' ');
        let kind = fields.next().unwrap_or_default();
        let source = fields.next().unwrap_or_default();
        if (kind != b"fuse" && !kind.starts_with(b"fuse.")) || source != b"sccache-native-cas" {
            continue;
        }
        let Some(point) = line[..split].split(|&byte| byte == b' ').nth(4) else {
            continue;
        };
        let mounted = mountinfo_path(point)?;
        let Ok(relative) = mounted.strip_prefix(directory) else {
            continue;
        };
        let Some(name) = relative.parent().and_then(Path::file_name) else {
            continue;
        };
        if relative.file_name() != Some(OsStr::new("root"))
            || !name.as_bytes().starts_with(b"build-fuse-")
            || relative.components().count() != 2
        {
            continue;
        }
        stale.push(mounted);
    }
    stale.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for mountpoint in stale {
        let mut command = Command::new("fusermount3");
        command.args(["-u", "-z"]).arg(&mountpoint);
        let output = crate::process_spawn::output(command).with_context(|| {
            format!(
                "invoke fusermount3 to release orphaned native CAS mount {}",
                mountpoint.display()
            )
        })?;
        ensure!(
            output.status.success(),
            "could not unmount abandoned native CAS FUSE view {}: {}",
            mountpoint.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn detach_orphan_fuse_mounts(_directory: &Path) -> Result<()> {
    Ok(())
}

// An unexpected process exit can leave native CoW tree hierarchies behind.
// The Redb lock is already held by the caller, so no live store can own the
// transient mounts being reclaimed. Never follow symlinks during cleanup.
fn clean_orphan_mounts(directory: &Path) -> Result<()> {
    detach_orphan_fuse_mounts(directory)?;
    for entry in fs::read_dir(directory)? {
        remove_transient_tree(&entry?.path())?;
    }
    Ok(())
}

fn remove_transient_tree(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() {
        // Tree manifests can contain directories with restrictive modes.
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        for child in fs::read_dir(path)? {
            remove_transient_tree(&child?.path())?;
        }
        fs::remove_dir(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

const RESULT_ACTIONS: MultimapTableDefinition<'static, &[u8; 32], &[u8; 32]> =
    MultimapTableDefinition::new("result_actions_v1");
const ACCOUNTING: TableDefinition<'static, u8, u64> = TableDefinition::new("accounting_v1");
const LIVE_BYTES: u8 = 0;
const PENDING_BYTES: u8 = 1;
const PENDING_DELETIONS: TableDefinition<'static, &[u8; 32], u64> =
    TableDefinition::new("pending_deletions_v1");
const BLOB_ROOTS: MultimapTableDefinition<'static, &[u8; 32], &[u8; 32]> =
    MultimapTableDefinition::new("blob_roots_v1");

#[derive(Serialize, Deserialize)]
struct ActionRecord {
    fingerprint: ActionFingerprint,
    result: ResultId,
}

/// A verified immutable blob staged for publication.
///
/// Dropping it before publication discards the temporary file. Closed, owner-private paths
/// keep descriptor use proportional to active transfers, not manifest size.
pub struct StagedBlob {
    path: TempPath,
    metadata: fs::Metadata,
    allocation: allocation::StageAllocation,
    reference: BlobRef,
    encoding: BlobEncoding,
    owner: Arc<Inner>,
    write: Option<Arc<space::WriteForecast>>,
    reservation: space::StagingReservation,
}

/// A captured compiler output in its final physical representation.
/// Publication cannot consume the staged blob until its bytes are durable.
#[cfg(target_os = "linux")]
pub struct CapturedStage {
    stage: StagedBlob,
    file: Arc<File>,
    store: NativeStore,
}

#[cfg(target_os = "linux")]
impl CapturedStage {
    pub(crate) const fn reference(&self) -> BlobRef {
        self.stage.reference()
    }

    pub(crate) fn file(&self) -> Arc<File> {
        Arc::clone(&self.file)
    }

    pub(crate) async fn seal(self) -> Result<StagedBlob> {
        let Self {
            mut stage,
            file,
            store,
        } = self;
        #[cfg(feature = "async-io")]
        {
            crate::disk::run(move || async move {
                crate::disk::sync_all(Arc::clone(&file)).await?;
                stage.measure_after_sync(&store, &file)?;
                Ok(stage)
            })
            .await
        }
        #[cfg(not(feature = "async-io"))]
        {
            tokio::task::spawn_blocking(move || {
                file.sync_all()?;
                stage.measure_after_sync(&store, &file)?;
                Ok(stage)
            })
            .await?
        }
    }
}

// A failed codec or destination operation irreversibly invalidates the
// staging file. Only a verified digest may advance to durable sealing.
enum PhysicalStageState {
    Receiving(Box<blob_codec::BlobIngest>),
    Verified,
    Sealed,
    Failed,
}

impl PhysicalStageState {
    fn ensure_live(&self) -> Result<()> {
        ensure!(
            !matches!(self, Self::Failed),
            "native staging already failed"
        );
        Ok(())
    }

    fn requires_codec_pool(&self) -> bool {
        matches!(self, Self::Receiving(ingest) if ingest.requires_codec_pool())
    }

    fn feed(&mut self, destination: &mut impl Write, bytes: &[u8]) -> Result<()> {
        self.ensure_live()?;
        let Self::Receiving(ingest) = self else {
            anyhow::bail!("native staging codec finalized");
        };
        let result = ingest.feed(destination, bytes, &mut io::sink());
        if result.is_err() {
            *self = Self::Failed;
        }
        result
    }

    fn verify(&mut self, destination: &mut impl Write) -> Result<()> {
        self.ensure_live()?;
        ensure!(
            matches!(self, Self::Receiving(_)),
            "native staging codec finalized"
        );
        let Self::Receiving(ingest) = std::mem::replace(self, Self::Failed) else {
            unreachable!("receiving state was checked");
        };
        ingest.finish(destination)?;
        *self = Self::Verified;
        Ok(())
    }
}

/// An admitted staging file and its incremental verifier. No I/O is
/// performed until the caller supplies bytes, so asynchronous transports
/// can move it between short blocking-pool operations.
pub struct PhysicalStager {
    store: NativeStore,
    file: Arc<File>,
    path: TempPath,
    written: u64,
    write: Option<Arc<space::WriteForecast>>,
    reservation: space::StagingReservation,
    shared_reservation: bool,
    state: PhysicalStageState,
    encoded: Vec<u8>,
    expected: BlobRef,
}

struct StagingWriter<'a> {
    file: &'a File,
    offset: &'a mut u64,
}

impl Write for StagingWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.file.write_at(bytes, *self.offset)?;
        *self.offset = self
            .offset
            .checked_add(count as u64)
            .ok_or_else(|| io::Error::other("CAS file offset overflow"))?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl PhysicalStager {
    fn ensure_empty_pending(&self) -> Result<()> {
        self.state.ensure_live()?;
        ensure!(
            self.encoded.is_empty(),
            "encoded native staging bytes not flushed"
        );
        Ok(())
    }

    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        self.ensure_empty_pending()?;
        self.state.feed(
            &mut StagingWriter {
                file: &self.file,
                offset: &mut self.written,
            },
            bytes,
        )
    }

    /// Whether a batch may perform compression or decompression.
    #[must_use = "determines whether processing requires the codec executor"]
    pub fn requires_codec_pool(&self) -> bool {
        self.state.requires_codec_pool()
    }

    /// Verify and encode a bounded batch without filesystem I/O.
    ///
    /// # Errors
    /// Returns an error for malformed input or an unflushed previous batch.
    pub fn encode_pending(&mut self, bytes: &[u8]) -> Result<()> {
        self.ensure_empty_pending()?;
        self.state.feed(&mut self.encoded, bytes)
    }

    fn flush_pending(&mut self) -> Result<()> {
        self.state.ensure_live()?;
        let result = StagingWriter {
            file: &self.file,
            offset: &mut self.written,
        }
        .write_all(&self.encoded);
        self.encoded.clear();
        if result.is_err() {
            self.state = PhysicalStageState::Failed;
        }
        result?;
        Ok(())
    }

    #[cfg(feature = "async-io")]
    #[expect(
        clippy::future_not_send,
        reason = "runs only on the thread-local Compio completion driver"
    )]
    async fn flush_pending_io(&mut self) -> Result<()> {
        self.state.ensure_live()?;
        let end = self
            .written
            .checked_add(self.encoded.len() as u64)
            .context("CAS file offset overflow")?;
        // Never allow a partially written or cancelled buffer to be reused.
        let state = std::mem::replace(&mut self.state, PhysicalStageState::Failed);
        let buffer = std::mem::take(&mut self.encoded);
        self.encoded = crate::disk::write_all(Arc::clone(&self.file), self.written, buffer).await?;
        self.encoded.clear();
        self.written = end;
        self.state = state;
        Ok(())
    }

    #[cfg(feature = "async-io")]
    #[expect(
        clippy::future_not_send,
        reason = "runs only on the thread-local Compio completion driver"
    )]
    async fn finalize_io(&mut self) -> Result<()> {
        self.state.ensure_live()?;
        if matches!(self.state, PhysicalStageState::Sealed) {
            return Ok(());
        }
        ensure!(
            matches!(self.state, PhysicalStageState::Verified),
            "native staging codec not finalized"
        );
        self.flush_pending_io().await?;
        self.state = PhysicalStageState::Failed;
        crate::disk::seal_file(Arc::clone(&self.file)).await?;
        self.state = PhysicalStageState::Sealed;
        Ok(())
    }

    /// Validate the complete logical digest and flush the last codec frame.
    ///
    /// # Errors
    /// Returns an error for invalid content or pending unflushed bytes.
    pub fn finish_encoding(&mut self) -> Result<()> {
        self.ensure_empty_pending()?;
        self.state.verify(&mut self.encoded)
    }

    /// Submit the pending encoded bytes to the completion driver.
    ///
    /// # Errors
    /// Returns an error for failed staging or storage errors.
    #[cfg(feature = "async-io")]
    pub async fn flush_pending_async(mut self) -> Result<Self> {
        crate::disk::run(move || async move {
            self.flush_pending_io().await?;
            Ok(self)
        })
        .await
    }

    /// Flush and synchronize a fully verified staging file.
    ///
    /// # Errors
    /// Returns an error for failed staging or storage errors.
    #[cfg(feature = "async-io")]
    pub async fn finish_file_async(mut self) -> Result<Self> {
        crate::disk::run(move || async move {
            self.finalize_io().await?;
            Ok(self)
        })
        .await
    }

    pub(crate) fn read_from(&mut self, reader: impl Read) -> Result<()> {
        crate::blob_digest::read_blocks(
            reader,
            |bytes| self.feed(bytes),
            |error| anyhow::Error::new(error).context(crate::LocalUploadError),
        )
    }

    /// Seal an immutable verified staging file without resident admission.
    /// A shared transfer reconciles its own reservation when attaching the stage.
    ///
    /// # Errors
    /// Returns an error for failed validation or storage errors.
    pub fn finish(mut self) -> Result<StagedBlob> {
        self.state.ensure_live()?;
        if !matches!(self.state, PhysicalStageState::Sealed) {
            self.flush_pending().context(BlobDestinationError)?;
            if matches!(self.state, PhysicalStageState::Receiving(_)) {
                self.state.verify(&mut StagingWriter {
                    file: &self.file,
                    offset: &mut self.written,
                })?;
            }
            self.file
                .set_permissions(fs::Permissions::from_mode(0o400))
                .context(BlobDestinationError)?;
            self.file.sync_all().context(BlobDestinationError)?;
        }
        let metadata = self.file.metadata().context(BlobDestinationError)?;
        let allocation = self
            .store
            .inner
            .allocation_policy
            .stage(&metadata)
            .context(BlobDestinationError)?;
        let stage = StagedBlob {
            path: self.path,
            metadata,
            allocation,
            reference: self.expected,
            encoding: self.store.physical_encoding(),
            owner: Arc::clone(&self.store.inner),
            reservation: self.reservation,
            write: self.write,
        };
        if !self.shared_reservation {
            stage
                .reconcile_shared_reservation(&self.store)
                .context(BlobDestinationError)?;
        }
        Ok(stage)
    }
}

impl StagedBlob {
    /// Resident allocation charge for this verified staging inode.
    /// A filesystem with deferred accounting uses a provisional extent estimate.
    #[must_use = "resident admission and publication use this allocation charge"]
    pub const fn allocated_bytes(&self) -> u64 {
        self.allocation.bytes()
    }

    pub(crate) const fn provisional_allocation(&self) -> bool {
        self.allocation.provisional()
    }

    #[cfg(target_os = "linux")]
    fn measure_after_sync(&mut self, store: &NativeStore, file: &File) -> Result<()> {
        self.metadata = file.metadata()?;
        self.allocation = store.inner.allocation_policy.stage(&self.metadata)?;
        self.reconcile_shared_reservation(store)
    }

    pub(crate) fn reconcile_shared_reservation(&self, store: &NativeStore) -> Result<()> {
        self.reservation.reconcile_write(
            store,
            store.staging_forecast(self.reference.size, self.encoding)?,
            self.allocated_bytes(),
            self.write.as_deref(),
        )
    }

    fn settle_allocation(
        &mut self,
        store: &NativeStore,
        snapshot: allocation::TxgSnapshot,
    ) -> Result<bool> {
        if !self.allocation.ready(snapshot)? {
            return Ok(!self.allocation.provisional());
        }
        let metadata = fs::symlink_metadata(&self.path)?;
        self.validate_metadata(&metadata)?;
        let actual = allocation::bytes(&metadata)?;
        self.reservation
            .replace_staged(store, self.allocation.bytes(), actual)?;
        self.metadata = metadata;
        self.allocation = allocation::StageAllocation::settled(actual);
        Ok(true)
    }

    fn admit_standalone(&mut self, store: &NativeStore) -> Result<()> {
        let result = self
            .reservation
            .admit(store, 0, !self.allocation.provisional());
        if !self.allocation.provisional() || !allocation::is_pressure(&result) {
            return result;
        }
        // Standalone callers cannot retain a failed stage for retry. Wait
        // once, only on pressure, for the sealed inode's exact allocation.
        let snapshot = store.inner.allocation_policy.wait_for_completion()?;
        self.allocation.set_barrier(snapshot.committed);
        ensure!(
            self.settle_allocation(store, snapshot)?,
            "unsettled standalone allocation"
        );
        self.reservation.admit(store, 0, true)
    }

    #[must_use = "the reference identifies the staged content"]
    pub const fn reference(&self) -> BlobRef {
        self.reference
    }

    fn validate_metadata(&self, actual: &fs::Metadata) -> Result<()> {
        use crate::file_version::FileVersion;
        ensure!(
            actual.is_file() && FileVersion::from(actual) == FileVersion::from(&self.metadata),
            "native staged content changed before publication"
        );
        Ok(())
    }

    fn open_file(&self) -> Result<File> {
        use rustix::fs::{Mode, OFlags, open};
        let file = File::from(open(
            &*self.path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        self.validate_metadata(&file.metadata()?)?;
        Ok(file)
    }
}

/// Result of committing an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Published {
    pub action: ActionKey,
    pub result: ResultId,
    pub new_action: bool,
}

/// Result of an explicit action eviction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eviction {
    Missing,
    Pinned,
    Removed { unreferenced_logical_bytes: u64 },
}

/// Logical content lengths and allocated on-disk blob bytes are separate.
/// Filesystem free space remains authoritative for metadata, scratch and
/// shared extents (including ZFS snapshots).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStats {
    pub actions: u64,
    pub results: u64,
    pub trees: u64,
    pub blobs: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub pending_gc_blobs: u64,
    pub pending_gc_bytes: u64,
    pub pending_gc_allocated_bytes: u64,
}

/// Work completed by a bounded garbage collection pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GarbageCollected {
    pub blobs: u64,
    pub logical_bytes: u64,
    /// Ledger allocation removed after unlink and directory sync; not a
    /// claim about blocks freed by ZFS snapshots or shared extents.
    pub allocated_bytes: u64,
    pub demand_allocated_bytes: ReclamationDemand,
    pub failed: Vec<ContentId>,
}

impl GarbageCollected {
    fn merge(&mut self, other: Self) {
        self.blobs = self.blobs.saturating_add(other.blobs);
        self.logical_bytes = self.logical_bytes.saturating_add(other.logical_bytes);
        self.allocated_bytes = self.allocated_bytes.saturating_add(other.allocated_bytes);
        self.demand_allocated_bytes
            .merge(other.demand_allocated_bytes);
        self.failed.extend(other.failed);
    }
}

#[derive(Default)]
struct Pins {
    actions: BTreeMap<ActionKey, usize>,
    trees: BTreeMap<crate::TreeId, usize>,
    blobs: BTreeMap<ContentId, usize>,
    results: BTreeMap<ResultId, Weak<ResultContent>>,
    evicting: BTreeSet<space::Root>,
    usage: BTreeMap<space::UsageRoot, space::UsageRecord>,
    dirty_usage: BTreeSet<space::UsageRoot>,
    last_usage_checkpoint: Option<Instant>,
    reclamation_usage: Option<BTreeSet<space::UsageRoot>>,
    pin_changes: Option<space::ReclamationChanges>,
}

impl Pins {
    fn pin_result(
        &mut self,
        inner: &Arc<Inner>,
        action: ActionKey,
        result: ResultId,
        prepared: &mut Option<ResultSnapshot>,
    ) -> Result<Option<ResultLease>> {
        let count = self
            .actions
            .get(&action)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .context("action pin count overflow")?;
        let content = if let Some(content) = self.results.get(&result).and_then(Weak::upgrade) {
            content
        } else if let Some(snapshot) = prepared.take() {
            self.reserve_content(snapshot.blobs.keys())?;
            let content = Arc::new(ResultContent {
                id: result,
                manifest: snapshot.manifest,
                confirmed: Mutex::new(false),
                data: LeasedContent {
                    inner: Arc::clone(inner),
                    blobs: Arc::new(snapshot.blobs),
                },
            });
            self.results.insert(result, Arc::downgrade(&content));
            self.reclamation_root_pin(space::EvictionTarget::Result(result));
            content
        } else {
            return Ok(None);
        };
        self.actions.insert(action, count);
        Ok(Some(ResultLease { action, content }))
    }

    fn reserve_content<'a>(
        &mut self,
        ids: impl Iterator<Item = &'a ContentId> + Clone,
    ) -> Result<()> {
        for id in ids.clone() {
            ensure!(
                self.blobs.get(id).copied().unwrap_or(0) < usize::MAX,
                "content pin count overflow"
            );
        }
        for &id in ids {
            let count = self.blobs.entry(id).or_default();
            *count += 1;
            if *count == 1 {
                self.reclamation_blob_pin(id);
            }
        }
        Ok(())
    }

    fn reclamation_blob_pin(&mut self, id: ContentId) {
        if let Some(changes) = &mut self.pin_changes {
            changes.blob(id);
            if changes.oversized() {
                self.pin_changes = None;
            }
        }
    }

    fn reclamation_root_pin(&mut self, root: space::EvictionTarget) {
        if let Some(changes) = &mut self.pin_changes {
            changes.root(root);
            if changes.oversized() {
                self.pin_changes = None;
            }
        }
    }

    fn release_blob(&mut self, id: &ContentId) {
        let last = self.blobs.get(id) == Some(&1);
        release_pin(&mut self.blobs, id);
        if last {
            self.reclamation_blob_pin(*id);
        }
    }

    fn pin_tree(&mut self, id: TreeId) -> Result<()> {
        let count = self.trees.entry(id).or_default();
        *count = count.checked_add(1).context("tree pin count overflow")?;
        if *count == 1 {
            self.reclamation_root_pin(space::EvictionTarget::Tree(id));
        }
        Ok(())
    }

    fn release_tree(&mut self, id: TreeId) {
        let last = self.trees.get(&id) == Some(&1);
        release_pin(&mut self.trees, &id);
        if last {
            self.reclamation_root_pin(space::EvictionTarget::Tree(id));
        }
    }
}

// A single batched transaction serves both periodic checkpoints and orderly
// shutdown, without holding the shared pin lock across a database write.
fn persist_usage(db: &Database, records: &[(space::UsageRoot, space::UsageRecord)]) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let write = db.begin_write()?;
    {
        let mut usage = write.open_table(USAGE)?;
        let mut hints = write.open_table(RETENTION_HINTS)?;
        let mut input = write.open_table(BLOB_DEMAND)?;
        let mut delivery = write.open_table(BLOB_DELIVERY)?;
        let mut regret = regret::Journal::open(&write)?;
        for (root, record) in records {
            hints.insert(
                &root.key(),
                (record.recent_hits_q16, record.regeneration_ms),
            )?;
            if let space::UsageRoot::Blob(id, kind) = root {
                let bytes = encoding().encode(&(record, record.demand_generation))?;
                let table = match kind {
                    space::DemandKind::Input => &mut input,
                    space::DemandKind::Delivery => &mut delivery,
                };
                table.insert(&id.0, bytes.as_slice())?;
                regret.observe(*id, *kind, *record)?;
            } else {
                let bytes = encoding().encode(record)?;
                usage.insert(&root.key(), bytes.as_slice())?;
            }
        }
        regret.finish()?;
    }
    write.commit()?;
    Ok(())
}

// All lease categories use the same pin reference-counting invariant.
fn release_pin<K: Ord + std::fmt::Debug>(pins: &mut BTreeMap<K, usize>, key: &K) {
    match pins.get_mut(key) {
        Some(count) if *count > 1 => *count -= 1,
        Some(_) => {
            pins.remove(key);
        }
        None => log::error!("native store lease lost its pin: {key:?}"),
    }
}

mod commit_queue;
mod memo;
mod publications;
mod results;

// A forked child can temporarily inherit this open file description even
// with CLOEXEC. Closing only our descriptor would leave its flock held
// until that child execs. Explicit unlock on final owner destruction avoids
// a spurious exclusive-store conflict during orderly reopen.
struct RootLock(File);

impl RootLock {
    fn acquire(root: &Path) -> Result<Self> {
        let file = File::open(root)?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .context("native content store already owned or cannot be locked")?;
        Ok(Self(file))
    }
}

impl Drop for RootLock {
    fn drop(&mut self) {
        if let Err(error) = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock) {
            log::error!("could not unlock native store root: {error:#}");
        }
    }
}

struct Inner {
    root: PathBuf,
    db: Database,
    // Field drop order closes redb before releasing exclusive root ownership.
    _root_lock: RootLock,
    // Mutations serialize filesystem changes with durable metadata commits.
    // Readers only acquire the separate pin lock, not the publication lock.
    mutations: Mutex<()>,
    // Under the mutation lock, remember newly created shard entries even
    // if their publication aborts before synchronizing the parent.
    dirty_blob_directory: AtomicBool,
    pins: Mutex<Pins>,
    package_imports: Mutex<BTreeSet<crate::PackageIdentity>>,
    package_changes: tokio::sync::watch::Sender<()>,
    tree_slots: trees::TreeSlots,
    publication_queue: commit_queue::PublicationQueue,
    publications: publications::PublicationWaits,
    space_policy: Option<SpacePolicy>,
    allocation_policy: allocation::AllocationPolicy,
    physical_encoding: BlobEncoding,
    #[cfg(target_os = "linux")]
    decoded_spools: crate::content_spool::Cache,
    deferred_allocations: Mutex<allocation::Deferred>,
    space: Mutex<space::SpaceState>,
    space_maintenance: Mutex<()>,
    reclamation: Mutex<space::ReclamationIndex>,
    reclamation_changes: space::ReclamationJournal,
    demand_generation: u64,
    space_wakeup: tokio::sync::Notify,
    #[cfg(target_os = "linux")]
    incremental_generation: AtomicU64,
    #[cfg(target_os = "linux")]
    incremental_incarnation: [u8; 16],
    #[cfg(target_os = "linux")]
    incremental_announcements_pending: AtomicBool,
    #[cfg(target_os = "linux")]
    incremental_retirement_pending: AtomicBool,
    // Releases never acquire the space admission lock, avoiding lock-order
    // inversion with transactional publication and eviction.
    space_released: space::SpaceReleases,
    result_history_limit: AtomicU64,
    #[cfg(test)]
    reservation_observation: reservation_observation::Observation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attachment {
    Live,
    Repair,
    Resurrect,
    Insert,
}

/// One consistent index view, shared by publication preflight and attachment.
struct BlobIndex<'a, L, P, E> {
    live: &'a L,
    pending: &'a P,
    layouts: &'a E,
}

impl<L, P, E> BlobIndex<'_, L, P, E>
where
    L: ReadableTable<&'static [u8; 32], u64>,
    P: ReadableTable<&'static [u8; 32], u64>,
    E: ReadableTable<&'static [u8; 32], LayoutRecord>,
{
    fn open_available(&self, inner: &Inner, blob: BlobRef) -> Result<Option<(File, BlobLayout)>> {
        let live = self.live.get(&blob.id.0)?.map(|entry| entry.value());
        let size = if live.is_some() {
            live
        } else {
            self.pending.get(&blob.id.0)?.map(|entry| entry.value())
        };
        let Some(size) = size else {
            return Ok(None);
        };
        ensure!(size == blob.size, "inconsistent indexed blob length");
        inner.open_checked_physical(self.layouts, blob.id, blob.size)
    }

    fn inspect(
        &self,
        inner: &Inner,
        blob: BlobRef,
        existing_root: bool,
        staged: Option<&StagedBlob>,
        publication: &mut Publication,
    ) -> Result<Attachment> {
        let BlobRef { id, size } = blob;
        let live = self.live.get(&id.0)?.map(|entry| entry.value());
        if let Some(existing_size) = live {
            ensure!(existing_size == size, "content length mismatch for {id:?}");
            if publication.present(inner, self.layouts, blob)? {
                return Ok(Attachment::Live);
            }
            Self::require_stage(blob, staged)?;
            return Ok(Attachment::Repair);
        }
        ensure!(!existing_root, "indexed result is missing content {id:?}");
        let pending = self.pending.get(&id.0)?.map(|entry| entry.value());
        if let Some(old_size) = pending {
            ensure!(
                old_size == size,
                "pending content length mismatch for {id:?}"
            );
            if publication.present(inner, self.layouts, blob)? {
                return Ok(Attachment::Resurrect);
            }
        }
        Self::require_stage(blob, staged)?;
        Ok(Attachment::Insert)
    }

    fn require_stage(blob: BlobRef, staged: Option<&StagedBlob>) -> Result<()> {
        let staged = staged.with_context(|| format!("missing staged content {:?}", blob.id))?;
        ensure!(
            staged.reference == blob,
            "staged content reference mismatch"
        );
        Ok(())
    }
}

/// Files and staging accounting remain owned by a transaction until its
/// durable index commit. Multiple roots and original archives share this set.
#[derive(Default)]
struct Publication {
    // Drop newly installed but unindexed files before their staging charges.
    uncommitted: UncommittedFiles,
    directories: BTreeSet<PathBuf>,
    reservations: Vec<space::StagingReservation>,
    changed: Vec<ContentId>,
    allocations: Vec<(ContentId, Option<u64>)>,
    retired_results: BTreeSet<ResultId>,
    reclamation: space::ReclamationChanges,
    // One physical observation per exact content reference while the mutation
    // lock excludes reclamation and replacement. A successful installation
    // updates the observation; no proof survives the publication.
    checked: HashMap<(ContentId, u64), bool>,
}

// An installed path was either unindexed or replaced unavailable content.
// Discard it on abort rather than leave an inode charged to a stale ledger.
// Once commit is attempted, recovery must decide what is authoritative.
#[derive(Default)]
struct UncommittedFiles(Vec<PathBuf>);

impl Drop for UncommittedFiles {
    fn drop(&mut self) {
        for path in &self.0 {
            if let Err(error) = fs::remove_file(path)
                && error.kind() != io::ErrorKind::NotFound
            {
                log::warn!(
                    "could not remove aborted CAS publication {}: {error}",
                    path.display()
                );
            }
        }
    }
}

impl Publication {
    fn record_attachment(&mut self, id: ContentId, disposition: Attachment, existing_result: bool) {
        if matches!(disposition, Attachment::Resurrect | Attachment::Insert) {
            self.reclamation.membership(id, true);
        } else if !existing_result || disposition != Attachment::Live {
            self.reclamation.blob(id);
        }
    }

    fn present(
        &mut self,
        inner: &Inner,
        layouts: &impl ReadableTable<&'static [u8; 32], LayoutRecord>,
        blob: BlobRef,
    ) -> Result<bool> {
        use std::collections::hash_map::Entry;
        match self.checked.entry((blob.id, blob.size)) {
            Entry::Occupied(entry) => Ok(*entry.get()),
            Entry::Vacant(entry) => {
                let present = inner.blob_present(layouts, blob.id, blob.size)?;
                entry.insert(present);
                Ok(present)
            }
        }
    }

    fn all_present(
        &mut self,
        inner: &Inner,
        layouts: &impl ReadableTable<&'static [u8; 32], LayoutRecord>,
        blobs: &BTreeMap<ContentId, u64>,
    ) -> Result<bool> {
        for (&id, &size) in blobs {
            if !self.present(inner, layouts, BlobRef { id, size })? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn commit(mut self, inner: &Inner, write: WriteTransaction) -> Result<()> {
        // A batch can retire and reattach the same result under another
        // alias. Discard its history only if the final committed view has
        // lost the immutable root, not during intermediate mutations.
        if !self.retired_results.is_empty() {
            let results = write.open_table(RESULTS)?;
            let mut usage = write.open_table(USAGE)?;
            let mut hints = write.open_table(RETENTION_HINTS)?;
            let mut retired = BTreeSet::new();
            for result in self.retired_results {
                if results.get(&result.0)?.is_none() {
                    let key = space::UsageRoot::Result(result).key();
                    usage.remove(&key)?;
                    hints.remove(&key)?;
                    retired.insert(result);
                }
            }
            self.retired_results = retired;
        }
        inner.sync_publication_directories(&self.directories)?;
        // A commit error does not prove that the old index is authoritative.
        // Leave the files in place for exclusive startup recovery in that case.
        self.uncommitted.0.clear();
        inner
            .reclamation_changes
            .commit(write, std::mem::take(&mut self.reclamation))?;
        if !self.retired_results.is_empty() {
            let mut pins = inner.lock_pins()?;
            for &result in &self.retired_results {
                pins.forget_usage(space::UsageRoot::Result(result));
            }
        }
        inner.mark_allocations(&self.allocations);
        inner.publications.notify(&self.changed);
        // Only release staging reservations after the live accounting commit.
        drop(self);
        Ok(())
    }
}

// A mutation transaction excludes other evictions and refreshes, but
// unrelated readers should never wait for the removal transaction. Only
// claimed roots stop accepting new delivery pins until the claim is released.
struct EvictionClaim<'a> {
    inner: &'a Inner,
    retired_usage: Vec<space::UsageRoot>,
    reclamation: space::ReclamationChanges,
    _mutation: MutexGuard<'a, ()>,
}

impl EvictionClaim<'_> {
    fn commit(
        self,
        write: WriteTransaction,
        retired: Option<space::UsageRoot>,
        unreferenced_logical_bytes: u64,
    ) -> Result<Eviction> {
        self.commit_retirements(write, retired.into_iter().collect())?;
        Ok(Eviction::Removed {
            unreferenced_logical_bytes,
        })
    }

    fn commit_retirements(
        mut self,
        write: WriteTransaction,
        retired: Vec<space::UsageRoot>,
    ) -> Result<()> {
        {
            let mut usage = write.open_table(USAGE)?;
            let mut hints = write.open_table(RETENTION_HINTS)?;
            for root in &retired {
                usage.remove(&root.key())?;
                hints.remove(&root.key())?;
            }
        }
        // Durable deletion intent precedes physical deletion and removal of
        // the in-memory usage record. Failed transactions retain both.
        self.inner
            .reclamation_changes
            .commit(write, std::mem::take(&mut self.reclamation))?;
        self.retired_usage = retired;
        Ok(())
    }
}

impl Drop for EvictionClaim<'_> {
    fn drop(&mut self) {
        match self.inner.lock_pins() {
            Ok(mut pins) => {
                for root in self.retired_usage.drain(..) {
                    pins.forget_usage(root);
                }
                pins.evicting.clear();
            }
            Err(error) => log::error!("could not release native eviction claim: {error:#}"),
        }
    }
}

enum ResultPin {
    Missing,
    Changed,
    NeedSnapshot,
    Acquired(ResultLease),
}

impl Inner {
    fn lock_pins(&self) -> Result<MutexGuard<'_, Pins>> {
        self.pins
            .lock()
            .map_err(|_| anyhow!("native store pin lock poisoned"))
    }

    fn lock_mutations(&self) -> Result<MutexGuard<'_, ()>> {
        self.mutations
            .lock()
            .map_err(|_| anyhow!("native store mutation lock poisoned"))
    }

    fn claim_eviction(&self, root: space::Root) -> Result<Option<EvictionClaim<'_>>> {
        let mutation = self.lock_mutations()?;
        self.claim_evictions(mutation, std::iter::once(root))
    }

    // One claim for a bounded transaction. Ignore currently leased candidates;
    // all claims are published together while excluding new delivery pins.
    fn claim_evictions<'a>(
        &'a self,
        mutation: MutexGuard<'a, ()>,
        roots: impl IntoIterator<Item = space::Root>,
    ) -> Result<Option<EvictionClaim<'a>>> {
        let read = self.db.begin_read()?;
        let aliases = read.open_multimap_table(RESULT_ACTIONS)?;
        let mut pins = self.lock_pins()?;
        ensure!(
            pins.evicting.is_empty(),
            "multiple concurrent native evictions"
        );
        let mut claimed = BTreeSet::new();
        for root in roots {
            let pinned = match root {
                space::Root::Action(action) => pins.actions.contains_key(&action),
                space::Root::Result(result) => {
                    space::result_has_pinned_alias(&pins, aliases.get(&result.0)?)?
                }
                space::Root::Tree(tree) => pins.trees.contains_key(&tree),
            };
            if !pinned {
                claimed.insert(root);
            }
        }
        if claimed.is_empty() {
            return Ok(None);
        }
        pins.evicting = claimed;
        drop(pins);
        Ok(Some(EvictionClaim {
            inner: self,
            retired_usage: Vec::new(),
            reclamation: space::ReclamationChanges::default(),
            _mutation: mutation,
        }))
    }

    fn physical_blob_path(&self, id: ContentId, encoding: BlobEncoding) -> PathBuf {
        let hex = blake3::Hash::from_bytes(id.0).to_hex();
        let hex = hex.as_str();
        // A BLAKE3 hex string is always exactly 64 ASCII characters.
        let mut path = self.root.join("blobs").join(&hex[..2]).join(&hex[2..]);
        if encoding == BlobEncoding::Raw {
            path.set_extension("raw");
        }
        path
    }

    #[cfg(test)]
    fn generated_blob_path(&self, id: ContentId) -> PathBuf {
        self.physical_blob_path(id, self.physical_encoding)
    }

    #[cfg(test)]
    fn encoded_blob_path(&self, id: ContentId) -> PathBuf {
        self.physical_blob_path(id, BlobEncoding::ZstdChunks)
    }

    // The index selects one representation. Never open an alternate path
    // using the selected encoding, including from an older read snapshot.
    fn remove_alternate_blob(&self, id: ContentId, encoding: BlobEncoding) -> Result<()> {
        let alternate = match encoding {
            BlobEncoding::Raw => BlobEncoding::ZstdChunks,
            BlobEncoding::ZstdChunks => BlobEncoding::Raw,
        };
        Self::unlink_blob_path(&self.physical_blob_path(id, alternate))?;
        Ok(())
    }

    fn unlink_blob_path(path: &Path) -> Result<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    #[cfg(test)]
    fn blob_encoding(&self, id: ContentId) -> Result<BlobEncoding> {
        let read = self.db.begin_read()?;
        Self::indexed_encoding(&read.open_table(BLOB_LAYOUTS)?, id)
    }

    fn indexed_encoding(
        layouts: &impl ReadableTable<&'static [u8; 32], LayoutRecord>,
        id: ContentId,
    ) -> Result<BlobEncoding> {
        Ok(Self::indexed_layout(layouts, id)?.encoding)
    }

    fn indexed_layout(
        layouts: &impl ReadableTable<&'static [u8; 32], LayoutRecord>,
        id: ContentId,
    ) -> Result<BlobLayout> {
        BlobLayout::from_record(
            layouts
                .get(&id.0)?
                .with_context(|| format!("missing indexed physical encoding for {id:?}"))?
                .value(),
        )
    }

    // Exclude symlinks and avoid blocking on unexpected special files.
    fn open_blob_inode(&self, id: ContentId, encoding: BlobEncoding) -> Result<Option<File>> {
        use rustix::fs::{Mode, OFlags};
        match rustix::fs::open(
            self.physical_blob_path(id, encoding),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(File::from(fd))),
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::LOOP) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    // Published payloads are immutable. Open the selected representation
    // and check its inexpensive physical shape, not its logical digest.
    fn open_checked_physical(
        &self,
        layouts: &impl ReadableTable<&'static [u8; 32], LayoutRecord>,
        id: ContentId,
        size: u64,
    ) -> Result<Option<(File, BlobLayout)>> {
        let layout = Self::indexed_layout(layouts, id)?;
        let Some(file) = self.open_blob_inode(id, layout.encoding)? else {
            return Ok(None);
        };
        let metadata = file.metadata()?;
        Ok(layout.matches(&metadata, size).then_some((file, layout)))
    }

    fn decode_opened(
        opened: Option<(File, BlobLayout)>,
        size: u64,
    ) -> Result<Option<(BlobReader, BlobEncoding)>> {
        let Some((file, layout)) = opened else {
            return Ok(None);
        };
        match BlobReader::open_indexed(file, layout.encoding, layout.physical_len, size) {
            Ok(reader) => Ok(Some((reader, layout.encoding))),
            Err((_, error)) if blob_codec::is_invalid_blob_payload(&error) => Ok(None),
            Err((_, error)) => Err(error.into()),
        }
    }

    fn open_checked_reader(
        &self,
        layouts: &impl ReadableTable<&'static [u8; 32], LayoutRecord>,
        id: ContentId,
        size: u64,
    ) -> Result<Option<(BlobReader, BlobEncoding)>> {
        Self::decode_opened(self.open_checked_physical(layouts, id, size)?, size)
    }

    fn blob_present(
        &self,
        layouts: &impl ReadableTable<&'static [u8; 32], LayoutRecord>,
        id: ContentId,
        size: u64,
    ) -> Result<bool> {
        #[cfg(test)]
        self.reservation_observation.probe();
        let layout = Self::indexed_layout(layouts, id)?;
        match fs::symlink_metadata(self.physical_blob_path(id, layout.encoding)) {
            Ok(metadata) => Ok(layout.matches(&metadata, size)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn reference_present(&self, blob: BlobRef) -> Result<bool> {
        let read = self.db.begin_read()?;
        self.blob_present(&read.open_table(BLOB_LAYOUTS)?, blob.id, blob.size)
    }

    fn open_reference_if_present(
        &self,
        blob: BlobRef,
    ) -> Result<Option<(BlobReader, BlobEncoding)>> {
        let read = self.db.begin_read()?;
        self.open_checked_reader(&read.open_table(BLOB_LAYOUTS)?, blob.id, blob.size)
    }

    fn open_reference(&self, blob: BlobRef) -> Result<(BlobReader, BlobEncoding)> {
        self.open_reference_if_present(blob)?
            .with_context(|| format!("missing or invalid native store content {:?}", blob.id))
    }

    fn open_declared(
        &self,
        blobs: &BTreeMap<ContentId, u64>,
        id: ContentId,
    ) -> Result<(File, BlobLayout, u64)> {
        let size = *blobs
            .get(&id)
            .with_context(|| format!("content {id:?} is not part of the leased manifest"))?;
        let read = self.db.begin_read()?;
        let (file, layout) = self
            .open_checked_physical(&read.open_table(BLOB_LAYOUTS)?, id, size)?
            .with_context(|| format!("missing or invalid native store content {id:?}"))?;
        Ok((file, layout, size))
    }

    fn prepare_blob_directory(&self, parent: &Path, publication: &mut Publication) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt as _;
        if publication.directories.insert(parent.to_owned()) {
            match fs::DirBuilder::new().mode(0o700).create(parent) {
                Ok(()) => self.dirty_blob_directory.store(true, Ordering::Relaxed),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let metadata = fs::symlink_metadata(parent)?;
                    ensure!(
                        metadata.is_dir()
                            && metadata.uid() == rustix::process::geteuid().as_raw()
                            && metadata.mode() & 0o022 == 0,
                        "native CAS shard is not owner-controlled"
                    );
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn install_blob(&self, blob: StagedBlob, publication: &mut Publication) -> Result<()> {
        let path = self.physical_blob_path(blob.reference.id, blob.encoding);
        let parent = path.parent().context("invalid blob storage path")?;
        self.prepare_blob_directory(parent, publication)?;
        // An unindexed file can remain after a failed transaction; replace it
        // with verified bytes rather than trusting its name or its length.
        blob.validate_metadata(&fs::symlink_metadata(&blob.path)?)?;
        // A repair may switch encoding only because the indexed payload is
        // unavailable. Unlink the invalid (or orphaned) alternate before
        // installing the new path, so one resident allocation remains.
        self.remove_alternate_blob(blob.reference.id, blob.encoding)?;
        // The sealed private stage already carries its verified content ID.
        // Rename does not change size or modification time.
        let StagedBlob {
            path: staged_path,
            reservation,
            reference,
            ..
        } = blob;
        staged_path.persist(&path)?;
        publication.uncommitted.0.push(path);
        publication
            .checked
            .insert((reference.id, reference.size), true);
        // Keep this reservation until the durable index accounts for the inode.
        publication.reservations.push(reservation);
        Ok(())
    }

    fn sync_publication_directories(&self, directories: &BTreeSet<PathBuf>) -> Result<()> {
        for directory in directories {
            File::open(directory)?.sync_all()?;
        }
        // Every newly created shard name must be durable before its content
        // is indexed. Existing shard entries were synchronized at open or
        // during the publication that created them.
        if self.dirty_blob_directory.load(Ordering::Relaxed) {
            File::open(self.root.join("blobs"))?.sync_all()?;
            self.dirty_blob_directory.store(false, Ordering::Relaxed);
        }
        Ok(())
    }

    fn unlink_blob(&self, id: ContentId) -> Result<PathBuf> {
        let raw = self.physical_blob_path(id, BlobEncoding::Raw);
        let encoded = self.physical_blob_path(id, BlobEncoding::ZstdChunks);
        // Reclaim either representation, including an alternate orphan left
        // by a failed commit. The mutation lock excludes new publication.
        Self::unlink_blob_path(&raw)?;
        Self::unlink_blob_path(&encoded)?;
        Ok(encoded
            .parent()
            .context("invalid blob storage path")?
            .to_owned())
    }

    fn sync_removed_shard(&self, shard: &Path) -> Result<()> {
        // Absence alone is not evidence that an earlier unlink is durable.
        // Retrying after a failed sync must sync again before dropping the
        // pending index entry. If the entire shard is absent, sync its parent.
        match File::open(shard) {
            Ok(directory) => directory.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                File::open(self.root.join("blobs"))?.sync_all()?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    // One directory barrier per affected shard, rather than one per blob.
    // A successful unlink is not a completed reclamation until its shard
    // barrier succeeds. Unrelated failures do not strand healthy members.
    fn reclaim_blobs(
        &self,
        candidates: Vec<(ContentId, u64)>,
    ) -> Result<(Vec<ContentId>, GarbageCollected)> {
        let mut shards = BTreeMap::<PathBuf, Vec<BlobRef>>::new();
        let mut report = GarbageCollected::default();
        for (id, size) in candidates {
            match self.unlink_blob(id) {
                Ok(shard) => shards.entry(shard).or_default().push(BlobRef { id, size }),
                Err(error) => {
                    log::warn!("could not reclaim native content {id:?}: {error:#}");
                    report.failed.push(id);
                }
            }
        }
        let mut completed = Vec::new();
        for (shard, blobs) in shards {
            match self.sync_removed_shard(&shard) {
                Ok(()) => {
                    for blob in blobs {
                        report.logical_bytes = report
                            .logical_bytes
                            .checked_add(blob.size)
                            .context("GC size overflow")?;
                        completed.push(blob.id);
                    }
                }
                Err(error) => {
                    log::warn!(
                        "could not synchronize reclaimed CAS shard {}: {error:#}",
                        shard.display()
                    );
                    report.failed.extend(blobs.into_iter().map(|blob| blob.id));
                }
            }
        }
        report.blobs = u64::try_from(completed.len())?;
        report.failed.sort_unstable();
        Ok((completed, report))
    }

    fn regular_blob_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                ensure!(metadata.is_file(), "invalid CAS migration inode");
                Ok(Some(metadata))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    // One-time conversion of the encoding-only index. Existing immutable
    // content is already admitted: sample its shape without reading payloads.
    fn initialize_blob_layouts(&self) -> Result<()> {
        let write = self.db.begin_write()?;
        if !write
            .list_tables()?
            .any(|table| table.name() == LEGACY_BLOB_LAYOUTS.name())
        {
            return Ok(());
        }
        {
            let previous = write.open_table(LEGACY_BLOB_LAYOUTS)?;
            let mut layouts = write.open_table(BLOB_LAYOUTS)?;
            let legacy_paths = write.open_table(STORE_PATH_FORMAT)?.get(0)?.is_none();
            for entry in previous.iter()? {
                let (id, encoding) = entry?;
                let id = ContentId(*id.value());
                let encoding = BlobEncoding::try_from(encoding.value())?;
                let current = self.physical_blob_path(id, encoding);
                let mut metadata = Self::regular_blob_metadata(&current)?;
                if metadata.is_none() && legacy_paths && encoding == BlobEncoding::Raw {
                    metadata = Self::regular_blob_metadata(
                        &self.physical_blob_path(id, BlobEncoding::ZstdChunks),
                    )?;
                }
                let layout = metadata.as_ref().map_or(
                    BlobLayout {
                        encoding,
                        physical_len: u64::MAX,
                        mtime: (0, 0),
                    },
                    |metadata| BlobLayout::new(encoding, metadata),
                );
                layouts.insert(&id.0, layout.record())?;
            }
        }
        write.delete_table(LEGACY_BLOB_LAYOUTS)?;
        write.commit()?;
        Ok(())
    }

    // One-time, exclusively owned store migration. No runtime fallback
    // probes the old raw path. Persist every renamed shard before marking
    // the format current; a restart during migration resumes the same work.
    fn initialize_physical_paths(&self) -> Result<()> {
        let _mutation = self.lock_mutations()?;
        let write = self.db.begin_write()?;
        {
            let mut format = write.open_table(STORE_PATH_FORMAT)?;
            if let Some(version) = format.get(0)?.map(|value| value.value()) {
                ensure!(version == 1, "unknown native CAS path format");
                return Ok(());
            }
            let blobs = write.open_table(BLOBS)?;
            let layouts = write.open_table(BLOB_LAYOUTS)?;
            let mut shards = BTreeMap::new();
            for entry in layouts.iter()? {
                let (id, encoding) = entry?;
                let Some(size) = blobs.get(id.value())? else {
                    continue;
                };
                let blob = BlobRef {
                    id: ContentId(*id.value()),
                    size: size.value(),
                };
                let encoding = BlobLayout::from_record(encoding.value())?.encoding;
                let current = self.physical_blob_path(blob.id, encoding);
                let shard = current.parent().context("invalid CAS migration path")?;
                let exists = match shards.entry(shard.to_owned()) {
                    std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        let exists = match fs::symlink_metadata(shard) {
                            Ok(metadata) => {
                                ensure!(metadata.is_dir(), "invalid CAS migration shard");
                                true
                            }
                            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                            Err(error) => return Err(error.into()),
                        };
                        *entry.insert(exists)
                    }
                };
                if !exists {
                    continue;
                }
                let current_metadata = Self::regular_blob_metadata(&current)?;
                let metadata = if encoding == BlobEncoding::Raw {
                    let legacy = self.physical_blob_path(blob.id, BlobEncoding::ZstdChunks);
                    let legacy_metadata = Self::regular_blob_metadata(&legacy)?;
                    ensure!(
                        legacy_metadata.is_none() || current_metadata.is_none(),
                        "ambiguous raw CAS path during exclusive migration"
                    );
                    if legacy_metadata.is_some() {
                        fs::rename(&legacy, &current)?;
                    }
                    legacy_metadata.or(current_metadata)
                } else {
                    current_metadata
                };
                let Some(metadata) = metadata else {
                    continue;
                };
                // The old layout could have a different representation at
                // this path. Verify every migrated raw blob; an encoded
                // index could falsely accept a raw replacement only when
                // its physical length equals the indexed logical length.
                if encoding == BlobEncoding::Raw || metadata.len() == blob.size {
                    self.verify_legacy_blob(&layouts, blob, &current)?;
                }
            }
            // The previous attempt may already have removed the last
            // invalid name before its directory sync failed. Synchronize
            // every affected existing shard, including now-empty ones,
            // before recording completion of the migration.
            for (shard, exists) in shards {
                if exists {
                    File::open(shard)?.sync_all()?;
                }
            }
            File::open(self.root.join("blobs"))?.sync_all()?;
            format.insert(0, 1)?;
        }
        write.commit()?;
        Ok(())
    }

    // The historical namespace could contain cross-encoding collisions.
    // Only that one-time migration needs to check an already indexed hash.
    fn verify_legacy_blob(
        &self,
        layouts: &impl ReadableTable<&'static [u8; 32], LayoutRecord>,
        blob: BlobRef,
        path: &Path,
    ) -> Result<()> {
        let valid = match self.open_checked_reader(layouts, blob.id, blob.size)? {
            Some((reader, _)) => match reader.copy_verified_to(blob, io::sink()) {
                Ok(()) => true,
                Err(error)
                    if error.is::<crate::BlobIntegrityError>()
                        || error
                            .downcast_ref::<io::Error>()
                            .is_some_and(blob_codec::is_invalid_blob_payload) =>
                {
                    false
                }
                Err(error) => return Err(error),
            },
            None => false,
        };
        if !valid {
            Self::unlink_blob_path(path)?;
            log::warn!("discarding invalid legacy CAS representation {:?}", blob.id);
        }
        Ok(())
    }

    fn recover_blob_files(
        &self,
        resident: &mut BTreeMap<ContentId, (BlobEncoding, u64)>,
        stale_shards: &[bool; 256],
    ) -> Result<()> {
        for shard in fs::read_dir(self.root.join("blobs"))? {
            let shard = shard?;
            ensure!(shard.file_type()?.is_dir(), "invalid blob shard");
            let prefix = shard.file_name();
            let prefix = prefix.to_str().context("invalid blob shard name")?;
            ensure!(prefix.len() == 2, "invalid blob shard name");
            let shard_index = usize::from(u8::from_str_radix(prefix, 16)?);
            let mut removed = false;
            for entry in fs::read_dir(shard.path())? {
                let entry = entry?;
                let suffix = entry.file_name();
                let suffix = suffix.to_str().context("invalid blob file name")?;
                let (suffix, encoding) = suffix
                    .strip_suffix(".raw")
                    .map_or((suffix, BlobEncoding::ZstdChunks), |suffix| {
                        (suffix, BlobEncoding::Raw)
                    });
                let id =
                    ContentId(*blake3::Hash::from_hex(format!("{prefix}{suffix}"))?.as_bytes());
                ensure!(
                    entry.file_type()?.is_file()
                        && entry.path() == self.physical_blob_path(id, encoding),
                    "invalid blob file"
                );
                match resident.get_mut(&id) {
                    Some((selected, allocated)) if *selected == encoding => {
                        *allocated = allocation::measure(&entry.path())?;
                    }
                    _ => {
                        fs::remove_file(entry.path())?;
                        removed = true;
                    }
                }
            }
            // A previous process may have unlinked a pending blob without
            // successfully syncing its shard. Recovery must make those
            // deletions durable too, even if the scan finds no orphan files.
            if removed || stale_shards[shard_index] {
                File::open(shard.path())?.sync_all()?;
            }
        }
        Ok(())
    }

    fn recover_orphans(&self) -> Result<()> {
        // Only run at open, while the exclusive database lock prevents a
        // second live store from staging or publishing files.
        for entry in fs::read_dir(self.root.join("staging"))? {
            remove_transient_tree(&entry?.path())?;
        }
        let read = self.db.begin_read()?;
        let blobs = read.open_table(BLOBS)?;
        let layouts = read.open_table(BLOB_LAYOUTS)?;
        if !blobs.is_empty()? {
            self.allocation_policy.settle_recovery()?;
        }
        // Merge both digest-ordered indexes once. The inventory owns the
        // selected encoding and measured allocation; missing live inodes
        // intentionally retain their logical index entry with zero blocks.
        let mut resident = BTreeMap::new();
        let mut stale_layouts = Vec::new();
        let mut stale_shards = [false; 256];
        let mut live = blobs.iter()?;
        let mut next = || -> Result<Option<ContentId>> {
            Ok(live
                .next()
                .transpose()?
                .map(|(id, _)| ContentId(*id.value())))
        };
        let mut current = next()?;
        for entry in layouts.iter()? {
            let (id, layout) = entry?;
            let id = ContentId(*id.value());
            ensure!(
                current.is_none_or(|live| live >= id),
                "missing indexed physical encoding for {current:?}"
            );
            if current == Some(id) {
                resident.insert(id, (BlobLayout::from_record(layout.value())?.encoding, 0));
                current = next()?;
            } else {
                stale_shards[usize::from(id.0[0])] = true;
                stale_layouts.push(id.0);
            }
        }
        ensure!(
            current.is_none(),
            "missing indexed physical encoding for {current:?}"
        );
        drop(live);
        self.recover_blob_files(&mut resident, &stale_shards)?;
        // A stale layout can refer to an entirely absent shard. Persist
        // that namespace observation before retiring its pending deletion.
        if !stale_layouts.is_empty() {
            File::open(self.root.join("blobs"))?.sync_all()?;
        }
        // Pending deletions are all unreferenced, and no readers or uploads
        // can survive a process restart. The scan above removed their files.
        drop(layouts);
        drop(blobs);
        drop(read);
        let write = self.db.begin_write()?;
        {
            let read = self.db.begin_read()?;
            let mut allocations = allocation::Ledger::open(&write)?;
            regret::recover_pending(&read, &write, &allocations, self.demand_generation)?;
            allocations.recover_live(
                resident
                    .iter()
                    .map(|(&id, &(_, allocated))| (id, allocated)),
            )?;
            let mut layouts = write.open_table(BLOB_LAYOUTS)?;
            for id in stale_layouts {
                layouts.remove(&id)?;
            }
            // Pending GC and interrupted older recovery have no surviving
            // leases. Retire demand and admission history with the content.
            for kind in space::DemandKind::ALL {
                prune_blob_observations(&write, &resident, kind.table())?;
            }
            prune_blob_observations(&write, &resident, BLOB_BIRTH)?;
            prune_retention_hints(&write, &resident)?;
            let mut pending = write.open_table(PENDING_DELETIONS)?;
            pending.retain(|_, _| false)?;
            let mut accounting = write.open_table(ACCOUNTING)?;
            accounting.insert(PENDING_BYTES, 0)?;
        }
        write.commit()?;
        Ok(())
    }
}

// Read the same durable observations for worker recovery and offline audit.
// The live store always requires every current table; the audit explicitly
// enumerates the tables present in its snapshot.
fn read_usage_records(
    read: &ReadTransaction,
    kinds: &[space::DemandKind],
) -> Result<BTreeMap<space::UsageRoot, space::UsageRecord>> {
    let mut usage = BTreeMap::new();
    for entry in read.open_table(USAGE)?.iter()? {
        let (key, value) = entry?;
        let root = space::UsageRoot::from_key(*key.value())?;
        let record: space::UsageRecord = encoding().decode(value.value())?;
        usage.insert(root, record);
    }
    let live = read.open_table(BLOBS)?;
    for &kind in kinds {
        for entry in read.open_table(kind.table())?.iter()? {
            let (id, value) = entry?;
            if live.get(id.value())?.is_some() {
                usage.insert(
                    space::UsageRoot::Blob(ContentId(*id.value()), kind),
                    decode_demand(value.value())?,
                );
            }
        }
    }
    // Old snapshots need no migration of their content or access counters.
    // Missing policy observations use the same estimate as a new record.
    let hints = match read.open_table(RETENTION_HINTS) {
        Ok(table) => Some(table),
        Err(redb::TableError::TableDoesNotExist(_)) => None,
        Err(error) => return Err(error.into()),
    };
    for (root, record) in &mut usage {
        if let Some((heat, cost)) = hints
            .as_ref()
            .map(|table| table.get(&root.key()))
            .transpose()?
            .flatten()
            .map(|value| value.value())
        {
            record.recent_hits_q16 = heat;
            record.regeneration_ms = cost;
        } else {
            record.recent_hits_q16 = record.prior_heat();
        }
    }
    Ok(usage)
}

fn decode_demand(value: &[u8]) -> Result<space::UsageRecord> {
    let (mut record, generation): (space::UsageRecord, u64) = encoding().decode(value)?;
    record.demand_generation = generation;
    Ok(record)
}

fn prune_retention_hints(
    write: &WriteTransaction,
    live: &BTreeMap<ContentId, (BlobEncoding, u64)>,
) -> Result<()> {
    write.open_table(RETENTION_HINTS)?.retain(|key, _| {
        key[0] < 2 || live.contains_key(&ContentId(std::array::from_fn(|i| key[i + 1])))
    })?;
    Ok(())
}

fn forget_blob_observations(write: &WriteTransaction, completed: &[ContentId]) -> Result<()> {
    let mut demand = write.open_table(BLOB_DEMAND)?;
    let mut delivery = write.open_table(BLOB_DELIVERY)?;
    let mut hints = write.open_table(RETENTION_HINTS)?;
    let mut birth = write.open_table(BLOB_BIRTH)?;
    for id in completed {
        demand.remove(&id.0)?;
        delivery.remove(&id.0)?;
        birth.remove(&id.0)?;
        for kind in space::DemandKind::ALL {
            hints.remove(&space::UsageRoot::Blob(*id, kind).key())?;
        }
    }
    Ok(())
}

fn prune_blob_observations<V: redb::Value + 'static>(
    write: &redb::WriteTransaction,
    live: &BTreeMap<ContentId, (BlobEncoding, u64)>,
    table: TableDefinition<'static, &'static [u8; 32], V>,
) -> Result<()> {
    write
        .open_table(table)?
        .retain(|id, _| live.contains_key(&ContentId(*id)))?;
    Ok(())
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Only the final Arc owner can reach this point. An orderly worker
        // shutdown persists recent popularity even inside the flush interval.
        let result = self
            .pins
            .get_mut()
            .map_err(|_| anyhow!("native usage mutex poisoned at shutdown"))
            .and_then(|pins| persist_usage(&self.db, &pins.usage_snapshot()));
        if let Err(error) = result {
            log::error!("could not persist native usage on shutdown: {error:#}");
        }
    }
}

#[cfg(target_os = "linux")]
mod resident;

/// Single-owner, durable action index and content-addressed file storage.
/// Blocking storage operations belong on an I/O executor rather than the
/// scheduler's asynchronous control loop.
#[derive(Clone)]
pub struct NativeStore {
    inner: Arc<Inner>,
    #[cfg(target_os = "linux")]
    resident: Arc<resident::ResidentRuntime>,
}

fn index_requires_restart(db: &Database) -> bool {
    matches!(
        db.try_begin_write(),
        Err(redb::TransactionError::Storage(
            redb::StorageError::PreviousIo
        ))
    )
}

impl NativeStore {
    /// Canonical directory owned by this store.
    #[must_use = "the root identifies the store directory"]
    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    /// Whether redb has latched a previous I/O failure and requires reopening.
    ///
    /// The nonblocking write entry point checks the latched error even when
    /// another writer owns the transaction slot. Ordinary contention is not
    /// a failed index. Call after a maintenance error, not on the hot path.
    #[must_use = "a latched I/O failure requires supervised reopening"]
    pub fn index_requires_restart(&self) -> bool {
        index_requires_restart(&self.inner.db)
    }

    /// The single admission and eviction policy for all clones.
    #[must_use = "the policy controls admission and eviction"]
    pub fn managed_space_policy(&self) -> Option<SpacePolicy> {
        self.inner.space_policy
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn resident_recipe(
        &self,
        root: &crate::ExecutionRoot,
        inputs: &BTreeMap<crate::TreeId, Arc<trees::TreeLease>>,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<Arc<trees::TreeLease>> {
        self.resident.recipe(self, root, inputs, check)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn mount_tree_protected(
        &self,
        max_overlays: usize,
        lease: impl Into<Arc<trees::TreeLease>>,
        parent: &Path,
        protected: &[PathBuf],
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<trees::MountedTree> {
        self.mount_tree_protected_observed(
            max_overlays,
            lease,
            parent,
            protected,
            (check, &mut |_| {}),
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn mount_tree_protected_observed(
        &self,
        max_overlays: usize,
        lease: impl Into<Arc<trees::TreeLease>>,
        parent: &Path,
        protected: &[PathBuf],
        observation: (
            &mut crate::Checkpoint<'_>,
            &mut dyn FnMut(crate::ExecutionPhase),
        ),
    ) -> Result<trees::MountedTree> {
        let lease = lease.into();
        ensure!(
            lease.belongs_to(self),
            "native mount lease belongs to another store"
        );
        self.resident.mount(
            max_overlays,
            lease,
            &self.inner.root.join("mounts"),
            parent,
            protected,
            observation,
        )
    }

    #[cfg(target_os = "linux")]
    fn drop_idle_views(&self, only: Option<crate::TreeId>) -> Result<()> {
        self.resident.drop_idle(only)?;
        if only.is_none() {
            self.inner.decoded_spools.drop_idle()?;
        }
        Ok(())
    }

    /// Open or initialize an exclusive store and recover unreferenced files.
    ///
    /// # Errors
    /// Returns an error for filesystem, database or recovery failures, including
    /// when another live process owns this directory.
    pub fn open(root: &Path) -> Result<Self> {
        Self::open_inner(root, root, None, crate::RESULT_EPOCH)
    }

    /// Detach abandoned native FUSE views during stopped-store ownership
    /// migration. Unlike opening a store, this does not create, recover or
    /// mutate the persistent index or content. The directory lock excludes
    /// a live worker, including one running outside the service manager.
    ///
    /// # Errors
    /// Returns an error if the directory is unsafe, a live store owns it,
    /// or one of its abandoned native FUSE views cannot be detached.
    #[cfg(target_os = "linux")]
    pub fn detach_stopped_views(root: &Path) -> Result<()> {
        ensure!(
            root.is_absolute() && root.parent().is_some() && root.canonicalize()? == root,
            "stopped native store requires a dedicated canonical directory"
        );
        let root_metadata = fs::symlink_metadata(root)?;
        ensure!(
            root_metadata.is_dir() && root_metadata.mode() & 0o022 == 0,
            "native store root is not owner-controlled"
        );
        let _lock = RootLock::acquire(root)?;
        let mounts = root.join("mounts");
        let metadata = fs::symlink_metadata(&mounts)?;
        ensure!(
            metadata.is_dir()
                && metadata.uid() == root_metadata.uid()
                && metadata.mode() & 0o022 == 0
                && mounts.canonicalize()? == mounts,
            "native mount directory is not owner-controlled"
        );
        detach_orphan_fuse_mounts(&mounts)
    }

    fn load_usage(db: &Database) -> Result<Pins> {
        let read = db.begin_read()?;
        Ok(Pins {
            usage: read_usage_records(&read, &space::DemandKind::ALL)?,
            ..Pins::default()
        })
    }

    fn owned_directory(path: &Path) -> Result<PathBuf> {
        fs::create_dir_all(path)?;
        let path = fs::canonicalize(path)?;
        let metadata = fs::metadata(&path)?;
        ensure!(
            metadata.is_dir()
                && metadata.uid() == rustix::process::geteuid().as_raw()
                && metadata.mode() & 0o022 == 0,
            "native store directory must be owned by the service and not writable by others: {}",
            path.display()
        );
        Ok(path)
    }

    fn bind_index(db: &Database, root: &Path) -> Result<()> {
        // Bind a relocated index to its actual content root before touching
        // staging or mounts. An accidental association must not collect
        // another store's blobs as orphans.
        let write = db.begin_write()?;
        {
            let mut binding = write.open_table(STORE_ROOT)?;
            let previous = binding.get(0)?.map(|value| value.value().to_vec());
            let identity = root.as_os_str().as_bytes();
            if let Some(previous) = previous {
                ensure!(
                    previous == identity,
                    "native index belongs to a different content root"
                );
            } else {
                binding.insert(0, identity)?;
            }
        }
        write.commit()?;
        Ok(())
    }

    // The store root and database are already exclusively locked. Clearing
    // all index tables and setting the new epoch is one durable transaction.
    // If initialization or physical orphan recovery is interrupted, the next
    // open sees the new empty index and completes recovery before admission.
    fn initialize_epoch(db: &Database, requested: Option<u64>) -> Result<()> {
        let write = db.begin_write()?;
        let (previous, previous_codec) = {
            let state = write.open_table(STORE_EPOCH)?;
            (
                state.get(0)?.map(|value| value.value()),
                state.get(1)?.map(|value| value.value()),
            )
        };
        let epoch = requested.or(previous).unwrap_or(1);
        ensure!(epoch != 0, "native store epoch must be nonzero");
        if previous == Some(epoch) && previous_codec == Some(STORE_CODEC_EPOCH) {
            return Ok(());
        }
        let tables = write.list_tables()?.collect::<Vec<_>>();
        let multimaps = write.list_multimap_tables()?.collect::<Vec<_>>();
        for table in tables {
            if table.name() != STORE_ROOT.name() && table.name() != STORE_EPOCH.name() {
                write.delete_table(table)?;
            }
        }
        for table in multimaps {
            write.delete_multimap_table(table)?;
        }
        {
            let mut state = write.open_table(STORE_EPOCH)?;
            state.insert(0, epoch)?;
            state.insert(1, STORE_CODEC_EPOCH)?;
            state.remove(RESULT_EPOCH_KEY)?;
            state.remove(DEMAND_EPOCH_START_KEY)?;
            state.remove(DEMAND_GENERATION_KEY)?;
        }
        write.commit()?;
        log::info!(
            "native cache epoch changed from {previous:?}/{previous_codec:?} to {epoch}/{STORE_CODEC_EPOCH}; cleared index"
        );
        Ok(())
    }

    fn initialize_index(db: &Database) -> Result<()> {
        let write = db.begin_write()?;
        write.open_table(ACTIONS)?;
        history::initialize(&write, history::HistoryKind::Worker)?;
        #[cfg(target_os = "linux")]
        incremental::initialize(&write)?;
        write.open_table(RESULTS)?;
        trees::initialize_records(&write)?;
        write.open_table(PACKAGES)?;
        write.open_table(PACKAGE_ORIGINS)?;
        write.open_multimap_table(TREE_PACKAGES)?;
        write.open_multimap_table(BLOB_PACKAGES)?;
        write.open_table(BLOBS)?;
        // The old action-key counters cannot represent alias-independent
        // result reuse. Discard only those advisory counters, never payloads.
        write.delete_table(TableDefinition::<&[u8; 33], &[u8]>::new("usage_v1"))?;
        write.open_table(USAGE)?;
        write.open_table(RETENTION_HINTS)?;
        for kind in space::DemandKind::ALL {
            write.open_table(kind.table())?;
        }
        write.open_table(BLOB_BIRTH)?;
        regret::initialize(&write, space::now_ms())?;
        write.open_table(BLOB_LAYOUTS)?;
        // Retire obsolete digest attestations. No resident read or write
        // uses them, and removing these tables does not discard content.
        for table in ["blob_verified_versions_v1", "blob_verified_versions_v2"] {
            write.delete_table(TableDefinition::<&[u8; 32], &[u8]>::new(table))?;
        }
        write.open_multimap_table(RESULT_ACTIONS)?;
        write.open_multimap_table(BLOB_ROOTS)?;
        duplicate_results::initialize(&write, history::HistoryKind::Worker, true)?;
        write.open_table(PENDING_DELETIONS)?;
        {
            let mut accounting = write.open_table(ACCOUNTING)?;
            if accounting.get(LIVE_BYTES)?.is_none() {
                accounting.insert(LIVE_BYTES, 0)?;
            }
            if accounting.get(PENDING_BYTES)?.is_none() {
                accounting.insert(PENDING_BYTES, 0)?;
            }
        }
        write.commit()?;
        Ok(())
    }

    // Called with exclusive ownership, before any leases or background tasks
    // exist. The epoch and every retired reverse reference commit together.
    fn initialize_result_epoch(
        write: &WriteTransaction,
        epoch: u64,
        kind: history::HistoryKind,
        retire: impl FnOnce(&WriteTransaction) -> Result<()>,
    ) -> Result<()> {
        ensure!(epoch > 0, "invalid result identity epoch");
        let previous = write
            .open_table(STORE_EPOCH)?
            .get(RESULT_EPOCH_KEY)?
            .map(|value| value.value());
        let changed = previous != Some(epoch);
        if changed {
            retire(write)?;
            history::reset(write, kind)?;
            duplicate_results::reset(write, kind)?;
            log::info!(
                "native result identity epoch {previous:?} -> {epoch}; retired result indexes"
            );
        }
        let mut state = write.open_table(STORE_EPOCH)?;
        let generation = state.get(DEMAND_GENERATION_KEY)?.map(|value| value.value());
        // Wall-clock timestamps describe the observation window but do not
        // determine membership: clocks can move backward and epochs can roll back.
        if changed || generation.is_none() {
            state.insert(
                DEMAND_GENERATION_KEY,
                generation
                    .unwrap_or(0)
                    .checked_add(1)
                    .context("demand generation overflow")?,
            )?;
            state.insert(DEMAND_EPOCH_START_KEY, space::now_ms())?;
        }
        state.insert(RESULT_EPOCH_KEY, epoch)?;
        Ok(())
    }

    fn initialize_worker_result_epoch(db: &Database, result_epoch: u64) -> Result<u64> {
        let write = db.begin_write()?;
        Self::initialize_result_epoch(
            &write,
            result_epoch,
            history::HistoryKind::Worker,
            Self::retire_worker_results,
        )?;
        let demand_generation = write
            .open_table(STORE_EPOCH)?
            .get(DEMAND_GENERATION_KEY)?
            .context("missing demand generation")?
            .value();
        write.commit()?;
        Ok(demand_generation)
    }

    fn retire_worker_results(write: &WriteTransaction) -> Result<()> {
        {
            let results = write.open_table(RESULTS)?;
            for entry in results.iter()? {
                let (id, value) = entry?;
                let manifest: ResultManifest = encoding().decode(value.value())?;
                ensure!(
                    manifest.id()?.0 == *id.value(),
                    "invalid indexed result manifest"
                );
                // Shared input trees and package roots keep their content;
                // only exclusively result-owned bytes become pending GC.
                Self::detach_blobs(
                    write,
                    id.value(),
                    manifest.blobs()?,
                    &mut space::ReclamationChanges::default(),
                )?;
            }
        }
        write.open_table(ACTIONS)?.retain(|_, _| false)?;
        write.open_table(RESULTS)?.retain(|_, _| false)?;
        write.delete_multimap_table(RESULT_ACTIONS)?;
        write.open_multimap_table(RESULT_ACTIONS)?;
        write.open_table(USAGE)?.retain(|key, _| key[0] != 0)?;
        write
            .open_table(RETENTION_HINTS)?
            .retain(|key, _| key[0] != 0)?;
        Ok(())
    }

    fn initialize_content_directories(root: &Path) -> Result<()> {
        for name in ["staging", "blobs", "mounts"] {
            let path = root.join(name);
            fs::create_dir_all(&path)?;
            let metadata = fs::symlink_metadata(&path)?;
            ensure!(
                metadata.is_dir()
                    && metadata.uid() == rustix::process::geteuid().as_raw()
                    && metadata.mode() & 0o022 == 0,
                "native store directory is not owner-controlled: {}",
                path.display()
            );
            if name == "staging" || name == "mounts" {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
            }
        }
        clean_orphan_mounts(&root.join("mounts"))?;
        File::open(root.join("blobs"))?.sync_all()?;
        File::open(root)?.sync_all()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn decoded_spools(
        scratch: &Path,
        policy: Option<SpacePolicy>,
    ) -> Result<crate::content_spool::Cache> {
        use crate::content_spool::{Cache, ContentLane, Limits};
        Cache::new(
            scratch,
            Limits::for_store(scratch, policy)?,
            ContentLane::new(1),
        )
    }

    fn open_inner(
        root: &Path,
        index_directory: &Path,
        managed: Option<(SpacePolicy, u64)>,
        result_epoch: u64,
    ) -> Result<Self> {
        let root = Self::owned_directory(root)?;
        let root_lock = RootLock::acquire(&root)?;
        let index_directory = Self::owned_directory(index_directory)?;
        ensure!(
            index_directory == root || !index_directory.starts_with(&root),
            "native index directory must be the store root or outside the content store"
        );
        if index_directory != root {
            ensure!(
                !root.join("index.redb").try_exists()?,
                "native index still exists in the content store; migrate it offline before opening"
            );
        }
        let index = index_directory.join("index.redb");
        match fs::symlink_metadata(&index) {
            Ok(metadata) => ensure!(metadata.is_file(), "native index is not a regular file"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                ensure!(
                    fs::read_dir(&root)?.next().is_none(),
                    "native store must start in an empty directory"
                );
            }
            Err(error) => return Err(error.into()),
        }
        let db = Database::builder()
            .set_cache_size(INDEX_PAGE_CACHE_BYTES)
            .create(index)?;
        log::info!("native index page cache budget: {INDEX_PAGE_CACHE_BYTES} bytes");
        Self::bind_index(&db, &root)?;
        let space_policy = managed.map(|(policy, _)| policy);
        Self::initialize_content_directories(&root)?;
        if index_directory != root {
            File::open(&index_directory)?.sync_all()?;
        }
        // Validate the physical directories before changing durable cache state.
        Self::initialize_epoch(&db, managed.map(|(_, epoch)| epoch))?;
        Self::initialize_index(&db)?;
        let demand_generation = Self::initialize_worker_result_epoch(&db, result_epoch)?;
        let pins = Self::load_usage(&db)?;
        let result_history_limit = history::configured_limit(&db)?;
        let allocation_policy = allocation::AllocationPolicy::new(&root.join("staging"))?;
        let physical_encoding = physical_encoding_for(&root.join("staging"))?;
        #[cfg(target_os = "linux")]
        let decoded_spools = Self::decoded_spools(&root.join("staging"), space_policy)?;
        #[cfg(target_os = "linux")]
        let incremental_generation = AtomicU64::new(incremental::generation(&db)?);
        #[cfg(target_os = "linux")]
        let incremental_incarnation = incremental::incarnation(&db)?;
        #[cfg(target_os = "linux")]
        let incremental_announcements_pending =
            AtomicBool::new(incremental::has_announcements(&db)?);
        #[cfg(target_os = "linux")]
        let incremental_retirement_pending = AtomicBool::new(incremental::has_retired(&db)?);
        let inner = Arc::new(Inner {
            root,
            db,
            _root_lock: root_lock,
            mutations: Mutex::new(()),
            dirty_blob_directory: AtomicBool::new(false),
            pins: Mutex::new(pins),
            package_imports: Mutex::new(BTreeSet::new()),
            package_changes: tokio::sync::watch::Sender::new(()),
            tree_slots: trees::TreeSlots::default(),
            publication_queue: commit_queue::PublicationQueue::default(),
            publications: publications::PublicationWaits::default(),
            space_policy,
            allocation_policy,
            physical_encoding,
            #[cfg(target_os = "linux")]
            decoded_spools,
            deferred_allocations: Mutex::default(),
            space: Mutex::default(),
            space_maintenance: Mutex::default(),
            reclamation: Mutex::default(),
            reclamation_changes: space::ReclamationJournal::default(),
            demand_generation,
            space_wakeup: tokio::sync::Notify::new(),
            #[cfg(target_os = "linux")]
            incremental_generation,
            #[cfg(target_os = "linux")]
            incremental_incarnation,
            #[cfg(target_os = "linux")]
            incremental_announcements_pending,
            #[cfg(target_os = "linux")]
            incremental_retirement_pending,
            space_released: space::SpaceReleases::default(),
            result_history_limit: AtomicU64::new(result_history_limit),
            #[cfg(test)]
            reservation_observation: reservation_observation::Observation::default(),
        });
        inner.initialize_blob_layouts()?;
        inner.initialize_physical_paths()?;
        inner.recover_orphans()?;
        // Recovery retires pending observation rows before any reader can acquire a lease.
        Ok(Self {
            inner,
            #[cfg(target_os = "linux")]
            resident: Arc::new(resident::ResidentRuntime::default()),
        })
    }

    /// Prefer ordinary files on ZFS, where compression and shared execution
    /// backing belong to the filesystem. Other stores retain compressed
    /// cold content. Wire encoding is selected independently.
    #[must_use = "use this store's physical encoding for staging"]
    pub fn physical_encoding(&self) -> BlobEncoding {
        self.inner.physical_encoding
    }

    /// Claim a dedicated worker scratch directory and remove abandoned private
    /// views from the previous process. The returned descriptor holds the
    /// directory lock for the entire worker lifetime.
    ///
    /// # Errors
    /// Returns an error for an unsafe, occupied or invalid scratch directory.
    #[cfg(target_os = "linux")]
    pub fn claim_execution_scratch(&self, scratch: &Path) -> Result<File> {
        fs::create_dir_all(scratch)?;
        let scratch = fs::canonicalize(scratch)?;
        let metadata = fs::metadata(&scratch)?;
        ensure!(
            metadata.uid() == rustix::process::geteuid().as_raw()
                && metadata.mode() & 0o022 == 0
                && scratch != self.inner.root
                && !self.inner.root.starts_with(&scratch)
                && !scratch.starts_with(&self.inner.root),
            "native execution scratch must be a dedicated owner-controlled directory outside the store"
        );
        let lock = File::open(&scratch)?;
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .context("native execution scratch already owned or cannot be locked")?;
        for entry in fs::read_dir(&scratch)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.as_bytes().starts_with(b"build-mutable-") {
                remove_transient_tree(&entry.path())?;
            }
        }
        Ok(lock)
    }

    /// Stage generated content in the store's physical representation.
    /// # Errors
    /// Returns an error if the stream or filesystem fails.
    pub fn stage(&self, reader: impl Read) -> Result<StagedBlob> {
        space::StageBudget::new(self).stage_content(reader, None)
    }

    /// Verify incoming physical content and retain the store's physical representation.
    /// The incoming wire representation is independent of the local store.
    /// Logical IDs are always checked against decoded bytes.
    ///
    /// # Errors
    /// Returns an error for corruption, truncation or unexpected content.
    pub fn stage_expected_physical(
        &self,
        expected: BlobRef,
        encoding: BlobEncoding,
        reader: impl Read,
    ) -> Result<StagedBlob> {
        let mut stage = self.seal_expected_physical(expected, encoding, reader)?;
        stage.admit_standalone(self).context(BlobDestinationError)?;
        Ok(stage)
    }

    /// Verify and seal physical input while retaining only its staging charge.
    /// The acquisition flight owns resident admission and publication.
    /// # Errors
    /// Returns an error for corruption, truncation or staging I/O failure.
    pub fn seal_expected_physical(
        &self,
        expected: BlobRef,
        encoding: BlobEncoding,
        reader: impl Read,
    ) -> Result<StagedBlob> {
        let mut stager = self.prepare_physical(expected, encoding)?;
        stager.read_from(reader)?;
        stager.finish()
    }

    /// Reserve filesystem headroom and begin incremental verified physical ingestion.
    ///
    /// # Errors
    /// Returns an error for invalid metadata or insufficient storage.
    pub fn prepare_physical(
        &self,
        expected: BlobRef,
        encoding: BlobEncoding,
    ) -> Result<PhysicalStager> {
        let reservation = self
            .reserve_transfer(
                self.staging_forecast(expected.size, self.physical_encoding())
                    .context(BlobDestinationError)?,
            )
            .context(BlobDestinationError)?;
        let mut stager = self
            .prepare_physical_reserved(expected, encoding, reservation)
            .context(BlobDestinationError)?;
        stager.shared_reservation = false;
        Ok(stager)
    }

    pub(crate) fn staging_forecast(&self, size: u64, encoding: BlobEncoding) -> Result<u64> {
        self.inner.allocation_policy.forecast(size, encoding)
    }

    pub(crate) fn reserve_transfer(&self, bytes: u64) -> Result<space::StagingReservation> {
        Ok(self.reserve_staging(bytes)?.finish_forecast())
    }

    pub(crate) fn prepare_physical_reserved(
        &self,
        expected: BlobRef,
        encoding: BlobEncoding,
        reservation: space::StagingReservation,
    ) -> Result<PhysicalStager> {
        let (file, path) = NamedTempFile::new_in(self.inner.root.join("staging"))?.into_parts();
        let write = self.track_staging_write(
            &path,
            self.staging_forecast(expected.size, self.physical_encoding())?,
        )?;
        let mut written = 0;
        let ingest = blob_codec::BlobIngest::new(
            &mut StagingWriter {
                file: &file,
                offset: &mut written,
            },
            expected,
            encoding,
            self.physical_encoding(),
        )?;
        Ok(PhysicalStager {
            store: self.clone(),
            file: Arc::new(file),
            path,
            written,
            reservation,
            shared_reservation: true,
            write,
            state: PhysicalStageState::Receiving(Box::new(ingest)),
            encoded: Vec::new(),
            expected,
        })
    }

    /// Stage an advertised blob, rejecting short, long or wrong-content streams.
    /// The length bounds the amount read even if the sender never ends input.
    ///
    /// # Errors
    /// Returns an error for an invalid stream, digest/length mismatch or I/O failure.
    pub fn stage_expected(&self, expected: BlobRef, reader: impl Read) -> Result<StagedBlob> {
        self.reserve_staging(self.staging_forecast(expected.size, self.physical_encoding())?)?
            .stage_expected(expected, reader)
    }

    pub(crate) fn prepare_content_admission<'a>(
        &self,
        existing: &'a mut UploadReservation,
    ) -> Result<ContentAdmission<'a>> {
        ensure!(
            Arc::ptr_eq(&existing.inner, &self.inner),
            "foreign upload reservation"
        );
        let candidates = existing
            .missing
            .iter()
            .map(|blob| (blob.id, blob.size))
            .collect();
        let duplicates = self.reserve_blobs(&candidates)?;
        let ids = || {
            existing
                .reserved
                .iter()
                .chain(&duplicates.reserved)
                .copied()
        };
        let unsettled = self.inner.has_unsettled(ids())?;
        // Both sets are disjoint: only previously missing members were
        // reconsidered. Use one allocation-index snapshot for the closure.
        let read = self.inner.db.begin_read()?;
        let allocations = allocation::allocated(&read)?;
        let allocated = ids().try_fold(0_u64, |sum, id| {
            let bytes = allocations
                .get(&id.0)?
                .context("missing pinned allocation")?
                .value();
            sum.checked_add(bytes).context("pinned allocation overflow")
        })?;
        drop(allocations);
        drop(read);
        Ok(ContentAdmission {
            existing,
            duplicates,
            allocated,
            unsettled,
        })
    }

    /// Reserve already present content during missing-blob negotiation.
    /// Uploads can wait outside the mutation lock while eviction defers
    /// deletion of their reserved content.
    ///
    /// # Errors
    /// Returns an error for malformed manifests, inconsistent metadata or I/O.
    pub fn reserve_upload(&self, manifest: &ResultManifest) -> Result<UploadReservation> {
        self.reserve_blobs(&manifest.blobs()?)
    }

    /// Pin the existing portion of an exact input closure, regardless of which
    /// local tree or result currently references the content.
    ///
    /// # Errors
    /// Returns an error for inconsistent lengths or storage failure.
    pub fn reserve_blobs(&self, blobs: &BTreeMap<ContentId, u64>) -> Result<UploadReservation> {
        #[cfg(test)]
        self.inner.reservation_observation.call();
        if blobs.is_empty() {
            return Ok(UploadReservation {
                inner: Arc::clone(&self.inner),
                reserved: Vec::new(),
                missing: Vec::new(),
            });
        }
        let mut reservation = self.pin_indexed_blobs(blobs)?;
        #[cfg(test)]
        self.inner.reservation_observation.pause()?;
        let read = self.inner.db.begin_read()?;
        let layouts = read.open_table(BLOB_LAYOUTS)?;
        let mut unavailable = Vec::new();
        for &id in &reservation.reserved {
            let size = blobs[&id];
            if !self.inner.blob_present(&layouts, id, size)? {
                unavailable.push(id);
                reservation.missing.push(BlobRef { id, size });
            }
        }
        if !unavailable.is_empty() {
            let mut pins = self.inner.lock_pins()?;
            for id in &unavailable {
                pins.release_blob(id);
            }
            drop(pins);
            reservation
                .reserved
                .retain(|id| unavailable.binary_search(id).is_err());
            reservation.missing.sort_unstable_by_key(|blob| blob.id);
        }
        Ok(reservation)
    }

    /// Recheck only the missing members of a live upload reservation.
    /// Previously acquired immutable content remains pinned throughout.
    ///
    /// # Errors
    /// Foreign reservation, inconsistent lengths or storage failure.
    pub async fn refresh_upload(
        &self,
        mut reservation: UploadReservation,
    ) -> Result<UploadReservation> {
        ensure!(
            Arc::ptr_eq(&self.inner, &reservation.inner),
            "reservation store mismatch"
        );
        if reservation.missing.is_empty() {
            return Ok(reservation);
        }
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let candidates = reservation
                .missing
                .iter()
                .map(|blob| (blob.id, blob.size))
                .collect();
            let mut newly_resident = store.reserve_blobs(&candidates)?;
            // The candidates were disjoint from the existing pins. Transfer
            // their ownership without repinning, sorting or scanning that set.
            reservation.reserved.append(&mut newly_resident.reserved);
            reservation.missing = std::mem::take(&mut newly_resident.missing);
            Ok(reservation)
        })
        .await?
    }

    fn pin_indexed_blobs(&self, blobs: &BTreeMap<ContentId, u64>) -> Result<UploadReservation> {
        // Live references can be pinned under the same lock used by GC's
        // candidate selection. Only pending-only references require exclusion
        // of a collector that may already have selected their files.
        let live = self.reserve_indexed_blobs(blobs, false)?;
        if let Some(reservation) = live {
            Ok(reservation)
        } else {
            let _mutation = self.inner.lock_mutations()?;
            self.reserve_indexed_blobs(blobs, true)?
                .context("pending reservation unexpectedly declined")
        }
    }

    fn reserve_indexed_blobs(
        &self,
        blobs: &BTreeMap<ContentId, u64>,
        allow_pending: bool,
    ) -> Result<Option<UploadReservation>> {
        let mut pins = self.inner.lock_pins()?;
        let read = self.inner.db.begin_read()?;
        let live = read.open_table(BLOBS)?;
        let pending = read.open_table(PENDING_DELETIONS)?;
        let mut missing = Vec::new();
        let mut reserved = Vec::new();
        for (&id, &size) in blobs {
            let live_size = live.get(&id.0)?.map(|entry| entry.value());
            let indexed = if live_size.is_some() {
                live_size
            } else {
                let pending_size = pending.get(&id.0)?.map(|entry| entry.value());
                if pending_size.is_some() && !allow_pending {
                    return Ok(None);
                }
                pending_size
            };
            if let Some(indexed_size) = indexed {
                ensure!(indexed_size == size, "inconsistent indexed content length");
                reserved.push(id);
            } else {
                missing.push(BlobRef { id, size });
            }
        }
        pins.reserve_content(reserved.iter())?;
        #[cfg(test)]
        self.inner.reservation_observation.pins(reserved.len());
        drop(pins);
        Ok(Some(UploadReservation {
            inner: Arc::clone(&self.inner),
            reserved,
            missing,
        }))
    }

    /// Wait for independently produced content, pinning each available subset.
    /// Register the desired content IDs before reading residency; subsequent
    /// committed publications notify only consumers of the changed content.
    /// This does not claim acquisition ownership or request any network I/O.
    ///
    /// # Errors
    /// Returns an error for cancellation, timeout, invalid content or storage failure.
    pub async fn await_blobs<Cancel>(
        &self,
        blobs: BTreeMap<ContentId, u64>,
        deadline: Instant,
        cancelled: Cancel,
    ) -> Result<Vec<UploadReservation>>
    where
        Cancel: std::future::Future<Output = Result<()>> + Send,
    {
        if blobs.is_empty() {
            return Ok(Vec::new());
        }
        tokio::select! {
            result = tokio::time::timeout_at(deadline.into(), self.wait_for_blobs(blobs)) => {
                result.context("native content publication deadline exceeded")?
            }
            result = cancelled => {
                result?;
                anyhow::bail!("native content publication cancelled");
            }
        }
    }

    async fn wait_for_blobs(
        &self,
        mut missing: BTreeMap<ContentId, u64>,
    ) -> Result<Vec<UploadReservation>> {
        let subscription = self.inner.publications.register(missing.keys().copied())?;
        let mut candidates = missing.clone();
        let mut pins = Vec::new();
        loop {
            let store = self.clone();
            let ready =
                tokio::task::spawn_blocking(move || store.reserve_blobs(&candidates)).await??;
            for id in &ready.reserved {
                missing.remove(id);
            }
            if !ready.reserved.is_empty() {
                pins.push(ready);
            }
            if missing.is_empty() {
                return Ok(pins);
            }
            // Only check newly published content. Accumulated events cannot
            // overflow or be lost: each subscription has a finite ID set.
            loop {
                candidates = subscription
                    .next()
                    .await
                    .into_iter()
                    .filter_map(|id| missing.get(&id).map(|&size| (id, size)))
                    .collect();
                if !candidates.is_empty() {
                    break;
                }
            }
        }
    }

    /// Atomically publish a terminal result. All newly referenced blobs must
    /// be staged; blobs already in the store can be referenced without upload.
    ///
    /// The same action and result is idempotent. A different result requires
    /// explicit refresh mode; a failed publication leaves the prior action intact.
    ///
    /// # Errors
    /// Returns an error for conflicting actions, missing or inconsistent content,
    /// filesystem or transactional metadata failures.
    pub fn publish(
        &self,
        fingerprint: &ActionFingerprint,
        manifest: &ResultManifest,
        staged: Vec<StagedBlob>,
        mode: ActionMode,
    ) -> Result<Published> {
        self.publish_result(fingerprint, manifest, staged, mode, |published, _| {
            Ok(published)
        })
    }

    /// Publish and pin the resulting action before eviction can remove it.
    ///
    /// # Errors
    /// Returns an error for invalid results, missing content or storage failure.
    pub fn publish_pinned(
        &self,
        fingerprint: &ActionFingerprint,
        manifest: &ResultManifest,
        staged: Vec<StagedBlob>,
        mode: ActionMode,
    ) -> Result<ResultLease> {
        self.publish_result(fingerprint, manifest, staged, mode, |_, prepared| {
            prepared.lease(self)
        })
    }

    fn publish_result<'a, T>(
        &self,
        fingerprint: &'a ActionFingerprint,
        manifest: &'a ResultManifest,
        staged: Vec<StagedBlob>,
        mode: ActionMode,
        finish: impl FnOnce(Published, results::PreparedResult<'a>) -> Result<T>,
    ) -> Result<T> {
        use std::borrow::Cow;
        let mut prepared = results::PreparedResult::new(
            self,
            Cow::Borrowed(fingerprint),
            Cow::Borrowed(manifest),
            staged,
            mode,
        )?;
        // Manifest hashing, closure validation and private stage inspection
        // do not need to exclude any other store mutation.
        let _mutation = self.inner.lock_mutations()?;
        let mut publication = Publication::default();
        let plan = prepared.preflight(self, &self.inner.db.begin_read()?, &mut publication)?;
        let published = prepared.published(&plan);
        if !plan.unchanged {
            let write = self.inner.db.begin_write()?;
            prepared.attach(self, &write, &mut publication, &plan)?;
            publication.commit(&self.inner, write)?;
        }
        self.inner
            .lock_pins()?
            .touch(space::UsageRoot::Result(published.result));
        finish(published, prepared)
    }

    fn blobs_present(&self, blobs: &BTreeMap<ContentId, u64>) -> Result<bool> {
        let read = self.inner.db.begin_read()?;
        let layouts = read.open_table(BLOB_LAYOUTS)?;
        for (&id, &size) in blobs {
            if !self.inner.blob_present(&layouts, id, size)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn deferred_allocation(&self) -> bool {
        self.inner.allocation_policy.deferred()
    }

    pub(crate) fn settle_staging_pressure<'a>(
        &self,
        members: impl IntoIterator<Item = &'a mut StagedBlob>,
    ) -> Result<bool> {
        let mut members = members
            .into_iter()
            .filter(|blob| blob.allocation.provisional())
            .peekable();
        if members.peek().is_none() {
            return Ok(true);
        }
        let allocation::ClockObservation::Observed(snapshot) =
            self.inner.allocation_policy.snapshot()?
        else {
            // Retain sealed stages and the original reservation for retry.
            return Ok(false);
        };
        let mut complete = true;
        for blob in members {
            complete &= blob.settle_allocation(self, snapshot)?;
        }
        Ok(complete)
    }

    /// Atomically admit a complete group of independently reserved sealed
    /// stages. Pin newly published duplicates before measuring the resident
    /// delta. On refusal retain stages and original pins for retry.
    ///
    /// # Errors
    /// Returns an error for an incomplete group, storage pressure or I/O failure.
    pub fn admit_verified_group(
        &self,
        existing: &mut UploadReservation,
        staged: &mut [StagedBlob],
    ) -> Result<()> {
        ensure!(
            Arc::ptr_eq(&existing.inner, &self.inner),
            "foreign upload reservation"
        );
        let candidates: BTreeMap<_, _> = existing
            .missing()
            .iter()
            .map(|blob| (blob.id, blob.size))
            .collect();
        ensure!(
            staged.len() == candidates.len(),
            "incomplete verified group"
        );
        let mut seen = BTreeSet::new();
        for blob in &*staged {
            ensure!(
                Arc::ptr_eq(&blob.owner, &self.inner)
                    && candidates.get(&blob.reference.id) == Some(&blob.reference.size)
                    && seen.insert(blob.reference.id),
                "invalid verified group"
            );
        }
        let result = self.admit_verified_members(
            existing,
            staged,
            !staged.iter().any(|blob| blob.allocation.provisional()),
        );
        if !allocation::is_pressure(&result) || !self.inner.allocation_policy.deferred() {
            return result;
        }
        if !self.settle_staging_pressure(staged.iter_mut())? {
            return Err(crate::NativeServiceBusy.into());
        }
        self.admit_verified_members(existing, staged, true)
    }

    fn admit_verified_members(
        &self,
        existing: &mut UploadReservation,
        staged: &[StagedBlob],
        record_pressure: bool,
    ) -> Result<()> {
        let pending = self.prepare_content_admission(existing)?;
        let missing: BTreeSet<_> = pending.missing().iter().map(|blob| blob.id).collect();
        let charges = staged
            .iter()
            .map(|blob| {
                let additional = if missing.contains(&blob.reference.id) {
                    blob.allocated_bytes()
                } else {
                    0
                };
                (&blob.reservation, additional)
            })
            .collect::<Vec<_>>();
        let admission = space::StagingReservation::admit_group(
            self,
            pending.allocated(),
            &charges,
            record_pressure,
        );
        pending.finish(admission, record_pressure)
    }

    /// Admit verified stages under the caller's phase deadline, retaining
    /// their physical reservation and avoiding repeated reads or compression.
    /// Cancellation drops the stages and pins (or the bounded in-flight
    /// blocking admission attempt owns them until it returns).
    /// # Errors
    /// Returns an error for cancellation, timeout, permanent capacity or
    /// destination storage errors.
    pub async fn admit_verified_group_until(
        &self,
        existing: UploadReservation,
        staged: Vec<StagedBlob>,
        deadline: Instant,
        check: impl Fn() -> Result<()> + Send,
    ) -> Result<(UploadReservation, Vec<StagedBlob>)> {
        self.admit_verified_group_until_with_clock(existing, staged, deadline, check, Instant::now)
            .await
    }

    async fn admit_verified_group_until_with_clock(
        &self,
        mut existing: UploadReservation,
        mut staged: Vec<StagedBlob>,
        deadline: Instant,
        check: impl Fn() -> Result<()> + Send,
        now: impl Fn() -> Instant + Send,
    ) -> Result<(UploadReservation, Vec<StagedBlob>)> {
        let mut delay = Duration::from_millis(10);
        let mut last_pressure: Option<anyhow::Error> = None;
        loop {
            check()?;
            if now() >= deadline {
                return Err(last_pressure.map_or_else(
                    || anyhow!("resident admission deadline exceeded"),
                    |error| error.context("resident admission deadline exceeded"),
                ));
            }
            let store = self.clone();
            let (pins, sealed, admission) = tokio::task::spawn_blocking(move || {
                let admission = store.admit_verified_group(&mut existing, &mut staged);
                (existing, staged, admission)
            })
            .await?;
            existing = pins;
            staged = sealed;
            match admission {
                Ok(()) => {
                    check()?;
                    ensure!(now() < deadline, "resident admission deadline exceeded");
                    return Ok((existing, staged));
                }
                Err(error)
                    if error.is::<StageSpaceExhausted>()
                        || error.is::<crate::NativeServiceBusy>() =>
                {
                    let remaining = deadline.saturating_duration_since(now());
                    if remaining.is_zero() {
                        return Err(error.context("resident admission deadline exceeded"));
                    }
                    // If the wait consumes the deadline, retain the typed final
                    // capacity observation instead of losing it at the next loop.
                    last_pressure = Some(error);
                    tokio::time::sleep(delay.min(remaining)).await;
                    delay = (delay * 2).min(Duration::from_millis(200));
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn prepare_staging(
        &self,
        blobs: &BTreeMap<ContentId, u64>,
        staged: Vec<StagedBlob>,
    ) -> Result<BTreeMap<ContentId, StagedBlob>> {
        ensure!(
            staged
                .iter()
                .all(|blob| Arc::ptr_eq(&blob.owner, &self.inner)),
            "staged content belongs to a different store"
        );
        ensure!(
            self.inner.space_policy.is_none()
                || staged.iter().all(|blob| blob.reservation.is_admitted()),
            "staged content has no resident admission"
        );
        // Validate every supplied descriptor even if the root is already resident.
        // A malformed request must not poison an unrelated queued publication.
        for blob in &staged {
            let reference = blob.reference();
            ensure!(
                blobs.get(&reference.id) == Some(&reference.size),
                "unreferenced staged content or content length mismatch"
            );
            blob.validate_metadata(&fs::symlink_metadata(&blob.path)?)?;
        }
        let staged = staged
            .into_iter()
            .map(|blob| (blob.reference.id, blob))
            .collect();
        Ok(staged)
    }

    fn preflight_blobs(
        &self,
        read: &ReadTransaction,
        blobs: &BTreeMap<ContentId, u64>,
        staged: &BTreeMap<ContentId, StagedBlob>,
        existing_root: bool,
        publication: &mut Publication,
    ) -> Result<bool> {
        let live = read.open_table(BLOBS)?;
        let pending = read.open_table(PENDING_DELETIONS)?;
        let layouts = read.open_table(BLOB_LAYOUTS)?;
        let index = BlobIndex {
            live: &live,
            pending: &pending,
            layouts: &layouts,
        };
        let mut complete = true;
        for (&id, &size) in blobs {
            complete &= index.inspect(
                &self.inner,
                BlobRef { id, size },
                existing_root,
                staged.get(&id),
                publication,
            )? == Attachment::Live;
        }
        Ok(complete)
    }

    fn attach_blobs(
        &self,
        write: &WriteTransaction,
        root: &[u8; 32],
        blobs: &BTreeMap<ContentId, u64>,
        mut staged: BTreeMap<ContentId, StagedBlob>,
        existing_result: bool,
        publication: &mut Publication,
    ) -> Result<()> {
        let mut blob_table = write.open_table(BLOBS)?;
        let mut layouts = write.open_table(BLOB_LAYOUTS)?;
        let mut blob_roots = write.open_multimap_table(BLOB_ROOTS)?;
        let mut pending = write.open_table(PENDING_DELETIONS)?;
        let mut allocations = allocation::Ledger::open(write)?;
        let mut birth = write.open_table(BLOB_BIRTH)?;
        let mut regret = regret::Journal::open(write)?;
        let plans = {
            let index = BlobIndex {
                live: &blob_table,
                pending: &pending,
                layouts: &layouts,
            };
            blobs
                .iter()
                .map(|(&id, &size)| {
                    let disposition = index.inspect(
                        &self.inner,
                        BlobRef { id, size },
                        existing_result,
                        staged.get(&id),
                        publication,
                    )?;
                    Ok((id, size, disposition))
                })
                .collect::<Result<Vec<_>>>()?
        };
        let mut added = 0_u64;
        let mut pending_removed = 0_u64;
        for (id, size, disposition) in plans {
            if disposition != Attachment::Live {
                publication.changed.push(id);
            }
            match disposition {
                Attachment::Live => {}
                Attachment::Repair => {
                    let blob = staged.remove(&id).context("validated repair disappeared")?;
                    let charge = blob.allocated_bytes();
                    publication
                        .allocations
                        .push((id, blob.allocation.provisional().then_some(charge)));
                    let layout = BlobLayout::new(blob.encoding, &blob.metadata);
                    publication.reclamation.installed(id, blob.metadata.len());
                    self.inner.install_blob(blob, publication)?;
                    layouts.insert(&id.0, layout.record())?;
                    allocations.transition(
                        id,
                        Some(allocation::Class::Live),
                        Some(allocation::Class::Live),
                        Some(charge),
                    )?;
                }
                Attachment::Resurrect | Attachment::Insert => {
                    let measured = if disposition == Attachment::Insert {
                        let blob = staged
                            .remove(&id)
                            .context("validated staged content disappeared")?;
                        let layout = BlobLayout::new(blob.encoding, &blob.metadata);
                        let charge = blob.allocated_bytes();
                        publication
                            .allocations
                            .push((id, blob.allocation.provisional().then_some(charge)));
                        ensure!(
                            layouts.get(&id.0)?.is_none() || pending.get(&id.0)?.is_some(),
                            "physical encoding already indexed for new CAS content"
                        );
                        publication.reclamation.installed(id, blob.metadata.len());
                        self.inner.install_blob(blob, publication)?;
                        layouts.insert(&id.0, layout.record())?;
                        Some(charge)
                    } else {
                        None
                    };
                    let from = pending
                        .get(&id.0)?
                        .is_some()
                        .then_some(allocation::Class::Pending);
                    allocations.transition(id, from, Some(allocation::Class::Live), measured)?;
                    // Resurrection of pending bytes preserves their cohort.
                    // A truly new admission, even with a previously collected
                    // content ID, begins a new residency lifetime.
                    if from.is_none() {
                        birth.insert(&id.0, self.inner.demand_generation)?;
                        regret.admit(id, size, space::now_ms())?;
                    }
                    blob_table.insert(&id.0, size)?;
                    added = added.checked_add(size).context("store size overflow")?;
                    if let Some(old) = pending.remove(&id.0)? {
                        pending_removed = pending_removed
                            .checked_add(old.value())
                            .context("pending GC size overflow")?;
                    }
                }
            }
            if !existing_result {
                blob_roots.insert(&id.0, root)?;
            }
            publication.record_attachment(id, disposition, existing_result);
        }
        regret.finish()?;
        Self::account_attachments(write, added, pending_removed)
    }

    fn account_attachments(
        write: &WriteTransaction,
        added: u64,
        pending_removed: u64,
    ) -> Result<()> {
        let mut accounting = write.open_table(ACCOUNTING)?;
        if added != 0 {
            let previous = accounting
                .get(LIVE_BYTES)?
                .context("missing live accounting")?
                .value();
            accounting.insert(
                LIVE_BYTES,
                previous.checked_add(added).context("store size overflow")?,
            )?;
        }
        if pending_removed != 0 {
            let previous = accounting
                .get(PENDING_BYTES)?
                .context("missing pending accounting")?
                .value();
            accounting.insert(
                PENDING_BYTES,
                previous
                    .checked_sub(pending_removed)
                    .context("pending GC size underflow")?,
            )?;
        }
        Ok(())
    }

    /// Acquire a result lease, pinning its action and all referenced content.
    ///
    /// # Errors
    /// Returns an error for corrupt metadata, missing blobs or I/O failure.
    pub fn lookup(&self, action: ActionKey) -> Result<Option<ResultLease>> {
        loop {
            let lease = match self.lookup_result_snapshot(action)? {
                ResultPin::Missing => return Ok(None),
                ResultPin::Changed => continue,
                ResultPin::NeedSnapshot => {
                    anyhow::bail!("validated result snapshot was not pinned")
                }
                ResultPin::Acquired(lease) => lease,
            };
            {
                let mut confirmed = lease
                    .content
                    .confirmed
                    .lock()
                    .map_err(|_| anyhow!("result closure lock poisoned"))?;
                if !*confirmed {
                    if !self.blobs_present(lease.blobs())? {
                        return Ok(None);
                    }
                    *confirmed = true;
                }
            }
            self.record_indexed_usage(space::UsageRoot::Result(lease.content.id))?;
            return Ok(Some(lease));
        }
    }

    fn lookup_result_snapshot(&self, action: ActionKey) -> Result<ResultPin> {
        let read = self.inner.db.begin_read()?;
        let actions = read.open_table(ACTIONS)?;
        let Some(encoded) = actions.get(&action.0)? else {
            return Ok(ResultPin::Missing);
        };
        let record: ActionRecord = encoding().decode(encoded.value())?;
        ensure!(
            record.fingerprint.key()? == action,
            "invalid indexed action fingerprint"
        );
        let mut prepared = None;
        let existing =
            self.pin_current_result(action, encoded.value(), record.result, &mut prepared)?;
        if !matches!(existing, ResultPin::NeedSnapshot) {
            return Ok(existing);
        }
        let results = read.open_table(RESULTS)?;
        let manifest = results
            .get(&record.result.0)?
            .context("missing indexed result")?;
        let manifest: ResultManifest = encoding().decode(manifest.value())?;
        ensure!(
            manifest.id()? == record.result,
            "invalid indexed result manifest"
        );
        let blobs = manifest.blobs()?;
        prepared = Some(ResultSnapshot { manifest, blobs });
        self.pin_current_result(action, encoded.value(), record.result, &mut prepared)
    }

    fn pin_current_result(
        &self,
        action: ActionKey,
        encoded: &[u8],
        result: ResultId,
        prepared: &mut Option<ResultSnapshot>,
    ) -> Result<ResultPin> {
        let mut pins = self.inner.lock_pins()?;
        if pins.evicting.contains(&space::Root::Action(action))
            || pins.evicting.contains(&space::Root::Result(result))
        {
            return Ok(ResultPin::Missing);
        }
        // Avoid a second index read if the immutable snapshot still needs
        // decoding. No content pin may be acquired until revalidation.
        if prepared.is_none()
            && pins
                .results
                .get(&result)
                .is_none_or(|content| content.strong_count() == 0)
        {
            return Ok(ResultPin::NeedSnapshot);
        }
        let read = self.inner.db.begin_read()?;
        let actions = read.open_table(ACTIONS)?;
        let Some(current) = actions.get(&action.0)? else {
            return Ok(ResultPin::Missing);
        };
        if current.value() != encoded {
            return Ok(ResultPin::Changed);
        }
        // The current mapping was confirmed while excluding GC candidate
        // selection. Even if a refresh now retires it, its content is pinned
        // before any collector can select the newly pending files.
        let lease = pins.pin_result(&self.inner, action, result, prepared)?;
        drop(pins);
        Ok(lease.map_or(ResultPin::NeedSnapshot, ResultPin::Acquired))
    }

    /// Find all actions that yielded the same complete result, retaining their
    /// semantic input fingerprints for differential cache-key analysis.
    ///
    /// # Errors
    /// Returns an error for unreadable or inconsistent metadata.
    pub fn equivalent_actions(
        &self,
        result: ResultId,
    ) -> Result<Vec<(ActionKey, ActionFingerprint)>> {
        let read = self.inner.db.begin_read()?;
        let aliases = read.open_multimap_table(RESULT_ACTIONS)?;
        let actions = read.open_table(ACTIONS)?;
        aliases
            .get(&result.0)?
            .map(|entry| {
                let key = ActionKey(*entry?.value());
                let record = actions.get(&key.0)?.context("missing indexed action")?;
                let record: ActionRecord = encoding().decode(record.value())?;
                ensure!(record.result == result, "inconsistent result reverse index");
                Ok((key, record.fingerprint))
            })
            .collect()
    }

    /// Remove one action, then reclaim only results and blobs whose last
    /// reference disappeared. Active leases prevent eviction of their action.
    ///
    /// # Errors
    /// Returns an error for inconsistent metadata or storage failures.
    pub fn evict(&self, action: ActionKey) -> Result<Eviction> {
        let Some(mut claim) = self.inner.claim_eviction(space::Root::Action(action))? else {
            return Ok(Eviction::Pinned);
        };
        let write = self.inner.db.begin_write()?;
        let (unreferenced_logical_bytes, retired_result);
        {
            let mut actions = write.open_table(ACTIONS)?;
            let mut results = write.open_table(RESULTS)?;
            let mut result_actions = write.open_multimap_table(RESULT_ACTIONS)?;
            let record: ActionRecord = {
                let Some(record) = actions.get(&action.0)? else {
                    return Ok(Eviction::Missing);
                };
                encoding().decode(record.value())?
            };
            ensure!(
                actions.remove(&action.0)?.is_some(),
                "missing eviction action"
            );
            let limit = self.inner.result_history_limit.load(Ordering::Acquire);
            history::remember_evicted(&write, action, limit, || {
                let manifest = results
                    .get(&record.result.0)?
                    .context("missing indexed result")?;
                let manifest: ResultManifest = encoding().decode(manifest.value())?;
                Ok(manifest)
            })?;
            (unreferenced_logical_bytes, retired_result) = Self::release_result_reference(
                &write,
                &mut results,
                &mut result_actions,
                action,
                record.result,
                &mut claim.reclamation,
            )?;
        }
        claim.commit(
            write,
            retired_result.map(space::UsageRoot::Result),
            unreferenced_logical_bytes,
        )
    }

    // Space reclamation selects immutable results, not individual aliases.
    // The mutation claim excludes concurrent publication and prevents new
    // action leases for the entire selected generation.
    #[cfg(test)]
    fn evict_result(&self, result: ResultId) -> Result<(Eviction, u64)> {
        let Some(mut claim) = self.inner.claim_eviction(space::Root::Result(result))? else {
            return Ok((Eviction::Pinned, 0));
        };
        let write = self.inner.db.begin_write()?;
        let Some((bytes, count)) = self.retire_result(&write, result, &mut claim.reclamation)?
        else {
            return Ok((Eviction::Missing, 0));
        };
        Ok((
            claim.commit(write, Some(space::UsageRoot::Result(result)), bytes)?,
            count,
        ))
    }

    fn retire_result(
        &self,
        write: &WriteTransaction,
        result: ResultId,
        changes: &mut space::ReclamationChanges,
    ) -> Result<Option<(u64, u64)>> {
        let (manifest, count) = {
            let mut results = write.open_table(RESULTS)?;
            let Some(value) = results.remove(&result.0)? else {
                return Ok(None);
            };
            let manifest: ResultManifest = encoding().decode(value.value())?;
            drop(value);
            let mut actions = write.open_table(ACTIONS)?;
            let mut aliases = write.open_multimap_table(RESULT_ACTIONS)?;
            let removed = aliases.remove_all(&result.0)?;
            ensure!(!removed.is_empty(), "missing native result alias");
            let count = removed.len();
            let limit = self.inner.result_history_limit.load(Ordering::Acquire);
            for alias in removed {
                let action = ActionKey(*alias?.value());
                let record = actions
                    .remove(&action.0)?
                    .context("missing eviction action")?;
                let record: ActionRecord = encoding().decode(record.value())?;
                ensure!(record.result == result, "inconsistent result reverse index");
                history::remember_evicted(write, action, limit, || Ok(&manifest))?;
            }
            (manifest, count)
        };
        let unreferenced_logical_bytes =
            Self::detach_blobs(write, &result.0, manifest.blobs()?, changes)?;
        Ok(Some((unreferenced_logical_bytes, count)))
    }

    fn release_result_reference(
        write: &WriteTransaction,
        results: &mut redb::Table<'_, &[u8; 32], &[u8]>,
        aliases: &mut redb::MultimapTable<'_, &[u8; 32], &[u8; 32]>,
        action: ActionKey,
        result: ResultId,
        changes: &mut space::ReclamationChanges,
    ) -> Result<(u64, Option<ResultId>)> {
        ensure!(
            aliases.remove(&result.0, &action.0)?,
            "missing result reverse reference"
        );
        if aliases.get(&result.0)?.next().transpose()?.is_some() {
            changes.root(space::EvictionTarget::Result(result));
            return Ok((0, None));
        }
        let manifest = results
            .remove(&result.0)?
            .context("missing indexed result")?;
        let manifest: ResultManifest = encoding().decode(manifest.value())?;
        Ok((
            Self::detach_blobs(write, &result.0, manifest.blobs()?, changes)?,
            Some(result),
        ))
    }

    fn detach_blobs(
        write: &WriteTransaction,
        root: &[u8; 32],
        blobs: BTreeMap<ContentId, u64>,
        changes: &mut space::ReclamationChanges,
    ) -> Result<u64> {
        let mut blob_table = write.open_table(BLOBS)?;
        let mut blob_roots = write.open_multimap_table(BLOB_ROOTS)?;
        let mut pending = write.open_table(PENDING_DELETIONS)?;
        let mut accounting = write.open_table(ACCOUNTING)?;
        let mut allocations = allocation::Ledger::open(write)?;
        let mut unreferenced_logical_bytes = 0_u64;
        for (id, size) in blobs {
            ensure!(
                blob_roots.remove(&id.0, root)?,
                "missing blob reverse reference"
            );
            if blob_roots.get(&id.0)?.next().transpose()?.is_none() {
                let indexed_size = blob_table.remove(&id.0)?.context("missing indexed blob")?;
                changes.membership(id, false);
                ensure!(
                    indexed_size.value() == size,
                    "inconsistent indexed blob length"
                );
                ensure!(
                    pending.insert(&id.0, size)?.is_none(),
                    "live blob already pending deletion"
                );
                allocations.transition(
                    id,
                    Some(allocation::Class::Live),
                    Some(allocation::Class::Pending),
                    None,
                )?;
                unreferenced_logical_bytes = unreferenced_logical_bytes
                    .checked_add(size)
                    .context("unreferenced size overflow")?;
            } else {
                changes.blob(id);
            }
        }
        if unreferenced_logical_bytes != 0 {
            let live = accounting
                .get(LIVE_BYTES)?
                .context("missing live accounting")?
                .value();
            let queued = accounting
                .get(PENDING_BYTES)?
                .context("missing pending accounting")?
                .value();
            accounting.insert(
                LIVE_BYTES,
                live.checked_sub(unreferenced_logical_bytes)
                    .context("store size underflow")?,
            )?;
            accounting.insert(
                PENDING_BYTES,
                queued
                    .checked_add(unreferenced_logical_bytes)
                    .context("pending GC size overflow")?,
            )?;
        }
        Ok(unreferenced_logical_bytes)
    }

    /// Reclaim up to `limit` unreferenced content files. Active upload and
    /// result-delivery reservations protect their content from deletion.
    ///
    /// # Errors
    /// Returns an error for database failures; per-file failures remain queued
    /// and are reported in the collection result.
    pub fn collect_garbage(&self, limit: usize) -> Result<GarbageCollected> {
        self.collect_selected_garbage(self.select_garbage(limit)?)
    }

    fn select_garbage(&self, limit: usize) -> Result<Vec<ContentId>> {
        // Scanning a large pending queue is advisory. Neither publication
        // nor unrelated cache readers should wait for this enumeration.
        const PIN_BATCH: usize = 256;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let read = self.inner.db.begin_read()?;
        let pending = read.open_table(PENDING_DELETIONS)?;
        if pending.len()? == 0 {
            return Ok(Vec::new());
        }
        let mut entries = pending.iter()?;
        let mut candidates = Vec::new();
        let mut batch = Vec::with_capacity(PIN_BATCH);
        while candidates.len() < limit {
            batch.clear();
            for entry in entries.by_ref().take(PIN_BATCH) {
                let (id, _) = entry?;
                batch.push(ContentId(*id.value()));
            }
            if batch.is_empty() {
                break;
            }
            let remaining = limit - candidates.len();
            let pins = self.inner.lock_pins()?;
            candidates.extend(
                batch
                    .iter()
                    .copied()
                    .filter(|id| !pins.blobs.contains_key(id))
                    .take(remaining),
            );
            drop(pins);
        }
        Ok(candidates)
    }

    fn collect_selected_garbage(&self, selected: Vec<ContentId>) -> Result<GarbageCollected> {
        if selected.is_empty() {
            return Ok(GarbageCollected::default());
        }
        let _mutation = self.inner.lock_mutations()?;
        let candidates = {
            let read = self.inner.db.begin_read()?;
            let pending = read.open_table(PENDING_DELETIONS)?;
            let mut candidates = Vec::new();
            for id in selected {
                if let Some(size) = pending.get(&id.0)? {
                    candidates.push((id, size.value()));
                }
            }
            // No new pending-only reservation can be acquired while we
            // own mutation exclusion. Current readers pin live roots only.
            let pins = self.inner.lock_pins()?;
            candidates.retain(|(id, _)| !pins.blobs.contains_key(id));
            drop(pins);
            candidates
        };
        let (completed, mut report) = self.inner.reclaim_blobs(candidates)?;
        if !completed.is_empty() {
            // Completed IDs cannot gain new leases under mutation exclusion.
            let observations = {
                let pins = self.inner.lock_pins()?;
                completed
                    .iter()
                    .map(|&id| pins.demand_observations(id))
                    .collect::<Vec<_>>()
            };
            let write = self.inner.db.begin_write()?;
            {
                let mut pending = write.open_table(PENDING_DELETIONS)?;
                let mut layouts = write.open_table(BLOB_LAYOUTS)?;
                forget_blob_observations(&write, &completed)?;
                let mut accounting = write.open_table(ACCOUNTING)?;
                let mut allocations = allocation::Ledger::open(&write)?;
                let mut regret = regret::Journal::open(&write)?;
                let now = space::now_ms();
                for (id, observations) in completed.iter().zip(&observations) {
                    let allocated = allocations.allocation(*id)?;
                    report.demand_allocated_bytes.record(
                        allocated,
                        observations,
                        Some(self.inner.demand_generation),
                    );
                    regret.collect(
                        *id,
                        Some(allocated),
                        observations,
                        self.inner.demand_generation,
                        now,
                        false,
                    )?;
                    regret.prune_capacity(now, |id| {
                        Ok(self.inner.lock_pins()?.demand_observations(id))
                    })?;
                    report.allocated_bytes = report
                        .allocated_bytes
                        .checked_add(allocated)
                        .context("GC allocation overflow")?;
                    allocations.transition(*id, Some(allocation::Class::Pending), None, None)?;
                    ensure!(pending.remove(&id.0)?.is_some(), "missing pending deletion");
                    ensure!(
                        layouts.remove(&id.0)?.is_some(),
                        "missing physical encoding for removed blob"
                    );
                }
                regret.prune(now, |id| {
                    Ok(self.inner.lock_pins()?.demand_observations(id))
                })?;
                regret.finish()?;
                let queued = accounting
                    .get(PENDING_BYTES)?
                    .context("missing pending accounting")?
                    .value();
                accounting.insert(
                    PENDING_BYTES,
                    queued
                        .checked_sub(report.logical_bytes)
                        .context("pending GC size underflow")?,
                )?;
            }
            write.commit()?;
            {
                let mut pins = self.inner.lock_pins()?;
                for id in &completed {
                    for kind in space::DemandKind::ALL {
                        pins.forget_usage(space::UsageRoot::Blob(*id, kind));
                    }
                }
            }
            self.inner.remove_allocations(&completed);
        }
        Ok(report)
    }

    /// Durable cumulative physical collection and exact-ID readmission evidence.
    /// # Errors
    /// Returns an error if the witness index cannot be read.
    pub fn eviction_regret(&self) -> Result<EvictionRegret> {
        regret::snapshot(&self.inner.db)
    }

    fn expire_eviction_witnesses(&self) -> Result<()> {
        let now = space::now_ms();
        if regret::needs_expiry(&self.inner.db, now)? {
            let _mutation = self.inner.lock_mutations()?;
            let write = self.inner.db.begin_write()?;
            {
                let mut regret = regret::Journal::open(&write)?;
                regret.prune(space::now_ms(), |id| {
                    Ok(self.inner.lock_pins()?.demand_observations(id))
                })?;
                regret.finish()?;
            }
            write.commit()?;
        }
        Ok(())
    }

    /// Return logical and physical accounting from a consistent index snapshot.
    ///
    /// # Errors
    /// Returns an error for metadata failures or a size overflow.
    pub fn stats(&self) -> Result<CacheStats> {
        let read = self.inner.db.begin_read()?;
        let actions = read.open_table(ACTIONS)?;
        let results = read.open_table(RESULTS)?;
        let blobs = read.open_table(BLOBS)?;
        let pending = read.open_table(PENDING_DELETIONS)?;
        let accounting = read.open_table(ACCOUNTING)?;
        let allocated = allocation::totals(&read)?;
        Ok(CacheStats {
            actions: actions.len()?,
            results: results.len()?,
            trees: read
                .open_table(TREES)?
                .len()?
                .checked_add(read.open_table(SINGLETON_TREES)?.len()?)
                .context("tree count overflow")?,
            blobs: blobs.len()?,
            logical_bytes: accounting
                .get(LIVE_BYTES)?
                .context("missing live accounting")?
                .value(),
            allocated_bytes: allocated.live,
            pending_gc_allocated_bytes: allocated.pending,
            pending_gc_blobs: pending.len()?,
            pending_gc_bytes: accounting
                .get(PENDING_BYTES)?
                .context("missing pending accounting")?
                .value(),
        })
    }
}

/// Missing-blob negotiation lease. Keep it alive until publication or
/// cancellation; dropping it releases the content reservations.
pub struct UploadReservation {
    inner: Arc<Inner>,
    reserved: Vec<ContentId>,
    missing: Vec<BlobRef>,
}

// A fresh observation owns any newly resident duplicates until the entire
// staging group is admitted. On refusal those pins are released, while the
// original reservation remains unchanged and may be retried.
pub struct ContentAdmission<'a> {
    existing: &'a mut UploadReservation,
    duplicates: UploadReservation,
    allocated: u64,
    unsettled: bool,
}

impl ContentAdmission<'_> {
    pub(crate) const fn allocated(&self) -> u64 {
        self.allocated
    }
    pub(crate) fn missing(&self) -> &[BlobRef] {
        self.duplicates.missing()
    }

    pub(crate) fn finish(mut self, admission: Result<()>, record_pressure: bool) -> Result<()> {
        if record_pressure
            && self.unsettled
            && admission
                .as_ref()
                .is_err_and(anyhow::Error::is::<StageSpaceTooLarge>)
        {
            return Err(crate::NativeServiceBusy.into());
        }
        admission?;
        self.existing.reserved.append(&mut self.duplicates.reserved);
        self.existing.missing.clear();
        Ok(())
    }
}

impl UploadReservation {
    // Retention charges count only the distinct IDs this reservation still
    // owns. Vec::retain alone preserves the old allocation.
    pub(crate) fn compact_owner_pins(&mut self) -> Result<()> {
        ensure!(
            self.missing.is_empty(),
            "cannot retain incomplete owner reservation"
        );
        self.reserved = std::mem::take(&mut self.reserved)
            .into_boxed_slice()
            .into_vec();
        self.missing = Vec::new();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) const fn owner_pin_capacity(&self) -> (usize, usize) {
        (self.reserved.len(), self.reserved.capacity())
    }

    #[must_use = "missing blobs must be uploaded before publication"]
    pub fn missing(&self) -> &[BlobRef] {
        &self.missing
    }
}

impl Drop for UploadReservation {
    fn drop(&mut self) {
        if self.reserved.is_empty() {
            return;
        }
        match self.inner.lock_pins() {
            Ok(mut pins) => {
                for id in &self.reserved {
                    pins.release_blob(id);
                }
            }
            Err(error) => {
                log::error!("could not release native store upload reservation: {error:#}");
            }
        }
    }
}

/// A snapshot of a result whose content cannot be evicted during consumption.
pub struct ResultLease {
    action: ActionKey,
    content: Arc<ResultContent>,
}

struct ResultSnapshot {
    manifest: ResultManifest,
    blobs: BTreeMap<ContentId, u64>,
}

// One verified immutable content closure per concurrently leased result
// identity, irrespective of how many action aliases refer to it.
struct ResultContent {
    id: ResultId,
    manifest: ResultManifest,
    confirmed: Mutex<bool>,
    data: LeasedContent,
}

impl Drop for ResultContent {
    fn drop(&mut self) {
        match self.data.inner.lock_pins() {
            Ok(mut pins) => {
                for id in self.data.blobs.keys() {
                    pins.release_blob(id);
                }
                // A new generation can be installed after our strong count
                // reaches zero but before this destructor acquires the lock.
                // Never remove that newer content pin.
                if pins
                    .results
                    .get(&self.id)
                    .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), self))
                {
                    pins.results.remove(&self.id);
                    pins.reclamation_root_pin(space::EvictionTarget::Result(self.id));
                }
            }
            Err(error) => log::error!("could not release native result content pin: {error:#}"),
        }
    }
}

impl ResultLease {
    #[must_use = "the manifest identifies the leased result"]
    pub fn manifest(&self) -> &ResultManifest {
        &self.content.manifest
    }

    /// Record the actual elapsed worker cost of regenerating this immutable
    /// result. An observed execution is not an extra access or identity input.
    /// # Errors
    /// Returns an error if the observation mutex is unavailable.
    pub fn record_regeneration(&self, elapsed: Duration) -> Result<()> {
        let root = space::UsageRoot::Result(self.content.id);
        let mut pins = self.content.data.inner.lock_pins()?;
        pins.record_regeneration(root, elapsed);
        drop(pins);
        Ok(())
    }

    /// Allocated bytes for each distinct blob held by this result lease.
    /// # Errors
    /// Returns an error for missing allocation metadata.
    pub fn allocated_blobs(&self) -> Result<BTreeMap<ContentId, u64>> {
        let read = self.content.data.inner.db.begin_read()?;
        let allocations = allocation::allocated(&read)?;
        self.blobs()
            .keys()
            .map(|&id| {
                Ok((
                    id,
                    allocations
                        .get(&id.0)?
                        .context("missing leased blob allocation")?
                        .value(),
                ))
            })
            .collect()
    }
}

impl std::ops::Deref for ResultLease {
    type Target = LeasedContent;

    fn deref(&self) -> &Self::Target {
        &self.content.data
    }
}

/// Verified declared content shared by result and tree leases. This is
/// accessible only through a lease that retains the relevant eviction pins.
pub struct LeasedContent {
    inner: Arc<Inner>,
    blobs: Arc<BTreeMap<ContentId, u64>>,
}

impl LeasedContent {
    /// Unique content lengths in the verified closure.
    #[must_use = "use the pinned content map"]
    pub fn blobs(&self) -> &BTreeMap<ContentId, u64> {
        &self.blobs
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    pub(crate) fn shared_blobs(&self) -> Arc<BTreeMap<ContentId, u64>> {
        Arc::clone(&self.blobs)
    }

    /// Open a physical file whose descriptor survives eviction.
    /// # Errors
    /// Undeclared content, invalid payload or filesystem failure.
    pub fn open_file(&self, id: ContentId) -> Result<File> {
        Ok(self.open_physical(id)?.0)
    }

    /// Open the physical file together with its indexed representation.
    /// # Errors
    /// Undeclared content, invalid payload or filesystem failure.
    pub fn open_physical(&self, id: ContentId) -> Result<(File, BlobEncoding)> {
        let (file, layout, _) = self.inner.open_declared(&self.blobs, id)?;
        Ok((file, layout.encoding))
    }

    /// Open a decoded reader whose descriptor survives eviction.
    /// # Errors
    /// Undeclared content, invalid payload or filesystem failure.
    pub fn open_decoded(&self, id: ContentId) -> Result<BlobReader> {
        let (file, layout, size) = self.inner.open_declared(&self.blobs, id)?;
        Ok(Inner::decode_opened(Some((file, layout)), size)?
            .with_context(|| format!("invalid native store content {id:?}"))?
            .0)
    }

    /// Open decoded content while retaining the borrowing lease's eviction pin.
    /// # Errors
    /// Undeclared content, invalid payload or filesystem failure.
    pub fn open_blob(&self, id: ContentId) -> Result<impl Read + Seek + '_> {
        Ok(LeasedReader {
            file: self.open_decoded(id)?,
            _lease: self,
        })
    }
}

impl Drop for ResultLease {
    fn drop(&mut self) {
        match self.content.data.inner.lock_pins() {
            Ok(mut pins) => {
                release_pin(&mut pins.actions, &self.action);
            }
            Err(error) => log::error!("could not release native store result lease: {error:#}"),
        }
    }
}

struct LeasedReader<'a> {
    file: BlobReader,
    _lease: &'a LeasedContent,
}

impl Read for LeasedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl Seek for LeasedReader<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

mod duplicate_results;
mod history;
#[cfg(target_os = "linux")]
mod incremental;
pub use history::Retirement;
pub use history::{ResultCatalog, ResultReceipt};
mod space;
use crate::SpacePolicy;
pub use space::StagingReservation;
pub use space::{
    CacheAnalyticsSampler, EvictionObservation, EvictionTarget, ReclamationDemand, ReclamationPlan,
    SpaceMaintenanceTiming, SpaceReport, SpaceStatus, StageBudget, StageSpaceExhausted,
    StageSpaceTooLarge,
};
mod audit;
mod seed;
pub use audit::{ComponentAudit, NativeIndexAudit, ReclamationPreview, SchemaInventory};
mod packages;
pub use packages::{
    PackageArchiveLease, PackageDecoder, PackageImportLimits, PackagePolicy, PackageSlot,
    VerifiedPackage, decode_package_process,
};
pub use packages::{PackageImport, PackagePreparation};
mod trees;
pub use trees::{BlobAcquisition, TreeLease, TreePin};
#[cfg(target_os = "linux")]
pub use trees::{InstallationMount, MountedTree};

#[cfg(test)]
pub mod reservation_observation;
#[cfg(test)]
mod tests;
