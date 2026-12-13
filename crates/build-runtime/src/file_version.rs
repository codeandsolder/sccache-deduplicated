//! Shared inode identity and metadata reuse race window.
#[cfg(target_os = "linux")]
use rustix::fs::Stat;
use serde::{Deserialize, Serialize};
#[cfg(any(
    all(unix, feature = "store"),
    all(
        target_os = "linux",
        any(feature = "mapping", feature = "normalized-discovery")
    )
))]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Linux stat layouts differ by architecture. Normalize all fields without
// narrowing, including the metadata needed to detect replacement and mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileVersion {
    device: i128,
    inode: i128,
    mode: i128,
    links: i128,
    size: i128,
    mtime_seconds: i128,
    mtime_nanoseconds: i128,
    ctime_seconds: i128,
    ctime_nanoseconds: i128,
    uid: i128,
}

impl FileVersion {
    /// Local device and inode identity, not a content or cache identity.
    #[must_use = "inode provenance must be compared independently of content identity"]
    pub const fn inode_identity(self) -> (i128, i128) {
        (self.device, self.inode)
    }
}

// libc and rustix can use distinct native layouts and integer types. Both
// expose the same stat fields; one mapping prevents their semantics drifting.
#[cfg(target_os = "linux")]
macro_rules! stat_version {
    ($stat:expr) => {
        FileVersion {
            device: $stat.st_dev.into(),
            inode: $stat.st_ino.into(),
            mode: $stat.st_mode.into(),
            links: $stat.st_nlink.into(),
            size: $stat.st_size.into(),
            mtime_seconds: $stat.st_mtime.into(),
            mtime_nanoseconds: $stat.st_mtime_nsec.into(),
            ctime_seconds: $stat.st_ctime.into(),
            ctime_nanoseconds: $stat.st_ctime_nsec.into(),
            uid: $stat.st_uid.into(),
        }
    };
}

#[cfg(target_os = "linux")]
impl From<&Stat> for FileVersion {
    fn from(stat: &Stat) -> Self {
        stat_version!(stat)
    }
}

#[cfg(any(target_os = "linux", feature = "store"))]
impl From<&std::fs::Metadata> for FileVersion {
    fn from(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            device: metadata.dev().into(),
            inode: metadata.ino().into(),
            mode: metadata.mode().into(),
            links: metadata.nlink().into(),
            size: metadata.size().into(),
            mtime_seconds: metadata.mtime().into(),
            mtime_nanoseconds: metadata.mtime_nsec().into(),
            ctime_seconds: metadata.ctime().into(),
            ctime_nanoseconds: metadata.ctime_nsec().into(),
            uid: metadata.uid().into(),
        }
    }
}

// These are the kernel's native stat buffers captured at a ptrace
// syscall-exit stop, not metadata re-read from a potentially replaced path.
#[cfg(all(
    target_os = "linux",
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl FileVersion {
    pub(crate) fn from_native(stat: &libc::stat) -> Self {
        stat_version!(stat)
    }

    pub(crate) fn from_statx(stat: &libc::statx) -> Option<Self> {
        let needed = libc::STATX_TYPE
            | libc::STATX_MODE
            | libc::STATX_NLINK
            | libc::STATX_UID
            | libc::STATX_INO
            | libc::STATX_SIZE
            | libc::STATX_MTIME
            | libc::STATX_CTIME;
        (stat.stx_mask & needed == needed).then(|| Self {
            device: libc::makedev(stat.stx_dev_major, stat.stx_dev_minor).into(),
            inode: stat.stx_ino.into(),
            mode: stat.stx_mode.into(),
            links: stat.stx_nlink.into(),
            size: stat.stx_size.into(),
            mtime_seconds: stat.stx_mtime.tv_sec.into(),
            mtime_nanoseconds: stat.stx_mtime.tv_nsec.into(),
            ctime_seconds: stat.stx_ctime.tv_sec.into(),
            ctime_nanoseconds: stat.stx_ctime.tv_nsec.into(),
            uid: stat.stx_uid.into(),
        })
    }
}

/// A reusable filesystem observation.
///
/// Mutable metadata and immutable producer attachments establish the same
/// local identity. The attachment generation never enters an action key.
#[cfg(all(
    target_os = "linux",
    any(feature = "mapping", feature = "normalized-discovery")
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileObservation {
    version: FileVersion,
    #[cfg(feature = "store")]
    attachment: Option<[u8; 16]>,
}

#[cfg(all(
    target_os = "linux",
    any(feature = "mapping", feature = "normalized-discovery")
))]
impl FileObservation {
    /// Observe the exact selected inode, without reading its contents.
    /// A retained attachment is immediately reusable; ordinary metadata
    /// observations still require the mutable-file race window.
    /// # Errors
    /// The reference changed during observation or could not be inspected.
    pub fn capture(
        path: &std::path::Path,
        version: FileVersion,
        follow: bool,
    ) -> anyhow::Result<Option<Self>> {
        #[cfg(feature = "store")]
        let attachment = if version.mode & i128::from(libc::S_IFMT) == i128::from(libc::S_IFREG) {
            match crate::intermediate_fs::intermediate_path_observation(path, follow)? {
                Some((actual, reference)) => {
                    anyhow::ensure!(
                        actual == version,
                        "retained inode changed during observation"
                    );
                    Some(reference.generation())
                }
                None => None,
            }
        } else {
            None
        };
        #[cfg(not(feature = "store"))]
        let _ = (path, follow);
        #[cfg(feature = "store")]
        if attachment.is_some() {
            return Ok(Some(Self {
                version,
                attachment,
            }));
        }
        Ok(version.is_mature().then_some(Self {
            version,
            #[cfg(feature = "store")]
            attachment: None,
        }))
    }

    /// The physical inode metadata, including observable mode and link count.
    #[must_use = "physical metadata is part of the observed identity"]
    pub const fn version(self) -> FileVersion {
        self.version
    }
}

/// Metadata digests cannot safely be memoized while a write can share the
/// same filesystem timestamp tick. ZFS and other Linux filesystems may report
/// equal ctime/mtime for two different same-size writes within one tick.
///
/// Only files older than the entire race window enter a metadata-only cache.
/// In particular, do not save a digest computed for a fresh inode and begin
/// reusing it when time passes: it might already be stale from an intervening
/// same-tick write. The window covers coarse second- and two-second-resolution
/// filesystems and Linux wall-clock rounding.
#[cfg(all(
    target_os = "linux",
    any(feature = "mapping", feature = "normalized-discovery")
))]
pub fn version_is_mature(stat: &Stat) -> bool {
    FileVersion::from(stat).is_mature()
}

#[cfg(any(
    all(unix, feature = "store"),
    all(
        target_os = "linux",
        any(feature = "mapping", feature = "normalized-discovery")
    )
))]
impl FileVersion {
    /// Whether this observation predates the shared metadata-reuse race window.
    #[must_use = "fresh metadata cannot authorize cached content"]
    pub fn is_mature(&self) -> bool {
        const RACY_WINDOW: Duration = Duration::from_secs(3);
        let Some(cutoff) = SystemTime::now()
            .checked_sub(RACY_WINDOW)
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .and_then(|duration| i128::try_from(duration.as_nanos()).ok())
        else {
            return false;
        };
        [
            (self.mtime_seconds, self.mtime_nanoseconds),
            (self.ctime_seconds, self.ctime_nanoseconds),
        ]
        .into_iter()
        .all(|(secs, nanos)| {
            (0..1_000_000_000).contains(&nanos)
                && secs
                    .checked_mul(1_000_000_000)
                    .and_then(|base| base.checked_add(nanos))
                    .is_some_and(|stamp| stamp < cutoff)
        })
    }
}

#[cfg(all(test, target_os = "linux", feature = "store"))]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::{fs, io::Write as _};

    #[test]
    fn inode_versions_agree_across_metadata_interfaces_and_detect_mutation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("source");
        let mut file = fs::File::create(&path)?;
        file.write_all(b"source bytes")?;
        let before = FileVersion::from(&file.metadata()?);
        assert_eq!(before, FileVersion::from(&rustix::fs::fstat(&file)?));
        fs::hard_link(&path, directory.path().join("alias"))?;
        let linked = FileVersion::from(&file.metadata()?);
        assert_ne!(before, linked);
        assert_eq!(linked, FileVersion::from(&rustix::fs::fstat(&file)?));
        file.write_all(b"more bytes")?;
        let modified = FileVersion::from(&file.metadata()?);
        assert_ne!(linked, modified);
        assert_eq!(modified, FileVersion::from(&rustix::fs::fstat(&file)?));
        Ok(())
    }
}
