//! Shared Linux inode identity and metadata reuse race window.
use rustix::fs::Stat;
use serde::{Deserialize, Serialize};
#[cfg(any(feature = "mapping", feature = "normalized-discovery"))]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Linux stat layouts differ by architecture. Normalize all fields without
// narrowing, including the metadata needed to detect replacement and mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileVersion([i128; 10]);

impl From<&Stat> for FileVersion {
    fn from(stat: &Stat) -> Self {
        Self([
            stat.st_dev.into(),
            stat.st_ino.into(),
            stat.st_mode.into(),
            stat.st_nlink.into(),
            stat.st_size.into(),
            stat.st_mtime.into(),
            stat.st_mtime_nsec.into(),
            stat.st_ctime.into(),
            stat.st_ctime_nsec.into(),
            stat.st_uid.into(),
        ])
    }
}

// These are the kernel's native stat buffers captured at a ptrace
// syscall-exit stop, not metadata re-read from a potentially replaced path.
#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl FileVersion {
    pub(crate) fn from_native(stat: &libc::stat) -> Self {
        Self([
            stat.st_dev.into(),
            stat.st_ino.into(),
            stat.st_mode.into(),
            stat.st_nlink.into(),
            stat.st_size.into(),
            stat.st_mtime.into(),
            stat.st_mtime_nsec.into(),
            stat.st_ctime.into(),
            stat.st_ctime_nsec.into(),
            stat.st_uid.into(),
        ])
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
        (stat.stx_mask & needed == needed).then(|| {
            Self([
                libc::makedev(stat.stx_dev_major, stat.stx_dev_minor).into(),
                stat.stx_ino.into(),
                stat.stx_mode.into(),
                stat.stx_nlink.into(),
                stat.stx_size.into(),
                stat.stx_mtime.tv_sec.into(),
                stat.stx_mtime.tv_nsec.into(),
                stat.stx_ctime.tv_sec.into(),
                stat.stx_ctime.tv_nsec.into(),
                stat.stx_uid.into(),
            ])
        })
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
#[cfg(any(feature = "mapping", feature = "normalized-discovery"))]
pub fn version_is_mature(stat: &Stat) -> bool {
    const RACY_WINDOW: Duration = Duration::from_secs(3);
    let Some(cutoff) = SystemTime::now()
        .checked_sub(RACY_WINDOW)
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|duration| i128::try_from(duration.as_nanos()).ok())
    else {
        return false;
    };
    [
        (stat.st_mtime, stat.st_mtime_nsec),
        (stat.st_ctime, stat.st_ctime_nsec),
    ]
    .into_iter()
    .all(|(secs, nanos)| {
        (0..1_000_000_000).contains(&nanos)
            && i128::from(secs)
                .checked_mul(1_000_000_000)
                .and_then(|base| base.checked_add(i128::from(nanos)))
                .is_some_and(|stamp| stamp < cutoff)
    })
}
