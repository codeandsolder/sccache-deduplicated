//! Shared Linux inode identity and metadata reuse race window.
use rustix::fs::Stat;
use serde::{Deserialize, Serialize};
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

/// Metadata digests cannot safely be memoized while a write can share the
/// same filesystem timestamp tick. ZFS and other Linux filesystems may report
/// equal ctime/mtime for two different same-size writes within one tick.
///
/// Only files older than the entire race window enter a metadata-only cache.
/// In particular, do not save a digest computed for a fresh inode and begin
/// reusing it when time passes: it might already be stale from an intervening
/// same-tick write. The window covers coarse second- and two-second-resolution
/// filesystems and Linux wall-clock rounding.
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
