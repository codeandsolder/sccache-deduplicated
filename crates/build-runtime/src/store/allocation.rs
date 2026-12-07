//! Physical allocation ledger for immutable CAS inodes.
//! Content lengths remain independent, for integrity and transfer limits.
use std::{fs, io, os::unix::fs::MetadataExt as _, path::Path};

use anyhow::{Context, Result, ensure};
use redb::{ReadTransaction, ReadableTable, Table, TableDefinition, WriteTransaction};

use crate::ContentId;

const OBJECTS: TableDefinition<'static, &[u8; 32], u64> =
    TableDefinition::new("blob_allocations_v1");
const TOTALS: TableDefinition<'static, u8, u64> = TableDefinition::new("allocation_totals_v1");

#[derive(Clone, Copy)]
pub(super) enum Class {
    Live = 0,
    Pending = 1,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Totals {
    pub live: u64,
    pub pending: u64,
}

impl Totals {
    pub fn resident(self) -> Result<u64> {
        self.live
            .checked_add(self.pending)
            .context("CAS allocation overflow")
    }
}

/// POSIX `st_blocks` is expressed in 512-byte units regardless of filesystem
/// block size. Neither logical length nor compressed container length is an
/// allocation measurement.
pub(super) fn bytes(metadata: &fs::Metadata) -> Result<u64> {
    metadata
        .blocks()
        .checked_mul(512)
        .context("CAS allocation overflow")
}

/// Forecast one dense file without assuming compression or sparse extents.
/// statvfs gives the filesystem-reported allocation quantum. This is a
/// data-extent budget, not an upper bound on filesystem metadata, COW or
/// replication overhead. In particular ZFS reports its recordsize.
#[derive(Clone, Copy)]
pub(super) struct Forecast {
    quantum: u64,
}

impl Forecast {
    pub fn new(path: &Path) -> Result<Self> {
        let quantum = rustix::fs::statvfs(path)?.f_frsize;
        ensure!(quantum > 0, "invalid CAS allocation quantum");
        Ok(Self { quantum })
    }

    pub fn file(self, size: u64, encoding: crate::BlobEncoding) -> Result<u64> {
        let physical = crate::blob_codec::physical_bound(size, encoding)?;
        // Even a raw empty file consumes an inode. Charge one extent as a
        // conservative per-file minimum, independently of logical length.
        physical
            .div_ceil(self.quantum)
            .max(1)
            .checked_mul(self.quantum)
            .context("CAS allocation forecast overflow")
    }
}

pub(super) fn measure(path: &Path) -> Result<u64> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(metadata.is_file(), "invalid CAS blob inode");
            bytes(&metadata)
        }
        // A missing indexed file is repaired by normal content publication.
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn totals(read: &ReadTransaction) -> Result<Totals> {
    let table = read.open_table(TOTALS)?;
    Ok(Totals {
        live: table
            .get(Class::Live as u8)?
            .context("missing live allocation")?
            .value(),
        pending: table
            .get(Class::Pending as u8)?
            .context("missing pending allocation")?
            .value(),
    })
}

pub(super) struct Ledger<'txn> {
    objects: Table<'txn, &'static [u8; 32], u64>,
    totals: Table<'txn, u8, u64>,
}

impl<'txn> Ledger<'txn> {
    pub fn open(write: &'txn WriteTransaction) -> Result<Self> {
        Ok(Self {
            objects: write.open_table(OBJECTS)?,
            totals: write.open_table(TOTALS)?,
        })
    }

    pub fn reset(&mut self) -> Result<()> {
        self.objects.retain(|_, _| false)?;
        self.totals.insert(Class::Live as u8, 0)?;
        self.totals.insert(Class::Pending as u8, 0)?;
        Ok(())
    }

    fn adjust(&mut self, class: Class, removed: u64, added: u64) -> Result<()> {
        let key = class as u8;
        let old = self
            .totals
            .get(key)?
            .context("missing CAS allocation counter")?
            .value();
        let new = old
            .checked_sub(removed)
            .and_then(|v| v.checked_add(added))
            .context("CAS allocation counter overflow or underflow")?;
        self.totals.insert(key, new)?;
        Ok(())
    }

    /// Move an indexed inode between live and pending, replace its measured
    /// allocation after repair, or forget it only after successful unlink.
    pub fn transition(
        &mut self,
        id: ContentId,
        from: Option<Class>,
        to: Option<Class>,
        measured: Option<u64>,
    ) -> Result<()> {
        let old = self.objects.get(&id.0)?.map(|entry| entry.value());
        ensure!(
            old.is_some() == from.is_some(),
            "inconsistent CAS allocation ledger"
        );
        if let Some(class) = from {
            self.adjust(class, old.context("missing CAS inode allocation")?, 0)?;
        }
        if let Some(class) = to {
            let allocation = measured.or(old).context("missing new CAS allocation")?;
            self.adjust(class, 0, allocation)?;
            self.objects.insert(&id.0, allocation)?;
        } else {
            self.objects.remove(&id.0)?;
        }
        Ok(())
    }
}

/// Read the same recorded allocation used by retention and admission. No
/// filesystem scan in the eviction ranking or dashboard fast paths.
pub(super) fn allocated(
    read: &ReadTransaction,
) -> Result<redb::ReadOnlyTable<&'static [u8; 32], u64>> {
    Ok(read.open_table(OBJECTS)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BlobEncoding;

    #[test]
    fn forecast_rounds_each_inode_and_checks_overflow() -> Result<()> {
        for quantum in [512, 4096, 131_072] {
            let forecast = Forecast { quantum };
            for encoding in [BlobEncoding::Raw, BlobEncoding::ZstdChunks] {
                assert_eq!(forecast.file(0, encoding)?, quantum);
                for size in [1, quantum - 1, quantum, quantum + 1, 262_144, 262_145] {
                    let bytes = crate::blob_codec::physical_bound(size, encoding)?;
                    let charge = forecast.file(size, encoding)?;
                    assert!(charge >= bytes);
                    assert!(charge - bytes < quantum);
                    assert_eq!(charge % quantum, 0);
                }
            }
            assert!(forecast.file(u64::MAX, BlobEncoding::Raw).is_err());
        }
        Ok(())
    }
}
