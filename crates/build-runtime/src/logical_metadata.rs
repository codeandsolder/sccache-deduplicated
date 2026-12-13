//! Logical filesystem allocation, independent of physical storage.

/// Preferred logical I/O block size (not the 512-byte stat accounting unit).
pub const LOGICAL_BLOCK_SIZE: u32 = 4096;

/// Apparent length and dense logical allocation in POSIX 512-byte units.
pub struct LogicalAllocation {
    pub size: u64,
    pub blocks: u64,
}

impl LogicalAllocation {
    #[must_use = "use the logical directory allocation"]
    pub const fn directory() -> Self {
        Self::file(0)
    }

    #[must_use = "use the logical file allocation"]
    pub const fn file(size: u64) -> Self {
        Self {
            size,
            blocks: size.div_ceil(512),
        }
    }
}
