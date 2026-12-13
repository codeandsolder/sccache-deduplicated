//! Compiler-visible logical filesystem statistics. Physical disk capacity,
//! filesystem type and allocation policy are not action inputs.
use super::super::{get, put, read_bytes, write_bytes};
use crate::{logical_metadata::LOGICAL_BLOCK_SIZE, runtime_receipt::overlay::LogicalIdentity};
use anyhow::Result;
use nix::unistd::Pid;
use std::mem::{offset_of, size_of};

// Linux's native statfs ABI has f_flags directly after f_frsize; libc
// represents that word and the reserved tail as private padding on both
// supported GNU 64-bit architectures.
const FLAGS_OFFSET: usize = offset_of!(libc::statfs, f_frsize) + size_of::<libc::c_long>();
const SEMANTIC_FLAGS: u64 = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
const ST_VALID: u64 = 0x20;
const INODES: u64 = 1 << 32;

pub(super) fn normalize(pid: Pid, address: usize, identity: LogicalIdentity) -> Result<()> {
    let original = read_bytes::<{ size_of::<libc::statfs>() }>(pid, address)?;
    let flags = u64::from_ne_bytes(get(&original, FLAGS_OFFSET));
    let mut normalized = [0; size_of::<libc::statfs>()];
    let block_size = u64::from(LOGICAL_BLOCK_SIZE);
    let blocks = (1_u64 << 40) / block_size;
    // Logical storage has a fixed advertised capacity, not a reservation.
    // Actual I/O errors, read-only bindings and execution permissions remain
    // enforced by the kernel. Do not expose host free space or mount tuning.
    for (offset, value) in [
        (
            offset_of!(libc::statfs, f_type),
            libc::FUSE_SUPER_MAGIC.cast_unsigned(),
        ),
        (offset_of!(libc::statfs, f_bsize), block_size),
        (offset_of!(libc::statfs, f_frsize), block_size),
        (offset_of!(libc::statfs, f_blocks), blocks),
        (offset_of!(libc::statfs, f_bfree), blocks),
        (offset_of!(libc::statfs, f_bavail), blocks),
        (offset_of!(libc::statfs, f_files), INODES),
        (offset_of!(libc::statfs, f_ffree), INODES),
        (offset_of!(libc::statfs, f_namelen), 255),
        (offset_of!(libc::statfs, f_fsid), identity.device),
        (FLAGS_OFFSET, (flags & SEMANTIC_FLAGS) | ST_VALID),
    ] {
        put(&mut normalized, offset, value.to_ne_bytes());
    }
    write_bytes(pid, address, &normalized)
}
