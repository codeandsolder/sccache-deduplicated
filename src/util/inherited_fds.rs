//! Descriptor cleanup belongs to single-threaded process startup, before any
//! runtime or network client has acquired resources.
use std::io;
use std::os::fd::RawFd;

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
fn unpreserved_ranges(preserve: &[RawFd]) -> Vec<(u32, u32)> {
    let mut preserve: Vec<_> = preserve.iter().copied().filter(|fd| *fd > 2).collect();
    preserve.sort_unstable();
    preserve.dedup();
    let mut first = 3;
    let mut ranges = Vec::with_capacity(preserve.len() + 1);
    for fd in preserve {
        let fd = fd.cast_unsigned();
        if first < fd {
            ranges.push((first, fd - 1));
        }
        first = fd + 1;
    }
    ranges.push((first, u32::MAX));
    ranges
}

/// # Safety
/// No other thread may allocate, close or use unpreserved descriptors. All
/// unpreserved descriptors above stderr must be inherited, unowned resources.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
unsafe fn close_ranges(preserve: &[RawFd]) -> io::Result<()> {
    for (first, last) in unpreserved_ranges(preserve) {
        // SAFETY: the caller guarantees ownership of the complete range;
        // preserved descriptors have been excluded. No pointer arguments.
        #[cfg(target_os = "linux")]
        let status = unsafe { libc::syscall(libc::SYS_close_range, first, last, 0_u32) };
        // SAFETY: same ownership contract as the Linux range syscall.
        #[cfg(target_os = "freebsd")]
        let status = unsafe { libc::close_range(first, last, 0) };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn listed_fds() -> io::Result<Vec<RawFd>> {
    // /dev/fd need not expose the complete descriptor table. Procfs does.
    std::fs::read_dir("/proc/self/fd")?
        .map(|entry| {
            entry?
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid procfs descriptor entry",
                    )
                })
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn listed_fds() -> io::Result<Vec<RawFd>> {
    use std::mem::{MaybeUninit, size_of};
    let width = size_of::<libc::proc_fdinfo>();
    // SAFETY: getpid has no preconditions. A null buffer requests the size.
    let pid = unsafe { libc::getpid() };
    // SAFETY: no buffer is supplied and the requested size is zero.
    let needed =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Err(io::Error::last_os_error());
    }
    let mut count = (needed.cast_unsigned() as usize)
        .div_ceil(width)
        .saturating_add(16);
    loop {
        let bytes = count
            .checked_mul(width)
            .and_then(|n| i32::try_from(n).ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "descriptor table too large")
            })?;
        let mut entries = Vec::<MaybeUninit<libc::proc_fdinfo>>::with_capacity(count);
        // SAFETY: the buffer has capacity for `bytes` writable bytes. The
        // kernel returns the number of initialized bytes, not a pointer.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                entries.as_mut_ptr().cast(),
                bytes,
            )
        };
        if written <= 0 {
            return Err(io::Error::last_os_error());
        }
        if written >= bytes {
            count = count.checked_mul(2).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "descriptor table too large")
            })?;
            continue;
        }
        let written = written.cast_unsigned() as usize;
        if !written.is_multiple_of(width) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "partial descriptor table entry",
            ));
        }
        // SAFETY: the successful call initialized this many complete records.
        unsafe { entries.set_len(written / width) };
        return Ok(entries
            .into_iter()
            .map(|entry| {
                // SAFETY: only complete initialized records were included above.
                unsafe { entry.assume_init() }.proc_fd
            })
            .collect());
    }
}

/// # Safety
/// Startup must be single-threaded. No Rust resource may own an unpreserved
/// descriptor above stderr; ownership of preserved descriptors remains intact.
pub(super) unsafe fn close_inherited_fds(preserve: &[RawFd]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: caller provides the required descriptor ownership contract.
        if unsafe { close_ranges(preserve) }.is_ok() {
            return Ok(());
        }
    }
    #[cfg(target_os = "freebsd")]
    {
        // SAFETY: caller provides the required descriptor ownership contract.
        unsafe { close_ranges(preserve) }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // Collect first so enumeration's own descriptor is already closed.
        for fd in listed_fds()? {
            if fd > 2 && !preserve.contains(&fd) {
                // SAFETY: all non-preserved descriptors belong to startup.
                if unsafe { libc::close(fd) } != 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::EBADF) {
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
    {
        let _ = preserve;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "complete inherited descriptor cleanup is unsupported on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_ranges_exclude_every_preserved_descriptor() {
        assert_eq!(unpreserved_ranges(&[]), [(3, u32::MAX)]);
        assert_eq!(
            unpreserved_ranges(&[70000, 3, 5, 5, 0, 2, 4, 70002]),
            [(6, 69999), (70001, 70001), (70003, u32::MAX)]
        );
        assert_eq!(
            unpreserved_ranges(&[i32::MAX]),
            [
                (3, i32::MAX.cast_unsigned() - 1),
                (i32::MAX.cast_unsigned() + 1, u32::MAX)
            ]
        );
    }
}
