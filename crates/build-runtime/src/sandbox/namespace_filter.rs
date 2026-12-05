//! Discovery runs in caller namespaces, where /proc/sys can be read-only.
//! Seal namespace creation at the syscall boundary after Bubblewrap setup,
//! rather than relying on a writable user-namespace sysctl.

use std::{
    fs::File,
    io::{Seek, Write},
};

use anyhow::Result;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

pub(super) fn create() -> Result<File> {
    let load = u16::try_from(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS)?;
    let eq = u16::try_from(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K)?;
    let jset = u16::try_from(libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K)?;
    let ret = u16::try_from(libc::BPF_RET | libc::BPF_K)?;
    let statement = |code, k| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code, k, jt, jf| libc::sock_filter { code, jt, jf, k };
    let errno = |code| -> Result<u32> { Ok(libc::SECCOMP_RET_ERRNO | u32::try_from(code)?) };
    let denied = errno(libc::EPERM)?;
    let kill = libc::SECCOMP_RET_KILL_PROCESS;
    let mut rules = vec![
        statement(
            load,
            u32::try_from(std::mem::offset_of!(libc::seccomp_data, arch))?,
        ),
        jump(eq, AUDIT_ARCH, 1, 0),
        statement(ret, kill),
        statement(
            load,
            u32::try_from(std::mem::offset_of!(libc::seccomp_data, nr))?,
        ),
    ];
    // Reject the alternate x32 syscall ABI; its numbers do not have the
    // native x86-64 ABI's meaning.
    #[cfg(target_arch = "x86_64")]
    rules.extend([jump(jset, 0x4000_0000, 0, 1), statement(ret, kill)]);

    for syscall in [libc::SYS_unshare, libc::SYS_setns] {
        rules.extend([
            jump(eq, u32::try_from(syscall)?, 0, 1),
            statement(ret, denied),
        ]);
    }

    // clone3's flags live behind a userspace pointer, inaccessible to
    // classic seccomp BPF. ENOSYS permits normal libc thread/process creation
    // to fall back to clone, where the namespace bits can be checked.
    rules.extend([
        jump(eq, u32::try_from(libc::SYS_clone3)?, 0, 1),
        statement(ret, errno(libc::ENOSYS)?),
        jump(eq, u32::try_from(libc::SYS_clone)?, 0, 3),
        statement(
            load,
            u32::try_from(std::mem::offset_of!(libc::seccomp_data, args))?,
        ),
        jump(
            jset,
            u32::try_from(
                libc::CLONE_NEWUSER
                    | libc::CLONE_NEWNS
                    | libc::CLONE_NEWPID
                    | libc::CLONE_NEWNET
                    | libc::CLONE_NEWIPC
                    | libc::CLONE_NEWUTS
                    | libc::CLONE_NEWCGROUP,
            )?,
            0,
            1,
        ),
        statement(ret, denied),
        statement(ret, libc::SECCOMP_RET_ALLOW),
    ]);

    // Bubblewrap consumes a native-endian array of struct sock_filter.
    // Encode fields explicitly rather than exposing struct padding.
    let mut file = tempfile::tempfile()?;
    for rule in rules {
        file.write_all(&rule.code.to_ne_bytes())?;
        file.write_all(&[rule.jt, rule.jf])?;
        file.write_all(&rule.k.to_ne_bytes())?;
    }
    file.rewind()?;
    Ok(file)
}
