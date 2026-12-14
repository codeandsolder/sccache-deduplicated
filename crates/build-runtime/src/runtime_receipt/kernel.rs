//! Namespace entries supplied by Bubblewrap after mounting the CAS root.
//! Never resolve these names against the caller's filesystem.
#[cfg(target_os = "linux")]
use crate::BuildPath;

#[cfg(target_os = "linux")]
pub fn mounted(path: &BuildPath) -> bool {
    path.within(b"/proc") || path.within(b"/dev")
}

/// A process-owned magic link, after resolving self/thread-self.
/// Linux identifies each process and thread in the mounted PID namespace.
#[cfg(all(
    target_os = "linux",
    feature = "mapping",
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn process_link_name(path: &BuildPath) -> bool {
    let Some(suffix) = path.as_bytes().strip_prefix(b"/proc/") else {
        return false;
    };
    let mut parts = suffix.split(|byte| *byte == b'/');
    let numeric = |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
    if !parts.next().is_some_and(numeric) {
        return false;
    }
    let mut name = parts.next();
    if name == Some(b"task") {
        if !parts.next().is_some_and(numeric) {
            return false;
        }
        name = parts.next();
    }
    match name {
        Some(b"exe" | b"cwd" | b"root") => parts.next().is_none(),
        Some(b"fd") => parts.next().is_some_and(numeric) && parts.next().is_none(),
        _ => false,
    }
}

#[cfg(all(
    target_os = "linux",
    feature = "mapping",
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn descriptor_link_name(path: &BuildPath) -> bool {
    let mut parts = path.as_bytes().rsplit(|byte| *byte == b'/');
    parts.next();
    parts.next() == Some(b"fd") && process_link_name(path)
}

#[cfg(all(
    target_os = "linux",
    feature = "mapping",
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn executable_link_name(path: &BuildPath) -> bool {
    path.as_bytes().ends_with(b"/exe") && process_link_name(path)
}

#[cfg(target_os = "linux")]
pub fn fixed_entry(path: &BuildPath) -> Option<super::overlay::PathKind> {
    use super::overlay::PathKind as K;
    Some(match path.as_bytes() {
        b"/proc" | b"/dev" | b"/dev/pts" | b"/dev/shm" => K::Directory,
        b"/dev/null" | b"/dev/zero" | b"/dev/full" | b"/dev/random" | b"/dev/urandom"
        | b"/dev/tty" | b"/dev/pts/ptmx" => K::CharacterDevice,
        b"/dev/fd" => K::Symlink(b"/proc/self/fd".to_vec()),
        b"/dev/stdin" => K::Symlink(b"/proc/self/fd/0".to_vec()),
        b"/dev/stdout" => K::Symlink(b"/proc/self/fd/1".to_vec()),
        b"/dev/stderr" => K::Symlink(b"/proc/self/fd/2".to_vec()),
        b"/dev/ptmx" => K::Symlink(b"pts/ptmx".to_vec()),
        _ => return None,
    })
}
