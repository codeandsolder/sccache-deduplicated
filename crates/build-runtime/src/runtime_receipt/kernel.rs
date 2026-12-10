//! Namespace entries supplied by Bubblewrap after mounting the CAS root.
//! Never resolve these names against the caller's filesystem.
use crate::BuildPath;

#[cfg(target_os = "linux")]
pub fn mounted(path: &BuildPath) -> bool {
    path.within(b"/proc") || path.within(b"/dev")
}

/// Process-relative procfs link names that refer back into the execution
/// namespace. The actual target is captured in the stopped tracee.
pub fn process_link_name(path: &BuildPath) -> bool {
    [b"/proc/self/".as_slice(), b"/proc/thread-self/"]
        .iter()
        .filter_map(|prefix| path.as_bytes().strip_prefix(*prefix))
        .any(|suffix| {
            matches!(suffix, b"exe" | b"cwd" | b"root")
                || suffix
                    .strip_prefix(b"fd/")
                    .is_some_and(|fd| !fd.is_empty() && fd.iter().all(u8::is_ascii_digit))
        })
}

#[cfg(target_os = "linux")]
pub fn fixed_entry(path: &BuildPath) -> Option<super::overlay::PathKind> {
    use super::overlay::PathKind as K;
    Some(match path.as_bytes() {
        b"/proc"
        | b"/proc/self"
        | b"/proc/thread-self"
        | b"/proc/self/fd"
        | b"/proc/thread-self/fd"
        | b"/dev"
        | b"/dev/pts"
        | b"/dev/shm" => K::Directory,
        // The kernel filesystem registry belongs to the execution platform
        // contract, not the caller's root. Coreutils consults it when
        // checking whether procfs link resolution is supported.
        b"/proc/filesystems" => K::File,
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
