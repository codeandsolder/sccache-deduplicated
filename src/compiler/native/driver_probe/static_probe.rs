//! Static object synthesis for explicit managed C source probes. Admission
//! binds the exact installed driver and profile; ordinary execution remains
//! the only path for unmodelled compiler semantics.
use crate::{build_runtime::ContentId, server::shared::installations::ManagedEnvironment};
use compiler_probe_parser::{
    Language,
    admission::{Admitted, Request},
    namespace::{Lookup, Namespace},
};
use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    io::ErrorKind,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
};

const MAX_HEADER: u64 = 2 * 1024 * 1024;

struct InstalledNamespace<'a>(&'a ManagedEnvironment);
impl Namespace for InstalledNamespace<'_> {
    fn lookup(&self, path: &Path) -> Lookup {
        let Ok(expected) = self
            .0
            .layout()
            .and_then(|layout| layout.resolved_file(path))
        else {
            return Lookup::Unknown;
        };
        let metadata = fs::metadata(path);
        match (expected, metadata) {
            (None, Err(error))
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
            {
                Lookup::Missing
            }
            (Some((canonical, blob)), Ok(metadata))
                if metadata.is_file() && metadata.len() == blob.size && blob.size <= MAX_HEADER =>
            {
                // Use the caller's actual selected file and compare it with
                // the admitted image. A shadowing overlay must not be
                // mistaken for a release-provided header.
                let Ok(file) = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
                    .open(path)
                else {
                    return Lookup::Unknown;
                };
                if !file
                    .metadata()
                    .is_ok_and(|m| m.is_file() && m.len() == blob.size)
                {
                    return Lookup::Unknown;
                }
                let Ok(bytes) = sccache_bounded_io::read(file, MAX_HEADER) else {
                    return Lookup::Unknown;
                };
                if bytes.len() as u64 != blob.size
                    || ContentId::of(&bytes) != blob.id
                    || !path.canonicalize().is_ok_and(|p| p == canonical)
                {
                    return Lookup::Unknown;
                }
                let Ok(contents) = String::from_utf8(bytes) else {
                    return Lookup::Unknown;
                };
                Lookup::File {
                    canonical,
                    contents: contents.into(),
                }
            }
            _ => Lookup::Unknown,
        }
    }
}

struct Invocation {
    source: PathBuf,
    output: PathBuf,
    options: Vec<String>,
}

/// Explicit object-only action, one C translation unit, one declared output.
/// Keep source/action/output operands out of the profile's option selector.
fn invocation(args: &[OsString]) -> Option<Invocation> {
    let mut iter = args.iter();
    let mut compile = false;
    let mut language = None;
    let mut source = None;
    let mut output = None;
    let mut options = Vec::new();
    while let Some(arg) = iter.next() {
        let arg = arg.to_str()?;
        match arg {
            "-c" if !compile => compile = true,
            "-c" => return None,
            "-x" if language.is_none() && source.is_none() => {
                language = Some(iter.next()?.to_str()?)
            }
            "-x" => return None,
            "-o" if output.is_none() => output = Some(PathBuf::from(iter.next()?)),
            "-o" => return None,
            "-D" | "-U" => {
                options.push(arg.to_owned());
                options.push(iter.next()?.to_str()?.to_owned());
            }
            "-" => {
                if source.replace(PathBuf::from(arg)).is_some() {
                    return None;
                }
            }
            _ if arg.starts_with("-x") && language.is_none() && source.is_none() => {
                language = Some(&arg[2..])
            }
            _ if arg.starts_with("-o") && output.is_none() => {
                output = Some(PathBuf::from(&arg[2..]))
            }
            _ if arg.starts_with('-') => options.push(arg.to_owned()),
            _ if !arg.starts_with('@') => {
                if source.replace(PathBuf::from(arg)).is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let source = source?;
    if !compile
        || language.is_some_and(|lang| lang != "c")
        || language.is_none() && source.extension().is_none_or(|ext| ext != "c")
    {
        return None;
    }
    Some(Invocation {
        source,
        output: output?,
        options,
    })
}

/// The ordinary probe dispatcher has already established the actual C
/// driver grammar and absence of caller extensions. Only admitted profiles
/// in the selected image can authorize this path.
pub(super) fn synthesize(
    managed: &ManagedEnvironment,
    executable: &Path,
    cwd: &Path,
    args: &[OsString],
    stdin: Option<&[u8]>,
) -> anyhow::Result<Option<Admitted>> {
    let Some(invocation) = invocation(args) else {
        return Ok(None);
    };
    if !matches!(
        invocation.output.to_str(),
        Some("/dev/null" | "/sccache-probe-output/probe")
    ) {
        return Ok(None);
    }
    use std::os::unix::fs::FileTypeExt as _;
    if invocation.output == Path::new("/dev/null")
        && !fs::metadata("/dev/null").is_ok_and(|m| m.file_type().is_char_device())
    {
        return Ok(None);
    }
    let (source, source_path) = if invocation.source == Path::new("-") {
        let Some(source) = stdin.and_then(|s| std::str::from_utf8(s).ok()) else {
            return Ok(None);
        };
        (source, cwd.join(".sccache-stdin"))
    } else if invocation.source == Path::new("/dev/null") && stdin.is_none() {
        if !fs::metadata("/dev/null").is_ok_and(|m| m.file_type().is_char_device()) {
            return Ok(None);
        }
        ("", PathBuf::from("/dev/null"))
    } else {
        return Ok(None);
    };
    let Some(compiler) = managed.compiler(executable)? else {
        return Ok(None);
    };
    let Some(profile) = managed.static_probe_profile(compiler.digest)? else {
        return Ok(None);
    };
    let namespace = InstalledNamespace(managed);
    let request = Request {
        generation: managed.id().0,
        driver: compiler.digest.0,
        language: Language::C,
        source,
        source_path: &source_path,
        options: &invocation.options,
    };
    let Ok(result) = profile.admit(request, &namespace) else {
        return Ok(None);
    };
    // Source bytes are already captured in stdin. All header reads and
    // negative lookups are rechecked before staged artifact publication.
    if !result.receipt.validates(source, &namespace) {
        return Ok(None);
    }
    Ok(Some(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_single_explicit_c_object_action_is_parsed() {
        let args = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        let parsed = invocation(&args(&[
            "-c",
            "-x",
            "c",
            "-D",
            "NAME=3",
            "-O0",
            "-",
            "-o",
            "/dev/null",
        ]))
        .unwrap();
        assert_eq!(parsed.options, ["-D", "NAME=3", "-O0"]);
        assert_eq!(parsed.source, Path::new("-"));
        assert!(invocation(&args(&["-c", "-x", "c++", "-", "-o", "/dev/null"])).is_none());
        assert!(invocation(&args(&["-c", "a.c", "b.c", "-o", "out.o"])).is_none());
        assert!(invocation(&args(&["-E", "-x", "c", "-", "-o", "/dev/null"])).is_none());
    }
}
