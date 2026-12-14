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
const MAX_SOURCE: u64 = 128 * 1024;

/// Read a regular file, never a pipe/device. The canonical spelling and
/// content are checked again at publication, not inferred from timestamps.
fn read_regular(path: &Path, limit: u64) -> Option<(PathBuf, String)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > limit {
        return None;
    }
    let bytes = sccache_bounded_io::read(file, limit).ok()?;
    let canonical = path.canonicalize().ok()?;
    Some((canonical, String::from_utf8(bytes).ok()?))
}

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
        match (expected, fs::metadata(path)) {
            (None, Err(error))
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
            {
                Lookup::Missing
            }
            (expected, Ok(metadata)) if metadata.is_file() && metadata.len() <= MAX_HEADER => {
                let Some((canonical, contents)) = read_regular(path, MAX_HEADER) else {
                    return Lookup::Unknown;
                };
                if let Some((expected_path, blob)) = expected {
                    // A shadowing overlay must not be mistaken for a release
                    // header. Caller-only files have their own content witness.
                    if canonical != expected_path
                        || contents.len() as u64 != blob.size
                        || ContentId::of(contents.as_bytes()) != blob.id
                    {
                        return Lookup::Unknown;
                    }
                }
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

/// Only a supported, single-source explicit object compile is worth asking
/// the static evaluator about. This filter has no filesystem or compiler I/O.
pub(super) fn file_candidate(args: &[OsString]) -> bool {
    invocation(args).is_some_and(|i| {
        i.source != Path::new("-")
            && i.source != Path::new("/dev/null")
            && i.output != Path::new("/dev/null")
            && compiler_probe_parser::admission::supports_options(&i.options)
    })
}

/// Recheck a prepared file-backed result immediately before delivery.
pub(super) fn validate_file(managed: &ManagedEnvironment, admitted: &Admitted) -> bool {
    let source_path = &admitted.receipt.source_path;
    read_regular(source_path, MAX_SOURCE).is_some_and(|(_, source)| {
        admitted
            .receipt
            .validates(&source, &InstalledNamespace(managed))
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
    if !compiler_probe_parser::admission::supports_options(&invocation.options) {
        return Ok(None);
    }
    let Some(compiler) = managed.compiler(executable)? else {
        return Ok(None);
    };
    if !matches!(
        compiler.driver,
        crate::build_runtime::CompilerDriver::Gcc { cxx: false, .. }
    ) {
        return Ok(None);
    }
    let Some(profile) = managed.static_probe_profile(compiler.digest)? else {
        return Ok(None);
    };
    let mut snapshot = None;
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
    } else if stdin.is_none() {
        let path = cwd.join(&invocation.source);
        snapshot = read_regular(&path, MAX_SOURCE);
        let Some((_, source)) = &snapshot else {
            return Ok(None);
        };
        (source.as_str(), path)
    } else {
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
    if !result.receipt.validates(source, &namespace)
        || snapshot.as_ref().is_some_and(|expected| {
            read_regular(&source_path, MAX_SOURCE).as_ref() != Some(expected)
        })
    {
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
        assert!(file_candidate(&args(&[
            "-c",
            "-O0",
            "feature.c",
            "-o",
            "feature.o"
        ])));
        assert!(!file_candidate(&args(&[
            "-c",
            "-MD",
            "feature.c",
            "-o",
            "feature.o"
        ])));
        assert!(!file_candidate(&args(&[
            "-c",
            "-fsanitize=address",
            "feature.c",
            "-o",
            "feature.o"
        ])));
        assert!(!file_candidate(&args(&[
            "-c",
            "-x",
            "c++",
            "feature.c",
            "-o",
            "feature.o"
        ])));
    }
}
