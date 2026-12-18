//! Static admission of small C source actions. The ordinary native compiler
//! remains the artifact and diagnostic producer. A closed source proof
//! eliminates a separate preprocessing query and makes the action reusable
//! independently of the caller's temporary source and output names.
use super::{
    Language,
    c::{CCompilerKind, ParsedArguments},
    c_tokens::word_len,
};
use crate::build_runtime::ContentId;
use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_SOURCE: u64 = 16 * 1024;
pub(super) const ROOT: &str = "/__sccache/native/static-probe";

#[derive(Clone, Debug)]
pub(super) struct Source {
    pub bytes: Arc<[u8]>,
    pub original: PathBuf,
    pub closed: bool,
}
impl Source {
    /// Identity of the closed replay, including the filename retained in
    /// compiler diagnostics and object metadata, but not its checkout root.
    pub fn replay_identity(
        &self,
        compiler: ContentId,
        args: &ParsedArguments,
        environment: &[(OsString, OsString)],
    ) -> anyhow::Result<ContentId> {
        Ok(ContentId(sccache_binary_codec::encoding().digest(
            b"sccache-static-source-replay-v2\0",
            &(
                compiler,
                ContentId::of(&self.bytes),
                self.logical_input().as_os_str().as_encoded_bytes(),
                format!("{:?}", args.language),
                &args.common_args,
                &args.preprocessor_args,
                &args.arch_args,
                environment,
            ),
        )?))
    }

    // Preserve the basename (including the ELF STT_FILE identity) and
    // preserve the distinction between file, null-device and stdin input.
    pub fn logical_input(&self) -> PathBuf {
        if self.closed
            && !matches!(self.original.to_str(), Some("-" | "/dev/null"))
            && let Some(name) = self.original.file_name()
        {
            Path::new(ROOT).join(name)
        } else {
            self.original.clone()
        }
    }

    pub fn diagnostic_source(&self) -> Option<(PathBuf, PathBuf)> {
        let logical = self.logical_input();
        (logical != self.original).then(|| (logical, self.original.clone()))
    }
}

pub(super) fn same_version(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

pub(super) fn read_regular_bytes(path: &Path, limit: u64) -> Option<(Vec<u8>, fs::Metadata)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > limit {
        return None;
    }
    let bytes = sccache_bounded_io::read(&file, limit).ok()?;
    if !same_version(&metadata, &file.metadata().ok()?) {
        return None;
    }
    Some((bytes, metadata))
}

/// Use the ordinary C parser's output and option inventory; never classify
/// side effects by a source filename such as conftest.c.
pub(super) fn capture(
    kind: CCompilerKind,
    args: &ParsedArguments,
    cwd: &Path,
    stdin: Option<&Arc<[u8]>>,
    environment: &[(OsString, OsString)],
) -> Option<Source> {
    if !matches!(kind, CCompilerKind::Gcc | CCompilerKind::Clang)
        || !matches!(args.language, Language::C | Language::Cxx)
        || args.compilation_flag != "-c"
        || args.outputs.len() != 1
        || args.outputs.get("obj").is_none_or(|o| o.optional)
        || !args.dependency_args.is_empty()
        || args.depfile.is_some()
        || !args.extra_dist_files.is_empty()
        || !args.extra_hash_files.is_empty()
        || !args.named_module_files.is_empty()
        || args.profile_generate
        || super::canonical_native::observes_invocation(args)
        || super::canonical_native::serialized_compiler_paths(args)
        || !ordinary_options(args)
        || !ordinary_environment(environment)
        || args
            .preprocessor_args
            .iter()
            .chain(&args.common_args)
            .chain(&args.arch_args)
            .any(|arg| memchr::memmem::find(arg.as_encoded_bytes(), ROOT.as_bytes()).is_some())
    {
        return None;
    }
    let output = cwd.join(&args.outputs.get("obj")?.path);
    let bytes = if args.input == Path::new("-") {
        let bytes = stdin?;
        if bytes.len() as u64 > MAX_SOURCE {
            return None;
        }
        Arc::clone(bytes)
    } else if args.input == Path::new("/dev/null") {
        if stdin.is_some() || !super::discovery::sandbox_null_input(&args.input).ok()? {
            return None;
        }
        Arc::from([])
    } else {
        if stdin.is_some() {
            return None;
        }
        let path = cwd.join(&args.input);
        let (bytes, meta) = read_regular_bytes(&path, MAX_SOURCE)?;
        if path == output
            || fs::metadata(&output).is_ok_and(|o| meta.dev() == o.dev() && meta.ino() == o.ino())
        {
            return None;
        }
        bytes.into()
    };
    if bytes.is_empty()
        || bytes.contains(&0)
        || memchr::memmem::find(&bytes, ROOT.as_bytes()).is_some()
    {
        // Preserve the existing tokenless-translation-unit fast path.
        return None;
    }
    if args.input != Path::new("-")
        && args.input != Path::new("/dev/null")
        && args.input.file_name().and_then(|n| n.to_str()).is_none()
    {
        return None;
    }
    let mut has_token = false;
    let _ = tokens_are_closed(&bytes, true, &mut |_| {
        has_token = true;
        true
    });
    if !has_token && closed_source(&bytes) {
        return None;
    }
    let closed = super::canonical_native::project_coordinate(cwd)
        && closed_arguments(args, environment)
        && closed_source(&bytes);
    // The existing source replay path owns unproven source-level inputs
    // (including relative headers, __TIMESTAMP__, and preprocessing output).
    if !closed {
        return None;
    }
    Some(Source {
        bytes,
        original: args.input.clone(),
        closed,
    })
}

/// A literal tokenless probe has no declarations, functions or macro use.
/// Freeze its original bytes, and execute the same reduced driver options
/// we key. Unknown options, diagnostics, targets and source extensions keep
/// the normal path; there is no speculative compile or second preprocessor.
pub(super) fn tokenless_probe(
    kind: CCompilerKind,
    version: Option<&str>,
    args: &ParsedArguments,
    cwd: &Path,
    stdin: Option<&Arc<[u8]>>,
    environment: &[(OsString, OsString)],
) -> Option<(ParsedArguments, Source)> {
    if !matches!(kind, CCompilerKind::Clang | CCompilerKind::Gcc)
        || !matches!(args.language, Language::C | Language::Cxx)
        || args.compilation_flag != "-c"
        || args.outputs.len() != 1
        || args.outputs.get("obj").is_none_or(|o| o.optional)
        || args.depfile.is_some()
        || !args.dependency_args.is_empty()
        || !args.extra_dist_files.is_empty()
        || !args.extra_hash_files.is_empty()
        || !args.named_module_files.is_empty()
        || !args.arch_args.is_empty()
        || !args.unhashed_args.is_empty()
        || (kind == CCompilerKind::Clang && args.uses_external_assembler)
        || args.profile_generate
        || stdin.is_some()
        || !args.common_args.iter().any(|a| a == "-Werror")
        || !ordinary_environment(environment)
        || !super::canonical_native::project_coordinate(cwd)
    {
        return None;
    }
    // A forced include or an unrecognised flag must not be discarded. In
    // particular, -Werror=empty-translation-unit and invalid numeric options
    // still reach the compiler verbatim.
    for arg in args.common_args.iter().chain(&args.preprocessor_args) {
        let flag = arg.to_str()?;
        // No switch statement can exist in a tokenless unit. Do not mask an
        // unsupported warning on old or unidentified compilers.
        let fallthrough = flag == "-Wimplicit-fallthrough"
            && super::canonical_native::compiler_major(version)
                .is_some_and(|major| major >= if kind == CCompilerKind::Gcc { 7 } else { 4 });
        if flag != "-Werror" && !fallthrough && !inactive_tokenless_option(kind, flag) {
            return None;
        }
    }
    let bytes = if args.input == Path::new("/dev/null") {
        super::discovery::sandbox_null_input(&args.input)
            .ok()?
            .then(|| Arc::from([]))?
    } else {
        if args.input == Path::new("-") || args.input.file_name()?.to_str().is_none() {
            return None;
        }
        let source = cwd.join(&args.input);
        let (source_bytes, meta) = read_regular_bytes(&source, MAX_SOURCE)?;
        if let Ok(out) = fs::metadata(cwd.join(&args.outputs.get("obj")?.path))
            && out.ino() == meta.ino()
            && out.dev() == meta.dev()
        {
            return None;
        }
        Arc::from(source_bytes)
    };
    if !comment_only(&bytes) {
        return None;
    }
    let mut normalized = args.clone();
    normalized.common_args = vec!["-Werror".into()];
    normalized.preprocessor_args.clear();
    if !closed_arguments(&normalized, environment) {
        return None;
    }
    Some((
        normalized,
        Source {
            bytes,
            original: args.input.clone(),
            closed: true,
        },
    ))
}

fn inactive_tokenless_option(kind: CCompilerKind, flag: &str) -> bool {
    if matches!(
        flag,
        "-Wall"
            | "-Wextra"
            | "-fstack-protector"
            | "-fstack-protector-strong"
            | "-fno-stack-protector"
            | "-fstrict-overflow"
            | "-fno-strict-overflow"
    ) {
        return true;
    }
    if let Some(name) = flag.strip_prefix("-fno-builtin-") {
        return !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
    }
    if let Some(map) = flag.strip_prefix("-fmacro-prefix-map=") {
        return map
            .split_once('=')
            .is_some_and(|(from, _)| !from.is_empty());
    }
    if kind == CCompilerKind::Clang {
        return flag == "-Wno-unused-command-line-argument";
    }
    if flag == "-fconserve-stack" {
        return true;
    }
    if let Some(threshold) = flag
        .strip_prefix("-Wframe-larger-than=")
        .or_else(|| flag.strip_prefix("-Wvla-larger-than="))
    {
        return threshold.parse::<i32>().is_ok_and(|n| n >= 0);
    }
    if let Some(bounds) = flag.strip_prefix("-fpatchable-function-entry=") {
        let (count, offset) = bounds.split_once(',').unwrap_or((bounds, "0"));
        return count
            .parse::<u16>()
            .ok()
            .zip(offset.parse::<u16>().ok())
            .is_some_and(|(n, m)| m <= n);
    }
    false
}

fn comment_only(mut bytes: &[u8]) -> bool {
    // Translation-phase escapes/trigraphs or nested comments can produce
    // diagnostics even in a source that would otherwise be empty.
    if !bytes.is_ascii()
        || bytes.contains(&0)
        || bytes.contains(&b'\\')
        || bytes.windows(2).any(|p| p == b"??")
    {
        return false;
    }
    loop {
        bytes = bytes.trim_ascii_start();
        if bytes.is_empty() {
            return true;
        }
        if let Some(comment) = bytes.strip_prefix(b"/*") {
            let Some(end) = memchr::memmem::find(comment, b"*/") else {
                return false;
            };
            if memchr::memmem::find(&comment[..end], b"/*").is_some() {
                return false;
            }
            bytes = &comment[end + 2..];
        } else if let Some(comment) = bytes.strip_prefix(b"//") {
            bytes = &comment[memchr::memchr(b'\n', comment).unwrap_or(comment.len())..];
        } else {
            return false;
        }
    }
}

#[cfg(test)]
#[test]
fn tokenless_source_and_numeric_option_boundaries() {
    for source in [b"".as_slice(), b"\n /* no tokens */ \n// nothing\n"] {
        assert!(comment_only(source));
    }
    for source in [
        b"#include \"x\"".as_slice(),
        b"/* unterminated",
        b"/* nested /* */",
        b"/*\\\n*/",
        b"//x??/\nint x;",
        b"int x;",
    ] {
        assert!(!comment_only(source));
    }
    for flag in [
        "-Werror=empty-translation-unit",
        "-Wunknown-cache-probe-test",
        "-fpatchable-function-entry=1,2",
        "-Wframe-larger-than=invalid",
    ] {
        assert!(!inactive_tokenless_option(CCompilerKind::Gcc, flag));
    }
    assert!(inactive_tokenless_option(
        CCompilerKind::Gcc,
        "-fpatchable-function-entry=4,2"
    ));
}

fn ordinary_options(args: &ParsedArguments) -> bool {
    use super::{
        args::{ArgsIter, Argument},
        clang,
        gcc::{self, ArgData},
    };
    let options = args
        .preprocessor_args
        .iter()
        .chain(&args.common_args)
        .chain(&args.arch_args)
        .chain(&args.unhashed_args);
    ArgsIter::new(options.cloned(), (gcc::ARGS, clang::ARGS))
        .with_double_dashes()
        .all(|arg| {
            let Ok(arg) = arg else {
                return false;
            };
            if matches!(arg, Argument::Raw(_)) || super::c::is_native_codegen_arg(arg.flag_or_raw())
            {
                return false;
            }
            let flag = arg.flag_or_raw().as_encoded_bytes();
            // The typed parser strips the comma from forwarding options.
            // Neither their raw spelling nor their parsed form is scalar.
            if matches!(flag, b"-Wp" | b"-Wa" | b"-Wl" | b"-mllvm" | b"-mmlir")
                || [
                    b"-Wp,".as_slice(),
                    b"-Wa,",
                    b"-Wl,",
                    b"-X",
                    b"-fdiagnostics-",
                ]
                .iter()
                .any(|p| flag.starts_with(p))
            {
                return false;
            }
            matches!(
                arg.get_data(),
                Some(
                    ArgData::Standard(_)
                        | ArgData::PreprocessorArgument(_)
                        | ArgData::PreprocessorArgumentFlag
                        | ArgData::PreprocessorArgumentPath(_)
                )
            ) || flag.starts_with(b"-W")
                || flag.starts_with(b"-O")
                || flag.starts_with(b"-m")
                || flag.starts_with(b"-std=")
                || matches!(
                    flag,
                    b"-pipe"
                        | b"-pedantic"
                        | b"-pedantic-errors"
                        | b"-g0"
                        | b"-gno-record-gcc-switches"
                        | b"-fno-record-gcc-switches"
                        | b"-fPIC"
                        | b"-fpic"
                        | b"-fPIE"
                        | b"-fpie"
                        | b"-fno-pic"
                        | b"-fno-pie"
                        | b"-fno-builtin"
                        | b"-ffreestanding"
                        | b"-fno-strict-aliasing"
                        | b"-fno-stack-protector"
                        | b"-fstack-protector"
                        | b"-fstack-protector-strong"
                )
        })
}

pub(super) fn ordinary_environment(env: &[(OsString, OsString)]) -> bool {
    env.iter().all(|(name, value)| {
        if value.is_empty() {
            return true;
        }
        let n = name.as_encoded_bytes();
        ![
            b"LD_".as_slice(),
            b"GCC_",
            b"COLLECT_",
            b"COMPILER_",
            b"CLANG_",
            b"RC_",
            b"LTO_",
        ]
        .iter()
        .any(|p| n.starts_with(p))
            && !super::c_driver_environment::darwin_variable(name)
            && !matches!(
                n,
                b"CCC_OVERRIDE_OPTIONS"
                    | b"DEPENDENCIES_OUTPUT"
                    | b"SUNPRO_DEPENDENCIES"
                    | b"CXX_MODULE_MAPPER"
                    | b"GLIBC_TUNABLES"
                    | b"LLD_REPRODUCE"
            )
    })
}

fn closed_arguments(args: &ParsedArguments, env: &[(OsString, OsString)]) -> bool {
    if env.iter().any(|(name, value)| {
        !value.is_empty()
            && matches!(
                name.to_str(),
                Some(
                    "CPATH"
                        | "C_INCLUDE_PATH"
                        | "CPLUS_INCLUDE_PATH"
                        | "OBJC_INCLUDE_PATH"
                        | "LIBRARY_PATH"
                        | "STAGING_DIR"
                        | "COMPILER_RT_PATH"
                        | "XDG_CONFIG_HOME"
                        | "XDG_DATA_HOME"
                )
            )
    }) || env.iter().any(|(name, value)| {
        name == "PATH" && std::env::split_paths(value).any(|p| !p.is_absolute())
    }) {
        return false;
    }
    let mut pre = args.preprocessor_args.iter();
    while let Some(arg) = pre.next() {
        let bytes = arg.as_encoded_bytes();
        let value = if matches!(bytes, b"-D" | b"-U") {
            let Some(v) = pre.next() else {
                return false;
            };
            v.as_encoded_bytes()
        } else if let Some(v) = bytes
            .strip_prefix(b"-D")
            .or_else(|| bytes.strip_prefix(b"-U"))
        {
            v
        } else {
            return false;
        };
        if !closed_tokens(value, false) {
            return false;
        }
    }
    args.common_args
        .iter()
        .chain(&args.arch_args)
        .chain(&args.unhashed_args)
        .all(|arg| {
            let b = arg.as_encoded_bytes();
            if b.starts_with(b"-g") && !matches!(b, b"-g0" | b"-gno-record-gcc-switches") {
                return false;
            }
            if [
                b"-fdebug".as_slice(),
                b"-fcoverage",
                b"-include",
                b"-imacros",
                b"-I",
                b"-isystem",
                b"-iquote",
                b"-idirafter",
                b"--sysroot",
                b"-isysroot",
            ]
            .iter()
            .any(|p| b.starts_with(p))
            {
                return false;
            }
            !b.iter().any(|byte| matches!(*byte, b'/' | b'\\' | b'@'))
        })
}

/// Prove closure at C translation-phase token boundaries. Unknown language
/// semantics remain the real compiler's job. A directive that could select
/// files, a location builtin, token pasting, a pragma, assembly or unmodelled
/// lexical spelling invalidates this source-coordinate proof.
pub(super) fn closed_source(bytes: &[u8]) -> bool {
    closed_tokens(bytes, true)
}

fn closed_tokens(bytes: &[u8], comments: bool) -> bool {
    tokens_are_closed(bytes, comments, &mut |word| !location_builtin(word))
}

fn location_builtin(word: &[u8]) -> bool {
    matches!(
        word,
        b"__FILE__"
            | b"__BASE_FILE__"
            | b"__FILE_NAME__"
            | b"__LINE__"
            | b"__INCLUDE_LEVEL__"
            | b"__TIMESTAMP__"
            | b"__DATE__"
            | b"__TIME__"
            | b"__COUNTER__"
            | b"__asm"
            | b"__asm__"
            | b"__pragma"
    ) || word.starts_with(b"__builtin_")
        || word.starts_with(b"__has_")
        || word.starts_with(b"__is_")
}

fn tokens_are_closed(
    mut bytes: &[u8],
    comments: bool,
    identifier: &mut impl FnMut(&[u8]) -> bool,
) -> bool {
    if !bytes.is_ascii()
        || bytes.windows(2).any(|p| {
            matches!(
                p,
                b"??" | b"\\\n" | b"\\\r" | b"%:" | b"<:" | b":>" | b"<%" | b"%>"
            )
        })
    {
        return false;
    }
    let mut line_start = true;
    while let Some(&first) = bytes.first() {
        if first.is_ascii_whitespace() {
            if first == b'\n' {
                line_start = true;
            }
            bytes = &bytes[1..];
            continue;
        }
        if comments && bytes.starts_with(b"//") {
            bytes = bytes
                .iter()
                .position(|&b| b == b'\n')
                .map_or(&[][..], |i| &bytes[i..]);
            continue;
        }
        if comments && bytes.starts_with(b"/*") {
            let Some(end) = memchr::memmem::find(&bytes[2..], b"*/") else {
                return false;
            };
            if memchr::memmem::find(&bytes[2..2 + end], b"/*").is_some() {
                return false;
            }
            if bytes[..end + 4].contains(&b'\n') {
                line_start = true;
            }
            bytes = &bytes[end + 4..];
            continue;
        }
        if first == b'#' && comments && line_start {
            // Inspect every branch, not just the branch selected by a
            // guessed preprocessor. These directives cannot introduce a
            // filesystem read or change source coordinates; their complete
            // token bodies are still checked, including unused definitions.
            let rest = &bytes[1..];
            let rest = &rest[rest
                .iter()
                .take_while(|&&b| matches!(b, b' ' | b'\t'))
                .count()..];
            let n = word_len(rest);
            if !matches!(
                &rest[..n],
                b"define"
                    | b"undef"
                    | b"if"
                    | b"ifdef"
                    | b"ifndef"
                    | b"elif"
                    | b"elifdef"
                    | b"elifndef"
                    | b"else"
                    | b"endif"
                    | b"error"
                    | b"warning"
            ) {
                return false;
            }
            bytes = &rest[n..];
            line_start = false;
            continue;
        }
        line_start = false;
        if matches!(first, b'#' | b'\\' | b'@' | 0x60 | b'$') {
            return false;
        }
        if matches!(first, b'"' | b'\'') {
            let mut end = 1;
            loop {
                match bytes.get(end).copied() {
                    Some(b) if b == first => {
                        end += 1;
                        break;
                    }
                    Some(b'\\') => {
                        end += 2;
                    }
                    Some(b'\n' | b'\r') | None => return false,
                    Some(_) => end += 1,
                }
            }
            bytes = &bytes[end..];
            continue;
        }
        let len = word_len(bytes);
        if len != 0 {
            let word = &bytes[..len];
            if !identifier(word)
                || matches!(
                    word,
                    b"asm"
                        | b"_Pragma"
                        | b"pragma"
                        | b"import"
                        | b"module"
                        | b"R"
                        | b"u8R"
                        | b"uR"
                        | b"UR"
                        | b"LR"
                )
                || word.contains(&b'$')
            {
                return false;
            }
            bytes = &bytes[len..];
            continue;
        }
        if !first.is_ascii_punctuation() {
            return false;
        }
        bytes = &bytes[1..];
    }
    true
}

/// Check predefined macro expansions against the compiler's own immutable
/// macro inventory. No compiler semantic result is inferred from this proof.
pub(super) fn macros_are_closed(source: &[u8], definitions: &[u8]) -> bool {
    use std::collections::{BTreeMap, BTreeSet};
    fn check<'a>(
        name: &[u8],
        macros: &BTreeMap<&'a [u8], &'a [u8]>,
        visiting: &mut BTreeSet<Vec<u8>>,
        proven: &mut BTreeSet<Vec<u8>>,
        depth: usize,
    ) -> bool {
        if depth > 64 || location_builtin(name) {
            return false;
        }
        if proven.contains(name) {
            return true;
        }
        let Some(replacement) = macros.get(name) else {
            return !name.starts_with(b"__");
        };
        // Unexpanded function-like macros, token concatenation, stringification
        // and special builtins are not part of this simple object macro proof.
        if replacement.starts_with(b"(") || !visiting.insert(name.to_vec()) {
            return false;
        }
        let safe = tokens_are_closed(replacement, false, &mut |nested| {
            check(nested, macros, visiting, proven, depth + 1)
        });
        visiting.remove(name);
        if safe {
            proven.insert(name.to_vec());
        }
        safe
    }
    let mut macros = BTreeMap::new();
    for line in definitions.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Some(definition) = line.strip_prefix(b"#define ") else {
            return false;
        };
        let len = word_len(definition);
        if len == 0 {
            return false;
        }
        let (name, replacement) = definition.split_at(len);
        if macros.insert(name, replacement).is_some() {
            return false;
        }
    }
    if macros.is_empty() {
        return false;
    }
    let mut visiting = BTreeSet::new();
    let mut proven = BTreeSet::new();
    tokens_are_closed(source, true, &mut |word| {
        check(word, &macros, &mut visiting, &mut proven, 0)
    })
}

/// Use the same immutable compiler fact cache as ordinary -dM queries.
/// Do not pass artifact or caller include operands to a metadata query.
pub(super) fn macro_query(args: &ParsedArguments) -> Vec<OsString> {
    let mut query = vec![
        "-E".into(),
        "-dM".into(),
        "-x".into(),
        if args.language == Language::C {
            "c".into()
        } else {
            "c++".into()
        },
    ];
    query.extend(
        args.preprocessor_args
            .iter()
            .chain(&args.common_args)
            .chain(&args.arch_args)
            .filter(|arg| {
                !matches!(
                    arg.to_str(),
                    Some("-g0" | "-gno-record-gcc-switches" | "-fno-record-gcc-switches" | "-pipe")
                )
            })
            .cloned(),
    );
    query.push("/dev/null".into());
    query
}

/// Rebind the one reserved source coordinate; retain actual compiler
/// diagnostics and status. JSON and other special diagnostic formats do
/// not use this lowering.
pub(super) fn restore_diagnostics(bytes: Vec<u8>, logical: &Path, original: &Path) -> Vec<u8> {
    let original = if original == Path::new("-") {
        b"<stdin>".as_slice()
    } else {
        original.as_os_str().as_encoded_bytes()
    };
    let needle = logical.as_os_str().as_encoded_bytes();
    if memchr::memmem::find(&bytes, needle).is_none() {
        return bytes;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut start = 0;
    for offset in memchr::memmem::find_iter(&bytes, needle) {
        out.extend_from_slice(&bytes[start..offset]);
        out.extend_from_slice(original);
        start = offset + needle.len();
    }
    out.extend_from_slice(&bytes[start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_closure_is_token_aware() {
        for src in [
            "extern int i; int i;",
            "int main(void){return 0;}",
            "/* #include \"missing\" */ int x;",
            "int x = sizeof(\"__FILE__\");",
            "template<class T> struct X{T v;};",
            "#define N 42\n#if N > 1\nint a[N];\n#else\nint a[1];\n#endif\n",
        ] {
            assert!(closed_source(src.as_bytes()), "{src}");
        }
        for src in [
            "#include <stdio.h>\nint x;",
            "#define P __FILE__\nchar *p=P;",
            "const char *p=__FILE__;",
            "int f(){return __builtin_LINE();}",
            "asm(\".incbin a\");",
            "_Pragma(\"GCC dependency x\")",
            "%:include <file>",
            "??=include <file>",
            "int a;\\\n",
            "/* unclosed",
            "R\"(file)\"",
            "import std;",
            "export module example;",
            "#define CAT(a,b) a ## b\nint x;",
            "#if 0\n#include <other.h>\n#endif\nint x;",
            "#line 100 \"other.c\"\nint x;",
        ] {
            assert!(!closed_source(src.as_bytes()), "{src}");
        }
    }
    #[test]
    fn capture_is_content_bound_and_preserves_input_alias() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::write(root.join("a.c"), "int x;").unwrap();
        let mut args = ParsedArguments::test_compile("a.c", "a.o", Language::C);
        let captured = capture(CCompilerKind::Gcc, &args, root, None, &[]).unwrap();
        assert!(captured.closed);
        fs::write(root.join("a.c"), "int y;").unwrap();
        assert_eq!(&*captured.bytes, b"int x;");
        fs::hard_link(root.join("a.c"), root.join("a.o")).unwrap();
        assert!(capture(CCompilerKind::Gcc, &args, root, None, &[]).is_none());
        fs::remove_file(root.join("a.o")).unwrap();
        symlink("a.c", root.join("a.o")).unwrap();
        assert!(capture(CCompilerKind::Gcc, &args, root, None, &[]).is_none());
        args.input = "-".into();
        let stdin: Arc<[u8]> = Arc::from(b"#include <stdio.h>\n".as_slice());
        assert!(capture(CCompilerKind::Gcc, &args, root, Some(&stdin), &[]).is_none());
        let stdin: Arc<[u8]> = Arc::from(b"int n = 1;".as_slice());
        let source = capture(CCompilerKind::Gcc, &args, root, Some(&stdin), &[]).unwrap();
        assert_eq!(source.logical_input(), Path::new("-"));
        args.dependency_args.push("-MD".into());
        assert!(capture(CCompilerKind::Gcc, &args, root, Some(&stdin), &[]).is_none());
    }
    #[test]
    fn actual_macro_inventory_rejects_transitive_path_dependencies() {
        assert!(macros_are_closed(
            b"#if __SIZEOF_INT__ == 4\nint x;\n#else\nint y;\n#endif",
            b"#define __SIZEOF_INT__ 4\n"
        ));
        assert!(macros_are_closed(
            b"int n = VALUE;",
            b"#define VALUE OTHER\n#define OTHER 123\n"
        ));
        assert!(!macros_are_closed(
            b"int n = VALUE;",
            b"#define VALUE OTHER\n#define OTHER __LINE__\n"
        ));
        assert!(!macros_are_closed(
            b"int n = VALUE;",
            b"#define VALUE(x) x\n"
        ));
        assert!(!macros_are_closed(
            b"int n = VALUE;",
            b"#define VALUE OTHER\n#define OTHER VALUE\n"
        ));
        assert!(macros_are_closed(
            b"int n = 1;",
            b"#define UNRELATED __FILE__\n"
        ));
    }
    #[test]
    fn diagnostics_rebind_without_touching_other_text() {
        let logical = Path::new(ROOT).join("other.c");
        let bytes = format!(
            "{}:2:7: error: invalid type\nother diagnostic\n",
            logical.display()
        )
        .into_bytes();
        assert_eq!(
            restore_diagnostics(bytes, &logical, Path::new("other.c")),
            b"other.c:2:7: error: invalid type\nother diagnostic\n"
        );
    }
}
