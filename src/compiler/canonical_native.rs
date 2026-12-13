//! Compiler-realized source and build coordinates for native C/C++.
//!
//! A Cargo intermediate tree is temporary, but the compiler can expose its
//! absolute paths through macros and debug information. Normalize the actual
//! compilation with the compiler's prefix-map option, not just the cache key.
//! Dependency generation still uses the physical filesystem.

use super::Language;
use super::c::{CCompilerKind, ParsedArguments, inline_assembly_matches};
use super::c_tokens::word_len;
use super::canonical_paths::{env_value, target_root_from_out_dir_path};
use crate::build_runtime::ContentId;
use crate::util::CompilerKeyHasher;
use std::borrow::Cow;
use std::ffi::OsString;
use std::path::Path;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod execution;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) use execution::ExecutionProjection;

/// GCC's C-family frontend splits at the last equals sign. Clang and
/// GNU as split at the first. Map operands are lexical byte strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrefixMapDialect {
    FirstEquals,
    LastEquals,
}

impl PrefixMapDialect {
    const fn compiler(kind: CCompilerKind) -> Option<Self> {
        match kind {
            CCompilerKind::Gcc => Some(Self::LastEquals),
            CCompilerKind::Clang => Some(Self::FirstEquals),
            _ => None,
        }
    }

    const fn debug(kind: CCompilerKind, language: Language) -> Option<Self> {
        if matches!(kind, CCompilerKind::Gcc)
            && matches!(
                language,
                Language::Assembler | Language::AssemblerToPreprocess
            )
        {
            // GCC forwards the debug map to GNU as for assembly inputs.
            Some(Self::FirstEquals)
        } else {
            Self::compiler(kind)
        }
    }

    fn operands(self, value: &[u8]) -> Option<(&[u8], &[u8])> {
        let separator = match self {
            Self::LastEquals => memchr::memrchr(b'=', value),
            Self::FirstEquals => memchr::memchr(b'=', value),
        }?;
        Some((&value[..separator], &value[separator + 1..]))
    }
}

fn prefix_map_operands(kind: CCompilerKind, value: &[u8]) -> Option<(&[u8], &[u8])> {
    PrefixMapDialect::compiler(kind)?.operands(value)
}

pub(super) fn debug_prefix_map_operands<'a>(
    kind: CCompilerKind,
    version: Option<&str>,
    language: Language,
    value: &'a [u8],
) -> Option<(&'a [u8], &'a [u8])> {
    let dialect = PrefixMapDialect::debug(kind, language)?;
    if dialect == PrefixMapDialect::LastEquals {
        // GCC's unified file-prefix-map implementation was introduced in
        // GCC 8. Older debug-only maps used the first delimiter. If the
        // frontend version is unknown, do not interpret an ambiguous map.
        match compiler_major(version) {
            Some(0..=7) => return PrefixMapDialect::FirstEquals.operands(value),
            Some(_) => {}
            None => {
                let (from, to) = PrefixMapDialect::FirstEquals.operands(value)?;
                return (!to.contains(&b'=')).then_some((from, to));
            }
        }
    }
    dialect.operands(value)
}

fn prefix_map_text(kind: CCompilerKind, value: &str) -> Option<(&str, &str)> {
    let (from, _) = prefix_map_operands(kind, value.as_bytes())?;
    // The separator is ASCII, so both resulting ranges retain UTF-8 boundaries.
    Some((&value[..from.len()], &value[from.len() + 1..]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrefixMap {
    physical: String,
    canonical: String,
}

/// The base used by the compiler's serialized AST reader. A module uses
/// the consumer's cwd; a relocatable PCH uses its sysroot. These are
/// compiler-declared contracts, not interchangeable debug path mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AstCoordinateBase {
    WorkingDirectory,
    Sysroot,
    /// GCC retains actual source filename spellings in its memory image.
    /// Relative names can survive execution-root lowering unchanged.
    GccRelativeSource,
}

impl AstCoordinateBase {
    fn discover(
        version: Option<&str>,
        args: &ParsedArguments,
        cwd: &Path,
    ) -> Option<(Self, std::path::PathBuf)> {
        let options = super::clang::frontend_options(args)?;
        if args.language == Language::CxxModule
            && options
                .iter()
                .any(|arg| arg.flag_str() == Some("-fmodule-file-home-is-cwd"))
        {
            return Some((Self::WorkingDirectory, cwd.to_owned()));
        }
        // Clang 21 and 22 set the relocatable metadata bit, but their
        // ASTWriter leaves BaseDirectory empty for PCH. Clang 23 fixes
        // the writer's sysroot-relative path serialization.
        if !args.language.is_c_like_header()
            || compiler_major(version).is_none_or(|major| major < 23)
            || !options
                .iter()
                .any(|arg| arg.flag_str() == Some("-relocatable-pch"))
            || options
                .iter()
                .any(|arg| arg.flag_str() == Some("-include-pch"))
        {
            return None;
        }
        // The driver-level --sysroot also selects toolchain installations;
        // it cannot be lowered by the AST-only coordinate policy.
        let root = options.iter().rev().find_map(|arg| {
            if arg.flag_str() == Some("-isysroot")
                && let Some(super::gcc::ArgData::PreprocessorArgumentPath(path)) = arg.get_data()
            {
                Some(cwd.join(path))
            } else {
                None
            }
        })?;
        Some((Self::Sysroot, root))
    }
}

#[derive(Debug)]
pub(super) struct NativeSourcePaths {
    kind: CCompilerKind,
    language: Language,
    // GCC and Clang resolve overlapping maps in favor of the most specific
    // prefix when the longer maps are supplied last.
    maps: Vec<PrefixMap>,
    debug_only: bool,
    /// Explicit debug/file prefix maps belong to the caller. For serialized
    /// IR, discover execution roots without injecting a competing debug map.
    explicit_prefix_maps: bool,
    ast_base: Option<AstCoordinateBase>,
}

impl NativeSourcePaths {
    pub(super) fn discover(
        env: &[(OsString, OsString)],
        kind: CCompilerKind,
        version: Option<&str>,
        args: &ParsedArguments,
    ) -> Option<Self> {
        Self::discover_cargo(env, kind, version, args, false)
    }

    fn discover_cargo(
        env: &[(OsString, OsString)],
        kind: CCompilerKind,
        version: Option<&str>,
        args: &ParsedArguments,
        allow_projection: bool,
    ) -> Option<Self> {
        if !cfg!(target_os = "linux")
            || !supports_file_prefix_map(kind, version)
            || args.profile_generate
            || args.language.is_c_like_header()
            || !env.iter().any(|(key, val)| {
                (key == "SCCACHE_EXPERIMENTAL_CANONICAL_RUST" && val == "1")
                    || (key == "SCCACHE_CANONICAL_TARGET_ROOT" && !val.is_empty())
            })
        {
            return None;
        }

        // User-supplied remaps define the desired path semantics. Do not
        // silently override them with our opt-in Cargo default.
        let mut arguments = args
            .common_args
            .iter()
            .chain(&args.preprocessor_args)
            .chain(&args.unhashed_args);
        if arguments.any(|arg| {
            let arg = arg.as_encoded_bytes();
            (arg.starts_with(b"-f") && memchr::memmem::find(arg, b"prefix-map").is_some())
                || arg.starts_with(b"-Wa,--debug-prefix-map")
                || arg.starts_with(b"--debug-prefix-map")
                || arg.starts_with(b"-fdebug-compilation-dir")
                || arg.starts_with(b"-fcoverage-compilation-dir")
        }) {
            return None;
        }

        let out = env_value(env, "OUT_DIR")?;
        if !out.is_absolute() || !out.is_dir() {
            return None;
        }
        let mut paths = Self {
            kind,
            language: args.language,
            maps: Vec::new(),
            debug_only: false,
            explicit_prefix_maps: false,
            ast_base: None,
        };
        // Per-package OUT_DIR is the most specific stable identity, including
        // generated sources copied there by a build script. It deliberately
        // does not contain Cargo's package/build fingerprint directory.
        paths.add(&out, "/__sccache/cargo/out", allow_projection);
        if paths.maps.is_empty() {
            return None;
        }
        let target = env_value(env, "TARGET");
        if let Some(intermediate) =
            target_root_from_out_dir_path(&out, target.as_deref().map(Path::as_os_str))
        {
            paths.add(
                &intermediate,
                "/__sccache/cargo/intermediate",
                allow_projection,
            );
        }
        if let Some(target) = env_value(env, "SCCACHE_CANONICAL_TARGET_ROOT")
            .or_else(|| env_value(env, "CARGO_TARGET_DIR"))
        {
            paths.add(&target, "/__sccache/cargo/target", allow_projection);
        }
        if let Some(manifest) = env_value(env, "CARGO_MANIFEST_DIR") {
            paths.add(&manifest, "/__sccache/cargo/package", allow_projection);
        }
        if let Some(registry) = env_value(env, "EPHEMERAL_CARGO_REGISTRY_SRC") {
            paths.add(&registry, "/__sccache/cargo/registry", allow_projection);
        }
        if let Some(home) = env_value(env, "CARGO_HOME") {
            paths.add(
                &home.join("registry/src"),
                "/__sccache/cargo/registry",
                allow_projection,
            );
        }
        paths.maps.sort_by_key(|map| map.physical.len());
        Some(paths)
    }

    /// Normalize source replay without altering the caller's macro policy.
    /// A caller-declared macro-only map identifies a relocatable source root;
    /// its destination may be empty or shared by multiple independent roots.
    /// Give each root a distinct logical identity instead of merging those
    /// namespaces. The cwd is an independent build coordinate.
    pub(super) fn discover_native(
        env: &[(OsString, OsString)],
        kind: CCompilerKind,
        version: Option<&str>,
        args: &ParsedArguments,
        cwd: &Path,
    ) -> Option<Self> {
        if observes_invocation(args) {
            return None;
        }
        let gcc_pch = kind == CCompilerKind::Gcc
            && args.language.is_c_like_header()
            && !args.profile_generate
            && args.outputs.keys().all(|name| matches!(*name, "obj" | "d"))
            && !args.common_args.iter().any(|arg| {
                matches!(
                    arg.as_encoded_bytes(),
                    b"-fno-random-seed" | b"-frandom-seed" | b"-frandom-seed=0"
                )
            });
        if let Some(paths) = Self::discover_declared_ast(kind, version, args, cwd) {
            return Some(paths);
        }
        if let Some(mut paths) = Self::discover_cargo(env, kind, version, args, true) {
            if let Some(probe) = cmake_probe_root(cwd) {
                paths.add(probe, "/__sccache/cargo/probe", true);
                paths.maps.sort_by_key(|map| map.physical.len());
            }
            return Some(paths);
        }
        if !cfg!(target_os = "linux")
            || !supports_file_prefix_map(kind, version)
            || !(ordinary_source_coordinates(args) || gcc_pch)
            || (args.profile_generate && !relocatable_gcov(kind, version, args))
        {
            return None;
        }
        let mut paths = Self {
            kind,
            language: args.language,
            maps: Vec::new(),
            debug_only: true,
            explicit_prefix_maps: false,
            ast_base: gcc_pch.then_some(AstCoordinateBase::GccRelativeSource),
        };
        let mut roots = Vec::new();
        for arg in args.common_args.iter().chain(&args.preprocessor_args) {
            let Some(text) = arg.to_str() else {
                continue;
            };
            let mapping = if let Some(mapping) = text.strip_prefix("-fmacro-prefix-map=") {
                Some(mapping)
            } else if let Some(mapping) = text
                .strip_prefix("-ffile-prefix-map=")
                .or_else(|| text.strip_prefix("-fdebug-prefix-map="))
            {
                if serialized_state(args) != SerializedState::Ir && !gcc_pch {
                    return None;
                }
                paths.explicit_prefix_maps = true;
                Some(mapping)
            } else if explicit_debug_coordinates(text) {
                // Coverage and explicit compilation directories retain their
                // separate runtime/debug coordinate contracts.
                return None;
            } else {
                None
            };
            if let Some(mapping) = mapping {
                let (from, _) = prefix_map_text(kind, mapping)?;
                let root = Path::new(from);
                if !project_coordinate(root) || !root.is_dir() {
                    continue;
                }
                let root = Path::new(from.trim_end_matches('/'));
                if !roots.contains(&root) {
                    roots.push(root);
                }
            }
        }
        for (index, root) in roots.into_iter().enumerate() {
            paths.add(root, &format!("/__sccache/native/source/{index}"), true);
        }
        let input = cwd.join(&args.input);
        // Relative operands already describe their source geometry in the
        // caller's cwd. An enclosing Git repository (which might merely
        // contain build leases) is not part of that identity. Absolute
        // sources still benefit from a workspace-wide coordinate.
        if args.input.is_absolute()
            && !paths.covers(&input)
            && let Some(root) = input.parent().and_then(workspace_root)
        {
            paths.add(root, "/__sccache/native/workspace", true);
        }
        if let Some(probe) = cmake_probe_root(cwd) {
            paths.add(probe, "/__sccache/native/probe", true);
        } else if !paths.covers(cwd) && project_coordinate(cwd) {
            paths.add(cwd, "/__sccache/native/build", true);
        }
        // A standalone absolute source outside the build directory still
        // has a typed source root; never remap installed system namespaces.
        if !paths.covers(&input)
            && input.is_file()
            && let Some(parent) = input.parent().filter(|root| project_coordinate(root))
        {
            paths.add(parent, "/__sccache/native/source", true);
        }
        paths.maps.sort_by_key(|map| map.physical.len());
        (!paths.maps.is_empty()).then_some(paths)
    }

    fn discover_declared_ast(
        kind: CCompilerKind,
        version: Option<&str>,
        args: &ParsedArguments,
        cwd: &Path,
    ) -> Option<Self> {
        if !cfg!(target_os = "linux") || !supports_file_prefix_map(kind, version) {
            return None;
        }
        if kind != CCompilerKind::Clang
            || !(args.language == Language::CxxModule || args.language.is_c_like_header())
            || args.profile_generate
            || observes_invocation(args)
            || args
                .outputs
                .keys()
                .any(|name| !matches!(*name, "obj" | "module" | "d"))
        {
            return None;
        }
        let (base, root) = AstCoordinateBase::discover(version, args, cwd)?;
        let resolved = root.canonicalize().ok()?;
        if !project_coordinate(&root)
            || !project_coordinate(&resolved)
            || resolved.components().count() <= 2
            || !resolved.is_dir()
        {
            return None;
        }
        let explicit_prefix_maps =
            args.common_args
                .iter()
                .chain(&args.preprocessor_args)
                .any(|arg| {
                    let bytes = arg.as_encoded_bytes();
                    bytes.starts_with(b"-fdebug-prefix-map=")
                        || bytes.starts_with(b"-ffile-prefix-map=")
                });
        let mut paths = Self {
            kind,
            language: args.language,
            maps: Vec::new(),
            debug_only: true,
            explicit_prefix_maps,
            ast_base: Some(base),
        };
        paths.add(&root, "/__sccache/native/ast", true);
        (!paths.maps.is_empty()).then_some(paths)
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) const fn serialized_ast_projection(&self) -> bool {
        self.ast_base.is_some()
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) const fn gcc_pch_projection(&self) -> bool {
        matches!(self.ast_base, Some(AstCoordinateBase::GccRelativeSource))
    }

    fn covers(&self, path: &Path) -> bool {
        self.maps.iter().any(|map| path.starts_with(&map.physical))
    }

    /// The caller's macro maps remain verbatim in the realized invocation.
    /// Their source operands are filesystem coordinates, not arbitrary
    /// strings. Hash their corresponding logical source root and destination.
    pub(super) fn argument_identity(&self, argument: &std::ffi::OsStr) -> OsString {
        let Some(text) = argument.to_str() else {
            return argument.to_owned();
        };
        let option = if text.starts_with("-fmacro-prefix-map=") {
            "-fmacro-prefix-map="
        } else if self.explicit_prefix_maps && text.starts_with("-ffile-prefix-map=") {
            "-ffile-prefix-map="
        } else if self.explicit_prefix_maps && text.starts_with("-fdebug-prefix-map=") {
            "-fdebug-prefix-map="
        } else {
            return argument.to_owned();
        };
        let Some((from, to)) = text
            .strip_prefix(option)
            .and_then(|map| prefix_map_text(self.kind, map))
        else {
            return argument.to_owned();
        };
        let mapped = self.map_bytes(from.as_bytes());
        match mapped {
            Cow::Borrowed(_) => argument.to_owned(),
            Cow::Owned(mapped) => {
                format!("{option}{}={to}", String::from_utf8_lossy(&mapped)).into()
            }
        }
    }

    fn add(&mut self, path: &Path, canonical: &str, allow_projection: bool) {
        if !path.is_absolute() || path == Path::new("/") {
            return;
        }
        let real = path.canonicalize().ok();
        for alias in std::iter::once(path).chain(real.as_deref()) {
            let Some(physical) = alias.to_str() else {
                continue;
            };
            // The logical source coordinate and the compiler's option
            // grammar are separate contracts. Native source replay can
            // realize an otherwise unencodable root by projecting its tree;
            // other modes must use only compiler-representable maps.
            if (!allow_projection && !self.can_emit_map(physical))
                || self.maps.iter().any(|map| map.physical == physical)
            {
                continue;
            }
            self.maps.push(PrefixMap {
                physical: physical.to_owned(),
                canonical: canonical.to_owned(),
            });
        }
    }

    fn can_emit_map(&self, physical: &str) -> bool {
        PrefixMapDialect::debug(self.kind, self.language) == Some(PrefixMapDialect::LastEquals)
            || !physical.contains('=')
    }

    /// The logical maps may only determine result identity if execution
    /// actually realizes them. An unencodable compiler option needs the
    /// immutable projected source namespace, not a malformed prefix map.
    pub(super) fn requires_projection(&self) -> bool {
        self.maps
            .iter()
            .any(|map| !self.can_emit_map(&map.physical))
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn source_prefix_maps(&self) -> crate::dist::pkg::SourcePrefixMaps {
        self.maps
            .iter()
            .map(|map| {
                (
                    map.physical.as_bytes().to_vec(),
                    map.canonical.as_bytes().to_vec(),
                )
            })
            .collect()
    }

    /// Relative preprocessing names are rooted in the compiler's cwd, not
    /// in an ephemeral checkout or its build directory. Preserve the full
    /// relative geometry, including parent traversal to sibling source trees.
    /// The preprocessor stream still keys the exact observable spelling of
    /// absolute source names, macro expansions, and diagnostic locations.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn relative_source_maps(
        cwd: &Path,
        input: &Path,
        observations: &super::discovery::DiscoveryPaths,
        marker_parents: usize,
    ) -> crate::dist::pkg::SourcePrefixMaps {
        use std::os::unix::ffi::OsStrExt as _;

        let parents = Self::relative_parent_count(cwd, input, observations, marker_parents);
        // Never translate the entire machine filesystem. The actual
        // compiler's Cargo prefix maps take precedence over these relative
        // coordinates when the two overlap.
        let mut maps = Vec::new();
        for (depth, root) in cwd.ancestors().take(parents.saturating_add(1)).enumerate() {
            if root.parent().is_none() {
                break;
            }
            let resolved = root.canonicalize().ok();
            let prefix = b"../".repeat(depth);
            for alias in std::iter::once(root).chain(resolved.as_deref()) {
                let mut from = alias.as_os_str().as_bytes().to_vec();
                from.push(b'/');
                if !maps.iter().any(|(existing, _)| existing == &from) {
                    maps.push((from, prefix.clone()));
                }
            }
        }
        // Last matching map wins; the most specific root must win.
        maps.reverse();
        maps
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn relative_parent_count(
        cwd: &Path,
        input: &Path,
        observations: &super::discovery::DiscoveryPaths,
        marker_parents: usize,
    ) -> usize {
        let mut parents = marker_parents.max(if input.is_relative() {
            parent_depth(input)
        } else {
            0
        });
        // The syscall observer can retain a lexical ../ traversal or return
        // a resolved descriptor path. Include actual relative linemarkers
        // as well, so descriptor-relative header reads are not missed.
        for path in observations.files.iter().chain(&observations.directories) {
            if let Ok(relative) = path.strip_prefix(cwd) {
                parents = parents.max(parent_depth(relative));
            }
        }
        parents
    }

    pub(super) fn compiler_options(&self) -> impl Iterator<Item = OsString> + '_ {
        self.maps
            .iter()
            .filter(|map| !self.explicit_prefix_maps && self.can_emit_map(&map.physical))
            .map(|map| {
                let option = if self.debug_only {
                    "-fdebug-prefix-map"
                } else {
                    "-ffile-prefix-map"
                };
                format!("{option}={}={}", map.physical, map.canonical).into()
            })
    }

    /// Filename builtins are evaluated by the front end, after ordinary
    /// preprocessing. Unlike an expanded `__FILE__`, their runtime value is
    /// not present in the preprocessed text. Preserve every possible
    /// caller-mapped filename spelling when debug-only maps are active.
    ///
    /// GCC and Clang resolve overlapping macro maps differently. Recording
    /// the ordered matching replacements is sufficient for either rule,
    /// without assuming that a debug map also changes a macro.
    pub(super) fn builtin_file_identity(
        &self,
        bytes: &[u8],
        args: &ParsedArguments,
        cwd: &Path,
        kind: CCompilerKind,
    ) -> Option<ContentId> {
        if !self.debug_only
            || ![b"__builtin_FILE".as_slice(), b"__builtin_source_location"]
                .iter()
                .any(|token| memchr::memmem::find(bytes, token).is_some())
        {
            return None;
        }
        let mappings = args
            .preprocessor_args
            .iter()
            .chain(&args.common_args)
            .chain(&args.arch_args)
            .filter_map(|arg| {
                let bytes = arg.as_encoded_bytes();
                let mapping = bytes
                    .strip_prefix(b"-fmacro-prefix-map=")
                    .or_else(|| bytes.strip_prefix(b"-ffile-prefix-map="))?;
                prefix_map_operands(kind, mapping)
            })
            .collect::<Vec<_>>();
        let mut digest = CompilerKeyHasher::audited("c-builtin-file-coordinates");
        digest.delimiter(b"native-c-frontend-file-coordinates-v1");
        // GCC's optional second preamble marker records the working
        // directory for preprocessed debug info, not a source location.
        // Its remapped value is already accounted for by the debug key.
        // A later #line directive with the same spelling is a filename.
        let working_directory_marker = (kind == CCompilerKind::Gcc)
            .then(|| gcc_working_directory_marker(bytes, cwd))
            .flatten();
        // This is a read-only visit of genuine line markers. Never interpret
        // a source literal or a line inside a raw string as a filename.
        rewrite_linemarkers(bytes, |encoded| {
            if working_directory_marker.is_some_and(|marker| std::ptr::eq(marker, encoded)) {
                return None;
            }
            let Some(marker) = MarkerName::parse(encoded) else {
                // Unknown filename encodings must not be discarded from
                // frontend builtin evidence.
                digest.delimiter(b"opaque-marker");
                super::c::hash_length_prefixed(&mut digest, encoded);
                return None;
            };
            let name = marker.decoded.as_ref();
            if matches!(self.map_bytes(name), Cow::Owned(_)) {
                let mut matched = false;
                for (from, to) in &mappings {
                    if let Some(suffix) = name.strip_prefix(*from) {
                        digest.delimiter(b"macro-map");
                        super::c::hash_length_prefixed(&mut digest, to);
                        super::c::hash_length_prefixed(&mut digest, suffix);
                        matched = true;
                    }
                }
                if !matched {
                    digest.delimiter(b"physical-name");
                    super::c::hash_length_prefixed(&mut digest, name);
                }
                digest.delimiter(b"end-name");
            }
            None
        });
        Some(digest.finish())
    }

    /// Map any compiler-observed path, including its DWARF compilation dir,
    /// through the exact same prefix maps as its emitted code and line markers.
    pub(super) fn map_bytes<'a>(&self, path: &'a [u8]) -> Cow<'a, [u8]> {
        // Prefix-map options are string-prefix substitutions, not arbitrary
        // search-and-replace. Mirror the compiler's last-match precedence.
        for map in self.maps.iter().rev() {
            if let Some(suffix) = path.strip_prefix(map.physical.as_bytes()) {
                let mut mapped = map.canonical.as_bytes().to_vec();
                mapped.extend_from_slice(suffix);
                return Cow::Owned(mapped);
            }
        }
        Cow::Borrowed(path)
    }

    /// Substitute the decoded lexical prefix but retain the compiler's
    /// exact escaping of the suffix. Canonical roots contain no escapes.
    fn map_marker(&self, marker: &MarkerName<'_>) -> Option<Vec<u8>> {
        self.maps.iter().rev().find_map(|map| {
            marker.decoded.strip_prefix(map.physical.as_bytes())?;
            Some(
                [
                    map.canonical.as_bytes(),
                    marker.encoded_suffix(map.physical.len()),
                ]
                .concat(),
            )
        })
    }

    /// Compiler line-marker directory spelling is diagnostic/debug metadata;
    /// actual string literals (including expanded __FILE__) are untouched.
    pub(super) fn native_line_marker_identity(bytes: &[u8]) -> Cow<'_, [u8]> {
        rewrite_linemarkers(bytes, |name| {
            let marker = MarkerName::parse(name)?;
            memchr::memrchr(b'/', &marker.decoded)
                .map(|slash| Cow::Borrowed(marker.encoded_suffix(slash + 1)))
        })
    }

    pub(super) fn context_digest(
        &self,
        args: &ParsedArguments,
        cwd: &Path,
        preprocessed: &[u8],
        relocatable_output: bool,
    ) -> ContentId {
        let mut digest = CompilerKeyHasher::audited("c-path-context");
        digest.audit_field("sccache.key.schema");
        digest.update(b"sccache-cargo-native-paths-v1\0");
        digest.audit_field("sccache.key.output_paths");
        if relocatable_output {
            digest.update(b"relocatable-single-artifact-v2\0");
            return digest.finish();
        }
        let input = cwd.join(&args.input);
        digest.audit_field("sccache.key.cwd");
        self.hash_path(&mut digest, cwd);
        digest.audit_field("sccache.key.input_path");
        self.hash_path(&mut digest, &input);
        digest.audit_field("sccache.key.output_paths");
        let mut outputs: Vec<_> = args
            .outputs
            .iter()
            .filter(|(name, _)| **name != "d")
            .collect();
        outputs.sort_unstable_by_key(|(name, _)| *name);
        for (name, output) in outputs {
            digest.update(name.as_bytes());
            digest.update(b"\0");
            self.hash_path(&mut digest, &cwd.join(&output.path));
        }

        // Arbitrary strings, assembler .file directives, and explicit
        // compiler options can observe a physical prefix too. When one is
        // still present after normalizing genuine linemarkers, retain the
        // mapping's physical identity; never mistake a literal for a filename.
        // Explicit assembler file directives may also encode escaped paths.
        digest.audit_field("sccache.key.physical_maps");
        let physical_options_observable =
            assembly_observes_coordinates(args.language, preprocessed);
        for map in &self.maps {
            if physical_options_observable
                || memchr::memmem::find(preprocessed, map.physical.as_bytes()).is_some()
                || args.common_args.iter().any(|arg| {
                    memchr::memmem::find(arg.as_encoded_bytes(), map.physical.as_bytes()).is_some()
                })
            {
                digest.update(map.physical.as_bytes());
                digest.update(b"\0");
                digest.update(map.canonical.as_bytes());
                digest.update(b"\0");
            }
        }
        digest.finish()
    }

    fn hash_path(&self, digest: &mut CompilerKeyHasher, path: &Path) {
        // Use the lexical spelling the driver receives, not realpath:
        // symlinks and relative spellings can affect the debug filename.
        digest.update(&self.map_bytes(path.as_os_str().as_encoded_bytes()));
        digest.update(b"\0");
    }
}

/// A `CMake` `try_compile` owns a generated `CMake` project under its documented
/// scratch parent. Treat the whole scratch project as a build coordinate,
/// not an arbitrary matching substring in an unrelated path.
fn cmake_probe_root(cwd: &Path) -> Option<&Path> {
    cwd.ancestors().find(|root| {
        root.file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|name| name.starts_with("TryCompile-"))
            && root
                .parent()
                .is_some_and(|parent| parent.ends_with("CMakeFiles/CMakeScratch"))
            && root.join("CMakeLists.txt").is_file()
    })
}

/// Never turn the root filesystem or toolchain/system namespaces into a
/// project coordinate. The same test applies to declared and inferred roots.
pub(super) fn project_coordinate(path: &Path) -> bool {
    path.is_absolute()
        && path.parent().is_some()
        && ![
            "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/dev", "/proc", "/sys",
        ]
        .iter()
        .any(|root| path.starts_with(root))
}

fn workspace_root(directory: &Path) -> Option<&Path> {
    let roots = || {
        directory
            .ancestors()
            .filter(|root| project_coordinate(root))
    };
    roots().find(|root| root.join(".git").exists()).or_else(|| {
        roots().find(|root| {
            ["CMakeLists.txt", "meson.build"]
                .iter()
                .any(|marker| root.join(marker).is_file())
        })
    })
}

const fn ordinary_source_coordinates(args: &ParsedArguments) -> bool {
    matches!(
        args.language,
        Language::C
            | Language::Cxx
            | Language::ObjectiveC
            | Language::ObjectiveCxx
            | Language::AssemblerToPreprocess
    )
}

/// Arbitrary extensions and explicit path-resolution policy may consume raw
/// driver arguments. Recording and diagnostic output do not prevent lowering.
pub(super) fn observes_invocation(args: &ParsedArguments) -> bool {
    // Explicit CodeView recording exposes the real frontend command; unlike
    // ordinary DWARF recording, Clang has no separate string replacement.
    if args
        .common_args
        .iter()
        .filter_map(|arg| match arg.as_encoded_bytes() {
            b"-gcodeview-command-line" => Some(true),
            b"-gno-codeview-command-line" => Some(false),
            _ => None,
        })
        .next_back()
        .unwrap_or(false)
    {
        return true;
    }
    args.common_args
        .iter()
        .chain(&args.preprocessor_args)
        .chain(&args.arch_args)
        .chain(&args.unhashed_args)
        .any(|arg| {
            let b = arg.as_encoded_bytes();
            let b = b.strip_prefix(b"-Xclang=").unwrap_or(b);
            b.starts_with(b"-fplugin-arg-")
                || [b"-Wp,".as_slice(), b"-Wa,", b"-Wl,"].iter().any(|prefix| {
                    b.strip_prefix(*prefix).is_some_and(|tail| {
                        tail.split(|byte| *byte == b',').any(|token| {
                            token.starts_with(b"-fplugin")
                                || token.starts_with(b"-plugin")
                                || token.starts_with(b"--plugin")
                                || token.starts_with(b"@")
                        })
                    })
                })
                || b.starts_with(b"@")
                || [
                    b"-fcanon-prefix-map".as_slice(),
                    b"-fplugin",
                    b"-fpass-plugin",
                    b"-load-pass-plugin",
                    b"-plugin-opt",
                    b"--plugin-opt",
                    b"-load",
                    b"-add-plugin",
                    b"-plugin",
                    b"-wrapper",
                    b"-specs",
                    b"--specs",
                ]
                .iter()
                .any(|prefix| {
                    b == *prefix
                        || b.strip_prefix(*prefix)
                            .is_some_and(|rest| rest.starts_with(b"="))
                })
        })
}

fn explicit_debug_coordinates(argument: &str) -> bool {
    [
        "-fdebug-prefix-map",
        "-ffile-prefix-map",
        "-fprofile-prefix-map",
        "-fdebug-compilation-dir",
        "-fcoverage-compilation-dir",
        "-Wa,--debug-prefix-map",
        "--debug-prefix-map",
    ]
    .iter()
    .any(|prefix| argument.starts_with(prefix))
}

/// Serialized compiler state is more than native code and ordinary debug
/// information. GCC LTO retains unremapped filenames in its declaration
/// stream; LLVM IR retains its original source filename. PCH and module
/// artifacts similarly carry source-manager state. Until their execution
/// namespace is lowered, the physical coordinates remain real inputs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SerializedState {
    None,
    Ir,
    Ast,
}

pub(super) fn serialized_compiler_paths(args: &ParsedArguments) -> bool {
    serialized_state(args) != SerializedState::None
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn serialized_ir(args: &ParsedArguments) -> bool {
    serialized_state(args) == SerializedState::Ir
}

fn serialized_state(args: &ParsedArguments) -> SerializedState {
    if args.language.is_c_like_header() || args.language == Language::CxxModule {
        return SerializedState::Ast;
    }
    let mut lto = false;
    let mut bitcode = false;
    let mut llvm = false;
    for arg in args
        .preprocessor_args
        .iter()
        .chain(&args.common_args)
        .chain(&args.arch_args)
    {
        let bytes = arg.as_encoded_bytes();
        match bytes {
            b"-fno-lto" => lto = false,
            b"-flto" => lto = true,
            b"-fembed-bitcode=off" => bitcode = false,
            b"-fembed-bitcode" | b"-fembed-bitcode-marker" => bitcode = true,
            b"-emit-llvm" => llvm = true,
            b"-emit-pch" | b"-emit-module" | b"-emit-module-interface" | b"-emit-header-unit" => {
                return SerializedState::Ast;
            }
            _ if bytes.starts_with(b"-flto=") => lto = true,
            _ if bytes.starts_with(b"-fembed-bitcode=") => bitcode = true,
            _ if bytes.starts_with(b"-fmodule-output")
                || bytes.starts_with(b"-fmodule-file")
                || bytes == b"-include-pch" =>
            {
                return SerializedState::Ast;
            }
            _ => {}
        }
    }
    if lto || bitcode || llvm {
        SerializedState::Ir
    } else {
        SerializedState::None
    }
}

/// Explicit assembler file directives can observe remaps independently of
/// genuine source locations. Preserve the actual remap namespace when a
/// template may synthesize such a directive.
pub(super) fn assembly_observes_coordinates(language: Language, bytes: &[u8]) -> bool {
    match language {
        Language::Assembler | Language::AssemblerToPreprocess => assembler_may_observe_map(bytes),
        _ => inline_assembly_matches(bytes, assembler_may_observe_map),
    }
}

/// A regular, independent object may be produced at the sandbox's stable
/// destination. Preserve physical names for linked outputs, output-derived
/// profiling and arbitrary compiler extensions. Recorded invocations use
/// the same stable output destination as the actual worker command.
/// GCC's gcov function IDs can depend on exact input names and on the
/// auxiliary output operand. Relocate a relative output geometry without
/// altering those spellings. Explicit profile routing and name overrides
/// have separate producer/consumer contracts and retain their namespace.
pub(super) fn relocatable_gcov(
    kind: CCompilerKind,
    version: Option<&str>,
    args: &ParsedArguments,
) -> bool {
    if kind != CCompilerKind::Gcc
        || !version.is_some_and(|version| {
            version
                .trim_start_matches(|c: char| !c.is_ascii_digit())
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|major| major.parse::<u32>().ok())
                .is_some_and(|major| major >= 9)
        })
        || !args.profile_generate
        || !ordinary_source_coordinates(args)
        || serialized_compiler_paths(args)
        || observes_invocation(args)
        || args
            .outputs
            .keys()
            .any(|name| !matches!(*name, "obj" | "gcno" | "d"))
        || !args.outputs.get("obj").is_some_and(|object| {
            !object.optional
                && object.path.is_relative()
                && object.path.components().all(|part| {
                    matches!(
                        part,
                        std::path::Component::Normal(_) | std::path::Component::CurDir
                    )
                })
                && object.path.extension().is_some()
        })
    {
        return false;
    }
    let options = args
        .common_args
        .iter()
        .chain(&args.preprocessor_args)
        .chain(&args.arch_args);
    options.clone().any(|arg| {
        matches!(
            arg.as_encoded_bytes(),
            b"--coverage" | b"-ftest-coverage" | b"-fprofile-arcs" | b"-fprofile-generate"
        )
    }) && !options.into_iter().any(|arg| {
        let bytes = arg.as_encoded_bytes();
        [
            b"-fprofile-dir".as_slice(),
            b"-fprofile-note",
            b"-fprofile-prefix-map",
            b"-fprofile-prefix-path",
            b"-fprofile-generate=",
            b"-fprofile-use",
            b"-fauto-profile",
            b"-fbranch-probabilities",
            b"-dumpbase",
            b"-dumpdir",
            b"-ffile-prefix-map",
            b"-fcanon-prefix-map",
            b"-fdebug-compilation-dir",
            b"-fcoverage-compilation-dir",
            b"-save-temps",
            b"-Xassembler",
            b"-Wa,",
            b"-frecord-gcc-switches",
            b"-grecord-gcc-switches",
            b"-gcodeview",
        ]
        .iter()
        .any(|prefix| bytes.starts_with(prefix))
    })
}

pub(super) fn projectable_split_dwarf(args: &ParsedArguments) -> bool {
    let (Some(object), Some(dwo)) = (args.outputs.get("obj"), args.outputs.get("dwo")) else {
        return false;
    };
    if dwo.path != object.path.with_extension("dwo")
        || serialized_compiler_paths(args)
        || observes_invocation(args)
    {
        return false;
    }
    let mut args = args.clone();
    args.outputs.remove("dwo");
    relocatable_object(&args)
}

pub(super) fn relocatable_object(args: &ParsedArguments) -> bool {
    args.outputs
        .get("obj")
        .is_some_and(|object| !object.optional)
        && args.outputs.keys().all(|name| matches!(*name, "obj" | "d"))
        && !args.profile_generate
        && !args.language.is_c_like_header()
        && !args
            .extra_hash_files
            .iter()
            .chain(&args.extra_dist_files)
            .any(|path| path.extension().is_some_and(|ext| ext == "so"))
        && !args.common_args.iter().any(|arg| {
            let bytes = arg.as_encoded_bytes();
            [
                b"-fplugin".as_slice(),
                b"-fpass-plugin",
                b"-load",
                b"-add-plugin",
                b"-plugin",
                b"-wrapper",
                b"-specs",
                b"--specs",
                b"-fprofile-use",
                b"-fprofile-generate",
                b"-fprofile-arcs",
                b"-fprofile-instr-generate",
                b"-fprofile-note",
                b"-fbranch-probabilities",
                b"-aux-info",
            ]
            .iter()
            .any(|prefix| bytes.starts_with(prefix))
        })
}

fn assembler_may_observe_map(bytes: &[u8]) -> bool {
    // A .file directive is not necessarily derived from the current input
    // filename (it can have its own absolute/escaped name). An opaque asm
    // template that constructs bytes using numeric escapes may also synthesize
    // such a directive or path. Preserve the map identity in either case.
    memchr::memmem::find_iter(bytes, b".file").any(|pos| {
        bytes
            .get(pos + b".file".len())
            .is_none_or(|byte| byte.is_ascii_whitespace() || matches!(byte, b'\\' | b'"'))
    }) || bytes
        .windows(2)
        .any(|pair| pair[0] == b'\\' && matches!(pair[1], b'0'..=b'7' | b'x' | b'u' | b'U'))
}

fn compiler_major(version: Option<&str>) -> Option<u32> {
    version?
        .trim_start_matches(|c: char| !c.is_ascii_digit())
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse::<u32>()
        .ok()
}

fn supports_file_prefix_map(kind: CCompilerKind, version: Option<&str>) -> bool {
    let Some(major) = compiler_major(version) else {
        return false;
    };
    match kind {
        CCompilerKind::Gcc => major >= 8,
        CCompilerKind::Clang => major >= 10,
        _ => false,
    }
}

// A genuine GNU linemarker is a directive, not a textual occurrence of
// a filename. In particular a C++ raw string may contain a complete line
// which looks exactly like one.
/// A preprocessed source containing only genuine line markers and whitespace
/// has no declaration, expression, pragma or assembly for the frontend to
/// lower. In particular, do not treat arbitrary preprocessor directives as
/// empty input.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn tokenless_translation_unit(bytes: &[u8]) -> bool {
    bytes.split(|byte| *byte == b'\n').all(|line| {
        if line.iter().all(u8::is_ascii_whitespace) {
            return true;
        }
        linemarker_filename(line).is_some_and(|(_, end)| {
            let suffix = &line[end + 1..];
            suffix.is_empty()
                || (suffix.first().is_some_and(u8::is_ascii_whitespace)
                    && suffix
                        .split(u8::is_ascii_whitespace)
                        .filter(|flag| !flag.is_empty())
                        .all(|flag| matches!(flag, b"1" | b"2" | b"3" | b"4")))
        })
    })
}

/// Remove source locations only when the complete assembler input consists of
/// line markers and non-emitting section switches. Retain the section
/// declarations themselves: an empty section still changes the ELF object.
/// Reject instructions, data, symbols, macros, arbitrary expressions and
/// unbalanced section stacks, all of which may observe source locations.
pub(super) fn canonical_section_only_assembly(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut result = Vec::new();
    let mut depth = 0_usize;
    for line in bytes.split(|byte| *byte == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if let Some((_, end)) = linemarker_filename(line) {
            let suffix = &line[end + 1..];
            if !suffix.is_empty()
                && (!suffix.first().is_some_and(u8::is_ascii_whitespace)
                    || !suffix
                        .split(u8::is_ascii_whitespace)
                        .filter(|flag| !flag.is_empty())
                        .all(|flag| matches!(flag, b"1" | b"2" | b"3" | b"4")))
            {
                return None;
            }
            continue;
        }
        let line = line.trim_ascii();
        let boundary = line
            .iter()
            .position(u8::is_ascii_whitespace)
            .unwrap_or(line.len());
        let (directive, operands) = line.split_at(boundary);
        match directive {
            b".text" | b".data" | b".bss" if operands.is_empty() => {}
            b".popsection" if operands.is_empty() => depth = depth.checked_sub(1)?,
            b".section" | b".pushsection" => {
                if !plain_empty_section(operands.trim_ascii()) {
                    return None;
                }
                if directive == b".pushsection" {
                    depth = depth.checked_add(1)?;
                }
            }
            _ => return None,
        }
        result.extend_from_slice(line);
        result.push(b'\n');
    }
    (depth == 0).then_some(result)
}

// GNU ELF section selection with no expressions, section groups, merge
// entries, subsection indices or nonstandard flag syntax. Implicit section
// attributes are preserved. Explicit empty flags with a PROGBITS type are
// valid for custom non-allocating sections, including GNU-stack metadata.
fn plain_empty_section(operands: &[u8]) -> bool {
    let mut fields = operands.split(|byte| *byte == b',').map(<[u8]>::trim_ascii);
    let Some(name) = fields.next() else {
        return false;
    };
    if name.is_empty()
        || !name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || !name
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'.' || *byte == b'_')
    {
        return false;
    }
    match (fields.next(), fields.next(), fields.next()) {
        (None, None, None) => true,
        (Some(b"\"\""), Some(b"@progbits" | b"%progbits"), None) => {
            !matches!(
                name,
                b".text"
                    | b".data"
                    | b".bss"
                    | b".rodata"
                    | b".tdata"
                    | b".tbss"
                    | b".init"
                    | b".fini"
            ) && !name.starts_with(b".debug")
        }
        _ => false,
    }
}

/// Derive source coordinates and the semantic stream in one lexical pass.
pub(super) struct PreprocessedAnalysis<'a> {
    pub key_bytes: Cow<'a, [u8]>,
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub relative_parents: usize,
}

impl<'a> PreprocessedAnalysis<'a> {
    pub(super) fn new(bytes: &'a [u8], maps: Option<&NativeSourcePaths>, relative: bool) -> Self {
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        let mut relative_parents = 0;
        let key_bytes = if maps.is_some() || relative {
            rewrite_linemarkers(bytes, |name| {
                let marker = MarkerName::parse(name)?;
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                if relative {
                    use std::os::unix::ffi::OsStrExt as _;
                    let path = Path::new(std::ffi::OsStr::from_bytes(&marker.decoded));
                    if path.is_relative() {
                        relative_parents = relative_parents.max(parent_depth(path));
                    }
                }
                maps.and_then(|paths| paths.map_marker(&marker).map(Cow::Owned))
            })
        } else {
            Cow::Borrowed(bytes)
        };
        Self {
            key_bytes,
            #[cfg(all(feature = "dist-client", target_os = "linux"))]
            relative_parents,
        }
    }
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn parent_depth(path: &Path) -> usize {
    use std::path::Component;
    let (mut depth, mut parents) = (0_usize, 0_usize);
    for part in path.components() {
        match part {
            Component::Normal(_) => depth += 1,
            Component::ParentDir if depth == 0 => parents += 1,
            Component::ParentDir => depth -= 1,
            _ => {}
        }
    }
    parents
}

/// GNU/Clang linemarkers quote filenames using C escapes. Keep the
/// serialized spelling and a decoded byte coordinate together: replacing a
/// raw prefix can otherwise confuse a literal backslash-n with a newline.
struct MarkerName<'a> {
    encoded: &'a [u8],
    decoded: Cow<'a, [u8]>,
    // At each decoded escape end, record the accumulated encoded excess.
    escape_ends: Vec<(usize, usize)>,
}

impl<'a> MarkerName<'a> {
    fn parse(encoded: &'a [u8]) -> Option<Self> {
        let Some(first) = memchr::memchr(b'\\', encoded) else {
            return Some(Self {
                encoded,
                decoded: Cow::Borrowed(encoded),
                escape_ends: Vec::new(),
            });
        };
        let mut decoded = encoded[..first].to_vec();
        let mut escape_ends = Vec::new();
        let mut at = first;
        while let Some(&byte) = encoded.get(at) {
            at += 1;
            if byte != b'\\' {
                decoded.push(byte);
                continue;
            }
            let escape = *encoded.get(at)?;
            at += 1;
            let value = match escape {
                b'\\' | b'"' | b'\'' | b'?' => escape,
                b'a' => 7,
                b'b' => 8,
                b'f' => 12,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'v' => 11,
                b'0'..=b'7' => {
                    // Clang emits fixed-width three-digit octal escapes.
                    // Accept shorter C octal spellings too, preserving
                    // the exact serialized suffix when rewriting.
                    let mut value = u16::from(escape - b'0');
                    for _ in 0..2 {
                        let Some(&digit @ b'0'..=b'7') = encoded.get(at) else {
                            break;
                        };
                        at += 1;
                        value = value * 8 + u16::from(digit - b'0');
                    }
                    u8::try_from(value).ok()?
                }
                _ => return None,
            };
            if value == 0 {
                return None;
            }
            decoded.push(value);
            escape_ends.push((decoded.len(), at - decoded.len()));
        }
        Some(Self {
            encoded,
            decoded: Cow::Owned(decoded),
            escape_ends,
        })
    }

    fn encoded_suffix(&self, offset: usize) -> &'a [u8] {
        let excess = self
            .escape_ends
            .iter()
            .rev()
            .find_map(|&(end, excess)| (end <= offset).then_some(excess))
            .unwrap_or(0);
        &self.encoded[offset + excess..]
    }
}

fn gcc_working_directory_marker<'a>(bytes: &'a [u8], cwd: &Path) -> Option<&'a [u8]> {
    let line = bytes.split(|byte| *byte == b'\n').nth(1)?;
    let (start, end) = linemarker_filename(line)?;
    let encoded = &line[start..end];
    let marker = MarkerName::parse(encoded)?;
    (line.starts_with(b"# 1 \"")
        && marker.decoded.strip_suffix(b"//") == Some(cwd.as_os_str().as_encoded_bytes()))
    .then_some(encoded)
}

/// Visit each genuine marker in source order. Copy unchanged spans in bulk
/// only if a replacement is needed; no per-line allocation or marker index.
fn rewrite_linemarkers<'a>(
    bytes: &'a [u8],
    mut replace: impl FnMut(&'a [u8]) -> Option<Cow<'a, [u8]>>,
) -> Cow<'a, [u8]> {
    let mut lexer = LineContext::Code;
    let mut continued = false;
    let mut output = None::<Vec<u8>>;
    let mut offset = 0;
    let mut copied = 0;
    for end in memchr::memchr_iter(b'\n', bytes)
        .map(|pos| pos + 1)
        .chain(std::iter::once(bytes.len()))
    {
        if offset == end {
            break;
        }
        let line = &bytes[offset..end];
        if lexer == LineContext::Code
            && !continued
            && let Some((start, end)) = linemarker_filename(line)
        {
            if let Some(mapped) = replace(&bytes[offset + start..offset + end]) {
                let output = output.get_or_insert_with(|| Vec::with_capacity(bytes.len()));
                output.extend_from_slice(&bytes[copied..offset + start]);
                output.extend_from_slice(&mapped);
                copied = offset + end;
            }
        } else {
            lexer.scan(line);
        }
        continued = line.strip_suffix(b"\n").unwrap_or(line).ends_with(b"\\");
        offset = end;
    }
    output.map_or(Cow::Borrowed(bytes), |mut output| {
        output.extend_from_slice(&bytes[copied..]);
        Cow::Owned(output)
    })
}

fn linemarker_filename(line: &[u8]) -> Option<(usize, usize)> {
    let mut at = usize::from(line.first() == Some(&b'#'));
    if at == 0 {
        return None;
    }
    while line.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    if line.get(at..)?.starts_with(b"line ") {
        at += b"line ".len();
    }
    let number = at;
    while line.get(at).is_some_and(u8::is_ascii_digit) {
        at += 1;
    }
    if number == at || !line.get(at).is_some_and(u8::is_ascii_whitespace) {
        return None;
    }
    while line.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    if line.get(at) != Some(&b'"') {
        return None;
    }
    at += 1;
    let start = at;
    while let Some(&byte) = line.get(at) {
        match byte {
            b'"' => return Some((start, at)),
            b'\\' => at += 2,
            b'\n' => return None,
            _ => at += 1,
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
enum LineContext {
    Code,
    BlockComment,
    Quoted(u8),
    RawString(Vec<u8>),
}

impl LineContext {
    fn scan(&mut self, line: &[u8]) {
        let mut at = 0;
        while at < line.len() {
            let tail = &line[at..];
            match self {
                Self::BlockComment => {
                    let Some(end) = memchr::memmem::find(tail, b"*/") else {
                        return;
                    };
                    at += end + 2;
                    *self = Self::Code;
                }
                Self::RawString(end_marker) => {
                    let Some(end) = memchr::memmem::find(tail, end_marker) else {
                        return;
                    };
                    at += end + end_marker.len();
                    *self = Self::Code;
                }
                Self::Quoted(quote) => match tail[0] {
                    b'\\' => at += 2,
                    byte if byte == *quote => {
                        at += 1;
                        *self = Self::Code;
                    }
                    _ => at += 1,
                },
                Self::Code if tail.starts_with(b"//") => return,
                Self::Code if tail.starts_with(b"/*") => {
                    at += 2;
                    *self = Self::BlockComment;
                }
                Self::Code if raw_string_prefix(tail).is_some() => {
                    if let Some((prefix, delimiter)) = raw_string_prefix(tail).and_then(|prefix| {
                        raw_string_delimiter(&tail[prefix..]).map(|delimiter| (prefix, delimiter))
                    }) {
                        at += prefix + delimiter.len() + 1;
                        *self = Self::RawString([b")".as_slice(), delimiter, b"\""].concat());
                    } else {
                        at += 1;
                    }
                }
                Self::Code if matches!(tail[0], b'"' | b'\'') => {
                    *self = Self::Quoted(tail[0]);
                    at += 1;
                }
                Self::Code => at += word_len(tail).max(1),
            }
        }
    }
}

fn raw_string_prefix(bytes: &[u8]) -> Option<usize> {
    [b"R\"".as_slice(), b"u8R\"", b"uR\"", b"UR\"", b"LR\""]
        .into_iter()
        .find(|prefix| bytes.starts_with(prefix))
        .map(<[u8]>::len)
}

fn raw_string_delimiter(bytes: &[u8]) -> Option<&[u8]> {
    let end = bytes.iter().take(17).position(|&byte| byte == b'(')?;
    let delimiter = &bytes[..end];
    delimiter
        .iter()
        .all(|&byte| !byte.is_ascii_whitespace() && !matches!(byte, b')' | b'\\'))
        .then_some(delimiter)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::compiler::CompilerArguments;
    use crate::compiler::c::CCompilerImpl;
    use crate::compiler::gcc::Gcc;
    use std::fs;

    #[test]
    fn escaped_markers_remap_decoded_names_without_rewriting_source_literals() {
        let paths = NativeSourcePaths {
            kind: CCompilerKind::Clang,
            language: Language::C,
            debug_only: true,
            explicit_prefix_maps: false,
            ast_base: None,
            maps: vec![
                PrefixMap {
                    physical: "/physical/a\\nb".into(),
                    canonical: "/literal".into(),
                },
                PrefixMap {
                    physical: "/physical/a\nb".into(),
                    canonical: "/newline".into(),
                },
                PrefixMap {
                    physical: "/physical/a\"b".into(),
                    canonical: "/quote".into(),
                },
                PrefixMap {
                    physical: "/physical/a\rb".into(),
                    canonical: "/carriage".into(),
                },
            ],
        };
        let input = br#"# 1 "/physical/a\\nb/file\\suffix.c"
# 1 "/physical/a\nb/file.c"
# 1 "/physical/a\"b/file.c"
# 1 "/physical/a\015b/file.c"
const char *literal = "/physical/a\nb/file.c";
# 1 "/physical/a\qb/file.c"
"#;
        let expected = br#"# 1 "/literal/file\\suffix.c"
# 1 "/newline/file.c"
# 1 "/quote/file.c"
# 1 "/carriage/file.c"
const char *literal = "/physical/a\nb/file.c";
# 1 "/physical/a\qb/file.c"
"#;
        assert_eq!(
            PreprocessedAnalysis::new(input, Some(&paths), false)
                .key_bytes
                .as_ref(),
            expected
        );
    }

    #[test]
    fn markers_are_not_source_literals_or_comments() {
        let paths = NativeSourcePaths {
            kind: CCompilerKind::Gcc,
            language: Language::C,
            debug_only: false,
            explicit_prefix_maps: false,
            ast_base: None,
            maps: vec![PrefixMap {
                physical: "/tmp/physical".into(),
                canonical: "/stable".into(),
            }],
        };
        let input = br#"# 1 "/tmp/physical/source.cc"
const char *literal = "/tmp/physical/source.cc";
const char *raw = R"delim(
# 1 "/tmp/physical/raw.cc"
)delim";
/*
# 1 "/tmp/physical/comment.cc"
*/
# 6 "/tmp/physical/next.h" 1
int n = 1'000;
const char *other = u8R"(
"
# 1 "/tmp/physical/other.cc"
)";
# 9 "/tmp/physical/source.cc" 2
"#;
        let expected = br#"# 1 "/stable/source.cc"
const char *literal = "/tmp/physical/source.cc";
const char *raw = R"delim(
# 1 "/tmp/physical/raw.cc"
)delim";
/*
# 1 "/tmp/physical/comment.cc"
*/
# 6 "/stable/next.h" 1
int n = 1'000;
const char *other = u8R"(
"
# 1 "/tmp/physical/other.cc"
)";
# 9 "/stable/source.cc" 2
"#;
        assert_eq!(
            PreprocessedAnalysis::new(input, Some(&paths), false)
                .key_bytes
                .as_ref(),
            expected
        );
    }

    #[test]
    fn preprocessing_numbers_preserve_following_line_markers() {
        let input = br#"# 1 "/physical/main.cc"
auto fraction = .5e-1'0;
auto hex = 0x1.fp+1'0;
auto raw = R"(
# 9 "/physical/not-a-marker"
)";
char ch = 'a';
# 8 "/physical/next.h" 1
"#;
        let expected = br#"# 1 "main.cc"
auto fraction = .5e-1'0;
auto hex = 0x1.fp+1'0;
auto raw = R"(
# 9 "/physical/not-a-marker"
)";
char ch = 'a';
# 8 "next.h" 1
"#;
        assert_eq!(
            NativeSourcePaths::native_line_marker_identity(input).as_ref(),
            expected,
        );
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn combined_source_analysis_preserves_original_marker_coordinates() {
        let paths = NativeSourcePaths {
            kind: CCompilerKind::Gcc,
            language: Language::C,
            debug_only: false,
            explicit_prefix_maps: false,
            ast_base: None,
            maps: vec![PrefixMap {
                physical: "/physical".into(),
                canonical: "/stable".into(),
            }],
        };
        let input = br#"# 1 "/physical/main.cc"
const char *literal = "/physical/main.cc";
const char *raw = u8R"raw(
# 9 "../../../../not-a-marker"
)raw";
/*
# 2 "../../../../also-not-a-marker"
*/
#define example \
# 7 "../../../../continued"
# 4 "../../include/header.h" 1
# 8 "/physical/last.h""#;
        let relative = PreprocessedAnalysis::new(input, None, true);
        let rewritten = PreprocessedAnalysis::new(input, Some(&paths), false);
        let combined = PreprocessedAnalysis::new(input, Some(&paths), true);
        assert!(matches!(relative.key_bytes, Cow::Borrowed(_)));
        assert_eq!(combined.relative_parents, 2);
        assert_eq!(combined.relative_parents, relative.relative_parents);
        assert_eq!(combined.key_bytes, rewritten.key_bytes);
        let expected = br#"# 1 "/stable/main.cc"
const char *literal = "/physical/main.cc";
const char *raw = u8R"raw(
# 9 "../../../../not-a-marker"
)raw";
/*
# 2 "../../../../also-not-a-marker"
*/
#define example \
# 7 "../../../../continued"
# 4 "../../include/header.h" 1
# 8 "/stable/last.h""#;
        assert_eq!(combined.key_bytes.as_ref(), expected);
    }

    #[cfg(feature = "dist-client")]
    #[test]
    #[ignore = "controlled preprocessor marker traversal benchmark"]
    fn combined_source_analysis_benchmark() {
        use std::{hint::black_box, time::Instant};

        let paths = NativeSourcePaths {
            kind: CCompilerKind::Gcc,
            language: Language::C,
            debug_only: false,
            explicit_prefix_maps: false,
            ast_base: None,
            maps: vec![PrefixMap {
                physical: "/physical".into(),
                canonical: "/stable".into(),
            }],
        };
        let bytes = br#"# 1 "/physical/main.cc"
namespace fixture { template<class T> struct example { T payload; constexpr T value() const { return payload; } }; }
const char *raw = u8R"raw(
# 7 "../../../../not-a-marker"
)raw";
# 4 "../../include/header.h" 1
# 8 "/physical/main.cc" 2
"#.repeat(32_768);
        let separate = || {
            let relative = PreprocessedAnalysis::new(&bytes, None, true);
            let rewritten = PreprocessedAnalysis::new(&bytes, Some(&paths), false);
            (relative.relative_parents, rewritten.key_bytes)
        };
        let combined = || {
            let analysis = PreprocessedAnalysis::new(&bytes, Some(&paths), true);
            (analysis.relative_parents, analysis.key_bytes)
        };
        assert_eq!(separate(), combined());
        let start = Instant::now();
        for _ in 0..4 {
            black_box(separate());
        }
        let separate_time = start.elapsed() / 4;
        let start = Instant::now();
        for _ in 0..4 {
            black_box(combined());
        }
        let combined_time = start.elapsed() / 4;
        println!(
            "{} bytes: separate passes {separate_time:?}, combined {combined_time:?}",
            bytes.len()
        );
    }

    #[test]
    fn section_only_assembly_preserves_directives_and_rejects_observable_locations() {
        assert_eq!(
            canonical_section_only_assembly(b"# 0 \"a.S\"\n# 1 \"a.S\" 1\n\n"),
            Some(Vec::new())
        );
        let body = b".pushsection .note.GNU-stack, \"\", %progbits\n.popsection\n";
        let mut first = b"# 1 \"first.S\"\n".to_vec();
        first.extend_from_slice(body);
        let mut second = b"# 3 \"second.S\"\n# 50 \"header.h\" 1 3 4\n".to_vec();
        second.extend_from_slice(body);
        assert_eq!(canonical_section_only_assembly(&first), Some(body.to_vec()));
        assert_eq!(
            canonical_section_only_assembly(&second),
            Some(body.to_vec())
        );
        assert_ne!(
            canonical_section_only_assembly(b".section .metadata\n"),
            canonical_section_only_assembly(&first)
        );
        for input in [
            b"# 1 \"a.S\" 1\n.byte 1\n".as_slice(),
            b"# 1 \"a.S\"; .byte 1\n",
            b"# 1 \"a.S\" 9\n",
            b"# 1 \"a.S\" \\\n",
            b".file \"name.S\"\n",
            b".section .note.GNU-stack,\"\",@progbits; .byte 1\n",
            b".pushsection .metadata\n",
            b".popsection\n",
            b".section .text,\"\",@progbits\n",
            b"#pragma something\n",
        ] {
            assert!(
                canonical_section_only_assembly(input).is_none(),
                "{input:?}"
            );
        }
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn source_replay_coordinates_include_parent_relative_headers() {
        let cwd = Path::new("/physical/lease/pkg/obj");
        let observations = super::super::discovery::DiscoveryPaths::default();
        let maps = NativeSourcePaths::relative_source_maps(
            cwd,
            Path::new("../src/input.c"),
            &observations,
            PreprocessedAnalysis::new(
                b"# 1 \"../src/input.c\"\n# 1 \"../../include/dep.h\" 1\n",
                None,
                true,
            )
            .relative_parents,
        );
        let normalize = |path: &[u8]| {
            maps.iter()
                .rev()
                .find_map(|(from, to)| {
                    path.strip_prefix(from.as_slice())
                        .map(|suffix| [to.as_slice(), suffix].concat())
                })
                .unwrap_or_else(|| path.to_vec())
        };
        assert_eq!(
            normalize(b"/physical/lease/pkg/src/input.c"),
            b"../src/input.c"
        );
        assert_eq!(
            normalize(b"/physical/lease/include/dep.h"),
            b"../../include/dep.h"
        );
        assert_eq!(
            normalize(b"/physical/lease/pkg/obj/generated.h"),
            b"generated.h"
        );
        assert_eq!(
            normalize(b"/physical/lease-other/input.c"),
            b"/physical/lease-other/input.c"
        );
        assert_eq!(
            normalize(b"/usr/include/stdlib.h"),
            b"/usr/include/stdlib.h"
        );
    }

    #[test]
    fn native_line_marker_identity_ignores_only_directory_spelling() {
        let first = b"# 1 \"/first/tree/src.c\"\nconst char *name = \"/actual/program/data\";\n";
        let second = b"# 1 \"/other/tree/src.c\"\nconst char *name = \"/actual/program/data\";\n";
        let changed = b"# 1 \"/other/tree/src.c\"\nconst char *name = \"/changed/program/data\";\n";
        assert_eq!(
            NativeSourcePaths::native_line_marker_identity(first),
            NativeSourcePaths::native_line_marker_identity(second)
        );
        assert_ne!(
            NativeSourcePaths::native_line_marker_identity(first),
            NativeSourcePaths::native_line_marker_identity(changed)
        );
    }

    #[test]
    fn single_object_delivery_path_does_not_partition_result() {
        let paths = NativeSourcePaths {
            kind: CCompilerKind::Gcc,
            language: Language::C,
            debug_only: false,
            explicit_prefix_maps: false,
            ast_base: None,
            maps: vec![PrefixMap {
                physical: "/tmp/lease".into(),
                canonical: "/stable".into(),
            }],
        };
        let cwd = Path::new("/tmp/lease");
        let input = b"# 1 \"/stable/file.S\"\n";
        let a = ParsedArguments::test_compile("file.S", "a.o", Language::AssemblerToPreprocess);
        let mut b = a.clone();
        b.outputs.get_mut("obj").unwrap().path = "another/destination.o".into();
        assert_eq!(
            paths.context_digest(&a, cwd, input, relocatable_object(&a)),
            paths.context_digest(&b, cwd, input, relocatable_object(&b))
        );
        let mut a = a;
        a.outputs.insert(
            "dwo",
            super::super::c::ArtifactDescriptor {
                path: "a.dwo".into(),
                optional: true,
            },
        );
        b.outputs.insert(
            "dwo",
            super::super::c::ArtifactDescriptor {
                path: "another/destination.dwo".into(),
                optional: true,
            },
        );
        assert_ne!(
            paths.context_digest(&a, cwd, input, relocatable_object(&a)),
            paths.context_digest(&b, cwd, input, relocatable_object(&b))
        );
    }

    #[test]
    fn cargo_output_mapping_does_not_depend_on_package_build_hash() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let compiler = Gcc {
            gplusplus: true,
            version: Some("16.2.1".into()),
            assembler_digest: None,
        };
        let mut identities = Vec::new();
        for (session, package) in [("first", "package-abc"), ("second", "package-def")] {
            let root = tmp.path().join(session);
            let out_dir = root.join("debug/build").join(package).join("out");
            let cwd = out_dir.join("build");
            fs::create_dir_all(&cwd)?;
            fs::write(root.join("CACHEDIR.TAG"), b"")?;
            let source = out_dir.join("src/file.cc");
            let input = source.as_os_str().to_owned();
            let arguments = vec!["-c".into(), input, "-o".into(), "file.o".into()];
            let env = vec![
                ("OUT_DIR".into(), out_dir.into_os_string()),
                (
                    "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                    tmp.path().join("target").into_os_string(),
                ),
            ];
            let CompilerArguments::Ok(args) = compiler.parse_arguments(&arguments, &cwd, &env)
            else {
                anyhow::bail!("failed to parse ordinary C++ arguments");
            };
            assert_eq!(args.language, Language::Cxx);
            let paths = NativeSourcePaths::discover(
                &env,
                CCompilerKind::Gcc,
                compiler.version().as_deref(),
                &args,
            )
            .expect("Cargo context is sufficient");
            let marker = format!("# 1 \"{}\"\n", source.display());
            let content =
                PreprocessedAnalysis::new(marker.as_bytes(), Some(&paths), false).key_bytes;
            assert_eq!(
                content.as_ref(),
                b"# 1 \"/__sccache/cargo/out/src/file.cc\"\n"
            );
            identities.push(paths.context_digest(&args, &cwd, &content, relocatable_object(&args)));
        }
        assert_eq!(identities[0], identities[1]);
        Ok(())
    }
}
