use crate::dist;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
struct RootMapping {
    aliases: Vec<PathBuf>,
    canonical: PathBuf,
}

impl RootMapping {
    fn new(physical: &Path, canonical: &str) -> Self {
        let mut aliases = vec![physical.to_path_buf()];
        if let Ok(real) = physical.canonicalize()
            && real != physical
        {
            aliases.push(real);
        }
        Self {
            aliases,
            canonical: PathBuf::from(canonical),
        }
    }

    fn best_match<'a>(&self, path: &'a Path) -> Option<(usize, &'a Path)> {
        dist::roots::longest_prefix(
            path,
            self.aliases.iter().map(|alias| (alias.as_path(), self)),
            [],
        )
        .map(|(specificity, _, suffix)| (specificity, suffix))
    }

    fn destination(&self, suffix: &Path) -> PathBuf {
        if suffix.as_os_str().is_empty() {
            self.canonical.clone()
        } else {
            self.canonical.join(suffix)
        }
    }

    fn to_canonical(&self, path: &Path) -> Option<(usize, PathBuf)> {
        self.best_match(path)
            .map(|(specificity, suffix)| (specificity, self.destination(suffix)))
    }

    #[cfg(test)]
    fn to_physical(&self, path: &Path) -> Option<PathBuf> {
        path.strip_prefix(&self.canonical)
            .ok()
            .map(|suffix| self.aliases[0].join(suffix))
    }
}

/// Longest-prefix relocation with explicit literal input placements.
/// Declaration order breaks ties between relocated aliases.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RootMappings {
    declared: Vec<RootMapping>,
    literal_roots: Vec<PathBuf>,
}

impl RootMappings {
    const fn new(declared: Vec<RootMapping>) -> Self {
        Self {
            declared,
            literal_roots: Vec::new(),
        }
    }

    fn iter(&self) -> impl Iterator<Item = &RootMapping> {
        self.declared.iter()
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn register_alias(&mut self, canonical: &Path, alias: PathBuf) {
        if let Some(root) = self
            .declared
            .iter_mut()
            .find(|root| root.canonical == canonical)
            && !root.aliases.contains(&alias)
        {
            root.aliases.push(alias);
        }
    }

    fn retain(&mut self, predicate: impl FnMut(&RootMapping) -> bool) {
        self.declared.retain(predicate);
    }

    fn prepend(&mut self, root: RootMapping) {
        self.declared.insert(0, root);
    }

    fn normalize(&self, value: &OsStr) -> OsString {
        let Some(text) = value.to_str() else {
            let path = Path::new(value);
            return if path.is_absolute() {
                self.to_canonical(path).into_os_string()
            } else {
                value.to_owned()
            };
        };
        let replacements = self.text_replacements(text);
        if replacements.is_empty() {
            return value.to_owned();
        }
        let mut output = String::with_capacity(text.len());
        let mut copied_until = 0;
        for (range, destination) in replacements {
            output.push_str(&text[copied_until..range.start]);
            output.push_str(destination);
            copied_until = range.end;
        }
        output.push_str(&text[copied_until..]);
        OsString::from(output)
    }

    /// The same token and longest-prefix semantics serve both rewriting
    /// and constraints on values which must be passed through verbatim.
    fn text_replacements(&self, text: &str) -> Vec<(std::ops::Range<usize>, &str)> {
        // Match only the original bytes. A logical destination is not
        // another physical input, and literal placements must shadow their
        // relocated ancestors without rewriting embedded path prefixes.
        let mut matches = std::collections::BTreeMap::new();
        let placements = self
            .literal_roots
            .iter()
            .map(|path| (path.as_path(), path.as_path()))
            .chain(self.declared.iter().flat_map(|root| {
                root.aliases
                    .iter()
                    .map(|alias| (alias.as_path(), root.canonical.as_path()))
            }));
        for (physical, destination) in placements {
            let (Some(physical), Some(destination)) = (physical.to_str(), destination.to_str())
            else {
                continue;
            };
            for (start, _) in text.match_indices(physical) {
                let end = start + physical.len();
                if embedded_path_match_is_token(text, start, end) {
                    matches
                        .entry(start)
                        .and_modify(|entry: &mut (usize, &str)| {
                            if end > entry.0 {
                                *entry = (end, destination);
                            }
                        })
                        .or_insert((end, destination));
                }
            }
        }
        let mut copied_until = 0;
        matches
            .into_iter()
            .filter_map(|(start, (end, destination))| {
                if start < copied_until {
                    return None;
                }
                copied_until = end;
                (text[start..end] != *destination).then_some((start..end, destination))
            })
            .collect()
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn constrain_text_values<'a>(&mut self, values: impl IntoIterator<Item = &'a OsStr>) {
        let values = values.into_iter().collect::<Vec<_>>();
        loop {
            let mut remove = HashSet::new();
            for value in &values {
                if let Some(text) = value.to_str() {
                    for (range, _) in self.text_replacements(text) {
                        if let Some((_, root, _)) = self.mapped_root(Path::new(&text[range])) {
                            remove.insert(root.canonical.clone());
                        }
                    }
                } else if let Some((_, root, _)) = self.mapped_root(Path::new(value)) {
                    remove.insert(root.canonical.clone());
                }
            }
            if remove.is_empty() {
                return;
            }
            self.retain(|root| !remove.contains(&root.canonical));
        }
    }

    fn mapped_root<'a, 'b>(&'a self, path: &'b Path) -> Option<(usize, &'a RootMapping, &'b Path)> {
        dist::roots::longest_prefix(
            path,
            self.iter().flat_map(|root| {
                root.aliases
                    .iter()
                    .map(move |alias| (alias.as_path(), root))
            }),
            self.literal_roots.iter().map(PathBuf::as_path),
        )
    }

    fn to_canonical(&self, path: &Path) -> PathBuf {
        self.mapped_root(path).map_or_else(
            || path.to_owned(),
            |(_, root, suffix)| root.destination(suffix),
        )
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn preserve_literal(&mut self, path: &Path) {
        if !self.literal_roots.iter().any(|root| root == path) {
            self.literal_roots.push(path.to_owned());
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalRustPaths {
    roots: RootMappings,
    pub(crate) build_root: PathBuf,
    pub(crate) target_root: PathBuf,
    pub(crate) intermediate_root: Option<PathBuf>,
    pub(crate) cargo_home: Option<PathBuf>,
    pub(crate) rust_root: PathBuf,
    clippy_config_dir: Option<PathBuf>,
    literal_inputs: bool,
}

pub(super) fn env_value(env: &[(OsString, OsString)], name: &str) -> Option<PathBuf> {
    env.iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| PathBuf::from(v))
}

fn enabled(env: &[(OsString, OsString)]) -> bool {
    env.iter()
        .rev()
        .find(|(k, _)| k == "SCCACHE_EXPERIMENTAL_CANONICAL_RUST")
        .is_some_and(|(_, v)| v == "1")
}

fn topmost_cargo_root(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .filter(|ancestor| ancestor.join("Cargo.toml").is_file())
        .last()
        .map(Path::to_owned)
}

fn has_cargo_root_marker(path: &Path) -> bool {
    path.join("CACHEDIR.TAG").is_file() || path.join(".rustc_info.json").is_file()
}

fn cargo_target_directory_name(target: &OsStr) -> Option<&OsStr> {
    let path = Path::new(target);
    if path.extension().is_some_and(|ext| ext == "json") {
        path.file_stem()
    } else {
        path.file_name()
    }
}

fn marked_cargo_root(path: &Path, target: Option<&OsStr>) -> Option<PathBuf> {
    let nearest = path.ancestors().find(|path| has_cargo_root_marker(path))?;
    // Cargo marks both the shared build root and its target-specific immediate
    // child. A cross-target invocation can consume host proc macros and target
    // metadata simultaneously. Promote only a directory whose name matches the
    // actual compiler target, not an arbitrary nested marked cache directory.
    if let Some(target_name) = target.and_then(cargo_target_directory_name)
        && nearest.file_name() == Some(target_name)
        && let Some(parent) = nearest.parent().filter(|path| has_cargo_root_marker(path))
    {
        return Some(parent.to_owned());
    }
    Some(nearest.to_owned())
}

pub(super) fn target_root_from_out_dir_path(
    out_dir: &Path,
    target: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(root) = marked_cargo_root(out_dir, target) {
        return Some(root);
    }

    // Before Cargo writes its root marker, OUT_DIR still identifies the
    // profile via build/<package-hash>/out or build/<package>/<hash>/out.
    if out_dir.file_name()? != "out" {
        return None;
    }
    let unit = out_dir.parent()?;
    let parent = unit.parent()?;
    // Cargo's new layout separates the hexadecimal unit fingerprint from the
    // package name. This also handles a package or a profile named "build".
    let separate_fingerprint = unit
        .file_name()?
        .as_encoded_bytes()
        .iter()
        .all(u8::is_ascii_hexdigit);
    let build = if separate_fingerprint {
        parent.parent()?
    } else {
        parent
    };
    (build.file_name()? == "build")
        .then(|| build.parent().map(Path::to_owned))
        .flatten()
}

fn target_root_from_out_dir(
    env: &[(OsString, OsString)],
    target: Option<&OsStr>,
) -> Option<PathBuf> {
    target_root_from_out_dir_path(&env_value(env, "OUT_DIR")?, target)
}

fn target_root_from_output_dir(output_dir: &Path, target: Option<&OsStr>) -> Option<PathBuf> {
    // --out-dir is not restricted to Cargo's OUT_DIR shape: it can be
    // deps/, examples/, a cross-target directory, or the build-script tree.
    // Require a Cargo root marker instead of guessing from path components.
    marked_cargo_root(output_dir, target)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RustEnvironmentPath {
    Ordinary,
    Temporary,
    Home,
    ClippyConfig,
    CargoBuildDir,
    Cargo,
    Rustc,
    Rustdoc,
    Other,
}

impl RustEnvironmentPath {
    pub(super) fn classify(name: &OsStr) -> Self {
        match name.to_str() {
            Some("TMPDIR" | "TMP" | "TEMP" | "TEMPDIR") => Self::Temporary,
            Some("HOME") => Self::Home,
            Some("CLIPPY_CONF_DIR") => Self::ClippyConfig,
            Some("CARGO") => Self::Cargo,
            Some("CARGO_BUILD_BUILD_DIR") => Self::CargoBuildDir,
            Some("RUSTC") => Self::Rustc,
            Some("RUSTDOC") => Self::Rustdoc,
            Some(
                "CARGO_HOME"
                | "CARGO_INSTALL_ROOT"
                | "CARGO_MANIFEST_DIR"
                | "CARGO_MANIFEST_PATH"
                | "CARGO_TARGET_DIR"
                | "CARGO_TARGET_TMPDIR"
                | "OUT_DIR"
                | "PWD",
            ) => Self::Ordinary,
            Some(name) if name.starts_with("CARGO_BIN_EXE_") => Self::Ordinary,
            _ => Self::Other,
        }
    }
}

fn embedded_path_match_is_token(text: &str, start: usize, end: usize) -> bool {
    let prefix = &text[..start];
    let token_start = prefix
        .rfind(|c: char| {
            matches!(
                c,
                '=' | ','
                    | ';'
                    | ':'
                    | ' '
                    | '\t'
                    | '\n'
                    | '\r'
                    | '"'
                    | '\''
                    | '('
                    | '['
                    | '{'
                    | '@'
            )
        })
        .map_or(0, |index| index + 1);
    let token_prefix = &prefix[token_start..];
    let before_ok = !token_prefix.contains('/') && !token_prefix.contains('\\');

    let after_ok = end == text.len()
        || text[end..].chars().next().is_some_and(|c| {
            matches!(
                c,
                '/' | '\\'
                    | '='
                    | ','
                    | ';'
                    | ':'
                    | ' '
                    | '\t'
                    | '\n'
                    | '\r'
                    | '"'
                    | '\''
                    | ')'
                    | ']'
                    | '}'
            )
        });

    before_ok && after_ok
}

/// Normalize an absolute path in the constructed logical namespace.
/// Unlike a physical operand, this is never resolved against host files.
pub(super) fn logical_absolute_path(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    Some(lexical_path(path))
}

/// Normalize coordinates lexically, without consulting the host filesystem.
/// A rooted logical Windows path may have no drive prefix.
pub(super) fn lexical_path(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            other => result.push(other),
        }
    }
    result
}

/// Resolve an operand against the invocation's physical cwd before applying
/// an independent sandbox root mapping. Never erase a symlink traversal.
pub(super) fn physical_operand(cwd: &Path, operand: &Path) -> Option<PathBuf> {
    let absolute = cwd.join(operand);
    let mut result = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                if result.is_symlink() || !result.is_dir() {
                    return None;
                }
                result.pop();
            }
            Component::CurDir => {}
            other => result.push(other),
        }
    }
    Some(result)
}

/// Rustup may invoke the compiler through a symlinked installation root
/// while rustc reports the resolved sysroot. This is one toolchain, not two
/// independent namespaces. Both the compiler and input package planners must
/// use the same verified alias.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn verified_toolchain_alias(executable: &Path, sysroot: &Path) -> Option<PathBuf> {
    let alias = executable.parent()?.parent()?;
    (alias.canonicalize().ok()? == sysroot.canonicalize().ok()?).then(|| alias.to_owned())
}

impl CanonicalRustPaths {
    #[cfg(test)]
    pub(crate) fn from_env(
        env: &[(OsString, OsString)],
        cwd: &Path,
        rust_root: &Path,
    ) -> Option<Self> {
        Self::from_env_with_output_dir(env, cwd, rust_root, None, None)
    }

    pub(crate) fn from_env_with_output_dir(
        env: &[(OsString, OsString)],
        cwd: &Path,
        rust_root: &Path,
        output_dir: Option<&Path>,
        target: Option<&OsStr>,
    ) -> Option<Self> {
        if !enabled(env) {
            return None;
        }

        let build_root = env_value(env, "SCCACHE_CANONICAL_BUILD_ROOT")
            .or_else(|| topmost_cargo_root(cwd))
            .or_else(|| {
                env_value(env, "CARGO_MANIFEST_DIR")
                    .and_then(|manifest_dir| topmost_cargo_root(&manifest_dir))
            })?;

        let environment_target = env_value(env, "TARGET");
        let target = target.or_else(|| environment_target.as_deref().map(Path::as_os_str));
        // The compiler's output directory identifies this Cargo invocation.
        // OUT_DIR can be inherited from an enclosing Cargo test or build
        // script and point into an entirely different build root.
        let actual_build_root = output_dir
            .and_then(|path| target_root_from_output_dir(path, target))
            .or_else(|| target_root_from_out_dir(env, target));
        let target_root = env_value(env, "SCCACHE_CANONICAL_TARGET_ROOT")
            .or_else(|| env_value(env, "CARGO_TARGET_DIR"))
            .or_else(|| actual_build_root.clone())
            .unwrap_or_else(|| build_root.join("target"));
        // Cargo can keep final deliverables under target_directory while its
        // compiler outputs and generated OUT_DIR inputs live in a separate
        // per-invocation build-dir. Mapping only target_directory makes those
        // compiler inputs unstable or rejects them outright.
        // An explicitly separate build-dir can be below the final target.
        // Its physical directory spelling is not an output identity.
        let intermediate_root = actual_build_root.filter(|root| {
            root != &target_root && (!root.starts_with(&target_root) || has_cargo_root_marker(root))
        });
        let cargo_home = env_value(env, "SCCACHE_CANONICAL_CARGO_HOME")
            .or_else(|| env_value(env, "CARGO_HOME"))
            .or_else(|| env_value(env, "HOME").map(|home| home.join(".cargo")));

        let mut roots = vec![RootMapping::new(&target_root, "/target")];
        if let Some(root) = intermediate_root.as_ref() {
            roots.push(RootMapping::new(root, "/intermediate"));
        }
        roots.push(RootMapping::new(&build_root, "/build"));
        if let Some(ref cargo_home) = cargo_home {
            roots.push(RootMapping::new(cargo_home, "/cargo"));

            // cargo-ephemeral can materialize registry sources outside
            // CARGO_HOME while keeping the persistent registry archives in
            // CARGO_HOME. Treat that process-scoped source tree as the same
            // canonical /cargo/registry/src namespace so cache keys remain
            // stable and the bubblewrap compiler sandbox can see the cwd.
            if let Some(ephemeral_registry_src) = env_value(env, "EPHEMERAL_CARGO_REGISTRY_SRC") {
                let persistent_registry_src = cargo_home.join("registry/src");
                let physical_ephemeral = ephemeral_registry_src
                    .canonicalize()
                    .unwrap_or_else(|_| ephemeral_registry_src.clone());
                let physical_persistent = persistent_registry_src
                    .canonicalize()
                    .unwrap_or(persistent_registry_src);

                if physical_ephemeral != physical_persistent {
                    roots.push(RootMapping::new(
                        &ephemeral_registry_src,
                        "/cargo/registry/src",
                    ));
                }
            }
        }
        roots.push(RootMapping::new(rust_root, "/rust"));

        // Strict Clippy may be configured by a separate policy checkout, not
        // located under the crate's /build root. Make it visible to both the
        // local canonical sandbox and the distributed worker at a stable path.
        let clippy_config_dir = env_value(env, "CLIPPY_CONF_DIR").map(|path| {
            let absolute = if path.is_absolute() {
                path
            } else {
                cwd.join(path)
            };
            absolute.canonicalize().unwrap_or(absolute)
        });
        if let Some(config_dir) = clippy_config_dir.as_ref()
            && config_dir.is_dir()
            && !roots.iter().any(|root| {
                root.best_match(config_dir).is_some()
                    || config_dir
                        .canonicalize()
                        .is_ok_and(|real| root.best_match(&real).is_some())
            })
        {
            let policy = super::clippy_policy::ClippyPolicy::from_start(config_dir.clone());
            if policy.mapping_root().parent().is_some() {
                roots.push(RootMapping::new(policy.mapping_root(), "/clippy-config"));
            }
        }

        Some(Self {
            roots: RootMappings::new(roots),
            build_root,
            target_root,
            intermediate_root,
            cargo_home,
            rust_root: rust_root.to_owned(),
            clippy_config_dir,
            literal_inputs: false,
        })
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn register_compiler_alias(&mut self, executable: &Path) {
        let Some(alias) = verified_toolchain_alias(executable, &self.rust_root) else {
            return;
        };
        self.roots.register_alias(Path::new("/rust"), alias);
    }

    /// Native input capture supports independent physical dependencies beside
    /// relocated roots. The original path and resolved target must be outside
    /// reserved logical namespaces; their topology is captured normally.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) const fn allow_literal_inputs(&mut self) {
        self.literal_inputs = true;
    }

    /// Keep physical Cargo graph names without relocating unrelated output
    /// leases. Output-root inputs may retain individual literal placements.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn preserve_workspace_namespace<'a>(
        &mut self,
        metadata_paths: impl IntoIterator<Item = &'a Path>,
    ) -> bool {
        self.preserve_observed_namespace(metadata_paths)
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn preserve_observed_namespace<'a>(
        &mut self,
        inputs: impl IntoIterator<Item = &'a Path>,
    ) -> bool {
        self.preserve_physical_topology(inputs, |root| {
            matches!(
                root.to_str(),
                Some("/target" | "/intermediate" | "/generated")
            )
        })
    }

    /// Keep source-observed read-only namespaces literal without discarding
    /// unrelated output leases and toolchain mappings. This includes external
    /// Clippy policy and Cargo registry roots, not just workspace paths.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn preserve_observed_environment_roots(
        &mut self,
        env: &[(OsString, OsString)],
        observed: &HashSet<OsString>,
    ) -> bool {
        let paths = env
            .iter()
            .filter_map(|(name, value)| {
                let path = Path::new(value);
                if !observed.contains(name) || !path.is_absolute() {
                    return None;
                }
                let resolved = path.canonicalize().ok()?;
                (self.to_canonical(path) != path || self.to_canonical(&resolved) != resolved)
                    .then_some(path)
            })
            .collect::<Vec<_>>();
        paths.is_empty() || self.preserve_observed_namespace(paths)
    }

    /// Observed values are program data and native execution already passes
    /// them unchanged. Resolve their actual path requirements without
    /// comparing them against a hypothetical rewritten environment.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn constrain_observed_environment(
        &mut self,
        env: &[(OsString, OsString)],
        observed: &HashSet<OsString>,
        cwd: &Path,
    ) -> bool {
        if !self.preserve_observed_environment_roots(env, observed) {
            return false;
        }
        for (name, value) in env.iter().filter(|(name, _)| observed.contains(name)) {
            let path = Path::new(value);
            // A typed relative path is interpreted from the compiler cwd.
            // Unlike an arbitrary string, it has an actual lookup geometry.
            if path.is_relative()
                && matches!(
                    RustEnvironmentPath::classify(name),
                    RustEnvironmentPath::Ordinary | RustEnvironmentPath::ClippyConfig
                )
                && !value.is_empty()
            {
                let physical = cwd.join(path);
                if let Some(resolved) = physical_operand(cwd, path) {
                    let logical = logical_absolute_path(&self.canonical_cwd(cwd).join(path));
                    if logical.as_ref() != Some(&self.to_canonical(&resolved))
                        && !self.preserve_literal_namespaces([cwd, physical.as_path()])
                    {
                        return false;
                    }
                } else if physical.exists()
                    && !self.preserve_literal_namespaces([cwd, physical.as_path()])
                {
                    return false;
                }
            }
        }
        self.roots.constrain_text_values(
            env.iter()
                .filter(|(name, _)| observed.contains(name))
                .map(|(_, value)| value.as_os_str()),
        );
        true
    }

    /// Compiler extension arguments are not necessarily rustc path
    /// operands. Preserve only the roots mentioned by opaque strings.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn constrain_opaque_arguments<'a>(
        &mut self,
        arguments: impl IntoIterator<Item = &'a OsStr>,
    ) {
        self.roots.constrain_text_values(arguments);
    }

    /// Preserve the actual physical planner coordinates. A consumer can
    /// constrain an entire root or only the affected subtree; toolchain
    /// packaging cannot split a relocated installation.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    fn preserve_physical_topology<'a>(
        &mut self,
        inputs: impl IntoIterator<Item = &'a Path>,
        literal_subtree: impl Fn(&Path) -> bool,
    ) -> bool {
        let Ok(coordinates) = inputs
            .into_iter()
            .map(dist::pkg::literal_input_coordinates)
            .collect::<crate::errors::Result<Vec<_>>>()
        else {
            return false;
        };
        let mut paths = std::collections::BTreeSet::new();
        let mut directories = std::collections::BTreeSet::new();
        for coordinate in coordinates {
            paths.extend(coordinate.paths);
            directories.extend(coordinate.traversal_directories);
        }
        loop {
            let mut remove = HashSet::new();
            let mut literal = Vec::new();
            for coordinate in &paths {
                if let Some((_, root, _)) = self.roots.mapped_root(coordinate) {
                    if literal_subtree(&root.canonical) {
                        literal.push(coordinate);
                    } else {
                        remove.insert(root.canonical.clone());
                    }
                }
            }
            if remove.is_empty() && literal.is_empty() {
                self.literal_inputs = true;
                return paths.iter().chain(&directories).all(|coordinate| {
                    !coordinate.starts_with("/tmp/home")
                        && !self
                            .roots
                            .iter()
                            .any(|root| coordinate.starts_with(&root.canonical))
                });
            }
            self.roots.retain(|root| !remove.contains(&root.canonical));
            for coordinate in literal {
                self.roots.preserve_literal(coordinate);
            }
        }
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn relocates_inputs(&self) -> bool {
        self.roots.iter().any(|root| {
            root.aliases
                .iter()
                .any(|alias| self.to_canonical(alias) != *alias)
        })
    }

    /// Keep exact topology without discarding unrelated relocation roots.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn preserve_literal_namespaces<'a>(
        &mut self,
        inputs: impl IntoIterator<Item = &'a Path>,
    ) -> bool {
        self.preserve_physical_topology(inputs, |_| false)
    }

    /// The physical input planner retains the actual symlink and parent
    /// traversal topology for literal inputs. Preserve the affected roots,
    /// not the entire action, when that topology crosses relocated roots.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn preserve_alias_namespaces<'a>(
        &mut self,
        inputs: impl IntoIterator<Item = &'a Path>,
    ) -> bool {
        let aliases = inputs
            .into_iter()
            .filter_map(|path| {
                let resolved = path.canonicalize().ok()?;
                (resolved != path).then_some((path, resolved))
            })
            .collect::<Vec<_>>();
        loop {
            let before = self.roots.declared.len();
            let literal = aliases
                .iter()
                .filter_map(|(path, resolved)| {
                    // Explicit literal subtrees retain finer-grained placement
                    // through preserve_literal_input_paths.
                    (!self
                        .roots
                        .literal_roots
                        .iter()
                        .any(|root| path.starts_with(root))
                        && (self.to_canonical(path) == *path
                            || !self.observed_root_is_known(path, Some(resolved), false)))
                    .then_some(*path)
                })
                .collect::<Vec<_>>();
            if !self.preserve_literal_namespaces(literal) {
                return false;
            }
            if self.roots.declared.len() == before {
                return true;
            }
        }
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn relocates_toolchain(&self) -> bool {
        self.roots
            .iter()
            .any(|root| root.canonical == Path::new("/rust"))
    }

    /// Keep the resolved targets of actual reads through a literal subtree
    /// at their physical coordinates. In particular a generated file may be
    /// a symlink into an otherwise independently relocated input root.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn preserve_literal_input_paths<'a>(
        &mut self,
        inputs: impl IntoIterator<Item = &'a Path>,
    ) -> bool {
        if self.roots.literal_roots.is_empty() {
            return true;
        }
        let inputs = inputs.into_iter().collect::<Vec<_>>();
        loop {
            let previous = self.roots.clone();
            let literal = inputs
                .iter()
                .copied()
                .filter(|path| {
                    self.roots
                        .literal_roots
                        .iter()
                        .any(|root| path.starts_with(root))
                })
                .collect::<Vec<_>>();
            if !self.preserve_physical_topology(literal, |root| root != Path::new("/rust")) {
                return false;
            }
            if self.roots == previous {
                return true;
            }
        }
    }

    /// The actual native command preserves source-observed values. A policy
    /// path containing a symlink or lexical parent traversal can differ from
    /// its ordinary canonical spelling without needing an exact output lease.
    pub(super) fn preserves_literal_environment_path(&self, name: &OsStr, value: &OsStr) -> bool {
        matches!(
            RustEnvironmentPath::classify(name),
            RustEnvironmentPath::Ordinary
                | RustEnvironmentPath::ClippyConfig
                | RustEnvironmentPath::Other
        ) && self.literal_input_is_visible(Path::new(value))
    }

    /// Literal inputs are packaged by the native physical input
    /// planner, with their symlinks and traversal topology intact. They
    /// cannot occupy the independently constructed virtual namespaces.
    pub(super) fn literal_input_is_visible(&self, path: &Path) -> bool {
        self.literal_inputs
            && path
                .canonicalize()
                .is_ok_and(|resolved| self.literal_paths_visible(path, &resolved))
    }

    fn literal_paths_visible(&self, path: &Path, resolved: &Path) -> bool {
        let visible = |candidate: &Path| {
            candidate.is_absolute()
                && self.to_canonical(candidate) == candidate
                && !candidate.starts_with("/tmp/home")
                && !self
                    .roots
                    .iter()
                    .any(|root| candidate.starts_with(&root.canonical))
        };
        // The physical input planner preserves lexical parent traversal and
        // symlink topology. It must not traverse an independently relocated
        // namespace before reaching an otherwise unmapped destination.
        if !visible(path) || !visible(resolved) {
            return false;
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        if path != resolved {
            return dist::pkg::literal_input_coordinates(path).is_ok_and(|coordinates| {
                coordinates.paths.iter().all(|path| visible(path))
                    && coordinates.traversal_directories.iter().all(|directory| {
                        !directory.starts_with("/tmp/home")
                            && !self
                                .roots
                                .iter()
                                .any(|root| directory.starts_with(&root.canonical))
                    })
            });
        }
        true
    }

    /// Cargo runs registry and git crates from their own checkout. The
    /// inferred build root then denotes the dependency, not the workspace.
    /// Coverage must not expose that checkout as /build.
    pub(super) fn preserve_coverage_source_roots(&mut self) {
        let dependency = self.roots.iter().any(|root| {
            root.to_canonical(&self.build_root)
                .is_some_and(|(_, path)| {
                    path.starts_with("/cargo/registry/src")
                        || path.starts_with("/cargo/git/checkouts")
                })
        });
        if dependency {
            self.roots
                .retain(|root| root.canonical != Path::new("/build"));
        }
    }

    /// The caller's build-script output directory is a logical input root,
    /// not the Cargo unit/lease pathname. Its selected file contents are
    /// hashed by the frontend.
    pub(super) fn normalize_generated_root(&mut self, env: &[(OsString, OsString)]) {
        if let Some(out) = env_value(env, "OUT_DIR")
            && out.is_absolute()
            && out.is_dir()
            && out != self.target_root
            && self.root_is_known(&out)
        {
            self.roots.prepend(RootMapping::new(&out, "/generated"));
        }
    }

    pub(crate) fn to_canonical(&self, path: &Path) -> PathBuf {
        self.roots.to_canonical(path)
    }

    #[cfg(test)]
    pub(crate) fn to_physical(&self, path: &Path) -> PathBuf {
        self.roots
            .iter()
            .find_map(|root| root.to_physical(path))
            .unwrap_or_else(|| path.to_owned())
    }

    pub(crate) fn os_to_canonical(&self, value: &OsStr) -> OsString {
        let path = Path::new(value);
        if path.is_absolute() {
            self.to_canonical(path).into_os_string()
        } else {
            value.to_owned()
        }
    }

    pub(crate) fn normalize_os_value(&self, value: &OsStr) -> OsString {
        self.roots.normalize(value)
    }

    /// A user remap is a single prefix substitution. It can only be moved
    /// into a relocated namespace if it has exactly the same scope and
    /// suffixes in every independent root (including physical aliases).
    pub(super) fn remap_prefix_is_relocatable(&self, prefix: &Path) -> bool {
        self.roots
            .iter()
            .flat_map(|root| &root.aliases)
            .chain(&self.roots.literal_roots)
            .all(|alias| self.remap_alias_is_compatible(prefix, alias))
    }

    fn remap_alias_is_compatible(&self, prefix: &Path, alias: &Path) -> bool {
        let logical = self.to_canonical(prefix);
        let destination = self.to_canonical(alias);
        if let Ok(suffix) = alias.strip_prefix(prefix) {
            destination == logical.join(suffix)
        } else if prefix.starts_with(alias) {
            true
        } else {
            !destination.starts_with(&logical) && !logical.starts_with(destination)
        }
    }

    /// Keep a caller's remap scope exactly representable. Remove only
    /// the independent root whose placement breaks the prefix geometry;
    /// a conflicting literal subtree constrains the mapped prefix itself.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn constrain_remap_prefix(&mut self, prefix: &Path) -> bool {
        loop {
            let mut remove = HashSet::new();
            for alias in self
                .roots
                .iter()
                .flat_map(|root| &root.aliases)
                .chain(&self.roots.literal_roots)
            {
                if self.remap_alias_is_compatible(prefix, alias) {
                    continue;
                }
                if let Some((_, root, _)) = self
                    .roots
                    .mapped_root(alias)
                    .or_else(|| self.roots.mapped_root(prefix))
                {
                    remove.insert(root.canonical.clone());
                } else {
                    return false;
                }
            }
            if remove.is_empty() {
                return true;
            }
            self.roots.retain(|root| !remove.contains(&root.canonical));
        }
    }

    pub(crate) fn canonical_cwd(&self, cwd: &Path) -> PathBuf {
        self.to_canonical(cwd)
    }

    pub(crate) fn root_is_known(&self, path: &Path) -> bool {
        let resolved = path.canonicalize().ok();
        self.observed_root_is_known(
            path,
            resolved.as_deref(),
            self.literal_inputs && self.to_canonical(path) == path,
        )
    }

    /// Use the same physical observation for root membership and the literal
    /// workspace exception. Unavailable paths retain the historical lexical
    /// membership check; materialization still validates the actual input.
    fn observed_root_is_known(
        &self,
        path: &Path,
        resolved: Option<&Path>,
        literal_workspace_candidate: bool,
    ) -> bool {
        if literal_workspace_candidate {
            return resolved.is_some_and(|resolved| self.literal_paths_visible(path, resolved));
        }
        let candidate = resolved.unwrap_or(path);
        self.roots.iter().any(|root| {
            root.aliases
                .iter()
                .any(|alias| candidate.starts_with(alias))
        })
    }

    /// System inputs remain in the physical namespace alongside relocated
    /// compiler roots. In particular, tracing a procedural macro observes the
    /// dynamic loader's libraries, which must not invalidate lease relocation.
    pub(crate) fn native_input_is_visible(&self, path: &Path) -> bool {
        // A single observation must drive alias rejection, root membership,
        // and system visibility. In particular, do not re-resolve an alias
        // between deciding it is safe and deciding where its input belongs.
        let resolved = path.canonicalize().ok();
        let unchanged = self.to_canonical(path) == path;
        let resolved_unchanged = unchanged
            && resolved
                .as_deref()
                .is_some_and(|resolved| self.to_canonical(resolved) == resolved);
        if unchanged && resolved.is_some() && !resolved_unchanged {
            return false;
        }
        if self.observed_root_is_known(path, resolved.as_deref(), self.literal_inputs && unchanged)
        {
            return true;
        }
        let system_path = |candidate: &Path| {
            ["/usr", "/etc", "/bin", "/lib", "/lib64"]
                .iter()
                .any(|root| candidate.starts_with(root))
                && !self
                    .roots
                    .iter()
                    .any(|root| candidate.starts_with(&root.canonical))
        };
        unchanged
            && resolved_unchanged
            && system_path(path)
            && !path.components().any(|part| part == Component::ParentDir)
            && resolved.as_deref().is_some_and(system_path)
    }

    /// Missing search directories are lookup coordinates, not file inputs.
    /// Their absence can be represented in the native namespace provided
    /// the existing ancestor and the missing suffix have compatible placement.
    pub(super) fn absent_directory_is_visible(&self, path: &Path) -> bool {
        if !self.literal_inputs || !path.is_absolute() {
            return false;
        }
        let mut ancestor = path;
        loop {
            match std::fs::symlink_metadata(ancestor) {
                Ok(metadata) => {
                    if ancestor == path || !(metadata.is_dir() || ancestor.is_dir()) {
                        return false;
                    }
                    return self.native_input_is_visible(ancestor)
                        && path.strip_prefix(ancestor).is_ok_and(|suffix| {
                            suffix
                                .components()
                                .all(|part| matches!(part, Component::Normal(_)))
                                && self.to_canonical(path)
                                    == self.to_canonical(ancestor).join(suffix)
                                && !self.roots.iter().any(|root| {
                                    self.to_canonical(path) == path
                                        && root.canonical.starts_with(path)
                                })
                        });
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let Some(parent) = ancestor.parent() else {
                        return false;
                    };
                    ancestor = parent;
                }
                Err(_) => return false,
            }
        }
    }

    pub(crate) fn env_to_canonical(
        &self,
        env: &[(OsString, OsString)],
    ) -> Vec<(OsString, OsString)> {
        self.env_to_canonical_preserving(env, &HashSet::new())
    }

    /// Canonicalize the compiler environment while preserving values that rustc
    /// reported as explicit environment dependencies. Values consumed through
    /// `env!`/`option_env!` are observable program data, so rewriting them before
    /// compilation changes the resulting program rather than merely its cache key.
    pub(crate) fn env_to_canonical_preserving(
        &self,
        env: &[(OsString, OsString)],
        preserve: &HashSet<OsString>,
    ) -> Vec<(OsString, OsString)> {
        let mut canonical: Vec<_> = env
            .iter()
            .filter(|(k, _)| {
                preserve.contains(k)
                    || (k != "SCCACHE_EXPERIMENTAL_CANONICAL_RUST"
                        && !k.to_string_lossy().starts_with("SCCACHE_CANONICAL_"))
            })
            .map(|(k, v)| {
                let value = if preserve.contains(k) {
                    v.clone()
                } else {
                    self.env_value_to_canonical(k, v)
                };
                (k.clone(), value)
            })
            .collect();
        let name = OsStr::new("CARGO_BUILD_BUILD_DIR");
        if !preserve.contains(name)
            && let Some(value) = self.implicit_build_directory(env)
        {
            canonical.push((name.to_owned(), value));
        }
        canonical
    }

    /// The compiler's discovered intermediate root is independent of whether
    /// Cargo received its build directory through configuration or environment.
    /// Only synthesize a default when a separate root was actually discovered;
    /// never override an explicitly supplied value or an observed absence.
    pub(super) fn implicit_build_directory(
        &self,
        env: &[(OsString, OsString)],
    ) -> Option<OsString> {
        if env.iter().any(|(name, _)| name == "CARGO_BUILD_BUILD_DIR") {
            return None;
        }
        self.intermediate_root
            .as_ref()
            .map(|root| self.to_canonical(root).into_os_string())
    }

    pub(crate) fn env_value_to_canonical(&self, name: &OsStr, value: &OsStr) -> OsString {
        match RustEnvironmentPath::classify(name) {
            RustEnvironmentPath::Temporary => OsString::from("/tmp"),
            RustEnvironmentPath::Home => OsString::from("/tmp/home"),
            RustEnvironmentPath::ClippyConfig => self.clippy_config_dir.as_ref().map_or_else(
                || self.normalize_os_value(value),
                |dir| self.to_canonical(dir).into_os_string(),
            ),
            RustEnvironmentPath::CargoBuildDir => {
                // Cargo expands the standard workspace hash template before
                // invoking rustc, but leaves the original template in its
                // inherited environment. Map only a template that actually
                // produced this invocation's discovered output root. The
                // physical per-invocation lease must not enter the action key.
                let root = self.intermediate_root.as_ref().unwrap_or(&self.target_root);
                let template = Path::new(value);
                if template.file_name() == Some(OsStr::new("{workspace-path-hash}"))
                    && let Some(parent) = template.parent()
                    && let Ok(suffix) = root.strip_prefix(parent)
                {
                    let components = suffix.components().collect::<Vec<_>>();
                    if components.len() == 2
                        && components.iter().all(|component| {
                            let bytes = component.as_os_str().as_encoded_bytes();
                            !bytes.is_empty() && bytes.iter().all(u8::is_ascii_hexdigit)
                        })
                    {
                        return self.to_canonical(root).into_os_string();
                    }
                }
                self.os_to_canonical(value)
            }
            RustEnvironmentPath::Cargo => {
                // Cargo may invoke procedural macros that call Cargo again. A
                // site wrapper may not exist on the worker; use packaged Cargo.
                let executable = if self.rust_root.join("bin/cargo.real").is_file() {
                    "bin/cargo.real"
                } else {
                    "bin/cargo"
                };
                self.to_canonical(&self.rust_root.join(executable))
                    .into_os_string()
            }
            RustEnvironmentPath::Rustc => self
                .to_canonical(&self.rust_root.join("bin/rustc"))
                .into_os_string(),
            RustEnvironmentPath::Rustdoc => self
                .to_canonical(&self.rust_root.join("bin/rustdoc"))
                .into_os_string(),
            RustEnvironmentPath::Ordinary => self.os_to_canonical(value),
            RustEnvironmentPath::Other => self.normalize_os_value(value),
        }
    }

    /// Canonical sandbox paths must never be remapped back into a physical
    /// checkout, registry alias, or private build lease by a distributed worker.
    pub(super) fn is_canonical_mapping(&self, physical: &Path, logical: &str) -> bool {
        self.roots.iter().any(|root| {
            root.canonical == Path::new(logical)
                && root.aliases.iter().any(|alias| alias == physical)
        })
    }

    pub(crate) fn add_to_transformer(&self, transformer: &mut dist::PathTransformer) {
        for root in self.roots.iter() {
            for alias in &root.aliases {
                #[cfg(all(feature = "dist-client", target_os = "linux"))]
                transformer
                    .add_replannable_root_mapping(alias.clone(), &root.canonical.to_string_lossy());
                #[cfg(not(all(feature = "dist-client", target_os = "linux")))]
                transformer.add_root_mapping(alias.clone(), &root.canonical.to_string_lossy());
            }
        }
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        for root in &self.roots.literal_roots {
            transformer.preserve_literal_root(root.clone());
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn native_generated_directory_has_one_logical_identity() -> crate::errors::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='test'\nversion='0.0.0'\n",
        )?;
        let target = root.join("target");
        std::fs::create_dir_all(&target)?;
        std::fs::write(target.join("CACHEDIR.TAG"), "cache")?;
        let build = |suffix: &str| -> crate::errors::Result<OsString> {
            let out = target.join("debug/build").join(suffix).join("out");
            std::fs::create_dir_all(&out)?;
            let env = vec![
                ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
                ("CARGO_TARGET_DIR".into(), target.as_os_str().to_owned()),
                ("OUT_DIR".into(), out.as_os_str().to_owned()),
            ];
            let mut paths = CanonicalRustPaths::from_env(&env, root, Path::new("/rust-toolchain"))
                .ok_or_else(|| anyhow::anyhow!("missing canonical roots"))?;
            paths.normalize_generated_root(&env);
            Ok(paths.env_value_to_canonical(OsStr::new("OUT_DIR"), out.as_os_str()))
        };
        assert_eq!(build("package-first")?, OsString::from("/generated"));
        assert_eq!(build("package-second")?, OsString::from("/generated"));
        Ok(())
    }

    #[test]
    fn rust_environment_classification() {
        use super::RustEnvironmentPath as Kind;
        use std::ffi::OsStr;
        for (name, expected) in [
            ("CARGO_BIN_EXE_example", Kind::Ordinary),
            ("CARGO_MANIFEST_PATH", Kind::Ordinary),
            ("TMPDIR", Kind::Temporary),
            ("TEMPDIR", Kind::Temporary),
            ("HOME", Kind::Home),
            ("CLIPPY_CONF_DIR", Kind::ClippyConfig),
            ("CARGO", Kind::Cargo),
            ("CARGO_BUILD_BUILD_DIR", Kind::CargoBuildDir),
            ("RUSTC", Kind::Rustc),
            ("RUSTDOC", Kind::Rustdoc),
            ("CARGO_REGISTRIES_PRIVATE_TOKEN", Kind::Other),
        ] {
            let kind = Kind::classify(OsStr::new(name));
            assert_eq!(kind, expected, "{name}");
        }
    }

    #[test]
    fn maps_roots_with_target_precedence() {
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            ("SCCACHE_CANONICAL_BUILD_ROOT".into(), "/work/a".into()),
            (
                "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                "/work/a/target".into(),
            ),
            (
                "SCCACHE_CANONICAL_CARGO_HOME".into(),
                "/home/u/.cargo".into(),
            ),
        ];
        let roots =
            CanonicalRustPaths::from_env(&env, Path::new("/work/a"), Path::new("/opt/rust"))
                .unwrap();
        assert_eq!(
            roots.to_canonical(Path::new("/work/a/src/lib.rs")),
            PathBuf::from("/build/src/lib.rs")
        );
        assert_eq!(
            roots.to_canonical(Path::new("/work/a/target/release/deps/x.rlib")),
            PathBuf::from("/target/release/deps/x.rlib")
        );
        assert_eq!(
            roots.to_canonical(Path::new("/home/u/.cargo/registry/src/x/lib.rs")),
            PathBuf::from("/cargo/registry/src/x/lib.rs")
        );
        assert_eq!(
            roots.to_canonical(Path::new("/opt/rust/lib/rustlib/x")),
            PathBuf::from("/rust/lib/rustlib/x")
        );
        assert_eq!(
            roots.to_physical(Path::new("/build/src/lib.rs")),
            PathBuf::from("/work/a/src/lib.rs")
        );
    }

    #[test]
    fn infers_shared_target_root_from_out_dir_for_registry_dependency() {
        let temp = tempfile::tempdir().unwrap();
        let registry_crate = temp.path().join("cargo/registry/src/index/serde_core");
        let target = temp.path().join("workspace-target");
        let out_dir = target.join("debug/build/serde_core-hash/out");
        std::fs::create_dir_all(&registry_crate).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::write(
            registry_crate.join("Cargo.toml"),
            "[package]\nname='serde_core'\nversion='1.0.0'\n",
        )
        .unwrap();
        std::fs::write(
            target.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        let generated = out_dir.join("private.rs");
        std::fs::write(&generated, "pub const PRIVATE: () = ();\n").unwrap();

        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            ("OUT_DIR".into(), out_dir.into_os_string()),
        ];
        let roots =
            CanonicalRustPaths::from_env(&env, &registry_crate, Path::new("/rust")).unwrap();

        assert_eq!(roots.target_root, target);
        assert!(roots.root_is_known(&generated));
        assert_eq!(
            roots.to_canonical(&generated),
            PathBuf::from("/target/debug/build/serde_core-hash/out/private.rs")
        );
    }

    #[test]
    fn discovers_registry_dependency_target_without_out_dir_or_target_env()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let registry = temp.path().join("cargo/registry/src/index/hashbrown");
        let target = temp.path().join("workspace/target");
        let output = target.join("debug/deps");
        std::fs::create_dir_all(&registry)?;
        std::fs::create_dir_all(&output)?;
        std::fs::write(
            registry.join("Cargo.toml"),
            "[package]\nname='hashbrown'\nversion='0.1.0'\n",
        )?;
        std::fs::write(
            target.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55",
        )?;
        let dependency = output.join("liballocator_api2-abcdef.rmeta");
        std::fs::write(&dependency, b"metadata")?;
        let env = vec![("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into())];

        let roots = CanonicalRustPaths::from_env_with_output_dir(
            &env,
            &registry,
            Path::new("/rust"),
            Some(&output),
            None,
        )
        .expect("compiler output must identify the shared target");
        assert_eq!(roots.target_root, target);
        assert!(roots.root_is_known(&dependency));
        assert_eq!(
            roots.to_canonical(&dependency),
            Path::new("/target/debug/deps/liballocator_api2-abcdef.rmeta")
        );
        Ok(())
    }

    #[test]
    fn managed_publication_roots_relocate_independent_of_physical_scope() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("workspace");
        let target = temp.path().join("target");
        std::fs::create_dir(&source)?;
        std::fs::create_dir(&target)?;
        std::fs::write(source.join("Cargo.toml"), "[workspace]")?;
        for transaction in [
            target.join(".sccache-retained/target-hash/workspace-hash/current"),
            temp.path().join("outside/another-workspace/current"),
        ] {
            let output = transaction.join("debug/deps");
            std::fs::create_dir_all(&output)?;
            std::fs::write(transaction.join("CACHEDIR.TAG"), b"")?;
            let nested = transaction.join("nested/{workspace-path-hash}");
            let key = OsString::from("CARGO_BUILD_BUILD_DIR");
            let env = vec![
                ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
                ("CARGO_TARGET_DIR".into(), target.clone().into_os_string()),
                (key.clone(), nested.clone().into_os_string()),
            ];
            let paths = CanonicalRustPaths::from_env_with_output_dir(
                &env,
                &source,
                Path::new("/rust"),
                Some(&output),
                None,
            )
            .ok_or_else(|| anyhow::anyhow!("missing canonical roots"))?;
            assert_eq!(
                paths.to_canonical(&output),
                Path::new("/intermediate/debug/deps")
            );
            assert_eq!(
                paths.env_value_to_canonical(&key, nested.as_os_str()),
                "/intermediate/nested/{workspace-path-hash}"
            );
            let preserved = paths.env_to_canonical_preserving(&env, &HashSet::from([key]));
            assert_eq!(env_value(&preserved, "CARGO_BUILD_BUILD_DIR"), Some(nested));
        }
        Ok(())
    }

    #[test]
    fn canonicalizes_separate_persistent_and_ephemeral_cargo_output_roots() {
        let temp = tempfile::tempdir().unwrap();
        let registry_crate = temp.path().join("registry/crate");
        let persistent_target = temp.path().join("workspace/target");
        std::fs::create_dir_all(&registry_crate).unwrap();
        std::fs::create_dir_all(&persistent_target).unwrap();
        std::fs::write(
            registry_crate.join("Cargo.toml"),
            "[package]\nname='crate'\nversion='0.1.0'\n",
        )
        .unwrap();

        let mut normalized = Vec::new();
        for temporary_name in [
            "cargo-ephemeral-build-first",
            "cargo-ephemeral-build-second",
        ] {
            let lease = temp.path().join(temporary_name);
            let intermediate = lease.join("12/3456789abcdeff");
            let out_dir = intermediate.join("debug/build/some-crate-hash/out");
            let dep = intermediate.join("debug/deps/libsome_crate-hash.rmeta");
            let compiler_output = intermediate.join("debug/deps");
            std::fs::create_dir_all(&out_dir).unwrap();
            std::fs::create_dir_all(&compiler_output).unwrap();
            std::fs::write(
                intermediate.join("CACHEDIR.TAG"),
                "Signature: 8a477f597d28d172789f06886806bc55",
            )
            .unwrap();
            let env = vec![
                ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
                (
                    "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                    persistent_target.clone().into_os_string(),
                ),
                (
                    "SCCACHE_CANONICAL_TARGET_ROOT_ORIGIN".into(),
                    "codeandsolder-cargo-wrapper".into(),
                ),
                ("OUT_DIR".into(), out_dir.clone().into_os_string()),
                (
                    "CARGO_BUILD_BUILD_DIR".into(),
                    lease.join("{workspace-path-hash}").into_os_string(),
                ),
            ];
            let roots = CanonicalRustPaths::from_env_with_output_dir(
                &env,
                &registry_crate,
                Path::new("/rust"),
                Some(&compiler_output),
                None,
            )
            .unwrap();
            assert_eq!(roots.target_root, persistent_target);
            let key = OsStr::new("CARGO_BUILD_BUILD_DIR");
            let physical = lease.join("{workspace-path-hash}");
            assert_eq!(
                roots.env_value_to_canonical(key, physical.as_os_str()),
                "/intermediate"
            );
            let preserved =
                roots.env_to_canonical_preserving(&env, &HashSet::from([key.to_owned()]));
            assert_eq!(
                env_value(&preserved, "CARGO_BUILD_BUILD_DIR"),
                Some(physical)
            );

            assert_eq!(
                roots.intermediate_root.as_deref(),
                Some(intermediate.as_path())
            );
            assert_eq!(
                roots.to_canonical(&compiler_output),
                Path::new("/intermediate/debug/deps")
            );
            assert_eq!(
                roots.to_canonical(&dep),
                Path::new("/intermediate/debug/deps/libsome_crate-hash.rmeta")
            );
            assert_eq!(
                roots.to_canonical(&out_dir),
                Path::new("/intermediate/debug/build/some-crate-hash/out")
            );
            assert!(roots.root_is_known(&dep));
            assert!(roots.root_is_known(&out_dir));
            #[cfg(feature = "dist-client")]
            verify_ephemeral_transformer(&roots, &intermediate, &lease);
            assert_eq!(
                roots.to_canonical(&persistent_target.join("release/final.rlib")),
                Path::new("/target/release/final.rlib"),
            );
            let canonical_out_dir =
                roots.env_value_to_canonical(OsStr::new("OUT_DIR"), out_dir.as_os_str());
            normalized.push(canonical_out_dir.clone());
            assert_eq!(
                canonical_out_dir,
                OsStr::new("/intermediate/debug/build/some-crate-hash/out")
            );
        }
        assert_eq!(normalized[0], normalized[1]);
    }

    #[cfg(feature = "dist-client")]
    fn verify_ephemeral_transformer(roots: &CanonicalRustPaths, intermediate: &Path, lease: &Path) {
        {
            let mut transformer = dist::PathTransformer::new();
            roots.add_to_transformer(&mut transformer);
            assert!(roots.is_canonical_mapping(intermediate, "/intermediate"));
            assert!(
                transformer
                    .path_mappings()
                    .all(|(physical, logical)| roots.is_canonical_mapping(&physical, &logical))
            );
            assert!(!roots.is_canonical_mapping(lease, "/intermediate"));
        }
    }

    #[test]
    fn compiler_output_root_takes_precedence_over_inherited_out_dir() -> crate::errors::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let workspace = root.join("workspace");
        let target = root.join("target");
        let intermediate = root.join("intermediate");
        let output = intermediate.join("debug/build/proc-macro/0123456789abcdef/out");
        let inherited = root.join("outer/debug/build/test-harness/fedcba9876543210/out");
        for path in [&workspace, &target, &output, &inherited] {
            std::fs::create_dir_all(path)?;
        }
        std::fs::write(workspace.join("Cargo.toml"), "[workspace]")?;
        for path in [&intermediate, &root.join("outer")] {
            std::fs::write(
                path.join("CACHEDIR.TAG"),
                "Signature: 8a477f597d28d172789f06886806bc55",
            )?;
        }
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                target.into_os_string(),
            ),
            ("OUT_DIR".into(), inherited.clone().into_os_string()),
        ];
        let roots = CanonicalRustPaths::from_env_with_output_dir(
            &env,
            &workspace,
            Path::new("/rust"),
            Some(&output),
            None,
        )
        .ok_or_else(|| anyhow::anyhow!("missing canonical roots"))?;
        assert_eq!(
            roots.intermediate_root.as_deref(),
            Some(intermediate.as_path())
        );
        assert_eq!(
            roots.to_canonical(&output),
            Path::new("/intermediate/debug/build/proc-macro/0123456789abcdef/out")
        );
        assert!(!roots.root_is_known(&inherited));
        Ok(())
    }

    #[test]
    fn cross_target_build_root_includes_host_proc_macros() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("workspace");
        let persistent = source.join("target");
        std::fs::create_dir_all(&persistent).unwrap();
        std::fs::write(source.join("Cargo.toml"), "[workspace]\n").unwrap();
        let tag = "Signature: 8a477f597d28d172789f06886806bc55\n";
        std::fs::write(temp.path().join("CACHEDIR.TAG"), tag).unwrap();
        for session in ["session-a", "session-b"] {
            let shared = temp.path().join(session).join("workspace-hash");
            let target = shared.join("x86_64-unknown-uefi");
            let generated = target.join("release/build/consumer/0a25ece00a9f4300/out");
            let output = target.join("release/build/consumer/1c1e9eb0228676a4/out");
            let host_proc_macro = shared.join(
                "release/build/uefi-macros/7a8cc8f45c370789/out/libuefi_macros-7a8cc8f45c370789.so",
            );
            for path in [
                generated.as_path(),
                output.as_path(),
                host_proc_macro.parent().unwrap(),
            ] {
                std::fs::create_dir_all(path).unwrap();
            }
            std::fs::write(shared.join("CACHEDIR.TAG"), tag).unwrap();
            std::fs::write(target.join("CACHEDIR.TAG"), tag).unwrap();
            let base_env = vec![
                ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
                (
                    "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                    persistent.clone().into_os_string(),
                ),
            ];
            let mut with_out_dir = base_env.clone();
            with_out_dir.push(("OUT_DIR".into(), generated.into_os_string()));
            for env in [&base_env, &with_out_dir] {
                let roots = CanonicalRustPaths::from_env_with_output_dir(
                    env,
                    &source,
                    Path::new("/rust"),
                    Some(&output),
                    Some(OsStr::new("x86_64-unknown-uefi")),
                )
                .unwrap();
                assert_eq!(roots.intermediate_root.as_deref(), Some(shared.as_path()));
                assert!(roots.root_is_known(&host_proc_macro));
                assert_eq!(
                    roots.to_canonical(&host_proc_macro),
                    Path::new(
                        "/intermediate/release/build/uefi-macros/7a8cc8f45c370789/out/libuefi_macros-7a8cc8f45c370789.so"
                    )
                );
                assert_eq!(
                    roots.to_canonical(&output),
                    Path::new(
                        "/intermediate/x86_64-unknown-uefi/release/build/consumer/1c1e9eb0228676a4/out"
                    )
                );
            }
            // An unrelated nested marked cache must not be promoted.
            for hint in [None, Some(OsStr::new("other-target"))] {
                assert_eq!(marked_cargo_root(&output, hint), Some(target.clone()));
            }
            assert_eq!(
                marked_cargo_root(&output, Some(OsStr::new("/specs/x86_64-unknown-uefi.json"))),
                Some(shared)
            );
        }
    }

    #[test]
    fn markerless_cargo_build_unit_layouts_infer_profile_root() {
        let temp = tempfile::tempdir().unwrap();
        let profile = temp.path().join("shared/debug");
        for suffix in ["build/pkg-abc/out", "build/pkg/abc/out"] {
            assert_eq!(
                target_root_from_out_dir_path(&profile.join(suffix), None),
                Some(profile.clone())
            );
        }
        assert_eq!(
            target_root_from_out_dir_path(&profile.join("build/pkg/abc/not-out"), None),
            None
        );
    }

    #[test]
    fn infers_ephemeral_build_dir_from_rustc_output_without_out_dir_env() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("workspace");
        let persistent_target = source.join("target");
        let intermediate = temp.path().join("cargo-ephemeral-build-RANDOM/hash");
        let output_dir = intermediate.join("wasm32-unknown-unknown/debug/deps");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&persistent_target).unwrap();
        std::fs::create_dir_all(&output_dir).unwrap();
        std::fs::write(source.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(
            intermediate.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55",
        )
        .unwrap();
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                persistent_target.into_os_string(),
            ),
        ];
        let roots = CanonicalRustPaths::from_env_with_output_dir(
            &env,
            &source,
            Path::new("/rust"),
            Some(&output_dir),
            Some(OsStr::new("wasm32-unknown-unknown")),
        )
        .unwrap();
        assert_eq!(
            roots.intermediate_root.as_deref(),
            Some(intermediate.as_path())
        );
        assert_eq!(
            roots.to_canonical(&output_dir),
            Path::new("/intermediate/wasm32-unknown-unknown/debug/deps")
        );
    }

    #[test]
    fn rustc_uses_ephemeral_output_root_without_out_dir_env() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let persistent = source.join("target");
        let intermediate = temp.path().join("cargo-ephemeral-build-FALLBACK/hash");
        let output_dir = intermediate.join("debug/deps");
        std::fs::create_dir_all(&output_dir).unwrap();
        std::fs::create_dir_all(&persistent).unwrap();
        std::fs::write(source.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(
            intermediate.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55",
        )
        .unwrap();
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                persistent.into_os_string(),
            ),
        ];
        let roots = CanonicalRustPaths::from_env_with_output_dir(
            &env,
            &source,
            Path::new("/rust"),
            Some(&output_dir),
            None,
        )
        .unwrap();
        assert_eq!(
            roots.to_canonical(&output_dir),
            Path::new("/intermediate/debug/deps")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn coverage_preserves_workspace_and_dependency_namespaces() -> crate::errors::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let workspace = root.join("workspace");
        let cargo = root.join("cargo");
        let ephemeral = root.join("ephemeral");
        let member = workspace.join("nested/member");
        let registry = cargo.join("registry/src/index/pkg-1.0.0");
        let git = cargo.join("git/checkouts/pkg-hash/revision/member");
        let ephemeral_crate = ephemeral.join("index/pkg-1.0.0");
        for package in [&workspace, &member, &registry, &git, &ephemeral_crate] {
            std::fs::create_dir_all(package.join("src"))?;
            std::fs::write(
                package.join("Cargo.toml"),
                "[package]\nname='pkg'\nversion='1.0.0'\n",
            )?;
        }
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            ("CARGO_HOME".into(), cargo.into_os_string()),
            (
                "CARGO_TARGET_DIR".into(),
                workspace.join("target").into_os_string(),
            ),
            (
                "EPHEMERAL_CARGO_REGISTRY_SRC".into(),
                ephemeral.into_os_string(),
            ),
        ];
        for (physical, expected) in [
            (&workspace, "/build"),
            (&member, "/build/nested/member"),
            (&registry, "/cargo/registry/src/index/pkg-1.0.0"),
            (&git, "/cargo/git/checkouts/pkg-hash/revision/member"),
            (&ephemeral_crate, "/cargo/registry/src/index/pkg-1.0.0"),
        ] {
            let mut paths = CanonicalRustPaths::from_env(&env, physical, Path::new("/rust"))
                .ok_or_else(|| anyhow::anyhow!("canonical paths missing"))?;
            paths.preserve_coverage_source_roots();
            let source = physical.join("src/lib.rs");
            let logical = Path::new(expected).join("src/lib.rs");
            assert_eq!(paths.canonical_cwd(physical), Path::new(expected));
            assert_eq!(paths.to_canonical(&source), logical);
            assert_eq!(
                paths.normalize_os_value(source.as_os_str()),
                logical.as_os_str()
            );
            let mut transformer = dist::PathTransformer::new();
            paths.add_to_transformer(&mut transformer);
            assert_eq!(transformer.as_dist(&source).as_deref(), logical.to_str());
        }
        Ok(())
    }

    #[test]
    fn maps_ephemeral_registry_source_into_cargo_namespace() {
        let temp = tempfile::tempdir().unwrap();
        let build = temp.path().join("build");
        let target = temp.path().join("target");
        let cargo_home = temp.path().join("cargo");
        let persistent_registry = cargo_home.join("registry/src");
        let ephemeral_registry = temp.path().join("ephemeral-registry");

        std::fs::create_dir_all(&build).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        std::fs::create_dir_all(&persistent_registry).unwrap();
        std::fs::create_dir_all(ephemeral_registry.join("index/pkg")).unwrap();
        std::fs::write(
            build.join("Cargo.toml"),
            "[workspace]
",
        )
        .unwrap();

        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                build.clone().into_os_string(),
            ),
            ("CARGO_TARGET_DIR".into(), target.into_os_string()),
            ("CARGO_HOME".into(), cargo_home.into_os_string()),
            (
                "EPHEMERAL_CARGO_REGISTRY_SRC".into(),
                ephemeral_registry.clone().into_os_string(),
            ),
        ];

        let roots = CanonicalRustPaths::from_env(&env, &build, Path::new("/rust")).unwrap();
        let source = ephemeral_registry.join("index/pkg/src/lib.rs");
        assert_eq!(
            roots.to_canonical(&source),
            PathBuf::from("/cargo/registry/src/index/pkg/src/lib.rs")
        );
        assert!(roots.root_is_known(&source));

        let mut transformer = dist::PathTransformer::new();
        roots.add_to_transformer(&mut transformer);
        assert_eq!(
            transformer.as_dist_abs(&source).as_deref(),
            Some("/cargo/registry/src/index/pkg/src/lib.rs")
        );
        assert_eq!(
            transformer
                .as_dist_abs(&ephemeral_registry.join("index/pkg"))
                .as_deref(),
            Some("/cargo/registry/src/index/pkg")
        );
    }

    #[test]
    fn root_rewrite_plan_retains_precedence_after_edits() {
        let mapping = |physical: &str, canonical: &str| RootMapping {
            aliases: vec![physical.into()],
            canonical: canonical.into(),
        };
        let mut roots = RootMappings::new(vec![
            mapping("/work/project", "/build"),
            mapping("/work/project/target", "/target"),
            mapping("/toolchain", "/rust"),
            mapping("/build", "/other"),
        ]);
        let original = roots.clone();
        let value = OsStr::new("x=/work/project/target/a;y=/work/project/src;z=/toolchain/bin");
        // A mapped destination is not a second physical input.
        assert_eq!(
            roots.normalize(value),
            "x=/target/a;y=/build/src;z=/rust/bin"
        );
        roots.prepend(mapping("/work/project/target", "/generated"));
        assert_eq!(
            roots.normalize(value),
            "x=/generated/a;y=/build/src;z=/rust/bin"
        );
        roots.retain(|root| {
            root.canonical != Path::new("/generated") && root.canonical != Path::new("/other")
        });
        assert_eq!(
            roots.normalize(value),
            "x=/target/a;y=/build/src;z=/rust/bin"
        );
        assert_eq!(
            roots.to_canonical(Path::new("/work/project/target/a")),
            Path::new("/target/a")
        );
        assert_eq!(
            original.normalize(value),
            "x=/target/a;y=/build/src;z=/rust/bin"
        );
    }

    #[cfg(unix)]
    #[test]
    fn root_rewrite_preserves_nonunicode_paths() {
        use std::os::unix::ffi::OsStrExt as _;
        let roots = RootMappings::new(vec![RootMapping {
            aliases: vec![
                "/work/project".into(),
                PathBuf::from(OsStr::from_bytes(b"/work/\xff")),
            ],
            canonical: "/build".into(),
        }]);
        assert_eq!(
            roots.normalize(OsStr::from_bytes(b"/work/project/\xff")),
            OsStr::from_bytes(b"/build/\xff")
        );
        assert_eq!(
            roots.normalize(OsStr::from_bytes(b"/work/\xff/source")),
            OsStr::new("/build/source")
        );
        assert_eq!(
            roots.normalize(OsStr::from_bytes(b"relative/\xff")),
            OsStr::from_bytes(b"relative/\xff")
        );
    }

    #[test]
    fn normalizes_embedded_root_strings() {
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            ("SCCACHE_CANONICAL_BUILD_ROOT".into(), "/work/a".into()),
            ("SCCACHE_CANONICAL_TARGET_ROOT".into(), "/cache/a".into()),
        ];
        let roots =
            CanonicalRustPaths::from_env(&env, Path::new("/work/a"), Path::new("/opt/rust"))
                .unwrap();
        assert_eq!(
            roots.normalize_os_value(OsStr::new("prefix=/work/a/src/lib.rs")),
            OsString::from("prefix=/build/src/lib.rs")
        );
        assert_eq!(
            roots.normalize_os_value(OsStr::new("x=/cache/a/debug;y=/work/a")),
            OsString::from("x=/target/debug;y=/build")
        );
    }

    #[test]
    fn embedded_path_rewrite_respects_token_boundaries() {
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            ("SCCACHE_CANONICAL_BUILD_ROOT".into(), "/work/a".into()),
        ];
        let roots =
            CanonicalRustPaths::from_env(&env, Path::new("/work/a"), Path::new("/rust")).unwrap();

        assert_eq!(
            roots.normalize_os_value(OsStr::new("-I/work/a/include")),
            OsString::from("-I/build/include")
        );
        assert_eq!(
            roots.normalize_os_value(OsStr::new("-Wl,-rpath,/work/a/lib")),
            OsString::from("-Wl,-rpath,/build/lib")
        );
        assert_eq!(
            roots.normalize_os_value(OsStr::new("/tmp/work/a/src/lib.rs")),
            OsString::from("/tmp/work/a/src/lib.rs")
        );
        assert_eq!(
            roots.normalize_os_value(OsStr::new("/work/ab/src/lib.rs")),
            OsString::from("/work/ab/src/lib.rs")
        );
        assert_eq!(
            roots.normalize_os_value(OsStr::new("prefix=/work/a;other=/work/a/src")),
            OsString::from("prefix=/build;other=/build/src")
        );
    }

    #[test]
    fn defaults_cargo_home_from_home() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("Cargo.toml"),
            "[package]\nname='x'\nversion='0.0.0'\n",
        )
        .unwrap();
        let home = temp.path().join("home");
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            ("HOME".into(), home.clone().into_os_string()),
        ];
        let roots = CanonicalRustPaths::from_env(&env, temp.path(), Path::new("/rust")).unwrap();
        assert_eq!(roots.cargo_home, Some(home.join(".cargo")));
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn workspace_preserves_source_and_external_topology_but_relocates_leases() -> anyhow::Result<()>
    {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let external = root.join("external");
        let cargo = root.join("cargo");
        let policy = root.join("policy");
        let lease = root.join("lease");
        let rust = root.join("toolchain");
        let generated = lease.join("debug/build/dependency/hash/out");
        for directory in [&workspace, &external, &cargo, &policy, &generated, &rust] {
            std::fs::create_dir_all(directory)?;
        }
        let manifest = workspace.join("Cargo.toml");
        let external_manifest = external.join("Cargo.toml");
        let source = workspace.join("source.rs");
        for file in [&manifest, &external_manifest, &source] {
            std::fs::write(file, b"fixture")?;
        }
        std::fs::write(lease.join("CACHEDIR.TAG"), b"")?;
        std::fs::write(policy.join("clippy.toml"), b"")?;
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                workspace.clone().into_os_string(),
            ),
            ("CARGO_HOME".into(), cargo.clone().into_os_string()),
            ("CLIPPY_CONF_DIR".into(), policy.clone().into_os_string()),
            ("CARGO_TARGET_DIR".into(), lease.clone().into_os_string()),
            ("OUT_DIR".into(), generated.clone().into_os_string()),
        ];
        let mut roots = CanonicalRustPaths::from_env(&env, &workspace, &rust).unwrap();
        roots.normalize_generated_root(&env);
        assert!(roots.preserve_workspace_namespace([
            workspace.as_path(),
            manifest.as_path(),
            external_manifest.as_path()
        ]));
        assert_eq!(roots.to_canonical(&source), source);
        assert_eq!(roots.to_canonical(&external_manifest), external_manifest);
        assert!(roots.native_input_is_visible(&external_manifest));
        assert_eq!(roots.to_canonical(&lease), PathBuf::from("/target"));
        assert_eq!(roots.to_canonical(&generated), PathBuf::from("/generated"));
        assert_eq!(roots.to_canonical(&rust), PathBuf::from("/rust"));
        assert_eq!(roots.to_canonical(&cargo), PathBuf::from("/cargo"));
        assert_eq!(roots.to_canonical(&policy), PathBuf::from("/clippy-config"));

        // Metadata might observe a config in Cargo's own home. Preserve
        // only that namespace rather than losing the independent policy.
        let config = cargo.join("config.toml");
        std::fs::write(&config, b"fixture")?;
        assert!(roots.preserve_workspace_namespace([config.as_path()]));
        assert_eq!(roots.to_canonical(&config), config);
        assert_eq!(roots.to_canonical(&policy), PathBuf::from("/clippy-config"));

        let overlapping = lease.join("Cargo.toml");
        std::fs::write(&overlapping, b"fixture")?;
        assert!(roots.preserve_workspace_namespace([overlapping.as_path()]));
        assert_eq!(roots.to_canonical(&overlapping), overlapping);
        assert_eq!(
            roots.to_canonical(&lease.join("debug/deps")),
            Path::new("/target/debug/deps")
        );
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn observed_workspace_path_does_not_make_output_lease_physical() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let rust = root.join("rust");
        std::fs::create_dir_all(&workspace)?;
        std::fs::create_dir_all(&rust)?;
        std::fs::write(workspace.join("Cargo.toml"), b"fixture")?;
        let name = OsString::from("CARGO_MANIFEST_DIR");
        let observed = HashSet::from([name.clone()]);
        for lease in [root.join("cold"), root.join("warm")] {
            let output = lease.join("debug/deps");
            std::fs::create_dir_all(&output)?;
            std::fs::write(lease.join("CACHEDIR.TAG"), b"")?;
            let env = vec![
                ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
                ("CARGO_TARGET_DIR".into(), lease.into_os_string()),
                (name.clone(), workspace.clone().into_os_string()),
            ];
            let mut paths = CanonicalRustPaths::from_env_with_output_dir(
                &env,
                &workspace,
                &rust,
                Some(&output),
                None,
            )
            .ok_or_else(|| anyhow::anyhow!("missing canonical roots"))?;
            assert!(paths.preserve_observed_environment_roots(&env, &observed));
            assert_eq!(paths.to_canonical(&workspace), workspace);
            assert_eq!(paths.to_canonical(&output), Path::new("/target/debug/deps"));
            assert_eq!(
                paths.env_value_to_canonical(&name, workspace.as_os_str()),
                workspace.as_os_str()
            );
            assert!(paths.native_input_is_visible(&workspace.join("Cargo.toml")));
        }
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn observed_external_policy_keeps_independent_rust_roots() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let rust = root.join("rust");
        let policy = root.join("shared/policy");
        let raw_policy = root.join("shared/scripts/../policy");
        for directory in [&workspace, &rust, &policy, &root.join("shared/scripts")] {
            std::fs::create_dir_all(directory)?;
        }
        std::fs::write(workspace.join("Cargo.toml"), b"[workspace]")?;
        std::fs::write(policy.join("clippy.toml"), b"disallowed-names = []")?;
        let name = OsString::from("CLIPPY_CONF_DIR");
        let observed = HashSet::from([name.clone()]);
        for lease in [root.join("cold"), root.join("warm")] {
            let output = lease.join("debug/deps");
            std::fs::create_dir_all(&output)?;
            std::fs::write(lease.join("CACHEDIR.TAG"), b"")?;
            let env = vec![
                ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
                ("CARGO_TARGET_DIR".into(), lease.into_os_string()),
                (name.clone(), raw_policy.clone().into_os_string()),
            ];
            let mut paths = CanonicalRustPaths::from_env_with_output_dir(
                &env,
                &workspace,
                &rust,
                Some(&output),
                None,
            )
            .ok_or_else(|| anyhow::anyhow!("missing canonical roots"))?;
            assert_eq!(paths.to_canonical(&policy), Path::new("/clippy-config"));
            assert!(paths.preserve_observed_environment_roots(&env, &observed));
            assert!(paths.preserves_literal_environment_path(&name, raw_policy.as_os_str()));
            assert_eq!(paths.to_canonical(&policy), policy);
            assert_eq!(paths.to_canonical(&workspace), Path::new("/build"));
            assert_eq!(paths.to_canonical(&output), Path::new("/target/debug/deps"));
            assert_eq!(paths.to_canonical(&rust), Path::new("/rust"));
            assert!(paths.native_input_is_visible(&raw_policy.join("clippy.toml")));
        }
        Ok(())
    }

    #[cfg(all(feature = "dist-client", feature = "native-store", target_os = "linux"))]
    #[test]
    fn literal_generated_tree_preserves_symlinks_and_independent_outputs() -> anyhow::Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let target = workspace.join("target");
        let lease = root.join("lease");
        let output = lease.join("debug/deps");
        let actual = target.join("debug/build/owner/real");
        let generated = actual.with_file_name("out");
        let rust = root.join("toolchain");
        for directory in [&workspace, &actual, &output, &rust] {
            std::fs::create_dir_all(directory)?;
        }
        std::fs::write(workspace.join("Cargo.toml"), b"[workspace]")?;
        std::fs::write(lease.join("CACHEDIR.TAG"), b"")?;
        std::fs::write(workspace.join("lib.rs"), b"source")?;
        std::fs::write(rust.join("payload"), b"generated")?;
        symlink("../../toolchain/payload", target.join("generated-value"))?;
        symlink("real", &generated)?;
        symlink(target.join("generated-value"), actual.join("value"))?;
        let name = OsString::from("OUT_DIR");
        let env = [
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                workspace.clone().into_os_string(),
            ),
            ("CARGO_TARGET_DIR".into(), target.clone().into_os_string()),
            (name.clone(), generated.clone().into_os_string()),
        ];
        let mut paths = CanonicalRustPaths::from_env_with_output_dir(
            &env,
            &workspace,
            &rust,
            Some(&output),
            None,
        )
        .ok_or_else(|| anyhow::anyhow!("missing canonical roots"))?;
        paths.normalize_generated_root(&env);
        let observed = HashSet::from([name.clone()]);
        assert!(paths.preserve_observed_environment_roots(&env, &observed));
        let input = generated.join("value");
        assert!(paths.preserve_literal_input_paths([input.as_path()]));
        assert!(paths.native_input_is_visible(&input));
        assert_eq!(
            paths.to_canonical(&workspace.join("lib.rs")),
            Path::new("/build/lib.rs")
        );
        assert_eq!(
            paths.to_canonical(&output),
            Path::new("/intermediate/debug/deps")
        );
        assert_eq!(
            paths.to_canonical(&target.join("other")),
            Path::new("/target/other")
        );
        assert_eq!(
            paths.env_value_to_canonical(&name, generated.as_os_str()),
            generated.as_os_str()
        );
        let embedded = format!(
            "x={}/value;y={}/other",
            generated.display(),
            target.display()
        );
        assert_eq!(
            paths.normalize_os_value(OsStr::new(&embedded)),
            OsString::from(format!("x={}/value;y=/target/other", generated.display()))
        );
        assert_eq!(paths.to_canonical(&rust), rust);
        verify_literal_generated_tree(&paths, &root, &workspace, &target, &generated, &input)
    }

    #[cfg(all(feature = "dist-client", feature = "native-store", target_os = "linux"))]
    fn verify_literal_generated_tree(
        paths: &CanonicalRustPaths,
        root: &Path,
        workspace: &Path,
        target: &Path,
        generated: &Path,
        input: &Path,
    ) -> anyhow::Result<()> {
        use crate::build_runtime::NativeStore;
        let mut transformer = dist::PathTransformer::new();
        paths.add_to_transformer(&mut transformer);
        assert_eq!(transformer.as_dist_abs(input).as_deref(), input.to_str());
        let mut inputs = crate::dist::pkg::CompilerInputs::new(transformer);
        inputs.file(&workspace.join("lib.rs"), None)?;
        inputs.file(input, None)?;
        inputs.directory(generated)?;
        let store = NativeStore::open(&root.join("cas"))?;
        let tree = inputs.into_native_mapping()?.prepare()?.import(&store)?;
        let view = tree.materialize(root, &mut || Ok(()))?;
        let physical = |path: &Path| -> anyhow::Result<PathBuf> {
            Ok(view.root().join(path.strip_prefix("/")?))
        };
        // Absolute symlink targets are worker-root relative.
        assert_eq!(std::fs::read_link(physical(generated)?)?, Path::new("real"));
        assert_eq!(
            std::fs::read_link(physical(&generated.with_file_name("real").join("value"))?)?,
            target.join("generated-value")
        );
        assert_eq!(
            std::fs::read_link(physical(&target.join("generated-value"))?)?,
            Path::new("../../toolchain/payload")
        );
        assert_eq!(
            std::fs::read(physical(&target.join("generated-value"))?)?,
            b"generated"
        );
        assert_eq!(std::fs::read(view.root().join("build/lib.rs"))?, b"source");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn resolved_root_check_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let build = temp.path().join("build");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(build.join("inside")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(build.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(build.join("inside/ok.rs"), "pub fn ok() {}\n").unwrap();
        std::fs::write(outside.join("escape.rs"), "pub fn escape() {}\n").unwrap();

        symlink(build.join("inside"), build.join("inside-link")).unwrap();
        symlink(&outside, build.join("escape-link")).unwrap();

        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                build.clone().into_os_string(),
            ),
        ];
        let roots = CanonicalRustPaths::from_env(&env, &build, Path::new("/rust")).unwrap();

        assert!(roots.root_is_known(&build.join("inside-link/ok.rs")));
        assert!(!roots.root_is_known(&build.join("escape-link/escape.rs")));
    }

    #[cfg(all(
        target_os = "linux",
        feature = "dist-client",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn unmapped_toolchain_alias_preserves_other_relocation_roots() -> anyhow::Result<()> {
        use crate::build_runtime::{TreeMetadata, TreeRecipe};
        use crate::dist::pkg::{CompilerInputs, ToolchainPackageBuilder};
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let rust = root.join("real/toolchain");
        let alias = root.join("rustup/toolchains/nightly");
        std::fs::create_dir_all(&workspace)?;
        std::fs::create_dir_all(rust.join("lib"))?;
        std::fs::create_dir_all(root.join("rustup/toolchains"))?;
        std::fs::write(workspace.join("Cargo.toml"), b"[workspace]")?;
        std::fs::write(rust.join("lib/compiler.so"), b"compiler")?;
        std::os::unix::fs::symlink(&rust, &alias)?;
        let env = vec![("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into())];
        let mut roots = CanonicalRustPaths::from_env(&env, &workspace, &rust)
            .ok_or_else(|| anyhow::anyhow!("missing canonical roots"))?;
        assert!(!roots.native_input_is_visible(&alias.join("lib/compiler.so")));
        assert!(roots.native_input_is_visible(&rust.join("lib/compiler.so")));
        // Recreate the disagreement between independent package and source
        // snapshots, and prove that the selected physical layout composes.
        let compose =
            |mapping: Option<&CanonicalRustPaths>, register_alias: bool| -> anyhow::Result<_> {
                let mut toolchain = ToolchainPackageBuilder::new();
                if mapping.is_some_and(CanonicalRustPaths::relocates_toolchain) {
                    toolchain.add_root_mapping(rust.clone(), PathBuf::from("/rust"));
                    if register_alias {
                        toolchain.add_root_mapping(alias.clone(), PathBuf::from("/rust"));
                    }
                }
                toolchain.add_file(alias.join("lib/compiler.so"))?;
                let toolchain = toolchain.into_native_mapping()?.prepare()?;
                let mut transformer = dist::PathTransformer::new();
                if let Some(mapping) = mapping {
                    mapping.add_to_transformer(&mut transformer);
                }
                let mut input = CompilerInputs::new(transformer);
                input.directory(&alias.join("lib"))?;
                let input = input.into_native_mapping()?.prepare()?;
                TreeRecipe::union(
                    TreeMetadata::COMPILER_DIRECTORY,
                    [toolchain.id(), input.id()],
                )
                .compose(
                    &[
                        (toolchain.id(), toolchain.manifest()),
                        (input.id(), input.manifest()),
                    ]
                    .into_iter()
                    .collect(),
                )
            };
        assert!(compose(Some(&roots), false).is_err());
        let mut literal = roots.clone();
        literal.allow_literal_inputs();
        assert!(literal.preserve_alias_namespaces([alias.join("lib").as_path()]));
        assert!(literal.native_input_is_visible(&alias.join("lib/compiler.so")));
        assert_eq!(literal.to_canonical(&rust), rust);
        assert_eq!(literal.to_canonical(&workspace), Path::new("/build"));
        assert_eq!(
            literal.to_canonical(&workspace.join("target/debug/deps")),
            Path::new("/target/debug/deps")
        );
        assert_eq!(
            literal.env_value_to_canonical(OsStr::new("RUSTC"), OsStr::new("rustc")),
            rust.join("bin/rustc").into_os_string()
        );
        compose(Some(&literal), false)?.validate()?;

        // The compiler's verified invocation alias must be registered before
        // any root is chosen. No physical-layout escape for its output lease.
        roots.register_compiler_alias(&alias.join("bin/rustc"));
        assert!(roots.native_input_is_visible(&alias.join("lib/compiler.so")));
        assert_eq!(
            roots.to_canonical(&alias.join("lib/compiler.so")),
            Path::new("/rust/lib/compiler.so")
        );
        assert_eq!(
            roots.to_canonical(&workspace.join("target/debug/deps")),
            Path::new("/target/debug/deps")
        );
        let canonical = compose(Some(&roots), true)?;
        canonical.validate()?;
        let compiler = crate::build_runtime::TreePath::new(b"rust/lib/compiler.so".to_vec())?;
        assert!(matches!(
            canonical.entries.get(&compiler),
            Some(crate::build_runtime::TreeEntry::File { .. })
        ));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_system_inputs_do_not_disable_root_relocation() {
        let temp = tempfile::tempdir().unwrap();
        let build = temp.path().join("build");
        let external = temp.path().join("external");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::write(&external, b"external").unwrap();
        std::fs::write(build.join("Cargo.toml"), "[workspace]").unwrap();
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                build.clone().into_os_string(),
            ),
        ];
        let roots = CanonicalRustPaths::from_env(&env, &build, Path::new("/rust")).unwrap();
        let system = Path::new("/etc/passwd");
        assert!(!roots.root_is_known(system));
        assert!(roots.native_input_is_visible(system));
        assert_eq!(roots.to_canonical(system), system);
        assert!(roots.native_input_is_visible(&build.join("Cargo.toml")));
        assert!(!roots.native_input_is_visible(&external));
        std::os::unix::fs::symlink(system, build.join("escape")).unwrap();
        assert!(!roots.native_input_is_visible(&build.join("escape")));
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    #[test]
    fn canonical_input_observation_preserves_missing_and_literal_path_policies()
    -> anyhow::Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let external = root.join("external");
        std::fs::create_dir(&workspace)?;
        std::fs::create_dir(&external)?;
        std::fs::write(workspace.join("Cargo.toml"), b"[workspace]")?;
        std::fs::write(workspace.join("source"), b"source")?;
        std::fs::write(external.join("source"), b"external")?;
        symlink(&workspace, root.join("alias"))?;
        symlink(external.join("missing"), workspace.join("dangling"))?;
        symlink(external.join("source"), workspace.join("escape"))?;
        let env = vec![("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into())];
        let mut paths = CanonicalRustPaths::from_env(&env, &workspace, Path::new("/rust"))
            .ok_or_else(|| anyhow::anyhow!("missing canonical roots"))?;
        for name in ["source", "missing", "dangling"] {
            // Lexically mapped missing inputs are accepted by the historical
            // visibility predicate; inventory capture is responsible for
            // rejecting an absent file.
            assert!(paths.root_is_known(&workspace.join(name)));
            assert!(paths.native_input_is_visible(&workspace.join(name)));
        }
        assert!(!paths.native_input_is_visible(&workspace.join("escape")));
        assert!(!paths.native_input_is_visible(&root.join("alias/source")));
        assert!(!paths.native_input_is_visible(&external.join("source")));
        assert!(!paths.native_input_is_visible(Path::new("/usr/nonexistent-sccache-fixture")));

        assert!(paths.preserve_workspace_namespace([workspace.as_path(), external.as_path()]));
        assert!(paths.native_input_is_visible(&workspace.join("source")));
        assert!(paths.native_input_is_visible(&external.join("source")));
        assert!(paths.native_input_is_visible(&root.join("alias/source")));
        assert!(!paths.native_input_is_visible(&workspace.join("missing")));
        assert!(!paths.native_input_is_visible(&workspace.join("dangling")));
        Ok(())
    }

    #[test]
    fn preserves_explicit_environment_dependencies() {
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            ("SCCACHE_CANONICAL_BUILD_ROOT".into(), "/work/a".into()),
            ("CARGO_MANIFEST_DIR".into(), "/work/a/crate".into()),
            ("CARGO_TARGET_DIR".into(), "/work/a/target".into()),
        ];
        let roots =
            CanonicalRustPaths::from_env(&env, Path::new("/work/a"), Path::new("/rust")).unwrap();
        let preserve = HashSet::from([OsString::from("CARGO_MANIFEST_DIR")]);
        let canonical = roots.env_to_canonical_preserving(&env, &preserve);

        assert_eq!(
            env_value(&canonical, "CARGO_MANIFEST_DIR"),
            Some(PathBuf::from("/work/a/crate"))
        );
        assert_eq!(
            env_value(&canonical, "CARGO_TARGET_DIR"),
            Some(PathBuf::from("/target"))
        );
    }

    #[test_case::test_case("bin/cargo.real", "/usr/local/libexec/sentinelx-bin/cargo", "/rust/bin/cargo.real"; "managed real binary")]
    #[test_case::test_case("bin/cargo", "/home/user/.cargo/bin/cargo", "/rust/bin/cargo"; "standard binary")]
    fn canonicalizes_packaged_cargo(
        packaged: &str,
        caller: &str,
        expected: &str,
    ) -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let rust_root = temp.path().join("rust");
        std::fs::create_dir_all(rust_root.join("bin"))?;
        std::fs::write(rust_root.join(packaged), b"cargo")?;

        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            ("SCCACHE_CANONICAL_BUILD_ROOT".into(), "/work/a".into()),
        ];
        let roots = CanonicalRustPaths::from_env(&env, Path::new("/work/a"), &rust_root)
            .ok_or_else(|| anyhow::anyhow!("canonical Rust paths unexpectedly disabled"))?;
        assert_eq!(
            roots.env_value_to_canonical(OsStr::new("CARGO"), OsStr::new(caller)),
            OsString::from(expected)
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn external_clippy_configuration_is_mounted_and_canonicalized() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let build = temp.path().join("build");
        let policy = temp.path().join("external-policy");
        let rust_root = temp.path().join("rust");
        for dir in [&build, &policy, &rust_root] {
            std::fs::create_dir_all(dir)?;
        }
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                build.clone().into_os_string(),
            ),
            ("CLIPPY_CONF_DIR".into(), policy.clone().into_os_string()),
        ];
        let roots = CanonicalRustPaths::from_env(&env, &build, &rust_root)
            .ok_or_else(|| anyhow::anyhow!("canonical paths disabled"))?;
        assert!(roots.root_is_known(&policy.join("clippy.toml")));
        assert_eq!(
            roots.env_value_to_canonical(OsStr::new("CLIPPY_CONF_DIR"), policy.as_os_str()),
            OsString::from("/clippy-config")
        );
        let mut transformer = dist::PathTransformer::new();
        roots.add_to_transformer(&mut transformer);
        assert_eq!(
            transformer.as_dist_abs(&policy).as_deref(),
            Some("/clippy-config")
        );
        Ok(())
    }

    #[test]
    fn relative_external_clippy_configuration_resolves_from_compiler_cwd() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let build = temp.path().join("build");
        let policy = temp.path().join("policy");
        std::fs::create_dir_all(&build)?;
        std::fs::create_dir_all(&policy)?;
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                build.clone().into_os_string(),
            ),
            ("CLIPPY_CONF_DIR".into(), OsString::from("../policy")),
        ];
        let roots = CanonicalRustPaths::from_env(&env, &build, Path::new("/rust"))
            .ok_or_else(|| anyhow::anyhow!("canonical paths disabled"))?;
        assert_eq!(
            roots.env_value_to_canonical(OsStr::new("CLIPPY_CONF_DIR"), OsStr::new("../policy")),
            OsString::from("/clippy-config")
        );
        Ok(())
    }

    #[test]
    fn canonicalizes_common_temp_environment_variables() {
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            ("SCCACHE_CANONICAL_BUILD_ROOT".into(), "/work/a".into()),
        ];
        let roots =
            CanonicalRustPaths::from_env(&env, Path::new("/work/a"), Path::new("/rust")).unwrap();
        for name in ["TMPDIR", "TMP", "TEMP", "TEMPDIR"] {
            assert_eq!(
                roots.env_value_to_canonical(OsStr::new(name), OsStr::new("/host/tmp")),
                OsString::from("/tmp")
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_target_root_still_has_logical_mapping() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("Cargo.toml"),
            "[package]\nname='x'\nversion='0.0.0'\n",
        )
        .unwrap();
        let missing_target = temp.path().join("missing-target");
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "CARGO_TARGET_DIR".into(),
                missing_target.clone().into_os_string(),
            ),
        ];
        let roots = CanonicalRustPaths::from_env(&env, temp.path(), Path::new("/rust")).unwrap();
        let mut transformer = dist::PathTransformer::new();
        roots.add_to_transformer(&mut transformer);
        assert_eq!(
            transformer.as_dist_abs(&missing_target).as_deref(),
            Some("/target")
        );
        assert!(!missing_target.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_transformer_maps_declared_roots() {
        let temp = tempfile::tempdir().unwrap();
        let build = temp.path().join("build");
        let target = temp.path().join("target");
        let cargo_home = temp.path().join("cargo-home");
        let rust_root = temp.path().join("rust");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        std::fs::create_dir_all(&cargo_home).unwrap();
        std::fs::create_dir_all(&rust_root).unwrap();
        std::fs::write(
            build.join("Cargo.toml"),
            "[workspace]
",
        )
        .unwrap();

        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                build.clone().into_os_string(),
            ),
            (
                "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                target.clone().into_os_string(),
            ),
            (
                "SCCACHE_CANONICAL_CARGO_HOME".into(),
                cargo_home.clone().into_os_string(),
            ),
        ];
        let roots = CanonicalRustPaths::from_env(&env, &build, &rust_root).unwrap();
        let mut transformer = dist::PathTransformer::new();
        roots.add_to_transformer(&mut transformer);
        for (physical, logical) in [
            (&target, "/target"),
            (&build, "/build"),
            (&cargo_home, "/cargo"),
            (&rust_root, "/rust"),
        ] {
            assert_eq!(transformer.as_dist_abs(physical).as_deref(), Some(logical));
        }
    }

    #[test]
    fn disabled_without_opt_in() {
        let env = vec![("SCCACHE_CANONICAL_BUILD_ROOT".into(), "/work/a".into())];
        assert!(
            CanonicalRustPaths::from_env(&env, Path::new("/work/a"), Path::new("/rust")).is_none()
        );
    }
}
