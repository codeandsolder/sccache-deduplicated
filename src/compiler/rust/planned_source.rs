//! Package-scoped Rust inputs can explicitly reference shared source/data
//! outside their package. Resolve ordinary Rust path syntax from the source
//! snapshot without launching a compiler or recursively inventorying siblings.
use crate::build_runtime::{
    ContentId, PreparedTree, TreeEntry, lexical_path,
    runtime_receipt::{
        ObservedPath,
        namespace::{ManifestNamespace, ManifestObject, NamespaceLookup},
    },
};
use anyhow::{Context, Result};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::io::Read;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};
use syn::LitStr;

mod literal_macros;

type Environment<'a> = BTreeMap<&'a OsStr, &'a OsStr>;
type References = BTreeMap<PathBuf, (bool, bool)>;
type FactsIndex = BTreeMap<crate::build_runtime::ContentId, SourceFacts>;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
enum Segment {
    Literal(String),
    Environment(String),
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Reference {
    // None is the containing file; Some is the suffix of a module base.
    module: Option<PathBuf>,
    expression: Vec<Segment>,
    source: bool,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct SourceFacts {
    references: Vec<Reference>,
    pub(super) environment: BTreeSet<Vec<u8>>,
    coordinates: BTreeSet<Vec<u8>>,
}

impl Reference {
    fn path(&self, environment: &Environment<'_>) -> Option<PathBuf> {
        let mut path = String::new();
        for segment in &self.expression {
            path.push_str(match segment {
                Segment::Literal(value) => value,
                Segment::Environment(name) => environment.get(OsStr::new(name))?.to_str()?,
            });
        }
        Some(PathBuf::from(path))
    }

    fn literal(module: &Path, path: String) -> Self {
        Self {
            module: Some(module.to_owned()),
            expression: vec![Segment::Literal(path)],
            source: true,
        }
    }
}

impl SourceFacts {
    fn resolve(
        &self,
        file: &Path,
        environment: &Environment<'_>,
        names: &mut crate::dist::pkg::RustSourceEnvironment,
    ) -> References {
        names.literal.extend(self.environment.iter().cloned());
        names.coordinates.extend(self.coordinates.iter().cloned());
        let mut paths = BTreeMap::new();
        let Some(parent) = file.parent() else {
            return paths;
        };
        let mut bases = vec![parent.to_owned()];
        if let Some(stem) = file.file_stem()
            && stem != "mod"
        {
            bases.push(parent.join(stem));
        }
        for reference in &self.references {
            let Some(path) = reference.path(environment) else {
                continue;
            };
            let literal = path.is_absolute()
                && !matches!(reference.expression.first(), Some(Segment::Environment(name))
                    if owned_path(OsStr::new(name)) && !names.literal.contains(name.as_bytes()));
            if let Some(module) = &reference.module {
                for base in &bases {
                    insert_reference(
                        &mut paths,
                        base.join(module).join(&path),
                        reference.source,
                        literal,
                    );
                }
            } else {
                insert_reference(&mut paths, parent.join(path), reference.source, literal);
            }
        }
        paths
    }
}

fn insert_reference(paths: &mut References, path: PathBuf, source: bool, literal: bool) {
    paths
        .entry(path)
        .and_modify(|previous| {
            previous.0 |= source;
            previous.1 |= literal;
        })
        .or_insert((source, literal));
}

fn literal(token: &TokenTree) -> Option<String> {
    let TokenTree::Literal(literal) = token else {
        return None;
    };
    syn::parse_str::<LitStr>(&literal.to_string())
        .ok()
        .map(|value| value.value())
}

/// Parse string-valued builtin macros once, without embedding a checkout
/// coordinate or the current environment in the retained syntax facts.
pub(super) fn owned_path(name: &OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(
            "CARGO"
                | "CARGO_HOME"
                | "CARGO_BUILD_BUILD_DIR"
                | "CARGO_MANIFEST_DIR"
                | "CARGO_MANIFEST_PATH"
                | "CARGO_TARGET_DIR"
                | "OUT_DIR"
                | "RUSTC"
                | "RUSTDOC"
        )
    )
}

fn string_constant(tokens: &[TokenTree]) -> Option<String> {
    if let [token] = tokens {
        return literal(token);
    }
    if let [
        TokenTree::Ident(name),
        TokenTree::Punct(bang),
        TokenTree::Group(group),
    ] = tokens
        && name == "concat"
        && bang.as_char() == '!'
    {
        let args = group.stream().into_iter().collect::<Vec<_>>();
        return args
            .split(|token| matches!(token, TokenTree::Punct(p) if p.as_char() == ','))
            .filter(|arg| !arg.is_empty())
            .map(string_constant)
            .collect();
    }
    None
}

fn string_expression(tokens: &[TokenTree]) -> Option<Vec<Segment>> {
    if let [token] = tokens {
        return literal(token).map(|value| vec![Segment::Literal(value)]);
    }
    let [
        TokenTree::Ident(name),
        TokenTree::Punct(bang),
        TokenTree::Group(group),
    ] = tokens
    else {
        return None;
    };
    if bang.as_char() != '!' {
        return None;
    }
    let arguments = group.stream().into_iter().collect::<Vec<_>>();
    match name.to_string().as_str() {
        "env" => Some(vec![Segment::Environment(string_constant(
            first_argument(&arguments),
        )?)]),
        "concat" => {
            let mut result = Vec::new();
            for argument in
                arguments.split(|token| matches!(token, TokenTree::Punct(p) if p.as_char() == ','))
            {
                if !argument.is_empty() {
                    result.extend(string_expression(argument)?);
                }
            }
            Some(result)
        }
        _ => None,
    }
}

fn first_argument(tokens: &[TokenTree]) -> &[TokenTree] {
    tokens
        .split(|token| matches!(token, TokenTree::Punct(p) if p.as_char() == ','))
        .next()
        .unwrap_or_default()
}

fn path_attributes(tokens: TokenStream, module: &Path, paths: &mut Vec<Reference>) {
    let tokens = tokens.into_iter().collect::<Vec<_>>();
    for window in tokens.windows(3) {
        if let [TokenTree::Ident(name), TokenTree::Punct(eq), value] = window
            && name == "path"
            && eq.as_char() == '='
            && let Some(value) = literal(value)
        {
            paths.push(Reference::literal(module, value));
        }
    }
    for token in tokens {
        if let TokenTree::Group(group) = token {
            path_attributes(group.stream(), module, paths);
        }
    }
}

/// Strip a Rust path separator, not the single colon in a type or field.
fn strip_separator(tokens: &[TokenTree]) -> Option<&[TokenTree]> {
    if let [prefix @ .., TokenTree::Punct(a), TokenTree::Punct(b)] = tokens
        && a.as_char() == ':'
        && b.as_char() == ':'
    {
        Some(prefix)
    } else {
        None
    }
}

fn builtin_include(prefix: &[TokenTree]) -> bool {
    let Some(scope) = strip_separator(prefix) else {
        return true;
    };
    let [before @ .., TokenTree::Ident(namespace)] = scope else {
        return false;
    };
    // Standard builtin reexports, not arbitrary package::include_str! macros.
    (namespace == "core" || namespace == "std")
        && strip_separator(before)
            .is_none_or(|outer| !matches!(outer.last(), Some(TokenTree::Ident(_))))
}

/// An unconditional path on an inline module replaces its directory segment;
/// an explicitly empty path keeps the parent. Walk only this item's outer
/// attributes, past its visibility, so an annotation cannot leak to a sibling.
fn inline_directory(prefix: &[TokenTree]) -> Option<String> {
    let mut prefix = match prefix {
        [rest @ .., TokenTree::Ident(vis), TokenTree::Group(scope)]
            if vis == "pub" && scope.delimiter() == Delimiter::Parenthesis =>
        {
            rest
        }
        [rest @ .., TokenTree::Ident(vis)] if vis == "pub" => rest,
        _ => prefix,
    };
    while let [
        rest @ ..,
        TokenTree::Punct(hash),
        TokenTree::Group(attribute),
    ] = prefix
        && hash.as_char() == '#'
        && attribute.delimiter() == Delimiter::Bracket
    {
        let attr = attribute.stream().into_iter().collect::<Vec<_>>();
        if let [TokenTree::Ident(key), TokenTree::Punct(eq), path] = attr.as_slice()
            && key == "path"
            && eq.as_char() == '='
        {
            return literal(path);
        }
        prefix = rest;
    }
    None
}

fn record_include(source: bool, arguments: &[TokenTree], facts: &mut SourceFacts) -> bool {
    let Some(expression) = string_expression(first_argument(arguments)) else {
        return false;
    };
    for segment in &expression {
        if let Segment::Environment(name) = segment {
            if owned_path(OsStr::new(name)) {
                facts.coordinates.insert(name.as_bytes().to_vec());
            } else {
                facts.environment.insert(name.as_bytes().to_vec());
            }
        }
    }
    facts.references.push(Reference {
        module: None,
        expression,
        source,
    });
    true
}

fn references(tokens: TokenStream, module_path: &Path, facts: &mut SourceFacts) {
    let tokens = tokens.into_iter().collect::<Vec<_>>();
    let mut index = 0;
    while index < tokens.len() {
        match &tokens[index..] {
            [TokenTree::Punct(hash), TokenTree::Group(attribute), ..]
                if hash.as_char() == '#' && attribute.delimiter() == Delimiter::Bracket =>
            {
                path_attributes(attribute.stream(), module_path, &mut facts.references);
                references(attribute.stream(), module_path, facts);
                index += 2;
            }
            [
                TokenTree::Ident(name),
                TokenTree::Punct(bang),
                TokenTree::Group(arguments),
                ..,
            ] if bang.as_char() == '!'
                && (name == "include" || name == "include_bytes" || name == "include_str")
                && builtin_include(&tokens[..index]) =>
            {
                let arguments = arguments.stream().into_iter().collect::<Vec<_>>();
                if !record_include(name == "include", &arguments, facts) {
                    references(arguments.into_iter().collect(), module_path, facts);
                }
                index += 3;
            }
            [
                TokenTree::Ident(name),
                TokenTree::Punct(bang),
                TokenTree::Group(arguments),
                ..,
            ] if bang.as_char() == '!' && (name == "env" || name == "option_env") => {
                let args = arguments.stream().into_iter().collect::<Vec<_>>();
                if let Some(name) = string_constant(first_argument(&args)) {
                    facts.environment.insert(name.into_bytes());
                }
                index += 3;
            }
            [
                TokenTree::Ident(module),
                TokenTree::Ident(name),
                TokenTree::Punct(end),
                ..,
            ] if module == "mod" && end.as_char() == ';' => {
                let name = name.to_string();
                let name = name.strip_prefix("r#").unwrap_or(&name);
                facts
                    .references
                    .push(Reference::literal(module_path, format!("{name}.rs")));
                facts
                    .references
                    .push(Reference::literal(module_path, format!("{name}/mod.rs")));
                index += 3;
            }
            [
                TokenTree::Ident(module),
                TokenTree::Ident(name),
                TokenTree::Group(body),
                ..,
            ] if module == "mod" && body.delimiter() == Delimiter::Brace => {
                let name = name.to_string();
                let name = name.strip_prefix("r#").unwrap_or(&name);
                let directory = inline_directory(&tokens[..index]);
                references(
                    body.stream(),
                    &module_path.join(directory.as_deref().unwrap_or(name)),
                    facts,
                );
                index += 3;
            }
            [TokenTree::Group(group), ..] => {
                references(group.stream(), module_path, facts);
                index += 1;
            }
            _ => index += 1,
        }
    }
}

pub(super) fn source_facts(bytes: &[u8]) -> SourceFacts {
    let mut facts = SourceFacts::default();
    if let Ok(source) = std::str::from_utf8(bytes)
        && (source.contains("include")
            || source.contains("path")
            || source.contains("mod")
            || source.contains("env"))
        && let Ok(tokens) = source.parse::<TokenStream>()
    {
        if source.contains("macro_rules") && source.contains("include") {
            literal_macros::collect(tokens.clone(), &mut facts);
        }
        references(tokens, Path::new(""), &mut facts);
    }
    facts
}

/// Snapshot source bytes and their selected environment names. The same
/// digest identifies the lexical facts and the actual CAS input.
pub(super) struct SourceCapture {
    pub(super) bytes: BTreeMap<PathBuf, crate::build_runtime::CapturedBytes>,
    pub(super) environment: crate::dist::pkg::RustSourceEnvironment,
    pub(super) literal_paths: BTreeSet<PathBuf>,
}

struct RegistrySource<'a> {
    tree: &'a PreparedTree,
    root: &'a Path,
    stem: PathBuf,
    namespace: ManifestNamespace<'a>,
}

impl<'a> RegistrySource<'a> {
    fn new(tree: &'a PreparedTree, root: &'a Path) -> Result<Self> {
        let stem = Path::new("/").join(root.file_name().context("missing registry package name")?);
        Ok(Self {
            tree,
            root,
            stem,
            namespace: ManifestNamespace::new(tree.manifest(), BTreeMap::new())?,
        })
    }

    fn file_id(&self, path: &Path) -> Result<Option<ContentId>> {
        let Ok(relative) = path.strip_prefix(self.root) else {
            return Ok(None);
        };
        let path = self.stem.join(relative);
        let lookup = self.namespace.resolve(
            &ObservedPath::new(path.as_os_str().as_encoded_bytes().to_vec())?,
            true,
        )?;
        Ok(match lookup {
            NamespaceLookup::Present {
                object: ManifestObject::Entry(TreeEntry::File { blob, .. }),
                ..
            } => Some(blob.id),
            _ => None,
        })
    }

    fn facts<'b>(&self, id: ContentId, index: &'b mut FactsIndex) -> Result<&'b SourceFacts> {
        use std::collections::btree_map::Entry;
        Ok(match index.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let mut bytes = Vec::new();
                self.tree.open_blob(id)?.read_to_end(&mut bytes)?;
                entry.insert(source_facts(&bytes))
            }
        })
    }
}

/// Resolve a child compiler's declared source through the authenticated archive,
/// not its pathname or a caller-provided digest alone.
pub(super) fn registry_file_id(
    tree: &PreparedTree,
    root: &Path,
    path: &Path,
) -> Result<Option<ContentId>> {
    RegistrySource::new(tree, root)?.file_id(path)
}

pub(super) fn capture_shared_sources(
    inputs: &mut BTreeSet<PathBuf>,
    roots: BTreeSet<PathBuf>,
    environment: &[(OsString, OsString)],
    native: &super::super::native::NativePreparation,
    crate_name: &str,
) -> Result<SourceCapture> {
    let tree = native.retained_registry_tree()?;
    let registry = tree
        .as_ref()
        .map(|tree| {
            let root = native
                .planned()
                .context("missing registry plan")?
                .source
                .as_path();
            RegistrySource::new(tree, root)
        })
        .transpose()?;
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let key = sccache_binary_codec::encoding()
            .digest(b"rust-source-facts-index-v5\0", &crate_name)?;
        native
            .installed_tree_memo()
            .host_facts()
            .memo_content_index(key, |index: &mut FactsIndex| {
                capture(inputs, roots, environment, index, registry.as_ref())
            })
    }
    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = (native, crate_name);
        capture(
            inputs,
            roots,
            environment,
            &mut FactsIndex::new(),
            registry.as_ref(),
        )
    }
}

fn capture(
    inputs: &mut BTreeSet<PathBuf>,
    roots: BTreeSet<PathBuf>,
    environment: &[(OsString, OsString)],
    index: &mut FactsIndex,
    registry: Option<&RegistrySource<'_>>,
) -> Result<SourceCapture> {
    let environment = environment
        .iter()
        .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
        .collect();
    let mut pending = roots.into_iter().collect::<Vec<_>>();
    let mut captured = BTreeMap::new();
    let mut scanned = BTreeSet::new();
    let mut names = crate::dist::pkg::RustSourceEnvironment::default();
    let mut literal_paths = BTreeSet::new();
    let mut used = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if !scanned.insert(path.clone()) {
            continue;
        }
        let facts = if let Some(registry) = registry.filter(|r| path.starts_with(r.root)) {
            let Some(id) = registry.file_id(&path)? else {
                continue;
            };
            used.insert(id);
            registry.facts(id, index)?
        } else {
            if !path.is_file() {
                continue;
            }
            inputs.insert(path.clone());
            let physical = path.canonicalize()?;
            let bytes = match captured.entry(physical) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let bytes = std::fs::read(entry.key())
                        .with_context(|| format!("read Rust source {}", path.display()))?;
                    entry.insert(crate::build_runtime::CapturedBytes::new(bytes)?)
                }
            };
            let id = bytes.blob().id;
            used.insert(id);
            index
                .entry(id)
                .or_insert_with(|| source_facts(bytes.bytes()))
        };
        for (reference, (source, literal)) in facts.resolve(&path, &environment, &mut names) {
            if literal {
                literal_paths.insert(reference.clone());
            }
            let logical = lexical_path(&reference);
            if let Some(registry) = registry.filter(|r| logical.starts_with(r.root)) {
                if source && registry.file_id(&logical)?.is_some() && !scanned.contains(&logical) {
                    pending.push(logical);
                }
            } else if reference.is_file() {
                let reference =
                    super::super::canonical_paths::physical_operand(Path::new("/"), &reference)
                        .map_or_else(|| reference.canonicalize(), Ok)?;
                inputs.insert(reference.clone());
                if source && !scanned.contains(&reference) {
                    pending.push(reference);
                }
            }
        }
    }
    // Keep only the current package's content identities, bounding the
    // retained index independently of the number of edited revisions.
    index.retain(|id, _| used.contains(id));
    Ok(SourceCapture {
        bytes: captured,
        environment: names,
        literal_paths,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualified_includes_and_inline_directories_resolve_without_scanning_siblings() {
        let facts = source_facts(
            br#"
            #![doc = core::include_str!("../README.md")]
            const DATA: &[u8] = ::std::include_bytes!("payload");
            custom::include_str!("decoy");
            foo::core::include_bytes!("nested-decoy");
            #[path = "proto/tonic"]
            /// Comments and visibility may intervene.
            pub(crate) mod tonic {
                #[path = ""] pub mod collector {
                    #[path = ""] pub mod trace {
                        #[path = "trace.v1.rs"] pub mod v1;
                    }
                }
            }
            mod plain { mod leaf; }
        "#,
        );
        let paths = facts.resolve(
            Path::new("/pkg/src/proto.rs"),
            &Environment::new(),
            &mut crate::dist::pkg::RustSourceEnvironment::default(),
        );
        for path in [
            "../README.md",
            "payload",
            "proto/tonic/trace.v1.rs",
            "plain/leaf.rs",
        ] {
            assert!(
                paths.contains_key(&Path::new("/pkg/src").join(path)),
                "{path}: {paths:?}"
            );
        }
        for path in [
            "decoy",
            "nested-decoy",
            "tonic/collector/trace/trace.v1.rs",
            "proto/tonic/leaf.rs",
        ] {
            assert!(
                !paths.contains_key(&Path::new("/pkg/src").join(path)),
                "{path}: {paths:?}"
            );
        }
    }

    #[test]
    fn package_capture_selects_shared_files_without_inventorying_siblings() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        std::fs::create_dir_all(root.join("crate/src"))?;
        std::fs::create_dir_all(root.join("shared/nested"))?;
        std::fs::write(root.join("crate/src/lib.rs"), br#"
            #[path = "../../shared/module.rs"] mod shared;
            const DATA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../shared/data"));
        "#)?;
        std::fs::write(
            root.join("shared/module.rs"),
            b"#[path = \"nested/child.rs\"] mod child;",
        )?;
        std::fs::write(root.join("shared/nested/child.rs"), b"pub fn child() {}")?;
        std::fs::write(root.join("shared/data"), b"payload")?;
        std::fs::write(root.join("shared/unrelated.rs"), b"not an input")?;
        std::fs::create_dir_all(root.join("crate/tests"))?;
        std::fs::write(
            root.join("crate/tests/unrelated.rs"),
            br#"const S: &str = env!("OTHER_TARGET");"#,
        )?;
        let mut files = BTreeSet::from([root.join("crate/src/lib.rs")]);
        let captured = capture(
            &mut files,
            BTreeSet::from([root.join("crate/src/lib.rs")]),
            &[(
                "CARGO_MANIFEST_DIR".into(),
                root.join("crate").into_os_string(),
            )],
            &mut FactsIndex::new(),
            None,
        )?;
        assert_eq!(
            files,
            BTreeSet::from([
                root.join("crate/src/lib.rs"),
                root.join("shared/module.rs"),
                root.join("shared/nested/child.rs"),
                root.join("shared/data"),
            ])
        );
        assert_eq!(captured.bytes.len(), 3);
        assert!(captured.environment.literal.is_empty());
        Ok(())
    }

    const LITERAL_MACRO_FIXTURE: &[u8] = br#"
            macro_rules! captures {
                ($dir:literal) => { [
                    include_bytes!(concat!("fixtures/associated/", $dir, "/control.bin")),
                    include_bytes!(concat!("fixtures/associated/", $dir, "/global.bin")),
                    include_bytes!(concat!("fixtures/associated/", $dir, "/station-0.bin")),
                    include_bytes!(concat!("fixtures/associated/", $dir, "/station-1.bin")),
                    include_bytes!(concat!("fixtures/associated/", $dir, "/station-2.bin")),
                    include_bytes!(concat!("fixtures/associated/", $dir, "/airtime.bin")),
                    include_bytes!(concat!("fixtures/associated/", $dir, "/interference.bin")),
                    include_bytes!(concat!("fixtures/associated/", $dir, "/throughput.bin")),
                ] };
            }
            const FIRST: &[&[u8]] = &captures!("mlo-before");
            const SECOND: &[&[u8]] = &captures!("mlo-after");
            const THIRD: &[&[u8]] = &captures!("single-before");
            const FOURTH: &[&[u8]] = &captures!("single-after");
            fn captures_for_phase() {
                macro_rules! capture {
                    ($phase:literal, $name:literal) => { (
                        include_bytes!(concat!("fixtures/reassociated/", $phase, "/", $name, ".bin")),
                        core::include_str!(concat!("fixtures/reassociated/", $phase, "/", $name, ".seq")),
                    ) };
                }
                macro_rules! phase {
                    ($name:literal, $present:literal, $pending:literal) => { (
                        capture!($name, "global"),
                        capture!($name, "station-0"),
                        capture!($name, "station-2"),
                        capture!($name, "airtime"),
                        capture!($name, "throughput"),
                        $present, $pending,
                    ) };
                }
                let _ = [
                    phase!("idle", false, 1),
                    phase!("associated", true, 0),
                    phase!("settled", true, -1),
                    phase!("disconnected", false, 1),
                ];
            }
            macro_rules! generated {
                ($file:literal,) => { include!(concat!("fixtures/", $file)) };
            }
            generated!("generated.inc",);
            const DIRECT: &str = include_str!("fixtures/direct.txt");
            "#;

    #[test]
    fn literal_macro_include_closure_selects_nested_and_direct_inputs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let source = root.join("hminfo.rs");
        std::fs::write(&source, LITERAL_MACRO_FIXTURE)?;
        let mut expected = BTreeSet::from([source.clone()]);
        for dir in ["mlo-before", "mlo-after", "single-before", "single-after"] {
            for name in [
                "control",
                "global",
                "station-0",
                "station-1",
                "station-2",
                "airtime",
                "interference",
                "throughput",
            ] {
                expected.insert(root.join(format!("fixtures/associated/{dir}/{name}.bin")));
            }
        }
        for phase in ["idle", "associated", "settled", "disconnected"] {
            for name in ["global", "station-0", "station-2", "airtime", "throughput"] {
                for extension in ["bin", "seq"] {
                    expected.insert(
                        root.join(format!("fixtures/reassociated/{phase}/{name}.{extension}")),
                    );
                }
            }
        }
        expected.insert(root.join("fixtures/direct.txt"));
        expected.insert(root.join("fixtures/generated.inc"));
        expected.insert(root.join("fixtures/generated-data"));
        for path in expected.iter().filter(|path| *path != &source) {
            std::fs::create_dir_all(path.parent().context("fixture path")?)?;
            std::fs::write(path, b"fixture")?;
        }
        std::fs::write(
            root.join("fixtures/generated.inc"),
            br#"const DATA: &[u8] = include_bytes!("generated-data");"#,
        )?;
        std::fs::write(
            root.join("fixtures/reassociated/settled/unrelated.bin"),
            b"not referenced",
        )?;
        let mut index = FactsIndex::new();
        for _ in 0..2 {
            let mut selected = BTreeSet::new();
            capture(
                &mut selected,
                BTreeSet::from([source.clone()]),
                &[],
                &mut index,
                None,
            )?;
            assert_eq!(selected, expected);
        }
        Ok(())
    }

    #[test]
    fn literal_macro_include_guarded_repeated_pair_closure_selects_parent_relative_fixtures()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let source = root.join("src/lib.rs");
        let fixtures = root.join("validation/fixtures");
        std::fs::create_dir_all(source.parent().context("source parent")?)?;
        std::fs::create_dir_all(&fixtures)?;
        std::fs::write(
            &source,
            br#"
            #[cfg(feature = "relief")]
            macro_rules! cases {
                ($($name:ident => $fixture:literal),+ $(,)?) => {
                    $( #[test] fn $name() {
                        assert!(!include_bytes!(concat!("../validation/fixtures/", $fixture)).is_empty());
                    } )+
                };
            }
            #[cfg(feature = "relief")]
            cases! {
                first => "first.step",
                second => "second.step",
                third => "third.step",
            }
            #[cfg(feature = "relief")]
            cases!(without_trailing => "fourth.step");
            const DIRECT: &[u8] = include_bytes!("../validation/fixtures/second.step");
            "#,
        )?;
        let mut expected = BTreeSet::from([source.clone()]);
        for name in ["first", "second", "third", "fourth", "unused"] {
            let path = fixtures.join(format!("{name}.step"));
            std::fs::write(&path, b"fixture")?;
            if name != "unused" {
                expected.insert(path);
            }
        }
        let mut index = FactsIndex::new();
        for _ in 0..2 {
            let mut selected = BTreeSet::new();
            capture(
                &mut selected,
                BTreeSet::from([source.clone()]),
                &[],
                &mut index,
                None,
            )?;
            assert_eq!(selected, expected);
        }
        Ok(())
    }

    #[test]
    fn literal_macro_include_guarded_repeated_pair_rejects_unmatched_guards_and_partial_rows() {
        let facts = source_facts(
            br#"
            #[cfg(feature = "relief")]
            macro_rules! cases {
                ($($name:ident => $fixture:literal),+ $(,)?) => {
                    $( fn $name() { include_str!(concat!("fixtures/", $fixture)); } )+
                };
            }
            #[cfg(feature = "relief")]
            cases!(yes => "included");
            cases!(unguarded => "unguarded");
            #[cfg(feature = "other")]
            cases!(other => "other");
            #[cfg(feature = "relief")]
            cases!(partial => "partial", unsupported => computed());
            #[cfg(feature = "relief")]
            cases!();
            #[cfg(feature = "relief")]
            cases!(invalid => "invalid",,);
            #[cfg(feature = "relief")]
            external::cases!(qualified => "qualified");
            #[cfg(feature = "relief")]
            #[other_attribute]
            macro_rules! transformed {
                ($($name:ident => $fixture:literal),+ $(,)?) => {
                    $( fn $name() { include_str!(concat!("fixtures/", $fixture)); } )+
                };
            }
            #[cfg(feature = "relief")]
            transformed!(not_supported => "transformed");
            "#,
        );
        let paths = facts.resolve(
            Path::new("/pkg/lib.rs"),
            &Environment::new(),
            &mut crate::dist::pkg::RustSourceEnvironment::default(),
        );
        assert_eq!(
            paths.into_keys().collect::<BTreeSet<_>>(),
            BTreeSet::from([Path::new("/pkg/fixtures/included").to_path_buf()])
        );
    }

    #[test]
    fn literal_macro_include_scope_does_not_guess_unsupported_bindings() {
        let facts = source_facts(
            br#"
            macro_rules! read {
                ($name:literal) => { include_bytes!(concat!("outer/", $name)) };
            }
            read!("first");
            fn nested() {
                macro_rules! read {
                    ($name:literal) => { include_str!(concat!("inner/", $name)) };
                }
                read!("second");
            }
            read!("third");
            other::read!("qualified");
            use external::read as alias;
            alias!("alias");
            read!(not_a_literal);
            read!("wrong", "arity");
            read!("unexpected-trailing",);
            macro_rules! unused {
                ($name:literal) => { include_str!(concat!("unused/", $name)) };
            }
            {
                macro_rules! read {
                    ($name:expr) => { include_str!(concat!("unsupported/", $name)) };
                }
                read!("shadow");
            }
            {
                #[cfg(any())]
                macro_rules! read {
                    ($name:literal) => { include_str!(concat!("conditional/", $name)) };
                }
                read!("conditional");
            }
            macro_rules! alternatives {
                ($name:literal) => { include_str!(concat!("alternative/", $name)) };
                () => { "" };
            }
            alternatives!("ambiguous");
            macro_rules! repeating {
                ($($name:literal),*) => { $(include_str!(concat!("repeat/", $name))),* };
            }
            repeating!("repeat");
            macro_rules! hygienic {
                ($name:literal) => { $crate::read!($name) };
            }
            hygienic!("hygienic");
            macro_rules! foreign {
                ($name:literal) => { foreign::include_str!(concat!("foreign/", $name)) };
            }
            foreign!("not-builtin");
            macro_rules! cycle {
                ($name:literal) => { cycle!($name) };
            }
            cycle!("recursive");
            read!("last");
            "#,
        );
        let paths = facts.resolve(
            Path::new("/pkg/lib.rs"),
            &Environment::new(),
            &mut crate::dist::pkg::RustSourceEnvironment::default(),
        );
        assert_eq!(
            paths.into_keys().collect::<BTreeSet<_>>(),
            ["outer/first", "inner/second", "outer/third", "outer/last"]
                .into_iter()
                .map(|name| Path::new("/pkg").join(name))
                .collect()
        );
    }

    #[test]
    fn retained_source_facts_resolve_current_environment_and_source_edits() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let source = root.join("lib.rs");
        let a = root.join("a");
        let b = root.join("b");
        std::fs::write(
            &source,
            br#"const DATA: &[u8] = include_bytes!(env!("INPUT"));"#,
        )?;
        std::fs::write(&a, b"one")?;
        std::fs::write(&b, b"two")?;
        let mut index = FactsIndex::new();
        for path in [&a, &b] {
            let mut files = BTreeSet::from([source.clone()]);
            capture(
                &mut files,
                BTreeSet::from([source.clone()]),
                &[("INPUT".into(), path.as_os_str().to_owned())],
                &mut index,
                None,
            )?;
            assert_eq!(files, BTreeSet::from([source.clone(), path.clone()]));
        }
        // The stored syntax is independent of the selected path; a real
        // source edit must replace its facts rather than retain stale inputs.
        std::fs::write(&source, br#"const DATA: &[u8] = include_bytes!("a");"#)?;
        let mut files = BTreeSet::from([source.clone()]);
        let result = capture(
            &mut files,
            BTreeSet::from([source.clone()]),
            &[("INPUT".into(), b.into_os_string())],
            &mut index,
            None,
        )?;
        assert_eq!(files, BTreeSet::from([source, a]));
        assert!(result.environment.literal.is_empty());
        Ok(())
    }
    #[test]
    fn literal_paths_are_distinct_from_compile_time_include_coordinates() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = root.path().join("lib.rs");
        let generated = root.path().join("generated.inc");
        std::fs::write(
            &source,
            r#"
            // env!("CARGO_HOME")
            const COMMENT: &str = "env!(\"RUSTC\")";
            include!(concat!(env!("OUT_DIR"), "/generated.inc"));
            const PATH: &str = concat!(env!(concat!("CARGO_", "MANIFEST_DIR")), "/data");
            const DATA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_PATH"), ".data"));
        "#,
        )?;
        std::fs::write(
            &generated,
            "const TOOL: Option<&str> = option_env!(r#\"RUSTDOC\"#);",
        )?;
        let env = [
            ("OUT_DIR".into(), root.path().as_os_str().to_owned()),
            (
                "CARGO_MANIFEST_PATH".into(),
                root.path().join("Cargo.toml").into_os_string(),
            ),
        ];
        let result = capture(
            &mut BTreeSet::new(),
            BTreeSet::from([source]),
            &env,
            &mut FactsIndex::new(),
            None,
        )?;
        assert_eq!(
            result.environment.literal,
            BTreeSet::from([b"CARGO_MANIFEST_DIR".to_vec(), b"RUSTDOC".to_vec()])
        );
        assert!(result.bytes.contains_key(&generated.canonicalize()?));
        Ok(())
    }
    #[test]
    fn registry_capture_uses_retained_source_and_follows_extensionless_includes() -> Result<()> {
        use crate::build_runtime::{MappedTree, TreeMetadata, TreePath};
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("pkg");
        let mut mapped = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        for (path, bytes) in [
            (
                "pkg/lib.rs",
                br#"include!(concat!(env!("CARGO_MANIFEST_DIR"), "/generated.inc"));"#.as_slice(),
            ),
            (
                "pkg/generated.inc",
                br#"const VALUE: &str = env!("CARGO_MANIFEST_DIR");"#.as_slice(),
            ),
        ] {
            mapped.add_bytes(
                TreePath::new(path.as_bytes().to_vec())?,
                bytes.to_vec(),
                TreeMetadata::compiler_file(0o644),
            )?;
        }
        let tree = mapped.prepare()?;
        let registry = RegistrySource::new(&tree, &root)?;
        let mut inputs = BTreeSet::new();
        let capture = capture(
            &mut inputs,
            BTreeSet::from([root.join("lib.rs")]),
            &[("CARGO_MANIFEST_DIR".into(), root.clone().into_os_string())],
            &mut FactsIndex::new(),
            Some(&registry),
        )?;
        assert!(inputs.is_empty());
        assert!(capture.bytes.is_empty());
        assert!(
            capture
                .environment
                .literal
                .contains(b"CARGO_MANIFEST_DIR".as_slice())
        );
        assert!(
            capture
                .environment
                .coordinates
                .contains(b"CARGO_MANIFEST_DIR".as_slice())
        );
        Ok(())
    }
}
