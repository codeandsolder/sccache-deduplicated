//! Package-scoped Rust inputs can explicitly reference shared source/data
//! outside their package. Resolve ordinary Rust path syntax from the source
//! snapshot without launching a compiler or recursively inventorying siblings.
use anyhow::{Context, Result};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};
use syn::LitStr;

type Environment<'a> = BTreeMap<&'a OsStr, &'a OsStr>;
type References = BTreeMap<PathBuf, bool>;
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
struct SourceFacts {
    references: Vec<Reference>,
    environment: BTreeSet<Vec<u8>>,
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
        names: &mut BTreeSet<Vec<u8>>,
    ) -> References {
        names.extend(self.environment.iter().cloned());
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
            if let Some(module) = &reference.module {
                for base in &bases {
                    insert_reference(&mut paths, base.join(module).join(&path), reference.source);
                }
            } else {
                insert_reference(&mut paths, parent.join(path), reference.source);
            }
        }
        paths
    }
}

fn insert_reference(paths: &mut References, path: PathBuf, source: bool) {
    paths
        .entry(path)
        .and_modify(|previous| *previous |= source)
        .or_insert(source);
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
        "env" => Some(vec![Segment::Environment(literal(arguments.first()?)?)]),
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

fn references(tokens: TokenStream, module_path: &Path, paths: &mut Vec<Reference>) {
    let tokens = tokens.into_iter().collect::<Vec<_>>();
    let mut index = 0;
    while index < tokens.len() {
        match &tokens[index..] {
            [TokenTree::Punct(hash), TokenTree::Group(attribute), ..]
                if hash.as_char() == '#' && attribute.delimiter() == Delimiter::Bracket =>
            {
                path_attributes(attribute.stream(), module_path, paths);
                index += 2;
            }
            [
                TokenTree::Ident(name),
                TokenTree::Punct(bang),
                TokenTree::Group(arguments),
                ..,
            ] if bang.as_char() == '!'
                && (name == "include" || name == "include_bytes" || name == "include_str") =>
            {
                let arguments = arguments.stream().into_iter().collect::<Vec<_>>();
                if let Some(expression) = string_expression(first_argument(&arguments)) {
                    paths.push(Reference {
                        module: None,
                        expression,
                        source: name == "include",
                    });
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
                paths.push(Reference::literal(module_path, format!("{name}.rs")));
                paths.push(Reference::literal(module_path, format!("{name}/mod.rs")));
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
                references(body.stream(), &module_path.join(name), paths);
                index += 3;
            }
            [TokenTree::Group(group), ..] => {
                references(group.stream(), module_path, paths);
                index += 1;
            }
            _ => index += 1,
        }
    }
}

fn source_facts(bytes: &[u8]) -> SourceFacts {
    let mut facts = SourceFacts::default();
    if let Ok(source) = std::str::from_utf8(bytes)
        && (source.contains("include")
            || source.contains("path")
            || source.contains("mod")
            || source.contains("env"))
        && let Ok(tokens) = source.parse::<TokenStream>()
    {
        super::planned_identity::literal_environment_names(tokens.clone(), &mut facts.environment);
        references(tokens, Path::new(""), &mut facts.references);
    }
    facts
}

/// Snapshot source bytes and their selected environment names. The same
/// digest identifies the lexical facts and the actual CAS input.
pub(super) struct SourceCapture {
    pub(super) bytes: BTreeMap<PathBuf, crate::build_runtime::CapturedBytes>,
    pub(super) environment: BTreeSet<Vec<u8>>,
}

pub(super) fn capture_shared_sources(
    inputs: &mut BTreeSet<PathBuf>,
    environment: &[(OsString, OsString)],
    native: &super::super::native::NativePreparation,
    crate_name: &str,
) -> Result<SourceCapture> {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let key = sccache_binary_codec::encoding()
            .digest(b"rust-source-facts-index-v1\0", &crate_name)?;
        native
            .installed_tree_memo()
            .host_facts()
            .memo_content_index(key, |index: &mut FactsIndex| {
                capture(inputs, environment, index)
            })
    }
    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = (native, crate_name);
        capture(inputs, environment, &mut FactsIndex::new())
    }
}

fn capture(
    inputs: &mut BTreeSet<PathBuf>,
    environment: &[(OsString, OsString)],
    index: &mut FactsIndex,
) -> Result<SourceCapture> {
    let environment = environment
        .iter()
        .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
        .collect();
    let mut pending = inputs
        .iter()
        .filter(|path| path.extension() == Some(OsStr::new("rs")) && path.is_file())
        .cloned()
        .collect::<Vec<_>>();
    let mut captured = BTreeMap::new();
    let mut scanned = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut used = BTreeSet::new();
    while let Some(path) = pending.pop() {
        let physical = path.canonicalize()?;
        if !scanned.insert(path.clone()) {
            continue;
        }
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
        let facts = index
            .entry(id)
            .or_insert_with(|| source_facts(bytes.bytes()));
        for (reference, source) in facts.resolve(&path, &environment, &mut names) {
            if reference.is_file() {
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut files = BTreeSet::from([root.join("crate/src/lib.rs")]);
        let captured = capture(
            &mut files,
            &[(
                "CARGO_MANIFEST_DIR".into(),
                root.join("crate").into_os_string(),
            )],
            &mut FactsIndex::new(),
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
        assert!(
            captured
                .environment
                .contains(b"CARGO_MANIFEST_DIR".as_slice())
        );
        Ok(())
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
                &[("INPUT".into(), path.as_os_str().to_owned())],
                &mut index,
            )?;
            assert_eq!(files, BTreeSet::from([source.clone(), path.clone()]));
        }
        // The stored syntax is independent of the selected path; a real
        // source edit must replace its facts rather than retain stale inputs.
        std::fs::write(&source, br#"const DATA: &[u8] = include_bytes!("a");"#)?;
        let mut files = BTreeSet::from([source.clone()]);
        let result = capture(
            &mut files,
            &[("INPUT".into(), b.into_os_string())],
            &mut index,
        )?;
        assert_eq!(files, BTreeSet::from([source, a]));
        assert!(result.environment.is_empty());
        Ok(())
    }
}
