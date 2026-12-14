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

/// String-valued builtin macro expressions used by include! and path
/// attributes. Keep nonconstant user macros in the explicit input contract.
fn string_expression(tokens: &[TokenTree], environment: &Environment<'_>) -> Option<String> {
    if let [token] = tokens {
        return literal(token);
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
        "env" => {
            let name = literal(arguments.first()?)?;
            environment
                .get(OsStr::new(&name))?
                .to_str()
                .map(str::to_owned)
        }
        "concat" => {
            let mut result = String::new();
            for argument in
                arguments.split(|token| matches!(token, TokenTree::Punct(p) if p.as_char() == ','))
            {
                if !argument.is_empty() {
                    result.push_str(&string_expression(argument, environment)?);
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

fn path_attributes(tokens: TokenStream, bases: &[PathBuf], paths: &mut References) {
    let tokens = tokens.into_iter().collect::<Vec<_>>();
    for window in tokens.windows(3) {
        if let [TokenTree::Ident(name), TokenTree::Punct(eq), value] = window
            && name == "path"
            && eq.as_char() == '='
            && let Some(value) = literal(value)
        {
            for base in bases {
                insert_reference(paths, base.join(&value), true);
            }
        }
    }
    // cfg_attr may contain a conditional path attribute.
    for token in tokens {
        if let TokenTree::Group(group) = token {
            path_attributes(group.stream(), bases, paths);
        }
    }
}

fn references(
    tokens: TokenStream,
    file: &Path,
    module_bases: &[PathBuf],
    environment: &Environment<'_>,
    paths: &mut References,
) {
    let tokens = tokens.into_iter().collect::<Vec<_>>();
    let parent = file.parent().unwrap_or(Path::new("/"));
    let mut index = 0;
    while index < tokens.len() {
        match &tokens[index..] {
            [TokenTree::Punct(hash), TokenTree::Group(attribute), ..]
                if hash.as_char() == '#' && attribute.delimiter() == Delimiter::Bracket =>
            {
                // Both ordinary and inline-module path attributes can use
                // source-relative paths. Only existing referenced files
                // are added; disabled cfg branches need no missing input.
                path_attributes(attribute.stream(), module_bases, paths);
                index += 2;
            }
            [
                TokenTree::Ident(name),
                TokenTree::Punct(bang),
                TokenTree::Group(arguments),
                ..,
            ] if bang.as_char() == '!'
                && matches!(
                    name.to_string().as_str(),
                    "include" | "include_bytes" | "include_str"
                ) =>
            {
                let arguments = arguments.stream().into_iter().collect::<Vec<_>>();
                if let Some(path) = string_expression(first_argument(&arguments), environment) {
                    insert_reference(paths, parent.join(path), name == "include");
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
                for base in module_bases {
                    insert_reference(paths, base.join(format!("{name}.rs")), true);
                    insert_reference(paths, base.join(name).join("mod.rs"), true);
                }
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
                let bases = module_bases
                    .iter()
                    .map(|base| base.join(name))
                    .collect::<Vec<_>>();
                references(body.stream(), file, &bases, environment, paths);
                index += 3;
            }
            [TokenTree::Group(group), ..] => {
                references(group.stream(), file, module_bases, environment, paths);
                index += 1;
            }
            _ => index += 1,
        }
    }
}

fn source_references(
    path: &Path,
    bytes: &[u8],
    environment: &Environment<'_>,
    names: &mut BTreeSet<Vec<u8>>,
) -> References {
    let mut paths = BTreeMap::new();
    if let Ok(source) = std::str::from_utf8(bytes)
        && (source.contains("include")
            || source.contains("path")
            || source.contains("mod")
            || source.contains("env"))
        && let Ok(tokens) = source.parse::<TokenStream>()
        && let Some(parent) = path.parent()
    {
        let mut bases = vec![parent.to_owned()];
        if let Some(stem) = path.file_stem()
            && stem != "mod"
        {
            bases.push(parent.join(stem));
        }
        super::planned_identity::literal_environment_names(tokens.clone(), names);
        references(tokens, path, &bases, environment, &mut paths);
    }
    paths
}

/// Snapshot Rust files that participate in the static package inventory,
/// and close explicit source references to files outside it. The same bytes
/// become ordinary compiler input blobs, avoiding a second source read.
pub(super) struct SourceCapture {
    pub(super) bytes: BTreeMap<PathBuf, Vec<u8>>,
    pub(super) environment: BTreeSet<Vec<u8>>,
}

pub(super) fn capture_shared_sources(
    inputs: &mut BTreeSet<PathBuf>,
    environment: &[(OsString, OsString)],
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
                entry.insert(bytes)
            }
        };
        for (reference, source) in source_references(&path, bytes, &environment, &mut names) {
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
        let captured = capture_shared_sources(
            &mut files,
            &[(
                "CARGO_MANIFEST_DIR".into(),
                root.join("crate").into_os_string(),
            )],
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
}
