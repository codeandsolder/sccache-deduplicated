//! Select which compiler environment paths are program values, rather than
//! coordinates used only to load an already declared compile-time input.
//! No compiler invocation is needed to recognize literal builtin macros.
use super::{Context, Result};
use proc_macro2::{TokenStream, TokenTree};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

fn path_name(name: &OsStr) -> bool {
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

fn macro_call(tokens: &[TokenTree]) -> Option<(&proc_macro2::Ident, TokenStream)> {
    let [
        TokenTree::Ident(name),
        TokenTree::Punct(bang),
        TokenTree::Group(arguments),
        ..,
    ] = tokens
    else {
        return None;
    };
    (bang.as_char() == '!').then(|| (name, arguments.stream()))
}

fn arguments(tokens: &[TokenTree]) -> impl Iterator<Item = &[TokenTree]> {
    tokens
        .split(|token| matches!(token, TokenTree::Punct(p) if p.as_char() == ','))
        .filter(|arg| !arg.is_empty())
}

fn string_constant(tokens: &[TokenTree]) -> Option<String> {
    if let [TokenTree::Literal(literal)] = tokens {
        return syn::parse_str::<syn::LitStr>(&literal.to_string())
            .ok()
            .map(|value| value.value());
    }
    let (name, arguments_stream) = macro_call(tokens)?;
    if name != "concat" || tokens.len() != 3 {
        return None;
    }
    let tokens = arguments_stream.into_iter().collect::<Vec<_>>();
    arguments(&tokens).map(string_constant).collect()
}

// Only the fully understood, direct builtin path expression is compile-only.
// A user macro can retain its argument as program data, so it is not treated
// as an include expression merely because an include occurs somewhere in it.
fn include_path(tokens: &[TokenTree], environment: &BTreeMap<&OsStr, &OsStr>) -> Option<String> {
    if let Some(value) = string_constant(tokens) {
        return Some(value);
    }
    let (name, args) = macro_call(tokens)?;
    if tokens.len() != 3 {
        return None;
    }
    let args = args.into_iter().collect::<Vec<_>>();
    match name.to_string().as_str() {
        "env" => {
            let name = string_constant(arguments(&args).next()?)?;
            environment
                .get(OsStr::new(&name))?
                .to_str()
                .map(str::to_owned)
        }
        "concat" => arguments(&args)
            .map(|arg| include_path(arg, environment))
            .collect(),
        _ => None,
    }
}

struct Scan<'a> {
    environment: BTreeMap<&'a OsStr, &'a OsStr>,
    literal: HashSet<OsString>,
    includes: BTreeSet<PathBuf>,
    references: BTreeSet<PathBuf>,
}

impl Scan<'_> {
    fn all_paths(&mut self) {
        self.literal.extend(
            self.environment
                .keys()
                .filter(|name| path_name(name))
                .map(|name| (*name).to_owned()),
        );
    }

    fn tokens(&mut self, stream: TokenStream, parent: &Path) {
        let tokens = stream.into_iter().collect::<Vec<_>>();
        let mut i = 0;
        while i < tokens.len() {
            if let Some((name, args)) = macro_call(&tokens[i..]) {
                let args_vec = args.clone().into_iter().collect::<Vec<_>>();
                let builtin =
                    i == 0 || !matches!(&tokens[i - 1], TokenTree::Punct(p) if p.as_char() == ':');
                if builtin
                    && matches!(
                        name.to_string().as_str(),
                        "include" | "include_str" | "include_bytes"
                    )
                    && let Some(path) = arguments(&args_vec)
                        .next()
                        .and_then(|arg| include_path(arg, &self.environment))
                {
                    let path = parent.join(path);
                    if path.is_file() {
                        self.references.insert(path.clone());
                        if name == "include" {
                            self.includes.insert(path);
                        }
                    }
                } else if name == "env" || name == "option_env" {
                    if let Some(name) = arguments(&args_vec).next().and_then(string_constant) {
                        if path_name(OsStr::new(&name)) {
                            self.literal.insert(name.into());
                        }
                    } else {
                        self.all_paths();
                    }
                } else {
                    self.tokens(args, parent);
                }
                i += 3;
            } else {
                if let TokenTree::Group(group) = &tokens[i] {
                    self.tokens(group.stream(), parent);
                }
                i += 1;
            }
        }
    }

    fn source(&mut self, path: &Path, bytes: &[u8]) {
        let Ok(source) = std::str::from_utf8(bytes) else {
            return;
        };
        if !source.contains("env") && !source.contains("include") {
            return;
        }
        match source.parse::<TokenStream>() {
            Ok(tokens) => self.tokens(tokens, path.parent().unwrap_or_else(|| Path::new("/"))),
            Err(_) => self.all_paths(),
        }
    }
}

/// The same source bytes inspected here are supplied to native input capture.
/// Include! may contain Rust code in a file with any extension.
pub(super) struct Capture {
    pub(super) bytes: BTreeMap<PathBuf, Vec<u8>>,
    pub(super) literal: HashSet<OsString>,
    pub(super) references: BTreeSet<PathBuf>,
}

pub(super) fn capture(files: &BTreeSet<PathBuf>, env: &[(OsString, OsString)]) -> Result<Capture> {
    let mut scan = Scan {
        environment: env
            .iter()
            .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
            .collect(),
        literal: HashSet::new(),
        references: BTreeSet::new(),
        includes: files
            .iter()
            .filter(|p| p.extension() == Some(OsStr::new("rs")) && p.is_file())
            .cloned()
            .collect(),
    };
    let mut bytes = BTreeMap::new();
    while let Some(path) = scan.includes.pop_first() {
        if !path.is_file() {
            continue;
        }
        let physical = path.canonicalize()?;
        if bytes.contains_key(&physical) {
            continue;
        }
        let source = std::fs::read(&physical)
            .with_context(|| format!("read declared Rust source {}", path.display()))?;
        scan.source(&path, &source);
        bytes.insert(physical, source);
    }
    Ok(Capture {
        bytes,
        literal: scan.literal,
        references: scan.references,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let result = capture(&BTreeSet::from([source]), &env)?;
        assert_eq!(
            result.literal,
            HashSet::from(["CARGO_MANIFEST_DIR".into(), "RUSTDOC".into()])
        );
        assert!(result.bytes.contains_key(&generated.canonicalize()?));
        Ok(())
    }
}
