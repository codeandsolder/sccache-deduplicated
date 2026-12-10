//! Conservative, syntax-aware inventory of deployed serialization contracts.
//! A changed declaration requires classification; source analysis cannot
//! prove semantic compatibility of arbitrary Rust code.
use anyhow::{Context, Result, ensure};
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use syn::{Attribute, Fields, Item, visit::Visit};

// Remove doc attributes recursively while preserving every other token.
fn without_docs(tokens: TokenStream) -> TokenStream {
    let mut result = TokenStream::new();
    let mut tokens = tokens.into_iter().peekable();
    while let Some(token) = tokens.next() {
        if matches!(&token, TokenTree::Punct(punct) if punct.as_char() == '#')
            && matches!(tokens.peek(), Some(TokenTree::Group(group))
                if group.delimiter() == proc_macro2::Delimiter::Bracket
                    && matches!(group.stream().into_iter().next(), Some(TokenTree::Ident(name)) if name == "doc"))
        {
            tokens.next();
            continue;
        }
        let token = if let TokenTree::Group(group) = token {
            TokenTree::Group(proc_macro2::Group::new(
                group.delimiter(),
                without_docs(group.stream()),
            ))
        } else {
            token
        };
        result.extend([token]);
    }
    result
}

fn identifiers(tokens: TokenStream) -> BTreeSet<String> {
    fn collect(tokens: TokenStream, result: &mut BTreeSet<String>) {
        for token in tokens {
            match token {
                TokenTree::Ident(ident) => {
                    result.insert(ident.to_string());
                }
                TokenTree::Group(group) => collect(group.stream(), result),
                TokenTree::Literal(literal) => {
                    // serde attributes can name a serializer or remote type
                    // using a string-valued Rust path.
                    if let Ok(path) = syn::parse_str::<syn::LitStr>(&literal.to_string())
                        && let Ok(path) = syn::parse_str::<syn::Path>(&path.value())
                    {
                        result.extend(
                            path.segments
                                .iter()
                                .map(|segment| segment.ident.to_string()),
                        );
                    }
                }
                TokenTree::Punct(_) => {}
            }
        }
    }
    let mut result = BTreeSet::new();
    collect(without_docs(tokens), &mut result);
    result
}

fn contains_codec(identifiers: &BTreeSet<String>) -> bool {
    [
        "Serialize",
        "Deserialize",
        "Serializer",
        "Deserializer",
        "DeserializeOwned",
        "serialize",
        "deserialize",
        "serialize_into",
        "deserialize_from",
        "bincode",
        "sccache_binary_codec",
        "TableDefinition",
        "MultimapTableDefinition",
    ]
    .iter()
    .any(|name| identifiers.contains(*name))
}

fn serialization_derive(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        (attr.path().is_ident("derive") || attr.path().is_ident("cfg_attr"))
            && contains_codec(&identifiers(attr.to_token_stream()))
            || attr.path().is_ident("serde")
    })
}

fn test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || (attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Ident>()
                    .is_ok_and(|name| name == "test"))
    })
}

fn schema_attrs(attrs: &[Attribute]) -> String {
    attrs
        .iter()
        .filter(|attr| {
            let path = attr.path();
            path.is_ident("serde")
                || path.is_ident("cfg")
                || path.is_ident("cfg_attr")
                || path.is_ident("repr")
                || (path.is_ident("derive") && serialization_derive(std::slice::from_ref(attr)))
        })
        .map(|attr| {
            if attr.path().is_ident("derive") {
                // Deriving Debug, Clone, etc. does not change serde's layout.
                let ids = identifiers(attr.to_token_stream());
                ["Serialize", "Deserialize"]
                    .iter()
                    .filter(|name| ids.contains(**name))
                    .copied()
                    .collect::<Vec<_>>()
                    .join(",")
            } else {
                attr.to_token_stream().to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn fields_shape(fields: &Fields) -> String {
    let kind = match fields {
        Fields::Named(_) => "named",
        Fields::Unnamed(_) => "tuple",
        Fields::Unit => "unit",
    };
    let fields = fields
        .iter()
        .map(|field| {
            format!(
                "{} {} {}",
                schema_attrs(&field.attrs),
                field.ident.as_ref().map_or_default(ToString::to_string),
                field.ty.to_token_stream()
            )
        })
        .collect::<Vec<_>>();
    format!("{kind} {fields:?}")
}

#[derive(Debug)]
struct Record {
    name: String,
    path: String,
    kind: &'static str,
    shape: String,
    references: BTreeSet<String>,
    seed: bool,
}

struct Inventory {
    path: String,
    scope: Vec<String>,
    codec_source: bool,
    records: Vec<Record>,
}

impl Inventory {
    fn record(
        &mut self,
        kind: &'static str,
        name: String,
        shape: String,
        references: TokenStream,
        seed: bool,
    ) {
        let path = format!("{}::{}", self.path, self.scope.join("::"));
        self.records.push(Record {
            name,
            path,
            kind,
            shape,
            references: identifiers(references),
            seed,
        });
    }

    fn item_tokens(&mut self, kind: &'static str, name: String, tokens: TokenStream, seed: bool) {
        let tokens = without_docs(tokens);
        self.record(kind, name, tokens.to_string(), tokens, seed);
    }

    fn body(
        &mut self,
        kind: &'static str,
        name: String,
        signature: &syn::Signature,
        tokens: TokenStream,
    ) {
        let sensitive = self.codec_source
            || contains_codec(&identifiers(signature.to_token_stream()))
            || matches!(name.as_str(), "codec" | "encoding");
        if sensitive {
            self.item_tokens(kind, name, tokens, true);
        }
    }

    fn codec_call(&mut self, name: String, tokens: TokenStream) {
        self.item_tokens("codec-call", name, tokens, true);
    }
}

impl<'ast> Visit<'ast> for Inventory {
    fn visit_item(&mut self, item: &'ast Item) {
        // Visit all nested declarations, including local serde helper types.
        // Test-only modules and functions do not describe deployed schemas.
        let attrs = match item {
            Item::Const(item) => &item.attrs,
            Item::Enum(item) => &item.attrs,
            Item::Fn(item) => &item.attrs,
            Item::Impl(item) => &item.attrs,
            Item::Macro(item) => &item.attrs,
            Item::Mod(item) => &item.attrs,
            Item::Static(item) => &item.attrs,
            Item::Trait(item) => &item.attrs,
            Item::Struct(item) => &item.attrs,
            Item::Type(item) => &item.attrs,
            Item::Union(item) => &item.attrs,
            _ => {
                syn::visit::visit_item(self, item);
                return;
            }
        };
        if !test_only(attrs) {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        self.scope.push(item.ident.to_string());
        syn::visit::visit_item_mod(self, item);
        self.scope.pop();
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        let name = item.ident.to_string();
        let shape = format!(
            "{} {} {}",
            schema_attrs(&item.attrs),
            item.generics.to_token_stream(),
            fields_shape(&item.fields)
        );
        self.record(
            "struct",
            name,
            shape,
            item.to_token_stream(),
            self.codec_source || serialization_derive(&item.attrs),
        );
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        let variants = item
            .variants
            .iter()
            .map(|variant| {
                format!(
                    "{} {} {} {}",
                    schema_attrs(&variant.attrs),
                    variant.ident,
                    fields_shape(&variant.fields),
                    variant
                        .discriminant
                        .as_ref()
                        .map_or_default(|(_, expr)| expr.to_token_stream().to_string())
                )
            })
            .collect::<Vec<_>>();
        let shape = format!(
            "{} {} {variants:?}",
            schema_attrs(&item.attrs),
            item.generics.to_token_stream()
        );
        self.record(
            "enum",
            item.ident.to_string(),
            shape,
            item.to_token_stream(),
            self.codec_source || serialization_derive(&item.attrs),
        );
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        let shape = format!(
            "{} {} {}",
            schema_attrs(&item.attrs),
            item.generics.to_token_stream(),
            item.ty.to_token_stream()
        );
        self.record(
            "alias",
            item.ident.to_string(),
            shape,
            item.to_token_stream(),
            self.codec_source,
        );
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        let name = item.ident.to_string();
        let selected = self.codec_source
            || name.starts_with("MESH_")
            || ["_MAGIC", "_FORMAT", "_SCHEMA", "_PROTOCOL_VERSION"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
            || contains_codec(&identifiers(item.ty.to_token_stream()));
        let shape = format!(
            "{} {} {}",
            schema_attrs(&item.attrs),
            item.ty.to_token_stream(),
            item.expr.to_token_stream()
        );
        self.record("const", name, shape, item.to_token_stream(), selected);
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        let tokens = item.to_token_stream();
        let sensitive =
            self.codec_source || contains_codec(&identifiers(item.ty.to_token_stream()));
        self.item_tokens("static", item.ident.to_string(), tokens, sensitive);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        if self.codec_source || contains_codec(&identifiers(item.to_token_stream())) {
            self.item_tokens(
                "trait",
                item.ident.to_string(),
                item.to_token_stream(),
                true,
            );
        }
        syn::visit::visit_item_trait(self, item);
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        let name = item
            .ident
            .as_ref()
            .map(ToString::to_string)
            .or_else(|| {
                item.mac
                    .path
                    .segments
                    .last()
                    .map(|segment| segment.ident.to_string())
            })
            .unwrap_or_default();
        let tokens = item.mac.tokens.clone();
        let selected = self.codec_source || contains_codec(&identifiers(tokens.clone()));
        self.record(
            "macro",
            name,
            format!(
                "{} {} {}",
                schema_attrs(&item.attrs),
                item.mac.path.to_token_stream(),
                tokens
            ),
            tokens,
            selected,
        );
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let name = item.sig.ident.to_string();
        self.body("function", name.clone(), &item.sig, item.to_token_stream());
        self.scope.push(name);
        syn::visit::visit_item_fn(self, item);
        self.scope.pop();
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let name = format!(
            "{} {}",
            item.trait_
                .as_ref()
                .map_or_default(|(path, _)| path.to_token_stream().to_string()),
            item.self_ty.to_token_stream()
        );
        self.scope.push(name.clone());
        let serialized = item
            .trait_
            .as_ref()
            .is_some_and(|(path, _)| contains_codec(&identifiers(path.to_token_stream())));
        if serialized {
            self.item_tokens("serializer", name, item.to_token_stream(), true);
        }
        syn::visit::visit_item_impl(self, item);
        self.scope.pop();
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = call.method.to_string();
        if matches!(
            name.as_str(),
            "serialize"
                | "deserialize"
                | "serialize_into"
                | "deserialize_from"
                | "with_fixint_encoding"
                | "with_varint_encoding"
                | "with_little_endian"
                | "with_big_endian"
                | "reject_trailing_bytes"
                | "allow_trailing_bytes"
        ) {
            self.codec_call(name, call.to_token_stream());
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref() {
            let ids = identifiers(path.to_token_stream());
            if [
                "bincode",
                "sccache_binary_codec",
                "serde_json",
                "serde_bytes",
            ]
            .iter()
            .any(|name| ids.contains(*name))
            {
                self.codec_call(path.to_token_stream().to_string(), call.to_token_stream());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if !test_only(&item.attrs) {
            let name = item.sig.ident.to_string();
            self.body("method", name.clone(), &item.sig, item.to_token_stream());
            self.scope.push(name);
            syn::visit::visit_impl_item_fn(self, item);
            self.scope.pop();
        }
    }
}

fn selected_records(records: &[Record]) -> BTreeMap<String, usize> {
    // Resolve referenced aliases and types transitively. Ambiguous names
    // are intentionally conservative rather than guessing Rust resolution.
    let mut by_name = BTreeMap::<&str, Vec<usize>>::new();
    let mut pending = Vec::new();
    for (index, record) in records.iter().enumerate() {
        if matches!(
            record.kind,
            "struct" | "enum" | "alias" | "const" | "macro" | "static"
        ) {
            by_name.entry(&record.name).or_default().push(index);
        }
        if record.seed {
            pending.push(index);
        }
    }
    let mut visited = BTreeSet::new();
    let mut result = BTreeMap::new();
    while let Some(index) = pending.pop() {
        if !visited.insert(index) {
            continue;
        }
        let record = &records[index];
        // Macro definitions and all invocations share a name.
        if record.kind == "macro"
            && let Some(matches) = by_name.get(record.name.as_str())
        {
            pending.extend(matches);
        }
        for reference in &record.references {
            if let Some(matches) = by_name.get(reference.as_str()) {
                pending.extend(matches);
            }
        }
        let identity = blake3::hash(record.shape.as_bytes());
        *result
            .entry(format!(
                "{}\t{}\t{}\t{identity}",
                record.path, record.kind, record.name
            ))
            .or_insert(0) += 1;
    }
    result
}

fn sources(dir: &Path, paths: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if entry.file_type()?.is_dir() {
            if !matches!(
                name.as_ref(),
                "tests" | "test_runtime" | "test_support" | "fixtures"
            ) {
                sources(&path, paths)?;
            }
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && name != "tests.rs"
            && !name.starts_with("test_")
            && !name.ends_with("_test_support.rs")
        {
            paths.push(path);
        }
    }
    Ok(())
}

fn scan(root: &Path) -> Result<BTreeMap<String, usize>> {
    let mut paths = Vec::new();
    sources(&root.join("src"), &mut paths)?;
    for entry in fs::read_dir(root.join("crates"))? {
        let dir = entry?.path().join("src");
        if dir.is_dir() {
            sources(&dir, &mut paths)?;
        }
    }
    paths.sort_unstable();
    let mut records = Vec::new();
    for path in paths {
        let relative = path
            .strip_prefix(root)?
            .to_str()
            .context("non-UTF8 source path")?
            .replace('\\', "/");
        let codec_source = relative.starts_with("crates/binary-codec/src/")
            || relative == "crates/cluster-identity/src/mesh/wire.rs"
            || relative == "crates/build-runtime/src/blob_codec.rs"
            || relative == "crates/build-runtime/src/installation.rs"
            || relative == "crates/build-runtime/src/mapped/installation.rs"
            || relative == "src/protocol.rs";
        let text = fs::read_to_string(&path)?;
        let file = syn::parse_file(&text).with_context(|| format!("parse {relative}"))?;
        if test_only(&file.attrs) {
            continue;
        }
        let mut inventory = Inventory {
            path: relative,
            scope: Vec::new(),
            codec_source,
            records: Vec::new(),
        };
        inventory.visit_file(&file);
        records.extend(inventory.records);
    }
    Ok(selected_records(&records))
}

fn main() -> Result<()> {
    let args = std::env::args_os()
        .skip(1)
        .map(PathBuf::from)
        .collect::<Vec<_>>();
    let [old, new] = args.as_slice() else {
        anyhow::bail!("usage: release-schema PREVIOUS_SOURCE CANDIDATE_SOURCE");
    };
    let old = scan(old)?;
    let new = scan(new)?;
    ensure!(
        !old.is_empty() && !new.is_empty(),
        "empty deployed schema inventory"
    );
    // Stable, multiplicity-aware difference, independent of temporary paths.
    for (side, from, to) in [('-', &old, &new), ('+', &new, &old)] {
        for (record, count) in from {
            for _ in to.get(record).copied().unwrap_or_default()..*count {
                println!("{side}{record}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(source: &str) -> Result<BTreeMap<String, usize>> {
        let file = syn::parse_file(source)?;
        let mut inventory = Inventory {
            path: "src/fixture.rs".into(),
            scope: Vec::new(),
            codec_source: false,
            records: Vec::new(),
        };
        inventory.visit_file(&file);
        Ok(selected_records(&inventory.records))
    }

    #[test]
    fn wire_shapes_include_order_encoding_attributes_and_transitive_aliases() -> Result<()> {
        let source = r"
            type Payload = [u8; WIDTH];
            const WIDTH: usize = 8;
            #[derive(Serialize, Deserialize)]
            enum Packet { Put(Payload), Delete(u32) }
        ";
        let old = snapshot(source)?;
        assert!(!old.is_empty());
        for (before, after) in [
            ("Put(Payload), Delete(u32)", "Delete(u32), Put(Payload)"),
            ("WIDTH: usize = 8", "WIDTH: usize = 9"),
            ("Payload = [u8", "Payload = [u16"),
            ("Put(Payload)", "#[serde(rename = \"write\")] Put(Payload)"),
        ] {
            assert_ne!(old, snapshot(&source.replace(before, after))?, "{before}");
        }
        Ok(())
    }

    #[test]
    fn documentation_non_schema_derives_and_consumer_logic_do_not_change_shape() -> Result<()> {
        let old = r"
            #[derive(Serialize)]
            struct Message { payload: u32 }
            fn send(value: Message) { log(1); codec().serialize(&value); }
        ";
        let new = r"
            /// A changed comment.
            #[derive(Clone, Debug, Serialize)]
            pub struct Message { pub payload: u32 }
            fn send(value: Message) { log(2); codec().serialize(&value); }
            #[cfg(test)] mod tests { #[derive(Serialize)] struct TestOnly(u8); }
        ";
        assert_eq!(snapshot(old)?, snapshot(new)?);
        Ok(())
    }

    #[test]
    fn handwritten_serializers_macros_and_persistent_tables_are_observed() -> Result<()> {
        let source = r#"
            struct Identifier(u32);
            impl Serialize for Identifier {
                fn serialize<S: Serializer>(&self, serializer: S) { serializer.serialize_u32(self.0); }
            }
            macro_rules! wire_type {
                ($name:ident, $ty:ty) => { #[derive(Serialize)] struct $name($ty); }
            }
            wire_type!(Id, u32);
            const RECORDS: TableDefinition<'static, u64, &[u8]> = TableDefinition::new("records");
        "#;
        let old = snapshot(source)?;
        for (before, after) in [
            ("serialize_u32", "serialize_u64"),
            ("Identifier(u32)", "Identifier(u64)"),
            ("wire_type!(Id, u32)", "wire_type!(Id, u64)"),
            (
                "TableDefinition::new(\"records\")",
                "TableDefinition::new(\"records2\")",
            ),
        ] {
            assert_ne!(old, snapshot(&source.replace(before, after))?, "{before}");
        }
        Ok(())
    }

    #[test]
    fn codec_call_site_detects_changed_representation_without_whole_body_hash() -> Result<()> {
        let source = "fn transmit(value: u32) { log(1); codec().serialize(&value); }";
        assert_eq!(
            snapshot(source)?,
            snapshot(&source.replace("log(1)", "log(2)"))?
        );
        assert_ne!(
            snapshot(source)?,
            snapshot(&source.replace("&value", "&(value, value)"))?
        );
        Ok(())
    }
}
