//! Header-aware C capability analysis. The preprocessing environment is
//! explicitly supplied by the caller; an unresolved directive never certifies
//! a complete header inventory.
use crate::c_type::CType;
use crate::namespace::{HostNamespace, Lookup, Namespace, ObservedNamespace};
use std::sync::Arc;
pub mod artifact;
use crate::{
    Language, Macro, Profile, State, TypeLayout,
    expr::{Evaluator, Value},
    named_children, parse, syntax, text,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use tree_sitter::Node;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct HeaderConfig {
    /// Names proven absent at the start of this preprocessing session.
    pub initially_undefined: BTreeSet<String>,
    /// Complete initial macro environment, not merely a list of common macros.
    pub complete_predefines: bool,
    #[serde(default)]
    pub strict: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct HeaderReport {
    pub files: Vec<PathBuf>,
    pub unresolved: Vec<String>,
    pub syntax_errors: usize,
    pub syntax_issues: Vec<String>,
    pub declarations: usize,
    pub types: usize,
    pub aggregates: usize,
    pub decision: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preprocessed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<crate::runtime::RuntimeOutput>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub preprocessing_errors: Vec<String>,
}

#[derive(Clone, Debug, Default)]
struct Aggregate {
    fields: BTreeMap<String, String>,
    layout: Option<TypeLayout>,
    complete: bool,
    fields_complete: bool,
}

#[derive(Clone, Debug, Default)]
struct Index {
    names: BTreeSet<String>,
    typedefs: BTreeMap<String, String>,
    aggregates: BTreeMap<String, Aggregate>,
    variables: BTreeMap<String, String>,
    signatures: BTreeMap<String, CType>,
    type_aliases: BTreeMap<String, CType>,
    callable: BTreeMap<String, bool>,
    addressable: BTreeMap<String, bool>,
    header_emission_unknown: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SearchSlot {
    Current,
    Quote(usize),
    Include(usize),
    Absolute,
}

#[derive(Clone)]
struct ResolvedHeader {
    spelling: PathBuf,
    canonical: PathBuf,
    contents: Arc<str>,
    slot: SearchSlot,
}

enum HeaderResolution {
    Found(ResolvedHeader),
    Missing,
    Unknown,
}

impl HeaderResolution {
    const fn available(&self) -> Option<bool> {
        match self {
            Self::Found(_) => Some(true),
            Self::Missing => Some(false),
            Self::Unknown => None,
        }
    }
}

struct Scan<'a> {
    profile: &'a Profile,
    state: State,
    language: Language,
    report: HeaderReport,
    stack: Vec<ResolvedHeader>,
    namespace: ObservedNamespace<'a>,
    root_source: Option<PathBuf>,
    processed_bytes: usize,
    once: BTreeSet<PathBuf>,
    index: Index,
    emit: Option<String>,
}

fn identifier_prefix(s: &str) -> &str {
    let n = s
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    &s[..n]
}

fn directive_arg(source: &str, d: &syntax::Directive) -> String {
    let raw = source[d.start..d.end]
        .replace("\\\r\n", "")
        .replace("\\\n", "");
    let after_hash = raw.trim_start_matches('#').trim_start();
    let argument = after_hash.strip_prefix(&d.name).unwrap_or("");
    syntax::strip_comments(argument).trim().to_owned()
}

const fn and(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}
struct Frame {
    parent: Option<bool>,
    remaining: Option<bool>,
}

fn decl_name(node: Node<'_>, source: &str) -> Option<String> {
    if node.is_missing() {
        return None;
    }
    if matches!(
        node.kind(),
        "identifier" | "field_identifier" | "type_identifier" | "primitive_type"
    ) {
        return Some(text(node, source).into());
    }
    if let Some(inner) = node.child_by_field_name("declarator") {
        return decl_name(inner, source);
    }
    if matches!(
        node.kind(),
        "parenthesized_declarator" | "parenthesized_expression"
    ) {
        return decl_name(node.named_child(0)?, source);
    }
    None
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    named_children(node)
        .into_iter()
        .filter(|n| n.kind() != "comment")
}

fn tag_name(node: Node<'_>, source: &str) -> Option<String> {
    let kind = match node.kind() {
        "struct_specifier" => "struct",
        "union_specifier" => "union",
        "enum_specifier" => "enum",
        _ => return None,
    };
    let name = text(node.child_by_field_name("name")?, source);
    Some(format!("{kind} {name}"))
}

fn normalize_type(s: &str) -> String {
    crate::c_type::canonical_specifiers(s)
}

impl Index {
    fn canonical(&self, name: &str) -> String {
        let mut current = name;
        let mut seen = BTreeSet::new();
        while let Some(next) = self.typedefs.get(current) {
            if !seen.insert(current) {
                break;
            }
            current = next;
        }
        current.into()
    }

    fn complete_type(&self, name: &str, state: &State) -> Option<bool> {
        let name = self.canonical(name);
        if state.types.contains_key(&name) || self.aggregates.get(&name).is_some_and(|a| a.complete)
        {
            Some(true)
        } else if self.aggregates.contains_key(&name) {
            Some(false)
        } else {
            None
        }
    }

    fn field(&self, ty: &str, name: &str) -> Option<String> {
        self.aggregates
            .get(&self.canonical(ty))?
            .fields
            .get(name)
            .cloned()
    }
}

impl<'a> Scan<'a> {
    fn new(profile: &'a Profile, config: &HeaderConfig, language: Language) -> Self {
        Self::with_namespace(profile, config, language, &HostNamespace, None)
    }

    fn with_namespace(
        profile: &'a Profile,
        config: &HeaderConfig,
        language: Language,
        namespace: &'a dyn Namespace,
        root_source: Option<PathBuf>,
    ) -> Self {
        let mut state = State::new(profile);
        for name in &config.initially_undefined {
            state.macros.entry(name.clone()).or_insert(Macro::Undefined);
        }
        state.missing_macros_known = config.complete_predefines;
        state.strict_expansion = config.strict;
        Self {
            profile,
            state,
            language,
            report: HeaderReport::default(),
            stack: Vec::new(),
            namespace: ObservedNamespace::new(namespace),
            root_source,
            processed_bytes: 0,
            once: BTreeSet::new(),
            index: Index::default(),
            emit: None,
        }
    }

    fn preinclude(&mut self) {
        for name in self.profile.implicit_headers.clone() {
            self.include(&format!("<{name}>"), false, None);
        }
    }

    fn problem(&mut self, message: impl Into<String>) {
        let message = message.into();
        if self.report.unresolved.len() < 64 && !self.report.unresolved.contains(&message) {
            self.report.unresolved.push(message);
        }
    }

    fn condition(&self, kind: &str, arg: &str) -> Option<bool> {
        if matches!(kind, "ifdef" | "ifndef" | "elifdef" | "elifndef") {
            let name = identifier_prefix(arg);
            if name.is_empty() {
                return None;
            }
            return self.state.defined(name, self.profile).map(|v| {
                if matches!(kind, "ifndef" | "elifndef") {
                    !v
                } else {
                    v
                }
            });
        }
        let current = self
            .stack
            .last()
            .map(|h| h.spelling.as_path())
            .or(self.root_source.as_deref());
        let lookup =
            |name: &str, quoted, next| self.resolve(name, quoted, next, current).available();
        let evaluator = Evaluator {
            profile: self.profile,
            state: &self.state,
            language: self.language,
            header_lookup: Some(&lookup),
        };
        let wrapper = format!("#if {arg}\n#endif\n");
        let input = syntax::parser_input(&wrapper)?;
        let direct = parse(self.language, input.as_ref()).and_then(|tree| {
            let condition = tree
                .root_node()
                .named_child(0)?
                .child_by_field_name("condition")?;
            if condition.has_error() {
                None
            } else {
                evaluator.eval(condition, &wrapper, true).map(Value::truth)
            }
        });
        direct.or_else(|| evaluator.preprocessor_truth(arg))
    }

    fn resolve(
        &self,
        name: &str,
        quoted: bool,
        next: bool,
        current: Option<&Path>,
    ) -> HeaderResolution {
        let path = Path::new(name);
        let mut roots = Vec::new();
        if path.is_absolute() {
            if next {
                return HeaderResolution::Unknown;
            }
            roots.push((SearchSlot::Absolute, path.to_owned()));
        } else {
            if quoted
                && !next
                && let Some(dir) = current.and_then(Path::parent)
            {
                roots.push((SearchSlot::Current, dir.join(path)));
            }
            // include_next continues after the exact root that supplied the
            // enclosing file, not after a heuristic prefix match.
            if quoted || next {
                roots.extend(
                    self.profile
                        .quote_dirs
                        .iter()
                        .enumerate()
                        .map(|(i, root)| (SearchSlot::Quote(i), root.join(path))),
                );
            }
            roots.extend(
                self.profile
                    .include_dirs
                    .iter()
                    .enumerate()
                    .map(|(i, root)| (SearchSlot::Include(i), root.join(path))),
            );
        }
        let start = if next {
            let Some(frame) = self.stack.last() else {
                return HeaderResolution::Unknown;
            };
            if !matches!(frame.slot, SearchSlot::Quote(_) | SearchSlot::Include(_)) {
                return HeaderResolution::Unknown;
            }
            let Some(position) = roots.iter().position(|(slot, _)| *slot == frame.slot) else {
                return HeaderResolution::Unknown;
            };
            position + 1
        } else {
            0
        };
        for (slot, spelling) in roots.into_iter().skip(start) {
            match self.namespace.lookup(&spelling) {
                Lookup::Missing => {}
                Lookup::Unknown => return HeaderResolution::Unknown,
                Lookup::File {
                    canonical,
                    contents,
                } => {
                    return HeaderResolution::Found(ResolvedHeader {
                        spelling,
                        canonical,
                        contents,
                        slot,
                    });
                }
            }
        }
        if self.profile.include_dirs_complete {
            HeaderResolution::Missing
        } else {
            HeaderResolution::Unknown
        }
    }

    fn define(&mut self, arg: &str, uncertain: bool) {
        let name = identifier_prefix(arg);
        if name.is_empty() {
            self.problem("invalid macro definition");
            return;
        }
        let rest = &arg[name.len()..];
        let value = if uncertain {
            Macro::Unknown
        } else if rest.starts_with('(') {
            let function = syntax::function_macro(rest);
            if function.is_none() {
                self.report
                    .preprocessing_errors
                    .push(format!("invalid macro parameter list: {name}"));
            }
            Macro::Function(function)
        } else {
            Macro::Object(rest.trim().into())
        };
        if self.state.strict_expansion
            && self
                .state
                .macros
                .get(name)
                .is_some_and(|old| !matches!(old, Macro::Undefined) && old != &value)
        {
            self.problem(format!("macro redefinition: {name}"));
        }
        self.state.macros.insert(name.into(), value);
    }

    fn include(&mut self, arg: &str, next: bool, current: Option<&Path>) {
        let expanded = if arg.starts_with('<') || arg.starts_with('"') {
            arg.to_owned()
        } else {
            syntax::expand_code(arg, &self.state)
        };
        let arg = expanded.trim();
        let (name, quoted) =
            if let Some(s) = arg.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                (s, true)
            } else if let Some(s) = arg.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
                (s, false)
            } else {
                self.problem(format!("unresolved include operand: {arg}"));
                return;
            };
        let HeaderResolution::Found(header) = self.resolve(name, quoted, next, current) else {
            self.problem(format!("unresolved header: {name}"));
            return;
        };
        if self.once.contains(&header.canonical) {
            return;
        }
        if self.stack.len() >= 64 {
            self.problem(format!("include depth: {name}"));
            return;
        }
        // A guarded recursive inclusion is legal; let its guard suppress it.
        if self
            .stack
            .iter()
            .filter(|h| h.canonical == header.canonical)
            .count()
            >= 2
        {
            self.problem(format!("include cycle: {name}"));
            return;
        }
        if !self.report.files.contains(&header.canonical) {
            self.report.files.push(header.canonical.clone());
        }
        let source = Arc::clone(&header.contents);
        let spelling = header.spelling.clone();
        self.stack.push(header);
        let code = self.preprocess(&source, Some(&spelling));
        self.index_code(&code);
        self.stack.pop();
    }

    fn active_directive(
        &mut self,
        name: &str,
        arg: String,
        activity: Option<bool>,
        current: Option<&Path>,
        output: &str,
    ) {
        if activity == Some(false) {
            return;
        }
        match name {
            "define" => self.define(&arg, activity.is_none()),
            "undef" => {
                let name = identifier_prefix(&arg);
                if self.state.strict_expansion
                    && (name.is_empty()
                        || !arg[name.len()..].trim().is_empty()
                        || matches!(name, "__STDC__" | "__STDC_VERSION__" | "__STDC_HOSTED__"))
                {
                    self.problem(format!("unmodelled undef: {arg}"));
                }
                self.state.macros.insert(
                    name.into(),
                    if activity.is_none() {
                        Macro::Unknown
                    } else {
                        Macro::Undefined
                    },
                );
            }
            "include" | "include_next" if activity == Some(true) => {
                if self.state.strict_expansion && self.stack.is_empty() && !output.trim().is_empty()
                {
                    self.problem("include after active source tokens");
                } else {
                    self.include(&arg, name == "include_next", current);
                }
            }
            "include" | "include_next" => self.problem(format!("conditional include: {arg}")),
            "error" if activity == Some(true) => self.report.preprocessing_errors.push(arg),
            "error" => self.problem(format!("conditional preprocessor error: {arg}")),
            "pragma" if activity == Some(true) && arg == "once" => {
                if let Some(header) = self.stack.last() {
                    self.once.insert(header.canonical.clone());
                }
            }
            "pragma" if arg.starts_with("pack") => {
                self.problem(format!("packing directive: {arg}"));
            }
            "pragma" | "line" | "warning" if self.state.strict_expansion => {
                self.problem(format!("unmodelled directive {name}: {arg}"));
            }
            "pragma" | "line" | "warning" | "" => {}
            _ => self.problem(format!("directive {name}: {arg}")),
        }
    }

    fn preprocess(&mut self, source: &str, current: Option<&Path>) -> String {
        self.processed_bytes = self.processed_bytes.saturating_add(source.len());
        if self.processed_bytes > 16 * 1024 * 1024 {
            self.problem("preprocessing input budget exceeded");
            return String::new();
        }
        let source = syntax::preprocessing_text(source);
        let source = source.as_str();
        let mut out = String::new();
        let mut activity = Some(true);
        let mut frames = Vec::new();
        let mut cursor = 0;
        for d in syntax::directives(source) {
            if activity == Some(true) {
                let expanded = syntax::expand_code(&source[cursor..d.start], &self.state);
                out.push_str(&expanded);
                if let Some(emit) = &mut self.emit {
                    emit.push_str(&expanded);
                }
            }
            out.push('\n');
            if let Some(emit) = &mut self.emit {
                emit.push('\n');
            }
            cursor = d.end;
            let arg = directive_arg(source, &d);
            match d.name.as_str() {
                "if" | "ifdef" | "ifndef" => {
                    let condition = if activity == Some(false) {
                        Some(false)
                    } else {
                        self.condition(&d.name, &arg)
                    };
                    if condition.is_none() && activity != Some(false) {
                        self.problem(format!("condition: {arg}"));
                    }
                    frames.push(Frame {
                        parent: activity,
                        remaining: and(activity, condition.map(|value| !value)),
                    });
                    activity = and(activity, condition);
                }
                "elif" | "elifdef" | "elifndef" => {
                    let Some(frame) = frames.last_mut() else {
                        self.problem("unmatched elif");
                        continue;
                    };
                    let condition = if frame.remaining == Some(false) {
                        Some(false)
                    } else {
                        self.condition(&d.name, &arg)
                    };
                    if condition.is_none() && frame.remaining != Some(false) {
                        self.problem(format!("condition: {arg}"));
                    }
                    activity = and(frame.remaining, condition);
                    frame.remaining = and(frame.remaining, condition.map(|value| !value));
                }
                "else" => {
                    let Some(frame) = frames.last_mut() else {
                        self.problem("unmatched else");
                        continue;
                    };
                    activity = frame.remaining;
                    frame.remaining = Some(false);
                }
                "endif" => {
                    if let Some(frame) = frames.pop() {
                        activity = frame.parent;
                    } else {
                        self.problem("unmatched endif");
                    }
                }
                _ => self.active_directive(&d.name, arg, activity, current, &out),
            }
        }
        if activity == Some(true) {
            let expanded = syntax::expand_code(&source[cursor..], &self.state);
            out.push_str(&expanded);
            if let Some(emit) = &mut self.emit {
                emit.push_str(&expanded);
            }
        }
        if !frames.is_empty() {
            self.problem("unterminated conditional");
        }
        out
    }

    fn layout(&self, ty: &str) -> Option<TypeLayout> {
        let canonical = self.index.canonical(ty);
        self.state
            .type_layout(&canonical)
            .or_else(|| self.index.aggregates.get(&canonical)?.layout)
    }

    fn type_name(&mut self, node: Node<'_>, source: &str) -> String {
        if matches!(
            node.kind(),
            "struct_specifier" | "union_specifier" | "enum_specifier"
        ) {
            let name = tag_name(node, source).unwrap_or_else(|| {
                format!(
                    "<anonymous:{}:{}>",
                    self.report.files.len(),
                    node.start_byte()
                )
            });
            if let Some(body) = node.child_by_field_name("body") {
                if node.kind() == "enum_specifier" {
                    for enumerator in children(body) {
                        if let Some(name) = enumerator.child_by_field_name("name") {
                            self.index.names.insert(text(name, source).into());
                        }
                    }
                    // Ordinary C enums use int-sized representation unless
                    // enumerators or compiler flags require a different type.
                    let layout = self.state.types.get("int").copied();
                    self.index.aggregates.insert(
                        name.clone(),
                        Aggregate {
                            complete: true,
                            fields: BTreeMap::new(),
                            layout,
                            fields_complete: true,
                        },
                    );
                } else {
                    self.aggregate(&name, node, body, source);
                }
            } else {
                self.index.aggregates.entry(name.clone()).or_default();
            }
            name
        } else {
            normalize_type(text(node, source))
        }
    }

    fn declarator_type(
        &self,
        decl: Node<'_>,
        base: &str,
        source: &str,
    ) -> (String, Option<TypeLayout>) {
        let mut current = decl;
        let mut ty = base.to_owned();
        let mut layout = self.layout(base);
        loop {
            match current.kind() {
                "pointer_declarator" | "abstract_pointer_declarator" => {
                    ty.push_str(" *");
                    layout = self.profile.pointer;
                }
                "array_declarator" | "abstract_array_declarator" => {
                    let n = current
                        .child_by_field_name("size")
                        .and_then(|n| {
                            Evaluator {
                                profile: self.profile,
                                state: &self.state,
                                language: self.language,
                                header_lookup: None,
                            }
                            .eval(n, source, false)
                        })
                        .and_then(Value::nonnegative)
                        .and_then(|n| u32::try_from(n).ok());
                    ty.push_str("[]");
                    layout = layout.and_then(|l| {
                        Some(TypeLayout {
                            size: l.size.checked_mul(n?)?,
                            align: l.align,
                            signed: None,
                            rank: 0,
                        })
                    });
                }
                "function_declarator" | "abstract_function_declarator" => {
                    ty.push_str("()");
                    layout = None;
                }
                _ => {}
            }
            if let Some(inner) = current.child_by_field_name("declarator") {
                current = inner;
            } else if current.kind() == "parenthesized_declarator" {
                if let Some(inner) = current.named_child(0) {
                    current = inner;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        (ty, layout)
    }

    fn aggregate(&mut self, name: &str, node: Node<'_>, body: Node<'_>, source: &str) {
        let mut fields = BTreeMap::new();
        let mut fields_complete = true;
        let mut size = Some(0u32);
        let mut align = 1u32;
        let union = node.kind() == "union_specifier";
        let annotated = children(node).any(|n| n.kind().contains("attribute"));
        for field in children(body) {
            if field.kind() != "field_declaration" {
                size = None;
                fields_complete = false;
                continue;
            }
            let Some(base) = field.child_by_field_name("type") else {
                size = None;
                continue;
            };
            let base = self.type_name(base, source);
            let mut cursor = field.walk();
            let decls: Vec<_> = field
                .children_by_field_name("declarator", &mut cursor)
                .collect();
            if decls.is_empty() {
                fields_complete = false;
            }
            if decls.is_empty()
                || children(field)
                    .any(|n| n.kind().contains("attribute") || n.kind().contains("bitfield"))
            {
                size = None;
            }
            for decl in decls {
                let (ty, layout) = self.declarator_type(decl, &base, source);
                if let Some(field_name) = decl_name(decl, source) {
                    fields.insert(field_name, ty);
                }
                if let Some(l) = layout {
                    if l.align == 0 {
                        size = None;
                        continue;
                    }
                    align = align.max(l.align);
                    size = size.and_then(|s| {
                        if union {
                            Some(s.max(l.size))
                        } else {
                            round_up(s, l.align)?.checked_add(l.size)
                        }
                    });
                } else {
                    size = None;
                }
            }
        }
        let layout = if annotated {
            None
        } else {
            size.and_then(|s| {
                Some(TypeLayout {
                    size: round_up(s, align)?,
                    align,
                    signed: None,
                    rank: 0,
                })
            })
        };
        if let Some(layout) = layout {
            self.state.types.insert(name.into(), layout);
        }
        self.index.aggregates.insert(
            name.into(),
            Aggregate {
                fields,
                layout,
                complete: true,
                fields_complete,
            },
        );
    }

    fn index_node(&mut self, node: Node<'_>, source: &str) {
        match node.kind() {
            "translation_unit" | "linkage_specification" | "declaration_list" => {
                for child in children(node) {
                    self.index_node(child, source);
                }
            }
            "struct_specifier" | "union_specifier" | "enum_specifier" => {
                self.type_name(node, source);
            }
            "declaration" | "type_definition" | "function_definition" => {
                let Some(base_node) = node.child_by_field_name("type") else {
                    return;
                };
                let base = self.type_name(base_node, source);
                let mut cursor = node.walk();
                for decl in node.children_by_field_name("declarator", &mut cursor) {
                    let Some(name) = decl_name(decl, source) else {
                        continue;
                    };
                    let (ty, layout) = self.declarator_type(decl, &base, source);
                    let signature = CType::from_base(base_node, node, source)
                        .and_then(|ty| ty.declarator(decl, source));
                    if node.kind() == "type_definition" {
                        if let Some(signature) = signature {
                            self.index.type_aliases.insert(name.clone(), signature);
                        }
                        self.index.typedefs.insert(name.clone(), ty);
                        if let Some(layout) = layout {
                            self.state.types.insert(name, layout);
                        }
                    } else {
                        self.index.names.insert(name.clone());
                        let is_function = signature
                            .as_ref()
                            .is_some_and(|ty| matches!(ty, CType::Function { .. }));
                        let is_static = children(node).any(|n| {
                            n.kind() == "storage_class_specifier" && text(n, source) == "static"
                        });
                        let is_extern = children(node).any(|n| {
                            n.kind() == "storage_class_specifier" && text(n, source) == "extern"
                        });
                        if !self.stack.is_empty()
                            && if node.kind() == "function_definition" {
                                !is_static
                            } else {
                                !(is_function
                                    || is_extern
                                    || decl.kind() == "function_declarator"
                                        && decl
                                            .child_by_field_name("declarator")
                                            .is_some_and(|d| d.kind() == "identifier"))
                            }
                        {
                            self.index.header_emission_unknown = true;
                        }
                        let callable = is_function
                            && node.kind() != "function_definition"
                            && !is_static
                            && artifact::ordinary_call(node, source);
                        let addressable = !is_static
                            && node.kind() != "function_definition"
                            && artifact::ordinary_call(node, source)
                            && !children(node).any(|n| {
                                n.kind() == "storage_class_specifier"
                                    && !matches!(text(n, source), "extern")
                            });
                        self.index
                            .addressable
                            .entry(name.clone())
                            .and_modify(|previous| *previous &= addressable)
                            .or_insert(addressable);
                        self.index
                            .callable
                            .entry(name.clone())
                            .and_modify(|previous| *previous &= callable)
                            .or_insert(callable);
                        if let Some(signature) = signature {
                            self.index.signatures.insert(name.clone(), signature);
                        }
                        self.index.variables.insert(name, ty);
                    }
                }
            }
            _ => {}
        }
    }

    fn index_code(&mut self, source: &str) {
        if source.trim().is_empty() {
            return;
        }
        let source = syntax::canonical_gnu_tokens(source);
        let Some(tree) = parse(self.language, &source) else {
            self.problem("header parse cancelled");
            return;
        };
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            if node.is_missing()
                && node.kind() == "field_identifier"
                && node.parent().is_some_and(|p| {
                    p.kind() == "field_declaration"
                        && children(p).any(|n| n.kind() == "bitfield_clause")
                })
            {
                // Tree-sitter's C grammar inserts a missing field name for a
                // valid unnamed bit-field. This is not a compiler error.
                continue;
            }
            if node.is_missing() || node.is_error() {
                self.report.syntax_errors += 1;
                if self.report.syntax_issues.len() < 12 {
                    let context = node.parent().unwrap_or(node);
                    let snippet = text(context, &source).chars().take(180).collect::<String>();
                    let path = self
                        .stack
                        .last()
                        .map_or_else(String::new, |p| p.canonical.display().to_string());
                    let kind = node.kind();
                    self.report
                        .syntax_issues
                        .push(format!("{path}: {kind}: {snippet}"));
                }
            }
            let mut cursor = node.walk();
            pending.extend(node.children(&mut cursor));
        }
        self.index_node(tree.root_node(), &source);
    }
}

fn round_up(n: u32, alignment: u32) -> Option<u32> {
    if alignment == 0 {
        return None;
    }
    n.checked_add(alignment - 1)
        .map(|n| n / alignment * alignment)
}

pub(crate) fn scan_headers(
    source: &str,
    language: Language,
    profile: &Profile,
    config: &HeaderConfig,
    mode: crate::Mode,
) -> HeaderReport {
    let mut scan = Scan::new(profile, config, language);
    if mode == crate::Mode::Preprocess {
        scan.emit = Some(String::new());
    }
    scan.preinclude();
    let active = scan.preprocess(source, None);
    scan.report.declarations = scan.index.names.len();
    scan.report.types = scan.index.typedefs.len();
    scan.report.aggregates = scan.index.aggregates.len();
    if matches!(mode, crate::Mode::Link | crate::Mode::Run)
        && scan.inventory_complete()
        && scan.report.preprocessing_errors.is_empty()
    {
        // Runtime prediction is independent of link/artifact availability.
        // printf must actually have a declaration in the included headers.
        if let Some(tree) = parse(language, &active)
            && !tree.root_node().has_error()
            && let Some(runtime) = crate::runtime::evaluate_main(
                tree.root_node(),
                &active,
                profile,
                &scan.state,
                language,
            )
            && (runtime.stdout.is_empty() || scan.index.names.contains("printf"))
        {
            scan.report.runtime = Some(runtime);
        }
    }
    scan.report.decision = if !scan.report.preprocessing_errors.is_empty() {
        Some(false)
    } else if mode == crate::Mode::Preprocess {
        if scan.report.unresolved.is_empty() {
            scan.report.preprocessed = scan.emit.take();
            Some(true)
        } else {
            None
        }
    } else {
        scan.query(&active)
    };
    scan.report
}
#[derive(Clone, Debug)]
struct Local {
    ty: String,
    array_len: Option<u128>,
}

impl Scan<'_> {
    const fn inventory_complete(&self) -> bool {
        self.report.unresolved.is_empty()
            && self.report.syntax_errors == 0
            && self.namespace.complete()
            && !self.state.expansion_failed.get()
    }

    fn unknown_or_absent(&self) -> Option<bool> {
        self.inventory_complete().then_some(false)
    }

    fn type_exists(&self, ty: &str, complete: bool) -> Option<bool> {
        if ty == "void" {
            return Some(!complete);
        }
        if ty.ends_with(" *") {
            return Some(true);
        }
        if self.index.typedefs.contains_key(ty) {
            let canonical = self.index.canonical(ty);
            if canonical.ends_with(" *")
                || canonical.ends_with(" *()")
                || canonical.ends_with("() *")
            {
                return Some(true);
            }
            if canonical == ty {
                return None;
            }
            return self
                .index
                .complete_type(ty, &self.state)
                .or_else(|| self.state.types.contains_key(ty).then_some(true))
                .or_else(|| {
                    if complete {
                        self.unknown_or_absent()
                    } else {
                        Some(true)
                    }
                });
        }
        if let Some(aggregate) = self.index.aggregates.get(ty) {
            return if !complete || aggregate.complete {
                Some(true)
            } else {
                self.unknown_or_absent()
            };
        }
        if matches!(
            ty,
            "char"
                | "signed char"
                | "unsigned char"
                | "short"
                | "short int"
                | "signed short"
                | "signed short int"
                | "unsigned short"
                | "unsigned short int"
                | "int"
                | "signed"
                | "signed int"
                | "unsigned"
                | "unsigned int"
                | "long"
                | "long int"
                | "signed long"
                | "signed long int"
                | "unsigned long"
                | "unsigned long int"
                | "long long"
                | "long long int"
                | "signed long long"
                | "signed long long int"
                | "unsigned long long"
                | "unsigned long long int"
                | "float"
                | "double"
                | "long double"
                | "_Bool"
                | "__int128"
                | "unsigned __int128"
        ) {
            return Some(self.state.types.contains_key(ty));
        }
        if !complete && (ty.starts_with("struct ") || ty.starts_with("union ")) {
            // An incomplete tag can be introduced by a pointer declaration.
            return Some(true);
        }
        self.unknown_or_absent()
    }

    fn name_exists(
        &self,
        name: &str,
        locals: &BTreeMap<String, Local>,
        allow_typedef: bool,
    ) -> Option<bool> {
        if locals.contains_key(name)
            || self.index.names.contains(name)
            || (allow_typedef && self.index.typedefs.contains_key(name))
        {
            return Some(true);
        }
        // Macro names that expand to themselves (usually enum constants) do
        // not create a C identifier. A function-like macro without a call
        // also does not create one.
        self.unknown_or_absent()
    }

    fn descriptor(node: Node<'_>, source: &str) -> Option<(String, bool)> {
        let base = node.child_by_field_name("type")?;
        let name = tag_name(base, source).unwrap_or_else(|| normalize_type(text(base, source)));
        if let Some(decl) = node.child_by_field_name("declarator") {
            if decl.kind() == "abstract_pointer_declarator" {
                Some((name, true))
            } else {
                None
            }
        } else {
            Some((name, false))
        }
    }

    fn expr_type(
        &self,
        node: Node<'_>,
        source: &str,
        locals: &BTreeMap<String, Local>,
    ) -> Option<String> {
        match node.kind() {
            "identifier" => {
                let name = text(node, source);
                locals
                    .get(name)
                    .map(|local| local.ty.clone())
                    .or_else(|| self.index.variables.get(name).cloned())
            }
            "parenthesized_expression" => self.expr_type(node.named_child(0)?, source, locals),
            "field_expression" => {
                let parent =
                    self.expr_type(node.child_by_field_name("argument")?, source, locals)?;
                let field = text(node.child_by_field_name("field")?, source);
                let pointer = node
                    .child_by_field_name("operator")
                    .is_some_and(|op| text(op, source) == "->");
                let parent = if pointer {
                    parent.strip_suffix(" *")?
                } else {
                    &parent
                };
                self.index.field(parent, field)
            }
            "subscript_expression" => {
                let ty = self.expr_type(node.child_by_field_name("argument")?, source, locals)?;
                Some(ty.strip_suffix("[]")?.to_owned())
            }
            _ => None,
        }
    }

    fn check_layout_expression(
        &self,
        node: Node<'_>,
        source: &str,
        locals: &BTreeMap<String, Local>,
    ) -> Option<bool> {
        if let Some(ty) = node.child_by_field_name("type") {
            let (name, pointer) = Self::descriptor(ty, source)?;
            self.type_exists(&name, !pointer)
        } else {
            let mut expr = node.child_by_field_name("value")?;
            while expr.kind() == "parenthesized_expression" {
                expr = expr.named_child(0)?;
            }
            if expr.kind() == "identifier" {
                let name = text(expr, source);
                if self.index.typedefs.contains_key(name) {
                    return self.type_exists(name, true);
                }
            }
            if let Some(name) = self.expr_type(expr, source, locals) {
                return self.type_exists(&name, true);
            }
            self.check_expr(expr, source, locals, false)
        }
    }

    fn check_field_expression(
        &self,
        node: Node<'_>,
        source: &str,
        locals: &BTreeMap<String, Local>,
    ) -> Option<bool> {
        let argument = node.child_by_field_name("argument")?;
        if self.check_expr(argument, source, locals, false) == Some(false) {
            return Some(false);
        }
        let parent = self.expr_type(argument, source, locals)?;
        let pointer = node
            .child_by_field_name("operator")
            .is_some_and(|op| text(op, source) == "->");
        let parent = if pointer {
            parent.strip_suffix(" *")?
        } else {
            &parent
        };
        let field = text(node.child_by_field_name("field")?, source);
        if self.index.field(parent, field).is_some() {
            Some(true)
        } else if self
            .index
            .aggregates
            .get(&self.index.canonical(parent))
            .is_some_and(|a| a.complete && a.fields_complete)
        {
            self.unknown_or_absent()
        } else {
            None
        }
    }

    fn check_expr(
        &self,
        node: Node<'_>,
        source: &str,
        locals: &BTreeMap<String, Local>,
        allow_typedef: bool,
    ) -> Option<bool> {
        match node.kind() {
            "number_literal" | "char_literal" | "string_literal" | "concatenated_string" => {
                Some(true)
            }
            "identifier" => self.name_exists(text(node, source), locals, allow_typedef),
            "parenthesized_expression" => {
                self.check_expr(node.named_child(0)?, source, locals, allow_typedef)
            }
            "sizeof_expression" | "alignof_expression" => {
                self.check_layout_expression(node, source, locals)
            }
            "cast_expression" => {
                let (ty, pointer) = Self::descriptor(node.child_by_field_name("type")?, source)?;
                // A void cast is useful for type/member probes; other casts
                // need conversion rules, which are handled only for integer
                // constant expressions here.
                if ty == "void" && !pointer {
                    self.check_expr(node.child_by_field_name("value")?, source, locals, false)
                } else {
                    Evaluator {
                        profile: self.profile,
                        state: &self.state,
                        language: self.language,
                        header_lookup: None,
                    }
                    .eval(node, source, false)
                    .map(|_| true)
                }
            }
            "field_expression" => self.check_field_expression(node, source, locals),
            "subscript_expression" => {
                let base = node.child_by_field_name("argument")?;
                if base.kind() != "identifier" {
                    return None;
                }
                let name = text(base, source);
                let local = locals.get(name)?;
                let len = local.array_len?;
                let index = Evaluator {
                    profile: self.profile,
                    state: &self.state,
                    language: self.language,
                    header_lookup: None,
                }
                .eval(node.child_by_field_name("index")?, source, false)?
                .nonnegative()?;
                // Out-of-bounds indexing is not itself a C compilation
                // error; leave undefined-behavior cases unanswered.
                (index < len).then_some(true)
            }
            "assignment_expression" => {
                let lhs = node.child_by_field_name("left")?;
                let rhs = node.child_by_field_name("right")?;
                let rhs_valid = self.check_expr(rhs, source, locals, false);
                if rhs_valid == Some(false) {
                    return Some(false);
                }
                if lhs.kind() == "subscript_expression" && rhs.kind() == "number_literal" {
                    and(
                        self.check_expr(lhs, source, locals, false),
                        self.check_expr(rhs, source, locals, false),
                    )
                } else {
                    None
                }
            }
            "unary_expression" | "binary_expression" | "conditional_expression" => Evaluator {
                profile: self.profile,
                state: &self.state,
                language: self.language,
                header_lookup: None,
            }
            .eval(node, source, false)
            .map(|_| true),
            "call_expression" => {
                let mut result = Some(true);
                let args = node.child_by_field_name("arguments")?;
                for arg in children(args) {
                    result = and(result, self.check_expr(arg, source, locals, false));
                }
                // Do not infer prototype compatibility merely from the
                // presence of a declaration. Missing arguments are negative
                // constraints, but valid arguments require signature checking.
                if result == Some(false) {
                    Some(false)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn check_declaration(
        &self,
        node: Node<'_>,
        source: &str,
        locals: &mut BTreeMap<String, Local>,
    ) -> Option<bool> {
        let base_node = node.child_by_field_name("type")?;
        let base =
            tag_name(base_node, source).unwrap_or_else(|| normalize_type(text(base_node, source)));
        let mut cursor = node.walk();
        let decls: Vec<_> = node
            .children_by_field_name("declarator", &mut cursor)
            .collect();
        if decls.is_empty() {
            return self.type_exists(&base, false);
        }
        let mut result = Some(true);
        for decl in decls {
            let (decl, initializer) = if decl.kind() == "init_declarator" {
                (
                    decl.child_by_field_name("declarator")?,
                    decl.child_by_field_name("value"),
                )
            } else {
                (decl, None)
            };
            let name = decl_name(decl, source)?;
            let pointer = decl.kind() == "pointer_declarator";
            result = and(result, self.type_exists(&base, !pointer));
            let (ty, len) = match decl.kind() {
                "identifier" => (base.clone(), None),
                "pointer_declarator"
                    if decl
                        .child_by_field_name("declarator")
                        .is_some_and(|d| d.kind() == "identifier") =>
                {
                    (format!("{base} *"), None)
                }
                "array_declarator" => {
                    let value = Evaluator {
                        profile: self.profile,
                        state: &self.state,
                        language: self.language,
                        header_lookup: None,
                    }
                    .eval(decl.child_by_field_name("size")?, source, false);
                    let bound = value.and_then(Value::nonnegative);
                    result = and(
                        result,
                        match value {
                            Some(v) if v.negative() => Some(false),
                            Some(v) if v.truth() => Some(true),
                            _ => None,
                        },
                    );
                    (format!("{base}[]"), bound)
                }
                _ => return None,
            };
            if locals.contains_key(&name) {
                return None;
            }
            if let Some(initializer) = initializer {
                result = and(result, self.check_expr(initializer, source, locals, false));
                if initializer.kind() != "number_literal" && result != Some(false) {
                    return None;
                }
            }
            locals.insert(name, Local { ty, array_len: len });
        }
        result
    }

    fn check_function(&self, node: Node<'_>, source: &str) -> Option<bool> {
        let ty = node.child_by_field_name("type")?;
        if !matches!(text(ty, source), "int" | "void") {
            return None;
        }
        let decl = node.child_by_field_name("declarator")?;
        if decl.kind() != "function_declarator" {
            return None;
        }
        let params = decl.child_by_field_name("parameters")?;
        let parameters = children(params).collect::<Vec<_>>();
        if !(parameters.is_empty()
            || parameters.len() == 1 && text(parameters[0], source).trim() == "void")
        {
            return None;
        }
        let body = node.child_by_field_name("body")?;
        let mut locals = BTreeMap::new();
        let mut result = Some(true);
        for stmt in children(body) {
            let valid = match stmt.kind() {
                "declaration" => self.check_declaration(stmt, source, &mut locals),
                "expression_statement" => stmt.named_child(0).map_or(Some(true), |expr| {
                    self.check_expr(expr, source, &locals, true)
                }),
                "return_statement" => stmt.named_child(0).map_or_else(
                    || (text(ty, source) == "void").then_some(true),
                    |expr| {
                        if text(ty, source) == "void" {
                            None
                        } else {
                            self.check_expr(expr, source, &locals, false)
                        }
                    },
                ),
                _ => None,
            };
            result = and(result, valid);
        }
        result
    }

    fn generic_value(&self, node: Node<'_>, source: &str) -> Option<Value> {
        if node.kind() != "generic_expression" {
            return None;
        }
        let nodes = children(node).collect::<Vec<_>>();
        let mut control = *nodes.first()?;
        while control.kind() == "parenthesized_expression" {
            control = control.named_child(0)?;
        }
        let ty = match control.kind() {
            "identifier" => self.index.signatures.get(text(control, source))?.clone(),
            "cast_expression" => CType::descriptor(control.child_by_field_name("type")?, source)?,
            _ => return None,
        }
        .resolve(&self.index.type_aliases, 0)?
        .decay();
        let mut matched = None;
        let mut default = None;
        let mut types = Vec::new();
        let (associations, remainder) = nodes[1..].as_chunks::<2>();
        for pair in associations {
            let association = pair[0];
            let expression = pair[1];
            if text(association, source).trim() == "default" {
                if default.replace(expression).is_some() {
                    return None;
                }
                continue;
            }
            let candidate =
                CType::descriptor(association, source)?.resolve(&self.index.type_aliases, 0)?;
            if types.contains(&candidate) {
                return None;
            }
            if candidate == ty {
                matched = Some(expression);
            }
            types.push(candidate);
        }
        if !remainder.is_empty() {
            return None;
        }
        let value = matched.or(default)?;
        Evaluator {
            profile: self.profile,
            state: &self.state,
            language: self.language,
            header_lookup: None,
        }
        .eval(value, source, false)
    }

    fn static_assert(&self, node: Node<'_>, source: &str) -> Option<bool> {
        // The C grammar represents _Static_assert as a function-style AST.
        let condition = if node.kind() == "static_assert_declaration" {
            node.child_by_field_name("condition")?
        } else if node.kind() == "expression_statement" {
            let call = node.named_child(0)?;
            if call.kind() != "call_expression"
                || !matches!(
                    text(call.child_by_field_name("function")?, source),
                    "_Static_assert" | "static_assert"
                )
            {
                return None;
            }
            call.child_by_field_name("arguments")?.named_child(0)?
        } else {
            return None;
        };
        let value = if condition.kind() == "generic_expression" {
            self.generic_value(condition, source)
        } else {
            Evaluator {
                profile: self.profile,
                state: &self.state,
                language: self.language,
                header_lookup: None,
            }
            .eval(condition, source, false)
        }?;
        Some(value.truth())
    }

    fn query(&self, source: &str) -> Option<bool> {
        if self.language != Language::C || !self.inventory_complete() {
            return None;
        }
        let tree = parse(self.language, source)?;
        if tree.root_node().has_error() {
            return None;
        }
        let mut result = Some(true);
        let mut n = 0;
        for node in children(tree.root_node()) {
            n += 1;
            let value = if node.kind() == "function_definition" {
                self.check_function(node, source)
            } else {
                self.static_assert(node, source)
            };
            result = and(result, value);
        }
        if n == 0 { None } else { result }
    }
}
