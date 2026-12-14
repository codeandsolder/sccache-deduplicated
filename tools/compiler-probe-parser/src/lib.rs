pub mod admission;
mod c_type;
mod expr;
pub mod header_index;
pub mod profile_evidence;
pub use header_index::artifact;
mod model;
pub mod namespace;
pub mod options;
mod probe;
mod runtime;
pub use probe::{InvocationAnalysis, ProbeDecision, analyze_invocation};
mod syntax;

pub use model::{Analysis, Fact, Header, Language, Mode, Profile, TypeLayout};

use expr::{Evaluator, Value};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Node, Parser, Tree};

pub(crate) fn parse(language: Language, source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    let grammar = match language {
        Language::C => tree_sitter_c::LANGUAGE.into(),
        Language::Cpp => tree_sitter_cpp::LANGUAGE.into(),
    };
    parser.set_language(&grammar).ok()?;
    parser.parse(source, None)
}

pub(crate) fn text<'s>(node: Node<'_>, source: &'s str) -> &'s str {
    node.utf8_text(source.as_bytes()).unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Macro {
    Object(String),
    Function(Option<syntax::FunctionMacro>),
    Undefined,
    Unknown,
}

#[derive(Clone)]
pub(crate) struct State {
    macros: BTreeMap<String, Macro>,
    missing_macros_known: bool,
    types: BTreeMap<String, TypeLayout>,
    variables: BTreeMap<String, TypeLayout>,
    declarations: BTreeMap<String, bool>,
    definitions: BTreeSet<String>,
    expansion_fuel: std::cell::Cell<usize>,
    expansion_failed: std::cell::Cell<bool>,
    strict_expansion: bool,
}

impl State {
    fn new(profile: &Profile) -> Self {
        let mut macros = BTreeMap::new();
        for (name, value) in &profile.macros {
            macros.insert(name.clone(), Macro::Object(value.clone()));
        }
        for (name, value) in &profile.function_macros {
            macros.insert(name.clone(), Macro::Function(syntax::function_macro(value)));
        }
        for name in &profile.undefined_macros {
            macros.insert(name.clone(), Macro::Undefined);
        }
        Self {
            macros,
            missing_macros_known: profile.macros_complete,
            types: {
                // Canonical builtin names win over redundant spelling aliases.
                let mut types = profile.types.clone();
                for (name, layout) in &profile.types {
                    types
                        .entry(c_type::canonical_specifiers(name))
                        .or_insert(*layout);
                }
                types
            },
            variables: BTreeMap::new(),
            declarations: profile.declarations.clone(),
            definitions: BTreeSet::new(),
            expansion_fuel: std::cell::Cell::new(8_000_000),
            expansion_failed: std::cell::Cell::new(false),
            strict_expansion: false,
        }
    }

    pub(crate) fn type_layout(&self, name: &str) -> Option<TypeLayout> {
        self.types.get(&c_type::canonical_specifiers(name)).copied()
    }

    pub(crate) fn defined(&self, name: &str, profile: &Profile) -> Option<bool> {
        match self.macros.get(name) {
            Some(Macro::Object(_) | Macro::Function(_)) => Some(true),
            Some(Macro::Undefined) => Some(false),
            Some(Macro::Unknown) => None,
            None => profile.operators.get(name).copied().or_else(|| {
                (self.missing_macros_known
                    && !(self.strict_expansion
                        && (name.starts_with("__has_")
                            || matches!(
                                name,
                                "__FILE__"
                                    | "__LINE__"
                                    | "__BASE_FILE__"
                                    | "__FILE_NAME__"
                                    | "__INCLUDE_LEVEL__"
                                    | "__COUNTER__"
                                    | "__DATE__"
                                    | "__TIME__"
                                    | "__TIMESTAMP__"
                                    | "_Pragma"
                            ))))
                .then_some(false)
            }),
        }
    }

    fn merge(mut left: Self, right: Self) -> Self {
        // Both paths remain possible; retain only facts that agree.
        for (key, value) in &mut left.macros {
            if right.macros.get(key) != Some(&*value) {
                *value = Macro::Unknown;
            }
        }
        for key in right.macros.into_keys() {
            left.macros.entry(key).or_insert(Macro::Unknown);
        }
        left.missing_macros_known &= right.missing_macros_known;
        left.expansion_failed
            .set(left.expansion_failed.get() || right.expansion_failed.get());
        left.expansion_fuel
            .set(left.expansion_fuel.get().min(right.expansion_fuel.get()));
        left.types
            .retain(|key, value| right.types.get(key) == Some(value));
        left.variables
            .retain(|key, value| right.variables.get(key) == Some(value));
        left.declarations
            .retain(|key, value| right.declarations.get(key) == Some(value));
        left.definitions
            .retain(|key| right.definitions.contains(key));
        left
    }
}

#[derive(Clone)]
struct MacroSnapshot {
    macros: BTreeMap<String, Macro>,
    missing_macros_known: bool,
}

struct Analyzer<'a> {
    profile: &'a Profile,
    source: &'a str,
    language: Language,
    mode: Mode,
    facts: Vec<Fact>,
    unresolved_conditions: usize,
    record_macro_events: bool,
    macro_events: Vec<(usize, MacroSnapshot)>,
    macro_timeline: &'a [(usize, MacroSnapshot)],
    timeline_cursor: usize,
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn declarator_name(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" | "type_identifier" | "field_identifier" => Some(text(node, source).into()),
        _ => {
            if let Some(inner) = node.child_by_field_name("declarator") {
                declarator_name(inner, source)
            } else if node.kind() == "parenthesized_declarator" {
                declarator_name(node.named_child(0)?, source)
            } else {
                None
            }
        }
    }
}

fn collect_definitions(root: Node<'_>, source: &str, state: &mut State) {
    for node in named_children(root) {
        if node.kind() == "function_definition"
            && let Some(name) = node
                .child_by_field_name("declarator")
                .and_then(|decl| declarator_name(decl, source))
        {
            state.definitions.insert(name);
        }
    }
}

fn direct_main_return(node: Node<'_>, source: &str) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() != "return_statement" {
        return false;
    }
    let mut ancestor = parent.parent();
    while let Some(node) = ancestor {
        if node.kind() == "function_definition" {
            return node
                .child_by_field_name("declarator")
                .and_then(|decl| declarator_name(decl, source))
                .as_deref()
                == Some("main");
        }
        ancestor = node.parent();
    }
    false
}

impl<'a> Analyzer<'a> {
    const fn new(profile: &'a Profile, source: &'a str, language: Language, mode: Mode) -> Self {
        Self {
            profile,
            source,
            language,
            mode,
            facts: Vec::new(),
            unresolved_conditions: 0,
            record_macro_events: false,
            macro_events: Vec::new(),
            macro_timeline: &[],
            timeline_cursor: 0,
        }
    }

    fn record_state(&mut self, node: Node<'_>, state: &State, conditional: bool) {
        if self.record_macro_events && !conditional {
            self.macro_events.push((
                node.end_byte(),
                MacroSnapshot {
                    macros: state.macros.clone(),
                    missing_macros_known: state.missing_macros_known,
                },
            ));
        }
    }

    fn sync_state(&mut self, node: Node<'_>, state: &mut State) {
        let start = self.timeline_cursor;
        while self
            .macro_timeline
            .get(self.timeline_cursor)
            .is_some_and(|(offset, _)| *offset <= node.start_byte())
        {
            self.timeline_cursor += 1;
        }
        if self.timeline_cursor > start {
            let (_, snapshot) = &self.macro_timeline[self.timeline_cursor - 1];
            state.macros.clone_from(&snapshot.macros);
            state.missing_macros_known = snapshot.missing_macros_known;
        }
    }

    fn evaluator<'s>(&'s self, state: &'s State) -> Evaluator<'s> {
        Evaluator {
            profile: self.profile,
            state,
            language: self.language,
            header_lookup: None,
        }
    }

    fn fact(
        &mut self,
        node: Node<'_>,
        kind: &'static str,
        subject: impl Into<String>,
        answer: Option<bool>,
        conditional: bool,
        required: bool,
    ) {
        self.facts.push(Fact {
            kind,
            subject: subject.into(),
            answer,
            value: None,
            line: node.start_position().row + 1,
            conditional,
            required,
        });
    }

    fn value_fact(
        &mut self,
        node: Node<'_>,
        kind: &'static str,
        subject: impl Into<String>,
        result: (Option<Value>, Option<bool>),
        conditional: bool,
        required: bool,
    ) {
        let (value, answer) = result;
        self.fact(node, kind, subject, answer, conditional, required);
        if let Some(value) = value
            && let Some(fact) = self.facts.last_mut()
        {
            fact.value = Some(value.decimal());
        }
    }

    fn feature_fact(&mut self, node: Node<'_>, state: &State, conditional: bool) -> bool {
        if let Some((kind, subject, value)) = self.evaluator(state).feature_call(node, self.source)
        {
            self.fact(
                node,
                kind,
                subject,
                value.map(|v| v != 0),
                conditional,
                false,
            );
            if let Some(value) = value
                && let Some(fact) = self.facts.last_mut()
            {
                fact.value = Some(value.to_string());
            }
            true
        } else {
            false
        }
    }

    fn preprocessor_expression(&mut self, node: Node<'_>, state: &State, conditional: bool) {
        match node.kind() {
            "preproc_defined" => {
                if let Some(name) = node.named_child(0) {
                    let name = text(name, self.source);
                    self.fact(
                        node,
                        "macro_defined",
                        name,
                        state.defined(name, self.profile),
                        conditional,
                        false,
                    );
                }
            }
            "call_expression" if self.feature_fact(node, state, conditional) => {}
            _ => {
                for child in named_children(node) {
                    self.preprocessor_expression(child, state, conditional);
                }
            }
        }
    }

    fn branch(&mut self, node: Node<'_>, state: &mut State, conditional: bool) {
        let condition_node = node.child_by_field_name("condition");
        let name_node = node.child_by_field_name("name");
        let answer = if let Some(condition) = condition_node {
            self.preprocessor_expression(condition, state, conditional);
            self.evaluator(state)
                .eval(condition, self.source, true)
                .map(Value::truth)
        } else if let Some(name) = name_node {
            let name = text(name, self.source);
            let defined = state.defined(name, self.profile);
            self.fact(node, "macro_defined", name, defined, conditional, false);
            let negated = node
                .child(0)
                .is_some_and(|token| matches!(token.kind(), "#ifndef" | "#elifndef"));
            defined.map(|defined| defined != negated)
        } else {
            None
        };
        let subject = condition_node
            .or(name_node)
            .map_or("", |n| text(n, self.source));
        self.fact(
            node,
            "preprocessor_condition",
            subject,
            answer,
            conditional,
            false,
        );
        let alternative = node.child_by_field_name("alternative");
        let children: Vec<_> = named_children(node)
            .into_iter()
            .filter(|n| {
                Some(*n) != condition_node && Some(*n) != name_node && Some(*n) != alternative
            })
            .collect();
        match answer {
            Some(true) => {
                for child in children {
                    self.visit(child, state, conditional);
                }
            }
            Some(false) => {
                if let Some(alternative) = alternative {
                    self.visit(alternative, state, conditional);
                }
            }
            None => {
                self.unresolved_conditions += 1;
                let mut yes = state.clone();
                let mut no = state.clone();
                for child in children {
                    self.visit(child, &mut yes, true);
                }
                if let Some(alternative) = alternative {
                    self.visit(alternative, &mut no, true);
                }
                *state = State::merge(yes, no);
            }
        }
    }

    fn include(&mut self, node: Node<'_>, state: &mut State, conditional: bool) {
        let Some(path) = node.child_by_field_name("path") else {
            return;
        };
        let raw = text(path, self.source);
        if !matches!(path.kind(), "string_literal" | "system_lib_string") {
            self.fact(node, "include", raw, None, conditional, true);
            state.missing_macros_known = false;
            return;
        }
        let name = raw.trim_matches(['"', '<', '>']);
        let available = self.profile.header_available(name, raw.starts_with('"'));
        self.fact(node, "include", name, available, conditional, true);
        if available != Some(false) {
            if let Some(header) = self.profile.headers.get(name) {
                if let Some(macros) = &header.macros {
                    for (name, value) in macros {
                        state
                            .macros
                            .insert(name.clone(), Macro::Object(value.clone()));
                    }
                } else {
                    state.missing_macros_known = false;
                }
                state.declarations.extend(header.declarations.clone());
            } else {
                state.missing_macros_known = false;
            }
        }
    }

    fn declaration(&self, node: Node<'_>, state: &mut State, is_typedef: bool) {
        let Some(base_node) = node.child_by_field_name("type") else {
            return;
        };
        let mut cursor = node.walk();
        let mut decls = node
            .children_by_field_name("declarator", &mut cursor)
            .collect::<Vec<_>>();
        // Some C++ definitions contain a declaration in an init-declarator.
        if decls.is_empty()
            && let Some(decl) = node.child_by_field_name("declarator")
        {
            decls.push(decl);
        }
        for decl in decls {
            let Some(name) = declarator_name(decl, self.source) else {
                continue;
            };
            let layout = {
                let e = self.evaluator(state);
                e.type_layout(base_node, self.source)
                    .and_then(|base| e.declarator_layout(decl, base, self.source))
            };
            if is_typedef {
                if let Some(layout) = layout {
                    state.types.insert(name, layout);
                }
            } else {
                state.declarations.insert(name.clone(), true);
                if let Some(layout) = layout {
                    state.variables.insert(name, layout);
                }
            }
        }
    }

    fn constraint(
        &mut self,
        node: Node<'_>,
        expression: Node<'_>,
        state: &State,
        conditional: bool,
        array: bool,
    ) {
        let value = self.evaluator(state).eval(expression, self.source, false);
        let answer = if array {
            value.and_then(|v| {
                if v.negative() {
                    Some(false)
                } else if !v.truth() {
                    self.profile.features.get("zero_length_array").copied()
                } else {
                    Some(true)
                }
            })
        } else {
            value.map(Value::truth)
        };
        let kind = if array {
            "array_bound"
        } else {
            "static_assert"
        };
        self.value_fact(
            node,
            kind,
            text(expression, self.source),
            (value, answer),
            conditional,
            true,
        );
    }

    fn call(&mut self, node: Node<'_>, state: &State, conditional: bool) {
        if self.feature_fact(node, state, conditional) {
            return;
        }
        let Some(function) = node.child_by_field_name("function") else {
            return;
        };
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return;
        };
        let name = text(function, self.source);
        let args: Vec<_> = named_children(arguments)
            .into_iter()
            .filter(|n| n.kind() != "comment")
            .collect();
        if matches!(name, "static_assert" | "_Static_assert") {
            if let Some(expr) = args.first() {
                self.constraint(node, *expr, state, conditional, false);
            }
            return;
        }
        if name.starts_with("__builtin_") {
            self.fact(
                node,
                "builtin_call",
                name,
                self.profile.builtins.get(name).copied(),
                conditional,
                false,
            );
        } else if matches!(function.kind(), "identifier" | "qualified_identifier")
            && !state.definitions.contains(name)
        {
            let arity = self
                .profile
                .function_arities
                .get(name)
                .map(|arities| arities.contains(&args.len()));
            self.fact(
                node,
                "call",
                format!("{name}/{}", args.len()),
                arity,
                conditional,
                true,
            );
            if matches!(self.mode, Mode::Link | Mode::Run)
                && state.defined(name, self.profile) != Some(true)
            {
                self.fact(
                    node,
                    "link_symbol",
                    name,
                    self.profile.exports.get(name).copied(),
                    conditional,
                    direct_main_return(node, self.source)
                        && state.declarations.get(name) == Some(&true),
                );
            }
        }
    }

    fn visit_directive(&mut self, node: Node<'_>, state: &mut State, conditional: bool) -> bool {
        let kind = node.kind();
        match kind {
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" => {
                self.branch(node, state, conditional);
                self.record_state(node, state, conditional);
                true
            }
            "preproc_include" => {
                self.include(node, state, conditional);
                self.record_state(node, state, conditional);
                true
            }
            "preproc_def" | "preproc_function_def" => {
                if let Some(name) = node.child_by_field_name("name") {
                    let value = if kind == "preproc_function_def" {
                        let rest = &self.source[name.end_byte()..node.end_byte()];
                        Macro::Function(syntax::function_macro(rest))
                    } else {
                        Macro::Object(
                            node.child_by_field_name("value")
                                .map_or("", |v| text(v, self.source))
                                .into(),
                        )
                    };
                    state.macros.insert(text(name, self.source).into(), value);
                }
                self.record_state(node, state, conditional);
                true
            }
            "preproc_call" => {
                let directive = node
                    .child_by_field_name("directive")
                    .map_or("", |v| text(v, self.source));
                let arg = node
                    .child_by_field_name("argument")
                    .map_or("", |v| text(v, self.source))
                    .trim();
                match directive.trim_start_matches('#').trim() {
                    "error" => self.fact(
                        node,
                        "preprocessor_error",
                        arg,
                        Some(false),
                        conditional,
                        true,
                    ),
                    "undef" => {
                        state.macros.insert(arg.into(), Macro::Undefined);
                    }
                    "pragma" => self.fact(node, "pragma", arg, None, conditional, false),
                    _ => {}
                }
                self.record_state(node, state, conditional);
                true
            }
            _ => false,
        }
    }

    fn visit_fact(&mut self, node: Node<'_>, state: &State, conditional: bool) -> bool {
        let kind = node.kind();
        match kind {
            "sizeof_expression" | "alignof_expression" => {
                let value = self.evaluator(state).layout_value(node, self.source);
                let kind = if kind == "sizeof_expression" {
                    "sizeof"
                } else {
                    "alignof"
                };
                self.value_fact(
                    node,
                    kind,
                    text(node, self.source),
                    (value, value.map(|_| true)),
                    conditional,
                    false,
                );
            }
            "array_declarator" | "abstract_array_declarator" => {
                if let Some(size) = node.child_by_field_name("size") {
                    self.constraint(node, size, state, conditional, true);
                }
            }
            "static_assert_declaration" => {
                if let Some(condition) = node.child_by_field_name("condition") {
                    self.constraint(node, condition, state, conditional, false);
                }
            }
            "call_expression" => self.call(node, state, conditional),
            "expression_statement" => {
                if let Some(n) = node.named_child(0)
                    && n.kind() == "identifier"
                {
                    let name = text(n, self.source);
                    let answer = state
                        .declarations
                        .get(name)
                        .copied()
                        .or_else(|| state.defined(name, self.profile).filter(|v| *v));
                    self.fact(n, "declaration", name, answer, conditional, true);
                }
            }
            "using_declaration" => {
                for child in named_children(node) {
                    if child.kind() == "qualified_identifier" {
                        let name = text(child, self.source);
                        self.fact(
                            child,
                            "declaration",
                            name,
                            state.declarations.get(name).copied(),
                            conditional,
                            true,
                        );
                    }
                }
            }
            "gnu_asm_expression" | "asm_statement" => {
                self.fact(
                    node,
                    "assembly",
                    text(node, self.source),
                    None,
                    conditional,
                    true,
                );
                return true;
            }
            "attribute_specifier" | "attribute_declaration" => {
                self.fact(
                    node,
                    "attribute_syntax",
                    text(node, self.source),
                    None,
                    conditional,
                    false,
                );
            }
            _ => {}
        }
        false
    }

    fn visit(&mut self, node: Node<'_>, state: &mut State, conditional: bool) {
        self.sync_state(node, state);
        let kind = node.kind();
        if self.visit_directive(node, state, conditional) {
            return;
        }
        match kind {
            "compound_statement" => {
                let vars = state.variables.clone();
                let types = state.types.clone();
                let declarations = state.declarations.clone();
                for child in named_children(node) {
                    self.visit(child, state, conditional);
                }
                state.variables = vars;
                state.types = types;
                // Header imports can occur in unusual positions, but local declarations
                // should not leak into unrelated function bodies.
                state.declarations = declarations;
                return;
            }
            "type_definition" | "declaration" => {
                self.declaration(node, state, kind == "type_definition");
            }
            "function_definition" => {
                if let Some(name) = node
                    .child_by_field_name("declarator")
                    .and_then(|decl| declarator_name(decl, self.source))
                {
                    state.definitions.insert(name.clone());
                    state.declarations.insert(name, true);
                }
            }
            "comment" | "string_literal" | "raw_string_literal" | "char_literal"
            | "system_lib_string" => return,
            _ => {
                if self.visit_fact(node, state, conditional) {
                    return;
                }
            }
        }
        // Some extensions have dedicated grammar nodes, others are type tokens.
        // Extract them from tokens rather than searching comments or test names.
        if node.child_count() == 0 {
            let token = text(node, self.source);
            let feature = match token {
                "__int128" | "__int128_t" | "__uint128_t" => Some("int128"),
                "__float128" | "_Float128" => Some("float128"),
                "char8_t" => Some("char8_t"),
                "constexpr" => Some("constexpr"),
                "consteval" => Some("consteval"),
                "constinit" => Some("constinit"),
                "_Atomic" => Some("c_atomic"),
                "_Generic" => Some("c_generic"),
                "requires" => Some("cpp_requires"),
                "co_await" | "co_yield" | "co_return" => Some("cpp_coroutines"),
                _ => None,
            };
            if let Some(feature) = feature {
                self.fact(
                    node,
                    "language_feature",
                    feature,
                    self.profile.features.get(feature).copied(),
                    conditional,
                    true,
                );
            }
            return;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.visit(child, state, conditional);
        }
    }
}

fn syntax_errors(root: Node<'_>) -> usize {
    let mut stack = vec![root];
    let mut count = 0;
    while let Some(node) = stack.pop() {
        count += usize::from(node.is_error() || node.is_missing());
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    count
}

/// Parse a C/C++ probe, interpret active preprocessor branches and lower
/// recognized constructs to toolchain/ABI/sysroot queries.
///
/// Unmodelled facts
/// remain explicit rather than being mistaken for negative capabilities.
#[must_use = "the analysis records facts and unresolved semantics"]
pub fn analyze(source: &str, language: Language, mode: Mode, profile: &Profile) -> Analysis {
    let unavailable = || Analysis {
        syntax_errors: 1,
        raw_syntax_errors: 1,
        facts: Vec::new(),
        rejected: false,
        unresolved_conditions: 1,
        mode,
    };
    let Some(input) = syntax::parser_input(source) else {
        return unavailable();
    };
    let Some(tree) = parse(language, input.as_ref()) else {
        return unavailable();
    };
    let raw_errors = syntax_errors(tree.root_node());
    let directives = syntax::directives(source);
    let (facts, errors, unresolved_conditions) = if directives.is_empty() {
        let mut analyzer = Analyzer::new(profile, source, language, mode);
        let mut state = State::new(profile);
        collect_definitions(tree.root_node(), source, &mut state);
        analyzer.visit(tree.root_node(), &mut state, false);
        (analyzer.facts, raw_errors, analyzer.unresolved_conditions)
    } else {
        // Preprocessor branches are token streams, not C declarations. Parse
        // their structure even if either branch splits a declaration or is
        // intentionally ill-formed, then parse the definitely active code.
        let Some(shadow) = syntax::directive_shadow(source, &directives) else {
            return unavailable();
        };
        let Some(shadow_input) = syntax::parser_input(&shadow) else {
            return unavailable();
        };
        let Some(shadow_tree) = parse(language, shadow_input.as_ref()) else {
            return unavailable();
        };
        let mut pp = Analyzer::new(profile, &shadow, language, mode);
        pp.record_macro_events = true;
        pp.visit(shadow_tree.root_node(), &mut State::new(profile), false);
        pp.macro_events.sort_by_key(|(offset, _)| *offset);
        let conditions = pp
            .facts
            .iter()
            .filter(|f| f.kind == "preprocessor_condition")
            .map(|f| (f.line, f.answer))
            .collect();
        let Some(projection) = syntax::project_known(source, &directives, &conditions) else {
            return unavailable();
        };
        let Some(projected_input) = syntax::parser_input(&projection.source) else {
            return unavailable();
        };
        let Some(projected_tree) = parse(language, projected_input.as_ref()) else {
            return unavailable();
        };
        let mut code = Analyzer::new(profile, &projection.source, language, mode);
        code.macro_timeline = &pp.macro_events;
        let mut state = State::new(profile);
        collect_definitions(projected_tree.root_node(), &projection.source, &mut state);
        code.visit(projected_tree.root_node(), &mut state, false);
        let mut facts = pp.facts;
        facts.extend(
            code.facts
                .into_iter()
                .filter(|f| !projection.directive_lines.contains(&f.line)),
        );
        if pp.unresolved_conditions > 0 {
            // Recover requirements from unresolved arms when their syntax is
            // independently parseable. None may reject the known-active path.
            let mut raw = Analyzer::new(profile, source, language, mode);
            raw.visit(tree.root_node(), &mut State::new(profile), false);
            facts.extend(
                raw.facts
                    .into_iter()
                    .filter(|f| {
                        projection.conditional_lines.contains(&f.line)
                            && !projection.directive_lines.contains(&f.line)
                    })
                    .map(|mut f| {
                        f.conditional = true;
                        f
                    }),
            );
        }
        let errors =
            syntax_errors(shadow_tree.root_node()) + syntax_errors(projected_tree.root_node());
        (facts, errors, pp.unresolved_conditions)
    };
    let rejected = facts.iter().any(|f| {
        f.required
            && !f.conditional
            && f.answer == Some(false)
            && (mode != Mode::Preprocess || matches!(f.kind, "include" | "preprocessor_error"))
    });
    Analysis {
        syntax_errors: errors,
        raw_syntax_errors: raw_errors,
        facts,
        rejected,
        unresolved_conditions,
        mode,
    }
}

#[cfg(test)]
mod tests;
