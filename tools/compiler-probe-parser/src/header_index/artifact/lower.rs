use super::{
    Argument, Binary, Call, Data, Function, Integer, ScalarExpr, ScalarKind, Statement, Target,
    Unit,
};
use crate::{
    Evaluator, Language, Profile, TypeLayout,
    c_type::CType,
    header_index::{HeaderConfig, Local, Scan, children, decl_name},
    parse, syntax, text,
};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

const MAX_DATA: u32 = 16 * 1024 * 1024;

#[derive(Clone)]
struct Declaration {
    ty: CType,
    local: bool,
    data: Option<Data>,
    function: bool,
    defined: bool,
    layout: Option<TypeLayout>,
}

fn storage(node: Node<'_>, source: &str) -> Option<(bool, bool)> {
    let mut is_static = false;
    let mut is_extern = false;
    for child in children(node) {
        if child.kind() != "storage_class_specifier" {
            continue;
        }
        match text(child, source) {
            "static" => is_static = true,
            "extern" => is_extern = true,
            _ => return None,
        }
    }
    (!(is_static && is_extern)).then_some((is_static, is_extern))
}

fn plain(node: Node<'_>) -> bool {
    plain_declaration(node, false)
}

fn plain_declaration(node: Node<'_>, qualifiers: bool) -> bool {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if node.is_error()
            || node.is_missing()
            || !qualifiers && node.kind() == "type_qualifier"
            || matches!(
                node.kind(),
                "attribute_specifier"
                    | "attribute_declaration"
                    | "gnu_asm_expression"
                    | "asm_statement"
                    | "ms_declspec_modifier"
                    | "alignas_qualifier"
                    | "attributed_declarator"
            )
        {
            return false;
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    true
}

/// Attributes that do not alter the ELF name, argument convention, or
/// object emission. Inline bodies and asm-labelled declarations are handled
/// separately; all unfamiliar attribute forms remain outside this contract.
pub(in crate::header_index) fn ordinary_call(node: Node<'_>, source: &str) -> bool {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "gnu_asm_expression" | "ms_declspec_modifier" | "asm_statement" => return false,
            "attribute_specifier" => {
                let Some(args) = node.named_child(0) else {
                    continue;
                };
                for a in children(args) {
                    let name = match a.kind() {
                        "identifier" => text(a, source),
                        "call_expression" => match a.child_by_field_name("function") {
                            Some(f) => text(f, source),
                            None => return false,
                        },
                        _ => return false,
                    }
                    .trim_matches('_');
                    if !matches!(
                        name,
                        "nothrow"
                            | "leaf"
                            | "nonnull"
                            | "format"
                            | "format_arg"
                            | "warn_unused_result"
                            | "pure"
                            | "const"
                            | "malloc"
                            | "alloc_size"
                            | "alloc_align"
                            | "access"
                            | "deprecated"
                            | "unused"
                            | "returns_nonnull"
                            | "artificial"
                            | "cold"
                            | "hot"
                    ) {
                        return false;
                    }
                }
                continue;
            }
            _ => {}
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    true
}

struct Lower<'a> {
    scan: Scan<'a>,
    symbols: BTreeMap<String, Declaration>,
    unit: Unit,
    calls: BTreeSet<String>,
    max_args: usize,
    c99_hosted: bool,
    remaining_macros: BTreeSet<String>,
}

pub(super) fn unit(source: &str, profile: &Profile, target: Target) -> Option<Unit> {
    let (unit, _) = observed_unit(
        source,
        profile,
        target,
        &crate::namespace::HostNamespace,
        None,
    )?;
    Some(unit)
}

pub(super) fn observed_unit(
    source: &str,
    profile: &Profile,
    target: Target,
    namespace: &dyn crate::namespace::Namespace,
    source_path: Option<&std::path::Path>,
) -> Option<(Unit, crate::namespace::Witness)> {
    let config = profile
        .header_index
        .clone()
        .unwrap_or_else(|| HeaderConfig {
            complete_predefines: profile.macros_complete,
            ..HeaderConfig::default()
        });
    let mut scan = Scan::with_namespace(
        profile,
        &config,
        Language::C,
        namespace,
        source_path.map(std::path::Path::to_path_buf),
    );
    scan.preinclude();
    let active = scan.preprocess(source, source_path);
    if !scan.inventory_complete()
        || !scan.report.preprocessing_errors.is_empty()
        || scan.index.header_emission_unknown
    {
        return None;
    }
    let c99_hosted = scan.state.macros.get("__STDC_VERSION__").is_some_and(|m| matches!(m,crate::Macro::Object(s) if s.trim_end_matches(['L','l']).parse::<u32>().is_ok_and(|v|v>=199_901)))
        && !scan.state.macros.get("__STDC_HOSTED__").is_some_and(|m| matches!(m,crate::Macro::Object(s) if s=="0"));
    let remaining_macros = scan
        .state
        .macros
        .iter()
        .filter(|(_, m)| matches!(m, crate::Macro::Function(_)))
        .map(|(name, _)| name.clone())
        .collect();
    scan.state.macros.clear();
    let source = syntax::canonical_gnu_tokens(&active);
    let tree = parse(Language::C, &source)?;
    if tree.root_node().has_error() {
        return None;
    }
    let mut lower = Lower {
        scan,
        symbols: BTreeMap::new(),
        unit: Unit::default(),
        calls: BTreeSet::new(),
        max_args: if target == Target::Aarch64 { 8 } else { 6 },
        c99_hosted,
        remaining_macros,
    };
    for node in children(tree.root_node()) {
        lower.top(node, &source)?;
    }
    // A reference to a static declaration without a definition cannot be
    // externalized. Resolve internal calls after processing the entire TU.
    for name in &lower.calls {
        if let Some(decl) = lower.symbols.get(name)
            && decl.local
            && !decl.defined
        {
            return None;
        }
    }
    for (_, decl) in lower.symbols {
        if let Some(data) = decl.data {
            lower.unit.data.push(data);
        }
    }
    if lower.scan.state.expansion_failed.get() {
        return None;
    }
    Some((lower.unit, lower.scan.namespace.witness()))
}

fn single_array_declarator(mut node: Node<'_>) -> Option<Node<'_>> {
    let mut array = None;
    loop {
        if node.kind() == "array_declarator" && array.replace(node).is_some() {
            return None;
        }
        let Some(next) = node.child_by_field_name("declarator") else {
            return array;
        };
        node = next;
    }
}

impl Lower<'_> {
    fn evaluator(&self) -> Evaluator<'_> {
        Evaluator {
            profile: self.scan.profile,
            state: &self.scan.state,
            language: Language::C,
            header_lookup: None,
        }
    }
    fn constant(&self, node: Node<'_>, source: &str) -> Option<crate::Value> {
        let mut pending = vec![node];
        while let Some(n) = pending.pop() {
            if n.kind() == "type_descriptor" {
                let ty = self.resolve(CType::descriptor(n, source)?)?;
                if !self.known_type(&ty) {
                    return None;
                }
                continue;
            }
            if matches!(n.kind(), "sizeof_expression" | "alignof_expression")
                && self.scan.check_expr(n, source, &BTreeMap::new(), false) != Some(true)
            {
                return None;
            }
            let mut cursor = n.walk();
            pending.extend(n.named_children(&mut cursor));
        }
        self.evaluator().eval(node, source, false)
    }

    fn resolve(&self, ty: CType) -> Option<CType> {
        ty.resolve(&self.scan.index.type_aliases, 0)
    }
    fn layout(&self, ty: &CType) -> Option<TypeLayout> {
        match ty {
            CType::Named(name) => self.scan.state.type_layout(name),
            CType::Qualified(inner, _) => self.layout(inner),
            CType::Pointer(_) => self.scan.profile.pointer,
            _ => None,
        }
    }
    fn int(&self, ty: &CType) -> Option<Integer> {
        Integer::layout(self.layout(ty)?)
    }
    fn known_type(&self, ty: &CType) -> bool {
        match ty {
            CType::Named(name) => {
                matches!(
                    name.as_str(),
                    "void"
                        | "char"
                        | "signed char"
                        | "unsigned char"
                        | "short"
                        | "unsigned short"
                        | "int"
                        | "unsigned int"
                        | "long"
                        | "unsigned long"
                        | "long long"
                        | "unsigned long long"
                        | "_Bool"
                        | "float"
                        | "double"
                        | "long double"
                        | "__int128"
                        | "unsigned __int128"
                ) || self.scan.index.aggregates.contains_key(name)
                    || name.starts_with("struct ")
                    || name.starts_with("union ")
            }
            CType::Qualified(inner, _) | CType::Pointer(inner) | CType::Array(inner) => {
                self.known_type(inner)
            }
            CType::Function {
                result, parameters, ..
            } => self.known_type(result) && parameters.iter().all(|p| self.known_type(p)),
        }
    }
    fn register(&mut self, name: String, declaration: Declaration) -> Option<()> {
        let Declaration {
            ty,
            local,
            function: is_function,
            defined: definition,
            data,
            layout,
        } = declaration;
        if let Some(old) = self.symbols.get_mut(&name) {
            if old.ty != ty
                || old.local != local
                || old.function != is_function
                || old.layout.is_some() && layout.is_some() && old.layout != layout
            {
                return None;
            }
            if is_function && old.defined && definition {
                return None;
            }
            if let Some(data) = data {
                match &old.data {
                    Some(previous)
                        if previous.initializer.is_some() && data.initializer.is_some() =>
                    {
                        return None;
                    }
                    Some(previous) if previous.layout != data.layout => return None,
                    Some(previous) if previous.initializer.is_some() => {}
                    _ => old.data = Some(data),
                }
            }
            old.layout = old.layout.or(layout);
            old.defined |= definition;
        } else {
            // Redeclaring a header symbol with incompatible type is invalid.
            if let Some(old) = self.scan.index.signatures.get(&name)
                && self.resolve(old.clone()).as_ref() != Some(&ty)
            {
                return None;
            }
            self.symbols.insert(
                name.clone(),
                Declaration {
                    ty: ty.clone(),
                    local,
                    data,
                    function: is_function,
                    defined: definition,
                    layout,
                },
            );
        }
        self.scan.index.names.insert(name.clone());
        self.scan.index.signatures.insert(name.clone(), ty);
        // Do not turn a header-defined inline function into an external call.
        self.scan
            .index
            .addressable
            .entry(name.clone())
            .or_insert(true);
        self.scan.index.callable.entry(name).or_insert(true);
        Some(())
    }

    fn top(&mut self, node: Node<'_>, source: &str) -> Option<()> {
        match node.kind() {
            "declaration" => self.declaration(node, source),
            "function_definition" => self.function(node, source),
            "type_definition" if plain(node) => {
                let base = CType::from_base(node.child_by_field_name("type")?, node, source)?;
                let mut cursor = node.walk();
                for decl in node.children_by_field_name("declarator", &mut cursor) {
                    self.resolve(base.clone().declarator(decl, source)?)?;
                }
                self.scan.index_node(node, source);
                Some(())
            }
            "expression_statement" | "static_assert_declaration" => {
                (self.scan.static_assert(node, source) == Some(true)).then_some(())
            }
            _ => None,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one C declaration lowers its declarators and initializer semantics together"
    )]
    fn declaration(&mut self, node: Node<'_>, source: &str) -> Option<()> {
        let (local, external) = storage(node, source)?;
        // Source declarations with attributes may change linkage/ABI/layout.
        // Parameter qualifiers are supported by the structural type model,
        // so inspect function prototypes separately.
        let base_node = node.child_by_field_name("type")?;
        let base = CType::from_base(base_node, node, source)?;
        let mut cursor = node.walk();
        let decls: Vec<_> = node
            .children_by_field_name("declarator", &mut cursor)
            .collect();
        if decls.is_empty() {
            return None;
        }
        for decl in decls {
            let (decl, initializer) = if decl.kind() == "init_declarator" {
                (
                    decl.child_by_field_name("declarator")?,
                    Some(decl.child_by_field_name("value")?),
                )
            } else {
                (decl, None)
            };
            let name = decl_name(decl, source)?;
            let ty = self.resolve(base.clone().declarator(decl, source)?)?;
            if !self.known_type(&ty) {
                return None;
            }
            if matches!(ty, CType::Function { .. }) {
                if initializer.is_some() || !ordinary_call(node, source) {
                    return None;
                }
                self.register(
                    name,
                    Declaration {
                        ty,
                        local,
                        function: true,
                        defined: false,
                        data: None,
                        layout: None,
                    },
                )?;
                continue;
            }
            if !plain_declaration(node, external && initializer.is_none()) {
                return None;
            }
            let layout = match &ty {
                CType::Array(element) => {
                    let element = self.layout(element)?;
                    let dim = single_array_declarator(decl)?;
                    if dim.child_by_field_name("size").is_none() {
                        if !external || initializer.is_some() {
                            return None;
                        }
                        self.register(
                            name,
                            Declaration {
                                ty,
                                local,
                                function: false,
                                defined: false,
                                data: None,
                                layout: None,
                            },
                        )?;
                        continue;
                    }
                    let n = self
                        .constant(dim.child_by_field_name("size")?, source)?
                        .nonnegative()?;
                    TypeLayout {
                        size: element.size.checked_mul(u32::try_from(n).ok()?)?,
                        align: element.align,
                        signed: None,
                        rank: 0,
                    }
                }
                _ => self.layout(&ty)?,
            };
            if layout.size == 0
                || layout.size > MAX_DATA
                || !layout.align.is_power_of_two()
                || layout.align > 16
            {
                return None;
            }
            let init = if let Some(init) = initializer {
                let v = self.constant(init, source)?;
                let bits = if matches!(ty, CType::Pointer(_)) {
                    if v.truth() {
                        return None;
                    }
                    0
                } else {
                    self.int(&ty)?;
                    v.cast_bits(layout)?
                };
                Some(bits.to_le_bytes()[..layout.size as usize].to_vec())
            } else {
                None
            };
            let definition = !external || init.is_some();
            let data = definition.then(|| Data {
                name: name.clone(),
                local,
                layout,
                initializer: init,
            });
            self.register(
                name,
                Declaration {
                    ty,
                    local,
                    function: false,
                    defined: definition,
                    data,
                    layout: Some(layout),
                },
            )?;
        }
        Some(())
    }

    fn discard(
        &self,
        expr: Node<'_>,
        source: &str,
        locals: &BTreeMap<String, Local>,
    ) -> Option<()> {
        match expr.kind() {
            "parenthesized_expression" => self.discard(expr.named_child(0)?, source, locals),
            "identifier" => {
                let name = text(expr, source);
                if locals.contains_key(name) {
                    return Some(());
                }
                if let Some(ty) = self.scan.index.signatures.get(name) {
                    let ty = self.resolve(ty.clone())?;
                    if matches!(ty, CType::Qualified(..)) {
                        return None;
                    }
                    return Some(());
                }
                // Enum constants have no signature, but a visible enumerator
                // is a harmless discarded integer expression.
                self.scan.index.names.contains(name).then_some(())
            }
            "sizeof_expression" | "alignof_expression" => {
                // sizeof a non-VLA complete type or object is unevaluated.
                if self.scan.check_expr(expr, source, locals, false) != Some(true) {
                    return None;
                }
                Some(())
            }
            "cast_expression" => {
                if text(expr.child_by_field_name("type")?, source).trim() != "void" {
                    return None;
                }
                self.discard(expr.child_by_field_name("value")?, source, locals)
            }
            "assignment_expression" => {
                // A constant write to an in-bounds nonescaping local array.
                let lhs = expr.child_by_field_name("left")?;
                let rhs = expr.child_by_field_name("right")?;
                if lhs.kind() != "subscript_expression"
                    || text(expr.child_by_field_name("operator")?, source) != "="
                {
                    return None;
                }
                let base = lhs.child_by_field_name("argument")?;
                if base.kind() != "identifier" || !locals.contains_key(text(base, source)) {
                    return None;
                }
                self.constant(rhs, source)?;
                (self.scan.check_expr(lhs, source, locals, false) == Some(true)).then_some(())
            }
            _ => self.constant(expr, source).map(|_| ()),
        }
    }
}

mod scalar;
