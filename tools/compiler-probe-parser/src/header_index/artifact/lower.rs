use super::{Argument, Call, Data, Function, Integer, Return, Target, Unit};
use crate::{
    Evaluator, Language, Profile, TypeLayout,
    c_type::CType,
    header_index::{HeaderConfig, Local, Scan, children, decl_name},
    parser, syntax, text,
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
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if node.is_error()
            || node.is_missing()
            || matches!(
                node.kind(),
                "attribute_specifier"
                    | "attribute_declaration"
                    | "gnu_asm_expression"
                    | "asm_statement"
                    | "ms_declspec_modifier"
                    | "type_qualifier"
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
    source_path: Option<std::path::PathBuf>,
) -> Option<(Unit, crate::namespace::Witness)> {
    let config = profile.header_index.clone().unwrap_or(HeaderConfig {
        complete_predefines: profile.macros_complete,
        ..HeaderConfig::default()
    });
    let mut scan = Scan::with_namespace(
        profile,
        &config,
        Language::C,
        namespace,
        source_path.clone(),
    );
    scan.preinclude();
    let active = scan.preprocess(source, source_path.as_deref());
    if !scan.inventory_complete()
        || !scan.report.preprocessing_errors.is_empty()
        || scan.index.header_emission_unknown
    {
        return None;
    }
    let c99_hosted = scan.state.macros.get("__STDC_VERSION__").is_some_and(|m| matches!(m,crate::Macro::Object(s) if s.trim_end_matches(['L','l']).parse::<u32>().is_ok_and(|v|v>=199901)))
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
    let tree = parser(Language::C).parse(&source, None)?;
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
        if let Some(decl) = lower.symbols.get(name) {
            if decl.local && !decl.defined {
                return None;
            }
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
            if matches!(n.kind(), "sizeof_expression" | "alignof_expression") {
                if self.scan.check_expr(n, source, &BTreeMap::new(), false) != Some(true) {
                    return None;
                }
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
            CType::Named(name) => self.scan.state.types.get(name).copied(),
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
    fn result(&self, ty: &CType) -> Option<Option<Integer>> {
        if ty == &CType::Named("void".into()) {
            Some(None)
        } else {
            Some(Some(self.int(ty)?))
        }
    }

    fn register(
        &mut self,
        name: String,
        ty: CType,
        local: bool,
        is_function: bool,
        definition: bool,
        data: Option<Data>,
        layout: Option<TypeLayout>,
    ) -> Option<()> {
        if let Some(old) = self.symbols.get_mut(&name) {
            if old.ty != ty
                || old.local != local
                || old.function != is_function
                || old.layout != layout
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
            old.defined |= definition;
        } else {
            // Redeclaring a header symbol with incompatible type is invalid.
            if let Some(old) = self.scan.index.signatures.get(&name) {
                if self.resolve(old.clone()).as_ref() != Some(&ty) {
                    return None;
                }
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
                self.register(name, ty, local, true, false, None, None)?;
                continue;
            }
            if !plain(node) {
                return None;
            }
            let layout = match &ty {
                CType::Array(element) => {
                    let element = self.layout(element)?;
                    if decl.kind() != "array_declarator"
                        || !decl
                            .child_by_field_name("declarator")
                            .is_some_and(|d| d.kind() == "identifier")
                    {
                        return None;
                    }
                    let n = self
                        .evaluator()
                        .eval(decl.child_by_field_name("size")?, source, false)?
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
            self.register(name, ty, local, false, definition, data, Some(layout))?;
        }
        Some(())
    }

    fn function(&mut self, node: Node<'_>, source: &str) -> Option<()> {
        let (local, external) = storage(node, source)?;
        if external || !plain(node) {
            return None;
        }
        let ty = self.resolve(CType::from_base(
            node.child_by_field_name("type")?,
            node,
            source,
        )?)?;
        let result = self.result(&ty)?;
        let decl = node.child_by_field_name("declarator")?;
        if decl.kind() != "function_declarator" {
            return None;
        }
        let name_node = decl.child_by_field_name("declarator")?;
        if name_node.kind() != "identifier" {
            return None;
        }
        let name = text(name_node, source).to_owned();
        let params = children(decl.child_by_field_name("parameters")?).collect::<Vec<_>>();
        if !(params.is_empty() || params.len() == 1 && text(params[0], source).trim() == "void") {
            return None;
        }
        let signature = CType::Function {
            result: Box::new(ty.clone()),
            parameters: Vec::new(),
            variadic: false,
        };
        self.register(name.clone(), signature, local, true, true, None, None)?;
        let mut calls = Vec::new();
        let mut returns = None;
        let mut locals = BTreeMap::new();
        for stmt in children(node.child_by_field_name("body")?) {
            if returns.is_some() {
                return None;
            }
            match stmt.kind() {
                "return_statement" => {
                    let expression = stmt.named_child(0);
                    returns = Some(match (result, expression) {
                        (None, None) => Return::Void,
                        (Some(_), Some(expr)) if expr.kind() == "call_expression" => {
                            let call = self.call(expr, source)?;
                            call.result?;
                            Return::Call(call)
                        }
                        (Some(_), Some(expr)) => {
                            let v = self.constant(expr, source)?;
                            Return::Integer(v.cast_bits(self.layout(&ty)?)?)
                        }
                        _ => return None,
                    });
                }
                "expression_statement" => {
                    let Some(expr) = stmt.named_child(0) else {
                        continue;
                    };
                    if expr.kind() == "call_expression" {
                        calls.push(self.call(expr, source)?);
                    } else {
                        self.discard(expr, source, &locals)?;
                    }
                }
                "declaration" => {
                    // Automatic or nonescaping static locals whose values are
                    // never used by emitted code can be elided. Reject all
                    // initializers, volatile qualifiers, and unknown bounds.
                    if !plain(stmt)
                        || children(stmt).any(|n| {
                            n.kind() == "storage_class_specifier"
                                && !matches!(text(n, source), "static" | "auto" | "register")
                        })
                    {
                        return None;
                    }
                    let mut cursor = stmt.walk();
                    if stmt
                        .children_by_field_name("declarator", &mut cursor)
                        .any(|n| n.kind() == "init_declarator")
                    {
                        return None;
                    }
                    if self.scan.check_declaration(stmt, source, &mut locals) != Some(true) {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        let returns = returns.or_else(|| {
            if result.is_none() {
                Some(Return::Void)
            } else if name == "main"
                && result
                    == Some(Integer {
                        size: 4,
                        signed: true,
                    })
                && self.c99_hosted
            {
                Some(Return::Integer(0))
            } else {
                None
            }
        })?;
        self.unit.functions.push(Function {
            name,
            local,
            result,
            calls,
            returns,
        });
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

    fn call(&mut self, node: Node<'_>, source: &str) -> Option<Call> {
        let function = node.child_by_field_name("function")?;
        if function.kind() != "identifier" {
            return None;
        }
        let name = text(function, source).to_owned();
        if self.remaining_macros.contains(&name) {
            return None;
        }
        if !self
            .scan
            .index
            .callable
            .get(&name)
            .copied()
            .unwrap_or(false)
        {
            return None;
        }
        let CType::Function {
            result,
            parameters,
            variadic,
        } = self.resolve(self.scan.index.signatures.get(&name)?.clone())?
        else {
            return None;
        };
        let result = if matches!(result.as_ref(), CType::Pointer(_)) {
            None
        } else {
            self.result(&result)?
        };
        let args = children(node.child_by_field_name("arguments")?).collect::<Vec<_>>();
        if args.len() < parameters.len()
            || !variadic && args.len() != parameters.len()
            || args.len() > self.max_args
        {
            return None;
        }
        let mut arguments = Vec::new();
        for (i, arg) in args.into_iter().enumerate() {
            arguments.push(self.argument(arg, source, parameters.get(i))?);
        }
        self.calls.insert(name.clone());
        Some(Call {
            name,
            args: arguments,
            variadic,
            result,
        })
    }

    fn argument(
        &self,
        node: Node<'_>,
        source: &str,
        parameter: Option<&CType>,
    ) -> Option<Argument> {
        if matches!(node.kind(), "string_literal" | "concatenated_string") {
            if let Some(parameter) = parameter {
                let CType::Pointer(inner) = parameter else {
                    return None;
                };
                let base = inner.as_ref().clone().unqualified();
                if !matches!(base, CType::Named(ref s) if matches!(s.as_str(),"char" | "void")) {
                    return None;
                }
            }
            let mut bytes = crate::runtime::literal_string(node, source)?.into_bytes();
            bytes.push(0);
            return Some(Argument::Bytes(bytes));
        }
        let value = self.constant(node, source)?;
        let bits = match parameter {
            Some(CType::Pointer(_)) => {
                if value.truth() {
                    return None;
                }
                0
            }
            Some(ty) => {
                self.int(ty)?;
                value.cast_bits(self.layout(ty)?)?
            }
            None => value
                .promoted(*self.scan.state.types.get("int")?)?
                .integer_bits()?,
        };
        Some(Argument::Integer(bits))
    }
}
