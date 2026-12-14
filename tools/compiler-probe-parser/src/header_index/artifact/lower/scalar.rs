//! Typed scalar expressions and structured control flow. Locals occupy
//! nonescaping frame slots; their initialization is tracked across branches.
use super::{
    Argument, BTreeMap, Binary, CType, Call, Declaration, Function, Integer, Language, Local,
    Lower, Node, ScalarExpr, ScalarKind, Statement, TypeLayout, children, decl_name, parse, plain,
    storage, syntax, text,
};

const MAX_LOCALS: usize = 128;
const MAX_DEPTH: usize = 64;
const POINTER: Integer = Integer {
    size: 8,
    signed: false,
};

#[derive(Clone)]
struct Typed {
    ty: CType,
    expr: ScalarExpr,
}

impl Typed {
    const fn new(ty: CType, repr: Integer, kind: ScalarKind) -> Self {
        Self {
            ty,
            expr: ScalarExpr { repr, kind },
        }
    }
    const fn is_null_constant(&self) -> bool {
        matches!(self.expr.kind, ScalarKind::Constant(0)) && matches!(self.ty, CType::Named(_))
    }
}

#[derive(Clone)]
struct Slot {
    ty: CType,
    index: usize,
    initialized: bool,
}

#[derive(Clone, Default)]
struct Locals {
    names: BTreeMap<String, Local>,
    slots: BTreeMap<String, Slot>,
}

#[derive(Default)]
struct FrameRequirements {
    slots: usize,
    /// An automatic aggregate or array whose storage was elided by the
    /// small probe backend. GCC may still instrument it in this context.
    opaque_locals: bool,
}

#[derive(Clone, Copy)]
struct FunctionBody<'a> {
    source: &'a str,
    result: &'a CType,
}

fn integer_name(layout: TypeLayout) -> Option<CType> {
    let name = match (layout.rank, layout.signed?) {
        (1, true) => "signed char",
        (1, false) => "unsigned char",
        (2, true) => "short",
        (2, false) => "unsigned short",
        (3, true) => "int",
        (3, false) => "unsigned int",
        (4, true) => "long",
        (4, false) => "unsigned long",
        (5, true) => "long long",
        (5, false) => "unsigned long long",
        _ => return None,
    };
    Some(CType::Named(name.into()))
}

fn nonvolatile(ty: CType) -> Option<CType> {
    match ty {
        CType::Qualified(inner, q) => {
            if q.iter()
                .any(|q| matches!(q.as_str(), "volatile" | "Atomic"))
            {
                None
            } else {
                nonvolatile(*inner)
            }
        }
        ty => Some(ty),
    }
}

const fn object_pointer(ty: &CType) -> bool {
    !matches!(ty, CType::Function { .. })
}

fn split_qualifiers(ty: &CType) -> (&CType, &[String]) {
    match ty {
        CType::Qualified(inner, q) => (inner, q),
        other => (other, &[]),
    }
}

fn pointer_convertible(from: &CType, to: &CType) -> bool {
    let (a, aq) = split_qualifiers(from);
    let (b, bq) = split_qualifiers(to);
    if !aq.iter().all(|q| bq.contains(q)) {
        return false;
    }
    a == b
        || object_pointer(a)
            && object_pointer(b)
            && (matches!(a,CType::Named(s) if s=="void")
                || matches!(b,CType::Named(s) if s=="void"))
}

fn scalar_spelling(ty: &CType) -> Option<String> {
    match ty {
        CType::Named(name) => Some(name.clone()),
        CType::Pointer(inner) => Some(format!("{} *", scalar_spelling(inner)?)),
        CType::Qualified(inner, q) => Some(format!("{} {}", scalar_spelling(inner)?, q.join(" "))),
        _ => None,
    }
}

const fn bits_mask(size: u32) -> u64 {
    u64::MAX >> (64 - size * 8)
}

const fn constant_convert(bits: u64, from: Integer, to: Integer) -> u64 {
    let bits = bits & bits_mask(from.size);
    let extended = if from.signed && bits & (1u64 << (from.size * 8 - 1)) != 0 {
        bits | !bits_mask(from.size)
    } else {
        bits
    };
    extended & bits_mask(to.size)
}

impl Lower<'_> {
    fn scalar_repr(&self, ty: &CType) -> Option<Integer> {
        match ty {
            CType::Pointer(_) => Some(POINTER),
            _ => self.int(ty),
        }
    }

    fn from_constant(value: crate::Value) -> Option<Typed> {
        let layout = value.layout();
        let ty = integer_name(layout)?;
        let repr = Integer::layout(layout)?;
        Some(Typed::new(
            ty,
            repr,
            ScalarKind::Constant(value.integer_bits()?),
        ))
    }

    fn int_constant(n: u64) -> Typed {
        Typed::new(
            CType::Named("int".into()),
            Integer {
                size: 4,
                signed: true,
            },
            ScalarKind::Constant(n),
        )
    }

    fn convert(&self, value: Typed, ty: CType, explicit: bool) -> Option<Typed> {
        let ty = nonvolatile(ty)?;
        let repr = self.scalar_repr(&ty)?;
        let allowed = match (&value.ty, &ty) {
            (CType::Pointer(a), CType::Pointer(b)) => explicit || pointer_convertible(a, b),
            (CType::Pointer(_), CType::Named(_)) => explicit && repr.size == POINTER.size,
            (CType::Named(_), CType::Pointer(_)) => {
                value.is_null_constant() || explicit && value.expr.repr.size == POINTER.size
            }
            (CType::Named(_), CType::Named(_)) => true,
            _ => false,
        };
        if !allowed {
            return None;
        }
        let expr = if let ScalarKind::Constant(bits) = &value.expr.kind {
            ScalarExpr {
                repr,
                kind: ScalarKind::Constant(constant_convert(*bits, value.expr.repr, repr)),
            }
        } else if value.expr.repr == repr {
            value.expr
        } else {
            ScalarExpr {
                repr,
                kind: ScalarKind::Convert(Box::new(value.expr)),
            }
        };
        Some(Typed { ty, expr })
    }

    fn integer_common(&self, a: &CType, b: &CType) -> Option<CType> {
        if !matches!(a, CType::Named(_)) || !matches!(b, CType::Named(_)) {
            return None;
        }
        integer_name(crate::Value::usual_layout(
            self.layout(a)?,
            self.layout(b)?,
            self.scan.state.type_layout("int")?,
        )?)
    }

    fn common(&self, a: Typed, b: Typed, pointers: bool) -> Option<(Typed, Typed)> {
        let ty = if pointers {
            match (&a.ty, &b.ty) {
                (CType::Pointer(x), CType::Pointer(y)) if pointer_convertible(x, y) => b.ty.clone(),
                (CType::Pointer(x), CType::Pointer(y)) if pointer_convertible(y, x) => a.ty.clone(),
                (CType::Pointer(_), _) if b.is_null_constant() => a.ty.clone(),
                (_, CType::Pointer(_)) if a.is_null_constant() => b.ty.clone(),
                _ => self.integer_common(&a.ty, &b.ty)?,
            }
        } else {
            self.integer_common(&a.ty, &b.ty)?
        };
        Some((
            self.convert(a, ty.clone(), false)?,
            self.convert(b, ty, false)?,
        ))
    }

    fn truth(&self, value: Typed) -> Option<Typed> {
        if let ScalarKind::Constant(bits) = value.expr.kind {
            return Some(Self::int_constant(u64::from(bits != 0)));
        }
        let zero = Typed::new(value.ty.clone(), value.expr.repr, ScalarKind::Constant(0));
        // Compare narrow integers after ordinary integral promotion.
        let (value, zero) = self.common(value, zero, true)?;
        Some(Self::binary_value(Binary::Ne, value, zero))
    }

    fn binary_value(op: Binary, left: Typed, right: Typed) -> Typed {
        let (ty, repr) = if op.comparison() {
            (
                CType::Named("int".into()),
                Integer {
                    size: 4,
                    signed: true,
                },
            )
        } else {
            (left.ty.clone(), left.expr.repr)
        };
        Typed::new(
            ty,
            repr,
            ScalarKind::Binary {
                op,
                left: Box::new(left.expr),
                right: Box::new(right.expr),
            },
        )
    }

    fn select_value(condition: Typed, yes: Typed, no: Typed) -> Typed {
        if let ScalarKind::Constant(bits) = condition.expr.kind {
            return if bits != 0 { yes } else { no };
        }
        Typed::new(
            yes.ty,
            yes.expr.repr,
            ScalarKind::Select {
                condition: Box::new(condition.expr),
                yes: Box::new(yes.expr),
                no: Box::new(no.expr),
            },
        )
    }

    fn symbol_address(&mut self, name: &str) -> Option<(CType, ScalarExpr)> {
        if !self
            .scan
            .index
            .addressable
            .get(name)
            .copied()
            .unwrap_or(false)
        {
            return None;
        }
        let ty = self.resolve(self.scan.index.signatures.get(name)?.clone())?;
        if !self.known_type(&ty) {
            return None;
        }
        let function = matches!(ty, CType::Function { .. });
        let local = self.symbols.get(name).is_some_and(|s| s.local);
        self.calls.insert(name.into());
        Some((
            ty,
            ScalarExpr {
                repr: POINTER,
                kind: ScalarKind::Address {
                    name: name.into(),
                    function,
                    local,
                },
            },
        ))
    }

    fn read_address(&self, ty: CType, address: ScalarExpr) -> Option<Typed> {
        // Array-to-pointer and function-to-pointer decay do not load memory.
        let ty = nonvolatile(ty)?;
        match ty {
            CType::Array(element) => Some(Typed {
                ty: CType::Pointer(element),
                expr: address,
            }),
            CType::Function { .. } => Some(Typed {
                ty: CType::Pointer(Box::new(ty)),
                expr: address,
            }),
            ty => {
                let repr = self.scalar_repr(&ty)?;
                Some(Typed::new(ty, repr, ScalarKind::Read(Box::new(address))))
            }
        }
    }

    fn scalar(
        &mut self,
        node: Node<'_>,
        source: &str,
        locals: &Locals,
        depth: usize,
    ) -> Option<Typed> {
        if depth >= MAX_DEPTH {
            return None;
        }
        if !self.scan.index.type_aliases.is_empty() {
            let raw = text(node, source);
            let normalized = syntax::rewrite_parenthesized_types(raw, |name| {
                if locals.names.contains_key(name) {
                    return None;
                }
                let ty = self.resolve(self.scan.index.type_aliases.get(name)?.clone())?;
                if !self.known_type(&ty) {
                    return None;
                }
                scalar_spelling(&ty)
            });
            if normalized != raw {
                let wrapper = format!("int f(void){{return {normalized};}}");
                let tree = parse(Language::C, &wrapper)?;
                if tree.root_node().has_error() {
                    return None;
                }
                let node = tree
                    .root_node()
                    .named_child(0)?
                    .child_by_field_name("body")?
                    .named_child(0)?
                    .named_child(0)?;
                return self.scalar_inner(node, &wrapper, locals, depth);
            }
        }
        self.scalar_inner(node, source, locals, depth)
    }

    fn scalar_binary(
        &mut self,
        node: Node<'_>,
        source: &str,
        locals: &Locals,
        next: usize,
    ) -> Option<Typed> {
        let op = text(node.child_by_field_name("operator")?, source);
        let a = self.scalar(node.child_by_field_name("left")?, source, locals, next)?;
        let b = self.scalar(node.child_by_field_name("right")?, source, locals, next)?;
        if matches!(op, "&&" | "||") {
            let a = self.truth(a)?;
            let b = self.truth(b)?;
            return Some(if op == "&&" {
                Self::select_value(a, b, Self::int_constant(0))
            } else {
                Self::select_value(a, Self::int_constant(1), b)
            });
        }
        let op = match op {
            "+" => Binary::Add,
            "-" => Binary::Sub,
            "*" => Binary::Mul,
            "&" => Binary::And,
            "|" => Binary::Or,
            "^" => Binary::Xor,
            "==" => Binary::Eq,
            "!=" => Binary::Ne,
            "<" => Binary::Lt,
            "<=" => Binary::Le,
            ">" => Binary::Gt,
            ">=" => Binary::Ge,
            _ => return self.fold(node, source, locals),
        };
        let (a, b) = self.common(a, b, matches!(op, Binary::Eq | Binary::Ne))?;
        if let Some(value) = self.fold(node, source, locals) {
            return Some(value);
        }
        Some(Self::binary_value(op, a, b))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "dispatch covers the scalar expression grammar and type checking"
    )]
    fn scalar_inner(
        &mut self,
        node: Node<'_>,
        source: &str,
        locals: &Locals,
        depth: usize,
    ) -> Option<Typed> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let next = depth + 1;
        // Handle operators structurally before constant folding. In particular
        // short-circuiting does not excuse a malformed/untyped other operand.
        match node.kind() {
            "parenthesized_expression" => self.scalar(node.named_child(0)?, source, locals, next),
            "identifier" => {
                let name = text(node, source);
                if let Some(slot) = locals.slots.get(name) {
                    if !slot.initialized {
                        return None;
                    }
                    return Some(Typed::new(
                        slot.ty.clone(),
                        self.scalar_repr(&slot.ty)?,
                        ScalarKind::Local(slot.index),
                    ));
                }
                if locals.names.contains_key(name) {
                    return None;
                }
                if let Some(value) = self.constant(node, source) {
                    return Self::from_constant(value);
                }
                let (ty, addr) = self.symbol_address(name)?;
                self.read_address(ty, addr)
            }
            "pointer_expression" => {
                let arg = node.child_by_field_name("argument")?;
                match text(node.child_by_field_name("operator")?, source) {
                    "&" if arg.kind() == "identifier" => {
                        let name = text(arg, source);
                        if locals.names.contains_key(name) {
                            return None;
                        }
                        let (ty, expr) = self.symbol_address(name)?;
                        Some(Typed {
                            ty: CType::Pointer(Box::new(ty)),
                            expr,
                        })
                    }
                    "*" => {
                        let pointer = self.scalar(arg, source, locals, next)?;
                        let CType::Pointer(ty) = pointer.ty else {
                            return None;
                        };
                        self.read_address(*ty, pointer.expr)
                    }
                    _ => None,
                }
            }
            "cast_expression" => {
                let ty = self.resolve(CType::descriptor(
                    node.child_by_field_name("type")?,
                    source,
                )?)?;
                if !self.known_type(&ty) {
                    return None;
                }
                let value =
                    self.scalar(node.child_by_field_name("value")?, source, locals, next)?;
                self.convert(value, ty, true)
            }
            "unary_expression" => {
                let op = text(node.child_by_field_name("operator")?, source);
                if op == "!" {
                    let v =
                        self.scalar(node.child_by_field_name("argument")?, source, locals, next)?;
                    let v = self.truth(v)?;
                    if let ScalarKind::Constant(bits) = v.expr.kind {
                        return Some(Self::int_constant(u64::from(bits == 0)));
                    }
                    return Some(Self::binary_value(Binary::Eq, v, Self::int_constant(0)));
                }
                // Fold pure constants with the existing integer evaluator.
                self.fold(node, source, locals)
            }
            "binary_expression" => self.scalar_binary(node, source, locals, next),
            "conditional_expression" => {
                let condition =
                    self.scalar(node.child_by_field_name("condition")?, source, locals, next)?;
                let yes = self.scalar(
                    node.child_by_field_name("consequence")?,
                    source,
                    locals,
                    next,
                )?;
                let no = self.scalar(
                    node.child_by_field_name("alternative")?,
                    source,
                    locals,
                    next,
                )?;
                let (yes, no) = self.common(yes, no, true)?;
                if let Some(value) = self.fold(node, source, locals) {
                    return Some(value);
                }
                Some(Self::select_value(condition, yes, no))
            }
            "call_expression" => {
                let (call, ty) = self.call(node, source, locals, next)?;
                let repr = self.scalar_repr(&ty)?;
                Some(Typed::new(ty, repr, ScalarKind::Call(Box::new(call))))
            }
            _ => self.fold(node, source, locals),
        }
    }

    fn fold(&self, node: Node<'_>, source: &str, locals: &Locals) -> Option<Typed> {
        // A local identifier may shadow a global or a typedef; the static
        // expression evaluator does not model its value or its scope.
        let mut pending = vec![node];
        while let Some(n) = pending.pop() {
            if matches!(n.kind(), "identifier" | "type_identifier")
                && locals.names.contains_key(text(n, source))
            {
                return None;
            }
            pending.extend(children(n));
        }
        Self::from_constant(self.constant(node, source)?)
    }

    fn call(
        &mut self,
        node: Node<'_>,
        source: &str,
        locals: &Locals,
        depth: usize,
    ) -> Option<(Call, CType)> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let function = node.child_by_field_name("function")?;
        if function.kind() != "identifier" {
            return None;
        }
        let name = text(function, source).to_owned();
        if locals.names.contains_key(&name)
            || self.remaining_macros.contains(&name)
            || !self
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
        let result = nonvolatile(*result)?;
        if result != CType::Named("void".into()) {
            self.scalar_repr(&result)?;
        }
        let args = children(node.child_by_field_name("arguments")?).collect::<Vec<_>>();
        if args.len() < parameters.len()
            || !variadic && args.len() != parameters.len()
            || args.len() > self.max_args
        {
            return None;
        }
        let mut arguments = Vec::new();
        for (i, arg) in args.into_iter().enumerate() {
            arguments.push(self.argument(arg, source, parameters.get(i), locals, depth + 1)?);
        }
        self.calls.insert(name.clone());
        Some((
            Call {
                name,
                args: arguments,
                variadic,
            },
            result,
        ))
    }

    fn argument(
        &mut self,
        node: Node<'_>,
        source: &str,
        parameter: Option<&CType>,
        locals: &Locals,
        depth: usize,
    ) -> Option<Argument> {
        if matches!(node.kind(), "string_literal" | "concatenated_string") {
            if let Some(parameter) = parameter {
                let CType::Pointer(inner) = parameter else {
                    return None;
                };
                let base = inner.as_ref().clone().unqualified();
                if !matches!(base,CType::Named(ref s) if matches!(s.as_str(),"char"|"void")) {
                    return None;
                }
            }
            let mut bytes = crate::runtime::literal_string(node, source)?.into_bytes();
            bytes.push(0);
            return Some(Argument::Bytes(bytes));
        }
        let value = self.scalar(node, source, locals, depth)?;
        let target = if let Some(parameter) = parameter {
            parameter.clone()
        } else if matches!(value.ty, CType::Pointer(_)) {
            value.ty.clone()
        } else {
            self.integer_common(&value.ty, &CType::Named("int".into()))?
        };
        let value = self.convert(value, target, false)?;
        if let ScalarKind::Constant(bits) = value.expr.kind {
            Some(Argument::Integer(bits))
        } else {
            Some(Argument::Runtime(Box::new(value.expr)))
        }
    }

    fn return_stmt(
        &mut self,
        node: Node<'_>,
        source: &str,
        locals: &Locals,
        result: &CType,
    ) -> Option<Statement> {
        match node.named_child(0) {
            None if *result == CType::Named("void".into()) => Some(Statement::Return(None)),
            Some(expr) if *result != CType::Named("void".into()) => {
                let value = self.scalar(expr, source, locals, 0)?;
                Some(Statement::Return(Some(
                    self.convert(value, result.clone(), false)?.expr,
                )))
            }
            _ => None,
        }
    }

    fn local_declaration(
        &mut self,
        node: Node<'_>,
        source: &str,
        locals: &mut Locals,
        frame: &mut FrameRequirements,
        out: &mut Vec<Statement>,
    ) -> Option<()> {
        if !plain(node)
            || children(node).any(|n| {
                n.kind() == "storage_class_specifier"
                    && !matches!(text(n, source), "static" | "auto" | "register")
            })
        {
            return None;
        }
        let static_storage = children(node)
            .any(|n| n.kind() == "storage_class_specifier" && text(n, source) == "static");
        let base = CType::from_base(node.child_by_field_name("type")?, node, source)?;
        let mut cursor = node.walk();
        let decls = node
            .children_by_field_name("declarator", &mut cursor)
            .collect::<Vec<_>>();
        // Nonescaping arrays/aggregates keep the legacy discard path. Do not
        // erase initializers, or mix a modeled scalar with an opaque object.
        let scalar_decls = decls
            .iter()
            .map(|d| {
                let (decl, init) = if d.kind() == "init_declarator" {
                    (
                        d.child_by_field_name("declarator")?,
                        d.child_by_field_name("value"),
                    )
                } else {
                    (*d, None)
                };
                let ty = self.resolve(base.clone().declarator(decl, source)?)?;
                let name = decl_name(decl, source)?;
                self.scalar_repr(&ty)?;
                self.known_type(&ty).then_some((name, ty, init))
            })
            .collect::<Option<Vec<_>>>();
        let Some(decls) = scalar_decls.filter(|_| !static_storage) else {
            if decls.iter().any(|n| n.kind() == "init_declarator") {
                return None;
            }
            if self.scan.check_declaration(node, source, &mut locals.names) != Some(true) {
                return None;
            }
            frame.opaque_locals |= !static_storage;
            return Some(());
        };
        for (name, ty, init) in decls {
            if locals.names.contains_key(&name)
                || self.scan.index.type_aliases.contains_key(&name)
                || frame.slots >= MAX_LOCALS
            {
                return None;
            }
            let index = frame.slots;
            frame.slots += 1;
            let name_ty = match &ty {
                CType::Named(name) => name.clone(),
                _ => "<scalar pointer>".into(),
            };
            locals.names.insert(
                name.clone(),
                Local {
                    ty: name_ty,
                    array_len: None,
                },
            );
            locals.slots.insert(
                name.clone(),
                Slot {
                    ty: ty.clone(),
                    index,
                    initialized: false,
                },
            );
            if let Some(init) = init {
                let value = self.scalar(init, source, locals, 0)?;
                out.push(Statement::Store(
                    index,
                    self.convert(value, ty, false)?.expr,
                ));
                locals.slots.get_mut(&name)?.initialized = true;
            }
        }
        Some(())
    }

    fn expression_statement(
        &mut self,
        node: Node<'_>,
        source: &str,
        locals: &mut Locals,
        out: &mut Vec<Statement>,
    ) -> Option<bool> {
        let Some(expr) = node.named_child(0) else {
            return Some(false);
        };
        if expr.kind() == "call_expression" {
            let (call, _) = self.call(expr, source, locals, 0)?;
            out.push(Statement::Call(call));
        } else if expr.kind() == "assignment_expression"
            && text(expr.child_by_field_name("operator")?, source) == "="
            && expr.child_by_field_name("left")?.kind() == "identifier"
        {
            let name = text(expr.child_by_field_name("left")?, source);
            let slot = locals.slots.get(name)?.clone();
            let value = self.scalar(expr.child_by_field_name("right")?, source, locals, 0)?;
            out.push(Statement::Store(
                slot.index,
                self.convert(value, slot.ty, false)?.expr,
            ));
            locals.slots.get_mut(name)?.initialized = true;
        } else {
            self.discard(expr, source, &locals.names)?;
        }
        Some(false)
    }

    fn statement(
        &mut self,
        node: Node<'_>,
        context: FunctionBody<'_>,
        locals: &mut Locals,
        frame: &mut FrameRequirements,
        out: &mut Vec<Statement>,
        depth: usize,
    ) -> Option<bool> {
        let FunctionBody { source, result } = context;
        if depth >= MAX_DEPTH {
            return None;
        }
        match node.kind() {
            "return_statement" => {
                out.push(self.return_stmt(node, source, locals, result)?);
                Some(true)
            }
            "declaration" => {
                self.local_declaration(node, source, locals, frame, out)?;
                Some(false)
            }
            "expression_statement" => self.expression_statement(node, source, locals, out),
            "compound_statement" => {
                let mut scoped = locals.clone();
                let mut terminated = false;
                for child in children(node) {
                    if terminated {
                        return None;
                    }
                    terminated =
                        self.statement(child, context, &mut scoped, frame, out, depth + 1)?;
                }
                for (name, slot) in &mut locals.slots {
                    slot.initialized = scoped.slots.get(name)?.initialized;
                }
                Some(terminated)
            }
            "if_statement" => {
                let condition =
                    self.scalar(node.child_by_field_name("condition")?, source, locals, 0)?;
                let mut yes = Vec::new();
                let mut no = Vec::new();
                let mut yscope = locals.clone();
                let mut nscope = locals.clone();
                let y = self.statement(
                    node.child_by_field_name("consequence")?,
                    context,
                    &mut yscope,
                    frame,
                    &mut yes,
                    depth + 1,
                )?;
                let n = if let Some(alt) = node.child_by_field_name("alternative") {
                    let alt = if alt.kind() == "else_clause" {
                        alt.named_child(0)?
                    } else {
                        alt
                    };
                    self.statement(alt, context, &mut nscope, frame, &mut no, depth + 1)?
                } else {
                    false
                };
                if let ScalarKind::Constant(bits) = condition.expr.kind {
                    let (branch, scope, terminated) = if bits != 0 {
                        (yes, yscope, y)
                    } else {
                        (no, nscope, n)
                    };
                    for (name, slot) in &mut locals.slots {
                        slot.initialized = scope.slots.get(name)?.initialized;
                    }
                    out.extend(branch);
                    return Some(terminated);
                }
                for (name, slot) in &mut locals.slots {
                    slot.initialized = (y || yscope.slots.get(name)?.initialized)
                        && (n || nscope.slots.get(name)?.initialized);
                }
                out.push(Statement::If {
                    condition: condition.expr,
                    yes,
                    no,
                });
                Some(y && n)
            }
            _ => None,
        }
    }

    pub(super) fn function(&mut self, node: Node<'_>, source: &str) -> Option<()> {
        let (local, external) = storage(node, source)?;
        if external || !plain(node) {
            return None;
        }
        let base = self.resolve(CType::from_base(
            node.child_by_field_name("type")?,
            node,
            source,
        )?)?;
        let decl = node.child_by_field_name("declarator")?;
        let (name, signature) = if decl.kind() == "function_declarator" {
            let name_node = decl.child_by_field_name("declarator")?;
            if name_node.kind() != "identifier" {
                return None;
            }
            let params = children(decl.child_by_field_name("parameters")?).collect::<Vec<_>>();
            if !(params.is_empty() || params.len() == 1 && text(params[0], source).trim() == "void")
            {
                return None;
            }
            (
                text(name_node, source).to_owned(),
                CType::Function {
                    result: Box::new(base),
                    parameters: Vec::new(),
                    variadic: false,
                },
            )
        } else {
            (
                decl_name(decl, source)?,
                self.resolve(base.declarator(decl, source)?)?,
            )
        };
        let CType::Function {
            result,
            parameters,
            variadic,
        } = &signature
        else {
            return None;
        };
        if !parameters.is_empty() || *variadic || !self.known_type(result) {
            return None;
        }
        let result = result.as_ref().clone();
        if result != CType::Named("void".into()) {
            self.scalar_repr(&result)?;
        }
        self.register(
            name.clone(),
            Declaration {
                ty: signature,
                local,
                function: true,
                defined: true,
                data: None,
                layout: None,
            },
        )?;
        let mut body = Vec::new();
        let mut locals = Locals::default();
        let mut frame = FrameRequirements::default();
        let terminated = self.statement(
            node.child_by_field_name("body")?,
            FunctionBody {
                source,
                result: &result,
            },
            &mut locals,
            &mut frame,
            &mut body,
            0,
        )?;
        if !terminated {
            if result == CType::Named("void".into()) {
                body.push(Statement::Return(None));
            } else if name == "main" && result == CType::Named("int".into()) && self.c99_hosted {
                body.push(Statement::Return(Some(Self::int_constant(0).expr)));
            } else {
                return None;
            }
        }
        self.unit.functions.push(Function {
            name,
            local,
            slots: frame.slots,
            opaque_locals: frame.opaque_locals,
            body,
        });
        Some(())
    }
}
