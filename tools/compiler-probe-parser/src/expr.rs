use crate::{Language, Macro, Profile, State, TypeLayout, parse, text};
use tree_sitter::Node;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntType {
    bits: u32,
    signed: bool,
    rank: u8,
}

impl IntType {
    const fn mask(self) -> u128 {
        u128::MAX >> (128 - self.bits)
    }

    const fn max_signed(self) -> i128 {
        i128::from_ne_bytes((self.mask() >> 1).to_ne_bytes())
    }

    const fn min_signed(self) -> i128 {
        -self.max_signed() - 1
    }
}

impl TypeLayout {
    fn int_type(self) -> Option<IntType> {
        (self.size > 0 && self.size <= 16).then_some(IntType {
            bits: self.size * 8,
            signed: self.signed?,
            rank: self.rank,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Value {
    raw: u128,
    ty: IntType,
}

impl Value {
    const fn new(raw: u128, ty: IntType) -> Self {
        Self {
            raw: raw & ty.mask(),
            ty,
        }
    }

    const fn signed(self) -> i128 {
        if self.ty.signed && self.raw & (1u128 << (self.ty.bits - 1)) != 0 {
            i128::from_ne_bytes((self.raw | !self.ty.mask()).to_ne_bytes())
        } else {
            i128::from_ne_bytes(self.raw.to_ne_bytes())
        }
    }

    fn fits_signed(value: i128, ty: IntType) -> Option<Self> {
        (value >= ty.min_signed() && value <= ty.max_signed())
            .then(|| Self::new(u128::from_ne_bytes(value.to_ne_bytes()), ty))
    }

    const fn convert(self, ty: IntType) -> Self {
        Self::new(
            if self.ty.signed {
                u128::from_ne_bytes(self.signed().to_ne_bytes())
            } else {
                self.raw
            },
            ty,
        )
    }

    pub(crate) const fn truth(self) -> bool {
        self.raw != 0
    }

    pub(crate) const fn negative(self) -> bool {
        self.ty.signed && self.signed() < 0
    }

    pub(crate) fn nonnegative(self) -> Option<u128> {
        (!self.negative()).then_some(self.raw)
    }

    pub(crate) fn decimal(self) -> String {
        if self.ty.signed {
            self.signed().to_string()
        } else {
            self.raw.to_string()
        }
    }

    pub(crate) fn cast_bits(self, layout: TypeLayout) -> Option<u64> {
        self.convert(layout.int_type()?).integer_bits()
    }

    pub(crate) fn integer_bits(self) -> Option<u64> {
        if self.ty.bits > 64 {
            return None;
        }
        u64::try_from(self.raw).ok()
    }

    pub(crate) fn promoted(self, int: TypeLayout) -> Option<Self> {
        Some(self.promote(int.int_type()?))
    }

    pub(crate) const fn layout(self) -> TypeLayout {
        TypeLayout {
            size: self.ty.bits / 8,
            align: self.ty.bits / 8,
            signed: Some(self.ty.signed),
            rank: self.ty.rank,
        }
    }

    pub(crate) fn usual_layout(
        a: TypeLayout,
        b: TypeLayout,
        int: TypeLayout,
    ) -> Option<TypeLayout> {
        let (a, _) = usual(
            Self::new(0, a.int_type()?),
            Self::new(0, b.int_type()?),
            int.int_type()?,
        );
        Some(a.layout())
    }

    pub(crate) fn matches_layout(self, layout: TypeLayout) -> bool {
        layout.int_type() == Some(self.ty)
    }

    const fn promote(self, int: IntType) -> Self {
        if self.ty.rank >= int.rank {
            self
        } else {
            let signed = self.ty.signed || self.ty.bits < int.bits;
            self.convert(IntType { signed, ..int })
        }
    }
}

const fn usual(a: Value, b: Value, int: IntType) -> (Value, Value) {
    let a = a.promote(int);
    let b = b.promote(int);
    let (a_ty, b_ty) = (a.ty, b.ty);
    let ty = if a_ty.signed == b_ty.signed {
        if a_ty.rank >= b_ty.rank { a_ty } else { b_ty }
    } else {
        let (s, u) = if a_ty.signed {
            (a_ty, b_ty)
        } else {
            (b_ty, a_ty)
        };
        if u.rank >= s.rank {
            u
        } else if s.bits > u.bits {
            s
        } else {
            IntType { signed: false, ..s }
        }
    };
    (a.convert(ty), b.convert(ty))
}

fn binary(op: &str, a: Value, b: Value, int: IntType) -> Option<Value> {
    let boolean = |value: bool| Some(Value::new(u128::from(value), int));
    if matches!(op, "<<" | ">>") {
        let a = a.promote(int);
        let b = b.promote(int);
        let shift = u32::try_from(b.nonnegative()?).ok()?;
        if shift >= a.ty.bits {
            return None;
        }
        return if op == ">>" {
            Some(Value::new(
                if a.ty.signed {
                    u128::from_ne_bytes((a.signed() >> shift).to_ne_bytes())
                } else {
                    a.raw >> shift
                },
                a.ty,
            ))
        } else if a.ty.signed {
            if a.negative() || a.raw > ((a.ty.mask() >> 1) >> shift) {
                None
            } else {
                Some(Value::new(a.raw << shift, a.ty))
            }
        } else {
            Some(Value::new(a.raw << shift, a.ty))
        };
    }
    let (a, b) = usual(a, b, int);
    let ty = a.ty;
    match op {
        "==" => boolean(a.raw == b.raw),
        "!=" | "not_eq" => boolean(a.raw != b.raw),
        "<" | ">" | "<=" | ">=" => {
            let order = if ty.signed {
                a.signed().cmp(&b.signed())
            } else {
                a.raw.cmp(&b.raw)
            };
            boolean(match op {
                "<" => order.is_lt(),
                ">" => order.is_gt(),
                "<=" => !order.is_gt(),
                _ => !order.is_lt(),
            })
        }
        "&" | "bitand" => Some(Value::new(a.raw & b.raw, ty)),
        "|" | "bitor" => Some(Value::new(a.raw | b.raw, ty)),
        "^" | "xor" => Some(Value::new(a.raw ^ b.raw, ty)),
        "+" | "-" | "*" | "/" | "%" if ty.signed => {
            let (lhs, rhs) = (a.signed(), b.signed());
            let result = match op {
                "+" => lhs.checked_add(rhs),
                "-" => lhs.checked_sub(rhs),
                "*" => lhs.checked_mul(rhs),
                "/" => lhs.checked_div(rhs),
                _ => lhs.checked_rem(rhs),
            }?;
            // INT_MIN % -1 is undefined even when host i128 could calculate it.
            if matches!(op, "/" | "%") && lhs == ty.min_signed() && rhs == -1 {
                return None;
            }
            Value::fits_signed(result, ty)
        }
        "+" | "-" | "*" | "/" | "%" => {
            let n = match op {
                "+" => a.raw.wrapping_add(b.raw),
                "-" => a.raw.wrapping_sub(b.raw),
                "*" => a.raw.wrapping_mul(b.raw),
                "/" => a.raw.checked_div(b.raw)?,
                _ => a.raw.checked_rem(b.raw)?,
            };
            Some(Value::new(n, ty))
        }
        _ => None,
    }
}

type HeaderLookup<'a> = dyn Fn(&str, bool, bool) -> Option<bool> + 'a;

pub struct Evaluator<'a> {
    pub profile: &'a Profile,
    pub state: &'a State,
    pub language: Language,
    pub header_lookup: Option<&'a HeaderLookup<'a>>,
}

impl Evaluator<'_> {
    fn integer(&self, name: &str) -> Option<IntType> {
        self.state.type_layout(name)?.int_type()
    }

    fn abi_integer(&self, name: &str) -> Option<IntType> {
        self.integer(&format!("@{name}"))
            .or_else(|| self.integer(name))
    }

    fn int(&self, pp: bool) -> Option<IntType> {
        if pp {
            self.abi_integer("intmax_t")
        } else {
            self.integer("int")
        }
    }

    fn bool_value(&self, value: bool, pp: bool) -> Option<Value> {
        Some(Value::new(u128::from(value), self.int(pp)?))
    }

    fn character(&self, source: &str, pp: bool) -> Option<Value> {
        let (source, character_type) = source
            .strip_prefix('L')
            .map_or((source, "char"), |s| (s, "wchar_t"));
        let body = source.strip_prefix('\'')?.strip_suffix('\'')?;
        let n = if let Some(escape) = body.strip_prefix('\\') {
            match escape {
                "a" => 7,
                "b" => 8,
                "f" => 12,
                "n" => 10,
                "r" => 13,
                "t" => 9,
                "v" => 11,
                "\\" => 92,
                "'" => 39,
                "\"" => 34,
                "?" => 63,
                _ if escape.starts_with('x') => u32::from_str_radix(&escape[1..], 16).ok()?,
                _ if escape.len() <= 3 && escape.bytes().all(|b| matches!(b, b'0'..=b'7')) => {
                    u32::from_str_radix(escape, 8).ok()?
                }
                _ => return None,
            }
        } else {
            let mut chars = body.chars();
            let ch = chars.next()?;
            if !ch.is_ascii() || chars.next().is_some() {
                return None;
            }
            u32::from(ch)
        };
        let ty = if character_type == "wchar_t" {
            self.abi_integer(character_type)?
        } else {
            self.integer(character_type)?
        };
        if u128::from(n) > ty.mask() {
            return None;
        }
        Some(Value::new(u128::from(n), ty).convert(self.int(pp)?))
    }

    pub(crate) fn literal(&self, s: &str, pp: bool) -> Option<Value> {
        if let Some(rest) = s.strip_prefix('-') {
            let value = self.literal(rest, pp)?.promote(self.int(pp)?);
            return if value.ty.signed {
                Value::fits_signed(value.signed().checked_neg()?, value.ty)
            } else {
                Some(Value::new(0u128.wrapping_sub(value.raw), value.ty))
            };
        }
        let s = s.strip_prefix('+').unwrap_or(s).replace('\'', "");
        let split = s.trim_end_matches(['u', 'U', 'l', 'L']).len();
        let (digits, suffix) = s.split_at(split);
        let suffix = suffix.to_ascii_lowercase();
        let (radix, digits) = digits
            .strip_prefix("0x")
            .or_else(|| digits.strip_prefix("0X"))
            .map_or_else(
                || {
                    digits
                        .strip_prefix("0b")
                        .or_else(|| digits.strip_prefix("0B"))
                        .map_or_else(
                            || {
                                if digits.len() > 1 && digits.starts_with('0') {
                                    (8, digits)
                                } else {
                                    (10, digits)
                                }
                            },
                            |s| (2, s),
                        )
                },
                |s| (16, s),
            );
        let n = u128::from_str_radix(digits, radix).ok()?;
        let candidates: &[&str] = if pp {
            if suffix.contains('u') {
                &["uintmax_t"]
            } else {
                &["intmax_t", "uintmax_t"]
            }
        } else {
            match (suffix.as_str(), radix == 10) {
                ("", true) => &["int", "long", "long long"],
                ("", false) => &[
                    "int",
                    "unsigned int",
                    "long",
                    "unsigned long",
                    "long long",
                    "unsigned long long",
                ],
                ("u", _) => &["unsigned int", "unsigned long", "unsigned long long"],
                ("l", true) => &["long", "long long"],
                ("l", false) => &["long", "unsigned long", "long long", "unsigned long long"],
                ("ul" | "lu", _) => &["unsigned long", "unsigned long long"],
                ("ll", true) => &["long long"],
                ("ll", false) => &["long long", "unsigned long long"],
                ("ull" | "llu", _) => &["unsigned long long"],
                _ => return None,
            }
        };
        for candidate in candidates {
            let ty = if pp {
                self.abi_integer(candidate)?
            } else {
                self.integer(candidate)?
            };
            let max = if ty.signed { ty.mask() >> 1 } else { ty.mask() };
            if n <= max {
                return Some(Value::new(n, ty));
            }
        }
        None
    }

    pub(crate) fn type_layout(&self, node: Node<'_>, source: &str) -> Option<TypeLayout> {
        match node.kind() {
            "type_descriptor" => {
                let base_node = node.child_by_field_name("type")?;
                let base = self.type_layout(base_node, source).or_else(|| {
                    let decl = node.child_by_field_name("declarator")?;
                    text(decl, source)
                        .contains('*')
                        .then_some(self.profile.pointer?)
                        .filter(|_| {
                            matches!(
                                decl.kind(),
                                "abstract_pointer_declarator" | "pointer_declarator"
                            )
                        })
                })?;
                node.child_by_field_name("declarator")
                    .map_or(Some(base), |decl| {
                        self.declarator_layout(decl, base, source)
                    })
            }
            "struct_specifier" | "union_specifier" | "enum_specifier" => {
                let name = text(node.child_by_field_name("name")?, source);
                let kind = match node.kind() {
                    "struct_specifier" => "struct",
                    "union_specifier" => "union",
                    _ => "enum",
                };
                self.state.types.get(&format!("{kind} {name}")).copied()
            }
            "primitive_type"
            | "sized_type_specifier"
            | "type_identifier"
            | "identifier"
            | "qualified_identifier" => {
                let name = text(node, source)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                self.state.type_layout(&name)
            }
            _ => None,
        }
    }

    pub(crate) fn declarator_layout(
        &self,
        node: Node<'_>,
        base: TypeLayout,
        source: &str,
    ) -> Option<TypeLayout> {
        match node.kind() {
            "identifier" | "type_identifier" | "field_identifier" => Some(base),
            "pointer_declarator" | "abstract_pointer_declarator" => {
                let pointer = self.profile.pointer?;
                node.child_by_field_name("declarator")
                    .map_or(Some(pointer), |inner| {
                        self.declarator_layout(inner, pointer, source)
                    })
            }
            "array_declarator" | "abstract_array_declarator" => {
                let size = u32::try_from(
                    self.eval(node.child_by_field_name("size")?, source, false)?
                        .nonnegative()?,
                )
                .ok()?;
                let array = TypeLayout {
                    size: base.size.checked_mul(size)?,
                    align: base.align,
                    signed: None,
                    rank: 0,
                };
                node.child_by_field_name("declarator")
                    .map_or(Some(array), |inner| {
                        self.declarator_layout(inner, array, source)
                    })
            }
            "parenthesized_declarator" | "abstract_parenthesized_declarator" => {
                self.declarator_layout(node.named_child(0)?, base, source)
            }
            "init_declarator" | "attributed_declarator" => {
                self.declarator_layout(node.child_by_field_name("declarator")?, base, source)
            }
            _ => None,
        }
    }

    fn expression_layout(&self, node: Node<'_>, source: &str) -> Option<TypeLayout> {
        match node.kind() {
            "identifier" => self
                .state
                .variables
                .get(text(node, source))
                .copied()
                .or_else(|| self.type_layout(node, source)),
            "parenthesized_expression" => self.expression_layout(node.named_child(0)?, source),
            "cast_expression" => self.type_layout(node.child_by_field_name("type")?, source),
            "number_literal" => {
                let v = self.literal(text(node, source), false)?;
                self.state
                    .types
                    .values()
                    .find(|ty| ty.int_type() == Some(v.ty))
                    .copied()
            }
            _ => None,
        }
    }

    pub(crate) fn layout_value(&self, node: Node<'_>, source: &str) -> Option<Value> {
        let layout = if let Some(ty) = node.child_by_field_name("type") {
            self.type_layout(ty, source)?
        } else {
            self.expression_layout(node.child_by_field_name("value")?, source)?
        };
        let value = if node.kind() == "alignof_expression" {
            layout.align
        } else {
            layout.size
        };
        Some(Value::new(u128::from(value), self.abi_integer("size_t")?))
    }

    fn macro_value(&self, name: &str, pp: bool, depth: u8) -> Option<Value> {
        match self.state.macros.get(name) {
            Some(Macro::Object(body)) => {
                // In this AST-based evaluator a non-parenthesized compound macro
                // would change the caller's precedence. Leave it to expansion.
                let wrapper = if pp {
                    format!("#if {body}\n#endif\n")
                } else {
                    format!("int f(void) {{ return {body}; }}")
                };
                let tree = parse(self.language, &wrapper)?;
                if tree.root_node().has_error() {
                    return None;
                }
                let top = tree.root_node().named_child(0)?;
                let expression = if pp {
                    top.child_by_field_name("condition")?
                } else {
                    top.child_by_field_name("body")?
                        .named_child(0)?
                        .named_child(0)?
                };
                if !matches!(
                    expression.kind(),
                    "number_literal" | "identifier" | "parenthesized_expression" | "true" | "false"
                ) {
                    return None;
                }
                self.eval_inner(expression, &wrapper, pp, depth + 1)
            }
            Some(Macro::Undefined) => pp.then(|| self.bool_value(false, true)).flatten(),
            Some(Macro::Function(_)) if pp => self.bool_value(false, true),
            None if pp && self.state.missing_macros_known => self.bool_value(false, true),
            Some(Macro::Function(_) | Macro::Unknown) | None => None,
        }
    }

    pub(crate) fn feature_call(
        &self,
        node: Node<'_>,
        source: &str,
    ) -> Option<(&'static str, String, Option<i64>)> {
        let function = text(node.child_by_field_name("function")?, source);
        let arguments = text(node.child_by_field_name("arguments")?, source);
        let argument = arguments.strip_prefix('(')?.strip_suffix(')')?.trim();
        let (kind, subject, answer) = match function {
            "__has_include" | "__has_include_next" => {
                let subject = argument.trim_matches(['"', '<', '>']).to_owned();
                let answer = if argument.starts_with('"') || argument.starts_with('<') {
                    self.header_lookup.map_or_else(
                        || {
                            if function == "__has_include_next" || self.state.strict_expansion {
                                None
                            } else {
                                self.profile
                                    .header_available(&subject, argument.starts_with('"'))
                                    .map(i64::from)
                            }
                        },
                        |lookup| {
                            lookup(
                                &subject,
                                argument.starts_with('"'),
                                function == "__has_include_next",
                            )
                            .map(i64::from)
                        },
                    )
                } else {
                    None
                };
                ("header", subject, answer)
            }
            "__has_builtin" => (
                "builtin",
                argument.into(),
                self.profile.builtins.get(argument).copied().map(i64::from),
            ),
            "__has_attribute" | "__has_declspec_attribute" => {
                let attribute = argument.trim_matches('_');
                (
                    "attribute",
                    attribute.into(),
                    self.profile
                        .attributes
                        .get(attribute)
                        .copied()
                        .map(i64::from),
                )
            }
            "__has_cpp_attribute" | "__has_c_attribute" => (
                "language_attribute",
                argument.into(),
                self.profile.cpp_attributes.get(argument).copied(),
            ),
            "__has_feature" | "__has_extension" => (
                "feature",
                argument.into(),
                self.profile.features.get(argument).copied().map(i64::from),
            ),
            _ => return None,
        };
        let answer = match self.profile.operators.get(function).copied() {
            Some(false) => None,
            None if self.state.strict_expansion => None,
            _ => answer,
        };
        Some((kind, subject, answer))
    }

    pub(crate) fn eval(&self, node: Node<'_>, source: &str, pp: bool) -> Option<Value> {
        let original = text(node, source);
        let normalized = crate::syntax::normalize_expression(original, self.state, pp);
        if normalized != original {
            let wrapper = if pp {
                format!("#if {normalized}\n#endif\n")
            } else {
                format!("int f(void) {{ return {normalized}; }}")
            };
            let input = crate::syntax::parser_input(&wrapper)?;
            let tree = parse(self.language, input.as_ref())?;
            if tree.root_node().has_error() {
                return None;
            }
            let top = tree.root_node().named_child(0)?;
            let expression = if pp {
                top.child_by_field_name("condition")?
            } else {
                top.child_by_field_name("body")?
                    .named_child(0)?
                    .named_child(0)?
            };
            return self.eval_inner(expression, &wrapper, pp, 0);
        }
        self.eval_inner(node, source, pp, 0)
    }

    pub(crate) fn preprocessor_truth(&self, source: &str) -> Option<bool> {
        let expanded = crate::syntax::expand_preprocessor(source, self.state, self.profile)?;
        let wrapper = format!("int f(void) {{ return {expanded}; }}");
        let input = crate::syntax::parser_input(&wrapper)?;
        let tree = parse(self.language, input.as_ref())?;
        if tree.root_node().has_error() {
            return None;
        }
        let expression = tree
            .root_node()
            .named_child(0)?
            .child_by_field_name("body")?
            .named_child(0)?
            .named_child(0)?;
        self.truth_inner(expression, &wrapper, 0)
    }

    fn truth_inner(&self, node: Node<'_>, source: &str, depth: u8) -> Option<bool> {
        if depth > 64 {
            return None;
        }
        match node.kind() {
            "parenthesized_expression" => self.truth_inner(node.named_child(0)?, source, depth + 1),
            "conditional_expression" => {
                let condition =
                    self.truth_inner(node.child_by_field_name("condition")?, source, depth + 1)?;
                self.truth_inner(
                    node.child_by_field_name(if condition {
                        "consequence"
                    } else {
                        "alternative"
                    })?,
                    source,
                    depth + 1,
                )
            }
            _ => self.eval_inner(node, source, true, depth).map(Value::truth),
        }
    }

    fn eval_inner(&self, node: Node<'_>, source: &str, pp: bool, depth: u8) -> Option<Value> {
        if depth > 64 {
            return None;
        }
        let eval = |n| self.eval_inner(n, source, pp, depth + 1);
        match node.kind() {
            "number_literal" => self.literal(text(node, source), pp),
            "char_literal" => self.character(text(node, source), pp),
            "true" => self.bool_value(true, pp),
            "false" => self.bool_value(false, pp),
            "identifier" => self.macro_value(text(node, source), pp, depth),
            "preproc_defined" => self.bool_value(
                self.state
                    .defined(text(node.named_child(0)?, source), self.profile)?,
                pp,
            ),
            "parenthesized_expression" => eval(node.named_child(0)?),
            "sizeof_expression" | "alignof_expression" => self.layout_value(node, source),
            "cast_expression" if !pp => {
                let ty = self
                    .type_layout(node.child_by_field_name("type")?, source)?
                    .int_type()?;
                Some(eval(node.child_by_field_name("value")?)?.convert(ty))
            }
            "unary_expression" => {
                let op = text(node.child_by_field_name("operator")?, source);
                let a = eval(node.child_by_field_name("argument")?)?.promote(self.int(pp)?);
                match op {
                    "!" | "not" => self.bool_value(!a.truth(), pp),
                    "+" => Some(a),
                    "-" if a.ty.signed => Value::fits_signed(a.signed().checked_neg()?, a.ty),
                    "-" => Some(Value::new(0u128.wrapping_sub(a.raw), a.ty)),
                    "~" | "compl" => Some(Value::new(!a.raw, a.ty)),
                    _ => None,
                }
            }
            "binary_expression" => {
                let op = text(node.child_by_field_name("operator")?, source);
                let lhs = eval(node.child_by_field_name("left")?);
                if matches!(op, "&&" | "and" | "||" | "or") {
                    let is_and = matches!(op, "&&" | "and");
                    if let Some(lhs) = lhs
                        && lhs.truth() != is_and
                    {
                        return self.bool_value(!is_and, pp);
                    }
                    let rhs = eval(node.child_by_field_name("right")?);
                    return match (lhs, rhs) {
                        (Some(a), Some(b)) => self.bool_value(
                            if is_and {
                                a.truth() && b.truth()
                            } else {
                                a.truth() || b.truth()
                            },
                            pp,
                        ),
                        (_, Some(b)) if b.truth() != is_and => self.bool_value(!is_and, pp),
                        _ => None,
                    };
                }
                binary(
                    op,
                    lhs?,
                    eval(node.child_by_field_name("right")?)?,
                    self.int(pp)?,
                )
            }
            "conditional_expression" => {
                let test = eval(node.child_by_field_name("condition")?)?;
                let yes = eval(node.child_by_field_name("consequence")?);
                let no = eval(node.child_by_field_name("alternative")?);
                // The conditional expression undergoes the usual conversions,
                // even though only one operand is evaluated.
                let (yes, no) = usual(yes?, no?, self.int(pp)?);
                Some(if test.truth() { yes } else { no })
            }
            "call_expression" => {
                let (_, _, value) = self.feature_call(node, source)?;
                let ty = self.int(pp)?;
                Value::fits_signed(i128::from(value?), ty)
            }
            _ => None,
        }
    }
}
