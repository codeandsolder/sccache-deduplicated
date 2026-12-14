//! C declarator types for prototype and _Generic queries.
use crate::{named_children, text};
use std::collections::BTreeMap;
use tree_sitter::Node;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CType {
    Named(String),
    Qualified(Box<CType>, Vec<String>),
    Pointer(Box<CType>),
    Array(Box<CType>),
    Function {
        result: Box<CType>,
        parameters: Vec<CType>,
        variadic: bool,
    },
}

fn qualifiers(node: Node<'_>, source: &str) -> Vec<String> {
    let mut list = named_children(node)
        .into_iter()
        .filter(|n| n.kind() == "type_qualifier")
        .map(|n| text(n, source).trim_matches('_').to_owned())
        .filter(|s| matches!(s.as_str(), "const" | "volatile" | "restrict" | "Atomic"))
        .collect::<Vec<_>>();
    list.sort();
    list.dedup();
    list
}

fn qualify(ty: CType, qualifiers: Vec<String>) -> CType {
    if qualifiers.is_empty() {
        ty
    } else {
        CType::Qualified(Box::new(ty), qualifiers)
    }
}

/// Canonical spelling of legal builtin specifier combinations. Preserve
/// ordinary identifiers/tags and invalid combinations rather than silently
/// turning an invalid declaration into a different valid type.
pub(crate) fn canonical_specifiers(name: &str) -> String {
    let words: Vec<_> = name.split_whitespace().collect();
    let count = |word| words.iter().filter(|&&w| w == word).count();
    let unsigned = count("unsigned");
    let signed = count("signed");
    let short = count("short");
    let long = count("long");
    let int = count("int");
    let char_ = count("char");
    let int128 = count("__int128");
    let double = count("double");
    let fallback = || words.join(" ");
    if words.is_empty()
        || unsigned + signed > 1
        || short > 1
        || long > 2
        || int > 1
        || char_ > 1
        || int128 > 1
        || double > 1
        || unsigned + signed + short + long + int + char_ + int128 + double != words.len()
    {
        return fallback();
    }
    if double != 0 {
        return if unsigned + signed + short + int + char_ + int128 == 0 && long <= 1 {
            if long == 1 {
                "long double".into()
            } else {
                "double".into()
            }
        } else {
            fallback()
        };
    }
    if char_ != 0 {
        if short + long + int + int128 != 0 {
            return fallback();
        }
        return if unsigned == 1 {
            "unsigned char".into()
        } else if signed == 1 {
            "signed char".into()
        } else {
            "char".into()
        };
    }
    if int128 != 0 {
        if short + long + int != 0 {
            return fallback();
        }
        return if unsigned == 1 {
            "unsigned __int128".into()
        } else {
            "__int128".into()
        };
    }
    if short + long > 0 && short != 0 && long != 0 {
        return fallback();
    }
    let base = if short == 1 {
        "short"
    } else if long == 2 {
        "long long"
    } else if long == 1 {
        "long"
    } else {
        "int"
    };
    if unsigned == 1 {
        format!("unsigned {base}")
    } else {
        base.into()
    }
}

impl CType {
    pub(crate) fn named(name: &str) -> Self {
        Self::Named(canonical_specifiers(name))
    }
    pub(crate) fn unqualified(self) -> Self {
        match self {
            Self::Qualified(inner, _) => *inner,
            ty => ty,
        }
    }
    pub(crate) fn decay(self) -> Self {
        match self.unqualified() {
            Self::Array(element) => Self::Pointer(element),
            function @ Self::Function { .. } => Self::Pointer(Box::new(function)),
            ty => ty,
        }
    }

    pub(crate) fn resolve(self, typedefs: &BTreeMap<String, CType>, depth: usize) -> Option<Self> {
        if depth > 64 {
            return None;
        }
        let next = |ty: CType| ty.resolve(typedefs, depth + 1);
        Some(match self {
            Self::Named(name) => {
                if let Some(ty) = typedefs.get(&name) {
                    if *ty == Self::Named(name.clone()) {
                        Self::Named(name)
                    } else {
                        next(ty.clone())?
                    }
                } else {
                    Self::Named(name)
                }
            }
            Self::Qualified(ty, q) => qualify(next(*ty)?, q),
            Self::Pointer(ty) => Self::Pointer(Box::new(next(*ty)?)),
            Self::Array(ty) => Self::Array(Box::new(next(*ty)?)),
            Self::Function {
                result,
                parameters,
                variadic,
            } => Self::Function {
                result: Box::new(next(*result)?),
                parameters: parameters
                    .into_iter()
                    .map(|p| next(p).map(Self::decay))
                    .collect::<Option<_>>()?,
                variadic,
            },
        })
    }

    pub(crate) fn from_base(node: Node<'_>, owner: Node<'_>, source: &str) -> Option<Self> {
        let name = match node.kind() {
            "struct_specifier" | "union_specifier" | "enum_specifier" => {
                let tag = node.child_by_field_name("name")?;
                format!(
                    "{} {}",
                    node.kind().strip_suffix("_specifier")?,
                    text(tag, source)
                )
            }
            "primitive_type" | "sized_type_specifier" | "type_identifier" => {
                text(node, source).into()
            }
            _ => return None,
        };
        Some(qualify(Self::named(&name), qualifiers(owner, source)))
    }

    pub(crate) fn declarator(self, decl: Node<'_>, source: &str) -> Option<Self> {
        let ty = match decl.kind() {
            "identifier" | "type_identifier" | "field_identifier" | "primitive_type" => {
                return Some(self);
            }
            "pointer_declarator" | "abstract_pointer_declarator" => {
                qualify(Self::Pointer(Box::new(self)), qualifiers(decl, source))
            }
            "array_declarator" | "abstract_array_declarator" => Self::Array(Box::new(self)),
            "function_declarator" | "abstract_function_declarator" => {
                let params = decl.child_by_field_name("parameters")?;
                let mut parameters = Vec::new();
                let mut variadic = false;
                for child in named_children(params) {
                    match child.kind() {
                        "parameter_declaration" => {
                            parameters.push(Self::descriptor(child, source)?)
                        }
                        "variadic_parameter" => variadic = true,
                        "comment" => {}
                        _ => return None,
                    }
                }
                // An unspecified prototype isn't equivalent to a void
                // prototype in pre-C23 C.
                if parameters.is_empty() && !variadic {
                    return None;
                }
                if parameters == [Self::Named("void".into())] && !variadic {
                    parameters.clear();
                }
                Self::Function {
                    result: Box::new(self),
                    parameters,
                    variadic,
                }
            }
            "parenthesized_declarator" | "abstract_parenthesized_declarator" => {
                return self.declarator(decl.named_child(0)?, source);
            }
            "init_declarator" | "attributed_declarator" => {
                return self.declarator(decl.child_by_field_name("declarator")?, source);
            }
            _ => return None,
        };
        match decl.child_by_field_name("declarator") {
            Some(inner) => ty.declarator(inner, source),
            None => Some(ty),
        }
    }

    pub(crate) fn descriptor(node: Node<'_>, source: &str) -> Option<Self> {
        let base = Self::from_base(node.child_by_field_name("type")?, node, source)?;
        match node.child_by_field_name("declarator") {
            Some(decl) => base.declarator(decl, source),
            None => Some(base),
        }
    }
}
