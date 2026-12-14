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

fn primitive(name: &str) -> String {
    let words: Vec<_> = name.split_whitespace().collect();
    if words.iter().all(|w| {
        matches!(
            *w,
            "signed" | "unsigned" | "short" | "long" | "int" | "char"
        )
    }) {
        let unsigned = words.contains(&"unsigned");
        let signed = words.contains(&"signed");
        let base = if words.contains(&"char") {
            "char"
        } else if words.contains(&"short") {
            "short"
        } else if words.iter().filter(|&&w| w == "long").count() == 2 {
            "long long"
        } else if words.contains(&"long") {
            "long"
        } else {
            "int"
        };
        if unsigned {
            format!("unsigned {base}")
        } else if signed && base == "char" {
            "signed char".into()
        } else {
            base.into()
        }
    } else {
        words.join(" ")
    }
}

impl CType {
    pub(crate) fn named(name: &str) -> Self {
        Self::Named(primitive(name))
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
