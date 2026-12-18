//! Evaluate deterministic hosted integer-output probes without executing them.
use crate::{Evaluator, Language, Profile, State, named_children, text};
use serde::Serialize;
use std::fmt::Write as _;
use tree_sitter::Node;

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeOutput {
    pub stdout: String,
    pub exit_code: u8,
}

pub fn literal_string(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() == "concatenated_string" {
        return named_children(node)
            .into_iter()
            .map(|n| literal_string(n, source))
            .collect();
    }
    if node.kind() != "string_literal" {
        return None;
    }
    let literal = text(node, source).strip_prefix('"')?.strip_suffix('"')?;
    let mut chars = literal.chars();
    let mut result = String::new();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            if !ch.is_ascii() {
                return None;
            }
            result.push(ch);
            continue;
        }
        let ch = match chars.next()? {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            '\\' => '\\',
            '"' => '"',
            '\'' => '\'',
            '?' => '?',
            'a' => '\x07',
            'b' => '\x08',
            'f' => '\x0c',
            'v' => '\x0b',
            _ => return None,
        };
        result.push(ch);
    }
    Some(result)
}

fn printf(format: &str, values: &[crate::Value], profile: &Profile) -> Option<String> {
    let mut chars = format.chars().peekable();
    let mut values = values.iter();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            out.push('%');
            continue;
        }
        // Support ordinary integer conversions. Width, precision, locale
        // flags, floating point and positional arguments need their own rules.
        let length = match chars.peek().copied() {
            Some('l') => {
                chars.next();
                if chars.peek() == Some(&'l') {
                    chars.next();
                    "long long"
                } else {
                    "long"
                }
            }
            Some('j') => {
                chars.next();
                "intmax_t"
            }
            Some('z') => {
                chars.next();
                "size_t"
            }
            Some('t') => {
                chars.next();
                "ptrdiff_t"
            }
            _ => "int",
        };
        let conversion = chars.next()?;
        let signed = matches!(conversion, 'd' | 'i');
        if !signed && !matches!(conversion, 'u' | 'o' | 'x' | 'X') {
            return None;
        }
        let ty = match (length, signed) {
            ("intmax_t", false) => "uintmax_t",
            ("size_t", true) => "ptrdiff_t",
            ("ptrdiff_t", false) => "size_t",
            ("int" | "long" | "long long", false) => match length {
                "int" => "unsigned int",
                "long" => "unsigned long",
                _ => "unsigned long long",
            },
            (ty, _) => ty,
        };
        let layout = profile.types.get(ty)?;
        let value = *values.next()?;
        // printf arguments have already undergone the integer promotions.
        let value = value.promoted(profile.types.get("int").copied()?)?;
        if !value.matches_layout(*layout) {
            return None;
        }
        match conversion {
            'd' | 'i' | 'u' => out.push_str(&value.decimal()),
            'o' => write!(out, "{:o}", value.nonnegative()?).ok()?,
            'x' => write!(out, "{:x}", value.nonnegative()?).ok()?,
            'X' => write!(out, "{:X}", value.nonnegative()?).ok()?,
            _ => return None,
        }
    }
    if values.next().is_some() {
        return None;
    }
    Some(out)
}

pub fn evaluate_main(
    root: Node<'_>,
    source: &str,
    profile: &Profile,
    state: &State,
    language: Language,
) -> Option<RuntimeOutput> {
    if language != Language::C {
        return None;
    }
    let evaluator = Evaluator {
        profile,
        state,
        language,
        header_lookup: None,
    };
    let top = named_children(root);
    let functions: Vec<_> = top
        .iter()
        .filter(|n| n.kind() == "function_definition")
        .copied()
        .collect();
    if functions.len() != 1
        || top
            .iter()
            .any(|n| n.kind() != "function_definition" && n.kind() != "comment")
    {
        return None;
    }
    let main = functions[0];
    if text(main.child_by_field_name("type")?, source) != "int" {
        return None;
    }
    let decl = main.child_by_field_name("declarator")?;
    if decl.kind() != "function_declarator"
        || text(decl.child_by_field_name("declarator")?, source) != "main"
    {
        return None;
    }
    let params = named_children(decl.child_by_field_name("parameters")?);
    if params.len() != 1 || text(params[0], source).trim() != "void" {
        return None;
    }
    let body = main.child_by_field_name("body")?;
    let mut stdout = String::new();
    let mut code = None;
    for stmt in named_children(body) {
        if stmt.kind() == "comment" {
            continue;
        }
        if code.is_some() {
            return None;
        }
        match stmt.kind() {
            "return_statement" => {
                let v = evaluator.eval(stmt.named_child(0)?, source, false)?;
                let n = v.decimal().parse::<i128>().ok()?;
                code = Some(u8::try_from(n.rem_euclid(256)).ok()?);
            }
            "expression_statement" => {
                let call = stmt.named_child(0)?;
                if call.kind() != "call_expression"
                    || text(call.child_by_field_name("function")?, source) != "printf"
                {
                    return None;
                }
                let args = named_children(call.child_by_field_name("arguments")?);
                let format = literal_string(*args.first()?, source)?;
                let values = args[1..]
                    .iter()
                    .map(|n| evaluator.eval(*n, source, false))
                    .collect::<Option<Vec<_>>>()?;
                stdout.push_str(&printf(&format, &values, profile)?);
            }
            _ => return None,
        }
    }
    Some(RuntimeOutput {
        stdout,
        exit_code: code?,
    })
}
