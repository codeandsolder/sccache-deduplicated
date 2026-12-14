use crate::{Macro, State, TypeLayout};
use std::borrow::Cow;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Identifier,
    Literal,
    Trivia,
    Punctuation,
}

#[derive(Clone, Copy)]
struct Token<'a> {
    kind: Kind,
    value: &'a str,
    start: usize,
}

fn tokens(source: &str) -> Vec<Token<'_>> {
    let bytes = source.as_bytes();
    let mut result = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let c = bytes[i];
        let kind = if c.is_ascii_whitespace() || bytes[i..].starts_with(b"\\\n") {
            if bytes[i..].starts_with(b"\\\n") {
                i += 2;
            } else {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
            }
            Kind::Trivia
        } else if bytes[i..].starts_with(b"//") {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            Kind::Trivia
        } else if bytes[i..].starts_with(b"/*") {
            i += 2;
            while i < bytes.len() && !bytes[i..].starts_with(b"*/") {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            Kind::Trivia
        } else if c == b'"' || c == b'\'' {
            i += 1;
            while i < bytes.len() {
                let b = bytes[i];
                i += 1;
                if b == c {
                    break;
                }
                if b == b'\\' && i < bytes.len() {
                    i += 1;
                }
            }
            Kind::Literal
        } else if c.is_ascii_digit()
            || (c == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
        {
            // A preprocessing number is one token, including suffixes and
            // exponent signs. Its value is interpreted by the expression parser.
            i += 1;
            while i < bytes.len() {
                let b = bytes[i];
                if b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'.' | b'\'')
                    || (matches!(b, b'+' | b'-')
                        && matches!(bytes[i - 1], b'e' | b'E' | b'p' | b'P'))
                {
                    i += 1;
                } else {
                    break;
                }
            }
            Kind::Literal
        } else if c.is_ascii_alphabetic() || c == b'_' {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            Kind::Identifier
        } else {
            // Preserve each punctuation byte; non-ASCII input stays intact.
            i += source[i..].chars().next().map_or(1, char::len_utf8);
            Kind::Punctuation
        };
        result.push(Token {
            kind,
            value: &source[start..i],
            start,
        });
    }
    result
}

/// The C grammar treats preprocessor calls as integer expressions and does not
/// accept header-name tokens. Map those opaque operands to identifiers of the
/// same byte width; all AST spans still refer to the unmodified source.
pub(crate) fn parser_input(source: &str) -> Cow<'_, str> {
    let tokens = tokens(source);
    let significant: Vec<_> = tokens.iter().filter(|t| t.kind != Kind::Trivia).collect();
    let mut result: Option<Vec<u8>> = None;
    for (i, token) in significant.iter().enumerate() {
        if token.kind != Kind::Identifier
            || !matches!(
                token.value,
                "__has_include"
                    | "__has_include_next"
                    | "__has_embed"
                    | "__has_cpp_attribute"
                    | "__has_c_attribute"
            )
        {
            continue;
        }
        let Some(open) = significant.get(i + 1) else {
            continue;
        };
        let Some(first) = significant.get(i + 2) else {
            continue;
        };
        if open.value != "(" {
            continue;
        }
        let end = if first.kind == Kind::Literal && first.value.starts_with('"') {
            first.start + first.value.len()
        } else if first.value == "<" {
            let Some(close) = significant[i + 3..]
                .iter()
                .take_while(|t| t.value != ")")
                .find(|t| t.value == ">")
            else {
                continue;
            };
            close.start + close.value.len()
        } else if matches!(token.value, "__has_cpp_attribute" | "__has_c_attribute") {
            let Some(close) = significant[i + 2..].iter().find(|t| t.value == ")") else {
                continue;
            };
            if !source[first.start..close.start].contains("::") {
                continue;
            }
            close.start
        } else {
            continue;
        };
        let bytes = result.get_or_insert_with(|| source.as_bytes().to_vec());
        for b in &mut bytes[first.start..end] {
            if !b.is_ascii_whitespace() && *b != b'\\' {
                *b = b'x';
            }
        }
    }
    result.map_or(Cow::Borrowed(source), |bytes| {
        Cow::Owned(String::from_utf8(bytes).expect("ASCII substitutions"))
    })
}

fn primitive_spelling(layout: TypeLayout, state: &State) -> Option<&'static str> {
    [
        "bool",
        "_Bool",
        "char",
        "signed char",
        "unsigned char",
        "short",
        "unsigned short",
        "int",
        "unsigned int",
        "long",
        "unsigned long",
        "long long",
        "unsigned long long",
        "float",
        "double",
        "long double",
    ]
    .into_iter()
    .find(|name| state.types.get(*name).copied() == Some(layout))
}

fn expand_objects(
    source: &str,
    state: &State,
    pp: bool,
    stack: &mut BTreeSet<String>,
    depth: u8,
) -> String {
    if depth >= 64 {
        return source.into();
    }
    let tokens = tokens(source);
    let mut out = String::new();
    let mut protect = false;
    for token in tokens {
        if token.kind != Kind::Identifier {
            out.push_str(token.value);
            continue;
        }
        let name = token.value;
        if pp && name == "defined" {
            protect = true;
            out.push_str(name);
            continue;
        }
        if protect {
            protect = false;
            out.push_str(name);
            continue;
        }
        if let Some(Macro::Object(body)) = state.macros.get(name)
            && !body.contains("##")
            && stack.insert(name.into())
        {
            // Separate replacement tokens from their neighbors; expansion
            // changes precedence, so the complete expression is reparsed.
            out.push(' ');
            out.push_str(&expand_objects(body, state, pp, stack, depth + 1));
            out.push(' ');
            stack.remove(name);
        } else {
            out.push_str(name);
        }
    }
    out
}

/// Resolve object-like macro expansion and typedef-dependent scalar casts before
/// the expression grammar decides precedence. Do not rewrite variable names.
pub(crate) fn normalize_expression(source: &str, state: &State, pp: bool) -> String {
    let expanded = expand_objects(source, state, pp, &mut BTreeSet::new(), 0);
    if pp {
        return expanded;
    }
    let tokens = tokens(&expanded);
    let significant: Vec<_> = tokens.iter().filter(|t| t.kind != Kind::Trivia).collect();
    let mut replacements = Vec::new();
    for window in significant.windows(3) {
        let [open, name, close] = window else {
            continue;
        };
        if open.value != "("
            || close.value != ")"
            || name.kind != Kind::Identifier
            || state.variables.contains_key(name.value)
        {
            continue;
        }
        if let Some(layout) = state.types.get(name.value)
            && let Some(spelling) = primitive_spelling(*layout, state)
            && spelling != name.value
        {
            replacements.push((name.start, name.value.len(), spelling));
        }
    }
    let mut normalized = expanded;
    for (start, len, spelling) in replacements.into_iter().rev() {
        normalized.replace_range(start..start + len, spelling);
    }
    normalized
}
