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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FunctionMacro {
    params: Vec<String>,
    variadic: bool,
    body: String,
}

pub(crate) fn function_macro(rest: &str) -> Option<FunctionMacro> {
    let (params, body) = rest.strip_prefix('(')?.split_once(')')?;
    let mut params: Vec<_> = if params.trim().is_empty() {
        Vec::new()
    } else {
        params
            .split(',')
            .map(str::trim)
            .map(str::to_owned)
            .collect()
    };
    let variadic = params
        .last()
        .is_some_and(|p| p == "..." || p.ends_with("..."));
    if variadic {
        let last = params.last_mut()?;
        *last = if last == "..." {
            "__VA_ARGS__".into()
        } else {
            last.trim_end_matches("...").trim().into()
        };
    }
    if params.iter().any(|p| {
        !p.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }) || params.iter().collect::<BTreeSet<_>>().len() != params.len()
    {
        return None;
    }
    Some(FunctionMacro {
        params,
        variadic,
        body: body.trim().into(),
    })
}

pub(crate) fn strip_comments(source: &str) -> String {
    tokens(source)
        .into_iter()
        .map(|t| {
            if t.kind == Kind::Trivia && (t.value.starts_with("/*") || t.value.starts_with("//")) {
                " "
            } else {
                t.value
            }
        })
        .collect()
}

fn significant_after(tokens: &[Token<'_>], i: usize) -> Option<usize> {
    (i..tokens.len()).find(|&j| tokens[j].kind != Kind::Trivia)
}

fn macro_arguments<'a>(
    tokens: &[Token<'a>],
    start: usize,
    source: &'a str,
) -> Option<(Vec<&'a str>, usize)> {
    if tokens.get(start)?.value != "(" {
        return None;
    }
    let mut args = Vec::new();
    let mut level = 1u32;
    let mut from = tokens[start].start + 1;
    for (i, t) in tokens.iter().enumerate().skip(start + 1) {
        if t.kind != Kind::Punctuation {
            continue;
        }
        match t.value {
            "(" => level += 1,
            ")" => {
                level -= 1;
                if level == 0 {
                    args.push(&source[from..t.start]);
                    return Some((args, i + 1));
                }
            }
            "," if level == 1 => {
                args.push(&source[from..t.start]);
                from = t.start + 1;
            }
            _ => {}
        }
    }
    None
}

fn stringify_argument(arg: &str) -> String {
    let mut value = String::new();
    let mut space = false;
    for t in tokens(arg) {
        if t.kind == Kind::Trivia {
            space = !value.is_empty();
            continue;
        }
        if space {
            value.push(' ');
            space = false;
        }
        for ch in t.value.chars() {
            if matches!(ch, '\\' | '"') {
                value.push('\\');
            }
            value.push(ch);
        }
    }
    format!("\"{value}\"")
}

fn substitute(
    function: &FunctionMacro,
    args: Vec<&str>,
    state: &State,
    pp: bool,
    stack: &mut BTreeSet<String>,
    depth: u8,
) -> Option<String> {
    // __VA_OPT__ and GNU comma deletion require a separate variadic rule.
    if function.body.contains("__VA_OPT__") {
        return None;
    }
    let mut args = args;
    if function.params.is_empty() && args.len() == 1 && args[0].trim().is_empty() {
        args.clear();
    }
    let fixed = function.params.len() - usize::from(function.variadic);
    if args.len() < fixed || (!function.variadic && args.len() != fixed) {
        return None;
    }
    let omitted_variadic = function.variadic && args.len() == fixed;
    let mut raw = args[..fixed]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    if function.variadic {
        raw.push(args[fixed..].join(","));
    }
    if raw.iter().map(String::len).sum::<usize>() > MAX_EXPANSION
        || !spend(state, function.body.len())
    {
        return None;
    }
    let expanded = raw
        .iter()
        .map(|a| expand_objects(a, state, pp, stack, depth + 1))
        .collect::<Vec<_>>();
    let body = tokens(&function.body);
    let significant: Vec<_> = body.iter().filter(|t| t.kind != Kind::Trivia).collect();
    let parameter = |s: &str| function.params.iter().position(|p| p == s);
    let mut out = String::new();
    let mut i = 0;
    let mut paste = false;
    let mut previous_end = 0;
    while i < significant.len() {
        if out.len() > MAX_EXPANSION || state.expansion_failed.get() {
            return None;
        }
        let t = significant[i];
        if function.variadic
            && t.value == ","
            && significant.get(i + 1).is_some_and(|t| t.value == "#")
            && significant.get(i + 2).is_some_and(|t| t.value == "#")
            && significant
                .get(i + 3)
                .is_some_and(|t| Some(t.value) == function.params.last().map(String::as_str))
        {
            if !omitted_variadic {
                out.push_str(", ");
                out.push_str(expanded.last()?);
            }
            previous_end = significant[i + 3].start + significant[i + 3].value.len();
            i += 4;
            continue;
        }
        if t.value == "#" && significant.get(i + 1).is_some_and(|t| t.value == "#") {
            paste = true;
            i += 2;
            continue;
        }
        let piece = if t.value == "#" {
            let p = parameter(significant.get(i + 1)?.value)?;
            i += 2;
            stringify_argument(&raw[p])
        } else {
            let next_paste = significant.get(i + 1).is_some_and(|t| t.value == "#")
                && significant.get(i + 2).is_some_and(|t| t.value == "#");
            i += 1;
            if let Some(p) = parameter(t.value) {
                if paste || next_paste {
                    raw[p].trim().to_owned()
                } else {
                    expanded[p].clone()
                }
            } else {
                t.value.to_owned()
            }
        };
        if !paste && !out.is_empty() && (previous_end != t.start || t.kind != Kind::Punctuation) {
            out.push(' ');
        }
        out.push_str(&piece);
        previous_end = significant[i - 1].start + significant[i - 1].value.len();
        paste = false;
    }
    if paste || out.len() > MAX_EXPANSION {
        return None;
    }
    Some(out)
}

const MAX_EXPANSION: usize = 4 * 1024 * 1024;

fn spend(state: &State, amount: usize) -> bool {
    if state.expansion_failed.get() {
        return false;
    }
    if let Some(remaining) = state.expansion_fuel.get().checked_sub(amount) {
        state.expansion_fuel.set(remaining);
        true
    } else {
        state.expansion_failed.set(true);
        false
    }
}

fn expand_objects(
    source: &str,
    state: &State,
    pp: bool,
    stack: &mut BTreeSet<String>,
    depth: u8,
) -> String {
    if depth >= 64 || source.len() > MAX_EXPANSION || !spend(state, source.len().max(1)) {
        state.expansion_failed.set(true);
        return String::new();
    }
    let tokens = tokens(source);
    let mut out = String::new();
    let mut protect = false;
    let mut i = 0;
    while i < tokens.len() {
        if out.len() > MAX_EXPANSION || state.expansion_failed.get() {
            state.expansion_failed.set(true);
            return String::new();
        }
        let token = tokens[i];
        i += 1;
        if token.kind != Kind::Identifier {
            out.push_str(token.value);
            continue;
        }
        let name = token.value;
        if state.strict_expansion
            && matches!(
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
                    | "__has_embed"
            )
        {
            state.expansion_failed.set(true);
            return String::new();
        }
        // Literal header names are preprocessing tokens, not arbitrary
        // identifiers to be macro-expanded within angle brackets.
        if pp && matches!(name, "__has_include" | "__has_include_next") {
            if let Some(open) = significant_after(&tokens, i)
                && tokens[open].value == "("
                && let Some((args, end)) = macro_arguments(&tokens, open, source)
                && args.len() == 1
                && (args[0].trim().starts_with('<') || args[0].trim().starts_with('"'))
            {
                let end_byte = tokens[end - 1].start + tokens[end - 1].value.len();
                out.push_str(&source[token.start..end_byte]);
                i = end;
                continue;
            }
        }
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
        if stack.contains(name) {
            out.push_str(name);
            continue;
        }
        match state.macros.get(name) {
            Some(Macro::Object(body)) if !body.contains("##") => {
                stack.insert(name.into());
                out.push(' ');
                out.push_str(&expand_objects(body, state, pp, stack, depth + 1));
                out.push(' ');
                stack.remove(name);
            }
            Some(Macro::Function(Some(function))) => {
                if let Some(open) = significant_after(&tokens, i)
                    && let Some((args, end)) = macro_arguments(&tokens, open, source)
                    && let Some(replacement) = substitute(function, args, state, pp, stack, depth)
                {
                    stack.insert(name.into());
                    out.push(' ');
                    out.push_str(&expand_objects(&replacement, state, pp, stack, depth + 1));
                    out.push(' ');
                    stack.remove(name);
                    i = end;
                } else {
                    if state.strict_expansion
                        && significant_after(&tokens, i).is_some_and(|j| tokens[j].value == "(")
                    {
                        state.expansion_failed.set(true);
                        return String::new();
                    }
                    out.push_str(name);
                }
            }
            Some(Macro::Function(None))
                if state.strict_expansion
                    && significant_after(&tokens, i).is_some_and(|j| tokens[j].value == "(") =>
            {
                state.expansion_failed.set(true);
                return String::new();
            }
            Some(Macro::Object(_)) if state.strict_expansion => {
                state.expansion_failed.set(true);
                return String::new();
            }
            _ => out.push_str(name),
        }
    }
    if out.len() > MAX_EXPANSION {
        state.expansion_failed.set(true);
        String::new()
    } else {
        out
    }
}

pub(crate) fn expand_code(source: &str, state: &State) -> String {
    expand_objects(source, state, false, &mut BTreeSet::new(), 0)
}

/// C's preprocessing grammar never includes a leading +/- in a number
/// token. Tree-sitter's C grammar sometimes folds an adjacent sign into a
/// number, which can resolve sizeof(type)+1 as sizeof((type)+1). Insert
/// trivia between *tokens*, preserving exponent signs and ++/-- punctuators.
fn separate_number_signs(source: &str) -> String {
    let list = tokens(source);
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < list.len() {
        let t = list[i];
        // A header name is one opaque preprocessing token, including
        // punctuation that would be separate tokens in a C expression.
        if t.kind == Kind::Identifier
            && matches!(
                t.value,
                "__has_include" | "__has_include_next" | "__has_embed"
            )
            && let Some(open) = significant_after(&list, i + 1)
            && let Some((args, end)) = macro_arguments(&list, open, source)
            && args.len() == 1
            && args[0].trim_start().starts_with('<')
        {
            let last = list[end - 1];
            out.push_str(&source[t.start..last.start + last.value.len()]);
            i = end;
            continue;
        }
        out.push_str(t.value);
        if matches!(t.value, "+" | "-")
            && let Some(next) = list.get(i + 1)
            && next.start == t.start + t.value.len()
        {
            if next.value == t.value {
                out.push_str(next.value);
                i += 2;
                continue;
            }
            if next.kind == Kind::Literal
                && next
                    .value
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_digit() || *b == b'.')
            {
                out.push(' ');
            }
        }
        i += 1;
    }
    out
}

/// Resolve object-like macro expansion and typedef-dependent scalar casts before
/// the expression grammar decides precedence. Do not rewrite variable names.
pub(crate) fn normalize_expression(source: &str, state: &State, pp: bool) -> String {
    let expanded =
        separate_number_signs(&expand_objects(source, state, pp, &mut BTreeSet::new(), 0));
    if pp {
        return expanded;
    }
    rewrite_parenthesized_types(&expanded, |name| {
        if state.variables.contains_key(name) {
            return None;
        }
        primitive_spelling(*state.types.get(name)?, state).map(str::to_owned)
    })
}

/// Disambiguate parenthesized type names using a caller's scoped type
/// inventory. The replacement is a type spelling, never a guessed value.
pub(crate) fn rewrite_parenthesized_types(
    source: &str,
    mut spelling: impl FnMut(&str) -> Option<String>,
) -> String {
    let list = tokens(source);
    let significant: Vec<_> = list.iter().filter(|t| t.kind != Kind::Trivia).collect();
    let mut replacements = Vec::new();
    for window in significant.windows(3) {
        let [open, name, close] = window else {
            continue;
        };
        if open.value != "(" || close.value != ")" || name.kind != Kind::Identifier {
            continue;
        }
        if let Some(replacement) = spelling(name.value)
            && replacement != name.value
        {
            replacements.push((name.start, name.value.len(), replacement));
        }
    }
    let mut normalized = source.to_owned();
    for (start, len, spelling) in replacements.into_iter().rev() {
        normalized.replace_range(start..start + len, &spelling);
    }
    normalized
}

#[derive(Debug)]
pub(crate) struct Directive {
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub name: String,
}

fn continued(bytes: &[u8], newline: usize) -> bool {
    let before = if newline > 0 && bytes[newline - 1] == b'\r' {
        newline - 1
    } else {
        newline
    };
    before > 0 && bytes[before - 1] == b'\\'
}

fn line_end(source: &str, start: usize) -> usize {
    let bytes = source.as_bytes();
    for (offset, b) in bytes[start..].iter().enumerate() {
        let i = start + offset;
        if *b == b'\n' && !continued(bytes, i) {
            return i + 1;
        }
    }
    source.len()
}

fn line_starts(source: &str) -> Vec<usize> {
    std::iter::once(0)
        .chain(
            source
                .bytes()
                .enumerate()
                .filter_map(|(i, b)| (b == b'\n').then_some(i + 1)),
        )
        .collect()
}

fn line_at(starts: &[usize], offset: usize) -> usize {
    starts.partition_point(|start| *start <= offset)
}

pub(crate) fn directives(source: &str) -> Vec<Directive> {
    let tokens = tokens(source);
    let lines = line_starts(source);
    let mut result = Vec::new();
    let mut at_start = true;
    let mut skip_until = 0;
    for (i, token) in tokens.iter().enumerate() {
        if token.start < skip_until {
            continue;
        }
        if token.kind == Kind::Trivia {
            for (offset, b) in token.value.bytes().enumerate() {
                if b == b'\n' && !continued(source.as_bytes(), token.start + offset) {
                    at_start = true;
                }
            }
        } else if at_start && token.value == "#" {
            let end = line_end(source, token.start);
            let name = tokens[i + 1..]
                .iter()
                .take_while(|t| t.start < end)
                .find(|t| t.kind != Kind::Trivia)
                .map_or("", |t| t.value)
                .to_owned();
            result.push(Directive {
                start: token.start,
                end,
                line: line_at(&lines, token.start),
                name,
            });
            skip_until = end;
            at_start = true;
        } else {
            at_start = false;
        }
    }
    result
}

fn blank(bytes: &mut [u8]) {
    for b in bytes {
        if !matches!(*b, b'\n' | b'\r') {
            *b = b' ';
        }
    }
}

/// Parse the preprocessor independently of C syntax. In particular, a
/// conditional may surround half of a declaration or deliberately invalid code.
pub(crate) fn directive_shadow(source: &str, directives: &[Directive]) -> String {
    let mut bytes = source.as_bytes().to_vec();
    let mut cursor = 0;
    for d in directives {
        blank(&mut bytes[cursor..d.start]);
        cursor = d.end;
    }
    blank(&mut bytes[cursor..]);
    String::from_utf8(bytes).expect("ASCII substitutions")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Activity {
    Active,
    Conditional,
    Inactive,
}

impl Activity {
    fn and(self, condition: Option<bool>) -> Self {
        match (self, condition) {
            (Self::Inactive, _) | (_, Some(false)) => Self::Inactive,
            (activity, Some(true)) => activity,
            (_, None) => Self::Conditional,
        }
    }
}

struct Frame {
    parent: Activity,
    remaining: Activity,
}

pub(crate) struct Projection {
    pub source: String,
    pub conditional_lines: BTreeSet<usize>,
    pub directive_lines: BTreeSet<usize>,
}

pub(crate) fn project_known(
    source: &str,
    directives: &[Directive],
    conditions: &std::collections::BTreeMap<usize, Option<bool>>,
) -> Projection {
    let lines = line_starts(source);
    let mut bytes = source.as_bytes().to_vec();
    let mut conditional_lines = BTreeSet::new();
    let mut directive_lines = BTreeSet::new();
    let mut activity = Activity::Active;
    let mut frames = Vec::new();
    let mut cursor = 0;
    let mark = |start: usize,
                end: usize,
                activity: Activity,
                bytes: &mut Vec<u8>,
                conditional_lines: &mut BTreeSet<usize>| {
        if start >= end {
            return;
        }
        if activity != Activity::Active {
            blank(&mut bytes[start..end]);
        }
        if activity == Activity::Conditional {
            conditional_lines.extend(line_at(&lines, start)..=line_at(&lines, end - 1));
        }
    };
    for d in directives {
        mark(
            cursor,
            d.start,
            activity,
            &mut bytes,
            &mut conditional_lines,
        );
        directive_lines.extend(d.line..=line_at(&lines, d.end.saturating_sub(1)));
        let condition = conditions.get(&d.line).copied().flatten();
        match d.name.as_str() {
            "if" | "ifdef" | "ifndef" => {
                frames.push(Frame {
                    parent: activity,
                    remaining: activity.and(condition.map(|v| !v)),
                });
                activity = activity.and(condition);
                blank(&mut bytes[d.start..d.end]);
            }
            "elif" | "elifdef" | "elifndef" => {
                if let Some(frame) = frames.last_mut() {
                    activity = frame.remaining.and(condition);
                    frame.remaining = frame.remaining.and(condition.map(|v| !v));
                }
                blank(&mut bytes[d.start..d.end]);
            }
            "else" => {
                if let Some(frame) = frames.last_mut() {
                    activity = frame.remaining;
                    frame.remaining = Activity::Inactive;
                }
                blank(&mut bytes[d.start..d.end]);
            }
            "endif" => {
                if let Some(frame) = frames.pop() {
                    activity = frame.parent;
                }
                blank(&mut bytes[d.start..d.end]);
            }
            _ if activity != Activity::Active => blank(&mut bytes[d.start..d.end]),
            _ => {}
        }
        cursor = d.end;
    }
    mark(
        cursor,
        source.len(),
        activity,
        &mut bytes,
        &mut conditional_lines,
    );
    Projection {
        source: String::from_utf8(bytes).expect("ASCII substitutions"),
        conditional_lines,
        directive_lines,
    }
}

pub(crate) fn only_directives(source: &str, directives: &[Directive]) -> bool {
    let mut cursor = 0;
    for d in directives {
        if tokens(&source[cursor..d.start])
            .iter()
            .any(|t| t.kind != Kind::Trivia)
        {
            return false;
        }
        cursor = d.end;
    }
    tokens(&source[cursor..])
        .iter()
        .all(|t| t.kind == Kind::Trivia)
}

pub(crate) fn canonical_gnu_tokens(source: &str) -> String {
    let canonical: String = tokens(source)
        .into_iter()
        .map(|t| {
            if t.kind != Kind::Identifier {
                return t.value;
            }
            match t.value {
                "__signed__" | "__signed" => "signed",
                "__const__" | "__const" => "const",
                "__volatile__" | "__volatile" => "volatile",
                "__restrict__" | "__restrict" => "restrict",
                "__inline__" | "__inline" => "inline",
                "__extension__" => " ",
                _ => t.value,
            }
        })
        .collect();
    separate_number_signs(&canonical)
}

pub(crate) fn expand_preprocessor(
    source: &str,
    state: &State,
    profile: &crate::Profile,
) -> Option<String> {
    let expanded = separate_number_signs(&expand_objects(
        source,
        state,
        true,
        &mut BTreeSet::new(),
        0,
    ));
    let list = tokens(&expanded);
    let mut out = String::new();
    let mut i = 0;
    while i < list.len() {
        let t = list[i];
        if t.kind != Kind::Identifier || t.value != "defined" {
            out.push_str(t.value);
            i += 1;
            continue;
        }
        let next = significant_after(&list, i + 1)?;
        let parens = list[next].value == "(";
        let operand = if parens {
            significant_after(&list, next + 1)?
        } else {
            next
        };
        if list[operand].kind != Kind::Identifier {
            return None;
        }
        let value = state.defined(list[operand].value, profile)?;
        i = operand + 1;
        if parens {
            let close = significant_after(&list, i)?;
            if list[close].value != ")" {
                return None;
            }
            i = close + 1;
        }
        out.push_str(if value { " 1 " } else { " 0 " });
    }
    Some(out)
}

/// Translation phases 2 and 3, in that order. A block comment is a single
/// whitespace token, including when it crosses a directive's physical line.
/// Splicing must precede tokenization (even inside comments and literals).
pub(crate) fn preprocessing_text(source: &str) -> String {
    let spliced = source.replace("\\\r\n", "").replace("\\\n", "");
    strip_comments(&spliced)
}
