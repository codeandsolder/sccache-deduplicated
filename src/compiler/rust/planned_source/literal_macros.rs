//! Resolve a small, file-local subset of declarative macro calls in source
//! facts. This is not a Rust macro expander: opaque syntax keeps the ordinary
//! explicit-input contract rather than inventing paths or discovering files.

use super::{SourceFacts, builtin_include, record_include, strip_separator};
use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};
use std::collections::BTreeMap;

// Bound actual substitution work (including nested forwarding), independently
// of the size of a source file or how often a macro appears in it.
const MAX_EXPANSION_TOKENS: usize = 65_536;
const MAX_EXPANSION_DEPTH: usize = 16;
const MAX_PARAMETERS: usize = 32;
const MAX_GROUP_DEPTH: usize = 64;

// Match only a bounded flat list of identifier => literal pairs. This shape
// is used by generated, individually named fixture tests.
const MAX_REPEATED_PAIRS: usize = 256;

enum Matcher {
    Literals {
        parameters: Vec<String>,
        trailing_comma: bool,
    },
    RepeatedPair {
        identifier: String,
        literal: String,
        optional_trailing_comma: bool,
    },
}

struct Rule {
    matcher: Matcher,
    body: TokenStream,
    guards: Vec<String>,
}

fn arguments(tokens: &[TokenTree]) -> (Vec<&[TokenTree]>, bool) {
    if tokens.is_empty() {
        return (Vec::new(), false);
    }
    let mut args = tokens
        .split(|token| matches!(token, TokenTree::Punct(p) if p.as_char() == ','))
        .collect::<Vec<_>>();
    let trailing_comma = args.last().is_some_and(|arg| arg.is_empty());
    if trailing_comma {
        args.pop();
    }
    (args, trailing_comma)
}

fn capture_name(tokens: &[TokenTree], kind: &str) -> Option<String> {
    let [
        TokenTree::Punct(dollar),
        TokenTree::Ident(name),
        TokenTree::Punct(colon),
        TokenTree::Ident(fragment),
    ] = tokens
    else {
        return None;
    };
    (dollar.as_char() == '$' && colon.as_char() == ':' && fragment == kind)
        .then(|| name.to_string())
}

fn is_literal(tokens: &[TokenTree]) -> bool {
    // Non-string literals can be passive arguments (for example
    // flags or counters) in a macro that also forwards file names.
    matches!(tokens, [TokenTree::Literal(_)])
        || matches!(tokens, [TokenTree::Ident(name)] if name == "true" || name == "false")
        || matches!(tokens, [TokenTree::Punct(sign), TokenTree::Literal(_)] if sign.as_char() == '-')
}

// A single, unnested $( $name:ident => $fixture:literal ),+ list,
// optionally with $(,)? and a single unnested $( ... )+ output body.
fn repeated_pair(matcher: &[TokenTree], body: &Group) -> Option<(Matcher, TokenStream)> {
    let [
        TokenTree::Punct(dollar),
        TokenTree::Group(pair),
        TokenTree::Punct(comma),
        TokenTree::Punct(plus),
        trailing @ ..,
    ] = matcher
    else {
        return None;
    };
    if dollar.as_char() != '$'
        || pair.delimiter() != Delimiter::Parenthesis
        || comma.as_char() != ','
        || plus.as_char() != '+'
    {
        return None;
    }
    let optional_trailing_comma = match trailing {
        [] => false,
        [
            TokenTree::Punct(dollar),
            TokenTree::Group(comma),
            TokenTree::Punct(question),
        ] if dollar.as_char() == '$'
            && comma.delimiter() == Delimiter::Parenthesis
            && matches!(comma.stream().into_iter().collect::<Vec<_>>().as_slice(),
                    [TokenTree::Punct(comma)] if comma.as_char() == ',')
            && question.as_char() == '?' =>
        {
            true
        }
        _ => return None,
    };
    let pair = pair.stream().into_iter().collect::<Vec<_>>();
    let (identifier, rest) = pair.split_at_checked(4)?;
    let [TokenTree::Punct(eq), TokenTree::Punct(arrow), literal @ ..] = rest else {
        return None;
    };
    if eq.as_char() != '=' || arrow.as_char() != '>' {
        return None;
    }
    let identifier = capture_name(identifier, "ident")?;
    let literal = capture_name(literal, "literal")?;
    if identifier == literal {
        return None;
    }
    let output = body.stream().into_iter().collect::<Vec<_>>();
    let [
        TokenTree::Punct(dollar),
        TokenTree::Group(output),
        TokenTree::Punct(plus),
    ] = output.as_slice()
    else {
        return None;
    };
    if dollar.as_char() != '$'
        || output.delimiter() != Delimiter::Parenthesis
        || plus.as_char() != '+'
    {
        return None;
    }
    Some((
        Matcher::RepeatedPair {
            identifier,
            literal,
            optional_trailing_comma,
        },
        output.stream(),
    ))
}

impl Rule {
    fn parse(body: TokenStream, guards: Vec<String>) -> Option<Self> {
        let tokens = body.into_iter().collect::<Vec<_>>();
        let [
            TokenTree::Group(matcher),
            TokenTree::Punct(eq),
            TokenTree::Punct(arrow),
            TokenTree::Group(body),
            rest @ ..,
        ] = tokens.as_slice()
        else {
            return None;
        };
        // One arm, no competing matcher choices.
        if eq.as_char() != '='
            || arrow.as_char() != '>'
            || !(rest.is_empty()
                || matches!(rest, [TokenTree::Punct(p)] if matches!(p.as_char(), ';' | ',')))
        {
            return None;
        }
        let matcher = matcher.stream().into_iter().collect::<Vec<_>>();
        if let Some((matcher, body)) = repeated_pair(&matcher, body) {
            return Some(Self {
                matcher,
                body,
                guards,
            });
        }
        let (args, trailing_comma) = arguments(&matcher);
        if args.len() > MAX_PARAMETERS {
            return None;
        }
        let mut parameters = Vec::new();
        for arg in args {
            let name = capture_name(arg, "literal")?;
            if parameters.contains(&name) {
                return None;
            }
            parameters.push(name);
        }
        Some(Self {
            matcher: Matcher::Literals {
                parameters,
                trailing_comma,
            },
            body: body.stream(),
            guards,
        })
    }

    fn expand(&self, arguments_stream: TokenStream, remaining: &mut usize) -> Option<TokenStream> {
        let tokens = arguments_stream.into_iter().collect::<Vec<_>>();
        let (args, trailing_comma) = arguments(&tokens);
        match &self.matcher {
            Matcher::Literals {
                parameters,
                trailing_comma: expected_trailing,
            } => {
                if args.len() != parameters.len() || trailing_comma != *expected_trailing {
                    return None;
                }
                let mut bindings = BTreeMap::new();
                for (parameter, arg) in parameters.iter().zip(args) {
                    if !is_literal(arg) {
                        return None;
                    }
                    bindings.insert(parameter.as_str(), arg);
                }
                substitute(self.body.clone(), &bindings, remaining, MAX_GROUP_DEPTH)
            }
            Matcher::RepeatedPair {
                identifier,
                literal,
                optional_trailing_comma,
            } => {
                if args.is_empty()
                    || args.len() > MAX_REPEATED_PAIRS
                    || (trailing_comma && !*optional_trailing_comma)
                {
                    return None;
                }
                let mut result = TokenStream::new();
                for arg in args {
                    let [
                        name @ TokenTree::Ident(_),
                        TokenTree::Punct(eq),
                        TokenTree::Punct(arrow),
                        value @ ..,
                    ] = arg
                    else {
                        return None;
                    };
                    if eq.as_char() != '=' || arrow.as_char() != '>' || !is_literal(value) {
                        return None;
                    }
                    let bindings = BTreeMap::from([
                        (identifier.as_str(), std::slice::from_ref(name)),
                        (literal.as_str(), value),
                    ]);
                    // Expand the entire list before publishing any paths. A
                    // malformed later row or exhausted budget cannot leave a
                    // partial speculative source closure.
                    result.extend(substitute(
                        self.body.clone(),
                        &bindings,
                        remaining,
                        MAX_GROUP_DEPTH,
                    )?);
                }
                Some(result)
            }
        }
    }
}

// Conditional definitions can be used only when their invocation carries the
// identical explicit cfg guard(s). No feature evaluation, transformed attrs,
// or choice among unmatched/shadowed definitions is attempted.
fn cfg_guards(mut prefix: &[TokenTree]) -> Option<Vec<String>> {
    let mut guards = Vec::new();
    while let [rest @ .., TokenTree::Punct(hash), TokenTree::Group(attr)] = prefix {
        if hash.as_char() != '#' || attr.delimiter() != Delimiter::Bracket {
            break;
        }
        let tokens = attr.stream().into_iter().collect::<Vec<_>>();
        if !matches!(
            tokens.as_slice(),
            [TokenTree::Ident(name), TokenTree::Group(condition)]
                if name == "cfg" && condition.delimiter() == Delimiter::Parenthesis
        ) {
            return None;
        }
        guards.push(attr.stream().to_string());
        prefix = rest;
    }
    guards.reverse();
    Some(guards)
}

fn substitute(
    tokens: TokenStream,
    bindings: &BTreeMap<&str, &[TokenTree]>,
    remaining: &mut usize,
    depth: usize,
) -> Option<TokenStream> {
    let mut tokens = tokens.into_iter();
    let mut result = TokenStream::new();
    while let Some(token) = tokens.next() {
        *remaining = remaining.checked_sub(1)?;
        let token = match token {
            TokenTree::Punct(p) if p.as_char() == '$' => {
                let TokenTree::Ident(name) = tokens.next()? else {
                    return None;
                };
                let values = bindings.get(name.to_string().as_str())?;
                *remaining = remaining.checked_sub(values.len().saturating_sub(1))?;
                result.extend(values.iter().cloned());
                continue;
            }
            // Generated definitions and $crate hygiene are outside this subset.
            TokenTree::Ident(ref name) if name == "macro_rules" || name == "macro" => return None,
            TokenTree::Group(group) => TokenTree::Group(Group::new(
                group.delimiter(),
                substitute(group.stream(), bindings, remaining, depth.checked_sub(1)?)?,
            )),
            token => token,
        };
        result.extend(std::iter::once(token));
    }
    Some(result)
}

struct Walker {
    // A definition that cannot be interpreted still shadows older definitions.
    scopes: Vec<BTreeMap<String, Option<Rule>>>,
    active: Vec<String>,
    remaining: usize,
}

impl Walker {
    fn walk(&mut self, tokens: TokenStream, facts: &mut SourceFacts) {
        self.scopes.push(BTreeMap::new());
        self.scan(tokens, facts);
        self.scopes.pop();
    }

    fn scan(&mut self, tokens: TokenStream, facts: &mut SourceFacts) {
        let tokens = tokens.into_iter().collect::<Vec<_>>();
        let mut index = 0;
        while index < tokens.len() {
            match &tokens[index..] {
                [
                    TokenTree::Ident(keyword),
                    TokenTree::Punct(bang),
                    TokenTree::Ident(name),
                    TokenTree::Group(body),
                    ..,
                ] if keyword == "macro_rules" && bang.as_char() == '!' => {
                    let rule = cfg_guards(&tokens[..index])
                        .and_then(|guards| Rule::parse(body.stream(), guards));
                    if let Some(scope) = self.scopes.last_mut() {
                        scope.insert(name.to_string(), rule);
                    }
                    index += 4;
                }
                [
                    TokenTree::Ident(name),
                    TokenTree::Punct(bang),
                    TokenTree::Group(args),
                    ..,
                ] if bang.as_char() == '!' => {
                    let prefix = &tokens[..index];
                    let local = strip_separator(prefix).is_none();
                    let name = name.to_string();
                    let rule = local
                        .then(|| self.scopes.iter().rev().find_map(|scope| scope.get(&name)))
                        .flatten();
                    if let Some(rule) = rule {
                        if self.remaining > 0
                            && self.active.len() < MAX_EXPANSION_DEPTH
                            && !self.active.contains(&name)
                            && let Some(rule) = rule
                            && (rule.guards.is_empty()
                                || cfg_guards(prefix).as_ref() == Some(&rule.guards))
                            && let Some(expanded) = rule.expand(args.stream(), &mut self.remaining)
                        {
                            self.active.push(name);
                            self.walk(expanded, facts);
                            self.active.pop();
                        }
                    } else if !self.active.is_empty()
                        && matches!(name.as_str(), "include" | "include_bytes" | "include_str")
                        && builtin_include(prefix)
                    {
                        let args = args.stream().into_iter().collect::<Vec<_>>();
                        record_include(name == "include", &args, facts);
                    } else {
                        // A literal call can occur inside another macro's
                        // arguments (e.g. assert_eq!); preserve the ordinary
                        // lexical treatment of these nested token groups.
                        self.walk(args.stream(), facts);
                    }
                    index += 3;
                }
                [TokenTree::Group(group), ..] => {
                    self.walk(group.stream(), facts);
                    index += 1;
                }
                _ => index += 1,
            }
        }
    }
}

pub(super) fn collect(tokens: TokenStream, facts: &mut SourceFacts) {
    Walker {
        scopes: Vec::new(),
        active: Vec::new(),
        remaining: MAX_EXPANSION_TOKENS,
    }
    .walk(tokens, facts);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_macro_include_budget_does_not_invent_partial_expansions() -> anyhow::Result<()> {
        let tokens: TokenStream = r#"
            macro_rules! read {
                ($name:literal) => {
                    include_str!(concat!("unresolved/", $name))
                };
            }
            read!("file");
        "#
        .parse()
        .map_err(|error| anyhow::anyhow!("fixture syntax: {error}"))?;
        let mut facts = SourceFacts::default();
        Walker {
            scopes: Vec::new(),
            active: Vec::new(),
            remaining: 3,
        }
        .walk(tokens, &mut facts);
        assert!(facts.references.is_empty());
        Ok(())
    }
    #[test]
    fn literal_macro_include_repeated_pair_budget_does_not_publish_partial_rows()
    -> anyhow::Result<()> {
        let tokens: TokenStream = r#"
            macro_rules! read {
                ($($name:ident => $file:literal),+ $(,)?) => {
                    $( fn $name() { include_str!(concat!("fixtures/", $file)); } )+
                };
            }
            read!(first => "one", second => "two");
        "#
        .parse()
        .map_err(|error| anyhow::anyhow!("fixture syntax: {error}"))?;
        let mut facts = SourceFacts::default();
        Walker {
            scopes: Vec::new(),
            active: Vec::new(),
            remaining: 20,
        }
        .walk(tokens, &mut facts);
        assert!(facts.references.is_empty());
        Ok(())
    }
}
