use crate::options::{OptionCatalog, OptionObservation, OptionStatus};
use crate::{Analysis, Evaluator, Language, Mode, Profile, State, named_children, parser, text};
use serde::Serialize;
use tree_sitter::Node;

#[derive(Clone, Debug, Serialize)]
pub struct ProbeDecision {
    /// The capability being answered, rather than a synthetic object file.
    pub kind: &'static str,
    pub answer: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct InvocationAnalysis {
    #[serde(flatten)]
    pub analysis: Analysis,
    pub options: Vec<OptionObservation>,
    pub decision: Option<ProbeDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_report: Option<crate::header_index::HeaderReport>,
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    named_children(node)
        .into_iter()
        .filter(|n| n.kind() != "comment")
}

fn trivial_declaration(node: Node<'_>, source: &str, profile: &Profile) -> bool {
    if node.kind() != "declaration" {
        return false;
    }
    let Some(ty) = node.child_by_field_name("type") else {
        return false;
    };
    if !matches!(ty.kind(), "primitive_type" | "sized_type_specifier") {
        return false;
    }
    let normalized = text(ty, source)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if !profile.types.contains_key(&normalized) {
        return false;
    }
    let mut cursor = node.walk();
    // Only scalar tentative definitions and extern declarations: no
    // initializers, attributes, qualifiers, assembly, or array dimensions.
    children(node).all(|n| {
        n == ty
            || n.kind() == "identifier"
            || (n.kind() == "storage_class_specifier" && text(n, source) == "extern")
    }) && node
        .children_by_field_name("declarator", &mut cursor)
        .all(|n| n.kind() == "identifier")
}

fn trivial_function(node: Node<'_>, source: &str, profile: &Profile, language: Language) -> bool {
    if node.kind() != "function_definition" {
        return false;
    }
    let Some(ty) = node.child_by_field_name("type") else {
        return false;
    };
    let Some(decl) = node.child_by_field_name("declarator") else {
        return false;
    };
    let Some(body) = node.child_by_field_name("body") else {
        return false;
    };
    if text(ty, source) != "int"
        || decl.kind() != "function_declarator"
        || !children(node).all(|n| n == ty || n == decl || n == body)
    {
        return false;
    }
    let Some(name) = decl.child_by_field_name("declarator") else {
        return false;
    };
    let Some(params) = decl.child_by_field_name("parameters") else {
        return false;
    };
    if name.kind() != "identifier" || text(name, source) != "main" {
        return false;
    }
    let args: Vec<_> = children(params).collect();
    if !(args.len() == 1 && text(args[0], source).trim() == "void"
        || args.is_empty() && language == Language::Cpp)
    {
        return false;
    }
    let statements: Vec<_> = children(body).collect();
    if statements.len() != 1 || statements[0].kind() != "return_statement" {
        return false;
    }
    let Some(expr) = statements[0].named_child(0) else {
        return false;
    };
    // A literal result has no implicit runtime dependency or undefined symbol.
    expr.kind() == "number_literal"
        && Evaluator {
            profile,
            state: &State::new(profile),
            language,
            header_lookup: None,
        }
        .literal(text(expr, source), false)
        .is_some()
}

fn trivial_translation_unit(source: &str, language: Language, profile: &Profile) -> bool {
    let Some(tree) = parser(language).parse(source, None) else {
        return false;
    };
    let root = tree.root_node();
    if root.has_error() {
        return false;
    }
    // Duplicate tentative C definitions are legal, but incompatible types or
    // multiple C++ definitions are not.
    let mut declarations = std::collections::BTreeMap::new();
    let mut main = false;
    for node in children(root) {
        if trivial_function(node, source, profile, language) {
            if main {
                return false;
            }
            main = true;
        } else if trivial_declaration(node, source, profile) {
            let Some(ty) = node.child_by_field_name("type") else {
                return false;
            };
            let ty = text(ty, source)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let is_extern = children(node).any(|n| n.kind() == "storage_class_specifier");
            let mut cursor = node.walk();
            for decl in node.children_by_field_name("declarator", &mut cursor) {
                let name = text(decl, source);
                if let Some((previous_type, previous_definition)) = declarations.get_mut(name) {
                    if *previous_type != ty
                        || (language == Language::Cpp && *previous_definition && !is_extern)
                    {
                        return false;
                    }
                    *previous_definition |= !is_extern;
                } else {
                    declarations.insert(name, (ty.clone(), !is_extern));
                }
            }
        } else {
            return false;
        }
    }
    true
}

fn header_query(source: &str, analysis: &Analysis) -> Option<bool> {
    if analysis.syntax_errors != 0 || analysis.unresolved_conditions != 0 {
        return None;
    }
    let headers: Vec<_> = analysis
        .facts
        .iter()
        .filter(|f| f.kind == "header" && !f.conditional)
        .collect();
    if headers.is_empty() || headers.iter().any(|f| f.answer.is_none()) {
        return None;
    }
    // Check that the entire preprocessing input consists of directives and
    // trivia. An active #include would require processing that header, not
    // merely finding its path.
    if analysis
        .facts
        .iter()
        .any(|f| f.kind == "include" && !f.conditional)
    {
        return None;
    }
    let directives = crate::syntax::directives(source);
    if directives.iter().any(|d| {
        !matches!(
            d.name.as_str(),
            "if" | "ifdef"
                | "ifndef"
                | "elif"
                | "elifdef"
                | "elifndef"
                | "else"
                | "endif"
                | "error"
                | "include"
                | "define"
                | "undef"
        )
    }) {
        return None;
    }
    if !crate::syntax::only_directives(source, &directives) {
        return None;
    }
    Some(!analysis.rejected)
}

fn external_call_query(source: &str, language: Language, analysis: &Analysis) -> Option<bool> {
    if language != Language::C || analysis.syntax_errors != 0 || analysis.unresolved_conditions != 0
    {
        return None;
    }
    let directives = crate::syntax::directives(source);
    let conditions = analysis
        .facts
        .iter()
        .filter(|f| f.kind == "preprocessor_condition")
        .map(|f| (f.line, f.answer))
        .collect();
    let projection = crate::syntax::project_known(source, &directives, &conditions);
    let tree = parser(language).parse(&projection.source, None)?;
    let source = &projection.source;
    if tree.root_node().has_error() {
        return None;
    }
    let mut external = None;
    let mut called = None;
    for node in children(tree.root_node()) {
        match node.kind() {
            "preproc_include" | "preproc_def" | "preproc_call" => {}
            "declaration" => {
                let decl = node.child_by_field_name("declarator")?;
                if decl.kind() != "function_declarator" || external.is_some() {
                    return None;
                }
                let name = decl.child_by_field_name("declarator")?;
                let params = decl.child_by_field_name("parameters")?;
                if name.kind() != "identifier"
                    || text(params, source).split_whitespace().collect::<String>() != "(void)"
                {
                    return None;
                }
                external = Some(text(name, source));
            }
            "function_definition" => {
                let decl = node.child_by_field_name("declarator")?;
                let name = decl.child_by_field_name("declarator")?;
                if text(name, source) != "main" || called.is_some() {
                    return None;
                }
                let body = node.child_by_field_name("body")?;
                let stmts: Vec<_> = children(body).collect();
                if stmts.len() != 1 || stmts[0].kind() != "return_statement" {
                    return None;
                }
                let call = stmts[0].named_child(0)?;
                if call.kind() != "call_expression" {
                    return None;
                }
                let name = call.child_by_field_name("function")?;
                if name.kind() != "identifier"
                    || children(call.child_by_field_name("arguments")?)
                        .next()
                        .is_some()
                {
                    return None;
                }
                called = Some(text(name, source));
            }
            _ => return None,
        }
    }
    let name = external?;
    if called != Some(name) {
        return None;
    }
    // A symbol inventory answers the external reference, not the execution
    // of main or the production of a linkable ELF file.
    analysis
        .facts
        .iter()
        .find(|f| f.kind == "link_symbol" && f.subject == name && !f.conditional)?
        .answer
}

pub fn analyze_invocation(
    source: &str,
    language: Language,
    mode: Mode,
    profile: &Profile,
    argv: &[String],
    catalog: Option<&OptionCatalog>,
) -> InvocationAnalysis {
    let analysis = crate::analyze(source, language, mode, profile);
    let options = catalog.map_or_else(Vec::new, |c| c.inspect(argv, language));
    let invalid_option = options.iter().any(|o| o.status.fatal());
    let known_options = catalog.is_some()
        && options.iter().all(|o| {
            matches!(
                o.status,
                OptionStatus::Accepted | OptionStatus::OtherLanguage
            )
        });
    let mut decision = if invalid_option {
        Some(ProbeDecision {
            kind: "driver_option",
            answer: false,
        })
    } else if analysis.rejected {
        Some(ProbeDecision {
            kind: "source_constraint",
            answer: false,
        })
    } else if mode == Mode::Link && known_options {
        external_call_query(source, language, &analysis).map(|answer| ProbeDecision {
            kind: "external_symbol",
            answer,
        })
    } else if mode == Mode::Preprocess && known_options {
        header_query(source, &analysis).map(|answer| ProbeDecision {
            kind: "preprocessor_header",
            answer,
        })
    } else if mode == Mode::Compile
        && known_options
        && trivial_translation_unit(source, language, profile)
    {
        Some(ProbeDecision {
            kind: "trivial_option_probe",
            answer: true,
        })
    } else {
        None
    };
    let header_report = if decision.is_none()
        && known_options
        && matches!(
            mode,
            Mode::Compile | Mode::Preprocess | Mode::Link | Mode::Run
        ) {
        profile.header_index.as_ref().map(|config| {
            crate::header_index::scan_headers(source, language, profile, config, mode)
        })
    } else {
        None
    };
    if let Some(answer) = header_report.as_ref().and_then(|report| report.decision) {
        if !matches!(mode, Mode::Link | Mode::Run) || !answer {
            decision = Some(ProbeDecision {
                kind: if mode == Mode::Preprocess {
                    "preprocessor_output"
                } else {
                    "header_semantics"
                },
                answer,
            });
        }
    }
    InvocationAnalysis {
        analysis,
        options,
        decision,
        header_report,
    }
}
