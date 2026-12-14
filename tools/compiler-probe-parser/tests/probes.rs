use compiler_probe_parser::{Header, Language, Mode, Profile, TypeLayout, analyze};
use std::collections::BTreeMap;

fn c(source: &str, profile: &Profile) -> compiler_probe_parser::Analysis {
    analyze(source, Language::C, Mode::Compile, profile)
}

#[test]
fn target_layout_changes_the_result_of_a_real_style_array_probe() {
    let mut profile = Profile::lp64();
    let source = "int main(void) { static int a[1-2*!(sizeof(void *) > 3)]; a[0]=0; return 0; }";
    let result = c(source, &profile);
    assert!(!result.rejected);
    assert_eq!(result.syntax_errors, 0);
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "array_bound" && f.value.as_deref() == Some("1"))
    );
    profile.pointer = Some(TypeLayout {
        size: 2,
        align: 2,
        signed: None,
        rank: 0,
    });
    let result = c(source, &profile);
    assert!(result.rejected);
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "array_bound" && f.value.as_deref() == Some("-1"))
    );
}

#[test]
fn signedness_and_integer_width_determine_constant_expressions() {
    let mut profile = Profile::lp64();
    profile.types.insert("time_t".into(), profile.types["long"]);
    let source = "static int time_t_is_unsigned[((time_t)-1 > 0) ? 1 : -1];";
    assert!(c(source, &profile).rejected);
    profile
        .types
        .insert("time_t".into(), profile.types["unsigned long"]);
    let result = c(source, &profile);
    assert!(!result.rejected);
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "array_bound" && f.value.as_deref() == Some("1"))
    );
}

#[test]
fn macro_expansion_and_typedefs_support_abi_constraints() {
    let profile = Profile::lp64();
    let source = r#"
typedef long off_t;
#define LARGE_OFF_T (((off_t)1 << 62) - 1 + ((off_t)1 << 62))
static int large[(LARGE_OFF_T % 2147483629 == 721 &&
                  LARGE_OFF_T % 2147483647 == 1) ? 1 : -1];
"#;
    let result = c(source, &profile);
    assert!(!result.rejected);
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "array_bound" && f.value.as_deref() == Some("1"))
    );
}

#[test]
fn conditional_headers_do_not_fail_when_inactive() {
    let mut profile = Profile::lp64();
    profile.macros_complete = true;
    profile.headers.insert(
        "absent.h".into(),
        Header {
            available: Some(false),
            ..Header::default()
        },
    );
    let source = "#ifdef ENABLE\n#include <absent.h>\n#else\nint main(void){return 0;}\n#endif\n";
    assert!(!c(source, &profile).rejected);
    profile.macros.insert("ENABLE".into(), "1".into());
    assert!(c(source, &profile).rejected);
}

#[test]
fn header_operator_and_error_model_a_header_capability_probe() {
    let mut profile = Profile::lp64();
    profile.operators.insert("__has_include".into(), true);
    profile.headers.insert(
        "test.h".into(),
        Header {
            available: Some(false),
            ..Header::default()
        },
    );
    let source = "#ifdef __has_include\n#if !__has_include(\"test.h\")\n#error missing header\n#endif\n#else\n#include <test.h>\n#endif\n";
    let result = c(source, &profile);
    assert!(result.rejected);
    assert_eq!(result.unresolved_conditions, 0);
    profile.headers.get_mut("test.h").unwrap().available = Some(true);
    let result = c(source, &profile);
    assert!(!result.rejected);
    assert_eq!(result.unresolved_conditions, 0);
}

#[test]
fn unknown_preprocessor_paths_remain_conditional_and_merge_definitions() {
    let profile = Profile::lp64();
    let source = "#if UNKNOWN\n#define N 1\n#error maybe\n#else\n#define N 2\n#endif\nint a[N];\n";
    let result = c(source, &profile);
    assert!(!result.rejected);
    assert_eq!(result.unresolved_conditions, 1);
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "preprocessor_error" && f.conditional)
    );
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "array_bound" && f.answer.is_none())
    );
}

#[test]
fn symbol_and_link_requirements_use_separate_metadata() {
    let mut profile = Profile::lp64();
    profile.headers.insert(
        "api.h".into(),
        Header {
            available: Some(true),
            macros: Some(BTreeMap::new()),
            declarations: BTreeMap::from([("check".into(), true)]),
        },
    );
    profile.function_arities.insert("check".into(), vec![1]);
    profile.exports.insert("check".into(), false);
    let source = "#include <api.h>\nint main(void) { check; return check(1); }";
    let compile = analyze(source, Language::C, Mode::Compile, &profile);
    assert!(!compile.rejected);
    assert!(
        compile
            .facts
            .iter()
            .any(|f| f.kind == "declaration" && f.answer == Some(true))
    );
    assert!(
        compile
            .facts
            .iter()
            .any(|f| f.kind == "call" && f.answer == Some(true))
    );
    assert!(analyze(source, Language::C, Mode::Link, &profile).rejected);
}

#[test]
fn cpp_ast_extracts_actual_declarations_without_matching_comments() {
    let mut profile = Profile::lp64();
    profile.declarations.insert("std::expected".into(), true);
    profile.headers.insert(
        "expected".into(),
        Header {
            available: Some(true),
            ..Header::default()
        },
    );
    let result = analyze(
        "#include <expected>\nnamespace probe { using std::expected; int test(){return 0;} }\n// __builtin_foo char8_t",
        Language::Cpp,
        Mode::Compile,
        &profile,
    );
    assert_eq!(result.syntax_errors, 0);
    assert!(result.facts.iter().any(|f| f.kind == "declaration"
        && f.subject == "std::expected"
        && f.answer == Some(true)));
    assert!(
        !result
            .facts
            .iter()
            .any(|f| f.subject.contains("foo") || f.subject == "char8_t")
    );
}

#[test]
fn language_static_assertions_evaluate_with_target_abi() {
    let profile = Profile::lp64();
    let result = analyze(
        "static_assert(alignof(long) == 8); static_assert(sizeof(int) == 2);",
        Language::Cpp,
        Mode::Compile,
        &profile,
    );
    assert!(result.rejected);
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "static_assert" && f.answer == Some(true))
    );
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "static_assert" && f.answer == Some(false))
    );
}

#[test]
fn object_macros_expand_before_expression_precedence_is_decided() {
    let source = "#define X 1+2\n#define Y X*3\nint a[Y == 7 ? 1 : -1];";
    let result = c(source, &Profile::lp64());
    assert!(!result.rejected);
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "array_bound" && f.value.as_deref() == Some("1"))
    );
}

#[test]
fn preprocessing_does_not_enforce_c_semantic_constraints() {
    let profile = Profile::lp64();
    let source = "int a[-1];";
    assert!(analyze(source, Language::C, Mode::Compile, &profile).rejected);
    assert!(!analyze(source, Language::C, Mode::Preprocess, &profile).rejected);
}

#[test]
fn preprocessor_can_split_declarations_and_exclude_invalid_code() {
    let mut profile = Profile::lp64();
    profile.undefined_macros.insert("__cplusplus".into());
    let source = r#"
#ifdef __cplusplus
extern "C"
#endif
char probe(void);
#if defined __stub_probe
fail fail fail this function is not going to work
#endif
int main(void) { return probe(); }
"#;
    let result = analyze(source, Language::C, Mode::Link, &profile);
    assert_eq!(result.syntax_errors, 0);
    assert_eq!(result.unresolved_conditions, 1);
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "link_symbol" && f.subject == "probe" && !f.conditional)
    );
    profile.macros.insert("__stub_probe".into(), "1".into());
    assert!(c(source, &profile).syntax_errors > 0);
}

#[test]
fn macro_state_after_unresolved_branches_does_not_inherit_stale_definitions() {
    let mut profile = Profile::lp64();
    profile.macros.insert("SIZE".into(), "1".into());
    let source = "#if UNKNOWN\n#undef SIZE\n#define SIZE 2\n#else\n#undef SIZE\n#define SIZE 3\n#endif\nint a[SIZE==1?1:-1];";
    let result = c(source, &profile);
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "array_bound" && f.answer.is_none())
    );
    let source = "#if UNKNOWN\n#undef SIZE\n#define SIZE 2\n#else\n#undef SIZE\n#define SIZE 2\n#endif\nint a[SIZE==2?1:-1];";
    let result = c(source, &profile);
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "array_bound" && f.answer == Some(true))
    );
}
