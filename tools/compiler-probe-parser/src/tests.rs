use crate as compiler_probe_parser;
use crate::artifact::FunctionPolicy;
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
    let source = r"
typedef long off_t;
#define LARGE_OFF_T (((off_t)1 << 62) - 1 + ((off_t)1 << 62))
static int large[(LARGE_OFF_T % 2147483629 == 721 &&
                  LARGE_OFF_T % 2147483647 == 1) ? 1 : -1];
";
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

fn detailed_gcc_option_catalog() -> compiler_probe_parser::options::OptionCatalog {
    use compiler_probe_parser::options::{
        ArgumentRules, ClassificationRules, OptionCatalog, OptionSpec, ValueRules,
    };
    use std::collections::BTreeSet;
    let detailed = OptionSpec {
        classification: ClassificationRules {
            detailed: true,
            ..Default::default()
        },
        ..OptionSpec::default()
    };
    OptionCatalog {
        complete: true,
        options: BTreeMap::from([
            (
                "-Wextra-semi".into(),
                OptionSpec {
                    classification: ClassificationRules {
                        warning: true,
                        ..detailed.classification
                    },
                    languages: BTreeSet::from(["C++".into()]),
                    ..detailed.clone()
                },
            ),
            (
                "-Wformat".into(),
                OptionSpec {
                    classification: ClassificationRules {
                        warning: true,
                        ..detailed.classification
                    },
                    ..detailed.clone()
                },
            ),
            (
                "-Werror=".into(),
                OptionSpec {
                    arguments: ArgumentRules {
                        joined: true,
                        ..detailed.arguments
                    },
                    ..detailed.clone()
                },
            ),
            ("-fplt".into(), detailed.clone()),
            (
                "-I".into(),
                OptionSpec {
                    arguments: ArgumentRules {
                        joined: true,
                        separate: true,
                        ..detailed.arguments
                    },
                    ..detailed.clone()
                },
            ),
            (
                "-mcpu=".into(),
                OptionSpec {
                    arguments: ArgumentRules {
                        joined: true,
                        ..detailed.arguments
                    },
                    domain: ValueRules {
                        values: Some(BTreeSet::from(["cortex-a53".into()])),
                        open_values: true,
                        ..Default::default()
                    },
                    ..detailed
                },
            ),
        ]),
        ..OptionCatalog::default()
    }
}

#[test]
fn gcc_options_distinguish_language_diagnostics_unknown_options_and_negation() {
    use compiler_probe_parser::options::OptionStatus;
    let catalog = detailed_gcc_option_catalog();
    let argv = [
        "-Wextra-semi",
        "-Wembedded-directive",
        "-Wno-embedded-directive",
        "-fno-plt",
        "-I",
        "headers",
        "-mcpu=cortex-a53",
        "-Werror=bad-warning",
        "-Werror=format",
    ]
    .map(str::to_owned);
    let status: Vec<_> = catalog
        .inspect(&argv, Language::C)
        .into_iter()
        .map(|o| o.status)
        .collect();
    assert_eq!(
        status,
        [
            OptionStatus::OtherLanguage,
            OptionStatus::UnknownOption,
            OptionStatus::IgnoredUnknownWarning,
            OptionStatus::Accepted,
            OptionStatus::Accepted,
            OptionStatus::Accepted,
            OptionStatus::InvalidArgument,
            OptionStatus::Accepted,
        ]
    );
}

#[test]
fn header_probe_and_scalar_option_probe_get_complete_semantic_answers() {
    use compiler_probe_parser::analyze_invocation;
    use compiler_probe_parser::options::{ClassificationRules, OptionCatalog, OptionSpec};
    use std::collections::BTreeMap;
    let catalog = OptionCatalog {
        complete: true,
        options: BTreeMap::from([(
            "-c".into(),
            OptionSpec {
                classification: ClassificationRules {
                    detailed: true,
                    ..Default::default()
                },
                ..OptionSpec::default()
            },
        )]),
        ..OptionCatalog::default()
    };
    let profile = Profile::lp64();
    let result = analyze_invocation(
        "extern int value; int value;",
        Language::C,
        Mode::Compile,
        &profile,
        &["-c".into()],
        Some(&catalog),
    );
    assert!(result.decision.unwrap().answer);
    let result = analyze_invocation(
        "extern int value; double value;",
        Language::C,
        Mode::Compile,
        &profile,
        &["-c".into()],
        Some(&catalog),
    );
    assert!(result.decision.is_none());
    let result = analyze_invocation(
        "extern int value; int value;",
        Language::C,
        Mode::Compile,
        &profile,
        &["-Wnot-a-real-option".into()],
        Some(&catalog),
    );
    assert!(!result.decision.unwrap().answer);
    let mut profile = Profile::lp64();
    profile.operators.insert("__has_include".into(), true);
    profile.headers.insert(
        "test.h".into(),
        Header {
            available: Some(true),
            ..Header::default()
        },
    );
    let source = "#ifdef __has_include\n#if !__has_include(\"test.h\")\n#error no header\n#endif\n#else\n#include <test.h>\n#endif\n";
    assert!(
        analyze_invocation(
            source,
            Language::C,
            Mode::Preprocess,
            &profile,
            &[],
            Some(&catalog)
        )
        .decision
        .unwrap()
        .answer
    );
    profile.headers.get_mut("test.h").unwrap().available = Some(false);
    assert!(
        !analyze_invocation(
            source,
            Language::C,
            Mode::Preprocess,
            &profile,
            &[],
            Some(&catalog)
        )
        .decision
        .unwrap()
        .answer
    );
}

#[test]
fn linker_symbol_probe_distinguishes_external_reference_and_local_definition() {
    use compiler_probe_parser::analyze_invocation;
    use compiler_probe_parser::options::OptionCatalog;
    let mut profile = Profile::lp64();
    profile.exports.insert("test".into(), false);
    profile.undefined_macros.insert("test".into());
    let source = "char test(void); int main(void) { return test(); }";
    let result = analyze_invocation(
        source,
        Language::C,
        Mode::Link,
        &profile,
        &[],
        Some(&OptionCatalog::default()),
    );
    assert!(!result.decision.unwrap().answer);
    profile.exports.insert("test".into(), true);
    let result = analyze_invocation(
        source,
        Language::C,
        Mode::Link,
        &profile,
        &[],
        Some(&OptionCatalog::default()),
    );
    assert!(result.decision.unwrap().answer);
    profile.exports.insert("test".into(), false);
    let result = analyze(
        "char test(void); int main(void) { return test(); } char test(void) { return 1; }",
        Language::C,
        Mode::Link,
        &profile,
    );
    assert!(!result.rejected);
}

#[test]
fn function_macro_arguments_are_expanded_before_integer_evaluation() {
    let source = "#define ADD(a,b) ((a)+(b))\n#define MUL(a,b) ((a)*(b))\nint a[ADD(2,MUL(3,4))==14 ? 1 : -1];";
    let result = c(source, &Profile::lp64());
    assert!(
        result
            .facts
            .iter()
            .any(|f| f.kind == "array_bound" && f.value.as_deref() == Some("1"))
    );
}

#[test]
fn header_index_resolves_active_macros_declarations_and_nested_members() {
    use compiler_probe_parser::options::OptionCatalog;
    use compiler_probe_parser::{analyze_invocation, header_index::HeaderConfig};
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let root =
        Fixture(std::env::temp_dir().join(format!("compiler-probe-header-{}", std::process::id())));
    std::fs::create_dir_all(&root.0).unwrap();
    std::fs::write(root.0.join("types.h"), "#ifndef TYPES_H\n#define TYPES_H\nstruct inner { int value; };\nstruct outer { struct inner member; };\ntypedef struct outer outer_t;\n#endif\n").unwrap();
    std::fs::write(root.0.join("api.h"), "#ifndef API_H\n#define API_H\n#include \"types.h\"\n#if FEATURE\nint provided(void);\n#define HAS_FEATURE 1\n#endif\n#endif\n").unwrap();
    let mut profile = Profile::lp64();
    profile.include_dirs.push(root.0.clone());
    profile.include_dirs_complete = true;
    profile.header_index = Some(HeaderConfig {
        complete_predefines: true,
        ..HeaderConfig::default()
    });
    profile.macros.insert("FEATURE".into(), "1".into());
    let run = |source: &str, profile: &Profile| {
        let catalog = OptionCatalog::default();
        analyze_invocation(
            source,
            Language::C,
            Mode::Compile,
            profile,
            &[],
            Some(&catalog),
        )
    };
    let source = "#include <api.h>\nint main(void) { outer_t x; (void) x.member.value; provided; return 0; }";
    let result = run(source, &profile);
    assert_eq!(
        result.decision.as_ref().map(|d| d.answer),
        Some(true),
        "{:?}",
        result.header_report
    );
    assert!(
        !run(
            "#include <api.h>\nvoid check(void){outer_t x; (void) x.member.missing;}",
            &profile
        )
        .decision
        .unwrap()
        .answer
    );
    profile.macros.insert("FEATURE".into(), "0".into());
    assert!(!run(source, &profile).decision.unwrap().answer);
    profile.macros.remove("FEATURE");
    profile.header_index.as_mut().unwrap().complete_predefines = false;
    assert!(run(source, &profile).decision.is_none());
}

#[test]
fn headers_handle_splicing_comments_and_gnu_variadic_macros() {
    use compiler_probe_parser::options::OptionCatalog;
    use compiler_probe_parser::{analyze_invocation, header_index::HeaderConfig};
    let mut profile = Profile::lp64();
    profile.header_index = Some(HeaderConfig {
        complete_predefines: true,
        ..HeaderConfig::default()
    });
    let catalog = OptionCatalog::default();
    let source = "#define X 3 /* a comment\ncontinued */\n#define ITEM(n,v) item_ ## n = v,\n#define LIST(F, ctx...) F(first, X, ##ctx) F(second, 4, ##ctx)\nenum E { LIST(ITEM) };\n";
    let out = analyze_invocation(
        source,
        Language::C,
        Mode::Preprocess,
        &profile,
        &[],
        Some(&catalog),
    );
    assert_eq!(
        out.decision.as_ref().map(|d| d.answer),
        Some(true),
        "{:?}",
        out.header_report
    );
    let output = out.header_report.unwrap().preprocessed.unwrap();
    let compact: String = output.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(compact, "enumE{item_first=3,item_second=4,};");
    let bad = analyze_invocation(
        "#define bad(void *) 1\n",
        Language::C,
        Mode::Preprocess,
        &profile,
        &[],
        Some(&catalog),
    );
    assert!(!bad.decision.unwrap().answer);
}

#[test]
fn generic_selection_uses_function_prototype_structure() {
    use compiler_probe_parser::options::OptionCatalog;
    use compiler_probe_parser::{analyze_invocation, header_index::HeaderConfig};
    let mut profile = Profile::lp64();
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().to_owned();
    std::fs::write(root.join("api.h"), "typedef unsigned long size_t;\ntypedef int (*compare_t)(const void *, const void *, void *);\nextern void sort(void *, size_t, size_t, compare_t, void *);\n").unwrap();
    profile.include_dirs.push(root.clone());
    profile.header_index = Some(HeaderConfig {
        complete_predefines: true,
        ..HeaderConfig::default()
    });
    let catalog = OptionCatalog::default();
    for (parameters, expected) in [
        (
            "void *, size_t, size_t, int (*)(const void *, const void *, void *), void *",
            true,
        ),
        (
            "void *, size_t, size_t, void *, int (*)(void *, const void *, const void *)",
            false,
        ),
    ] {
        let source = format!(
            "#include <api.h>\n_Static_assert(_Generic((sort), void (*)({parameters}): 1, default: 0), \"prototype\");"
        );
        let result = analyze_invocation(
            &source,
            Language::C,
            Mode::Compile,
            &profile,
            &[],
            Some(&catalog),
        );
        assert_eq!(
            result.decision.as_ref().map(|d| d.answer),
            Some(expected),
            "{:?}",
            result.header_report
        );
    }
}

#[test]
fn runtime_probe_formats_constant_integer_results_and_exit_status() {
    use compiler_probe_parser::options::OptionCatalog;
    use compiler_probe_parser::{analyze_invocation, header_index::HeaderConfig};
    let mut profile = Profile::lp64();
    let root = std::env::temp_dir().join(format!("compiler-probe-runtime-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("stdio.h"),
        "extern int printf(const char *, ...);\n",
    )
    .unwrap();
    profile.include_dirs.push(root.clone());
    profile.header_index = Some(HeaderConfig {
        complete_predefines: true,
        ..HeaderConfig::default()
    });
    let catalog = OptionCatalog::default();
    let result = analyze_invocation(
        "#include <stdio.h>\nint main(void) { printf(\"%ld %x %%\\n\", (long)sizeof(void *), 255U); return 257; }",
        Language::C,
        Mode::Run,
        &profile,
        &[],
        Some(&catalog),
    );
    let runtime = result.header_report.unwrap().runtime.unwrap();
    assert_eq!(runtime.stdout, "8 ff %\n");
    assert_eq!(runtime.exit_code, 1);
    let result = analyze_invocation(
        "#include <stdio.h>\nint main(void) { printf(\"%ld\", 1); return 0; }",
        Language::C,
        Mode::Run,
        &profile,
        &[],
        Some(&catalog),
    );
    assert!(result.header_report.unwrap().runtime.is_none());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn synthesized_elf_preserves_data_and_external_link_requirements() {
    use compiler_probe_parser::artifact::{ObjectConfig, Target, synthesize};
    use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget};
    let profile = Profile::lp64();
    let source = "extern signed char external(void); int value = -42; int zero[3]; long probe(void) { return external(); }";
    for target in [Target::X86_64, Target::Aarch64] {
        let config = ObjectConfig {
            target,
            common: false,
            no_plt: false,
            unwind: false,
        };
        let artifact = synthesize(source, Language::C, &profile, config).unwrap();
        let file = object::File::parse(artifact.bytes.as_slice()).unwrap();
        let global = file
            .symbols()
            .find(|s| s.name().ok() == Some("probe"))
            .unwrap();
        assert_eq!(global.scope(), object::SymbolScope::Dynamic);
        assert!(
            synthesize(
                "int probe(void){return sizeof(size_t);}",
                Language::C,
                &profile,
                config
            )
            .is_none()
        );
        assert!(
            synthesize(
                "int value = LATE;\n#define LATE 3\n",
                Language::C,
                &profile,
                config
            )
            .is_none()
        );
        assert_eq!(file.kind(), object::ObjectKind::Relocatable);
        let value = file
            .symbols()
            .find(|s| s.name().ok() == Some("value"))
            .unwrap();
        let data = file
            .section_by_index(value.section_index().unwrap())
            .unwrap();
        let start = usize::try_from(value.address()).unwrap();
        assert_eq!(
            data.data().unwrap()[start..start + 4],
            (-42i32).to_le_bytes()
        );
        let zero = file
            .symbols()
            .find(|s| s.name().ok() == Some("zero"))
            .unwrap();
        assert_eq!(zero.size(), 12);
        assert_eq!(
            file.section_by_index(zero.section_index().unwrap())
                .unwrap()
                .kind(),
            object::SectionKind::UninitializedData
        );
        let text = file.section_by_name(".text").unwrap();
        assert!(text.relocations().any(|(_, relocation)| {
            if let RelocationTarget::Symbol(id) = relocation.target() {
                let sym = file.symbol_by_index(id).unwrap();
                sym.is_undefined() && sym.name().ok() == Some("external")
            } else {
                false
            }
        }));
        assert!(synthesize("unknown_t *invalid;", Language::C, &profile, config).is_none());
        assert!(
            synthesize(
                "int probe(void){return undeclared();}",
                Language::C,
                &profile,
                config
            )
            .is_none()
        );
        assert!(synthesize("extern int a[2]; int a[3];", Language::C, &profile, config).is_none());
    }
}

fn admission_fixture_profile(driver: [u8; 32]) -> compiler_probe_parser::admission::DriverProfile {
    use compiler_probe_parser::{
        admission::{Context, DriverProfile},
        artifact::{ObjectConfig, Target},
        options::{ArgumentRules, ClassificationRules, OptionCatalog, OptionSpec},
    };
    let mut profile = Profile::lp64();
    profile.macros_complete = true;
    profile.include_dirs_complete = true;
    profile.include_dirs = vec!["/virtual/first".into(), "/virtual/second".into()];
    profile.operators.insert("__has_include".into(), true);
    profile.operators.insert("__has_include_next".into(), true);
    profile
        .macros
        .insert("__STDC_VERSION__".into(), "201710L".into());
    let mut catalog = OptionCatalog {
        complete: true,
        ..Default::default()
    };
    for name in ["-O0", "-O2", "-std=c17", "-fno-common", "-fno-plt"] {
        catalog.options.insert(
            name.into(),
            OptionSpec {
                classification: ClassificationRules {
                    detailed: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    }
    for name in ["-D", "-U"] {
        catalog.options.insert(
            name.into(),
            OptionSpec {
                arguments: ArgumentRules {
                    joined: true,
                    separate: true,
                    ..Default::default()
                },
                classification: ClassificationRules {
                    detailed: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    }
    DriverProfile {
        schema: 3,
        driver,
        catalog,
        contexts: vec![Context {
            options: vec![
                "-std=c17".into(),
                "-O0".into(),
                "-fno-common".into(),
                "-fno-plt".into(),
            ],
            profile,
            object: ObjectConfig {
                target: Target::X86_64,
                common: false,
                no_plt: true,
                unwind: false,
            },
            functions: FunctionPolicy::All,
        }],
    }
}

struct AdmissionFiles(BTreeMap<std::path::PathBuf, (std::path::PathBuf, std::sync::Arc<str>)>);
impl compiler_probe_parser::namespace::Namespace for AdmissionFiles {
    fn lookup(&self, path: &std::path::Path) -> compiler_probe_parser::namespace::Lookup {
        use compiler_probe_parser::namespace::Lookup;
        self.0
            .get(path)
            .map_or(Lookup::Missing, |(canonical, contents)| Lookup::File {
                canonical: canonical.clone(),
                contents: contents.clone(),
            })
    }
}
fn admission_fixture_files() -> AdmissionFiles {
    use std::{path::PathBuf, sync::Arc};
    AdmissionFiles(BTreeMap::from([
        (
            PathBuf::from("/virtual/first/api.h"),
            (
                PathBuf::from("/virtual/first/api.h"),
                Arc::from("#pragma once\n#include_next <api.h>\n"),
            ),
        ),
        (
            PathBuf::from("/virtual/second/api.h"),
            (
                PathBuf::from("/virtual/second/api.h"),
                Arc::from("#define FROM_HEADER 4\n"),
            ),
        ),
        (
            PathBuf::from("/work/local.h"),
            (
                PathBuf::from("/work/local.h"),
                Arc::from("#define LOCAL 3\n"),
            ),
        ),
    ]))
}
fn verify_admission_declines(
    bound: &compiler_probe_parser::admission::BoundProfile,
    request: compiler_probe_parser::admission::Request<'_>,
    files: &AdmissionFiles,
) {
    use compiler_probe_parser::admission::Request;
    let mut wrong = request.options.to_vec();
    wrong.push("-fsanitize=address".into());
    assert!(
        bound
            .admit(
                Request {
                    options: &wrong,
                    ..request
                },
                files
            )
            .is_err()
    );
    assert!(
        bound
            .admit(
                Request {
                    source: "int main(void){return __LINE__;}",
                    ..request
                },
                files
            )
            .is_err()
    );
    assert!(
        bound
            .admit(
                Request {
                    source: "int main(void){return FEATURE;}\n#define FEATURE 10\n",
                    ..request
                },
                files
            )
            .is_err()
    );
}

#[test]
fn bound_admission_checks_driver_options_and_namespace_witness() {
    use compiler_probe_parser::{
        admission::{BoundProfile, Decline, Request},
        namespace::Observation,
    };
    use std::{path::Path, sync::Arc};
    let driver = [17; 32];
    let generation = [42; 32];
    let bytes = serde_json::to_vec(&admission_fixture_profile(driver)).unwrap();
    let hash = *blake3::hash(&bytes).as_bytes();
    assert!(matches!(
        BoundProfile::decode(&bytes, [0; 32], driver, generation),
        Err(Decline::Identity)
    ));
    let bound = BoundProfile::decode(&bytes, hash, driver, generation).unwrap();
    let mut files = admission_fixture_files();
    let source = "#include \"local.h\"\n#if __has_include(<absent.h>)\n#error unexpected\n#endif\n#include <api.h>\nint main(void){return FEATURE+LOCAL+FROM_HEADER;}";
    let args: Vec<String> = [
        "-O2",
        "-std=c17",
        "-O0",
        "-fno-common",
        "-D",
        "FEATURE=5",
        "-UFEATURE",
        "-DFEATURE=9",
        "-fno-plt",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let request = Request {
        driver,
        generation,
        language: Language::C,
        source,
        source_path: Path::new("/work/probe.c"),
        options: &args,
    };
    let out = bound.admit(request, &files).unwrap();
    assert_eq!(out.receipt.inputs.lookups.len(), 5);
    assert_eq!(
        out.receipt.inputs.lookups[Path::new("/virtual/first/absent.h")],
        Observation::Missing
    );
    assert!(out.receipt.validates(source, &files));
    let again = bound.admit(request, &files).unwrap();
    assert_eq!(
        out.receipt.identity().unwrap(),
        again.receipt.identity().unwrap()
    );
    assert_eq!(out.artifact.bytes, again.artifact.bytes);
    files.0.insert(
        "/virtual/first/absent.h".into(),
        ("/virtual/first/absent.h".into(), Arc::from("")),
    );
    assert!(!out.receipt.validates(source, &files));
    assert!(bound.admit(request, &files).is_err());
    files.0.remove(Path::new("/virtual/first/absent.h"));
    assert!(matches!(
        bound.admit(
            Request {
                generation: [0; 32],
                ..request
            },
            &files
        ),
        Err(Decline::Identity)
    ));
    verify_admission_declines(&bound, request, &files);
}

#[test]
fn macro_expansion_budget_prevents_exponential_work() {
    use compiler_probe_parser::artifact::{ObjectConfig, Target, synthesize};
    let mut profile = Profile::lp64();
    profile.macros_complete = true;
    let mut source = String::from("#define M0 1\n");
    for i in 1..36 {
        use std::fmt::Write as _;
        writeln!(&mut source, "#define M{i} M{}+M{}", i - 1, i - 1).unwrap();
    }
    source.push_str("int main(void){return M35;}\n");
    assert!(
        synthesize(
            &source,
            Language::C,
            &profile,
            ObjectConfig {
                target: Target::X86_64,
                common: false,
                no_plt: false,
                unwind: false,
            }
        )
        .is_none()
    );
}

fn release_observations() -> (&'static str, &'static str, String) {
    let capture = "\
#define __GNUC__ 14
#define __linux__ 1
#define __ELF__ 1
#define __LP64__ 1
#define __aarch64__ 1
#define __CHAR_UNSIGNED__ 1
#define __BYTE_ORDER__ __ORDER_LITTLE_ENDIAN__
#define __ORDER_LITTLE_ENDIAN__ 1234
#define __STDC_HOSTED__ 1
#define __STDC_VERSION__ 201710L
#define __CHAR_BIT__ 8
#define __SIZEOF_SHORT__ 2
#define __SIZEOF_INT__ 4
#define __SIZEOF_LONG__ 8
#define __SIZEOF_LONG_LONG__ 8
#define __SIZEOF_POINTER__ 8
#define __SIZEOF_FLOAT__ 4
#define __SIZEOF_DOUBLE__ 8
#define __SIZEOF_LONG_DOUBLE__ 16
#define __SIZEOF_SIZE_T__ 8
#define __SIZEOF_PTRDIFF_T__ 8
#define __SIZEOF_INT128__ 16
#define __SIZE_TYPE__ long unsigned int
#define __INTMAX_TYPE__ long int
#define __UINTMAX_TYPE__ long unsigned int
#define __WCHAR_TYPE__ unsigned int
#define __INT64_C(c) c ## L
";
    let search = "ignored diagnostic\n#include \"...\" search starts here:\n /quote\n#include <...> search starts here:\n /first\n /second\nEnd of search list.\n";
    let state = [
        "-fcommon",
        "-fplt",
        "-fstack-protector",
        "-fstack-protector-all",
        "-fstack-protector-strong",
        "-fstack-protector-explicit",
        "-funwind-tables",
        "-fasynchronous-unwind-tables",
        "-fprofile-arcs",
        "-ftest-coverage",
        "-finstrument-functions",
        "-fstack-clash-protection",
    ]
    .join(" [disabled]\n")
        + " [disabled]\n";
    (capture, search, state)
}

fn release_evidence(
    predefines: &str,
    search: &str,
    state: &str,
) -> compiler_probe_parser::profile_evidence::Evidence {
    use compiler_probe_parser::{
        options::OptionCatalog,
        profile_evidence::{ContextEvidence, Evidence},
    };
    Evidence {
        catalog: OptionCatalog {
            complete: true,
            ..Default::default()
        },
        contexts: vec![ContextEvidence {
            options: vec![],
            predefines: predefines.into(),
            search: search.into(),
            option_state: state.into(),
            implicit_headers: vec!["stdc-predef.h".into()],
            operators: BTreeMap::from([("__has_include".into(), true)]),
            builtins: BTreeMap::new(),
            attributes: BTreeMap::new(),
        }],
    }
}

use compiler_probe_parser::namespace::{Lookup, Namespace};
use std::path::Path;
struct ReleaseFiles;
impl Namespace for ReleaseFiles {
    fn lookup(&self, path: &Path) -> Lookup {
        if path == Path::new("/second/stdc-predef.h") {
            Lookup::File {
                canonical: path.into(),
                contents: "#define RELEASE_FEATURE 9\n".into(),
            }
        } else if path == Path::new("/first/version-1.h") {
            Lookup::File {
                canonical: path.into(),
                contents: "".into(),
            }
        } else {
            Lookup::Missing
        }
    }
}

fn verify_release_artifact_modes(
    driver: [u8; 32],
    default_unwind: &compiler_probe_parser::admission::DriverProfile,
    protected: &compiler_probe_parser::admission::DriverProfile,
) {
    use compiler_probe_parser::admission::{BoundProfile, Request};
    use object::Object as _;
    let unwind_bytes = serde_json::to_vec(default_unwind).unwrap();
    let unwind = BoundProfile::decode(
        &unwind_bytes,
        *blake3::hash(&unwind_bytes).as_bytes(),
        driver,
        [5; 32],
    )
    .unwrap();
    let generated = unwind
        .admit(
            Request {
                driver,
                generation: [5; 32],
                language: Language::C,
                source: "int f(void) {return 1;}",
                source_path: Path::new("/src/test.c"),
                options: &[],
            },
            &ReleaseFiles,
        )
        .unwrap();
    assert!(
        object::File::parse(generated.artifact.bytes.as_slice())
            .unwrap()
            .section_by_name(".eh_frame")
            .is_some()
    );
    let protected_bytes = serde_json::to_vec(protected).unwrap();
    let data_only = BoundProfile::decode(
        &protected_bytes,
        *blake3::hash(&protected_bytes).as_bytes(),
        driver,
        [5; 32],
    )
    .unwrap();
    let request = |source| Request {
        driver,
        generation: [5; 32],
        language: Language::C,
        source,
        source_path: Path::new("/src/test.c"),
        options: &[],
    };
    assert!(
        data_only
            .admit(request("int value;"), &ReleaseFiles)
            .is_ok()
    );
    assert!(
        data_only
            .admit(request("int f(void) {return 1;}"), &ReleaseFiles)
            .is_ok()
    );
    assert!(
        data_only
            .admit(
                request("int f(void) {char buffer[16]; buffer[0]=1; return 0;}"),
                &ReleaseFiles
            )
            .is_err()
    );
}

#[test]
fn release_profile_derives_abi_search_and_effective_options_from_observations() {
    use compiler_probe_parser::{
        admission::{BoundProfile, Request},
        profile_evidence::produce,
    };
    use std::path::PathBuf;
    let (capture, search, state) = release_observations();
    let driver = [8; 32];
    let release = produce(driver, release_evidence(capture, search, &state)).unwrap();
    let context = &release.contexts[0];
    assert_eq!(
        context.object.target,
        compiler_probe_parser::artifact::Target::Aarch64
    );
    assert!(context.object.no_plt && !context.object.common);
    assert_eq!(context.profile.types["char"].signed, Some(false));
    assert!(!context.profile.types.contains_key("size_t"));
    assert_eq!(context.profile.quote_dirs, vec![PathBuf::from("/quote")]);
    assert!(
        produce(
            driver,
            release_evidence(capture, &search.replace("End of search list.", ""), &state)
        )
        .is_err()
    );
    assert!(
        produce(
            driver,
            release_evidence(
                &capture.replace("__SIZEOF_POINTER__ 8", "__SIZEOF_POINTER__ 4"),
                search,
                &state
            )
        )
        .is_err()
    );
    let default_unwind = produce(
        driver,
        release_evidence(
            capture,
            search,
            &state.replace(
                "-fasynchronous-unwind-tables [disabled]",
                "-fasynchronous-unwind-tables [enabled]",
            ),
        ),
    )
    .unwrap();
    assert_eq!(default_unwind.contexts[0].functions, FunctionPolicy::All);
    assert!(default_unwind.contexts[0].object.unwind);
    let protected = produce(
        driver,
        release_evidence(
            capture,
            search,
            &state.replace(
                "-fstack-protector [disabled]",
                "-fstack-protector [enabled]",
            ),
        ),
    )
    .unwrap();
    assert_eq!(
        protected.contexts[0].functions,
        FunctionPolicy::ScalarFrames
    );
    verify_release_artifact_modes(driver, &default_unwind, &protected);
    let bytes = serde_json::to_vec(&release).unwrap();
    let bound =
        BoundProfile::decode(&bytes, *blake3::hash(&bytes).as_bytes(), driver, [5; 32]).unwrap();
    let req = Request {
        driver,
        generation: [5; 32],
        language: Language::C,
        source: "#if RELEASE_FEATURE != 9 || !__has_include(<version-1.h>)\n#error wrong\n#endif\nint main(void){return sizeof(void*)+1;}",
        source_path: Path::new("/tmp/probe.c"),
        options: &[],
    };
    let artifact = bound.admit(req, &ReleaseFiles).unwrap();
    assert_eq!(artifact.receipt.inputs.lookups.len(), 3);
    assert!(
        bound
            .admit(
                Request {
                    source: "size_t x;",
                    ..req
                },
                &ReleaseFiles
            )
            .is_err()
    );
}

#[test]
fn scalar_lowering_tracks_types_addresses_and_definite_initialization() {
    use compiler_probe_parser::artifact::{ObjectConfig, Target, synthesize};
    use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget};
    let profile = Profile::lp64();
    let source = "
        typedef long unsigned int word;
        extern char *names[];
        extern const signed char *message;
        extern int choose(void);
        extern int consume(int, int);
        int probe(void) {
            word value;
            if (choose()) {
                value = (word)*message;
            } else {
                value = 5;
            }
            return names ? consume((int)value, choose()) : 0;
        }";
    for target in [Target::X86_64, Target::Aarch64] {
        let config = ObjectConfig {
            target,
            common: false,
            no_plt: false,
            unwind: false,
        };
        let artifact = synthesize(source, Language::C, &profile, config).unwrap();
        let file = object::File::parse(artifact.bytes.as_slice()).unwrap();
        let names = file
            .section_by_name(".text")
            .unwrap()
            .relocations()
            .filter_map(|(_, r)| match r.target() {
                RelocationTarget::Symbol(id) => file
                    .symbol_by_index(id)
                    .ok()?
                    .name()
                    .ok()
                    .map(str::to_owned),
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>();
        for required in ["names", "message", "choose", "consume"] {
            assert!(names.contains(required), "missing {required}");
        }
        let invalid = [
            "int f(void){ int x; return x; }",
            "extern int b; int f(void){int x; if(b) x=1; return x;}",
            "extern volatile int x; int f(void){return x;}",
            "extern int x; int f(void){return &x;}",
            "int f(void){int x=1; return &x != 0;}",
            "extern int f(void); int g(void){int f=0; return f();}",
        ];
        for s in invalid {
            assert!(
                synthesize(s, Language::C, &profile, config).is_none(),
                "{s}"
            );
        }
        for s in [
            "typedef long unsigned int word; word x; int f(void){return sizeof(word);}",
            "extern char *names[]; int f(void){return names ? 0 : 1;}",
            "extern char *message; int f(void){return *message != 0;}",
            "extern int target(void); int f(void){void *a=(void*)&target; long long b=(long long)a; return (int)b;}",
            "extern int p(void); int f(void){int a; if(p())return 2; else a=7; return a;}",
            "extern int p(void); int f(void){return 0 && p();}",
        ] {
            assert!(
                synthesize(s, Language::C, &profile, config).is_some(),
                "{s}"
            );
        }
    }
}

#[test]
fn implicit_header_capture_preserves_nested_search_order() {
    use compiler_probe_parser::profile_evidence::implicit_headers;
    let markers = "# 0 \"/dev/null\"\n# 0 \"<built-in>\"\n# 0 \"<command-line>\"\n# 1 \"/usr/include/first.h\" 1 3 4\n# 1 \"/usr/include/nested.h\" 1 3 4\n# 2 \"/usr/include/first.h\" 2\n# 0 \"<command-line>\" 2\n# 1 \"/usr/include/second.h\" 1 3 4\n# 0 \"<command-line>\" 2\n# 1 \"/dev/null\"\n";
    assert_eq!(
        implicit_headers(markers).unwrap(),
        ["/usr/include/first.h", "/usr/include/second.h"]
    );
    assert!(implicit_headers("# 1 \"/usr/include/first.h\" 1\n").is_err());
    assert!(implicit_headers("int hidden;\n").is_err());
}

#[test]
fn unwind_tables_describe_generated_frames_across_branch_returns() {
    use compiler_probe_parser::artifact::{ObjectConfig, Target, synthesize};
    use gimli::{
        BaseAddresses, CfaRule, EhFrame, LittleEndian, Register, RegisterRule, UnwindContext,
        UnwindSection,
    };
    use object::{Object, ObjectSection, ObjectSymbol};
    let profile = Profile::lp64();
    let source = "extern int choose(void); int probe(void) { int v = choose(); if (v) return v+choose(); return 2; } int leaf(void) { return 7; }";
    for target in [Target::X86_64, Target::Aarch64] {
        let artifact = synthesize(
            source,
            Language::C,
            &profile,
            ObjectConfig {
                target,
                common: false,
                no_plt: false,
                unwind: true,
            },
        )
        .unwrap();
        let file = object::File::parse(artifact.bytes.as_slice()).unwrap();
        let section = file.section_by_name(".eh_frame").unwrap();
        let mut bytes = section.data().unwrap().to_vec();
        // Apply the linker's PC-relative .text relocations at two arbitrary,
        // disjoint virtual addresses. CFI is evaluated at actual code PCs.
        let eh_base = 0x10000u64;
        let text_base = 0x20000u64;
        let relocations = section.relocations().collect::<Vec<_>>();
        assert_eq!(relocations.len(), 2);
        for (offset, relocation) in relocations {
            let at = usize::try_from(offset).unwrap();
            let delta = i32::try_from(
                i64::try_from(text_base).unwrap() + relocation.addend()
                    - i64::try_from(eh_base + offset).unwrap(),
            )
            .unwrap();
            bytes[at..at + 4].copy_from_slice(&delta.to_le_bytes());
        }
        let mut eh = EhFrame::new(&bytes, LittleEndian);
        eh.set_address_size(8);
        let bases = BaseAddresses::default()
            .set_eh_frame(eh_base)
            .set_text(text_base);
        let (sp, fp, ra, entry, ret_size) = match target {
            Target::X86_64 => (7, 6, 16, 8, 1),
            Target::Aarch64 => (31, 29, 30, 0, 4),
        };
        for name in ["probe", "leaf"] {
            let symbol = file
                .symbols()
                .find(|symbol| symbol.name().ok() == Some(name))
                .unwrap();
            let start = text_base + symbol.address();
            let last = start + symbol.size() - ret_size;
            let fde = eh
                .fde_for_address(&bases, start, EhFrame::cie_from_offset)
                .unwrap();
            assert_eq!(fde.initial_address(), start);
            assert_eq!(fde.len(), symbol.size());
            let mut context = UnwindContext::new();
            for pc in [start, last] {
                let row = fde
                    .unwind_info_for_address(&eh, &bases, &mut context, pc)
                    .unwrap();
                assert_eq!(
                    row.cfa(),
                    &CfaRule::RegisterAndOffset {
                        register: Register(sp),
                        offset: entry
                    }
                );
                assert_eq!(
                    row.register(Register(ra)),
                    Some(if target == Target::X86_64 {
                        RegisterRule::Offset(-8)
                    } else {
                        RegisterRule::SameValue
                    })
                );
            }
            // The CFA is frame-pointer-relative throughout the body, even
            // when the generated expression allocates temporary stack space.
            let body = start + if target == Target::X86_64 { 4 } else { 8 };
            let row = fde
                .unwind_info_for_address(&eh, &bases, &mut context, body)
                .unwrap();
            assert_eq!(
                row.cfa(),
                &CfaRule::RegisterAndOffset {
                    register: Register(fp),
                    offset: 16
                }
            );
            assert_eq!(row.register(Register(fp)), Some(RegisterRule::Offset(-16)));
            assert_eq!(row.register(Register(ra)), Some(RegisterRule::Offset(-8)));
        }
    }
}

/// Exercise the platform unwinder through two synthesized functions with
/// nested calls and early returns. The test only invokes the real linker;
/// no compiler or assembler is needed for either function.
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn generated_shared_object_unwinds_into_its_actual_caller() {
    use crate::artifact::{ObjectConfig, Target, synthesize};
    use std::{
        ffi::{CStr, CString, c_void},
        os::unix::ffi::OsStrExt,
        process::Command,
    };
    struct Handle(*mut c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: this is the unique successful dlopen handle.
            unsafe {
                libc::dlclose(self.0);
            }
        }
    }
    let target = if cfg!(target_arch = "x86_64") {
        Target::X86_64
    } else {
        Target::Aarch64
    };
    let source = "
        extern int backtrace(void **, int);
        void *frames[64];
        int probe_inner(void) { return backtrace(frames, 64); }
        int probe_outer(void) {
            int n = probe_inner();
            if (n > 0) return n;
            return 0;
        }";
    let generated = synthesize(
        source,
        Language::C,
        &Profile::lp64(),
        ObjectConfig {
            target,
            common: false,
            no_plt: false,
            unwind: true,
        },
    )
    .expect("lowering a nested native backtrace");
    let dir = tempfile::tempdir().unwrap();
    let object = dir.path().join("probe.o");
    let library = dir.path().join("probe.so");
    std::fs::write(&object, generated.bytes).unwrap();
    let link = Command::new("ld")
        .args(["-shared", "--eh-frame-hdr", "-o"])
        .arg(&library)
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "{}",
        String::from_utf8_lossy(&link.stderr)
    );
    let path = CString::new(library.as_os_str().as_bytes()).unwrap();
    // SAFETY: the C string outlives the loader call; the library is a
    // freshly generated native ELF with the declared symbol signatures.
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null(), "dlopen failed");
    let handle = Handle(handle);
    // SAFETY: probe_outer and frames were defined above with these exact
    // C ABI types; the library stays loaded throughout the inspection.
    unsafe {
        let outer = libc::dlsym(handle.0, c"probe_outer".as_ptr());
        let frames = libc::dlsym(handle.0, c"frames".as_ptr());
        assert!(!outer.is_null() && !frames.is_null());
        let outer: unsafe extern "C" fn() -> i32 = std::mem::transmute(outer);
        let count = outer();
        assert!(
            (3..=64).contains(&count),
            "unwind stopped inside generated code: {count}"
        );
        let frames = std::slice::from_raw_parts(
            frames.cast::<*mut c_void>(),
            usize::try_from(count).unwrap(),
        );
        for (frame, expected) in frames.iter().zip([c"probe_inner", c"probe_outer"]) {
            let mut info = std::mem::MaybeUninit::<libc::Dl_info>::uninit();
            assert_ne!(libc::dladdr((*frame).cast_const(), info.as_mut_ptr()), 0);
            let info = info.assume_init();
            assert!(!info.dli_sname.is_null());
            assert_eq!(CStr::from_ptr(info.dli_sname), expected);
        }
    }
}
