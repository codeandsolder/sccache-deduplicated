//! Build installed profiles from release-owned GCC metadata. The producer
//! consumes captured driver observations; it never compiles a test program.
use crate::{
    Profile, TypeLayout,
    admission::{BoundProfile, Context, DriverProfile},
    artifact::{FunctionPolicy, ObjectConfig, Target},
    options::{ArgumentRules, ClassificationRules, OptionCatalog, OptionSpec},
    syntax,
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Immutable system-program search prefix used by the managed runtime.
pub const CAPTURE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// All observations must come from the same installed compiler and option
/// vector.
///
/// Capture predefines before implicit includes; list those includes
/// independently, in actual frontend order. The release owns this assertion.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    #[serde(default)]
    pub catalog: OptionCatalog,
    pub contexts: Vec<ContextEvidence>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextEvidence {
    pub options: Vec<String>,
    /// Complete -dM output, with standard implicit preincludes suppressed.
    pub predefines: String,
    /// Complete GCC -v -E stderr for the same context and normal search roots.
    pub search: String,
    /// GCC -Q --help=common/target option-state output for this context.
    pub option_state: String,
    /// Driver-provided implicit preinclude names in search order. These
    /// execute after command-line macro definitions, before source tokens.
    pub implicit_headers: Vec<String>,
    /// Feature predicates whose values are established by release metadata,
    /// not frontend binary string searches.
    #[serde(default)]
    pub operators: BTreeMap<String, bool>,
    #[serde(default)]
    pub builtins: BTreeMap<String, bool>,
    #[serde(default)]
    pub attributes: BTreeMap<String, bool>,
}

fn invalid(message: impl Into<String>) -> String {
    message.into()
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_alphabetic() || b == b'_' || i != 0 && b.is_ascii_digit())
}

fn macros(text: &str, profile: &mut Profile) -> Result<(), String> {
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let rest = line
            .strip_prefix("#define ")
            .ok_or_else(|| invalid("non-definition in predefine capture"))?;
        let n = rest
            .find(|c: char| c != '_' && !c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        let (name, body) = rest.split_at(n);
        if !identifier(name)
            || profile.macros.contains_key(name)
            || profile.function_macros.contains_key(name)
        {
            return Err(invalid(format!("invalid/duplicate predefine: {name}")));
        }
        if body.starts_with('(') {
            // Validate parameter lists now, not on the first source request.
            syntax::function_macro(body)
                .ok_or_else(|| invalid(format!("unsupported predefine: {name}")))?;
            profile
                .function_macros
                .insert(name.to_owned(), body.to_owned());
        } else if body.is_empty() || body.starts_with(char::is_whitespace) {
            profile
                .macros
                .insert(name.to_owned(), body.trim().to_owned());
        } else {
            return Err(invalid(format!("invalid predefine: {name}")));
        }
    }
    Ok(())
}

fn search_paths(text: &str) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    #[derive(PartialEq)]
    enum Phase {
        Before,
        Quote,
        Angle,
        Done,
    }
    let mut phase = Phase::Before;
    let mut quote = Vec::new();
    let mut angle = Vec::new();
    for line in text.lines() {
        match line.trim() {
            "#include \"...\" search starts here:" if phase == Phase::Before => {
                phase = Phase::Quote;
            }
            "#include <...> search starts here:" if phase == Phase::Quote => phase = Phase::Angle,
            "End of search list." if phase == Phase::Angle => phase = Phase::Done,
            "#include \"...\" search starts here:"
            | "#include <...> search starts here:"
            | "End of search list." => {
                return Err(invalid("invalid or duplicate include-search block"));
            }
            _ if matches!(phase, Phase::Quote | Phase::Angle) => {
                let path = Path::new(line.trim());
                if !line.starts_with(' ')
                    || !path.is_absolute()
                    || line.contains(" (framework directory)")
                {
                    return Err(invalid(format!("unsupported search directory: {line}")));
                }
                let roots = if phase == Phase::Quote {
                    &mut quote
                } else {
                    &mut angle
                };
                if roots.contains(&path.to_owned()) {
                    return Err(invalid("duplicate include root"));
                }
                roots.push(path.to_owned());
            }
            _ => {}
        }
    }
    if phase != Phase::Done {
        return Err(invalid("incomplete include-search capture"));
    }
    Ok((quote, angle))
}

fn states(text: &str) -> Result<BTreeMap<String, bool>, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if let [name, value] = fields.as_slice()
            && name.starts_with('-')
        {
            let state = match *value {
                "[enabled]" => true,
                "[disabled]" => false,
                _ => continue,
            };
            if out
                .insert((*name).to_owned(), state)
                .is_some_and(|previous| previous != state)
            {
                return Err(invalid(format!("contradictory option state: {name}")));
            }
        }
    }
    Ok(out)
}

fn number(profile: &Profile, name: &str) -> Result<u32, String> {
    profile
        .macros
        .get(name)
        .and_then(|v| v.trim_end_matches(['U', 'u', 'L', 'l']).parse().ok())
        .ok_or_else(|| invalid(format!("missing or nonnumeric ABI macro: {name}")))
}

fn abi(profile: &mut Profile) -> Result<Target, String> {
    let has = |name: &str| profile.macros.contains_key(name);
    let target = match (has("__x86_64__"), has("__aarch64__")) {
        (true, false) => Target::X86_64,
        (false, true) => Target::Aarch64,
        _ => return Err(invalid("unsupported or ambiguous target")),
    };
    if !has("__ELF__")
        || !has("__linux__")
        || !has("__LP64__")
        || profile.macros.get("__BYTE_ORDER__").map(String::as_str)
            != Some("__ORDER_LITTLE_ENDIAN__")
        || has("__cplusplus")
        || !has("__GNUC__")
        || has("__clang__")
    {
        return Err(invalid("expected little-endian hosted Linux GCC C LP64"));
    }
    for (name, size) in [
        ("__CHAR_BIT__", 8),
        ("__SIZEOF_SHORT__", 2),
        ("__SIZEOF_INT__", 4),
        ("__SIZEOF_LONG__", 8),
        ("__SIZEOF_LONG_LONG__", 8),
        ("__SIZEOF_POINTER__", 8),
        ("__SIZEOF_FLOAT__", 4),
        ("__SIZEOF_DOUBLE__", 8),
        ("__SIZEOF_LONG_DOUBLE__", 16),
        ("__SIZEOF_SIZE_T__", 8),
        ("__SIZEOF_PTRDIFF_T__", 8),
        ("__SIZEOF_INT128__", 16),
    ] {
        if number(profile, name)? != size {
            return Err(invalid(format!("unsupported ABI: {name}")));
        }
    }
    if number(profile, "__STDC_HOSTED__")? != 1 {
        return Err(invalid("freestanding context"));
    }
    // LP64 is used only after the actual ABI coordinates above have been
    // validated. Public typedef names are not predefined C types.
    let mut layouts = Profile::lp64();
    let char_signed = !has("__CHAR_UNSIGNED__");
    layouts
        .types
        .get_mut("char")
        .ok_or("missing char layout")?
        .signed = Some(char_signed);
    for name in ["size_t", "ptrdiff_t", "intmax_t", "uintmax_t", "bool"] {
        layouts.types.remove(name);
    }
    for (name, size, align, signed, rank) in [
        ("long double", 16, 16, None, 0),
        ("__int128", 16, 16, Some(true), 6),
        ("unsigned __int128", 16, 16, Some(false), 6),
    ] {
        layouts.types.insert(
            name.into(),
            TypeLayout {
                size,
                align,
                signed,
                rank,
            },
        );
    }
    for (internal, macro_name) in [
        ("@size_t", "__SIZE_TYPE__"),
        ("@intmax_t", "__INTMAX_TYPE__"),
        ("@uintmax_t", "__UINTMAX_TYPE__"),
        ("@wchar_t", "__WCHAR_TYPE__"),
    ] {
        let name = profile
            .macros
            .get(macro_name)
            .ok_or_else(|| invalid(format!("missing {macro_name}")))?;
        // GCC's canonical spelling can place signed/unsigned after long.
        let mut words: Vec<_> = name.split_whitespace().collect();
        if let Some(i) = words
            .iter()
            .position(|w| matches!(*w, "unsigned" | "signed"))
        {
            let sign = words.remove(i);
            words.insert(0, sign);
        }
        let name = words.join(" ");
        let layout = layouts
            .types
            .get(&name)
            .copied()
            .ok_or_else(|| invalid(format!("unknown builtin type {name}")))?;
        layouts.types.insert(internal.into(), layout);
    }
    profile.types = layouts.types;
    profile.pointer = layouts.pointer;
    Ok(target)
}

fn produce_context(c: ContextEvidence) -> Result<Context, String> {
    let mut profile = Profile::default();
    macros(&c.predefines, &mut profile)?;
    let target = abi(&mut profile)?;
    let (quote, angle) = search_paths(&c.search)?;
    profile.quote_dirs = quote;
    profile.include_dirs = angle;
    let states = states(&c.option_state)?;
    let enabled = |name: &str| {
        states
            .get(name)
            .copied()
            .ok_or_else(|| invalid(format!("missing effective option state: {name}")))
    };
    let common = enabled("-fcommon")?;
    let no_plt = !enabled("-fplt")?;
    let unwind = enabled("-funwind-tables")? | enabled("-fasynchronous-unwind-tables")?;
    // A scalar-only frame has no source-level buffer or escaped
    // address. The backend never materializes automatic aggregate
    // storage; decline those functions when normal/strong protection
    // might have required a canary. All/explicit instrumentation is
    // distinct: all requires actual instrumentation; explicit requires
    // a source attribute, which the supported lowerer rejects.
    let protected = enabled("-fstack-protector")? | enabled("-fstack-protector-strong")?;
    let protect_all = enabled("-fstack-protector-all")?;
    let _explicit = enabled("-fstack-protector-explicit")?;
    // Locals use at most a 1 KiB fixed frame; dynamic expression
    // temporaries grow in individually touched 16-byte increments.
    // No stack-clash probing is needed by these generated frames.
    let _stack_clash = enabled("-fstack-clash-protection")?;
    let instrumented = enabled("-finstrument-functions")?
        || states
            .get("-finstrument-functions-once")
            .copied()
            .unwrap_or(false)
        || states.get("-fprofile").copied().unwrap_or(false);
    let functions = if protect_all || instrumented {
        FunctionPolicy::None
    } else if protected {
        FunctionPolicy::ScalarFrames
    } else {
        FunctionPolicy::All
    };
    // These modes can produce auxiliary outputs or translation-unit
    // instrumentation, even outside a source function.
    for name in ["-fprofile-arcs", "-ftest-coverage"] {
        if enabled(name)? {
            return Err(invalid(format!("unimplemented effective option: {name}")));
        }
    }
    // Non-default control-flow protection can require ELF properties,
    // not just instructions inside the functions. Reject the context.
    if c.option_state.lines().any(|line| {
        let line = line.trim();
        (line.starts_with("-fcf-protection=[") || line.starts_with("-mbranch-protection="))
            && line
                .split_whitespace()
                .last()
                .is_some_and(|v| v != "none" && v != "[default]")
    }) {
        return Err(invalid("unimplemented control-flow protection"));
    }
    if c.implicit_headers
        .iter()
        .any(|name| name.is_empty() || name.contains(['\n', '\r', '\0', '"', '<', '>']))
    {
        return Err(invalid("invalid implicit include"));
    }
    profile.implicit_headers = c.implicit_headers;
    profile.macros_complete = true;
    profile.include_dirs_complete = true;
    profile.operators = c.operators;
    profile.builtins = c.builtins;
    profile.attributes = c.attributes;
    Ok(Context {
        options: c.options,
        profile,
        object: ObjectConfig {
            target,
            common,
            no_plt,
            unwind,
        },
        functions,
    })
}

/// Produce an installed compiler profile from captured observations.
///
/// # Errors
/// Rejects incomplete, inconsistent or unsupported observations.
pub fn produce(driver: [u8; 32], evidence: Evidence) -> Result<DriverProfile, String> {
    if evidence.contexts.is_empty() {
        return Err(invalid("at least one captured context is required"));
    }
    let mut catalog = evidence.catalog;
    let mut contexts = Vec::new();
    for c in evidence.contexts {
        let context = produce_context(c)?;
        // Each exact option was accepted by the captured compiler context.
        // This is a positive inventory, not a claim that other spellings
        // are unsupported. Preserve any supplied authoritative rules.
        for option in &context.options {
            catalog
                .options
                .entry(option.clone())
                .or_insert_with(|| OptionSpec {
                    classification: ClassificationRules {
                        detailed: true,
                        ..Default::default()
                    },
                    ..OptionSpec::default()
                });
        }
        contexts.push(context);
    }
    for option in ["-D", "-U"] {
        catalog
            .options
            .entry(option.into())
            .or_insert_with(|| OptionSpec {
                arguments: ArgumentRules {
                    joined: true,
                    separate: true,
                    ..Default::default()
                },
                classification: ClassificationRules {
                    detailed: true,
                    ..Default::default()
                },
                ..OptionSpec::default()
            });
    }
    let profile = DriverProfile {
        schema: 3,
        driver,
        catalog,
        contexts,
    };
    let bytes = serde_json::to_vec(&profile).map_err(|e| e.to_string())?;
    BoundProfile::decode(&bytes, *blake3::hash(&bytes).as_bytes(), driver, [0; 32])
        .map_err(|e| format!("profile admission rejected: {e:?}"))?;
    Ok(profile)
}

/// Decode the top-level implicit includes from GCC's ordinary empty-source
/// line markers. Nested headers are processed by the same header resolver.
///
/// # Errors
/// Rejects malformed or unbalanced markers and unexpected tokens.
pub fn implicit_headers(preprocessed: &str) -> Result<Vec<String>, String> {
    let mut headers = Vec::new();
    let mut depth = 0usize;
    for line in preprocessed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(rest) = line.strip_prefix("# ") else {
            return Err(invalid("unexpected implicit preinclude tokens"));
        };
        let Some((number, rest)) = rest.split_once(' ') else {
            return Err(invalid("invalid preinclude marker"));
        };
        if number.parse::<u32>().is_err() {
            return Err(invalid("invalid preinclude line"));
        }
        let Some(rest) = rest.strip_prefix('"') else {
            return Err(invalid("invalid marker filename"));
        };
        let Some((filename, flags)) = rest.split_once('"') else {
            return Err(invalid("unterminated marker filename"));
        };
        if filename.contains('\\') {
            return Err(invalid("escaped marker filename"));
        }
        let flags: Vec<_> = flags.split_whitespace().collect();
        if flags.contains(&"1") && filename != "/dev/null" {
            if depth == 0 {
                if !Path::new(filename).is_absolute() {
                    return Err(invalid("relative implicit header"));
                }
                headers.push(filename.to_owned());
            }
            depth = depth.checked_add(1).ok_or("include nesting overflow")?;
        }
        if flags.contains(&"2") {
            depth = depth
                .checked_sub(1)
                .ok_or("unbalanced implicit header markers")?;
        }
    }
    if depth != 0 {
        return Err(invalid("unbalanced implicit header markers"));
    }
    Ok(headers)
}

/// Capture only immutable metadata of the exact selected installed compiler.
/// This mode is for release provisioning, not request-time probe handling.
///
/// # Errors
/// Returns an error if a metadata query fails or its observations are invalid.
pub fn capture(driver: &Path, contexts: Vec<Vec<String>>) -> Result<Evidence, String> {
    use std::process::Command;
    if contexts.is_empty() {
        return Err(invalid("no profile contexts requested"));
    }
    let query = |options: &[String], suffix: &[&str]| -> Result<(String, String), String> {
        let result = Command::new(driver)
            .args(options)
            .args(suffix)
            .env_clear()
            .env("PATH", CAPTURE_PATH)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("TZ", "UTC")
            .env("SOURCE_DATE_EPOCH", "0")
            .current_dir("/")
            .output()
            .map_err(|e| e.to_string())?;
        let stdout = String::from_utf8(result.stdout).map_err(|e| e.to_string())?;
        let stderr = String::from_utf8(result.stderr).map_err(|e| e.to_string())?;
        if !result.status.success() {
            return Err(invalid(format!("metadata query failed: {stderr}")));
        }
        Ok((stdout, stderr))
    };
    let mut evidence = Evidence {
        catalog: OptionCatalog::default(),
        contexts: Vec::new(),
    };
    for options in contexts {
        if !options.iter().any(|o| o == "-w")
            || !crate::admission::supports_options(&options)
            || options
                .iter()
                .any(|o| o.starts_with("-D") || o.starts_with("-U"))
        {
            return Err(invalid(
                "profile contexts must be quiet, supported scalar driver options",
            ));
        }
        for program in ["cc1", "as"] {
            let argument = format!("-print-prog-name={program}");
            let (selected, diagnostics) = query(&options, &[&argument])?;
            let selected = Path::new(selected.trim());
            if !diagnostics.is_empty() || selected.as_os_str().is_empty() {
                return Err(invalid(format!("unresolved compiler program: {program}")));
            }
            let candidates: Vec<_> = if selected.is_absolute() {
                vec![selected.to_owned()]
            } else if selected.components().count() == 1 {
                std::env::split_paths(CAPTURE_PATH)
                    .map(|p| p.join(selected))
                    .collect()
            } else {
                return Err(invalid("relative compiler program path"));
            };
            if !candidates.iter().any(|path| path.is_file()) {
                return Err(invalid(format!(
                    "compiler program absent from runtime: {program}"
                )));
            }
        }
        let (predefines, diagnostics) = query(
            &options,
            &["-nostdinc", "-dM", "-E", "-x", "c", "/dev/null"],
        )?;
        if !diagnostics.is_empty() {
            return Err(invalid("unexpected predefine diagnostics"));
        }
        let (empty, search) = query(&options, &["-v", "-E", "-x", "c", "/dev/null"])?;
        let (option_state, diagnostics) = query(
            &options,
            &[
                "-Q",
                "--help=common",
                "--help=target",
                "-c",
                "-x",
                "c",
                "/dev/null",
                "-o",
                "/dev/null",
            ],
        )?;
        if !diagnostics.is_empty() {
            return Err(invalid("unexpected option-state diagnostics"));
        }
        evidence.contexts.push(ContextEvidence {
            options,
            predefines,
            search,
            option_state,
            implicit_headers: implicit_headers(&empty)?,
            operators: BTreeMap::new(),
            builtins: BTreeMap::new(),
            attributes: BTreeMap::new(),
        });
    }
    Ok(evidence)
}
