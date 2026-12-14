//! Source-independent admission contract for an installed compiler. A
//! profile is release metadata, selected by exact content identity, not a
//! guessed host ABI or a corpus outcome table.
use crate::{
    Language, Profile,
    artifact::{self, Artifact, FunctionPolicy, ObjectConfig},
    namespace::{Namespace, Witness},
    options::{OptionCatalog, OptionStatus},
    syntax,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

const SCHEMA: u32 = 3;
const MAX_PROFILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DriverProfile {
    pub schema: u32,
    /// The actual installed driver bytes, not its reported version string.
    pub driver: [u8; 32],
    pub catalog: OptionCatalog,
    pub contexts: Vec<Context>,
}

/// Each context is a compiler-release assertion about the exact frontend
/// option configuration.
///
/// Dynamic -D/-U are applied independently, in order.
/// Source paths and output destinations are never context selectors.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub options: Vec<String>,
    pub profile: Profile,
    pub object: ObjectConfig,
    /// The function shapes whose effective instrumentation contract is implemented.
    pub functions: FunctionPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decline {
    Identity,
    Profile,
    Invocation,
    Options,
    MacroDefinition,
    Source,
    Semantics,
    Namespace,
}

/// Binds installed profile bytes to the immutable environment generation
/// supplied by the caller.
///
/// The profile does not contain its own digest or the
/// enclosing tree digest (which would create a content-addressing cycle).
pub struct BoundProfile {
    generation: [u8; 32],
    digest: [u8; 32],
    profile: DriverProfile,
}

#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub driver: [u8; 32],
    pub generation: [u8; 32],
    pub language: Language,
    pub source: &'a str,
    pub source_path: &'a Path,
    /// Effective driver options, in invocation order, without source/output
    /// operands or action flags. Caller-owned side effects (depfiles, etc.)
    /// must be handled by the actual invocation planner.
    pub options: &'a [String],
}

#[derive(Clone, Debug, Serialize)]
pub struct Receipt {
    pub schema: u32,
    pub generation: [u8; 32],
    pub driver: [u8; 32],
    pub profile: [u8; 32],
    pub source: [u8; 32],
    pub source_path: PathBuf,
    pub options: Vec<String>,
    pub inputs: Witness,
    pub artifact: [u8; 32],
}

impl Receipt {
    /// This is a separate action domain from ordinary compiler output. Equal
    /// source-level semantics do not imply byte-identical GCC artifacts.
    ///
    /// # Errors
    /// Returns an error if the receipt cannot be encoded as JSON.
    pub fn identity(&self) -> Result<[u8; 32], serde_json::Error> {
        let bytes = serde_json::to_vec(self)?;
        Ok(
            *blake3::Hasher::new_derive_key("sccache static C artifact receipt v1")
                .update(&bytes)
                .finalize()
                .as_bytes(),
        )
    }

    pub fn validates(&self, source: &str, namespace: &dyn Namespace) -> bool {
        self.source == digest(source.as_bytes()) && self.inputs.validates(namespace)
    }
}

#[derive(Clone, Debug)]
pub struct Admitted {
    pub artifact: Artifact,
    pub receipt: Receipt,
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

impl BoundProfile {
    /// Decode an immutable installed profile.
    ///
    /// # Errors
    /// Rejects inconsistent identities, malformed data or invalid contexts.
    pub fn decode(
        bytes: &[u8],
        expected_digest: [u8; 32],
        driver: [u8; 32],
        generation: [u8; 32],
    ) -> Result<Self, Decline> {
        if bytes.len() > MAX_PROFILE_BYTES || digest(bytes) != expected_digest {
            return Err(Decline::Identity);
        }
        let profile: DriverProfile = serde_json::from_slice(bytes).map_err(|_| Decline::Profile)?;
        if profile.driver != driver || profile.schema != SCHEMA {
            return Err(Decline::Identity);
        }
        let mut keys = BTreeSet::new();
        for context in &profile.contexts {
            if !context.profile.macros_complete
                || !context.profile.include_dirs_complete
                || context
                    .profile
                    .include_dirs
                    .iter()
                    .chain(&context.profile.quote_dirs)
                    .any(|p| !p.is_absolute())
                || context
                    .profile
                    .macros
                    .keys()
                    .any(|k| context.profile.function_macros.contains_key(k))
                || context
                    .profile
                    .function_macros
                    .values()
                    .any(|v| syntax::function_macro(v).is_none())
                || !keys.insert(context.options.clone())
            {
                return Err(Decline::Profile);
            }
            let parsed = split_options(&context.options)?;
            if parsed.context != context.options || !parsed.macros.is_empty() {
                return Err(Decline::Profile);
            }
            // Driver recognition is necessary, but it does not prove that the
            // object backend can implement an arbitrary option. Release
            // contexts are admitted only for the implemented codegen contract.
            let common = context
                .options
                .iter()
                .rev()
                .find(|arg| matches!(arg.as_str(), "-fcommon" | "-fno-common"));
            let plt = context
                .options
                .iter()
                .rev()
                .find(|arg| matches!(arg.as_str(), "-fplt" | "-fno-plt"));
            if common.is_some_and(|a| (a == "-fcommon") != context.object.common)
                || plt.is_some_and(|a| (a == "-fno-plt") != context.object.no_plt)
                || !context
                    .options
                    .iter()
                    .all(|arg| supported_context_option(arg))
            {
                return Err(Decline::Profile);
            }
            if !known_options(&profile.catalog, &context.options) {
                return Err(Decline::Profile);
            }
        }
        Ok(Self {
            generation,
            digest: expected_digest,
            profile,
        })
    }

    /// Admit a source against the exact compiler environment.
    ///
    /// # Errors
    /// Declines any unmodelled invocation, source, namespace or semantics.
    pub fn admit(
        &self,
        request: Request<'_>,
        namespace: &dyn Namespace,
    ) -> Result<Admitted, Decline> {
        if request.driver != self.profile.driver || request.generation != self.generation {
            return Err(Decline::Identity);
        }
        if request.language != Language::C
            || !request.source_path.is_absolute()
            || request.source_path.to_str().is_none()
            || request.source.len() > MAX_SOURCE_BYTES
            || request.source.contains('\0')
        {
            return Err(Decline::Source);
        }
        let parsed = split_options(request.options)?;
        if !known_options(&self.profile.catalog, request.options) {
            return Err(Decline::Options);
        }
        let context = self
            .profile
            .contexts
            .iter()
            .find(|c| c.options == parsed.context)
            .ok_or(Decline::Options)?;
        let mut profile = context.profile.clone();
        let mut config = profile.header_index.take().unwrap_or_default();
        config.complete_predefines = true;
        config.strict = true;
        profile.header_index = Some(config);
        for operation in parsed.macros {
            operation.apply(&mut profile)?;
        }

        let (artifact, inputs) = artifact::synthesize_observed(
            request.source,
            &profile,
            context.object,
            context.functions,
            namespace,
            Some(request.source_path.to_owned()),
        )
        .ok_or(Decline::Semantics)?;
        // The resolver records exact positive and negative lookups. Mutable
        // providers must validate again at final output publication; an
        // immutable manifest can discharge the check by generation identity.
        let receipt = Receipt {
            schema: SCHEMA,
            generation: self.generation,
            driver: request.driver,
            profile: self.digest,
            source: digest(request.source.as_bytes()),
            source_path: request.source_path.to_owned(),
            options: request.options.to_vec(),
            inputs,
            artifact: digest(&artifact.bytes),
        };
        Ok(Admitted { artifact, receipt })
    }
}

/// A context is not a blanket approval of GCC flags. Only these option
/// families have a represented semantic contract today. Unimplemented
/// instrumentation/debugging/ABI/diagnostic contracts are not accepted.
/// Architecture profiles choose the actual target separately.
fn supported_context_option(arg: &str) -> bool {
    matches!(
        arg,
        "-O0"
            | "-O1"
            | "-O2"
            | "-O3"
            | "-Os"
            | "-Og"
            | "-Oz"
            | "-O"
            | "-std=c99"
            | "-std=gnu99"
            | "-std=c11"
            | "-std=gnu11"
            | "-std=c17"
            | "-std=gnu17"
            | "-std=c23"
            | "-std=gnu23"
            | "-pipe"
            | "-g0"
            | "-fcommon"
            | "-fno-common"
            | "-fplt"
            | "-fno-plt"
            | "-fno-caller-saves"
            | "-fcaller-saves"
            | "-fno-unwind-tables"
            | "-fno-asynchronous-unwind-tables"
            | "-fno-stack-protector"
            | "-fstack-protector"
            | "-fstack-protector-strong"
            | "-fstack-protector-all"
            | "-fstack-protector-explicit"
            | "-fstack-clash-protection"
            | "-funwind-tables"
            | "-fasynchronous-unwind-tables"
            | "-fno-builtin"
            | "-w"
    ) || arg.starts_with("-mcpu=") && !arg.ends_with("native")
        || arg.starts_with("-mtune=") && !arg.ends_with("native")
}

fn known_options(catalog: &OptionCatalog, options: &[String]) -> bool {
    catalog.inspect(options, Language::C).iter().all(|o| {
        // Exact context selection supplies target-specific value domains.
        // Unknown/other-language/warning diagnostics are not output contracts.
        matches!(o.status, OptionStatus::Accepted | OptionStatus::Recognized)
    })
}

struct Split {
    context: Vec<String>,
    macros: Vec<MacroOperation>,
}

enum MacroOperation {
    Define(String, String, bool),
    Undefine(String),
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_alphabetic() || b == b'_' || i != 0 && b.is_ascii_digit())
}

impl MacroOperation {
    fn parse(define: bool, value: &str) -> Result<Self, Decline> {
        if value.contains(['\n', '\r', '\0']) || value.len() > 64 * 1024 {
            return Err(Decline::MacroDefinition);
        }
        if !define {
            return identifier(value)
                .then(|| Self::Undefine(value.to_owned()))
                .ok_or(Decline::MacroDefinition);
        }
        let (declaration, body) = value.split_once('=').unwrap_or((value, "1"));
        if let Some((name, params)) = declaration.split_once('(') {
            let replacement = format!("({params} {body}");
            if !identifier(name)
                || !declaration.ends_with(')')
                || syntax::function_macro(&replacement).is_none()
            {
                return Err(Decline::MacroDefinition);
            }
            return Ok(Self::Define(name.to_owned(), replacement, true));
        }
        identifier(declaration)
            .then(|| Self::Define(declaration.to_owned(), body.to_owned(), false))
            .ok_or(Decline::MacroDefinition)
    }

    fn apply(self, profile: &mut Profile) -> Result<(), Decline> {
        match self {
            Self::Undefine(name) => {
                // GCC warns when its standard predefined macros are
                // undefined. Preserve the compiler's diagnostic contract.
                if matches!(
                    name.as_str(),
                    "__STDC__" | "__STDC_VERSION__" | "__STDC_HOSTED__"
                ) {
                    return Err(Decline::MacroDefinition);
                }
                profile.macros.remove(&name);
                profile.function_macros.remove(&name);
                profile.undefined_macros.insert(name);
            }
            Self::Define(name, body, function) => {
                let (selected, other) = if function {
                    (&mut profile.function_macros, &profile.macros)
                } else {
                    (&mut profile.macros, &profile.function_macros)
                };
                if other.contains_key(&name) || selected.get(&name).is_some_and(|old| old != &body)
                {
                    // Redefinition could produce a warning or promoted error.
                    return Err(Decline::MacroDefinition);
                }
                profile.undefined_macros.remove(&name);
                selected.insert(name, body);
            }
        }
        Ok(())
    }
}

/// A cheap, source-independent filter before any profile/header I/O.
#[must_use = "unsupported options require ordinary compilation"]
pub fn supports_options(options: &[String]) -> bool {
    split_options(options).is_ok()
}

fn split_options(options: &[String]) -> Result<Split, Decline> {
    let mut context = Vec::new();
    let mut macros = Vec::new();
    let mut iter = options.iter();
    while let Some(arg) = iter.next() {
        let Some(rest) = arg.strip_prefix("-D").or_else(|| arg.strip_prefix("-U")) else {
            // Operands, response files, action switches and plugin/specs
            // overrides are never passed through as inert context.
            if !arg.starts_with('-') || arg == "--" || arg == "-" || !supported_context_option(arg)
            {
                return Err(Decline::Invocation);
            }
            context.push(arg.clone());
            continue;
        };
        let value = if rest.is_empty() {
            iter.next().ok_or(Decline::MacroDefinition)?.as_str()
        } else {
            rest
        };
        macros.push(MacroOperation::parse(arg.starts_with("-D"), value)?);
    }
    // Standard/optimization switches are last-wins; retain all other
    // options in order because interactions can affect target predefines.
    let mut seen_std = false;
    let mut seen_opt = false;
    context.reverse();
    context.retain(|arg| {
        if arg.starts_with("-std=") {
            !std::mem::replace(&mut seen_std, true)
        } else if arg.starts_with("-O") {
            !std::mem::replace(&mut seen_opt, true)
        } else {
            true
        }
    });
    context.reverse();
    Ok(Split { context, macros })
}
