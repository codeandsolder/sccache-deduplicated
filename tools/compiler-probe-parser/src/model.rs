use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    C,
    #[serde(rename = "c++", alias = "cpp")]
    Cpp,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Compile,
    Preprocess,
    Link,
    Run,
    InspectObject,
}

/// Signedness is absent for non-integer types, including pointers and floats.
/// Ranks follow C integer conversion ranks (bool=0, char=1, short=2, int=3).
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct TypeLayout {
    pub size: u32,
    pub align: u32,
    #[serde(default)]
    pub signed: Option<bool>,
    #[serde(default)]
    pub rank: u8,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Header {
    pub available: Option<bool>,
    /// None means that including the header may introduce unmodelled macros.
    pub macros: Option<BTreeMap<String, String>>,
    pub declarations: BTreeMap<String, bool>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Profile {
    pub types: BTreeMap<String, TypeLayout>,
    pub pointer: Option<TypeLayout>,
    pub macros: BTreeMap<String, String>,
    pub undefined_macros: BTreeSet<String>,
    /// Function-like predefined macro replacement, starting with its parameter list.
    pub function_macros: BTreeMap<String, String>,
    pub macros_complete: bool,
    pub headers: BTreeMap<String, Header>,
    pub include_dirs: Vec<PathBuf>,
    pub quote_dirs: Vec<PathBuf>,
    pub implicit_headers: Vec<String>,
    pub include_dirs_complete: bool,
    /// Names of supported preprocessor feature operators, e.g. `__has_include`.
    pub operators: BTreeMap<String, bool>,
    pub builtins: BTreeMap<String, bool>,
    pub attributes: BTreeMap<String, bool>,
    pub cpp_attributes: BTreeMap<String, i64>,
    pub features: BTreeMap<String, bool>,
    pub declarations: BTreeMap<String, bool>,
    pub function_arities: BTreeMap<String, Vec<usize>>,
    pub exports: BTreeMap<String, bool>,
    pub header_index: Option<crate::header_index::HeaderConfig>,
}

impl Profile {
    /// An explicit ABI example, not a way to infer an arbitrary target from the host.
    #[must_use = "the returned profile contains the specified ABI layouts"]
    pub fn lp64() -> Self {
        let mut profile = Self::default();
        for (names, size, align, signed, rank) in [
            (&["char", "signed char"][..], 1, 1, Some(true), 1),
            (&["unsigned char"][..], 1, 1, Some(false), 1),
            (&["_Bool", "bool"][..], 1, 1, Some(false), 0),
            (
                &["short", "short int", "signed short", "signed short int"][..],
                2,
                2,
                Some(true),
                2,
            ),
            (
                &["unsigned short", "unsigned short int"][..],
                2,
                2,
                Some(false),
                2,
            ),
            (&["int", "signed", "signed int"][..], 4, 4, Some(true), 3),
            (&["unsigned", "unsigned int"][..], 4, 4, Some(false), 3),
            (
                &[
                    "long",
                    "long int",
                    "signed long",
                    "signed long int",
                    "ptrdiff_t",
                ][..],
                8,
                8,
                Some(true),
                4,
            ),
            (
                &["unsigned long", "unsigned long int", "size_t"][..],
                8,
                8,
                Some(false),
                4,
            ),
            (
                &[
                    "long long",
                    "long long int",
                    "signed long long",
                    "signed long long int",
                    "intmax_t",
                ][..],
                8,
                8,
                Some(true),
                5,
            ),
            (
                &["unsigned long long", "unsigned long long int", "uintmax_t"][..],
                8,
                8,
                Some(false),
                5,
            ),
            (&["float"][..], 4, 4, None, 0),
            (&["double"][..], 8, 8, None, 0),
        ] {
            for name in names {
                profile.types.insert(
                    (*name).into(),
                    TypeLayout {
                        size,
                        align,
                        signed,
                        rank,
                    },
                );
            }
        }
        profile.pointer = Some(TypeLayout {
            size: 8,
            align: 8,
            signed: None,
            rank: 0,
        });
        profile
    }

    pub(crate) fn header_available(&self, name: &str, quoted: bool) -> Option<bool> {
        if let Some(value) = self.headers.get(name).and_then(|h| h.available) {
            return Some(value);
        }
        let name = std::path::Path::new(name);
        if name.is_absolute() {
            return Some(name.is_file());
        }
        let quote = if quoted {
            self.quote_dirs.as_slice()
        } else {
            &[]
        };
        if quote
            .iter()
            .chain(&self.include_dirs)
            .any(|p| p.join(name).is_file())
        {
            Some(true)
        } else {
            self.include_dirs_complete.then_some(false)
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Fact {
    pub kind: &'static str,
    pub subject: String,
    /// Boolean answer when this is a capability or constraint.
    pub answer: Option<bool>,
    /// Decimal integer result for evaluated expressions and layout queries.
    pub value: Option<String>,
    pub line: usize,
    /// An unresolved preprocessor guard might make the fact irrelevant.
    pub conditional: bool,
    /// False for observations (e.g. a false #if is not a compilation failure).
    pub required: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Analysis {
    pub syntax_errors: usize,
    pub raw_syntax_errors: usize,
    pub facts: Vec<Fact>,
    /// Definite active source-level failure under the supplied profile.
    /// This does not claim that absence of a failure means the compiler succeeds.
    pub rejected: bool,
    pub unresolved_conditions: usize,
    pub mode: Mode,
}
