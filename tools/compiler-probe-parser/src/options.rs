use crate::Language;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// How the driver consumes the option's argument.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ArgumentRules {
    pub joined: bool,
    pub separate: bool,
    pub optional: bool,
}

/// Independent classification flags from GCC's generated inventory.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ClassificationRules {
    pub reject_negative: bool,
    pub warning: bool,
    pub detailed: bool,
}

/// The target-specific value domain.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ValueRules {
    pub values: Option<BTreeSet<String>>,
    pub open_values: bool,
    pub unsigned: bool,
}

/// GCC's generated option inventory describes spellings. The .opt source
/// supplies argument and language rules; target-specific value domains are
/// supplied separately from the corresponding target tables.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct OptionSpec {
    #[serde(flatten)]
    pub arguments: ArgumentRules,
    #[serde(flatten)]
    pub classification: ClassificationRules,
    pub languages: BTreeSet<String>,
    #[serde(flatten)]
    pub domain: ValueRules,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct OptionCatalog {
    pub identity: String,
    pub complete: bool,
    pub options: BTreeMap<String, OptionSpec>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionStatus {
    Accepted,
    Recognized,
    OtherLanguage,
    IgnoredUnknownWarning,
    InvalidArgument,
    UnknownOption,
    Unmodelled,
}

impl OptionStatus {
    #[must_use = "the result identifies fatal option errors"]
    pub const fn fatal(self) -> bool {
        matches!(self, Self::InvalidArgument | Self::UnknownOption)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct OptionObservation {
    pub argument: String,
    pub spelling: String,
    pub value: Option<String>,
    pub status: OptionStatus,
}

impl OptionCatalog {
    fn lookup<'a, 'b>(
        &'a self,
        arg: &'b str,
    ) -> Option<(&'a str, &'a OptionSpec, Option<&'b str>)> {
        if let Some((name, spec)) = self.options.get_key_value(arg) {
            return Some((name, spec, None));
        }
        // Longest match, so -std=c99 (exact alias) wins over -std= and
        // -Wformat=2 wins over -Wformat.
        for (end, _) in arg.char_indices().rev() {
            if let Some((name, spec)) = self.options.get_key_value(&arg[..end])
                && spec.arguments.joined
            {
                return Some((name, spec, Some(&arg[end..])));
            }
        }
        None
    }

    fn negative<'a>(&'a self, arg: &str) -> Option<(&'a str, &'a OptionSpec, Option<String>)> {
        let (prefix, rest) = arg.split_at_checked(2)?;
        if !matches!(prefix, "-W" | "-f" | "-m") {
            return None;
        }
        let positive = format!("{prefix}{}", rest.strip_prefix("no-")?);
        let (spelling, spec, value) = self.lookup(&positive)?;
        if spec.classification.reject_negative || !spec.classification.detailed {
            return None;
        }
        // Recover references from the catalog, not the temporary spelling.
        let (spelling, spec) = self.options.get_key_value(spelling)?;
        Some((spelling, spec, value.map(str::to_owned)))
    }

    fn warning_name(&self, name: &str) -> Option<bool> {
        let positive = format!("-W{name}");
        if self.lookup(&positive).is_some()
            || self.negative(&positive).is_some()
            || self.options.contains_key(&format!("{positive}="))
        {
            Some(true)
        } else {
            self.complete.then_some(false)
        }
    }

    fn status(
        &self,
        spec: &OptionSpec,
        spelling: &str,
        value: Option<&str>,
        language: Language,
    ) -> OptionStatus {
        if !spec.classification.detailed {
            return OptionStatus::Recognized;
        }
        if !spec.languages.is_empty()
            && !spec.languages.contains(match language {
                Language::C => "C",
                Language::Cpp => "C++",
            })
        {
            // GCC emits a command-line language warning, rather than treating
            // an option from another frontend as an unknown spelling.
            return OptionStatus::OtherLanguage;
        }
        if matches!(spelling, "-Werror=" | "-Wno-error=") {
            return match value.and_then(|name| self.warning_name(name)) {
                Some(true) => OptionStatus::Accepted,
                Some(false) => OptionStatus::InvalidArgument,
                None => OptionStatus::Recognized,
            };
        }
        match value {
            Some(value) => {
                if spec
                    .domain
                    .values
                    .as_ref()
                    .is_some_and(|values| !values.contains(value))
                {
                    return if spec.domain.open_values {
                        OptionStatus::Recognized
                    } else {
                        OptionStatus::InvalidArgument
                    };
                }
                if spec.domain.unsigned && value.parse::<u64>().is_err() {
                    return OptionStatus::InvalidArgument;
                }
                if spelling == "-O" && value.parse::<u32>().is_err() {
                    return OptionStatus::InvalidArgument;
                }
                // Value domains that depend on the target or on other options
                // remain recognition-only until the corresponding table is known.
                if spec.domain.values.is_some()
                    || spec.domain.unsigned
                    || spelling == "-O"
                    || matches!(
                        spelling,
                        "-I" | "-D"
                            | "-U"
                            | "-L"
                            | "-o"
                            | "-l"
                            | "-isystem"
                            | "-iquote"
                            | "-idirafter"
                            | "-x"
                            | "-z"
                            | "-Wl,"
                            | "-Wa,"
                            | "-Wp,"
                    )
                {
                    OptionStatus::Accepted
                } else {
                    OptionStatus::Recognized
                }
            }
            None if (spec.arguments.joined || spec.arguments.separate)
                && !spec.arguments.optional =>
            {
                OptionStatus::InvalidArgument
            }
            None => OptionStatus::Accepted,
        }
    }

    /// Parse compiler arguments (without the compiler executable). Results are
    /// driver option semantics, not an assertion that arbitrary source compiles.
    #[must_use = "the observations describe the invocation options"]
    pub fn inspect(&self, arguments: &[String], language: Language) -> Vec<OptionObservation> {
        let mut result = Vec::new();
        let mut args = arguments.iter();
        while let Some(arg) = args.next() {
            if arg == "--" {
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                continue;
            }
            let found = self
                .lookup(arg)
                .map(|(name, spec, value)| (name, spec, value.map(str::to_owned)))
                .or_else(|| self.negative(arg));
            let (spelling, value, status) = if let Some((spelling, spec, mut value)) = found {
                if value.is_none() && spec.arguments.separate && !spec.arguments.optional {
                    value = args.next().cloned();
                }
                let status = self.status(spec, spelling, value.as_deref(), language);
                (spelling.to_owned(), value, status)
            } else {
                let status =
                    if self.complete && arg.starts_with("-Wno-") && !arg.starts_with("-Wno-error=")
                    {
                        OptionStatus::IgnoredUnknownWarning
                    } else if self.complete
                        && (arg.starts_with("-W")
                            || arg.starts_with("-f")
                            || arg.starts_with("-m")
                            || arg.starts_with("-std="))
                    {
                        OptionStatus::UnknownOption
                    } else {
                        OptionStatus::Unmodelled
                    };
                (arg.clone(), None, status)
            };
            result.push(OptionObservation {
                argument: arg.clone(),
                spelling,
                value,
                status,
            });
        }
        result
    }
}
