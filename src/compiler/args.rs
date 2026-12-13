use crate::util::OsStrExt as _;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fmt::{self, Debug, Display};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::result::Result as StdResult;

pub type ArgParseResult<T> = StdResult<T, ArgParseError>;
pub type ArgToStringResult = StdResult<String, ArgToStringError>;
pub type PathTransformerFn<'a> = &'a mut dyn FnMut(&Path) -> Option<String>;

#[derive(Debug, PartialEq, Eq)]
pub enum ArgParseError {
    UnexpectedEndOfArgs,
    InvalidUnicode(OsString),
    Other(&'static str),
}

impl Display for ArgParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::UnexpectedEndOfArgs => "Unexpected end of args".into(),
            Self::InvalidUnicode(s) => format!(
                "String {} contained invalid unicode",
                crate::util::debug_display(&s)
            ),
            Self::Other(s) => format!("Arg-specific parsing failed: {s}"),
        };
        write!(f, "{s}")
    }
}

impl Error for ArgParseError {
    fn cause(&self) -> Option<&dyn Error> {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ArgToStringError {
    FailedPathTransform(PathBuf),
    InvalidUnicode(OsString),
}

impl Display for ArgToStringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::FailedPathTransform(p) => {
                format!(
                    "Path {} could not be transformed",
                    crate::util::debug_display(&p)
                )
            }
            Self::InvalidUnicode(s) => {
                format!(
                    "String {} contained invalid unicode",
                    crate::util::debug_display(&s)
                )
            }
        };
        write!(f, "{s}")
    }
}

impl Error for ArgToStringError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

pub type Delimiter = Option<u8>;

/// Representation of a parsed argument
/// The type parameter T contains the parsed information for this argument,
/// for use during argument handling (typically an enum to allow switching
/// on the different kinds of argument). `Flag`s may contain a simple
/// variant which influences how to do caching, whereas `WithValue`s could
/// be a struct variant with parsed data from the value.
#[derive(PartialEq, Eq, Clone, Debug)]
pub enum Argument<T> {
    /// Unknown non-flag argument ; e.g. "foo"
    Raw(OsString),
    /// Unknown flag argument ; e.g. "-foo"
    UnknownFlag(OsString),
    /// Known flag argument ; e.g. "-bar"
    Flag(&'static str, T),
    /// Known argument with a value ; e.g. "-qux bar", where the way the
    /// value is passed is described by the `ArgDisposition` type.
    WithValue(&'static str, T, ArgDisposition),
}

/// How a value is passed to an argument with a value.
#[derive(PartialEq, Eq, Clone, Debug)]
pub enum ArgDisposition {
    /// As "-arg value"
    Separated,
    /// As "-arg value", but "-arg<delimiter>value" would be valid too
    CanBeConcatenated(Delimiter),
    /// As "-arg<delimiter>value", but "-arg value" would be valid too
    CanBeSeparated(Delimiter),
    /// As "-arg<delimiter>value"
    Concatenated(Delimiter),
}

pub enum NormalizedDisposition {
    Separated,
    Concatenated,
}

impl<T: ArgumentValue> Argument<T> {
    /// For arguments that allow both a concatenated or separated disposition,
    /// normalize a parsed argument to a preferred disposition.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "normalization consumes and returns the parsed argument so owned payloads are reused without cloning"
    )]
    pub fn normalize(self, disposition: NormalizedDisposition) -> Self {
        match self {
            Self::WithValue(
                s,
                v,
                original @ (ArgDisposition::CanBeConcatenated(_)
                | ArgDisposition::CanBeSeparated(_)),
            ) if v.is_empty_arg_value() => Self::WithValue(s, v, original),
            Self::WithValue(
                s,
                v,
                ArgDisposition::CanBeConcatenated(d) | ArgDisposition::CanBeSeparated(d),
            ) => Self::WithValue(
                s,
                v,
                match disposition {
                    NormalizedDisposition::Separated => ArgDisposition::Separated,
                    NormalizedDisposition::Concatenated => ArgDisposition::Concatenated(d),
                },
            ),
            a => a,
        }
    }

    /// Short options use the concatenated form where both forms are supported;
    /// long options use separated operands. Fixed dispositions stay unchanged.
    pub fn normalize_short_option(self) -> Self {
        let disposition = match self.flag_str() {
            Some(flag) if flag.len() == 2 => NormalizedDisposition::Concatenated,
            _ => NormalizedDisposition::Separated,
        };
        self.normalize(disposition)
    }

    /// A separable option value may be interpreted as a response file by
    /// drivers that support this syntax. Fixed concatenation is literal.
    pub fn has_at_prefixed_separable_value(&self) -> bool {
        matches!(
            self,
            Self::WithValue(_, value, ArgDisposition::Separated
                | ArgDisposition::CanBeConcatenated(_) | ArgDisposition::CanBeSeparated(_))
                if value.clone().into_arg_os_string().starts_with("@")
        )
    }

    /// Borrow the option name or the unchanged positional/unknown argument.
    /// This deliberately does not serialize a known option's value.
    pub fn flag_or_raw(&self) -> &OsStr {
        match self {
            Self::Raw(s) | Self::UnknownFlag(s) => s,
            Self::Flag(s, _) | Self::WithValue(s, _, _) => OsStr::new(s),
        }
    }

    pub const fn flag_str(&self) -> Option<&'static str> {
        match *self {
            Self::Flag(s, _) | Self::WithValue(s, _, _) => Some(s),
            _ => None,
        }
    }

    pub const fn get_data(&self) -> Option<&T> {
        match *self {
            Self::Flag(_, ref d) | Self::WithValue(_, ref d, _) => Some(d),
            _ => None,
        }
    }

    /// Transforms a parsed argument into an iterator.
    pub const fn iter_os_strings(&self) -> Iter<'_, T> {
        Iter {
            arg: self,
            emitted: 0,
        }
    }

    /// Transforms a parsed argument into an iterator over strings, with transformed paths.
    pub const fn iter_strings<F: FnMut(&Path) -> Option<String>>(
        &self,
        path_transformer: F,
    ) -> IterStrings<'_, T, F> {
        IterStrings {
            arg: self,
            emitted: 0,
            path_transformer,
        }
    }
}

// The disposition controls token boundaries independently of how an
// operand is encoded or its paths are transformed.
enum Emission<'a, T> {
    Raw(&'a OsString),
    Flag(&'static str),
    Value(&'a T),
    Joined(&'static str, Delimiter, &'a T),
}

impl<T> Argument<T> {
    const fn next_emission(&self, emitted: &mut usize) -> Option<Emission<'_, T>> {
        let emission = match (self, *emitted) {
            (Self::Raw(raw) | Self::UnknownFlag(raw), 0) => Emission::Raw(raw),
            (
                Self::WithValue(
                    flag,
                    value,
                    ArgDisposition::CanBeSeparated(d) | ArgDisposition::Concatenated(d),
                ),
                0,
            ) => Emission::Joined(flag, *d, value),
            (
                Self::Flag(flag, _)
                | Self::WithValue(
                    flag,
                    _,
                    ArgDisposition::Separated | ArgDisposition::CanBeConcatenated(_),
                ),
                0,
            ) => Emission::Flag(flag),
            (
                Self::WithValue(
                    _,
                    value,
                    ArgDisposition::Separated | ArgDisposition::CanBeConcatenated(_),
                ),
                1,
            ) => Emission::Value(value),
            _ => return None,
        };
        *emitted += 1;
        Some(emission)
    }
}

pub struct Iter<'a, T> {
    arg: &'a Argument<T>,
    emitted: usize,
}

impl<T: ArgumentValue> Iterator for Iter<'_, T> {
    type Item = OsString;

    fn next(&mut self) -> Option<Self::Item> {
        Some(match self.arg.next_emission(&mut self.emitted)? {
            Emission::Raw(raw) => raw.clone(),
            Emission::Flag(flag) => flag.into(),
            Emission::Value(value) => value.clone().into_arg_os_string(),
            Emission::Joined(flag, delimiter, value) => {
                let mut arg = OsString::from(flag);
                if let Some(delimiter) = delimiter {
                    arg.push(char::from(delimiter).to_string());
                }
                arg.push(value.clone().into_arg_os_string());
                arg
            }
        })
    }
}

pub struct IterStrings<'a, T, F> {
    arg: &'a Argument<T>,
    emitted: usize,
    path_transformer: F,
}

impl<T: ArgumentValue, F: FnMut(&Path) -> Option<String>> Iterator for IterStrings<'_, T, F> {
    type Item = ArgToStringResult;

    fn next(&mut self) -> Option<Self::Item> {
        Some(match self.arg.next_emission(&mut self.emitted)? {
            Emission::Raw(raw) => raw.clone().into_arg_string(&mut self.path_transformer),
            Emission::Flag(flag) => Ok(flag.to_owned()),
            Emission::Value(value) => value.clone().into_arg_string(&mut self.path_transformer),
            Emission::Joined(flag, delimiter, value) => value
                .clone()
                .into_arg_string(&mut self.path_transformer)
                .map(|value| {
                    let mut arg = flag.to_owned();
                    if let Some(delimiter) = delimiter {
                        arg.push(char::from(delimiter));
                    }
                    arg.push_str(&value);
                    arg
                }),
        })
    }
}

macro_rules! ArgData {
    // Collected all the arms, time to create the match
    { __matchify $var:ident $fn:ident ($( $fnarg:ident )*) ($( $arms:tt )*) } => {
        match $var {
            $( $arms )*
        }
    };
    // Unit variant
    { __matchify $var:ident $fn:ident ($( $fnarg:ident )*) ($( $arms:tt )*) $x:ident, $( $rest:tt )* } => {
        ArgData!{
            __matchify $var $fn ($($fnarg)*)
            ($($arms)* ArgData::$x => ().$fn($( $fnarg )*),)
            $($rest)*
        }
    };
    // Tuple variant
    { __matchify $var:ident $fn:ident ($( $fnarg:ident )*) ($( $arms:tt )*) $x:ident($y:ty), $( $rest:tt )* } => {
        ArgData!{
            __matchify $var $fn ($($fnarg)*)
            ($($arms)* ArgData::$x(inner) => inner.$fn($( $fnarg )*),)
            $($rest)*
        }
    };

    { __impl $( $tok:tt )+ } => {
        impl IntoArg for ArgData {
            fn is_empty_arg_value(&self) -> bool {
                ArgData!{ __matchify self is_empty_arg_value () () $($tok)+ }
            }

            fn into_arg_os_string(self) -> OsString {
                ArgData!{ __matchify self into_arg_os_string () () $($tok)+ }
            }
            fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult {
                ArgData!{ __matchify self into_arg_string (transformer) () $($tok)+ }
            }
        }
    };

    // PartialEq necessary for tests
    { pub $( $tok:tt )+ } => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum ArgData {
            $($tok)+
        }
        ArgData!{ __impl $( $tok )+ }
    };
    { $( $tok:tt )+ } => {
        #[derive(Clone, Debug, PartialEq)]
        enum ArgData {
            $($tok)+
        }
        ArgData!{ __impl $( $tok )+ }
    };
}

// The value associated with a parsed argument
pub trait ArgumentValue: IntoArg + Clone + Debug {}

impl<T: IntoArg + Clone + Debug> ArgumentValue for T {}

pub trait FromArg: Sized {
    fn process(arg: OsString) -> ArgParseResult<Self>;
}

pub trait IntoArg: Sized {
    /// Whether this value would become an empty compiler argument.
    ///
    /// Implementations should inspect the borrowed value without cloning
    /// when possible; this is used when normalizing compiler argument layout.
    fn is_empty_arg_value(&self) -> bool
    where
        Self: Clone,
    {
        self.clone().into_arg_os_string().is_empty()
    }

    fn into_arg_os_string(self) -> OsString;
    fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult;
}

impl FromArg for OsString {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        Ok(arg)
    }
}
impl FromArg for PathBuf {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        Ok(arg.into())
    }
}
impl FromArg for String {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        arg.into_string().map_err(ArgParseError::InvalidUnicode)
    }
}

impl IntoArg for OsString {
    fn is_empty_arg_value(&self) -> bool {
        self.as_os_str().is_empty()
    }

    fn into_arg_os_string(self) -> OsString {
        self
    }
    fn into_arg_string(self, _transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        self.into_string().map_err(ArgToStringError::InvalidUnicode)
    }
}
impl IntoArg for PathBuf {
    fn is_empty_arg_value(&self) -> bool {
        self.as_os_str().is_empty()
    }

    fn into_arg_os_string(self) -> OsString {
        self.into()
    }
    fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        transformer(&self).ok_or(ArgToStringError::FailedPathTransform(self))
    }
}
impl IntoArg for String {
    fn is_empty_arg_value(&self) -> bool {
        self.is_empty()
    }

    fn into_arg_os_string(self) -> OsString {
        self.into()
    }
    fn into_arg_string(self, _transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        Ok(self)
    }
}
impl IntoArg for () {
    fn is_empty_arg_value(&self) -> bool {
        true
    }

    fn into_arg_os_string(self) -> OsString {
        OsString::new()
    }
    fn into_arg_string(self, _transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        Ok(String::new())
    }
}

/// A bare operand or a first-equals-delimited assignment. The enclosing
/// flag determines the meaning of the key and whether the value is a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgAssignment<T> {
    pub key: String,
    pub value: Option<T>,
}

impl<T: From<String>> FromArg for ArgAssignment<T> {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        let arg = String::process(arg)?;
        Ok(if let Some((key, value)) = arg.split_once('=') {
            Self {
                key: key.to_owned(),
                value: Some(T::from(value.to_owned())),
            }
        } else {
            Self {
                key: arg,
                value: None,
            }
        })
    }
}

impl<T: IntoArg> IntoArg for ArgAssignment<T> {
    fn is_empty_arg_value(&self) -> bool {
        self.key.is_empty() && self.value.is_none()
    }

    fn into_arg_os_string(self) -> OsString {
        let mut key = OsString::from(self.key);
        if let Some(value) = self.value {
            key.push("=");
            key.push(value.into_arg_os_string());
        }
        key
    }

    fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        let mut key = self.key;
        if let Some(value) = self.value {
            key.push('=');
            key.push_str(&value.into_arg_string(transformer)?);
        }
        Ok(key)
    }
}

/// The description of how an argument may be parsed
#[derive(Clone, Debug)]
pub enum ArgInfo<T> {
    /// An simple flag argument, of the form "-foo"
    Flag(&'static str, T),
    /// An argument with a value ; e.g. "-qux bar", where the way the
    /// value is passed is described by the `ArgDisposition` type.
    TakeArg(
        &'static str,
        fn(OsString) -> ArgParseResult<T>,
        ArgDisposition,
    ),
}

impl<T: ArgumentValue> ArgInfo<T> {
    /// Transform an argument description into a parsed Argument using the
    /// original OS argument bytes. For a value that is separate, the
    /// `get_next_arg` function returns the next argument, in raw `OsString`
    /// form.
    fn process<F>(self, arg: impl AsRef<OsStr>, get_next_arg: F) -> ArgParseResult<Argument<T>>
    where
        F: FnOnce() -> Option<OsString>,
    {
        let arg = arg.as_ref();
        Ok(match self {
            Self::Flag(s, variant) => {
                debug_assert_eq!(OsStr::new(s), arg);
                Argument::Flag(s, variant)
            }
            Self::TakeArg(s, create, ArgDisposition::Separated) => {
                debug_assert_eq!(OsStr::new(s), arg);
                if let Some(a) = get_next_arg() {
                    Argument::WithValue(s, create(a)?, ArgDisposition::Separated)
                } else {
                    return Err(ArgParseError::UnexpectedEndOfArgs);
                }
            }
            Self::TakeArg(s, create, ArgDisposition::Concatenated(d)) => {
                debug_assert!(arg.starts_with(s));
                let Some(mut value) = arg.split_prefix(s) else {
                    return Err(ArgParseError::Other(
                        "argument does not start with its flag",
                    ));
                };
                // Keep a bare flag distinct from a flag with an explicit
                // empty value: "-foo" and "-foo=" can have different meaning.
                // Some compilers also permit bare spellings of flags declared
                // with a concatenation delimiter.
                let delimiter = match d {
                    Some(_) if value.is_empty() => None,
                    Some(d) => {
                        value = value.split_prefix(&char::from(d).to_string()).ok_or(
                            ArgParseError::Other(
                                "concatenated argument is missing the configured delimiter",
                            ),
                        )?;
                        Some(d)
                    }
                    None => None,
                };
                Argument::WithValue(s, create(value)?, ArgDisposition::Concatenated(delimiter))
            }
            Self::TakeArg(
                s,
                create,
                ArgDisposition::CanBeSeparated(d) | ArgDisposition::CanBeConcatenated(d),
            ) => {
                let derived = if arg == OsStr::new(s) {
                    Self::TakeArg(s, create, ArgDisposition::Separated)
                } else {
                    Self::TakeArg(s, create, ArgDisposition::Concatenated(d))
                };
                match derived.process(arg, get_next_arg) {
                    Err(ArgParseError::UnexpectedEndOfArgs) if d.is_none() => {
                        Argument::WithValue(s, create("".into())?, ArgDisposition::Concatenated(d))
                    }
                    Ok(Argument::WithValue(s, v, ArgDisposition::Concatenated(d))) => {
                        Argument::WithValue(s, v, ArgDisposition::CanBeSeparated(d))
                    }
                    Ok(Argument::WithValue(s, v, ArgDisposition::Separated)) => {
                        Argument::WithValue(s, v, ArgDisposition::CanBeConcatenated(d))
                    }
                    a => a?,
                }
            }
        })
    }

    /// Match an exact spelling or a permitted concatenated operand.
    fn matches(&self, arg: &[u8]) -> bool {
        let Some(suffix) = arg.strip_prefix(self.flag_str().as_bytes()) else {
            return false;
        };
        if suffix.is_empty() {
            return true;
        }
        match self {
            Self::TakeArg(
                _,
                _,
                ArgDisposition::Concatenated(delimiter)
                | ArgDisposition::CanBeSeparated(delimiter)
                | ArgDisposition::CanBeConcatenated(delimiter),
            ) => delimiter.is_none_or(|d| suffix.first() == Some(&d)),
            Self::Flag(..) | Self::TakeArg(_, _, ArgDisposition::Separated) => false,
        }
    }

    const fn flag_str(&self) -> &'static str {
        match self {
            &Self::Flag(s, _) | &Self::TakeArg(s, _, _) => s,
        }
    }
}

/// Search a lexically sorted table for the longest matching option name.
fn search_table<'a, T: ArgumentValue>(
    mut table: &'a [ArgInfo<T>],
    key: &[u8],
) -> Option<&'a ArgInfo<T>> {
    let mut prefix = key;
    loop {
        // Only ordinary lexicographic comparisons are monotone. If the
        // predecessor does not match, every remaining matching name must
        // be a prefix of the common part of that name and the search key.
        let end = table.partition_point(|info| info.flag_str().as_bytes() <= prefix);
        let (candidate, earlier) = table[..end].split_last()?;
        if candidate.matches(key) {
            return Some(candidate);
        }
        let name = candidate.flag_str().as_bytes();
        let common = name.iter().zip(prefix).take_while(|(a, b)| a == b).count();
        // Exclude the tested name even when it is a prefix but its
        // disposition/delimiter does not permit the suffix.
        prefix = &prefix[..common.min(name.len().saturating_sub(1))];
        table = earlier;
    }
}

/// Trait for generically search over a "set" of `ArgInfos`.
pub trait SearchableArgInfo<T> {
    fn search(&self, key: &OsStr) -> Option<&ArgInfo<T>>;

    #[cfg(debug_assertions)]
    fn check(&self) -> bool;
}

/// Allow to search over a sorted array of `ArgInfo` items associated with extra
/// data.
impl<T: ArgumentValue> SearchableArgInfo<T> for &'static [ArgInfo<T>] {
    fn search(&self, key: &OsStr) -> Option<&ArgInfo<T>> {
        search_table(self, key.as_encoded_bytes())
    }

    #[cfg(debug_assertions)]
    fn check(&self) -> bool {
        self.windows(2).all(|w| {
            let a = w[0].flag_str();
            let b = w[1].flag_str();
            assert!(a < b, "{a} can't precede {b}");
            true
        })
    }
}

/// Allow to search over a couple of arrays of `ArgInfo`, where the second
/// complements or overrides the first one.
impl<T: ArgumentValue> SearchableArgInfo<T> for (&'static [ArgInfo<T>], &'static [ArgInfo<T>]) {
    fn search(&self, key: &OsStr) -> Option<&ArgInfo<T>> {
        match (self.0.search(key), self.1.search(key)) {
            (None, None) => None,
            (Some(a), None) | (None, Some(a)) => Some(a),
            (Some(a), Some(b)) => {
                if a.flag_str() > b.flag_str() {
                    Some(a)
                } else {
                    Some(b)
                }
            }
        }
    }

    #[cfg(debug_assertions)]
    fn check(&self) -> bool {
        self.0.check() && self.1.check()
    }
}

/// An `Iterator` for parsed arguments
pub struct ArgsIter<I, T, S>
where
    I: Iterator<Item = OsString>,
    S: SearchableArgInfo<T>,
{
    arguments: I,
    arg_info: S,
    seen_double_dashes: Option<bool>,
    phantom: PhantomData<T>,
}

impl<I, T, S> ArgsIter<I, T, S>
where
    I: Iterator<Item = OsString>,
    T: ArgumentValue,
    S: SearchableArgInfo<T>,
{
    /// Create an `Iterator` for parsed arguments, given an iterator of raw
    /// `OsString` arguments, and argument descriptions.
    pub fn new(arguments: I, arg_info: S) -> Self {
        #[cfg(debug_assertions)]
        debug_assert!(arg_info.check());
        Self {
            arguments,
            arg_info,
            seen_double_dashes: None,
            phantom: PhantomData,
        }
    }

    pub const fn with_double_dashes(mut self) -> Self {
        self.seen_double_dashes = Some(false);
        self
    }
}

impl<I, T, S> Iterator for ArgsIter<I, T, S>
where
    I: Iterator<Item = OsString>,
    T: ArgumentValue,
    S: SearchableArgInfo<T>,
{
    type Item = ArgParseResult<Argument<T>>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(arg) = self.arguments.next() {
            if let Some(seen_double_dashes) = &mut self.seen_double_dashes {
                if !*seen_double_dashes && arg == "--" {
                    *seen_double_dashes = true;
                }
                if *seen_double_dashes {
                    return Some(Ok(Argument::Raw(arg)));
                }
            }
            Some(match self.arg_info.search(&arg) {
                Some(info) => info.clone().process(&arg, || self.arguments.next()),
                None if arg.as_encoded_bytes().starts_with(b"-") => Ok(Argument::UnknownFlag(arg)),
                None => Ok(Argument::Raw(arg)),
            })
        } else {
            None
        }
    }
}

/// Helper macro used to define `ArgInfo::Flag`'s.
/// Variant is an enum variant, e.g. enum `ArgType` { Variant }
///     flag!("-foo", Variant)
macro_rules! flag {
    ($s:expr, $variant:expr) => {
        ArgInfo::Flag($s, $variant)
    };
}

/// Helper macro used to define `ArgInfo::TakeArg`'s.
/// Variant is an enum variant, e.g. enum `ArgType` { Variant(OsString) }
///     take_arg!("-foo", `OsString`, Separated, Variant)
///     take_arg!("-foo", `OsString`, Concatenated, Variant)
///     take_arg!("-foo", `OsString`, Concatenated(b'='), Variant)
macro_rules! take_arg {
    ($s:expr, $vtype:ty, Separated, $variant:expr) => {
        ArgInfo::TakeArg(
            $s,
            |arg: OsString| <$vtype>::process(arg).map($variant),
            ArgDisposition::Separated,
        )
    };
    ($s:expr, $vtype:ty, $d:ident, $variant:expr) => {
        ArgInfo::TakeArg(
            $s,
            |arg: OsString| <$vtype>::process(arg).map($variant),
            ArgDisposition::$d(None),
        )
    };
    ($s:expr, $vtype:ty, $d:ident($x:expr), $variant:expr) => {
        ArgInfo::TakeArg(
            $s,
            |arg: OsString| <$vtype>::process(arg).map($variant),
            ArgDisposition::$d(Some($x)),
        )
    };
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use itertools::{Diff, Itertools as _, diff_with};

    macro_rules! arg {
        ($name:ident($x:expr)) => {
            Argument::$name($x.into())
        };

        ($name:ident($x:expr, $v:ident)) => {
            Argument::$name($x.into(), $v)
        };
        ($name:ident($x:expr, $v:ident($y:expr))) => {
            Argument::$name($x.into(), $v($y.into()))
        };
        ($name:ident($x:expr, $v:ident($y:expr), Separated)) => {
            Argument::$name($x, $v($y.into()), ArgDisposition::Separated)
        };
        ($name:ident($x:expr, $v:ident($y:expr), $d:ident)) => {
            Argument::$name($x, $v($y.into()), ArgDisposition::$d(None))
        };
        ($name:ident($x:expr, $v:ident($y:expr), $d:ident($z:expr))) => {
            Argument::$name($x, $v($y.into()), ArgDisposition::$d(Some($z as u8)))
        };

        ($name:ident($x:expr, $v:ident::$w:ident)) => {
            Argument::$name($x.into(), $v::$w)
        };
        ($name:ident($x:expr, $v:ident::$w:ident($y:expr))) => {
            Argument::$name($x.into(), $v::$w($y.into()))
        };
        ($name:ident($x:expr, $v:ident::$w:ident($y:expr), Separated)) => {
            Argument::$name($x, $v::$w($y.into()), ArgDisposition::Separated)
        };
        ($name:ident($x:expr, $v:ident::$w:ident($y:expr), $d:ident)) => {
            Argument::$name($x, $v::$w($y.into()), ArgDisposition::$d(None))
        };
        ($name:ident($x:expr, $v:ident::$w:ident($y:expr), $d:ident($z:expr))) => {
            Argument::$name($x, $v::$w($y.into()), ArgDisposition::$d(Some($z as u8)))
        };
    }

    ArgData! {
        FooFlag,
        Foo(OsString),
        FooPath(PathBuf),
    }

    use self::ArgData::*;

    #[test]
    fn test_arginfo_matches() {
        for (info, accepted) in [
            (flag!("-foo", FooFlag), [true, false, false, false]),
            (
                take_arg!("-foo", OsString, Separated, Foo),
                [true, false, false, false],
            ),
            (
                take_arg!("-foo", OsString, Concatenated, Foo),
                [true, true, true, true],
            ),
            (
                take_arg!("-foo", OsString, Concatenated(b'='), Foo),
                [true, false, true, true],
            ),
            (
                take_arg!("-foo", OsString, CanBeConcatenated(b'='), Foo),
                [true, false, true, true],
            ),
            (
                take_arg!("-foo", OsString, CanBeSeparated, Foo),
                [true, true, true, true],
            ),
            (
                take_arg!("-foo", OsString, CanBeSeparated(b'='), Foo),
                [true, false, true, true],
            ),
        ] {
            for (key, expected) in ["-foo", "-foobar", "-foo=", "-foo=bar"]
                .into_iter()
                .zip(accepted)
            {
                assert_eq!(info.matches(key.as_bytes()), expected, "{info:?}, {key}");
            }
            assert!(!info.matches(b"bar"));
            assert!(!info.matches(b"-bar"));
            assert!(!info.matches(b"-qux"));
        }
    }

    #[test]
    fn test_arginfo_process() {
        let info = flag!("-foo", FooFlag);
        assert_eq!(
            info.process("-foo", || None).unwrap(),
            arg!(Flag("-foo", FooFlag))
        );

        let info = take_arg!("-foo", OsString, Separated, Foo);
        assert_eq!(
            info.clone().process("-foo", || None).unwrap_err(),
            ArgParseError::UnexpectedEndOfArgs
        );
        assert_eq!(
            info.process("-foo", || Some("bar".into())).unwrap(),
            arg!(WithValue("-foo", Foo("bar"), Separated))
        );

        let info = take_arg!("-foo", OsString, Concatenated, Foo);
        assert_eq!(
            info.clone().process("-foo", || None).unwrap(),
            arg!(WithValue("-foo", Foo(""), Concatenated))
        );
        assert_eq!(
            info.process("-foobar", || None).unwrap(),
            arg!(WithValue("-foo", Foo("bar"), Concatenated))
        );

        let info = take_arg!("-foo", OsString, Concatenated(b'='), Foo);
        assert_eq!(
            info.clone().process("-foo=", || None).unwrap(),
            arg!(WithValue("-foo", Foo(""), Concatenated(b'=')))
        );
        assert_eq!(
            info.process("-foo=bar", || None).unwrap(),
            arg!(WithValue("-foo", Foo("bar"), Concatenated(b'=')))
        );

        let info = take_arg!("-foo", OsString, CanBeSeparated, Foo);
        assert_eq!(
            info.clone().process("-foo", || None).unwrap(),
            arg!(WithValue("-foo", Foo(""), Concatenated))
        );
        assert_eq!(
            info.clone().process("-foobar", || None).unwrap(),
            arg!(WithValue("-foo", Foo("bar"), CanBeSeparated))
        );
        assert_eq!(
            info.process("-foo", || Some("bar".into())).unwrap(),
            arg!(WithValue("-foo", Foo("bar"), CanBeConcatenated))
        );

        let info = take_arg!("-foo", OsString, CanBeSeparated(b'='), Foo);
        assert_eq!(
            info.clone().process("-foo", || None).unwrap_err(),
            ArgParseError::UnexpectedEndOfArgs
        );
        assert_eq!(
            info.clone().process("-foo=", || None).unwrap(),
            arg!(WithValue("-foo", Foo(""), CanBeSeparated(b'=')))
        );
        assert_eq!(
            info.clone().process("-foo=bar", || None).unwrap(),
            arg!(WithValue("-foo", Foo("bar"), CanBeSeparated(b'=')))
        );
        assert_eq!(
            info.process("-foo", || Some("bar".into())).unwrap(),
            arg!(WithValue("-foo", Foo("bar"), CanBeConcatenated(b'=')))
        );
    }

    #[test]
    fn overlapping_prefixes() {
        static TABLE: &[ArgInfo<ArgData>] = &[
            take_arg!("-a", OsString, Concatenated, Foo),
            flag!("-ab", FooFlag),
            take_arg!("-abc", OsString, Concatenated(b'='), Foo),
            flag!("-abd", FooFlag),
        ];
        for (key, expected) in [
            ("-a", Some("-a")),
            ("-ab", Some("-ab")),
            ("-abc", Some("-abc")),
            ("-abc=", Some("-abc")),
            ("-abc=x", Some("-abc")),
            ("-abcz", Some("-a")),
            ("-abdx", Some("-a")),
            ("-ac", Some("-a")),
            ("-b", None),
            ("", None),
        ] {
            assert_eq!(
                TABLE.search(OsStr::new(key)).map(ArgInfo::flag_str),
                expected,
                "{key}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_concatenated_operand() -> ArgParseResult<()> {
        use std::os::unix::ffi::OsStringExt as _;
        static TABLE: &[ArgInfo<ArgData>] = &[take_arg!("-I", OsString, Concatenated, Foo)];
        let raw = OsString::from_vec(vec![b'-', b'I', 0xff, b'x']);
        let parsed = ArgsIter::new(std::iter::once(raw.clone()), TABLE)
            .collect::<ArgParseResult<Vec<_>>>()?;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].flag_str(), Some("-I"));
        assert_eq!(parsed[0].iter_os_strings().collect::<Vec<_>>(), [raw]);
        Ok(())
    }

    #[test]
    fn all_compiler_tables_match_independent_prefix_grammar() {
        use super::super::{cicc, clang, cudafe, diab, gcc, nvcc, nvhpc, ptxas, tasking_vx};
        assert_table_grammar(cicc::ARGS);
        assert_table_grammar(clang::ARGS);
        assert_table_grammar(cudafe::ARGS);
        assert_table_grammar(diab::ARGS);
        assert_table_grammar(gcc::ARGS);
        assert_table_grammar(nvcc::ARGS);
        assert_table_grammar(nvhpc::ARGS);
        assert_table_grammar(ptxas::ARGS);
        assert_table_grammar(tasking_vx::ARGS);
    }

    // Independent grammar oracle: exact-name dictionary and exhaustive
    // candidate prefixes, rather than the production sorted-table search.
    // Shared flag prefixes generate the same probes, so visit each once.
    pub(in crate::compiler) fn assert_table_grammar<T: ArgumentValue>(
        table: &'static [ArgInfo<T>],
    ) {
        use std::collections::{BTreeSet, HashMap};
        assert!(
            table
                .windows(2)
                .all(|pair| pair[0].flag_str() < pair[1].flag_str())
        );
        let rules: HashMap<_, _> = table
            .iter()
            .map(|info| {
                let operand = match info {
                    ArgInfo::Flag(..) | ArgInfo::TakeArg(_, _, ArgDisposition::Separated) => None,
                    ArgInfo::TakeArg(
                        _,
                        _,
                        ArgDisposition::Concatenated(delimiter)
                        | ArgDisposition::CanBeSeparated(delimiter)
                        | ArgDisposition::CanBeConcatenated(delimiter),
                    ) => Some(*delimiter),
                };
                (info.flag_str(), operand)
            })
            .collect();
        let compare = |key: &str| {
            let expected = key
                .char_indices()
                .map(|(index, _)| index)
                .chain(std::iter::once(key.len()))
                .rev()
                .find_map(|end| {
                    let (name, operand) = rules.get_key_value(&key[..end])?;
                    if end == key.len()
                        || operand.is_some_and(|delimiter| {
                            delimiter.is_none_or(|byte| key.as_bytes().get(end) == Some(&byte))
                        })
                    {
                        Some(*name)
                    } else {
                        None
                    }
                });
            assert_eq!(
                table.search(OsStr::new(key)).map(ArgInfo::flag_str),
                expected,
                "{key}"
            );
        };
        let mut prefixes = BTreeSet::new();
        for info in table {
            let name = info.flag_str();
            for suffix in [
                "", "=x", ",x", "foo", "-bar", "/tmp/x", "+x", ":x", "0", "é",
            ] {
                compare(&format!("{name}{suffix}"));
            }
            for (index, _) in name
                .char_indices()
                .skip(1)
                .chain(std::iter::once((name.len(), '\0')))
            {
                prefixes.insert(&name[..index]);
            }
        }
        for prefix in prefixes {
            for byte in b'!'..=b'~' {
                compare(&format!("{prefix}{}x", char::from(byte)));
            }
        }
    }

    #[test]
    fn combined_tables_parse_longest_match_and_later_overrides() -> ArgParseResult<()> {
        static ARGS: &[ArgInfo<ArgData>] = &[take_arg!("-include", OsString, Concatenated, Foo)];
        static PCH: &[ArgInfo<ArgData>] = &[take_arg!("-include-pch", OsString, Concatenated, Foo)];
        static OVERRIDE: &[ArgInfo<ArgData>] =
            &[take_arg!("-include", PathBuf, Concatenated, FooPath)];
        for tables in [(ARGS, PCH), (PCH, ARGS)] {
            let parsed = ArgsIter::new(
                ["-includeheader.h", "-include-pchheader.pch"]
                    .into_iter()
                    .map(OsString::from),
                tables,
            )
            .collect::<ArgParseResult<Vec<_>>>()?;
            assert_eq!(
                parsed,
                [
                    arg!(WithValue("-include", Foo("header.h"), Concatenated)),
                    arg!(WithValue("-include-pch", Foo("header.pch"), Concatenated)),
                ]
            );
        }
        let parsed = ArgsIter::new(
            std::iter::once(OsString::from("-includeheader.h")),
            (ARGS, OVERRIDE),
        )
        .collect::<ArgParseResult<Vec<_>>>()?;
        assert_eq!(
            parsed,
            [arg!(WithValue(
                "-include",
                FooPath("header.h"),
                Concatenated
            ))]
        );
        Ok(())
    }

    #[test]
    fn test_argsiter() {
        ArgData! {
            Bar,
            Foo(OsString),
            Fuga,
            Hoge(PathBuf),
            Plop,
            Qux(OsString),
            Zorglub,
        }

        // Need to explicitly refer to enum because `use` doesn't work if it's in a module
        // https://internals.rust-lang.org/t/pre-rfc-support-use-enum-for-function-local-enums/3853/13
        static ARGS: [ArgInfo<ArgData>; 7] = [
            flag!("-bar", ArgData::Bar),
            take_arg!("-foo", OsString, Separated, ArgData::Foo),
            flag!("-fuga", ArgData::Fuga),
            take_arg!("-hoge", PathBuf, Concatenated, ArgData::Hoge),
            flag!("-plop", ArgData::Plop),
            take_arg!("-qux", OsString, CanBeSeparated(b'='), ArgData::Qux),
            flag!("-zorglub", ArgData::Zorglub),
        ];

        let args = [
            "-nomatch",
            "-foo",
            "value",
            "-hoge",
            "value",       // -hoge doesn't take a separate value
            "-hoge=value", // = is not recognized as a separator
            "-hogevalue",
            "-zorglub",
            "-qux",
            "value",
            "-plop",
            "-quxbar", // -quxbar is not -qux with a value of bar
            "-qux=value",
            "--",
            "non_flag",
            "-flag-after-double-dashes",
        ];
        let iter = ArgsIter::new(args.iter().map(OsString::from), &ARGS[..]).with_double_dashes();
        let expected = vec![
            arg!(UnknownFlag("-nomatch")),
            arg!(WithValue("-foo", ArgData::Foo("value"), Separated)),
            arg!(WithValue("-hoge", ArgData::Hoge(""), Concatenated)),
            arg!(Raw("value")),
            arg!(WithValue("-hoge", ArgData::Hoge("=value"), Concatenated)),
            arg!(WithValue("-hoge", ArgData::Hoge("value"), Concatenated)),
            arg!(Flag("-zorglub", ArgData::Zorglub)),
            arg!(WithValue(
                "-qux",
                ArgData::Qux("value"),
                CanBeConcatenated(b'=')
            )),
            arg!(Flag("-plop", ArgData::Plop)),
            arg!(UnknownFlag("-quxbar")),
            arg!(WithValue(
                "-qux",
                ArgData::Qux("value"),
                CanBeSeparated(b'=')
            )),
            arg!(Raw("--")),
            arg!(Raw("non_flag")),
            arg!(Raw("-flag-after-double-dashes")),
        ];
        match diff_with(iter, expected, |a, b| {
            assert_eq!(a.as_ref().unwrap(), b);
            true
        }) {
            None => {}
            Some(Diff::FirstMismatch(_, _, _)) => unreachable!(),
            Some(Diff::Shorter(_, i)) => {
                assert_eq!(i.map(|a| a.unwrap()).collect::<Vec<_>>(), vec![]);
            }
            Some(Diff::Longer(_, i)) => {
                assert_eq!(Vec::<Argument<ArgData>>::new(), i.collect::<Vec<_>>());
            }
        }
    }

    #[test]
    fn test_argument_into_iter() {
        // Needs type annotation or ascription
        let raw: Argument<ArgData> = arg!(Raw("value"));
        let unknown: Argument<ArgData> = arg!(UnknownFlag("-foo"));
        assert_eq!(raw.iter_os_strings().collect_vec(), ovec!["value"]);
        assert_eq!(unknown.iter_os_strings().collect_vec(), ovec!["-foo"]);
        assert_eq!(
            arg!(Flag("-foo", FooFlag)).iter_os_strings().collect_vec(),
            ovec!["-foo"]
        );

        let arg = arg!(WithValue("-foo", Foo("bar"), Concatenated));
        assert_eq!(arg.iter_os_strings().collect_vec(), ovec!["-foobar"]);

        let arg = arg!(WithValue("-foo", Foo("bar"), Concatenated(b'=')));
        assert_eq!(arg.iter_os_strings().collect_vec(), ovec!["-foo=bar"]);

        let arg = arg!(WithValue("-foo", Foo("bar"), CanBeSeparated));
        assert_eq!(arg.iter_os_strings().collect_vec(), ovec!["-foobar"]);

        let arg = arg!(WithValue("-foo", Foo("bar"), CanBeSeparated(b'=')));
        assert_eq!(arg.iter_os_strings().collect_vec(), ovec!["-foo=bar"]);

        let arg = arg!(WithValue("-foo", Foo("bar"), CanBeConcatenated));
        assert_eq!(arg.iter_os_strings().collect_vec(), ovec!["-foo", "bar"]);

        let arg = arg!(WithValue("-foo", Foo("bar"), CanBeConcatenated(b'=')));
        assert_eq!(arg.iter_os_strings().collect_vec(), ovec!["-foo", "bar"]);

        let arg = arg!(WithValue("-foo", Foo("bar"), Separated));
        assert_eq!(arg.iter_os_strings().collect_vec(), ovec!["-foo", "bar"]);
    }

    #[test]
    fn assignment_operands_preserve_missing_empty_and_embedded_equals() -> anyhow::Result<()> {
        for spelling in ["", "bare", "bare=", "=value", "key=one=two"] {
            let assignment = ArgAssignment::<String>::process(spelling.into())?;
            assert_eq!(assignment.is_empty_arg_value(), spelling.is_empty());
            assert_eq!(assignment.clone().into_arg_os_string(), spelling);
            assert_eq!(assignment.into_arg_string(&mut |_| None)?, spelling);
        }
        let path = ArgAssignment::<PathBuf>::process("crate=lib=a.rlib".into())?;
        assert_eq!(path.clone().into_arg_os_string(), "crate=lib=a.rlib");
        assert_eq!(
            path.into_arg_string(&mut |path| {
                assert_eq!(path, Path::new("lib=a.rlib"));
                Some("/mapped/lib=a.rlib".to_owned())
            })?,
            "crate=/mapped/lib=a.rlib"
        );
        Ok(())
    }

    #[test]
    fn transformed_argument_preserves_token_boundaries_and_errors() {
        let path = PathBuf::from("input path");
        for (disposition, native, mapped) in [
            (
                ArgDisposition::Separated,
                vec!["-I", "input path"],
                vec!["-I", "/mapped path"],
            ),
            (
                ArgDisposition::CanBeConcatenated(Some(b'=')),
                vec!["-I", "input path"],
                vec!["-I", "/mapped path"],
            ),
            (
                ArgDisposition::Concatenated(Some(b'=')),
                vec!["-I=input path"],
                vec!["-I=/mapped path"],
            ),
            (
                ArgDisposition::CanBeSeparated(None),
                vec!["-Iinput path"],
                vec!["-I/mapped path"],
            ),
        ] {
            let argument = Argument::WithValue("-I", path.clone(), disposition);
            assert_eq!(
                argument.iter_os_strings().collect::<Vec<_>>(),
                native.into_iter().map(OsString::from).collect::<Vec<_>>()
            );
            assert_eq!(
                argument
                    .iter_strings(|operand| {
                        assert_eq!(operand, path);
                        Some("/mapped path".to_owned())
                    })
                    .collect::<Vec<_>>(),
                mapped
                    .into_iter()
                    .map(|value| Ok(value.to_owned()))
                    .collect::<Vec<_>>()
            );
            let mut failed = argument.iter_strings(|_| None);
            if matches!(
                argument,
                Argument::WithValue(
                    _,
                    _,
                    ArgDisposition::Separated | ArgDisposition::CanBeConcatenated(_)
                )
            ) {
                assert_eq!(failed.next(), Some(Ok("-I".to_owned())));
            }
            assert_eq!(
                failed.next(),
                Some(Err(ArgToStringError::FailedPathTransform(path.clone())))
            );
            assert_eq!(failed.next(), None);
        }
    }

    #[test]
    fn normalization_preserves_which_empty_values_are_separated() {
        let empty_separated = Argument::WithValue(
            "-I",
            OsString::new(),
            ArgDisposition::CanBeConcatenated(None),
        );
        assert_eq!(
            empty_separated
                .normalize(NormalizedDisposition::Concatenated)
                .iter_os_strings()
                .collect_vec(),
            ovec!["-I", ""]
        );

        let empty_concatenated = Argument::WithValue(
            "--flag",
            OsString::new(),
            ArgDisposition::CanBeSeparated(Some(b'=')),
        );
        assert_eq!(
            empty_concatenated
                .normalize(NormalizedDisposition::Separated)
                .iter_os_strings()
                .collect_vec(),
            ovec!["--flag="]
        );

        let nonempty = Argument::WithValue(
            "-I",
            OsString::from("include"),
            ArgDisposition::CanBeConcatenated(None),
        );
        assert_eq!(
            nonempty
                .normalize(NormalizedDisposition::Concatenated)
                .iter_os_strings()
                .collect_vec(),
            ovec!["-Iinclude"]
        );
    }

    #[test]
    fn explicit_delimiter_is_preserved_for_empty_values() -> ArgParseResult<()> {
        let concatenated = take_arg!("-foo", OsString, Concatenated(b'='), Foo);
        let argument = concatenated.clone().process("-foo=", || None)?;
        assert_eq!(argument.iter_os_strings().collect_vec(), ovec!["-foo="]);
        let bare = concatenated.clone().process("-foo", || None)?;
        assert_eq!(bare.iter_os_strings().collect_vec(), ovec!["-foo"]);
        assert!(matches!(
            concatenated.process("-foobar", || None),
            Err(ArgParseError::Other(_))
        ));

        let optional_separation = take_arg!("-foo", OsString, CanBeSeparated(b'='), Foo);
        let argument = optional_separation.process("-foo=", || None)?;
        assert_eq!(argument.iter_os_strings().collect_vec(), ovec!["-foo="]);

        #[cfg(feature = "dist-client")]
        {
            assert_eq!(
                argument.iter_strings(|_| None).collect::<Vec<_>>(),
                vec![Ok("-foo=".to_owned())]
            );
            assert_eq!(
                bare.iter_strings(|_| None).collect::<Vec<_>>(),
                vec![Ok("-foo".to_owned())]
            );
            let empty_path = Argument::WithValue(
                "-I",
                PathBuf::new(),
                ArgDisposition::Concatenated(Some(b'=')),
            );
            assert_eq!(
                empty_path
                    .iter_strings(|_| Some(String::new()))
                    .collect::<Vec<_>>(),
                vec![Ok("-I=".to_owned())]
            );
        }

        let no_delimiter =
            take_arg!("-foo", OsString, Concatenated, Foo).process("-foo", || None)?;
        assert_eq!(no_delimiter.iter_os_strings().collect_vec(), ovec!["-foo"]);
        Ok(())
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn concatenated_argument_path_error_is_emitted_only_once() {
        let value = PathBuf::from("unmappable-header");
        for disposition in [
            ArgDisposition::Concatenated(Some(b'=')),
            ArgDisposition::CanBeSeparated(Some(b'=')),
        ] {
            let argument = Argument::WithValue("-I", value.clone(), disposition);
            let mut transformations = 0;
            let mut args = argument.iter_strings(|path| {
                transformations += 1;
                assert_eq!(path, Path::new("unmappable-header"));
                None
            });
            assert_eq!(
                args.next(),
                Some(Err(ArgToStringError::FailedPathTransform(value.clone())))
            );
            assert_eq!(args.next(), None);
            assert_eq!(args.next(), None);
            assert_eq!(transformations, 1);
        }
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn separated_argument_path_error_advances_past_value() {
        let argument = Argument::WithValue(
            "-I",
            PathBuf::from("unmappable-header"),
            ArgDisposition::Separated,
        );
        let mut args = argument.iter_strings(|_| None);
        assert_eq!(args.next(), Some(Ok("-I".to_owned())));
        assert_eq!(
            args.next(),
            Some(Err(ArgToStringError::FailedPathTransform(PathBuf::from(
                "unmappable-header",
            ))))
        );
        assert_eq!(args.next(), None);
    }

    #[cfg(unix)]
    #[test]
    fn test_arginfo_process_preserves_non_unicode_concatenated_value() {
        use std::os::unix::ffi::OsStringExt;

        let raw_value = OsString::from_vec(b"subdir/real=\xff.o".to_vec());
        let mut arg = OsString::from("-foo=");
        arg.push(&raw_value);

        let info = take_arg!("-foo", OsString, Concatenated(b'='), Foo);
        assert_eq!(
            info.process(&arg, || None).unwrap(),
            Argument::WithValue(
                "-foo",
                Foo(raw_value.clone()),
                ArgDisposition::Concatenated(Some(b'='))
            )
        );

        let info = take_arg!("-foo", OsString, CanBeSeparated(b'='), Foo);
        assert_eq!(
            info.process(&arg, || None).unwrap(),
            Argument::WithValue(
                "-foo",
                Foo(raw_value),
                ArgDisposition::CanBeSeparated(Some(b'='))
            )
        );
    }

    #[cfg(debug_assertions)]
    mod assert_tests {
        use super::*;

        #[test]
        #[should_panic(expected = "can't precede")]
        fn test_args_iter_unsorted() {
            static ARGS: [ArgInfo<ArgData>; 2] = [flag!("-foo", FooFlag), flag!("-bar", FooFlag)];
            ArgsIter::new(Vec::<OsString>::new().into_iter(), &ARGS[..]);
        }

        #[test]
        #[should_panic(expected = "can't precede")]
        fn test_args_iter_unsorted_2() {
            static ARGS: [ArgInfo<ArgData>; 2] = [flag!("-foo", FooFlag), flag!("-foo", FooFlag)];
            ArgsIter::new(Vec::<OsString>::new().into_iter(), &ARGS[..]);
        }

        #[test]
        fn test_args_iter_no_conflict() {
            static ARGS: [ArgInfo<ArgData>; 2] = [flag!("-foo", FooFlag), flag!("-fooz", FooFlag)];
            let parsed = ArgsIter::new(
                [OsString::from("-foo"), OsString::from("-fooz")].into_iter(),
                &ARGS[..],
            )
            .collect::<ArgParseResult<Vec<_>>>()
            .unwrap();
            assert_eq!(
                parsed,
                [arg!(Flag("-foo", FooFlag)), arg!(Flag("-fooz", FooFlag))]
            );
        }
    }
}
