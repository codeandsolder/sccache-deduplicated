//! rustc argument files, using the compiler's newline-delimited UTF-8 format.
//! Expansion is not recursive; arguments inside a file are pushed verbatim.
use crate::build_runtime::rust_response::{encode, needs_response_file};
use crate::errors::{Context, Result, bail};
use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::path::Path;

pub(super) fn plain_arguments(contents: &str) -> impl Iterator<Item = OsString> + '_ {
    contents.lines().map(OsString::from)
}

pub(super) fn expand(arguments: &[OsString], cwd: &Path) -> Result<Vec<OsString>> {
    expand_tracking(arguments, cwd, |_| {})
}

pub(super) fn expand_tracking(
    arguments: &[OsString],
    cwd: &Path,
    mut file_input: impl FnMut(&Path),
) -> Result<Vec<OsString>> {
    let mut expanded = Vec::new();
    let mut budget = super::response_files::ResponseBudget::default();
    let mut shell_argfiles = false;
    let mut unstable_next = false;
    let mut push = |arg: OsString, shell_argfiles: &mut bool| {
        let option = if unstable_next {
            unstable_next = false;
            arg.to_str()
        } else if arg == "-Z" {
            unstable_next = true;
            None
        } else {
            arg.to_str().and_then(|arg| arg.strip_prefix("-Z"))
        };
        if option == Some("shell-argfiles") {
            *shell_argfiles = true;
        }
        expanded.push(arg);
    };
    for argument in arguments {
        let Some(text) = argument.to_str() else {
            bail!("rustc arguments must be Unicode");
        };
        let Some(file) = text.strip_prefix('@') else {
            push(argument.clone(), &mut shell_argfiles);
            continue;
        };
        let (file, shell) = match file.strip_prefix("shell:") {
            Some(path) if shell_argfiles => (path, true),
            _ => (file, false),
        };
        let path = cwd.join(file);
        let contents = budget
            .read(&path)
            .with_context(|| format!("Failed to read Rust argument file {file}"))?;
        let contents = std::str::from_utf8(&contents)
            .with_context(|| format!("Invalid UTF-8 in Rust argument file {file}"))?;
        file_input(&path);
        if shell {
            let mut args = shlex::Shlex::new(contents);
            for arg in args.by_ref() {
                let arg = OsString::from(arg);
                budget.charge_argument(&arg)?;
                push(arg, &mut shell_argfiles);
            }
            anyhow::ensure!(!args.had_error, "Invalid shell-style Rust argument file");
        } else {
            for arg in plain_arguments(contents) {
                budget.charge_argument(&arg)?;
                push(arg, &mut shell_argfiles);
            }
        }
    }
    Ok(expanded)
}

/// Prepared expanded compiler argv. The directory owns the response files for
/// the entire compiler invocation, including its asynchronous wait.
pub(super) struct PreparedArguments<'a> {
    pub(super) args: Cow<'a, [OsString]>,
    directory: Option<tempfile::TempDir>,
}

impl From<PreparedArguments<'_>> for super::compiler_query::QueryArguments {
    fn from(prepared: PreparedArguments<'_>) -> Self {
        Self {
            args: prepared.args.into_owned(),
            scratch: prepared
                .directory
                .into_iter()
                .map(std::sync::Arc::new)
                .collect(),
        }
    }
}

impl PreparedArguments<'_> {
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn into_owned(self) -> PreparedArguments<'static> {
        PreparedArguments {
            args: Cow::Owned(self.args.into_owned()),
            directory: self.directory,
        }
    }

    pub(super) fn scratch_path(&self) -> Option<&Path> {
        self.directory.as_ref().map(tempfile::TempDir::path)
    }
}

fn windows_command_line_bound(executable: &Path, args: &[OsString]) -> usize {
    // Windows quotes/backslash escaping can double an argument's UTF-16
    // length. Include delimiters, argv[0] quoting and the terminal NUL.
    // Saturate instead of overflowing for untrusted argument lists.
    let bound = |arg: &OsStr| {
        arg.to_string_lossy()
            .encode_utf16()
            .count()
            .saturating_mul(2)
            .saturating_add(3)
    };
    args.iter().fold(
        bound(executable.as_os_str()).saturating_add(1),
        |length, arg| length.saturating_add(bound(arg)),
    )
}

pub(super) fn prepare<'a>(
    executable: &Path,
    arguments: &'a [OsString],
) -> Result<PreparedArguments<'a>> {
    prepare_for_platform(executable, arguments, cfg!(windows))
}

fn prepare_for_platform<'a>(
    executable: &Path,
    arguments: &'a [OsString],
    windows: bool,
) -> Result<PreparedArguments<'a>> {
    const WINDOWS_LIMIT: usize = 32_767;
    if !needs_response_file(arguments.iter().map(|arg| arg.as_encoded_bytes()))
        && (!windows || windows_command_line_bound(executable, arguments) < WINDOWS_LIMIT)
    {
        return Ok(PreparedArguments {
            args: Cow::Borrowed(arguments),
            directory: None,
        });
    }
    let directory = tempfile::Builder::new()
        .prefix("sccache-rust-args")
        .tempdir()?;
    let mut index = 0_usize;
    let prepared = encode(executable, arguments, |contents| {
        let path = directory.path().join(format!("{index}.args"));
        index += 1;
        std::fs::write(&path, contents)?;
        let mut at = OsString::from("@");
        at.push(path);
        Ok(at)
    })?;
    if windows && windows_command_line_bound(executable, &prepared) >= WINDOWS_LIMIT {
        bail!("Rust argument list cannot fit the Windows command line even using response files");
    }
    Ok(PreparedArguments {
        args: Cow::Owned(prepared),
        directory: Some(directory),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_file_roundtrip_preserves_arguments_and_file_lifetime() -> Result<()> {
        let arguments = [
            OsString::from(""),
            "  leading and trailing  ".into(),
            "--cfg=message=\"quotes and spaces\"".into(),
            "C:\\żółć folder\\src.rs".into(),
            "@literal".into(),
            "embedded\nnewline".into(),
            "ends-in-cr\r".into(),
            "last".into(),
        ];
        let prepared = prepare_for_platform(Path::new("rustc.exe"), &arguments, true)?;
        let directory = prepared
            .directory
            .as_ref()
            .context("missing argument directory")?
            .path()
            .to_owned();
        assert_eq!(expand(&prepared.args, Path::new("."))?, arguments);
        drop(prepared);
        assert!(!directory.exists());
        Ok(())
    }

    #[test]
    fn long_windows_command_uses_file_even_without_literal_at() -> Result<()> {
        let arguments = (0..600)
            .map(|index| OsString::from(format!("--cfg=very_long_flag_{index}_{}", "a".repeat(80))))
            .collect::<Vec<_>>();
        let prepared = prepare_for_platform(Path::new("rustc.exe"), &arguments, true)?;
        assert_eq!(prepared.args.len(), 1);
        assert_eq!(expand(&prepared.args, Path::new("."))?, arguments);
        Ok(())
    }

    #[test]
    fn large_linux_argv_and_clippy_controls_share_lossless_response_encoding() -> Result<()> {
        let arguments = (0..19_093)
            .map(|index| OsString::from(format!("--cfg=CONFIG_{index}")))
            .collect::<Vec<_>>();
        let prepared = prepare_for_platform(Path::new("rustc"), &arguments, false)?;
        assert_eq!(prepared.args.len(), 1);
        assert_eq!(expand(&prepared.args, Path::new("."))?, arguments);
        let mut clippy = vec![OsString::from("--cap-lints"), "allow".into()];
        clippy.extend(arguments);
        clippy.extend([
            "--force-warn=clippy::unwrap_used".into(),
            "--sccache-clippy-metadata".into(),
            "/metadata.json".into(),
            "--rustc".into(),
        ]);
        let prepared = prepare_for_platform(Path::new("sccache-clippy-driver"), &clippy, false)?;
        assert!(prepared.args.iter().any(|arg| arg == "--rustc"));
        assert!(
            prepared
                .args
                .iter()
                .any(|arg| arg == "--force-warn=clippy::unwrap_used")
        );
        assert!(
            prepared
                .args
                .windows(2)
                .any(|args| args == [OsStr::new("--cap-lints"), OsStr::new("allow")])
        );
        assert!(prepared.args.windows(2).any(|args| args
            == [
                OsStr::new("--sccache-clippy-metadata"),
                OsStr::new("/metadata.json")
            ]));
        assert_eq!(expand(&prepared.args, Path::new("."))?, clippy);
        Ok(())
    }

    #[test]
    fn expansion_is_not_recursive_and_matches_rustc_shell_option_order() -> Result<()> {
        let temp = tempfile::tempdir()?;
        std::fs::write(
            temp.path().join("plain"),
            "  padded  \n\n@missing\n-Z\nshell-argfiles\n",
        )?;
        std::fs::write(
            temp.path().join("shell-args"),
            "'two words' \"quotes\" @not-expanded",
        )?;
        let args = ["@plain".into(), "@shell:shell-args".into()];
        assert_eq!(
            expand(&args, temp.path())?,
            [
                "  padded  ",
                "",
                "@missing",
                "-Z",
                "shell-argfiles",
                "two words",
                "quotes",
                "@not-expanded"
            ]
            .map(OsString::from)
        );
        assert!(expand(&["@missing".into()], temp.path()).is_err());
        Ok(())
    }
}
