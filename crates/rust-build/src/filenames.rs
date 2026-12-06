//! Compiler-derived output names and frontend ownership of the action topology.
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    path::{Component, Path},
};

pub const PROBE_NAME: &str = "sccache_probe";
pub const PROBE_TAG: &str = "sccache_tag";
const PROBE_STEM: &str = "sccache_probe-sccache_tag";

/// Literal platform-specific affixes around the crate name and optional tag.
#[derive(Debug, PartialEq, Eq)]
pub struct FilenamePattern {
    prefix: String,
    suffix: String,
}

impl FilenamePattern {
    pub fn parse(filename: &str) -> Result<Self> {
        let mut components = Path::new(filename).components();
        ensure!(
            matches!(components.next(), Some(Component::Normal(_)))
                && components.next().is_none()
                && !filename.contains(['/', '\\', '\0']),
            "invalid compiler output filename {filename:?}"
        );
        let (prefix, suffix) = filename
            .split_once(PROBE_STEM)
            .context("compiler output does not contain the probed crate name and tag")?;
        ensure!(
            !suffix.contains(PROBE_STEM),
            "ambiguous compiler filename {filename:?}"
        );
        Ok(Self {
            prefix: prefix.to_owned(),
            suffix: suffix.to_owned(),
        })
    }

    pub fn render(&self, name: &str, tag: Option<&str>) -> String {
        let mut result = String::with_capacity(
            self.prefix.len() + name.len() + tag.map_or(0, |tag| 1 + tag.len()) + self.suffix.len(),
        );
        result.push_str(&self.prefix);
        result.push_str(name);
        if let Some(tag) = tag {
            result.push('-');
            result.push_str(tag);
        }
        result.push_str(&self.suffix);
        result
    }
}

/// A Cargo target name is rendered as an artifact component and as a Rust
/// crate name (with hyphens normalized to underscores). Check this before
/// any concrete output paths are constructed, including metadata-only jobs.
pub fn validate_target_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name
                .chars()
                .all(|ch| ch == '_' || ch == '-' || ch.is_alphanumeric()),
        "invalid Rust target name {name:?}"
    );
    Ok(())
}

fn owned_long(option: &str) -> bool {
    matches!(
        option,
        "--crate-name"
            | "--crate-type"
            | "--edition"
            | "--emit"
            | "--out-dir"
            | "--target"
            | "--sysroot"
            | "--test"
            | "--print"
            | "--error-format"
            | "--json"
            | "--help"
            | "--version"
            | "--explain"
            | "--"
    )
}

fn owned_codegen(option: &str) -> bool {
    matches!(
        option.replace('_', "-").as_str(),
        "metadata" | "extra-filename" | "incremental" | "help"
    )
}

fn owned_unstable(option: &str) -> bool {
    matches!(
        option.replace('_', "-").as_str(),
        "no-codegen"
            | "no-link"
            | "link-only"
            | "no-analysis"
            | "parse-crate-root-only"
            | "unpretty"
            | "ls"
            | "help"
    )
}

fn option_value<'a>(
    inline: Option<&'a str>,
    args: &mut std::slice::Iter<'a, OsString>,
) -> Result<&'a str> {
    match inline {
        Some(value) => Ok(value),
        None => args
            .next()
            .context("missing compiler option value")?
            .to_str()
            .context("native compiler option is not UTF-8"),
    }
}

fn validate_group(value: &str, codegen: bool) -> Result<()> {
    let key = value.split_once('=').map_or(value, |(key, _)| key);
    ensure!(
        !(if codegen {
            owned_codegen(key)
        } else {
            owned_unstable(key)
        }),
        "native build owns compiler option {value}"
    );
    Ok(())
}

fn long_value(option: &str) -> bool {
    matches!(
        option,
        "--allow"
            | "--warn"
            | "--deny"
            | "--forbid"
            | "--force-warn"
            | "--cap-lints"
            | "--cfg"
            | "--check-cfg"
            | "--extern"
            | "--color"
            | "--diagnostic-width"
            | "--remap-path-prefix"
            | "--remap-path-scope"
    )
}

fn validate_long<'a>(arg: &'a str, args: &mut std::slice::Iter<'a, OsString>) -> Result<()> {
    let (option, inline) = arg
        .split_once('=')
        .map_or((arg, None), |(key, value)| (key, Some(value)));
    ensure!(
        !owned_long(option),
        "native build owns compiler option {arg}"
    );
    if option == "--codegen" {
        validate_group(option_value(inline, args)?, true)?;
    } else if long_value(option) {
        option_value(inline, args)?;
    }
    Ok(())
}

fn validate_short<'a>(arg: &'a str, args: &mut std::slice::Iter<'a, OsString>) -> Result<()> {
    // Rustc accepts getopts short-option clusters, including a value-taking
    // option after any number of switches (e.g. -gCextra-filename=...).
    for (offset, option) in arg.char_indices() {
        ensure!(
            !matches!(option, 'o' | 'V' | 'h'),
            "native build owns compiler option -{option}"
        );
        if matches!(option, 'C' | 'Z' | 'L' | 'l' | 'A' | 'W' | 'D' | 'F') {
            let rest = &arg[offset + option.len_utf8()..];
            let value = option_value((!rest.is_empty()).then_some(rest), args)?;
            if matches!(option, 'C' | 'Z') {
                validate_group(value, option == 'C')?;
            }
            break;
        }
    }
    Ok(())
}

/// Caller flags may tune code generation, but may not redefine the frontend's
/// selected actions, artifact names or compiler result protocol.
pub fn validate_compiler_flags(flags: &[OsString]) -> Result<()> {
    // Rustc expands response files before parsing options, including values.
    ensure!(
        !flags
            .iter()
            .any(|arg| arg.as_encoded_bytes().starts_with(b"@")),
        "response files are not permitted in native compiler flags"
    );
    let mut args = flags.iter();
    while let Some(arg) = args.next() {
        let arg = arg.to_str().context("native compiler flag is not UTF-8")?;
        if arg.starts_with("--") {
            validate_long(arg, &mut args)?;
        } else if let Some(short) = arg.strip_prefix('-') {
            validate_short(short, &mut args)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oracle(
        rustc: &Path,
        target: &str,
        types: &[String],
        harness: bool,
        name: &str,
        tag: Option<&str>,
    ) -> Result<Vec<String>> {
        let mut command = std::process::Command::new(rustc);
        command.args([
            "--print=file-names",
            "--crate-name",
            name,
            "--crate-type",
            &types.join(","),
            "--target",
            target,
        ]);
        if harness {
            command.arg("--test");
        }
        if let Some(tag) = tag {
            command.arg("-C").arg(format!("extra-filename=-{tag}"));
        }
        let result = command
            .arg("-")
            .stdin(std::process::Stdio::null())
            .output()?;
        ensure!(
            result.status.success(),
            "rustc oracle: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(String::from_utf8(result.stdout)?
            .lines()
            .map(str::to_owned)
            .collect())
    }

    #[test]
    fn compiler_patterns_match_exact_names_across_targets() -> Result<()> {
        use crate::{Settings, Toolchain};
        let cwd = tempfile::tempdir()?;
        let settings = Settings::default();
        for (target, types, harness) in [
            (
                "x86_64-unknown-linux-gnu",
                "rlib,staticlib,cdylib,dylib,bin",
                false,
            ),
            ("x86_64-pc-windows-msvc", "rlib,staticlib,cdylib,bin", false),
            ("x86_64-apple-darwin", "rlib,staticlib,cdylib,bin", false),
            ("wasm32-unknown-unknown", "rlib,cdylib", false),
            ("x86_64-unknown-linux-gnu", "bin", true),
            ("x86_64-unknown-linux-gnu", "proc-macro", false),
        ] {
            let toolchain = Toolchain::discover(
                cwd.path(),
                None,
                None,
                Some(std::ffi::OsStr::new(target)),
                false,
                false,
                &settings,
            )?;
            let types = types.split(',').map(str::to_owned).collect::<Vec<_>>();
            let patterns = toolchain.filenames(&types, false, harness, &settings)?;
            ensure!(!patterns.is_empty(), "missing filename patterns");
            for name in ["sccache_tag", "sccache_probe", "ordinary_name"] {
                for tag in [None, Some("deadbeef")] {
                    let expected = oracle(&toolchain.rustc, target, &types, harness, name, tag)?;
                    let actual = patterns
                        .iter()
                        .map(|pattern| pattern.render(name, tag))
                        .collect::<Vec<_>>();
                    assert_eq!(actual, expected, "{target} {types:?} {name} {tag:?}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn target_name_validation_matches_rustc_crate_names() -> Result<()> {
        let cwd = tempfile::tempdir()?;
        let rustc = crate::settings::tool("rustc", None, None, cwd.path())?;
        for name in [
            "sccache-tag",
            "123hello",
            "éclair",
            "a²",
            "Ⓐ",
            "_",
            "-abc",
            "../escaped",
            "foo/bar",
            "foo.bar",
            "foo:bar",
            "foo bar",
            "foo\\bar",
            "",
            "a\u{301}",
            "a💩",
        ] {
            let crate_name = name.replace('-', "_");
            let result = std::process::Command::new(&rustc)
                .args([
                    "--print=file-names",
                    "--crate-name",
                    &crate_name,
                    "--crate-type",
                    "bin",
                    "-",
                ])
                .stdin(std::process::Stdio::null())
                .output()?;
            assert_eq!(
                validate_target_name(name).is_ok(),
                result.status.success(),
                "{name:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn patterns_render_name_and_tag_once() -> Result<()> {
        for (probe, expected) in [
            (
                "libsccache_probe-sccache_tag.rlib",
                "libsccache_tag-abc.rlib",
            ),
            ("sccache_probe-sccache_tag.dll", "sccache_tag-abc.dll"),
            (
                "sccache_tag_sccache_probe-sccache_tag.a",
                "sccache_tag_sccache_tag-abc.a",
            ),
        ] {
            let pattern = FilenamePattern::parse(probe)?;
            assert_eq!(pattern.render("sccache_tag", Some("abc")), expected);
        }
        for invalid in [
            "no-marker",
            "../sccache_probe-sccache_tag",
            "sccache_probe-sccache_tag/something",
            "sccache_probe-sccache_tag.sccache_probe-sccache_tag",
        ] {
            assert!(FilenamePattern::parse(invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn caller_cannot_override_frontend_owned_options() -> Result<()> {
        for flags in [
            vec!["-C", "extra-filename=x"],
            vec!["-Cextra_filename=x"],
            vec!["-gCextra-filename=x"],
            vec!["-vV"],
            vec!["-gofoo"],
            vec!["--codegen=metadata=x"],
            vec!["--codegen", "incremental=/tmp"],
            vec!["--emit=metadata"],
            vec!["--out-dir", "foo"],
            vec!["-ofoo"],
            vec!["--target=x"],
            vec!["--crate-name=x"],
            vec!["--crate-type", "bin"],
            vec!["-Zno_link"],
            vec!["-Z", "no-codegen"],
            vec!["@flags"],
            vec!["--"],
        ] {
            assert!(
                validate_compiler_flags(&flags.into_iter().map(OsString::from).collect::<Vec<_>>())
                    .is_err()
            );
        }
        validate_compiler_flags(
            &[
                "-C",
                "link-arg=-o",
                "--cfg",
                "test_mode",
                "-gCtarget-cpu=native",
                "-L",
                "-output-path",
                "-Dwarnings",
            ]
            .map(OsString::from),
        )?;
        Ok(())
    }
}
