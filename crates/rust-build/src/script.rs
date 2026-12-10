//! Build-script output is an ordered protocol; link arguments must not be
//! sorted or deduplicated because the native linker's order is significant.
use crate::{Manifest, Target, TargetKind};
use anyhow::{Context, Result, bail, ensure};
use cargo_util_schemas::manifest::RustVersion;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read},
    path::PathBuf,
};

#[derive(Debug, Clone)]
pub enum LinkScope {
    All,
    Binary(String),
    Binaries,
    Tests,
    Examples,
    Benches,
    Cdylib,
}

impl LinkScope {
    pub(crate) fn applies_to(&self, target: &Target, test: bool) -> bool {
        match self {
            Self::All => true,
            Self::Binary(name) => target.kind == TargetKind::Binary && &target.name == name,
            Self::Binaries => target.kind == TargetKind::Binary,
            Self::Tests => target.kind == TargetKind::Test,
            Self::Examples => {
                target.kind == TargetKind::Example
                    && target.crate_types.iter().any(|kind| kind == "bin")
            }
            Self::Benches => target.kind == TargetKind::Bench,
            Self::Cdylib => !test && target.crate_types.iter().any(|kind| kind == "cdylib"),
        }
    }

    fn declared_by(&self, targets: &[Target]) -> bool {
        match self {
            Self::All => true,
            // Cargo checks the existence of any example declaration, but
            // applies the argument only to executable examples.
            Self::Examples => targets
                .iter()
                .any(|target| target.kind == TargetKind::Example),
            _ => targets.iter().any(|target| self.applies_to(target, false)),
        }
    }

    fn directive(key: &str) -> Option<Self> {
        Some(match key {
            "rustc-link-arg" => Self::All,
            "rustc-link-arg-bins" => Self::Binaries,
            "rustc-link-arg-tests" => Self::Tests,
            "rustc-link-arg-examples" => Self::Examples,
            "rustc-link-arg-benches" => Self::Benches,
            "rustc-link-arg-cdylib" | "rustc-cdylib-link-arg" => Self::Cdylib,
            _ => return None,
        })
    }
}

fn config_string(value: &toml::Value) -> Result<&str> {
    let value = value.as_str().context("expected a string")?;
    ensure!(!value.contains('\0'), "NUL in build script override value");
    Ok(value)
}

fn config_strings(value: &toml::Value, mut insert: impl FnMut(String)) -> Result<()> {
    for value in value.as_array().context("expected an array of strings")? {
        insert(config_string(value)?.to_owned());
    }
    Ok(())
}

/// Policy owned by the native planner, not by build-script output.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScriptPolicy {
    msrv: Option<RustVersion>,
    allow_bootstrap_warning: bool,
}

impl ScriptPolicy {
    /// Derive the script policy from the actual package and selected compiler.
    /// # Errors
    /// Invalid minimum Rust version declaration.
    pub fn for_package(
        manifest: &Manifest,
        release: &semver::Version,
        bootstrap: Option<&std::ffi::OsStr>,
    ) -> Result<Self> {
        let msrv = manifest
            .package
            .metadata
            .get("rust-version")
            .map(|value| value.parse::<RustVersion>())
            .transpose()
            .context("invalid package rust-version")?;
        // Native builds have no Cargo executable. Use the selected Rust
        // toolchain channel and the caller-owned bootstrap policy instead.
        let allow_bootstrap_warning = matches!(release.pre.as_str(), "nightly" | "dev")
            || bootstrap.is_some_and(|value| {
                value == "1"
                    || value.to_str().is_some_and(|value| {
                        manifest
                            .targets
                            .iter()
                            .filter(|target| target.kind == TargetKind::Library)
                            .any(|target| {
                                let name = target.name.replace('-', "_");
                                value.split(',').any(|allowed| allowed == name)
                            })
                    })
            });
        Ok(Self {
            msrv,
            allow_bootstrap_warning,
        })
    }
}

#[derive(Debug, Clone)]
pub enum ScriptDiagnostic {
    Warning(String),
    Error(String),
}

#[derive(Debug, Default, Clone)]
pub struct ScriptOutput {
    pub env: BTreeMap<String, String>,
    pub metadata: BTreeMap<String, String>,
    pub cfg: Vec<String>,
    pub check_cfg: Vec<String>,
    pub links: Vec<LinkDirective>,
    pub diagnostics: Vec<ScriptDiagnostic>,
    pub tracked_paths: Vec<PathBuf>,
    pub tracked_env: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum LinkDirective {
    Search(String),
    Library(String),
    Argument(LinkScope, String),
}

impl ScriptOutput {
    /// Read the captured build-script directives.
    ///
    /// # Errors
    /// Unreadable output or malformed directives.
    pub fn read(reader: impl Read, policy: ScriptPolicy) -> Result<Self> {
        Self::parse_reader(BufReader::new(reader), policy)
    }

    /// Parse ordered build-script directives and dependency metadata.
    ///
    /// # Errors
    /// Invalid recognized directive syntax or values.
    pub fn parse(bytes: &[u8], policy: ScriptPolicy) -> Result<Self> {
        Self::parse_reader(bytes, policy)
    }

    fn parse_reader(mut reader: impl BufRead, policy: ScriptPolicy) -> Result<Self> {
        let mut output = Self::default();
        let mut line = Vec::new();
        while let Some(modern) = read_directive(&mut reader, &mut line)? {
            // Cargo ignores the entire line when its UTF-8 is invalid,
            // including lines that otherwise look like directives.
            if let Ok(line) = std::str::from_utf8(&line) {
                if modern && let Some(msrv) = policy.msrv {
                    ensure!(
                        RustVersion::new(1, 77, 0).is_compatible_with(&msrv.to_partial()),
                        "cargo:: directives require a minimum Rust version of 1.77; package declares {msrv}"
                    );
                }
                output.directive(line.trim_end(), modern, policy)?;
            }
        }
        Ok(output)
    }

    pub(crate) fn validate_link_targets(&mut self, targets: &[Target]) -> Result<()> {
        for directive in &self.links {
            if let LinkDirective::Argument(scope, _) = directive
                && !scope.declared_by(targets)
            {
                if matches!(scope, LinkScope::Cdylib) {
                    // Cargo also propagates cdylib directives from linkable
                    // dependencies, even when they have no cdylib target.
                    self.diagnostics.push(ScriptDiagnostic::Warning(
                        "rustc-link-arg-cdylib specified without a cdylib target".into(),
                    ));
                } else {
                    bail!("build script link argument has no matching target: {scope:?}");
                }
            }
        }
        Ok(())
    }

    fn link_flags(&mut self, value: &str) -> Result<()> {
        let mut flags = value.split_whitespace();
        while let Some(flag) = flags.next() {
            let (key, value) = if flag == "-l" || flag == "-L" {
                (flag, flags.next().context("missing rustc-flags value")?)
            } else {
                ensure!(
                    flag.len() > 2 && flag.is_char_boundary(2),
                    "invalid rustc-flags"
                );
                flag.split_at(2)
            };
            match key {
                "-l" => self.links.push(LinkDirective::Library(value.into())),
                "-L" => self.links.push(LinkDirective::Search(value.into())),
                _ => bail!("unsupported rustc-flags option {key}"),
            }
        }
        Ok(())
    }

    /// The static result of an explicit target/links configuration. Unlike
    /// rerun-if hints, this replaces execution by definition.
    pub(crate) fn from_override(table: &toml::Table) -> Result<Self> {
        let mut output = Self::default();
        // Configuration has no emitted directive order. Sort keys and retain
        // array order, independent of the TOML map's implementation.
        let ordered: BTreeMap<_, _> = table.iter().collect();
        for (key, value) in ordered {
            output
                .override_field(key, value)
                .with_context(|| format!("invalid build script override {key}"))?;
        }
        Ok(output)
    }

    fn override_field(&mut self, key: &str, value: &toml::Value) -> Result<()> {
        match key {
            "rustc-flags" => self.link_flags(config_string(value)?)?,
            "rustc-link-search" => {
                config_strings(value, |value| self.links.push(LinkDirective::Search(value)))?;
            }
            "rustc-link-lib" => config_strings(value, |value| {
                self.links.push(LinkDirective::Library(value));
            })?,
            "rustc-cfg" => config_strings(value, |value| self.cfg.push(value))?,
            "rustc-check-cfg" => config_strings(value, |value| self.check_cfg.push(value))?,
            "rustc-env" => {
                for (name, value) in value.as_table().context("expected environment table")? {
                    ensure!(
                        !name.is_empty() && !name.contains(['=', '\0']),
                        "invalid build script variable"
                    );
                    self.env
                        .insert(name.clone(), config_string(value)?.to_owned());
                }
            }
            "warning" | "rerun-if-changed" | "rerun-if-env-changed" => {
                bail!("{key} is not supported in a build script override")
            }
            _ => {
                if let Some(scope) = LinkScope::directive(key) {
                    config_strings(value, |value| {
                        self.links
                            .push(LinkDirective::Argument(scope.clone(), value));
                    })?;
                } else {
                    self.metadata
                        .insert(key.to_owned(), config_string(value)?.to_owned());
                }
            }
        }
        Ok(())
    }

    fn directive(&mut self, line: &str, modern: bool, policy: ScriptPolicy) -> Result<()> {
        let (key, value) = line
            .split_once('=')
            .context("build script directive lacks '='")?;
        // Cargo reserves only the legacy directives that existed before
        // cargo::KEY=VALUE. The newer metadata and error names in cargo:
        // syntax are ordinary dependency metadata, not instructions.
        if !modern && matches!(key, "metadata" | "error") {
            self.metadata.insert(key.into(), value.into());
            return Ok(());
        }
        if let Some(scope) = LinkScope::directive(key) {
            self.links
                .push(LinkDirective::Argument(scope, value.into()));
            return Ok(());
        }
        match key {
            "rustc-env" | "metadata" => {
                let (name, value) = value
                    .split_once('=')
                    .context("build script key/value directive lacks '='")?;
                ensure!(
                    !name.is_empty() && !name.contains('\0'),
                    "invalid build script variable"
                );
                if key == "rustc-env" {
                    if name == "RUSTC_BOOTSTRAP" {
                        // Only the caller controls this compiler setting.
                        // Cargo ignores the directive with a warning when
                        // bootstrap is already allowed, otherwise errors.
                        ensure!(
                            policy.allow_bootstrap_warning,
                            "build script cannot set RUSTC_BOOTSTRAP={value}; set it in the invoking build instead"
                        );
                        self.diagnostics.push(ScriptDiagnostic::Warning(format!(
                            "build script cannot set RUSTC_BOOTSTRAP={value}; directive ignored"
                        )));
                    } else {
                        ensure!(
                            !value.contains('\0'),
                            "NUL in build script environment value"
                        );
                        self.env.insert(name.into(), value.into());
                    }
                } else {
                    self.metadata.insert(name.into(), value.into());
                }
            }
            "rustc-cfg" => self.cfg.push(value.into()),
            "rustc-check-cfg" => self.check_cfg.push(value.into()),
            "rustc-link-search" => self.links.push(LinkDirective::Search(value.into())),
            "rustc-link-lib" => self.links.push(LinkDirective::Library(value.into())),
            "rustc-link-arg-bin" => {
                let (name, arg) = value
                    .split_once('=')
                    .context("missing link argument for binary")?;
                self.links.push(LinkDirective::Argument(
                    LinkScope::Binary(name.into()),
                    arg.into(),
                ));
            }
            "rustc-flags" => self.link_flags(value)?,
            "warning" => self
                .diagnostics
                .push(ScriptDiagnostic::Warning(value.into())),
            "error" => self.diagnostics.push(ScriptDiagnostic::Error(value.into())),
            "rerun-if-changed" => self.tracked_paths.push(PathBuf::from(value)),
            "rerun-if-env-changed" => self.tracked_env.push(value.into()),
            _ if !modern => {
                self.metadata.insert(key.into(), value.into());
            }
            _ => bail!("unknown build script directive {key}"),
        }
        Ok(())
    }
}

// Cargo trims Unicode whitespace before recognizing a directive. Scan
// padding in place and decode only one non-ASCII scalar at a time, so even
// an arbitrarily long ordinary diagnostic or whitespace-only line requires
// no line-sized allocation.
fn seek_directive_start(reader: &mut impl BufRead) -> Result<bool> {
    loop {
        let bytes = reader.fill_buf()?;
        let Some(&first) = bytes.first() else {
            return Ok(false);
        };
        let padding = bytes
            .iter()
            .take_while(|&&byte| byte.is_ascii() && char::from(byte).is_whitespace())
            .count();
        if padding != 0 {
            reader.consume(padding);
            continue;
        }
        if first.is_ascii() {
            return Ok(true);
        }
        if !consume_unicode_padding(reader, first)? {
            // A non-whitespace scalar or invalid UTF-8 before the prefix
            // makes this an ordinary line. Do not retain it.
            reader.skip_until(b'\n')?;
        }
    }
}

fn consume_unicode_padding(reader: &mut impl BufRead, first: u8) -> Result<bool> {
    let width = match first {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return Ok(false),
    };
    let mut encoded = [0; 4];
    encoded[0] = first;
    reader.consume(1);
    for slot in &mut encoded[1..width] {
        let Some(&byte) = reader.fill_buf()?.first() else {
            return Ok(false);
        };
        if byte & 0xc0 != 0x80 {
            // Leave an invalid continuation (particularly LF) unread, so
            // skipping this line cannot consume the next valid directive.
            return Ok(false);
        }
        *slot = byte;
        reader.consume(1);
    }
    Ok(std::str::from_utf8(&encoded[..width])
        .is_ok_and(|text| text.chars().all(char::is_whitespace)))
}

// The only retained line is a directive. Ordinary diagnostics can be very
// large, even without line breaks; skip them directly from the reader buffer.
fn read_directive(reader: &mut impl BufRead, line: &mut Vec<u8>) -> Result<Option<bool>> {
    while seek_directive_start(reader)? {
        let mut prefix = b"cargo:".as_slice();
        while !prefix.is_empty() {
            let bytes = reader.fill_buf()?;
            if bytes.is_empty() {
                return Ok(None);
            }
            let count = bytes.len().min(prefix.len());
            if bytes[..count] != prefix[..count] {
                reader.skip_until(b'\n')?;
                break;
            }
            reader.consume(count);
            prefix = &prefix[count..];
        }
        if !prefix.is_empty() {
            continue;
        }
        let modern = reader.fill_buf()?.first() == Some(&b':');
        if modern {
            reader.consume(1);
        }
        line.clear();
        reader.read_until(b'\n', line)?;
        return Ok(Some(modern));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(bytes: &[u8]) -> Result<ScriptOutput> {
        ScriptOutput::parse(bytes, ScriptPolicy::default())
    }
    #[test]
    fn configured_result_parses_all_link_scopes_and_preserves_array_order() -> Result<()> {
        let table = toml::from_str(
            r#"
rustc-link-search = ["first", "second"]
rustc-flags = "-L flags -l flaglib"
rustc-link-lib = ["a", "b", "a"]
rustc-cfg = ['feature="x"']
rustc-check-cfg = ['cfg(feature, values("x"))']
rustc-env = { TOKEN = "line\nvalue" }
rustc-link-arg = ["all"]
rustc-link-arg-bins = ["bin"]
rustc-link-arg-tests = ["test"]
rustc-link-arg-examples = ["example"]
rustc-link-arg-benches = ["bench"]
rustc-cdylib-link-arg = ["cdylib"]
rustc-link-arg-cdylib = ["cdylib-alias"]
token = "metadata"
"#,
        )?;
        let result = ScriptOutput::from_override(&table)?;
        assert_eq!(result.env["TOKEN"], "line\nvalue");
        assert_eq!(result.metadata["token"], "metadata");
        assert_eq!(result.cfg, ["feature=\"x\""]);
        assert_eq!(result.check_cfg, ["cfg(feature, values(\"x\"))"]);
        let links = result
            .links
            .iter()
            .filter_map(|directive| match directive {
                LinkDirective::Library(value) => Some(value.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let search = result
            .links
            .iter()
            .filter_map(|directive| match directive {
                LinkDirective::Search(value) => Some(value.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(links, ["flaglib", "a", "b", "a"]);
        assert_eq!(search, ["flags", "first", "second"]);
        assert_eq!(
            result
                .links
                .iter()
                .filter(|directive| matches!(directive, LinkDirective::Argument(_, _)))
                .count(),
            7
        );
        for (key, value) in [
            ("rustc-link-lib", "1"),
            ("rustc-cfg", "[1]"),
            ("rustc-env", "{ TOKEN = 1 }"),
            ("rustc-flags", "'-C opt-level=3'"),
            ("rustc-link-arg", "'invalid scalar'"),
            ("token", "true"),
            ("warning", "'unsupported'"),
            ("rerun-if-changed", "['path']"),
            ("rerun-if-env-changed", "['ENV']"),
        ] {
            let config = toml::from_str(&format!("{key} = {value}"))?;
            assert!(ScriptOutput::from_override(&config).is_err(), "{key}");
        }
        Ok(())
    }

    #[test]
    fn ordinary_output_is_not_accumulated_in_directive_buffer() -> Result<()> {
        let mut bytes = vec![b'x'; 1024 * 1024];
        bytes.extend_from_slice(b"\ncarg\ncargo::rustc-env=X=1\ncar");
        let mut reader = BufReader::with_capacity(3, bytes.as_slice());
        let mut line = Vec::new();
        assert_eq!(read_directive(&mut reader, &mut line)?, Some(true));
        assert_eq!(line, b"rustc-env=X=1\n");
        assert!(line.capacity() < 128);
        assert_eq!(read_directive(&mut reader, &mut line)?, None);
        assert!(parse(b"cargo:").is_err());
        assert!(parse(b"cargo::").is_err());
        Ok(())
    }

    #[test]
    fn streaming_reader_handles_partial_lines_and_non_utf8_logs() -> Result<()> {
        let bytes = b"\xff ordinary\r\ncargo::rustc-env=TOKEN=a=b\r\ncargo:root=/some/path\ncargo::rustc-link-lib=foo\ncargo::rustc-link-search=native=/a\ncargo::rustc-link-lib=bar";
        for capacity in 1..=16 {
            let result = ScriptOutput::parse_reader(
                BufReader::with_capacity(capacity, bytes.as_slice()),
                ScriptPolicy::default(),
            )?;
            assert_eq!(result.env["TOKEN"], "a=b");
            assert_eq!(result.metadata["root"], "/some/path");
            assert!(
                matches!(result.links.as_slice(), [LinkDirective::Library(a), LinkDirective::Search(b), LinkDirective::Library(c)] if a == "foo" && b == "native=/a" && c == "bar")
            );
        }
        assert!(parse(b"cargo::rustc-env=TOKEN=\xff")?.env.is_empty());
        Ok(())
    }

    #[test]
    fn directive_syntax_matches_cargo_trimming_and_legacy_metadata() -> Result<()> {
        // Cargo 1.102.0 (39eba940b) trims each UTF-8 line, ignores
        // malformed UTF-8, and reserves error/metadata only in cargo::.
        let mut bytes = "\t\u{2003}\u{a0}cargo::rustc-env=TOKEN=  keep leading \u{2002}\r\n"
            .as_bytes()
            .to_vec();
        bytes.extend_from_slice(b"cargo:metadata=legacy=value\ncargo:error=ordinary metadata\n");
        bytes.extend_from_slice(b"cargo::metadata=modern=a=b\n");
        bytes.extend_from_slice(b"cargo::rustc-env=BAD=\xff\n\xe2\ncargo::rustc-env=AFTER=ok\n");
        for capacity in 1..=16 {
            let result = ScriptOutput::parse_reader(
                BufReader::with_capacity(capacity, bytes.as_slice()),
                ScriptPolicy::default(),
            )?;
            assert_eq!(result.env["TOKEN"], "  keep leading");
            assert_eq!(result.env["AFTER"], "ok");
            assert!(!result.env.contains_key("BAD"));
            assert_eq!(result.metadata["metadata"], "legacy=value");
            assert_eq!(result.metadata["error"], "ordinary metadata");
            assert_eq!(result.metadata["modern"], "a=b");
        }
        assert!(
            matches!(parse(b"cargo::error=broken")?.diagnostics.as_slice(),
            [ScriptDiagnostic::Error(message)] if message == "broken")
        );
        assert!(parse(b"cargo::unknown=broken").is_err());
        Ok(())
    }

    #[test]
    fn script_policy_uses_package_library_name_and_caller_compiler_channel() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        std::fs::create_dir(root.join("src"))?;
        std::fs::write(root.join("src/lib.rs"), "")?;
        std::fs::write(
            root.join("Cargo.toml"),
            r#"
[package]
name = "script-policy"
version = "0.1.0"
edition = "2021"
rust-version = "1.77"
[lib]
name = "actual_library"
"#,
        )?;
        let workspace = crate::Workspace::discover(&root.join("Cargo.toml"))?;
        let package = workspace.package(&root)?;
        let stable = semver::Version::parse("1.99.0")?;
        let nightly = semver::Version::parse("1.99.0-nightly")?;
        let directive = b"cargo::rustc-env=RUSTC_BOOTSTRAP=0";
        for (compiler, bootstrap, accepted) in [
            (&stable, None, false),
            (&stable, Some("script_policy"), false),
            (&stable, Some("actual_library_extra"), false),
            (&stable, Some("other,actual_library"), true),
            (&stable, Some("1"), true),
            (&nightly, None, true),
        ] {
            let policy =
                ScriptPolicy::for_package(&package, compiler, bootstrap.map(std::ffi::OsStr::new))?;
            let result = ScriptOutput::parse(directive, policy);
            if accepted {
                let output = result?;
                assert!(!output.env.contains_key("RUSTC_BOOTSTRAP"));
                assert!(matches!(
                    output.diagnostics.as_slice(),
                    [ScriptDiagnostic::Warning(_)]
                ));
            } else {
                assert!(result.is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn script_policy_validates_msrv_and_never_adopts_emitted_bootstrap() -> Result<()> {
        let old = ScriptPolicy {
            msrv: Some("1.76".parse()?),
            ..ScriptPolicy::default()
        };
        let modern = ScriptPolicy {
            msrv: Some("1.77".parse()?),
            ..ScriptPolicy::default()
        };
        assert!(ScriptOutput::parse(b"cargo::rustc-env=X=1", old).is_err());
        assert_eq!(
            ScriptOutput::parse(b"cargo:rustc-env=X=1", old)?.env["X"],
            "1"
        );
        assert_eq!(
            ScriptOutput::parse(b"cargo::rustc-env=X=1", modern)?.env["X"],
            "1"
        );
        let bytes = b"cargo::rustc-env=RUSTC_BOOTSTRAP=1\ncargo::warning=first\ncargo::error=second\ncargo::warning=third\ncargo::error=fourth";
        assert!(ScriptOutput::parse(bytes, modern).is_err());
        let policy = ScriptPolicy {
            allow_bootstrap_warning: true,
            ..modern
        };
        let output = ScriptOutput::parse(bytes, policy)?;
        assert!(!output.env.contains_key("RUSTC_BOOTSTRAP"));
        assert!(matches!(output.diagnostics.as_slice(), [
            ScriptDiagnostic::Warning(bootstrap),
            ScriptDiagnostic::Warning(first),
            ScriptDiagnostic::Error(second),
            ScriptDiagnostic::Warning(third),
            ScriptDiagnostic::Error(fourth)
        ] if bootstrap.contains("RUSTC_BOOTSTRAP=1") && first == "first" && second == "second" && third == "third" && fourth == "fourth"));
        assert!(ScriptOutput::parse(b"cargo::rustc-env=X=abc\0def", policy).is_err());
        Ok(())
    }

    #[test]
    fn directives_keep_link_order_and_metadata() -> Result<()> {
        let output = parse(b"ordinary output\ncargo:root=/some/path\ncargo::metadata=token=a=b\ncargo::rustc-link-lib=foo\ncargo:rustc-link-search=native=/a\ncargo::rustc-link-lib=bar\ncargo::rustc-env=TOKEN=x=y\n")?;
        assert_eq!(output.metadata["token"], "a=b");
        assert_eq!(output.env["TOKEN"], "x=y");
        assert!(
            matches!(&output.links[..],[LinkDirective::Library(a),LinkDirective::Search(b),LinkDirective::Library(c)] if a=="foo" && b=="native=/a" && c=="bar")
        );
        assert!(
            matches!(parse(b"cargo::error=broken")?.diagnostics.as_slice(),
            [ScriptDiagnostic::Error(message)] if message == "broken")
        );
        Ok(())
    }
}
