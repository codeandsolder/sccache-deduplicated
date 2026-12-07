//! Build-script output is an ordered protocol; link arguments must not be
//! sorted or deduplicated because the native linker's order is significant.
use crate::TargetKind;
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone)]
pub enum LinkScope {
    All,
    Binary(String),
    Kind(TargetKind),
    Cdylib,
}

#[derive(Debug, Default, Clone)]
pub struct ScriptOutput {
    pub env: BTreeMap<String, String>,
    pub metadata: BTreeMap<String, String>,
    pub cfg: Vec<String>,
    pub check_cfg: Vec<String>,
    pub links: Vec<LinkDirective>,
    pub warnings: Vec<String>,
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
    pub fn read(path: &Path) -> Result<Self> {
        let file = File::open(path)
            .with_context(|| format!("open build script output {}", path.display()))?;
        Self::parse_reader(BufReader::new(file))
            .with_context(|| format!("read build script output {}", path.display()))
    }

    /// Parse ordered build-script directives and dependency metadata.
    ///
    /// # Errors
    /// Invalid recognized directive syntax or values.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::parse_reader(bytes)
    }

    fn parse_reader(mut reader: impl BufRead) -> Result<Self> {
        let mut output = Self::default();
        let mut line = Vec::new();
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            let line = line.strip_suffix(b"\n").unwrap_or(&line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let (line, modern) = if let Some(line) = line.strip_prefix(b"cargo::") {
                (line, true)
            } else if let Some(line) = line.strip_prefix(b"cargo:") {
                (line, false)
            } else {
                continue;
            };
            output.directive(line, modern)?;
        }
        Ok(output)
    }

    fn directive(&mut self, line: &[u8], modern: bool) -> Result<()> {
        let line = std::str::from_utf8(line).context("invalid UTF-8 build script directive")?;
        let (key, value) = line
            .split_once('=')
            .context("build script directive lacks '='")?;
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
                    self.env.insert(name.into(), value.into());
                } else {
                    self.metadata.insert(name.into(), value.into());
                }
            }
            "rustc-cfg" => self.cfg.push(value.into()),
            "rustc-check-cfg" => self.check_cfg.push(value.into()),
            "rustc-link-search" => self.links.push(LinkDirective::Search(value.into())),
            "rustc-link-lib" => self.links.push(LinkDirective::Library(value.into())),
            "rustc-link-arg" => self
                .links
                .push(LinkDirective::Argument(LinkScope::All, value.into())),
            "rustc-link-arg-bin" => {
                let (name, arg) = value
                    .split_once('=')
                    .context("missing link argument for binary")?;
                self.links.push(LinkDirective::Argument(
                    LinkScope::Binary(name.into()),
                    arg.into(),
                ));
            }
            "rustc-link-arg-bins" => self.links.push(LinkDirective::Argument(
                LinkScope::Kind(TargetKind::Binary),
                value.into(),
            )),
            "rustc-link-arg-tests" => self.links.push(LinkDirective::Argument(
                LinkScope::Kind(TargetKind::Test),
                value.into(),
            )),
            "rustc-link-arg-examples" => self.links.push(LinkDirective::Argument(
                LinkScope::Kind(TargetKind::Example),
                value.into(),
            )),
            "rustc-link-arg-benches" => self.links.push(LinkDirective::Argument(
                LinkScope::Kind(TargetKind::Bench),
                value.into(),
            )),
            "rustc-link-arg-cdylib" | "rustc-cdylib-link-arg" => self
                .links
                .push(LinkDirective::Argument(LinkScope::Cdylib, value.into())),
            "rustc-flags" => {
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
            }
            "warning" => self.warnings.push(value.into()),
            "error" => bail!("build script: {value}"),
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn streaming_reader_handles_partial_lines_and_non_utf8_logs() -> Result<()> {
        let bytes = b"\xff ordinary\r\ncargo::rustc-env=TOKEN=a=b\r\ncargo:root=/some/path\ncargo::rustc-link-lib=foo\ncargo::rustc-link-search=native=/a\ncargo::rustc-link-lib=bar";
        for capacity in 1..=16 {
            let result =
                ScriptOutput::parse_reader(BufReader::with_capacity(capacity, bytes.as_slice()))?;
            assert_eq!(result.env["TOKEN"], "a=b");
            assert_eq!(result.metadata["root"], "/some/path");
            assert!(
                matches!(result.links.as_slice(), [LinkDirective::Library(a), LinkDirective::Search(b), LinkDirective::Library(c)] if a == "foo" && b == "native=/a" && c == "bar")
            );
        }
        assert!(ScriptOutput::parse(b"cargo::rustc-env=TOKEN=\xff").is_err());
        Ok(())
    }

    #[test]
    fn directives_keep_link_order_and_metadata() -> Result<()> {
        let output = ScriptOutput::parse(b"ordinary output\ncargo:root=/some/path\ncargo::metadata=token=a=b\ncargo::rustc-link-lib=foo\ncargo:rustc-link-search=native=/a\ncargo::rustc-link-lib=bar\ncargo::rustc-env=TOKEN=x=y\n")?;
        assert_eq!(output.metadata["token"], "a=b");
        assert_eq!(output.env["TOKEN"], "x=y");
        assert!(
            matches!(&output.links[..],[LinkDirective::Library(a),LinkDirective::Search(b),LinkDirective::Library(c)] if a=="foo" && b=="native=/a" && c=="bar")
        );
        assert!(ScriptOutput::parse(b"cargo::error=broken").is_err());
        Ok(())
    }
}
