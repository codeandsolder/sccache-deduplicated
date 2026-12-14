//! The provisioned immutable runtime's exact canonical package request.
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::fs;
use std::{collections::BTreeMap, path::Path};

pub const SESSION: &str = "/run/sccache-runtime-session";

#[derive(Debug, PartialEq, Eq)]
enum PackageSource {
    Repository,
    Archive {
        digest: String,
        url: String,
        cross: Option<String>,
    },
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ProfileRequest(BTreeMap<String, PackageSource>);

fn sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let alnum = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() >= 2
        && bytes.next().is_some_and(alnum)
        && bytes.all(|byte| alnum(byte) || matches!(byte, b'+' | b'.' | b'-'))
}

fn valid_url(url: &str) -> bool {
    url.strip_prefix("https://").is_some_and(|path| {
        path.strip_suffix(".deb")
            .is_some_and(|stem| !stem.is_empty())
            && path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._~:/%+@=-".contains(&byte))
    })
}

impl ProfileRequest {
    pub fn parse<'a>(lines: impl IntoIterator<Item = &'a str>) -> Result<Self> {
        let mut packages = BTreeMap::new();
        for line in lines {
            let line = line
                .split_once('#')
                .map_or(line, |(declaration, _)| declaration);
            let mut fields = line.split([' ', '\t']).filter(|field| !field.is_empty());
            let Some(name) = fields.next() else { continue };
            ensure!(valid_name(name), "invalid Debian package name: {name:?}");
            let source = if let Some(digest) = fields.next() {
                let url = fields.next().context("missing pinned Debian archive URL")?;
                let cross = fields
                    .next()
                    .map(|conversion| {
                        let arch = conversion
                            .strip_prefix("cross:")
                            .context("invalid Debian archive conversion")?;
                        ensure!(
                            arch.split('-').all(|part| {
                                !part.is_empty()
                                    && part.bytes().all(|byte| {
                                        byte.is_ascii_lowercase() || byte.is_ascii_digit()
                                    })
                            }) && name
                                .strip_suffix(&format!("-{arch}-cross"))
                                .is_some_and(valid_name),
                            "invalid cross archive package or architecture: {line:?}"
                        );
                        Ok::<_, anyhow::Error>(arch.to_owned())
                    })
                    .transpose()?;
                ensure!(
                    digest.strip_prefix("sha256:").is_some_and(sha256)
                        && valid_url(url)
                        && fields.next().is_none(),
                    "invalid pinned Debian archive declaration: {line:?}"
                );
                PackageSource::Archive {
                    digest: digest.to_owned(),
                    url: url.to_owned(),
                    cross,
                }
            } else {
                PackageSource::Repository
            };
            match packages.entry(name.to_owned()) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(source);
                }
                std::collections::btree_map::Entry::Occupied(entry) => ensure!(
                    entry.get() == &source,
                    "conflicting declarations for package {name}"
                ),
            }
        }
        Ok(Self(packages))
    }

    pub fn declarations(&self) -> impl Iterator<Item = String> + '_ {
        self.0.iter().map(|(name, source)| match source {
            PackageSource::Repository => name.clone(),
            PackageSource::Archive { digest, url, cross } => {
                let mut declaration = format!("{name} {digest} {url}");
                if let Some(arch) = cross {
                    declaration.push_str(" cross:");
                    declaration.push_str(arch);
                }
                declaration
            }
        })
    }

    fn key(&self) -> String {
        if self.0.is_empty() {
            return String::new();
        }
        let mut digest = Sha256::new();
        for line in self.declarations() {
            digest.update(line);
            digest.update(b"\n");
        }
        crate::build_runtime::sha256_hex(&digest.finalize().into())
    }

    /// The caller can require a subset, but the archive identity must match exactly.
    pub fn require(&self, requested: &Self) -> Result<()> {
        let missing = requested
            .0
            .iter()
            .filter(|(name, source)| self.0.get(*name) != Some(*source))
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        ensure!(
            missing.is_empty(),
            "native build requires packages outside the provisioned runtime profile: {}",
            missing.join(", ")
        );
        Ok(())
    }

    fn parse_session(contents: &str) -> Result<Self> {
        // split rather than lines: the header includes an empty profile key
        // for the base image, and its absence is not an empty package list.
        let mut lines = contents.split('\n');
        let image = lines.next().context("missing runtime image ID")?;
        ensure!(
            image.strip_prefix("sha256:").is_some_and(sha256),
            "invalid runtime session image ID"
        );
        let key = lines.next().context("missing runtime profile key")?;
        ensure!(key.is_empty() || sha256(key), "invalid runtime profile key");
        let request = Self::parse(lines)?;
        // An explicitly selected derived image may carry a nonempty label
        // when the invocation requested no extra packages.
        ensure!(
            request.0.is_empty() || request.key() == key,
            "runtime session package request does not match image profile key"
        );
        Ok(request)
    }

    pub fn load_session(path: &Path) -> Result<Option<Self>> {
        super::read_optional_text(path)?
            .map(|contents| Self::parse_session(&contents))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_request_matches_provisioner() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("request");
        let digest = "a".repeat(64);
        let text = format!(
            "  pkg-config # comment\nlibz-dev\nlibz-dev\narchive\tsha256:{digest}\thttps://example.invalid/a.deb\nlibc6-arm64-cross sha256:{digest} https://example.invalid/libc6.deb cross:arm64\n"
        );
        fs::write(&file, &text)?;
        let request = ProfileRequest::parse(text.lines())?;
        let script = Path::new(".").join("contrib/codeandsolder/runtime/sccache-runtime-profile");
        let run = |operation: &str| -> Result<String> {
            let output = std::process::Command::new(&script)
                .arg(operation)
                .arg(&file)
                .output()?;
            ensure!(output.status.success(), "profile oracle failed");
            Ok(String::from_utf8(output.stdout)?)
        };
        assert_eq!(
            request.declarations().collect::<Vec<_>>().join("\n") + "\n",
            run("canonical")?
        );
        assert_eq!(request.key(), run("key")?.trim_end());
        Ok(())
    }

    #[test]
    fn actual_requirements_must_match_provisioned_sources() -> Result<()> {
        let digest = "a".repeat(64);
        let archive = format!("archive sha256:{digest} https://example.invalid/a.deb");
        let profile = ProfileRequest::parse(["pkg-config", &archive])?;
        profile.require(&ProfileRequest::parse(["pkg-config"])?)?;
        profile.require(&ProfileRequest::parse([archive.as_str()])?)?;
        for line in [
            "archive",
            "libfontconfig-dev",
            "archive sha256:bad https://example.invalid/a.deb",
            "libc6-arm64-cross sha256:bad https://example.invalid/a.deb cross:arm64",
        ] {
            assert!(
                ProfileRequest::parse([line])
                    .and_then(|request| profile.require(&request))
                    .is_err()
            );
        }
        assert!(ProfileRequest::parse([archive.as_str(), "archive"]).is_err());
        let converted =
            format!("libc6-arm64-cross sha256:{digest} https://example.invalid/a.deb cross:arm64");
        let profile = ProfileRequest::parse([converted.as_str()])?;
        profile.require(&ProfileRequest::parse([converted.as_str()])?)?;
        let ordinary = converted
            .strip_suffix(" cross:arm64")
            .context("fixture suffix")?;
        assert!(
            profile
                .require(&ProfileRequest::parse([ordinary])?)
                .is_err()
        );
        for malformed in [
            format!("{ordinary} cross:armhf"),
            format!("{ordinary} cross:../arm64"),
            format!("{ordinary} cross:arm64 extra"),
            format!("{ordinary} convert:arm64"),
        ] {
            assert!(ProfileRequest::parse([malformed.as_str()]).is_err());
        }

        Ok(())
    }

    #[test]
    fn session_header_binds_request_and_absence_is_distinct() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let marker = temp.path().join("session");
        assert!(ProfileRequest::load_session(&marker)?.is_none());
        let image = format!("sha256:{}", "b".repeat(64));
        let request = ProfileRequest::parse(["pkg-config"])?;
        fs::write(&marker, format!("{image}\n{}\npkg-config\n", request.key()))?;
        assert_eq!(ProfileRequest::load_session(&marker)?, Some(request));
        fs::write(&marker, format!("{image}\n\npkg-config\n"))?;
        assert!(ProfileRequest::load_session(&marker).is_err());
        assert_eq!(
            ProfileRequest::parse_session(&format!("{image}\n\n\n"))?,
            ProfileRequest::default()
        );
        assert!(ProfileRequest::parse_session(&image).is_err());
        Ok(())
    }
}
