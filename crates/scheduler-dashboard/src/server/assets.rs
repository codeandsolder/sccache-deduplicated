//! Verified immutable assets loaded from the executing ELF or a build input.
use anyhow::{Context, Result, ensure};
use axum::{
    body::Bytes,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use object::{Object, ObjectSection, read::ReadCache};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

const MANIFEST: &str = "SHA256SUMS";
const WASM: &str = "sccache-dashboard_bg.wasm";
const REQUIRED: &[&str] = &["sccache-dashboard.js", WASM, "sccache-dashboard.css"];
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FILES: usize = 1024;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_ARCHIVE_BYTES: u64 = MAX_BYTES + 2 * 1024 * 1024;
const SECTION: &str = ".sccache.dashboard";

/// Immutable, generation-verified dashboard resources.
#[derive(Clone)]
#[cfg_attr(test, derive(Default))]
pub struct Assets(Arc<BTreeMap<String, Bytes>>);

fn collect(root: &Path, path: &Path, files: &mut BTreeMap<String, PathBuf>) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(root, &path, files)?;
        } else {
            ensure!(
                kind.is_file(),
                "nonregular dashboard asset: {}",
                path.display()
            );
            let name = path
                .strip_prefix(root)?
                .to_str()
                .context("non-UTF8 dashboard asset")?;
            ensure!(
                !name.chars().any(|c| c.is_control() || c == '\\'),
                "invalid dashboard asset name"
            );
            ensure!(files.len() <= MAX_FILES, "too many dashboard assets");
            files.insert(name.to_owned(), path);
        }
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

fn read_limited(reader: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len())? <= limit,
        "dashboard asset budget exceeded"
    );
    Ok(bytes)
}

fn archive_name(path: &Path) -> Result<String> {
    let mut name = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(component) => name.push(component),
            _ => anyhow::bail!("invalid dashboard archive path"),
        }
    }
    let name = name.to_str().context("non-UTF8 dashboard archive path")?;
    ensure!(
        !name.is_empty() && !name.chars().any(|c| c.is_control() || c == '\\'),
        "invalid dashboard archive name"
    );
    Ok(name.to_owned())
}

fn asset_limit(name: &str, remaining: u64) -> u64 {
    if name == MANIFEST {
        MAX_MANIFEST_BYTES
    } else {
        remaining
    }
}

fn account_asset(name: &str, bytes: &[u8], remaining: &mut u64) -> Result<()> {
    if name != MANIFEST {
        *remaining = remaining
            .checked_sub(u64::try_from(bytes.len())?)
            .context("dashboard asset budget exceeded")?;
    }
    Ok(())
}

impl Assets {
    /// Load the immutable resource section of the actual running executable.
    /// The open process image, not its install pathname, survives replacement.
    ///
    /// # Errors
    /// Rejects missing, duplicate, malformed or incompatible resources.
    pub fn from_executable() -> Result<Self> {
        #[cfg(target_os = "linux")]
        let path = PathBuf::from("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let path = std::env::current_exe()?;
        let cache = ReadCache::new(fs::File::open(path)?);
        let file = object::File::parse(&cache).context("invalid dashboard executable")?;
        let mut sections = file
            .sections()
            .filter(|section| section.name().ok() == Some(SECTION));
        let section = sections
            .next()
            .context("dashboard resources are not embedded")?;
        ensure!(
            sections.next().is_none(),
            "duplicate dashboard resource section"
        );
        ensure!(
            section.size() <= MAX_ARCHIVE_BYTES,
            "dashboard archive exceeds size budget"
        );
        Self::from_archive(section.data()?)
    }

    /// Verify build inputs or an independent browser fixture, never a
    /// production scheduler's mutable resource path.
    ///
    /// # Errors
    /// Rejects missing, corrupt, unlisted or incompatible assets.
    pub fn from_directory(directory: &Path) -> Result<Self> {
        let root = directory.canonicalize()?;
        let mut paths = BTreeMap::new();
        collect(&root, &root, &mut paths)?;
        let mut files = BTreeMap::new();
        let mut remaining = MAX_BYTES;
        for (name, path) in paths {
            let bytes = read_limited(fs::File::open(path)?, asset_limit(&name, remaining))?;
            account_asset(&name, &bytes, &mut remaining)?;
            files.insert(name, Bytes::from(bytes));
        }
        Self::verify(files, crate::GENERATION)
    }

    fn from_archive(bytes: &[u8]) -> Result<Self> {
        ensure!(
            u64::try_from(bytes.len())? <= MAX_ARCHIVE_BYTES,
            "dashboard archive exceeds size budget"
        );
        let mut archive = tar::Archive::new(bytes);
        let mut files = BTreeMap::new();
        let mut remaining = MAX_BYTES;
        for entry in archive.entries()? {
            let entry = entry?;
            ensure!(
                entry.header().entry_type().is_file(),
                "nonregular dashboard archive member"
            );
            let name = archive_name(&entry.path()?)?;
            ensure!(
                files.len() <= MAX_FILES && !files.contains_key(&name),
                "too many or duplicate dashboard assets"
            );
            let declared = entry.size();
            let limit = asset_limit(&name, remaining);
            ensure!(declared <= limit, "dashboard asset budget exceeded");
            let bytes = read_limited(entry, limit)?;
            ensure!(
                u64::try_from(bytes.len())? == declared,
                "truncated dashboard asset"
            );
            account_asset(&name, &bytes, &mut remaining)?;
            files.insert(name, Bytes::from(bytes));
        }
        Self::verify(files, crate::GENERATION)
    }

    fn verify(mut files: BTreeMap<String, Bytes>, expected: &str) -> Result<Self> {
        let manifest = files
            .remove(MANIFEST)
            .context("missing dashboard SHA256SUMS")?;
        let manifest = std::str::from_utf8(&manifest)?;
        let mut verified = BTreeMap::new();
        for line in manifest.lines() {
            let (hash, name) = line
                .split_once("  ./")
                .context("invalid dashboard manifest entry")?;
            let bytes = files
                .remove(name)
                .with_context(|| format!("unexpected or duplicate dashboard asset: {name}"))?;
            ensure!(
                hash == sha256(&bytes),
                "dashboard asset checksum mismatch: {name}"
            );
            verified.insert(name.to_owned(), bytes);
        }
        ensure!(files.is_empty(), "unlisted dashboard assets");
        for name in REQUIRED {
            ensure!(
                verified.get(*name).is_some_and(|bytes| !bytes.is_empty()),
                "missing dashboard asset: {name}"
            );
        }
        let marker = format!("\n/* {expected} */\n");
        for (name, bytes) in &verified {
            if matches!(
                Path::new(name).extension().and_then(|ext| ext.to_str()),
                Some("js" | "mjs" | "css")
            ) {
                ensure!(
                    bytes.ends_with(marker.as_bytes()),
                    "dashboard asset generation mismatch: {name}"
                );
            }
        }
        let wasm = &verified[WASM];
        ensure!(
            wasm.starts_with(b"\0asm\x01\0\0\0")
                && wasm
                    .windows(expected.len())
                    .any(|bytes| bytes == expected.as_bytes()),
            "dashboard WASM generation does not match scheduler"
        );
        Ok(Self(Arc::new(verified)))
    }

    /// Exact hashes of the verified in-memory resource generation.
    #[must_use = "the caller must compare the verified resource digests"]
    pub fn checksums(&self) -> BTreeMap<String, String> {
        self.0
            .iter()
            .map(|(name, bytes)| (name.clone(), sha256(bytes)))
            .collect()
    }

    pub(super) fn response(&self, name: &str) -> Response {
        let Some(bytes) = self.0.get(name) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let content_type = match Path::new(name).extension().and_then(|ext| ext.to_str()) {
            Some("js" | "mjs") => "text/javascript; charset=utf-8",
            Some("wasm") => "application/wasm",
            Some("css") => "text/css; charset=utf-8",
            Some("json") => "application/json",
            _ => "application/octet-stream",
        };
        ([(header::CONTENT_TYPE, content_type)], bytes.clone()).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(directory: &Path, marker: &str) -> Result<()> {
        let wasm = [b"\0asm\x01\0\0\0".as_slice(), marker.as_bytes()].concat();
        let js = format!("js\n/* {marker} */\n");
        let css = format!("css\n/* {marker} */\n");
        for (name, bytes) in [
            (REQUIRED[0], js.as_bytes()),
            (WASM, wasm.as_slice()),
            (REQUIRED[2], css.as_bytes()),
        ] {
            fs::write(directory.join(name), bytes)?;
        }
        manifest(directory)
    }

    fn manifest(directory: &Path) -> Result<()> {
        use std::fmt::Write as _;
        let mut result = String::new();
        for name in REQUIRED {
            writeln!(
                result,
                "{}  ./{name}",
                sha256(&fs::read(directory.join(name))?)
            )?;
        }
        fs::write(directory.join(MANIFEST), result)?;
        Ok(())
    }

    #[test]
    fn generation_and_complete_checksums_are_required() -> Result<()> {
        let directory = tempfile::tempdir()?;
        fixture(directory.path(), "old generation")?;
        assert!(Assets::from_directory(directory.path()).is_err());
        fixture(directory.path(), crate::GENERATION)?;
        let assets = Assets::from_directory(directory.path())?;
        fs::write(directory.path().join(REQUIRED[0]), b"corrupt")?;
        assert!(Assets::from_directory(directory.path()).is_err());
        assert_eq!(
            assets.0[REQUIRED[0]],
            Bytes::from(format!("js\n/* {} */\n", crate::GENERATION))
        );
        fixture(directory.path(), crate::GENERATION)?;
        fs::write(
            directory.path().join(REQUIRED[0]),
            b"js\n/* old generation */\n",
        )?;
        manifest(directory.path())?;
        assert!(Assets::from_directory(directory.path()).is_err());
        fixture(directory.path(), crate::GENERATION)?;
        fs::write(directory.path().join("unlisted.js"), b"extra")?;
        assert!(Assets::from_directory(directory.path()).is_err());
        Ok(())
    }

    fn archive(directory: &Path, names: &[&str]) -> Result<Vec<u8>> {
        let mut archive = tar::Builder::new(Vec::new());
        for name in names {
            archive.append_path_with_name(directory.join(name), format!("./{name}"))?;
        }
        Ok(archive.into_inner()?)
    }

    #[test]
    fn embedded_archive_requires_verified_complete_generation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        fixture(directory.path(), crate::GENERATION)?;
        let names = [MANIFEST, REQUIRED[0], REQUIRED[1], REQUIRED[2]];
        let bytes = archive(directory.path(), &names)?;
        let embedded = Assets::from_archive(&bytes)?;
        assert_eq!(
            embedded.checksums(),
            Assets::from_directory(directory.path())?.checksums()
        );
        assert!(Assets::from_archive(&archive(directory.path(), &names[..3])?).is_err());
        assert!(
            Assets::from_archive(&archive(
                directory.path(),
                &[MANIFEST, REQUIRED[0], REQUIRED[0], REQUIRED[1], REQUIRED[2]]
            )?)
            .is_err()
        );
        fs::write(directory.path().join(REQUIRED[0]), b"corrupt")?;
        assert!(Assets::from_archive(&archive(directory.path(), &names)?).is_err());
        fixture(directory.path(), "other generation")?;
        assert!(Assets::from_archive(&archive(directory.path(), &names)?).is_err());
        Ok(())
    }
}
