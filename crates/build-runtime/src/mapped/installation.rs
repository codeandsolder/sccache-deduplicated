//! Verified installation metadata for short-lived compiler clients.
//!
//! A catalog is local trusted metadata, not an action-key input. Every reused
//! digest is bound to a regular file version checked in the caller namespace.
//! The normal discovery path still defines the actual recipe and its topology.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use rustix::fs::{Stat, fstat};
use serde::{Deserialize, Serialize};

use super::{PreparedSource, PreparedTree, hash_open_source, open_source};
use crate::{
    BlobRef, InstallationManifest, MetadataClock,
    installation::{read_document, write_document},
    source::{FileVersion, version_is_mature},
};

const CATALOG_MAGIC: &[u8] = b"sccache-installation-catalog-v4\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct AttestedFile {
    version: FileVersion,
    blob: BlobRef,
    clock: MetadataClock,
}

impl AttestedFile {
    pub(super) fn equivalent(self, other: Self) -> bool {
        self.version == other.version && self.blob == other.blob && self.clock.accepts(other.clock)
    }

    pub(super) fn lookup(self, stat: &Stat) -> Option<BlobRef> {
        (self.version == FileVersion::from(stat)
            && version_is_mature(stat)
            && self.clock.is_current())
        .then_some(self.blob)
    }
}

/// Host- and boot-specific verified package digests. The catalog must be
/// produced and stored by the trusted installation owner, not supplied by
/// unrelated cache clients.
#[derive(Debug, Serialize, Deserialize)]
pub struct InstallationCatalog {
    boot: Vec<u8>,
    packages: BTreeSet<[u8; 32]>,
    files: BTreeMap<Vec<u8>, AttestedFile>,
}

/// Explicit accounting of verification, including files that were modified
/// or were not present in the installation. Only exact matches are reusable.
#[derive(Debug, Default, Serialize)]
pub struct InstallationReport {
    pub verified_files: u64,
    pub verified_bytes: u64,
    pub reused_files: u64,
    pub reused_bytes: u64,
    pub missing_files: u64,
    pub differing_files: u64,
}

fn boot_id() -> Result<Vec<u8>> {
    let boot = fs::read("/proc/sys/kernel/random/boot_id")?;
    ensure!(
        boot.len() == 37 && boot.ends_with(b"\n"),
        "invalid Linux boot identity"
    );
    Ok(boot)
}

fn previous_records(previous: Option<&Path>) -> BTreeMap<PathBuf, AttestedFile> {
    match previous {
        Some(path) if path.exists() => match InstallationCatalog::load(path) {
            Ok(files) => files,
            Err(error) => {
                log::warn!("Previous installation catalog unavailable: {error:#}");
                BTreeMap::new()
            }
        },
        _ => BTreeMap::new(),
    }
}

impl InstallationCatalog {
    /// Verify original package file digests against one installed sysroot.
    /// Missing or modified files remain ordinary discovered inputs.
    /// # Errors
    /// Returns an error for invalid manifests, filesystem errors or conflicts.
    pub fn attest(
        root: &Path,
        manifests: &[InstallationManifest],
        previous: Option<&Path>,
    ) -> Result<(Self, InstallationReport)> {
        Self::attest_with(
            root,
            manifests,
            previous,
            version_is_mature,
            hash_open_source,
        )
    }

    // Maturity is an observation at digest admission, not a property that
    // can be retroactively established after reading the bytes.
    fn attest_with(
        root: &Path,
        manifests: &[InstallationManifest],
        previous: Option<&Path>,
        mature: impl Fn(&Stat) -> bool,
        hash: impl Fn(&File, &Stat) -> Result<BlobRef>,
    ) -> Result<(Self, InstallationReport)> {
        let root = root.canonicalize()?;
        ensure!(root.is_dir(), "installation root is not a directory");
        let mut catalog = Self {
            boot: boot_id()?,
            packages: BTreeSet::new(),
            files: BTreeMap::new(),
        };
        let mut expected = BTreeMap::new();
        for manifest in manifests {
            manifest.validate()?;
            catalog.packages.insert(manifest.source.identity.sha256);
            for (path, blob) in manifest.files()? {
                if let Some(previous) = expected.insert(path, blob) {
                    ensure!(previous == blob, "conflicting original package contents");
                }
            }
        }
        ensure!(!expected.is_empty(), "no installation files to verify");
        let previous = previous_records(previous);
        let mut report = InstallationReport::default();
        for (path, blob) in expected {
            let local = root.join(std::ffi::OsStr::from_bytes(path.as_bytes()));
            let resolved = match local.canonicalize() {
                Ok(resolved) => resolved,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    report.missing_files += 1;
                    continue;
                }
                Err(error) => return Err(error).context("resolve installed package file"),
            };
            if !resolved.starts_with(&root) || !resolved.is_file() {
                report.differing_files += 1;
                continue;
            }
            let (file, stat) = open_source(&resolved)?;
            if u64::try_from(stat.st_size)? != blob.size {
                report.differing_files += 1;
                continue;
            }
            let clock = MetadataClock::capture().filter(|_| mature(&stat));
            let mature_at_start = clock.is_some();
            let reused =
                mature_at_start && lookup(&previous, &resolved, &file, &stat)? == Some(blob);
            if reused {
                report.reused_files += 1;
                report.reused_bytes += blob.size;
            } else if hash(&file, &stat)? != blob {
                report.differing_files += 1;
                continue;
            }
            // Attest the verified bytes, but never publish a metadata-only
            // fast path for a file whose original digest was acquired within
            // a timestamp tick that may still conceal same-size rewrites.
            if let Some(clock) = clock.filter(|clock| clock.is_current()) {
                let record = AttestedFile {
                    version: FileVersion::from(&stat),
                    blob,
                    clock,
                };
                let path = resolved.into_os_string().into_vec();
                if let Some(previous) = catalog.files.insert(path, record) {
                    ensure!(
                        previous.equivalent(record),
                        "installation changed while verifying"
                    );
                }
            }
            report.verified_files += 1;
            report.verified_bytes += blob.size;
        }
        Ok((catalog, report))
    }

    /// Attest administrator-selected local regular files without a tree capture.
    ///
    /// Reuse only mature matching versions from a previous catalog in the
    /// current kernel boot. The new catalog covers exactly the current
    /// selection; no package provenance is invented for local bytes.
    /// # Errors
    /// Returns an error for unstable or unreadable files.
    pub fn attest_local(
        files: impl IntoIterator<Item = PathBuf>,
        previous: Option<&Path>,
    ) -> Result<(Self, InstallationReport)> {
        Self::attest_local_with(files, previous, version_is_mature, hash_open_source)
    }

    fn attest_local_with(
        files: impl IntoIterator<Item = PathBuf>,
        previous: Option<&Path>,
        mature: impl Fn(&Stat) -> bool,
        hash: impl Fn(&File, &Stat) -> Result<BlobRef>,
    ) -> Result<(Self, InstallationReport)> {
        let mut catalog = Self {
            boot: boot_id()?,
            packages: BTreeSet::new(),
            files: BTreeMap::new(),
        };
        let previous = previous_records(previous);
        let mut report = InstallationReport::default();
        for path in files {
            let path = path.canonicalize()?;
            if catalog.files.contains_key(path.as_os_str().as_bytes()) {
                continue;
            }
            let (file, stat) = open_source(&path)?;
            // A newly installed file cannot yet enter a metadata-only
            // catalog. Do not waste a content read on an ineligible version.
            let Some(clock) = MetadataClock::capture().filter(|_| mature(&stat)) else {
                continue;
            };
            let blob = if let Some(blob) = lookup(&previous, &path, &file, &stat)? {
                report.reused_files += 1;
                report.reused_bytes += blob.size;
                blob
            } else {
                hash(&file, &stat)?
            };
            if !clock.is_current() {
                continue;
            }
            let record = AttestedFile {
                version: FileVersion::from(&stat),
                blob,
                clock,
            };
            catalog
                .files
                .insert(path.into_os_string().into_vec(), record);
            report.verified_files += 1;
            report.verified_bytes = report
                .verified_bytes
                .checked_add(blob.size)
                .context("installation catalog size overflow")?;
        }
        Ok((catalog, report))
    }

    /// Reuse the verified local file versions of an owner-trusted prepared
    /// installation. No package archive provenance is invented for locally
    /// discovered files. Generated bytes and reference-only content are not
    /// eligible, and files must have been mature when their digest was acquired.
    ///
    /// # Errors
    /// Returns an error if a captured file changed or its current identity
    /// conflicts with another captured file.
    pub fn from_prepared(prepared: &PreparedTree) -> Result<(Self, InstallationReport)> {
        let mut catalog = Self {
            boot: boot_id()?,
            packages: BTreeSet::new(),
            files: BTreeMap::new(),
        };
        let mut report = InstallationReport::default();
        let Some(clock) = MetadataClock::capture() else {
            return Ok((catalog, report));
        };
        let Some(sources) = prepared.content.local_sources() else {
            return Ok((catalog, report));
        };
        for (&id, source) in sources {
            let Some(PreparedSource::File(files)) = &source.local else {
                continue;
            };
            for captured in std::iter::once(&files.primary).chain(&files.alternatives) {
                let Some(path) = captured.installation_path(clock) else {
                    continue;
                };
                let resolved = path.canonicalize()?;
                let (file, stat) = open_source(&resolved)?;
                crate::source::unchanged(&captured.stat, &stat)?;
                crate::source::unchanged(&stat, &fstat(&file)?)?;
                if !version_is_mature(&stat) {
                    continue;
                }
                let blob = BlobRef {
                    id,
                    size: u64::try_from(stat.st_size)?,
                };
                let record = AttestedFile {
                    version: FileVersion::from(&stat),
                    blob,
                    clock,
                };
                if let Some(previous) = catalog
                    .files
                    .insert(resolved.into_os_string().into_vec(), record)
                {
                    ensure!(
                        previous.equivalent(record),
                        "installation changed during catalog creation"
                    );
                } else {
                    report.verified_files += 1;
                    report.verified_bytes = report
                        .verified_bytes
                        .checked_add(blob.size)
                        .context("installation catalog size overflow")?;
                }
            }
        }
        Ok((catalog, report))
    }

    /// Encode the local attestation. The caller owns atomic publication and
    /// file permissions.
    /// # Errors
    /// Returns an error for encoding or I/O failures.
    pub fn write(&self, writer: impl Write) -> Result<()> {
        write_document(writer, CATALOG_MAGIC, self)
    }

    pub(super) fn load(path: &Path) -> Result<BTreeMap<PathBuf, AttestedFile>> {
        Self::load_reader(File::open(path)?)
    }

    pub(super) fn load_reader(reader: impl Read) -> Result<BTreeMap<PathBuf, AttestedFile>> {
        let catalog: Self = read_document(reader, CATALOG_MAGIC)?;
        ensure!(
            catalog.boot == boot_id()?,
            "installation catalog belongs to another kernel boot"
        );
        let mut files = BTreeMap::new();
        for (path, record) in catalog.files {
            let path = PathBuf::from(std::ffi::OsString::from_vec(path));
            ensure!(path.is_absolute(), "relative attested installation path");
            files.insert(path, record);
        }
        Ok(files)
    }
}

pub(super) fn lookup(
    attested: &BTreeMap<PathBuf, AttestedFile>,
    path: &Path,
    file: &File,
    version: &Stat,
) -> Result<Option<BlobRef>> {
    let Some(blob) = attested.get(path).and_then(|record| record.lookup(version)) else {
        return Ok(None);
    };
    crate::source::unchanged(version, &fstat(file)?)?;
    Ok(Some(blob))
}

#[cfg(all(test, feature = "store"))]
mod tests;
