//! Portable identities for original upstream archives.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

/// Compression of the original upstream tar package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PackageCompression {
    Tar,
    Gzip,
    Xz,
    Zstd,
}

impl PackageCompression {
    /// Command-line name of the original archive codec.
    #[must_use = "the name selects the decompressor"]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tar => "tar",
            Self::Gzip => "gzip",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
        }
    }
}

impl std::str::FromStr for PackageCompression {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> Result<Self> {
        match name {
            "tar" => Ok(Self::Tar),
            "gzip" => Ok(Self::Gzip),
            "xz" => Ok(Self::Xz),
            "zstd" => Ok(Self::Zstd),
            _ => anyhow::bail!("unsupported package compression"),
        }
    }
}

/// Cryptographic identity published by upstream release manifests. Archive
/// length is verified at ingestion but is not needed to resolve this identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PackageIdentity {
    #[serde(with = "serde_bytes")]
    pub sha256: [u8; 32],
    pub compression: PackageCompression,
}

/// Standard lowercase SHA-256 text, independent of historical cache-key codecs.
#[must_use = "use the standard checksum text"]
pub fn sha256_hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut hash = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hash, "{byte:02x}");
    }
    hash
}

impl PackageIdentity {
    /// Parse the upstream checksum and archive codec.
    /// # Errors
    /// Returns an error for an invalid hexadecimal checksum.
    pub fn from_sha256_hex(hash: &str, compression: PackageCompression) -> Result<Self> {
        ensure!(
            hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid SHA-256 checksum"
        );
        let mut sha256 = [0; 32];
        for (index, value) in sha256.iter_mut().enumerate() {
            *value = u8::from_str_radix(&hash[index * 2..index * 2 + 2], 16)?;
        }
        Ok(Self {
            sha256,
            compression,
        })
    }

    /// The standard lowercase hexadecimal checksum used by upstream tooling.
    #[must_use = "the checksum names the original package"]
    pub fn checksum_hex(self) -> String {
        sha256_hex(&self.sha256)
    }
}

/// Verified upstream archive identity and compressed length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PackageSource {
    pub identity: PackageIdentity,
    pub size: u64,
}

impl PackageSource {
    /// Verify the requested original checksum, compression and optional length.
    /// # Errors
    /// The observed source differs from the requested provenance.
    pub fn verify(self, identity: PackageIdentity, expected_size: Option<u64>) -> Result<()> {
        ensure!(
            self.identity == identity,
            "incorrect original package provenance"
        );
        ensure!(
            expected_size.is_none_or(|size| self.size == size),
            "incorrect original package length"
        );
        Ok(())
    }

    /// Size of the fixed header preceding the original archive bytes.
    pub const SIZE: usize = 44;

    /// Encode a fixed archive header independently of the typed codec.
    #[must_use = "the header precedes the original archive bytes"]
    pub fn to_wire(self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[..32].copy_from_slice(&self.identity.sha256);
        let tag: u32 = match self.identity.compression {
            PackageCompression::Tar => 0,
            PackageCompression::Gzip => 1,
            PackageCompression::Xz => 2,
            PackageCompression::Zstd => 3,
        };
        bytes[32..36].copy_from_slice(&tag.to_le_bytes());
        bytes[36..44].copy_from_slice(&self.size.to_le_bytes());
        bytes
    }

    /// Decode a fixed archive header.
    ///
    /// # Errors
    /// The compression tag is unknown.
    pub fn from_wire(bytes: [u8; Self::SIZE]) -> Result<Self> {
        let compression = match u32::from_le_bytes(bytes[32..36].try_into()?) {
            0 => PackageCompression::Tar,
            1 => PackageCompression::Gzip,
            2 => PackageCompression::Xz,
            3 => PackageCompression::Zstd,
            tag => anyhow::bail!("unknown package compression: {tag}"),
        };
        Ok(Self {
            identity: PackageIdentity {
                sha256: bytes[..32].try_into()?,
                compression,
            },
            size: u64::from_le_bytes(bytes[36..44].try_into()?),
        })
    }
}

/// A verified repository-relative location.
///
/// Receivers resolve the name against their own administrator-approved
/// origin, never a caller-provided URL.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PackageOrigin {
    pub upstream: String,
    pub path: String,
}

impl PackageOrigin {
    /// Validate the bounded repository-relative locator.
    /// # Errors
    /// Returns an error for an invalid repository name or path.
    pub fn validate(&self) -> Result<()> {
        Self::validate_parts(&self.upstream, &self.path)
    }

    /// Validate borrowed locator fields without allocating an owned origin.
    /// # Errors
    /// Returns an error for an invalid repository name or path.
    pub fn validate_parts(upstream: &str, path: &str) -> Result<()> {
        validate_upstream_name(upstream)?;
        ensure!(
            path.len() <= 4096
                && path.split('/').all(|part| {
                    !part.is_empty()
                        && part != "."
                        && part != ".."
                        && part.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'-' | b'_' | b'.' | b'+' | b'~' | b'@')
                        })
                }),
            "invalid original package relative path"
        );
        Ok(())
    }
}

/// Validate an administrator-configured repository identifier.
/// # Errors
/// Returns an error for invalid names.
pub fn validate_upstream_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "invalid package upstream name"
    );
    Ok(())
}

/// Verified archive provenance and its normalized content tree. This is
/// transport metadata, not a declaration of any installed filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PackageReceipt {
    pub source: PackageSource,
    pub tree: crate::TreeId,
}

/// Verified original provenance and the exact immutable source tree. The
/// receipt alone is not sufficient to authorize a package's individual files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedPackage {
    pub receipt: PackageReceipt,
    pub manifest: crate::TreeManifest,
}

/// A borrowed, verified registry archive tree and its unique content
/// closure.
///
/// The proof cannot outlive or mutate the validated manifest and
/// does not itself authorize a lease or grant access to retained content.
pub struct VerifiedRegistryPackage<'a> {
    manifest: &'a crate::TreeManifest,
    blobs: Arc<std::collections::BTreeMap<crate::ContentId, u64>>,
}

impl<'a> VerifiedRegistryPackage<'a> {
    #[must_use = "use the verified tree"]
    pub const fn manifest(&self) -> &'a crate::TreeManifest {
        self.manifest
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    pub(crate) fn shared_blobs(&self) -> Arc<std::collections::BTreeMap<crate::ContentId, u64>> {
        Arc::clone(&self.blobs)
    }

    #[must_use = "use the verified content closure"]
    pub fn blobs(&self) -> &std::collections::BTreeMap<crate::ContentId, u64> {
        &self.blobs
    }
}

impl RetainedPackage {
    pub(crate) fn verified_blobs(
        &self,
        identity: PackageIdentity,
    ) -> Result<std::collections::BTreeMap<crate::ContentId, u64>> {
        self.receipt.source.verify(identity, None)?;
        let (tree, blobs) = self.manifest.identity_and_blobs()?;
        ensure!(tree == self.receipt.tree, "retained package tree mismatch");
        Ok(blobs)
    }

    /// Check the requested archive identity and its exact verified tree.
    /// This validates metadata, not possession of a live content lease.
    ///
    /// # Errors
    /// Invalid topology or mismatched provenance.
    pub fn validate(&self, identity: PackageIdentity) -> Result<()> {
        self.verified_blobs(identity)?;
        Ok(())
    }

    /// Verify the package-specific constraints before exposing a Cargo source.
    /// Carry the already validated manifest and blob inventory to publication.
    ///
    /// # Errors
    /// Invalid provenance, tree, package root, unsupported entry type or absent manifest.
    pub fn verify_registry(
        &self,
        identity: PackageIdentity,
        stem: &str,
    ) -> Result<VerifiedRegistryPackage<'_>> {
        let blobs = self.verified_blobs(identity)?;
        validate_registry_tree(&self.manifest, stem)?;
        Ok(VerifiedRegistryPackage {
            manifest: &self.manifest,
            blobs: Arc::new(blobs),
        })
    }
}

/// Verified registry source projected into one retained build namespace.
///
/// The lease is routing provenance, not part of the portable tree identity.
/// Consumers must keep the namespace alive and authorize retained content.
/// The physical projection is a mutable view, not evidence that the files
/// still have these contents. The manifest identifies the original CAS tree.
#[derive(Debug, PartialEq, Eq)]
pub struct RegistryProjection {
    root: PathBuf,
    session: crate::wire::Ticket,
    receipt: PackageReceipt,
    manifest: Arc<crate::TreeManifest>,
    blobs: Arc<std::collections::BTreeMap<crate::ContentId, u64>>,
}

impl RegistryProjection {
    /// Bind an exact archive and validated tree to its physical package root.
    /// The caller owns the actual projection and its lease lifetime.
    ///
    /// # Errors
    /// Invalid package root, provenance or manifest.
    pub fn new(
        root: PathBuf,
        session: crate::wire::Ticket,
        package: RetainedPackage,
        identity: PackageIdentity,
        stem: &str,
    ) -> Result<Self> {
        let blobs = package.verify_registry(identity, stem)?.blobs;
        Self::from_indexed(
            root,
            session,
            package.receipt,
            stem,
            Arc::new(package.manifest),
            blobs,
        )
    }

    pub(crate) fn from_indexed(
        root: PathBuf,
        session: crate::wire::Ticket,
        receipt: PackageReceipt,
        stem: &str,
        manifest: Arc<crate::TreeManifest>,
        blobs: Arc<std::collections::BTreeMap<crate::ContentId, u64>>,
    ) -> Result<Self> {
        ensure!(
            root.is_absolute() && root.file_name().is_some_and(|name| name == stem),
            "registry projection has an invalid package root"
        );
        Ok(Self {
            root,
            session,
            receipt,
            manifest,
            blobs,
        })
    }

    #[must_use = "identifies the projected source root"]
    pub fn root(&self) -> &Path {
        &self.root
    }
    #[must_use = "identifies the content lease"]
    pub const fn session(&self) -> crate::wire::Ticket {
        self.session
    }
    #[must_use = "identifies the retained package"]
    pub const fn receipt(&self) -> PackageReceipt {
        self.receipt
    }
    #[must_use = "identifies the projected source tree"]
    pub fn manifest(&self) -> &crate::TreeManifest {
        &self.manifest
    }

    #[must_use = "returns the verified source metadata"]
    pub fn verified(&self) -> VerifiedRegistryPackage<'_> {
        VerifiedRegistryPackage {
            manifest: self.manifest(),
            blobs: Arc::clone(&self.blobs),
        }
    }
}

// Validate the topology independently of how the package was acquired.
fn validate_registry_tree(manifest: &crate::TreeManifest, stem: &str) -> Result<()> {
    use crate::{TreeEntry, TreePath};
    ensure!(
        !stem.is_empty()
            && stem != "."
            && stem != ".."
            && stem
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'_' | b'.' | b'+')),
        "invalid registry package root"
    );
    let root = TreePath::new(stem.as_bytes().to_vec())?;
    for (path, entry) in &manifest.entries {
        ensure!(
            path == &root || path.relative_to(&root).is_some(),
            "archive entry outside package root"
        );
        ensure!(
            matches!(entry, TreeEntry::Directory(_) | TreeEntry::File { .. }),
            "unsupported registry archive entry"
        );
    }
    ensure!(
        matches!(manifest.entries.get(&root), Some(TreeEntry::Directory(_))),
        "registry package has no root"
    );
    let manifest_path = root.join(b"Cargo.toml")?;
    ensure!(
        matches!(
            manifest.entries.get(&manifest_path),
            Some(TreeEntry::File { .. })
        ),
        "registry package has no manifest"
    );
    Ok(())
}

/// Length expectation for original archive ingestion. A checksum is mandatory
/// even when the upstream HTTP response has no Content-Length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveLength {
    Exact(u64),
    AtMost(u64),
}

impl ArchiveLength {
    #[must_use = "maximum compressed input size"]
    pub const fn maximum(self) -> u64 {
        match self {
            Self::Exact(size) | Self::AtMost(size) => size,
        }
    }

    #[must_use = "whether the observed archive length is acceptable"]
    pub const fn accepts(self, size: u64) -> bool {
        match self {
            Self::Exact(expected) => size == expected,
            Self::AtMost(maximum) => size <= maximum,
        }
    }
}

/// Worker-provided estimates of the wall time spent delivering and
/// expanding an original archive. These are operational costs, not
/// fingerprints or evidence of different build behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageTransferCost {
    /// Effective logical blob bytes delivered and staged per second.
    pub download_bytes_per_second: u64,
    /// Original archive bytes delivered per second, before archive expansion.
    pub archive_download_bytes_per_second: u64,
    /// Approximate setup/staging latency of one original HTTP blob request.
    pub raw_request_nanoseconds: u64,
    /// Maximum simultaneous raw blob fetches across worker jobs.
    pub raw_parallelism: u32,
    pub decode_tar_bytes_per_second: u64,
    pub decode_gzip_bytes_per_second: u64,
    pub decode_xz_bytes_per_second: u64,
    pub decode_zstd_bytes_per_second: u64,
    pub per_entry_nanoseconds: u64,
    pub startup_nanoseconds: u64,
}

impl Default for PackageTransferCost {
    fn default() -> Self {
        const MIB: u64 = 1 << 20;
        Self {
            download_bytes_per_second: 128 * MIB,
            archive_download_bytes_per_second: 128 * MIB,
            raw_request_nanoseconds: 2_000_000,
            // One worker-wide budget: enough concurrent small requests to
            // hide network and filesystem latency even on a busy LAN.
            raw_parallelism: 64,
            decode_tar_bytes_per_second: 512 * MIB,
            decode_gzip_bytes_per_second: 128 * MIB,
            decode_xz_bytes_per_second: 24 * MIB,
            decode_zstd_bytes_per_second: 64 * MIB,
            per_entry_nanoseconds: 20_000,
            startup_nanoseconds: 75_000_000,
        }
    }
}

mod catalog;
#[cfg(all(unix, feature = "store"))]
pub use catalog::Candidate;
#[cfg(all(unix, feature = "store"))]
pub use catalog::{MAX_CATALOG_CANDIDATES, MAX_CATALOG_COVERAGE, MAX_ORIGINS_PER_PACKAGE};
pub use catalog::{
    OriginRouteCosts, PackageCatalog, PackageDeliveryLimits, PackageRouteEstimates,
    RetainedRouteEstimates,
};

impl PackageTransferCost {
    /// Reject invalid or nonsensical estimates before scheduler admission.
    /// # Errors
    /// Returns an error for a zero or excessive rate.
    pub fn validate(self) -> Result<()> {
        let rates = [
            self.download_bytes_per_second,
            self.archive_download_bytes_per_second,
            self.decode_tar_bytes_per_second,
            self.decode_gzip_bytes_per_second,
            self.decode_xz_bytes_per_second,
            self.decode_zstd_bytes_per_second,
        ];
        ensure!(
            rates
                .iter()
                .all(|&rate| (1..=1_000_000_000_000).contains(&rate))
                && self.per_entry_nanoseconds <= 1_000_000_000
                && self.startup_nanoseconds <= 60_000_000_000
                && self.raw_request_nanoseconds <= 60_000_000_000
                && (1..=256).contains(&self.raw_parallelism),
            "invalid original-package transfer cost estimate"
        );
        Ok(())
    }

    /// Default estimate for downloading a retained original archive.
    #[must_use = "the retained source estimate drives archive selection"]
    pub const fn retained_route(self) -> PackageRouteCost {
        PackageRouteCost {
            bytes_per_second: self.archive_download_bytes_per_second,
            request_nanoseconds: self.raw_request_nanoseconds,
        }
    }

    /// Estimate raw transfer for a set of currently missing blobs, including
    /// request overhead once per parallel batch. Invalid estimates cannot select an archive.
    #[must_use = "raw delivery cost determines whether an archive can save time"]
    pub fn raw_transfer_nanoseconds(self, bytes: u128, files: usize) -> Option<u128> {
        if files == 0 || self.validate().is_err() {
            return None;
        }
        let batches = (files as u128).div_ceil(u128::from(self.raw_parallelism));
        let transfer =
            bytes.saturating_mul(1_000_000_000) / u128::from(self.download_bytes_per_second);
        Some(
            transfer
                .saturating_add(batches.saturating_mul(u128::from(self.raw_request_nanoseconds))),
        )
    }

    /// Predict savings over exact-blob delivery for an arbitrary archive
    /// route. Charge the complete archive expansion and receiver import,
    /// not just the requested subset. A zero or unknown rate is ineligible.
    #[must_use = "only positive savings merit original reconstruction"]
    pub fn route_savings_nanoseconds(
        self,
        raw_bytes: u128,
        raw_files: usize,
        package: PackageTransportMetadata,
        transfer_nanoseconds: u128,
    ) -> Option<u128> {
        let raw_cost = self.raw_transfer_nanoseconds(raw_bytes, raw_files)?;
        let archive_cost =
            transfer_nanoseconds.saturating_add(self.package_processing_nanoseconds(package));
        raw_cost
            .checked_sub(archive_cost)
            .filter(|&saving| saving > 0)
    }

    /// Predict time saved by a retained archive over raw content delivery.
    #[must_use = "only a positive saving merits original reconstruction"]
    pub fn predicted_savings_nanoseconds(
        self,
        raw_bytes: u128,
        raw_files: usize,
        archive: PackageArchive,
    ) -> Option<u128> {
        self.route_savings_nanoseconds(
            raw_bytes,
            raw_files,
            archive.metadata(),
            self.retained_route()
                .completion_nanoseconds(archive.source.size)?,
        )
    }

    /// Full decoder and per-entry service, excluding network setup and bytes.
    #[must_use = "forecast must charge complete archive expansion"]
    pub fn package_processing_nanoseconds(self, package: PackageTransportMetadata) -> u128 {
        const SECOND: u128 = 1_000_000_000;
        let decode_rate = match package.source.identity.compression {
            PackageCompression::Tar => self.decode_tar_bytes_per_second,
            PackageCompression::Gzip => self.decode_gzip_bytes_per_second,
            PackageCompression::Xz => self.decode_xz_bytes_per_second,
            PackageCompression::Zstd => self.decode_zstd_bytes_per_second,
        };
        u128::from(package.expanded_bytes) * SECOND / u128::from(decode_rate.max(1))
            + u128::from(package.entry_count) * u128::from(self.per_entry_nanoseconds)
            + u128::from(self.startup_nanoseconds)
    }

    /// Complete service for retained archive reconstruction excluding wire bytes.
    #[must_use = "forecast must charge complete archive expansion"]
    pub fn archive_processing_nanoseconds(self, archive: PackageArchive) -> u128 {
        self.package_processing_nanoseconds(archive.metadata())
            + u128::from(self.raw_request_nanoseconds)
    }
}

/// Verified archive metadata is independent of whether compressed bytes are
/// retained in a CAS, obtainable from a peer, or available from an origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageTransportMetadata {
    pub source: PackageSource,
    pub tree: crate::TreeId,
    pub expanded_bytes: u64,
    pub entry_count: u64,
}

/// Receiver-specific measured or configured cost of one archive source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRouteCost {
    pub bytes_per_second: u64,
    pub request_nanoseconds: u64,
}

impl PackageRouteCost {
    /// Time to obtain the complete encoded archive, including route setup.
    /// More detailed receiver forecasts may supply their exact completion
    /// estimate directly instead of reducing it to a nominal byte rate.
    #[must_use = "route completion is an advisory transfer cost"]
    pub fn completion_nanoseconds(self, bytes: u64) -> Option<u128> {
        self.valid().then(|| {
            (u128::from(bytes) * 1_000_000_000).div_ceil(u128::from(self.bytes_per_second))
                + u128::from(self.request_nanoseconds)
        })
    }

    #[must_use = "invalid route measurements must be excluded"]
    pub const fn valid(self) -> bool {
        self.bytes_per_second > 0
            && self.bytes_per_second <= 1_000_000_000_000
            && self.request_nanoseconds <= 60_000_000_000
    }
}

/// Select one complete immutable archive representation, without conflating
/// its verified content identity with its current delivery location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackageRoute {
    Retained(crate::BlobRef),
    Origin(PackageOrigin),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageOffer {
    pub package: PackageTransportMetadata,
    pub route: PackageRoute,
}

impl PackageOffer {
    #[must_use = "only retained routes have a physical CAS blob reference"]
    pub const fn retained_archive(&self) -> Option<PackageArchive> {
        let PackageRoute::Retained(blob) = &self.route else {
            return None;
        };
        Some(PackageArchive {
            source: self.package.source,
            tree: self.package.tree,
            blob: *blob,
            expanded_bytes: self.package.expanded_bytes,
            entry_count: self.package.entry_count,
        })
    }
}

/// Original compressed transport representation of a verified package tree.
/// This is deliberately not part of the build's semantic filesystem identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageArchive {
    pub source: PackageSource,
    pub tree: crate::TreeId,
    pub blob: crate::BlobRef,
    /// All regular-file bytes decoded, including files not needed by this job.
    pub expanded_bytes: u64,
    /// Every archive tree entry contributes to decoder and index overhead.
    pub entry_count: u64,
}

impl PackageArchive {
    #[must_use = "archive delivery shares the same verified package metadata"]
    pub const fn metadata(self) -> PackageTransportMetadata {
        PackageTransportMetadata {
            source: self.source,
            tree: self.tree,
            expanded_bytes: self.expanded_bytes,
            entry_count: self.entry_count,
        }
    }
}

#[cfg(test)]
mod retained_package_tests {
    use super::*;
    use crate::{BlobRef, ContentId, TreeEntry, TreeManifest, TreeMetadata, TreePath};
    use std::collections::BTreeMap;

    fn package(entries: &[(&str, TreeEntry)]) -> Result<RetainedPackage> {
        let manifest = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: entries
                .iter()
                .map(|(path, entry)| Ok((TreePath::new(path.as_bytes().to_vec())?, entry.clone())))
                .collect::<Result<BTreeMap<_, _>>>()?,
        };
        Ok(RetainedPackage {
            receipt: PackageReceipt {
                source: PackageSource {
                    identity: PackageIdentity {
                        sha256: [17; 32],
                        compression: PackageCompression::Gzip,
                    },
                    size: 123,
                },
                tree: manifest.id()?,
            },
            manifest,
        })
    }

    fn file(bytes: &[u8]) -> TreeEntry {
        TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(bytes),
                size: bytes.len() as u64,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        }
    }

    #[test]
    fn registry_source_checks_provenance_topology_and_manifest() -> Result<()> {
        let directory = TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY);
        let entries = [
            ("crate-1.0.0", directory.clone()),
            ("crate-1.0.0/Cargo.toml", file(b"[package]")),
            ("crate-1.0.0/src", directory.clone()),
            ("crate-1.0.0/src/lib.rs", file(b"pub fn run() {}")),
            ("crate-1.0.0/src/duplicate.rs", file(b"pub fn run() {}")),
        ];
        let valid = package(&entries)?;
        let identity = valid.receipt.source.identity;
        let verified = valid.verify_registry(identity, "crate-1.0.0")?;
        assert_eq!(verified.manifest(), &valid.manifest);
        assert_eq!(
            verified.blobs(),
            &BTreeMap::from([
                (ContentId::of(b"[package]"), 9),
                (ContentId::of(b"pub fn run() {}"), 15)
            ])
        );
        assert_eq!(verified.blobs(), &valid.manifest.blobs()?);
        assert!(valid.verify_registry(identity, "crate-1.0.1").is_err());
        assert!(valid.verify_registry(identity, "../crate-1.0.0").is_err());
        assert!(
            valid
                .validate(PackageIdentity {
                    sha256: [0; 32],
                    ..identity
                })
                .is_err()
        );

        let mut modified = valid;
        modified.receipt.tree = crate::TreeId([0; 32]);
        assert!(modified.verify_registry(identity, "crate-1.0.0").is_err());

        let outside = package(&[
            entries[0].clone(),
            entries[1].clone(),
            ("crate-1.0.0-other", directory),
        ])?;
        assert!(outside.verify_registry(identity, "crate-1.0.0").is_err());

        let missing = package(&[entries[0].clone()])?;
        assert!(missing.verify_registry(identity, "crate-1.0.0").is_err());

        let link = package(&[
            entries[0].clone(),
            entries[1].clone(),
            (
                "crate-1.0.0/link",
                TreeEntry::Symlink {
                    target: b"Cargo.toml".to_vec(),
                    modified: crate::TreeTimestamp::COMPILER,
                },
            ),
        ])?;
        assert!(link.verify_registry(identity, "crate-1.0.0").is_err());
        Ok(())
    }
}

#[cfg(test)]
mod transport_cost_tests {
    use super::*;
    use crate::{BlobRef, ContentId, TreeId};

    #[test]
    fn full_package_expansion_can_outweigh_bandwidth_savings() {
        // A signed GCC system original on Asus: large full package, but the
        // real compiler closure needs only part of it.
        let archive = PackageArchive {
            source: PackageSource {
                identity: PackageIdentity {
                    sha256: [17; 32],
                    compression: PackageCompression::Zstd,
                },
                size: 67_257_103,
            },
            tree: TreeId([31; 32]),
            blob: BlobRef {
                id: ContentId([23; 32]),
                size: 67_257_103,
            },
            expanded_bytes: 242_459_968,
            entry_count: 2855,
        };
        let fast_link = PackageTransferCost::default();
        assert!(
            fast_link
                .predicted_savings_nanoseconds(168_285_404, 285, archive)
                .is_none()
        );
        let slow_link = PackageTransferCost {
            download_bytes_per_second: 20 << 20,
            archive_download_bytes_per_second: 20 << 20,
            ..fast_link
        };
        assert!(
            slow_link
                .predicted_savings_nanoseconds(168_285_404, 285, archive)
                .is_some()
        );
        assert!(
            slow_link
                .predicted_savings_nanoseconds(40_000_000, 12, archive)
                .is_none()
        );
        let changed_decoder = PackageTransferCost {
            decode_zstd_bytes_per_second: 1,
            ..slow_link
        };
        assert!(
            changed_decoder
                .predicted_savings_nanoseconds(168_285_404, 285, archive)
                .is_none()
        );
        let invalid = PackageTransferCost {
            download_bytes_per_second: 0,
            ..slow_link
        };
        assert!(invalid.validate().is_err());
        assert!(
            invalid
                .predicted_savings_nanoseconds(168_285_404, 285, archive)
                .is_none()
        );
        let latency = PackageTransferCost {
            download_bytes_per_second: 1 << 30,
            archive_download_bytes_per_second: 1 << 30,
            raw_request_nanoseconds: 2_000_000,
            raw_parallelism: 1,
            startup_nanoseconds: 0,
            decode_zstd_bytes_per_second: 1 << 30,
            per_entry_nanoseconds: 0,
            ..fast_link
        };
        // Overfetching an original can be faster than many serial HTTP calls.
        assert!(
            latency
                .predicted_savings_nanoseconds(60_000_000, 150, archive)
                .is_some()
        );
        let concurrent = PackageTransferCost {
            raw_parallelism: 16,
            ..latency
        };
        assert!(
            concurrent
                .predicted_savings_nanoseconds(60_000_000, 150, archive)
                .is_none()
        );
    }
}
