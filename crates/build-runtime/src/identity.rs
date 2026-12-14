use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};

use sccache_binary_codec::encoding;
use serde::{Deserialize, Serialize};

/// BLAKE3 digest of the exact uncompressed bytes of a file or input component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContentId(#[serde(with = "serde_bytes")] pub [u8; 32]);

impl ContentId {
    #[must_use = "the digest identifies the content"]
    pub fn of(data: &[u8]) -> Self {
        Self(*blake3::hash(data).as_bytes())
    }
    /// The fixed-width binary digest, suitable for hashing into another identity.
    #[must_use = "the digest bytes identify the content"]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Canonical lowercase hexadecimal for textual presentation only.
    #[must_use = "the text represents the digest"]
    pub fn to_hex(self) -> String {
        blake3::Hash::from_bytes(self.0).to_hex().to_string()
    }
}

/// Identifies an action's semantic inputs, not its resulting bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ActionKey(#[serde(with = "serde_bytes")] pub [u8; 32]);

/// Identifies the complete terminal result, including exit status, diagnostics and metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResultId(#[serde(with = "serde_bytes")] pub [u8; 32]);

/// Controls admission and successful action publication, not semantic identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionMode {
    /// Reuse an existing result and reject a different ordinary publication.
    Reuse,
    /// Compile even if a result exists, and replace it only on successful commit.
    Refresh,
}

/// A versioned set of input-component digests suitable for cache-key auditing.
///
/// Callers must account for all observable inputs. The schema identifies the
/// compiler's normalization and hashing policy, not its physical host. Only
/// component digests, not the original environment or source contents, belong
/// here.
///
/// # Examples
///
/// ```
/// use sccache_build::{ActionFingerprint, ContentId};
/// use std::collections::{BTreeMap, BTreeSet};
///
/// let original = ActionFingerprint {
///     schema: "example-compiler-v1".into(),
///     components: BTreeMap::from([
///         ("source".into(), ContentId::of(b"int x;")),
///         ("flags".into(), ContentId::of(b"-O2")),
///     ]),
/// };
/// let mut changed = original.clone();
/// changed.components.insert("flags".into(), ContentId::of(b"-O3"));
/// assert_ne!(original.key()?, changed.key()?);
/// assert_eq!(original.differing_components(&changed), BTreeSet::from(["flags"]));
/// # Ok::<(), anyhow::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionFingerprint {
    pub schema: String,
    pub components: BTreeMap<String, ContentId>,
}

impl ActionFingerprint {
    /// Hash the complete, deterministically ordered fingerprint.
    ///
    /// # Errors
    /// Returns an error if the fingerprint cannot be encoded.
    pub fn key(&self) -> Result<ActionKey> {
        Ok(ActionKey(typed_digest(
            crate::result_identity::KEY_DOMAIN,
            self,
        )?))
    }

    /// Report added, removed or changed input components. A schema change must
    /// be compared separately because it may change their interpretation.
    #[must_use = "the returned set reports the differences"]
    pub fn differing_components<'a>(&'a self, other: &'a Self) -> BTreeSet<&'a str> {
        self.components
            .keys()
            .chain(other.components.keys())
            .filter(|key| self.components.get(*key) != other.components.get(*key))
            .map(String::as_str)
            .collect()
    }
}

/// Content identity and expected logical length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    pub id: ContentId,
    pub size: u64,
}

impl BlobRef {
    /// Maximum typed wire length: byte-string length tag, 32 digest bytes
    /// and a ten-byte unsigned 64-bit Postcard varint.
    pub const MAX_ENCODED_BYTES: usize = 1 + 32 + 10;

    /// Verify that the observed bytes have exactly the declared length and identity.
    ///
    /// # Errors
    /// The observed content differs from this reference.
    pub fn verify(self, actual: Self) -> Result<()> {
        self.verify_size(actual.size)?;
        ensure!(self.id == actual.id, BlobIntegrityError::Digest);
        Ok(())
    }

    /// Check the exact logical length independently of the digest.
    ///
    /// # Errors
    /// The observed logical length differs from this reference.
    pub fn verify_size(self, actual: u64) -> Result<()> {
        ensure!(
            self.size == actual,
            BlobIntegrityError::Length {
                expected: self.size,
                actual
            }
        );
        Ok(())
    }
}

/// A locally captured immutable byte sequence. Its digest is calculated once
/// and reused when the bytes enter a prepared CAS tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedBytes {
    blob: BlobRef,
    data: std::sync::Arc<[u8]>,
}

impl CapturedBytes {
    /// # Errors
    /// The byte length cannot be represented by the CAS.
    pub fn new(data: Vec<u8>) -> Result<Self> {
        let blob = BlobRef {
            id: ContentId::of(&data),
            size: u64::try_from(data.len())?,
        };
        Ok(Self {
            blob,
            data: data.into(),
        })
    }

    #[must_use = "the digest identifies the captured contents"]
    pub const fn blob(&self) -> BlobRef {
        self.blob
    }

    #[must_use = "the slice is the captured content"]
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    pub(crate) fn into_data(self) -> std::sync::Arc<[u8]> {
        self.data
    }
}

/// Validate an exact, duplicate-free request against a declared content closure.
///
/// A request cannot widen authority or charge the same digest twice.
/// Empty subsets are valid; operation-specific admission limits are separate.
///
/// # Errors
/// A digest is undeclared, has a conflicting length, or is repeated.
pub fn validate_blob_subset(
    declared: &BTreeMap<ContentId, u64>,
    requested: &[BlobRef],
) -> Result<()> {
    ensure!(
        requested.len() <= declared.len(),
        "content subset exceeds declaration"
    );
    let mut seen = BTreeSet::new();
    for blob in requested {
        ensure!(
            declared.get(&blob.id) == Some(&blob.size),
            "undeclared or incorrect content reference {:?}",
            blob.id
        );
        ensure!(
            seen.insert(blob.id),
            "duplicate content reference {:?}",
            blob.id
        );
    }
    Ok(())
}

/// A caller-owned upload source failed locally. Reopening or changing the
/// transport cannot repair a broken immutable input or an IPC producer.
#[derive(Debug)]
pub struct LocalUploadError;

impl std::fmt::Display for LocalUploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native local upload source failed")
    }
}

impl std::error::Error for LocalUploadError {}

/// Distinguish invalid immutable bytes from interrupted streams and storage errors.
#[derive(Debug)]
pub enum BlobIntegrityError {
    Length { expected: u64, actual: u64 },
    Digest,
}

impl std::fmt::Display for BlobIntegrityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Length { expected, actual } => {
                write!(f, "native blob length {actual} differs from {expected}")
            }
            Self::Digest => f.write_str("native blob digest mismatch"),
        }
    }
}

impl std::error::Error for BlobIntegrityError {}

/// The kind of filesystem object promised by an output declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutputKind {
    /// One regular file at the declared path. If the admitted input tree
    /// contains this file, execution receives a private copy for replacement.
    /// An unchanged optional replacement is omitted from the result.
    File,
    /// A complete directory snapshot, including any remaining input entries.
    Tree,
    /// New entries only, with deterministic compiler metadata. Existing
    /// inputs must remain intact. Use Tree for an exact metadata snapshot.
    GeneratedTree,
    /// New regular files immediately inside an existing directory. Explicit
    /// named file outputs are captured independently and excluded.
    GeneratedFiles,
    /// A compiler-produced byte delta to append to the caller's existing
    /// regular file. The previous caller contents are not compilation inputs.
    AppendFile,
    /// A compiler-selected regular file whose parent directories may be
    /// created during execution and successful result publication.
    FileWithParents,
}

impl OutputKind {
    #[must_use = "regular replacement semantics depend on the file contract"]
    pub const fn is_regular_file(self) -> bool {
        matches!(self, Self::File | Self::FileWithParents)
    }

    const fn artifact_kind(self) -> Self {
        match self {
            Self::FileWithParents => Self::File,
            other => other,
        }
    }

    #[must_use = "directory outputs must be captured using directory descriptors"]
    pub const fn is_tree(self) -> bool {
        matches!(
            self,
            Self::Tree | Self::GeneratedTree | Self::GeneratedFiles
        )
    }
}

/// One materialized compiler output, with metadata separate from content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Artifact {
    File { blob: BlobRef, mode: Option<u32> },
    Tree(crate::TreeManifest),
    GeneratedTree(crate::TreeManifest),
    GeneratedFiles(crate::TreeManifest),
    AppendFile { blob: BlobRef, mode: Option<u32> },
}

impl Artifact {
    #[must_use = "the output kind is part of the execution contract"]
    pub const fn kind(&self) -> OutputKind {
        match self {
            Self::File { .. } => OutputKind::File,
            Self::AppendFile { .. } => OutputKind::AppendFile,
            Self::Tree(_) => OutputKind::Tree,
            Self::GeneratedTree(_) => OutputKind::GeneratedTree,
            Self::GeneratedFiles(_) => OutputKind::GeneratedFiles,
        }
    }

    /// Iterate over the logical regular-file references, retaining duplicate
    /// contents at independently materialized paths.
    pub(crate) fn file_blobs(&self) -> impl Iterator<Item = BlobRef> + '_ {
        let (file, tree) = match self {
            Self::File { blob, .. } | Self::AppendFile { blob, .. } => (Some(*blob), None),
            Self::Tree(tree) | Self::GeneratedTree(tree) | Self::GeneratedFiles(tree) => {
                (None, Some(tree))
            }
        };
        file.into_iter().chain(tree.into_iter().flat_map(|tree| {
            tree.entries.values().filter_map(|entry| match entry {
                crate::TreeEntry::File { blob, .. } => Some(*blob),
                _ => None,
            })
        }))
    }

    fn collect_validated_blobs(
        &self,
        mut insert: impl FnMut(ContentId, u64) -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::File { blob, mode } | Self::AppendFile { blob, mode } => {
                ensure!(
                    mode.is_none_or(|mode| mode & !0o777 == 0),
                    "unsupported output mode"
                );
                insert(blob.id, blob.size)?;
            }
            Self::Tree(tree) | Self::GeneratedTree(tree) | Self::GeneratedFiles(tree) => {
                if matches!(self, Self::GeneratedFiles(_)) {
                    ensure!(
                        tree.entries
                            .iter()
                            .all(|(path, entry)| !path.as_bytes().contains(&b'/')
                                && matches!(entry, crate::TreeEntry::File { .. })),
                        "generated files must be flat regular files"
                    );
                }
                tree.collect_validated_blobs(insert)?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_file_blob(&self) -> BlobRef {
        match self {
            Self::File { blob, .. } | Self::AppendFile { blob, .. } => *blob,
            Self::Tree(_) | Self::GeneratedTree(_) | Self::GeneratedFiles(_) => {
                panic!("expected a regular file")
            }
        }
    }
}

/// Result of a successful cacheable compilation.
///
/// Output names are opaque compiler artifact keys, not filesystem paths. A
/// consumer must map them to its own validated output declarations. Failed or
/// non-cacheable actions must not be published as successful results.
///
/// # Examples
///
/// The result identity covers output metadata; identical content at two
/// different paths contributes twice to logical delivery but only once to
/// the verified CAS closure returned by [`Self::blobs`].
///
/// ```
/// use sccache_build::{Artifact, BlobRef, ContentId, ResultManifest};
/// use std::collections::BTreeMap;
///
/// let blob = BlobRef { id: ContentId::of(b"object"), size: 6 };
/// let file = Artifact::File { blob, mode: Some(0o644) };
/// let mut manifest = ResultManifest {
///     exit_code: 0,
///     outputs: BTreeMap::from([("first".into(), file.clone()), ("second".into(), file)]),
///     stdout: None,
///     stderr: None,
/// };
/// assert_eq!(manifest.logical_bytes()?, 12);
/// assert_eq!(manifest.blobs()?, BTreeMap::from([(blob.id, 6)]));
/// let original = manifest.id()?;
/// manifest.outputs.insert("second".into(), Artifact::File { blob, mode: Some(0o755) });
/// assert_ne!(manifest.id()?, original);
/// manifest.stderr = Some(BlobRef { size: 7, ..blob });
/// assert!(manifest.blobs().is_err());
/// # Ok::<(), anyhow::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultManifest {
    /// Normal compiler exit status. Failed results contain diagnostics only.
    pub exit_code: u8,
    pub outputs: BTreeMap<String, Artifact>,
    pub stdout: Option<BlobRef>,
    pub stderr: Option<BlobRef>,
}

impl ResultManifest {
    /// Hash the complete result independently of action identity.
    ///
    /// # Errors
    /// Returns an error if the manifest cannot be encoded.
    pub fn id(&self) -> Result<ResultId> {
        Ok(self.identity_with_size()?.0)
    }

    pub(crate) fn identity_with_size(&self) -> Result<(ResultId, u64)> {
        self.validate_outcome()?;
        let (digest, size) = encoding().digest_with_size(b"sccache-result-v3\0", self)?;
        Ok((ResultId(digest), size))
    }

    #[must_use = "distinguishes successful producer results from diagnostic-only failures"]
    pub const fn success(&self) -> bool {
        self.exit_code == 0
    }

    fn validate_outcome(&self) -> Result<()> {
        ensure!(self.exit_code <= 125, "non-cacheable process status");
        ensure!(
            self.success() || self.outputs.is_empty(),
            "failed result contains producer artifacts"
        );
        Ok(())
    }

    /// Charge every independently materialized file, including duplicate
    /// content, rather than just the unique CAS bytes.
    /// # Errors
    /// Returns an error if the logical size overflows.
    pub fn logical_bytes(&self) -> Result<u64> {
        let mut total = 0_u64;
        let mut count = |blob: BlobRef| -> Result<()> {
            total = total
                .checked_add(blob.size)
                .context("native result logical size overflow")?;
            Ok(())
        };
        for blob in self
            .outputs
            .values()
            .flat_map(Artifact::file_blobs)
            .chain(self.stdout)
            .chain(self.stderr)
        {
            count(blob)?;
        }
        Ok(total)
    }

    /// Iterate over each unique content reference, checking that repeated
    /// content IDs agree about their lengths.
    ///
    /// # Errors
    /// Returns an error if the same digest has conflicting declared lengths.
    pub fn blobs(&self) -> Result<BTreeMap<ContentId, u64>> {
        self.validate_outcome()?;
        self.collect_blobs(self.outputs.values())
    }

    /// Unique content closure of the selected output keys, including diagnostics.
    /// The complete manifest remains the authority for result identity. Callers
    /// validate selection against the action declaration; absent optional outputs
    /// contribute no content.
    ///
    /// # Errors
    /// Returns an error for an invalid artifact or inconsistent content length.
    pub fn selected_blobs(&self, selected: &BTreeSet<String>) -> Result<BTreeMap<ContentId, u64>> {
        self.validate_outcome()?;
        self.collect_blobs(
            self.outputs
                .iter()
                .filter(|(name, _)| selected.contains(*name))
                .map(|(_, artifact)| artifact),
        )
    }

    /// Validate every artifact while returning only the requested content.
    /// Unselected outputs must still agree with selected content lengths.
    ///
    /// # Errors
    /// Invalid artifact metadata or inconsistent content lengths.
    pub(crate) fn validated_selection(
        &self,
        selected: &BTreeSet<String>,
    ) -> Result<BTreeMap<ContentId, u64>> {
        let blobs = self.selected_blobs(selected)?;
        let mut unselected = BTreeMap::new();
        for (name, artifact) in &self.outputs {
            if selected.contains(name) {
                continue;
            }
            artifact.collect_validated_blobs(|id, size| {
                if let Some(previous) = blobs.get(&id) {
                    ensure!(*previous == size, "inconsistent lengths for content {id:?}");
                    Ok(())
                } else {
                    insert_blob(&mut unselected, id, size)
                }
            })?;
        }
        Ok(blobs)
    }

    pub(crate) fn validate_output_contract<'a>(
        &self,
        mut required: impl Iterator<Item = &'a String>,
        expected: impl Fn(&str) -> Option<OutputKind>,
    ) -> Result<()> {
        self.validate_outcome()?;
        ensure!(
            !self.success() || required.all(|name| self.outputs.contains_key(name)),
            "missing required output"
        );
        for (name, artifact) in &self.outputs {
            ensure!(
                expected(name).map(OutputKind::artifact_kind) == Some(artifact.kind()),
                "unexpected output name or kind"
            );
        }
        Ok(())
    }

    fn collect_blobs<'a>(
        &self,
        outputs: impl Iterator<Item = &'a Artifact>,
    ) -> Result<BTreeMap<ContentId, u64>> {
        let mut blobs = BTreeMap::new();
        let mut insert = |id, size| insert_blob(&mut blobs, id, size);
        for artifact in outputs {
            artifact.collect_validated_blobs(&mut insert)?;
        }
        for blob in self.stdout.into_iter().chain(self.stderr) {
            insert(blob.id, blob.size)?;
        }
        Ok(blobs)
    }
}

fn insert_blob(blobs: &mut BTreeMap<ContentId, u64>, id: ContentId, size: u64) -> Result<()> {
    if let Some(previous) = blobs.insert(id, size) {
        ensure!(previous == size, "inconsistent lengths for content {id:?}");
    }
    Ok(())
}

pub fn typed_digest(domain: &[u8], value: &impl Serialize) -> Result<[u8; 32]> {
    encoding()
        .digest(domain, value)
        .context("encoding native build identity")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_action_fixture_and_digest_are_stable_across_decoders() -> Result<()> {
        let fingerprint = ActionFingerprint {
            schema: "s".into(),
            components: BTreeMap::from([("x".into(), ContentId([0xab; 32]))]),
        };
        // One-byte lengths for schema, map, key and digest, followed by bytes.
        let mut expected = vec![1, b's', 1, 1, b'x', 32];
        expected.extend_from_slice(&[0xab; 32]);
        assert_eq!(encoding().encode(&fingerprint)?, expected);
        let expected_key = blake3::hash(
            &[
                b"sccache-typed-postcard-v1\0".as_slice(),
                b"sccache-action-v1\0",
                expected.as_slice(),
            ]
            .concat(),
        );
        assert_eq!(fingerprint.key()?.0, *expected_key.as_bytes());
        let decoded: ActionFingerprint = encoding().decode(&expected)?;
        let streamed: ActionFingerprint =
            encoding().decode_from(expected.as_slice(), expected.len() as u64)?;
        assert_eq!(decoded, fingerprint);
        assert_eq!(streamed.key()?, fingerprint.key()?);
        assert!(encoding().decode::<ContentId>(&[31; 32]).is_err());
        assert_eq!(
            ContentId::of(b"raw bytes").0,
            *blake3::hash(b"raw bytes").as_bytes()
        );
        Ok(())
    }

    #[test]
    fn subset_authority_requires_exact_unique_content() -> Result<()> {
        let a = BlobRef {
            id: ContentId::of(b"a"),
            size: 1,
        };
        let b = BlobRef {
            id: ContentId::of(b"bb"),
            size: 2,
        };
        let declared = BTreeMap::from([(a.id, a.size), (b.id, b.size)]);
        validate_blob_subset(&declared, &[])?;
        validate_blob_subset(&declared, &[b, a])?;
        assert!(validate_blob_subset(&declared, &[a, a]).is_err());
        assert!(validate_blob_subset(&declared, &[BlobRef { size: 2, ..a }]).is_err());
        assert!(
            validate_blob_subset(
                &declared,
                &[BlobRef {
                    id: ContentId::of(b"c"),
                    size: 1
                }]
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn component_identity_is_order_independent_and_schema_sensitive() -> Result<()> {
        let a = ContentId::of(b"a");
        let b = ContentId::of(b"b");
        let first = ActionFingerprint {
            schema: "rust-v1".into(),
            components: BTreeMap::from([("args".into(), a), ("env".into(), b)]),
        };
        let mut second = ActionFingerprint {
            schema: first.schema.clone(),
            components: BTreeMap::from([("env".into(), b), ("args".into(), a)]),
        };
        assert_eq!(first.key()?, second.key()?);
        second.schema = "rust-v2".into();
        assert_ne!(first.key()?, second.key()?);
        second.components.remove("env");
        second.components.insert("toolchain".into(), b);
        assert_eq!(
            first.differing_components(&second),
            BTreeSet::from(["env", "toolchain"])
        );
        Ok(())
    }

    #[test]
    fn result_tree_closure_rejects_conflicting_lengths_across_outputs() -> Result<()> {
        use crate::{TreeEntry, TreeManifest, TreeMetadata, TreePath, TreeTimestamp};
        let metadata = TreeMetadata {
            mode: 0o644,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        };
        let blob = BlobRef {
            id: ContentId::of(b"object"),
            size: 6,
        };
        let tree = |second: BlobRef| -> Result<Artifact> {
            Ok(Artifact::Tree(TreeManifest {
                root: TreeMetadata {
                    mode: 0o755,
                    ..metadata
                },
                entries: BTreeMap::from([
                    (
                        TreePath::new(b"a".to_vec())?,
                        TreeEntry::File { blob, metadata },
                    ),
                    (
                        TreePath::new(b"b".to_vec())?,
                        TreeEntry::File {
                            blob: second,
                            metadata,
                        },
                    ),
                ]),
            }))
        };
        let mut result = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([
                ("tree".into(), tree(blob)?),
                ("file".into(), Artifact::File { blob, mode: None }),
            ]),
            stdout: Some(blob),
            stderr: None,
        };
        let selected = BTreeSet::from(["file".into()]);
        assert_eq!(result.blobs()?, BTreeMap::from([(blob.id, blob.size)]));
        assert_eq!(result.validated_selection(&selected)?, result.blobs()?);
        let wrong = BlobRef { size: 7, ..blob };
        result.outputs.insert("tree".into(), tree(wrong)?);
        assert!(result.blobs().is_err());
        assert!(result.validated_selection(&selected).is_err());
        result.outputs.insert("tree".into(), tree(blob)?);
        result.stdout = Some(wrong);
        assert!(result.blobs().is_err());
        assert!(result.validated_selection(&selected).is_err());
        Ok(())
    }

    #[test]
    fn result_identity_includes_diagnostics_and_modes() -> Result<()> {
        let blob = BlobRef {
            id: ContentId::of(b"file"),
            size: 4,
        };
        let mut result = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob,
                    mode: Some(0o644),
                },
            )]),
            stdout: None,
            stderr: None,
        };
        let first = result.id()?;
        result.stderr = Some(blob);
        assert_ne!(first, result.id()?);
        assert_eq!(result.blobs()?.len(), 1);
        assert_eq!(
            result.selected_blobs(&BTreeSet::new())?,
            BTreeMap::from([(blob.id, blob.size)])
        );
        result.stderr = None;
        assert!(result.selected_blobs(&BTreeSet::new())?.is_empty());
        assert_eq!(
            result.selected_blobs(&BTreeSet::from(["obj".into()]))?,
            result.blobs()?
        );
        assert!(
            result
                .selected_blobs(&BTreeSet::from(["optional".into()]))?
                .is_empty()
        );
        if let Some(Artifact::File { mode, .. }) = result.outputs.get_mut("obj") {
            *mode = Some(0o755);
        }
        assert_ne!(first, result.id()?);
        result.stdout = Some(BlobRef { size: 5, ..blob });
        assert!(result.blobs().is_err());
        Ok(())
    }
}
