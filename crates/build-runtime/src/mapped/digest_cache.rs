//! Bounded, process-local memoization of installed toolchain file digests.
//! The inventory is always rediscovered. No file contents are cached here.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::File,
    hash::Hash,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, Result};
use rustix::fs::{Stat, fstat};

use super::{
    PinnedInput, hash_open_source,
    installation::{self, AttestedFile},
    regular_source_stat,
};
use crate::{
    BlobRef, ContentId, MAX_DESCRIPTOR_BATCH, MetadataClock,
    source::{FileVersion, unchanged, version_is_mature},
};

type Slot = Arc<Mutex<Option<BlobRef>>>;
type VersionGroup = (FileVersion, Vec<usize>, Slot);

/// Resolve a missing descriptor by its index within the current batch.
pub type DescriptorMiss<'a> = dyn FnMut(usize) -> Result<BlobRef> + 'a;
/// Private executor memo for a bounded set of descriptors already opened
/// with the caller's credentials.
///
/// Paths are lookup labels, never authority to
/// open files in the supervisor. Results preserve descriptor order. Only
/// missing entries invoke the caller's local resolver.
pub type DescriptorDigestProvider =
    Arc<dyn Fn(&[(&Path, &File)], &mut DescriptorMiss<'_>) -> Result<Vec<BlobRef>> + Send + Sync>;

#[derive(Clone, Copy)]
pub(super) struct DigestInput<'a> {
    pub path: &'a Path,
    pub file: &'a File,
    pub version: &'a Stat,
}

// The installed-version single-flight slots and scoped descriptor observations
// have different values and ownership, but the same bounded FIFO policy.
struct BoundedEntries<K, V> {
    values: HashMap<K, V>,
    order: VecDeque<K>,
    clock: Option<MetadataClock>,
}

impl<K, V> Default for BoundedEntries<K, V> {
    fn default() -> Self {
        Self {
            values: HashMap::new(),
            order: VecDeque::new(),
            clock: None,
        }
    }
}

impl<K: Eq + Hash + Clone, V> BoundedEntries<K, V> {
    fn synchronize(&mut self, clock: Option<MetadataClock>) {
        if self
            .clock
            .zip(clock)
            .is_none_or(|(previous, current)| !current.accepts(previous))
        {
            self.values.clear();
            self.order.clear();
            self.clock = clock;
        }
    }

    fn insert_new(&mut self, key: K, value: V, capacity: NonZeroUsize) -> Result<()> {
        anyhow::ensure!(
            !self.values.contains_key(&key),
            "duplicate digest memo entry"
        );
        if self.values.len() >= capacity.get() {
            let oldest = self
                .order
                .pop_front()
                .context("digest memo index out of sync")?;
            self.values
                .remove(&oldest)
                .context("missing digest memo entry")?;
        }
        self.order.push_back(key.clone());
        self.values.insert(key, value);
        Ok(())
    }
}

#[derive(Default)]
struct ReuseCounters {
    hits: AtomicU64,
    bytes: AtomicU64,
}

impl ReuseCounters {
    fn record(&self, blob: BlobRef) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(blob.size, Ordering::Relaxed);
    }

    fn snapshot(&self) -> (u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.bytes.load(Ordering::Relaxed),
        )
    }
}

fn open_installed(path: &Path) -> Result<(PathBuf, File, Stat)> {
    let path = path.canonicalize()?;
    let (file, version) = super::open_source(&path)?;
    Ok((path, file, version))
}

fn verify_digest_size(version: &Stat, blob: BlobRef) -> Result<()> {
    anyhow::ensure!(
        blob.size == u64::try_from(version.st_size)?,
        "descriptor digest size mismatch"
    );
    Ok(())
}

/// Cache file digests, not bytes, for quiescent, trusted installed tools.
///
/// Metadata reuse assumes a filesystem that reports changes to ctime/inode
/// identity reliably. Do not use this for mutable build-source files.
pub struct SourceDigestCache {
    capacity: NonZeroUsize,
    entries: Mutex<BoundedEntries<FileVersion, Slot>>,
    catalog_paths: Vec<PathBuf>,
    attested: OnceLock<BTreeMap<PathBuf, AttestedFile>>,
    catalog_reuse: ReuseCounters,
    descriptor_provider: Option<DescriptorDigestProvider>,
}

impl SourceDigestCache {
    #[must_use = "the memo is shared by successive toolchain preparations"]
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity,
            entries: Mutex::default(),
            catalog_paths: Vec::new(),
            attested: OnceLock::new(),
            catalog_reuse: ReuseCounters::default(),
            descriptor_provider: None,
        }
    }

    /// Install a trusted private descriptor memo for mature toolchain files.
    #[must_use = "the returned cache owns the descriptor provider"]
    pub fn with_descriptor_provider(mut self, provider: Option<DescriptorDigestProvider>) -> Self {
        self.descriptor_provider = provider;
        self
    }

    /// Configure trusted local installation catalogs. A supervisor must
    /// resolve these paths in its own filesystem view, not the peer's.
    #[must_use = "the returned cache owns the installation catalog configuration"]
    pub fn with_catalogs(mut self, paths: Vec<PathBuf>) -> Self {
        self.catalog_paths = paths;
        self.attested = OnceLock::new();
        self
    }

    /// Freeze installation attestations from already opened, trusted catalogs.
    /// The caller validates their ownership and filesystem view. Never reopen
    /// the labels, and reject catalogs changed in place during decoding.
    #[must_use = "the returned cache owns the immutable installation snapshot"]
    pub fn with_catalog_files(mut self, files: Vec<(PathBuf, File)>) -> Self {
        let mut attested = BTreeMap::new();
        for (path, file) in files {
            let result = (|| {
                let version = regular_source_stat(&file)?;
                let incoming = installation::InstallationCatalog::load_reader(&file)?;
                unchanged(&version, &fstat(&file)?)?;
                merge_catalog(&mut attested, incoming, self.capacity.get())
            })();
            if let Err(error) = result {
                log::warn!(
                    "Native installation catalog {} unavailable: {error:#}",
                    path.display()
                );
            }
        }
        self.catalog_paths.clear();
        self.attested = OnceLock::from(attested);
        self
    }

    fn attestations(&self) -> &BTreeMap<PathBuf, AttestedFile> {
        self.attested.get_or_init(|| {
            let mut attested = BTreeMap::new();
            for path in &self.catalog_paths {
                if let Err(error) = load_catalog(&mut attested, path, self.capacity.get()) {
                    log::warn!(
                        "Native installation catalog {} unavailable: {error:#}",
                        path.display()
                    );
                }
            }
            attested
        })
    }

    fn catalog_digest(&self, input: &DigestInput<'_>) -> Result<Option<BlobRef>> {
        let blob =
            installation::lookup(self.attestations(), input.path, input.file, input.version)?;
        if let Some(blob) = blob {
            self.catalog_reuse.record(blob);
        }
        Ok(blob)
    }

    /// Count file hashes and bytes avoided by verified installation metadata.
    #[must_use = "reports reused verified package file digests"]
    pub fn catalog_hits(&self) -> (u64, u64) {
        self.catalog_reuse.snapshot()
    }

    /// Hash an installed regular file through the same memo used by mapped
    /// tree capture. Resolve source links before checking the file version.
    /// # Errors
    /// Returns an error for invalid or unstable file contents.
    pub fn file_digest(&self, path: &Path) -> Result<BlobRef> {
        let (path, file, version) = open_installed(path)?;
        self.digest(&path, &file, &version)
    }

    /// Compute verified installed file identities in bounded descriptor
    /// batches. Duplicate physical paths and order are preserved.
    /// # Errors
    /// Returns an error for invalid or unstable file contents.
    pub fn file_digests(
        &self,
        paths: &[PathBuf],
        invocation: Option<&InvocationDigests>,
    ) -> Result<Vec<BlobRef>> {
        let mut result = Vec::with_capacity(paths.len());
        for chunk in paths.chunks(MAX_DESCRIPTOR_BATCH) {
            let opened = chunk
                .iter()
                .map(|path| open_installed(path))
                .collect::<Result<Vec<_>>>()?;
            let inputs = opened
                .iter()
                .map(|(path, file, version)| DigestInput {
                    path,
                    file,
                    version,
                })
                .collect::<Vec<_>>();
            result.extend(self.digest_installed(&inputs, invocation)?);
        }
        Ok(result)
    }

    pub(super) fn digest_installed(
        &self,
        inputs: &[DigestInput<'_>],
        invocation: Option<&InvocationDigests>,
    ) -> Result<Vec<BlobRef>> {
        let Some(invocation) = invocation else {
            return self.digest_many(inputs, None);
        };
        // Reuse observations from identity discovery when preparing the
        // actual installed tree. Each descriptor must still match its
        // mature observed version; fresh files never seed this memo.
        let clock = MetadataClock::capture();
        let mut output = vec![None; inputs.len()];
        let mut pending = Vec::new();
        let mut probes = Vec::new();
        for (index, input) in inputs.iter().enumerate() {
            let (probe, previous) = invocation.memo.probe_version_at(
                InvocationDigests::SCOPE,
                input.version,
                version_is_mature(input.version),
                clock,
            )?;
            if let Some(blob) = previous {
                unchanged(input.version, &fstat(input.file)?)?;
                verify_digest_size(input.version, blob)?;
                invocation.record_reuse(blob);
                output[index] = Some(blob);
            } else {
                pending.push(*input);
                probes.push((index, probe));
            }
        }
        let digests = self.digest_many(&pending, Some(invocation))?;
        let now = MetadataClock::capture();
        for ((index, probe), blob) in probes.into_iter().zip(digests) {
            unchanged(&probe.version, &regular_source_stat(inputs[index].file)?)?;
            invocation.memo.remember_verified_at(&probe, blob, now)?;
            output[index] = Some(blob);
        }
        if clock.is_some_and(|clock| !now.is_some_and(|now| now.accepts(clock))) {
            return inputs
                .iter()
                .map(|input| hash_open_source(input.file, input.version))
                .collect();
        }
        output
            .into_iter()
            .map(|blob| blob.context("missing installed digest"))
            .collect()
    }

    pub(super) fn digest(&self, path: &Path, file: &File, version: &Stat) -> Result<BlobRef> {
        self.digest_many(
            &[DigestInput {
                path,
                file,
                version,
            }],
            None,
        )?
        .pop()
        .context("missing descriptor digest")
    }

    fn digest_many(
        &self,
        inputs: &[DigestInput<'_>],
        invocation: Option<&InvocationDigests>,
    ) -> Result<Vec<BlobRef>> {
        let mut result = Vec::with_capacity(inputs.len());
        for batch in inputs.chunks(MAX_DESCRIPTOR_BATCH) {
            result.extend(self.digest_batch(batch, invocation)?);
        }
        Ok(result)
    }

    fn reserve_slots(
        &self,
        groups: BTreeMap<FileVersion, Vec<usize>>,
        clock: Option<MetadataClock>,
    ) -> Result<Vec<VersionGroup>> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("source digest index poisoned"))?;
        entries.synchronize(clock);
        let result = groups
            .into_iter()
            .map(|(version, indices)| {
                let slot = if let Some(slot) = entries.values.get(&version) {
                    Arc::clone(slot)
                } else {
                    let slot = Arc::new(Mutex::new(None));
                    entries.insert_new(version, Arc::clone(&slot), self.capacity)?;
                    slot
                };
                Ok((version, indices, slot))
            })
            .collect();
        drop(entries);
        result
    }

    fn digest_batch(
        &self,
        inputs: &[DigestInput<'_>],
        invocation: Option<&InvocationDigests>,
    ) -> Result<Vec<BlobRef>> {
        let clock = MetadataClock::capture();
        let mut output = vec![None; inputs.len()];
        let groups = self.group_inputs(inputs, invocation, &mut output, clock.is_some())?;
        // One lock per distinct mature inode version, in globally stable order.
        // Names are still catalog labels, not content identity.
        let slots = self.reserve_slots(groups, clock)?;
        let mut guards = slots
            .iter()
            .map(|(_, _, slot)| {
                slot.lock()
                    .map_err(|_| anyhow::anyhow!("source digest slot poisoned"))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut misses = Vec::new();
        for (position, ((_, indices, _), cached)) in slots.iter().zip(&mut guards).enumerate() {
            if let Some(blob) = **cached {
                verify_group(inputs, indices, blob, &mut output)?;
            } else {
                misses.push(position);
            }
        }
        if !misses.is_empty() {
            let pending = misses
                .iter()
                .map(|position| &inputs[slots[*position].1[0]])
                .collect::<Vec<_>>();
            let blobs = self.resolve_misses(&pending)?;
            anyhow::ensure!(
                blobs.len() == misses.len(),
                "descriptor digest batch length mismatch"
            );
            for (position, blob) in misses.into_iter().zip(blobs) {
                verify_group(inputs, &slots[position].1, blob, &mut output)?;
                *guards[position] = Some(blob);
            }
        }
        drop(guards);
        if clock.is_some_and(|clock| !clock.is_current()) {
            return inputs
                .iter()
                .map(|input| hash_open_source(input.file, input.version))
                .collect();
        }
        output
            .into_iter()
            .map(|blob| blob.context("missing descriptor digest"))
            .collect()
    }

    fn group_inputs(
        &self,
        inputs: &[DigestInput<'_>],
        invocation: Option<&InvocationDigests>,
        output: &mut [Option<BlobRef>],
        reusable_clock: bool,
    ) -> Result<BTreeMap<FileVersion, Vec<usize>>> {
        let mut groups = BTreeMap::<FileVersion, Vec<usize>>::new();
        for (index, input) in inputs.iter().enumerate() {
            let version = FileVersion::from(input.version);
            if !reusable_clock || !version_is_mature(input.version) {
                // A fresh version must never age into a memoized hit. A clock
                // correction can also make a previously mature version fresh.
                let slot = self
                    .entries
                    .lock()
                    .map_err(|_| anyhow::anyhow!("source digest index poisoned"))?
                    .values
                    .get(&version)
                    .cloned();
                if let Some(slot) = slot {
                    *slot
                        .lock()
                        .map_err(|_| anyhow::anyhow!("source digest slot poisoned"))? = None;
                }
                output[index] = Some(hash_open_source(input.file, input.version)?);
            } else if self.descriptor_provider.is_none()
                && let Some(blob) = self.catalog_digest(input)?
            {
                if let Some(invocation) = invocation {
                    invocation.record_catalog_reuse(blob);
                }
                output[index] = Some(blob);
            } else {
                groups.entry(version).or_default().push(index);
            }
        }
        Ok(groups)
    }

    fn resolve_misses(&self, pending: &[&DigestInput<'_>]) -> Result<Vec<BlobRef>> {
        let Some(provider) = &self.descriptor_provider else {
            return pending
                .iter()
                .map(|input| hash_open_source(input.file, input.version))
                .collect();
        };
        let files = pending
            .iter()
            .map(|input| (input.path, input.file))
            .collect::<Vec<_>>();
        provider(&files, &mut |index| {
            // The caller's actual descriptor is the only byte authority.
            let input = pending
                .get(index)
                .context("descriptor miss index out of bounds")?;
            hash_open_source(input.file, input.version)
        })
    }
}

fn verify_group(
    inputs: &[DigestInput<'_>],
    indices: &[usize],
    blob: BlobRef,
    output: &mut [Option<BlobRef>],
) -> Result<()> {
    for &index in indices {
        let input = &inputs[index];
        unchanged(input.version, &fstat(input.file)?)?;
        verify_digest_size(input.version, blob)?;
        output[index] = Some(blob);
    }
    Ok(())
}

fn load_catalog(
    attested: &mut BTreeMap<PathBuf, AttestedFile>,
    path: &Path,
    capacity: usize,
) -> Result<()> {
    merge_catalog(
        attested,
        installation::InstallationCatalog::load(path)?,
        capacity,
    )
}

fn merge_catalog(
    attested: &mut BTreeMap<PathBuf, AttestedFile>,
    incoming: BTreeMap<PathBuf, AttestedFile>,
    capacity: usize,
) -> Result<()> {
    for (path, record) in &incoming {
        anyhow::ensure!(
            attested
                .get(path)
                .is_none_or(|previous| previous.equivalent(*record)),
            "conflicting installed file attestations"
        );
    }
    let additional = incoming
        .keys()
        .filter(|path| !attested.contains_key(*path))
        .count();
    anyhow::ensure!(
        attested.len().saturating_add(additional) <= capacity,
        "installation catalogs exceed digest memo capacity"
    );
    attested.extend(incoming);
    Ok(())
}

impl Default for SourceDigestCache {
    fn default() -> Self {
        Self::new(NonZeroUsize::new(32_768).unwrap_or(NonZeroUsize::MIN))
    }
}

/// Hash a complete regular file already opened by the caller, without opening
/// any path or changing the descriptor's current offset.
/// # Errors
/// Returns an error if the file is not regular or changes while being read.
pub fn hash_descriptor(file: &File) -> Result<BlobRef> {
    let version = regular_source_stat(file)?;
    hash_open_source(file, &version)
}

type DescriptorKey = (ContentId, FileVersion);

type DescriptorEntries = BoundedEntries<DescriptorKey, Option<BlobRef>>;

/// A bounded memo shared by trusted credential-isolated executors.
///
/// Scope is supplied by their supervisor, not by the executor. It includes credentials
/// and filesystem view identity. The memo never reads a file or opens a path.
pub struct DescriptorMemo {
    capacity: NonZeroUsize,
    entries: Mutex<DescriptorEntries>,
}

type ProbeResult = Result<(DescriptorProbe, Option<BlobRef>)>;

pub struct DescriptorProbe {
    key: DescriptorKey,
    version: Stat,
    mature: bool,
    clock: Option<MetadataClock>,
    conflicted: bool,
}

impl DescriptorProbe {
    fn new(scope: ContentId, version: &Stat, mature: bool, clock: Option<MetadataClock>) -> Self {
        Self {
            key: (scope, FileVersion::from(version)),
            version: *version,
            mature: mature && clock.is_some(),
            clock,
            conflicted: false,
        }
    }

    /// Look up a supervisor-owned installation attestation for this pinned
    /// descriptor. The path is only a catalog key, never opened. Reuse the
    /// original admission version and maturity decision; a catalog hit also
    /// verifies that the descriptor has not changed.
    /// # Errors
    /// Returns an error if the descriptor changes during lookup.
    pub fn attested(
        &self,
        cache: &SourceDigestCache,
        path: &Path,
        file: &File,
    ) -> Result<Option<BlobRef>> {
        if !self.mature
            || self.conflicted
            || (cache.catalog_paths.is_empty()
                && cache.attested.get().is_none_or(BTreeMap::is_empty))
        {
            return Ok(None);
        }
        cache.catalog_digest(&DigestInput {
            path,
            file,
            version: &self.version,
        })
    }

    fn lookup(&mut self, entries: &DescriptorEntries) -> Option<BlobRef> {
        if !self.mature {
            return None;
        }
        let value = entries.values.get(&self.key).copied();
        self.conflicted = value == Some(None);
        value.flatten()
    }
}

impl DescriptorMemo {
    #[must_use = "the memo retains verified descriptor versions"]
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity,
            entries: Mutex::default(),
        }
    }

    /// Inspect an actual open descriptor and look up its mature version.
    /// # Errors
    /// Returns an error for invalid descriptors or a poisoned memo.
    pub fn probe(
        &self,
        scope: ContentId,
        file: &File,
    ) -> Result<(DescriptorProbe, Option<BlobRef>)> {
        let version = regular_source_stat(file)?;
        self.probe_version(scope, &version, version_is_mature(&version))
    }

    /// Inspect a bounded batch of pinned descriptors before taking the shared
    /// index lock. Preserve per-descriptor errors and input order.
    /// # Errors
    /// Returns an error for an oversized batch or poisoned memo.
    pub fn probe_batch(&self, scope: ContentId, files: &[File]) -> Result<Vec<ProbeResult>> {
        anyhow::ensure!(
            files.len() <= MAX_DESCRIPTOR_BATCH,
            "descriptor probe batch too large"
        );
        let clock = MetadataClock::capture();
        let mut probes = files
            .iter()
            .map(|file| {
                let version = regular_source_stat(file)?;
                let probe =
                    DescriptorProbe::new(scope, &version, version_is_mature(&version), clock);
                Ok((probe, None))
            })
            .collect::<Vec<ProbeResult>>();
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("descriptor memo poisoned"))?;
        entries.synchronize(clock);
        for (probe, value) in probes.iter_mut().filter_map(|entry| entry.as_mut().ok()) {
            *value = probe.lookup(&entries);
        }
        drop(entries);
        Ok(probes)
    }

    fn probe_version(
        &self,
        scope: ContentId,
        version: &Stat,
        mature: bool,
    ) -> Result<(DescriptorProbe, Option<BlobRef>)> {
        self.probe_version_at(scope, version, mature, MetadataClock::capture())
    }

    fn probe_version_at(
        &self,
        scope: ContentId,
        version: &Stat,
        mature: bool,
        clock: Option<MetadataClock>,
    ) -> Result<(DescriptorProbe, Option<BlobRef>)> {
        let mut probe = DescriptorProbe::new(scope, version, mature, clock);
        let value = if probe.mature {
            let mut entries = self
                .entries
                .lock()
                .map_err(|_| anyhow::anyhow!("descriptor memo poisoned"))?;
            entries.synchronize(clock);
            let value = probe.lookup(&entries);
            drop(entries);
            value
        } else {
            None
        };
        Ok((probe, value))
    }

    /// Publish a digest computed by the private executor under its own
    /// credentials. Reject changed descriptors and conflicting publications.
    /// # Errors
    /// Returns an error for changed versions, wrong size or conflicting digests.
    pub fn remember(&self, probe: &DescriptorProbe, file: &File, blob: BlobRef) -> Result<()> {
        unchanged(&probe.version, &regular_source_stat(file)?)?;
        self.remember_verified(probe, blob)
    }

    // Only called after validation of the version on the pinned inode or
    // its verified readable descriptor.
    fn remember_verified(&self, probe: &DescriptorProbe, blob: BlobRef) -> Result<()> {
        self.remember_verified_at(probe, blob, MetadataClock::capture())
    }

    fn remember_verified_at(
        &self,
        probe: &DescriptorProbe,
        blob: BlobRef,
        clock: Option<MetadataClock>,
    ) -> Result<()> {
        verify_digest_size(&probe.version, blob)?;
        if !probe.mature
            || !clock
                .zip(probe.clock)
                .is_some_and(|(current, previous)| current.accepts(previous))
        {
            return Ok(());
        }
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("descriptor memo poisoned"))?;
        entries.synchronize(clock);
        if let Some(previous) = entries.values.get_mut(&probe.key) {
            if *previous != Some(blob) {
                *previous = None;
                anyhow::bail!("conflicting digest for unchanged descriptor");
            }
            return Ok(());
        }
        entries.insert_new(probe.key, Some(blob), self.capacity)
    }
}

impl Default for DescriptorMemo {
    fn default() -> Self {
        Self::new(NonZeroUsize::new(32_768).unwrap_or(NonZeroUsize::MIN))
    }
}

/// Exact content identities from a previously captured tree. Retention and
/// authorization belong to the enclosing observation, not to this index.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct FileDigestEvidence {
    clock: Option<MetadataClock>,
    versions: BTreeMap<FileVersion, BlobRef>,
}

impl FileDigestEvidence {
    pub(super) fn new(clock: Option<MetadataClock>) -> Self {
        Self {
            clock,
            ..Self::default()
        }
    }

    pub(super) fn record(&mut self, version: FileVersion, blob: BlobRef) -> Result<()> {
        if let Some(previous) = self.versions.insert(version, blob) {
            anyhow::ensure!(previous == blob, "conflicting captured file identities");
        }
        Ok(())
    }
}

/// Bounded source observations belonging to one compiler invocation.
/// Unlike the supervisor's installed-toolchain memo this is never shared
/// across compile requests.
#[derive(Default)]
pub struct InvocationDigests {
    memo: DescriptorMemo,
    reuse: ReuseCounters,
    catalog_reuse: ReuseCounters,
}

impl InvocationDigests {
    const SCOPE: ContentId = ContentId([0; 32]);

    /// Admit authenticated tree identities into this invocation only.
    ///
    /// Actual pinned descriptors must still match the full mature version
    /// when consumed. Never import an unverified artifact or a standalone
    /// path/mtime cache.
    ///
    /// # Errors
    /// Conflicting identities or an inconsistent bounded memo.
    pub fn restore_tree_evidence(&self, evidence: &FileDigestEvidence) -> Result<()> {
        let clock = MetadataClock::capture();
        if !clock
            .zip(evidence.clock)
            .is_some_and(|(current, previous)| current.accepts(previous))
        {
            return Ok(());
        }
        let mut entries = self
            .memo
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("source digest memo poisoned"))?;
        entries.synchronize(clock);
        // A contradictory artifact must not partly replace live identities.
        for (&version, &blob) in &evidence.versions {
            if version.is_mature()
                && let Some(previous) = entries.values.get(&(Self::SCOPE, version))
            {
                anyhow::ensure!(
                    *previous == Some(blob),
                    "conflicting retained source identity"
                );
            }
        }
        for (&version, &blob) in &evidence.versions {
            if version.is_mature() {
                let key = (Self::SCOPE, version);
                if !entries.values.contains_key(&key) {
                    entries.insert_new(key, Some(blob), self.memo.capacity)?;
                }
            }
        }
        drop(entries);
        Ok(())
    }

    /// Reuse a mature, already-observed regular inode within the current
    /// preparation. Fresh versions are always read, even on repeated calls.
    /// # Errors
    /// Returns an error for changed, inaccessible or nonregular sources.
    pub fn digest_input(&self, input: &PinnedInput) -> Result<BlobRef> {
        let clock = MetadataClock::capture();
        let mature = clock
            .zip(input.mature)
            .is_some_and(|(current, previous)| current.accepts(previous));
        let (probe, previous) =
            self.memo
                .probe_version_at(Self::SCOPE, &input.version, mature, clock)?;
        if let Some(blob) = previous {
            input.verify()?;
            verify_digest_size(&input.version, blob)?;
            if clock.is_some_and(MetadataClock::is_current) {
                self.record_reuse(blob);
                return Ok(blob);
            }
        }
        let data = input.open_data()?;
        let blob = hash_open_source(&data, &probe.version)?;
        // open_data verified the same inode and hash_open_source checked
        // its version after reading. No additional fstat is needed.
        self.memo.remember_verified(&probe, blob)?;
        Ok(blob)
    }

    /// The number of file reads and logical bytes avoided by reuse within
    /// the request (not by the independent installation digest catalog).
    #[must_use = "reports avoided source reads"]
    pub fn reuse(&self) -> (u64, u64) {
        self.reuse.snapshot()
    }

    /// Installation attestations actually consulted during this invocation.
    /// A subsequent descriptor-memo hit is counted separately by `reuse()`.
    #[must_use = "reports invocation-local reuse of verified installation metadata"]
    pub fn catalog_reuse(&self) -> (u64, u64) {
        self.catalog_reuse.snapshot()
    }

    fn record_catalog_reuse(&self, blob: BlobRef) {
        self.catalog_reuse.record(blob);
    }

    fn record_reuse(&self, blob: BlobRef) {
        self.reuse.record(blob);
    }
}

#[cfg(all(test, feature = "store"))]
mod tests {
    use super::*;
    use crate::mapped::open_source;
    use std::{fs, io::Seek};

    // Prepare all independent source trees before waiting for the real inode
    // timestamp race window. Keep fresh-admission checks before that wait and
    // mutation checks after it; no clock override or synthetic stat is needed.
    #[test]
    fn mature_source_digest_contracts() -> Result<()> {
        let root = tempfile::tempdir()?;
        let scope_version_capacity = prepare_scope_version_capacity(root.path())?;
        let batch_isolation = prepare_batch_isolation(root.path())?;
        let provider_mutation = prepare_provider_mutation(root.path())?;
        let invocation_observations = prepare_invocation_observations(root.path())?;
        let ordered_batches = prepare_ordered_batches(root.path())?;
        let shared_observations = prepare_shared_observations(root.path())?;
        let private_namespace = prepare_private_namespace(root.path())?;
        let version_invalidation = prepare_version_invalidation(root.path())?;
        let tree_evidence = prepare_retained_tree_evidence(root.path())?;
        std::thread::sleep(std::time::Duration::from_secs(3));
        scope_version_capacity().context("scope version capacity")?;
        batch_isolation().context("batch isolation")?;
        provider_mutation().context("provider mutation")?;
        invocation_observations().context("invocation observations")?;
        ordered_batches().context("ordered batches")?;
        shared_observations().context("shared observations")?;
        private_namespace().context("private namespace")?;
        version_invalidation().context("version invalidation")?;
        tree_evidence().context("retained tree evidence")?;
        Ok(())
    }

    fn prepare_retained_tree_evidence(root: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
        use crate::{MappedMetadata, MappedTree, TreeMetadata, TreePath};
        let path = root.join("tree-evidence-source");
        fs::write(&path, b"before")?;
        let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        mapping.add_file(
            TreePath::new(b"source".to_vec())?,
            path.clone(),
            MappedMetadata::Preserve,
        )?;
        let fresh = mapping.clone().prepare()?.file_digest_evidence()?;
        Ok(move || {
            let fresh_memo = InvocationDigests::default();
            fresh_memo.restore_tree_evidence(&fresh)?;
            let input = PinnedInput::open(&path, false)?;
            assert_eq!(
                fresh_memo.digest_input(&input)?.id,
                ContentId::of(b"before")
            );
            assert_eq!(
                fresh_memo.reuse().0,
                0,
                "fresh capture must not age into reuse"
            );
            let previous = mapping.clone().prepare()?;
            let evidence = previous.file_digest_evidence()?;
            let memo = InvocationDigests::default();
            memo.restore_tree_evidence(&evidence)?;
            let current = mapping
                .clone()
                .prepare_with_references(&|_, _| Ok(None), Some(&memo))?;
            assert_eq!(current.id(), previous.id());
            assert_eq!(
                memo.reuse(),
                (1, 6),
                "matching captured inode should avoid a new read"
            );
            fs::write(&path, b"after!")?;
            let changed = mapping.prepare_with_references(&|_, _| Ok(None), Some(&memo))?;
            assert_ne!(
                changed.id(),
                previous.id(),
                "same-size rewrite must not reuse retained content"
            );
            assert_eq!(memo.reuse(), (1, 6));
            Ok(())
        })
    }

    #[test]
    fn descriptor_digest_is_independent_of_shared_read_offset() -> Result<()> {
        use std::io::{Read, SeekFrom};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("input");
        fs::write(&path, b"complete bytes")?;
        let mut file = File::open(path)?;
        let mut prefix = [0; 3];
        file.read_exact(&mut prefix)?;
        let expected = BlobRef {
            id: ContentId::of(b"complete bytes"),
            size: 14,
        };
        assert_eq!(hash_descriptor(&file)?, expected);
        assert_eq!(file.stream_position()?, 3);
        file.seek(SeekFrom::End(0))?;
        assert_eq!(hash_descriptor(&file)?, expected);
        assert_eq!(file.stream_position()?, expected.size);
        Ok(())
    }

    fn prepare_scope_version_capacity(root: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
        let dir = root.join("scope_version_capacity");
        fs::create_dir(&dir)?;
        let path = dir.join("tool");
        let other = dir.join("other");
        fs::write(&path, b"version1")?;
        fs::write(&other, b"version2")?;
        let memo = DescriptorMemo::new(NonZeroUsize::MIN);
        let scope = ContentId::of(b"uid and namespace A");
        let unrelated = ContentId::of(b"uid and namespace B");
        let (fresh, _) = open_source(&path)?;
        let (probe, hit) = memo.probe(scope, &fresh)?;
        assert!(hit.is_none());
        memo.remember(&probe, &fresh, hash_descriptor(&fresh)?)?;
        Ok(move || {
            let (file, _) = open_source(&path)?;
            let (probe, hit) = memo.probe(scope, &file)?;
            assert!(hit.is_none(), "fresh versions never seed later hits");
            let expected = hash_descriptor(&file)?;
            memo.remember(&probe, &file, expected)?;
            let (second, _) = open_source(&path)?;
            assert_eq!(memo.probe(scope, &second)?.1, Some(expected));
            assert!(memo.probe(unrelated, &second)?.1.is_none());
            let (probe, _) = memo.probe(scope, &second)?;
            let wrong = BlobRef {
                id: ContentId::of(b"not the actual contents"),
                ..expected
            };
            assert!(memo.remember(&probe, &second, wrong).is_err());
            assert!(memo.probe(scope, &second)?.1.is_none());
            let (other, _) = open_source(&other)?;
            let (probe, hit) = memo.probe(scope, &other)?;
            assert!(hit.is_none());
            memo.remember(&probe, &other, hash_descriptor(&other)?)?;
            assert!(memo.probe(scope, &second)?.1.is_none());
            let (probe, _) = memo.probe(scope, &second)?;
            fs::write(&path, b"modified")?;
            assert!(memo.remember(&probe, &second, expected).is_err());
            assert!(memo.probe(scope, &second)?.1.is_none());
            Ok(())
        })
    }

    fn prepare_batch_isolation(root: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
        let dir = root.join("batch_isolation");
        fs::create_dir(&dir)?;
        let path = dir.join("tool");
        fs::write(&path, b"installed")?;
        Ok(move || {
            let fresh = dir.join("fresh");
            fs::write(&fresh, b"new")?;
            let memo = DescriptorMemo::default();
            let scope = ContentId::of(b"scope");
            let (file, _) = open_source(&path)?;
            let (probe, _) = memo.probe(scope, &file)?;
            let expected = hash_descriptor(&file)?;
            memo.remember(&probe, &file, expected)?;
            let files = [
                File::open(&path)?,
                File::open(dir)?,
                File::open(&fresh)?,
                File::open(&path)?,
            ];
            let mut batch = memo.probe_batch(scope, &files)?.into_iter();
            assert_eq!(batch.next().context("missing hit")??.1, Some(expected));
            assert!(batch.next().context("missing invalid descriptor")?.is_err());
            assert_eq!(batch.next().context("missing fresh descriptor")??.1, None);
            assert_eq!(
                batch.next().context("missing repeated descriptor")??.1,
                Some(expected)
            );
            assert!(batch.next().is_none());
            let other = memo.probe_batch(ContentId::of(b"other"), &files[..1])?;
            assert!(
                other
                    .into_iter()
                    .next()
                    .context("missing scoped result")??
                    .1
                    .is_none()
            );
            Ok(())
        })
    }

    fn prepare_provider_mutation(root: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
        let dir = root.join("provider_mutation");
        fs::create_dir(&dir)?;
        let path = dir.join("tool");
        fs::write(&path, b"before")?;
        Ok(move || {
            let changed = path.clone();
            let provider: DescriptorDigestProvider = Arc::new(move |_, _| {
                fs::write(&changed, b"after!")?;
                Ok(vec![BlobRef {
                    id: ContentId::of(b"before"),
                    size: 6,
                }])
            });
            let cache = SourceDigestCache::default().with_descriptor_provider(Some(provider));
            assert!(cache.file_digest(&path).is_err());
            Ok(())
        })
    }

    fn prepare_invocation_observations(root: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
        use crate::{MappedMetadata, MappedTree, TreeMetadata, TreePath};
        let dir = root.join("invocation_observations");
        fs::create_dir(&dir)?;
        let path = dir.join("source.rs");
        fs::write(&path, b"before")?;
        let memo = InvocationDigests::default();
        let identity = PinnedInput::open(&path, true)?;
        let before = memo.digest_input(&identity)?;
        assert_eq!(before.id, ContentId::of(b"before"));
        assert_eq!(memo.reuse(), (0, 0));
        Ok(move || {
            // A digest observed in the racy window cannot age into a valid hit.
            let identity = PinnedInput::open(&path, true)?;
            assert_eq!(memo.digest_input(&identity)?, before);
            assert_eq!(memo.reuse(), (0, 0));

            let map = || -> Result<MappedTree> {
                let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
                mapping.add_file(
                    TreePath::new(b"source.rs".to_vec())?,
                    path.clone(),
                    MappedMetadata::Normalize(TreeMetadata::COMPILER_DIRECTORY.modified),
                )?;
                Ok(mapping)
            };
            let observed = map()?.prepare_with_references(&|_, _| Ok(None), Some(&memo))?;
            assert_eq!(observed.id(), map()?.prepare()?.id());
            assert_eq!(memo.reuse(), (1, before.size));
            let next = InvocationDigests::default();
            let installed = SourceDigestCache::default();
            assert_eq!(
                installed.file_digests(std::slice::from_ref(&path), Some(&next))?,
                [before]
            );
            assert_eq!(next.reuse(), (0, 0));
            assert_eq!(
                map()?
                    .prepare_with_references(&|_, _| Ok(None), Some(&next))?
                    .id(),
                observed.id()
            );
            assert_eq!(next.reuse(), (1, before.size));
            fs::write(&path, b"after!")?;
            assert!(memo.digest_input(&identity).is_err());
            let identity = PinnedInput::open(&path, true)?;
            let after = memo.digest_input(&identity)?;
            assert_eq!(after.id, ContentId::of(b"after!"));
            assert_eq!(memo.digest_input(&identity)?, after);
            assert_eq!(memo.reuse(), (1, before.size));
            let observed = map()?.prepare_with_references(&|_, _| Ok(None), Some(&memo))?;
            assert_eq!(observed.id(), map()?.prepare()?.id());
            assert_eq!(memo.reuse(), (1, before.size));
            Ok(())
        })
    }

    fn prepare_ordered_batches(root: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
        use crate::{MappedMetadata, MappedTree, TreeMetadata, TreePath, TreeTimestamp};
        let dir = root.join("ordered_batches");
        fs::create_dir(&dir)?;
        let paths = (0_u8..70)
            .map(|index| {
                let path = dir.join(format!("tool-{index:03}"));
                fs::write(&path, [index])?;
                Ok(path)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(move || {
            let batches = Arc::new(Mutex::new(Vec::new()));
            let observed = Arc::clone(&batches);
            let provider: DescriptorDigestProvider = Arc::new(move |files, resolve| {
                assert!(!files.is_empty() && files.len() <= MAX_DESCRIPTOR_BATCH);
                observed
                    .lock()
                    .map_err(|_| anyhow::anyhow!("batch counter poisoned"))?
                    .push(files.len());
                (0..files.len()).map(resolve).collect()
            });
            let cache =
                SourceDigestCache::default().with_descriptor_provider(Some(Arc::clone(&provider)));
            let actual = cache.file_digests(&paths, None)?;
            let expected = (0_u8..70)
                .map(|index| BlobRef {
                    id: ContentId::of(&[index]),
                    size: 1,
                })
                .collect::<Vec<_>>();
            assert_eq!(actual, expected);
            let take_batches = || -> Result<Vec<usize>> {
                Ok(std::mem::take(
                    &mut *batches
                        .lock()
                        .map_err(|_| anyhow::anyhow!("batch counter poisoned"))?,
                ))
            };
            let verify_cold_batches = |sizes: &[usize]| {
                assert_eq!(sizes.iter().sum::<usize>(), paths.len());
                assert!(
                    sizes.len() <= paths.len().div_ceil(MAX_DESCRIPTOR_BATCH) + 1,
                    "descriptor requests are not amortized: {sizes:?}"
                );
            };
            verify_cold_batches(&take_batches()?);
            assert_eq!(
                cache.file_digests(
                    &[paths[69].clone(), paths[0].clone(), paths[69].clone()],
                    None
                )?,
                [expected[69], expected[0], expected[69]]
            );
            assert_eq!(take_batches()?, Vec::<usize>::new());
            let metadata = TreeMetadata {
                mode: 0o755,
                modified: TreeTimestamp {
                    seconds: 0,
                    nanoseconds: 0,
                },
            };
            let mapping = || -> Result<MappedTree> {
                let mut mapping = MappedTree::new(metadata);
                for (index, path) in paths.iter().enumerate() {
                    mapping.add_file(
                        TreePath::new(format!("tool-{index:03}").into_bytes())?,
                        path.clone(),
                        MappedMetadata::Normalize(metadata.modified),
                    )?;
                }
                Ok(mapping)
            };
            let fresh = SourceDigestCache::default().with_descriptor_provider(Some(provider));
            assert_eq!(
                mapping()?.prepare_with_cache(&fresh, None)?.id(),
                mapping()?.prepare()?.id()
            );
            verify_cold_batches(&take_batches()?);
            // Freshly rewritten, same-length bytes must be hashed instead of
            // entering the mature descriptor memo or reusing the old digest.
            fs::write(&paths[0], [255])?;
            assert_eq!(
                cache.file_digests(&paths[..2], None)?[0].id,
                ContentId::of(&[255])
            );
            assert_eq!(take_batches()?, Vec::<usize>::new());
            Ok(())
        })
    }

    fn prepare_shared_observations(root: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
        use crate::{MappedMetadata, MappedTree, TreeMetadata, TreePath};
        let dir = root.join("shared_observations");
        fs::create_dir(&dir)?;
        let path = dir.join("tool");
        let alias = dir.join("alias");
        fs::write(&path, b"initial")?;
        fs::hard_link(&path, &alias)?;
        Ok(move || {
            let calls = Arc::new(AtomicU64::new(0));
            let counted = Arc::clone(&calls);
            let provider: DescriptorDigestProvider = Arc::new(move |files, resolve| {
                counted.fetch_add(u64::try_from(files.len())?, Ordering::Relaxed);
                (0..files.len()).map(resolve).collect()
            });
            let cache = SourceDigestCache::default().with_descriptor_provider(Some(provider));
            let invocation = InvocationDigests::default();
            let initial = cache.file_digests(
                &[path.clone(), alias.clone(), path.clone()],
                Some(&invocation),
            )?;
            assert_eq!(initial, [initial[0]; 3]);
            let initial = initial[0];
            assert_eq!(calls.load(Ordering::Relaxed), 1);

            let metadata = TreeMetadata::COMPILER_DIRECTORY;
            let mapping = || -> Result<MappedTree> {
                let mut mapping = MappedTree::new(metadata);
                mapping.add_file(
                    TreePath::new(b"tool".to_vec())?,
                    alias.clone(),
                    MappedMetadata::Normalize(metadata.modified),
                )?;
                Ok(mapping)
            };
            let observed = mapping()?.prepare_with_cache(&cache, Some(&invocation))?;
            assert_eq!(observed.id(), mapping()?.prepare()?.id());
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            assert_eq!(invocation.reuse(), (1, initial.size));

            let independent = InvocationDigests::default();
            assert_eq!(
                mapping()?
                    .prepare_with_cache(&cache, Some(&independent))?
                    .id(),
                observed.id()
            );
            assert_eq!(independent.reuse(), (0, 0));
            assert_eq!(calls.load(Ordering::Relaxed), 1);

            fs::write(&alias, b"changed")?;
            assert_ne!(
                mapping()?
                    .prepare_with_cache(&cache, Some(&invocation))?
                    .id(),
                observed.id()
            );
            assert_eq!(invocation.reuse(), (1, initial.size));
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            Ok(())
        })
    }

    fn prepare_private_namespace(root: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
        use crate::{
            InstallationCatalog, MappedMetadata, MappedTree, TreeMetadata, TreePath, TreeTimestamp,
        };
        let dir = root.join("private_namespace");
        fs::create_dir(&dir)?;
        let path = dir.join("tool");
        fs::write(&path, b"original")?;
        let alternate = dir.join("private-tool");
        fs::write(&alternate, b"private!")?;
        Ok(move || {
            let metadata = TreeMetadata {
                mode: 0o755,
                modified: TreeTimestamp {
                    seconds: 0,
                    nanoseconds: 0,
                },
            };
            let mut mapping = MappedTree::new(metadata);
            mapping.add_file(
                TreePath::new(b"tool".to_vec())?,
                path.clone(),
                MappedMetadata::Normalize(metadata.modified),
            )?;
            let prepared = mapping.prepare()?;
            let (catalog, report) = InstallationCatalog::from_prepared(&prepared)?;
            assert_eq!(report.verified_files, 1);
            let catalog_path = dir.join("installation.catalog");
            catalog.write(File::create(&catalog_path)?)?;
            let expected = BlobRef {
                id: ContentId::of(b"original"),
                size: 8,
            };
            let warm: DescriptorDigestProvider =
                Arc::new(move |files, _| Ok(vec![expected; files.len()]));
            let warm_cache = SourceDigestCache::default()
                .with_catalogs(vec![catalog_path.clone()])
                .with_descriptor_provider(Some(warm));
            assert_eq!(warm_cache.file_digest(&path)?, expected);
            assert!(warm_cache.attested.get().is_none());
            assert_eq!(warm_cache.catalog_hits(), (0, 0));
            let cold: DescriptorDigestProvider =
                Arc::new(|files, resolve| (0..files.len()).map(resolve).collect());
            let cold_cache = SourceDigestCache::default()
                .with_catalogs(vec![catalog_path])
                .with_descriptor_provider(Some(cold));
            // The caller's filesystem view can name a different inode at
            // the installation catalog path. Resolve the actual descriptor,
            // not the supervisor's pathname or its recorded digest.
            let (mut file, version) = open_source(&alternate)?;
            assert_eq!(
                cold_cache.digest(&path, &file, &version)?.id,
                ContentId::of(b"private!")
            );
            assert_eq!(file.stream_position()?, 0);
            assert!(cold_cache.attested.get().is_none());
            assert_eq!(cold_cache.catalog_hits(), (0, 0));
            fs::write(&path, b"changed!")?;
            assert_eq!(
                cold_cache.file_digest(&path)?.id,
                ContentId::of(b"changed!")
            );
            assert_eq!(cold_cache.catalog_hits(), (0, 0));
            Ok(())
        })
    }

    fn prepare_version_invalidation(root: &Path) -> Result<impl FnOnce() -> Result<()> + use<>> {
        let dir = root.join("version_invalidation");
        fs::create_dir(&dir)?;
        let path = dir.join("tool");
        let other = dir.join("other");
        fs::write(&path, b"version1")?;
        fs::write(&other, b"other")?;
        // Both files mature before the shared fixture runs.
        Ok(move || {
            let calls = Arc::new(AtomicU64::new(0));
            let observed = Arc::clone(&calls);
            let provider: DescriptorDigestProvider = Arc::new(move |files, resolve| {
                observed.fetch_add(u64::try_from(files.len())?, Ordering::Relaxed);
                (0..files.len()).map(resolve).collect()
            });
            let cache =
                SourceDigestCache::new(NonZeroUsize::MIN).with_descriptor_provider(Some(provider));
            let initial = cache.file_digest(&path)?;
            assert_eq!(initial.id, ContentId::of(b"version1"));
            assert_eq!(cache.file_digest(&path)?, initial);
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            let other_digest = cache.file_digest(&other)?;
            assert_eq!(other_digest.id, ContentId::of(b"other"));
            assert_eq!(cache.file_digest(&other)?, other_digest);
            assert_eq!(calls.load(Ordering::Relaxed), 2);
            // With capacity one the previous version must be resolved again.
            assert_eq!(cache.file_digest(&path)?, initial);
            assert_eq!(calls.load(Ordering::Relaxed), 3);
            assert_eq!(cache.file_digest(&path)?, initial);
            assert_eq!(calls.load(Ordering::Relaxed), 3);
            let replacement = dir.join("replacement");
            fs::write(&replacement, b"version2")?;
            fs::rename(&replacement, &path)?;
            assert_eq!(cache.file_digest(&path)?.id, ContentId::of(b"version2"));
            fs::write(&path, b"version3")?;
            assert_eq!(cache.file_digest(&path)?.id, ContentId::of(b"version3"));
            assert_eq!(
                calls.load(Ordering::Relaxed),
                3,
                "fresh versions must bypass the shared provider"
            );
            Ok(())
        })
    }
}
