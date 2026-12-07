//! A bounded grace tier over the same immutable worker CAS.

use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

use crate::build_runtime::{
    ActionFingerprint, ActionMode, CapturedExecution, ContentId, NativeStore, ResultLease,
};

type Contents = BTreeMap<ContentId, u64>;

struct ProtectedResult {
    expires: Instant,
    contents: Contents,
    _lease: Arc<ResultLease>,
}

#[derive(Default)]
struct State {
    results: VecDeque<ProtectedResult>,
    refs: BTreeMap<ContentId, (u64, usize)>,
    bytes: u64,
}

impl State {
    fn release(&mut self, contents: &Contents) {
        for id in contents.keys() {
            if let Entry::Occupied(mut entry) = self.refs.entry(*id) {
                let (size, count) = entry.get_mut();
                *count -= 1;
                if *count == 0 {
                    self.bytes -= *size;
                    entry.remove();
                }
            }
        }
    }

    fn reap(&mut self, now: Instant) -> Vec<ProtectedResult> {
        let mut expired = Vec::new();
        while self
            .results
            .front()
            .is_some_and(|entry| entry.expires <= now)
        {
            if let Some(entry) = self.results.pop_front() {
                self.release(&entry.contents);
                expired.push(entry);
            }
        }
        expired
    }

    // A CAS allocation can settle after publication (e.g. a deferred ZFS
    // transaction). Reconcile observations of already protected content,
    // even if the new result cannot be admitted. Existing leases are not
    // shortened when the measured allocation grows above the grace budget.
    fn admission_total(&mut self, contents: &Contents, limit: u64) -> Result<Option<u64>> {
        let mut previous_total = 0_u64;
        let mut observed_total = 0_u64;
        let mut additional = 0_u64;
        for (&id, &size) in contents {
            if let Some(&(previous, count)) = self.refs.get(&id) {
                ensure!(count < usize::MAX, "grace reference count overflow");
                previous_total = previous_total
                    .checked_add(previous)
                    .context("grace bytes overflow")?;
                observed_total = observed_total
                    .checked_add(size)
                    .context("grace bytes overflow")?;
            } else {
                additional = additional
                    .checked_add(size)
                    .context("grace bytes overflow")?;
            }
        }
        let reconciled = self
            .bytes
            .checked_sub(previous_total)
            .and_then(|bytes| bytes.checked_add(observed_total))
            .context("invalid grace content accounting")?;
        for (&id, &size) in contents {
            if let Some((previous, _)) = self.refs.get_mut(&id) {
                *previous = size;
            }
        }
        self.bytes = reconciled;
        Ok(reconciled
            .checked_add(additional)
            .filter(|total| *total <= limit))
    }
}

/// Physical allocation budget over distinct result inodes. Existing leases
/// are never evicted early, but a full optional tier cannot delay a build.
#[derive(Clone)]
pub struct ArtifactGrace {
    duration: Duration,
    max_bytes: u64,
    state: Arc<Mutex<State>>,
}

impl ArtifactGrace {
    /// # Errors
    /// Rejects unusable lifetime or storage bounds.
    pub fn new(duration: Duration, max_bytes: u64) -> Result<Self> {
        ensure!(
            !duration.is_zero() && Instant::now().checked_add(duration).is_some() && max_bytes > 0,
            "invalid worker artifact grace policy"
        );
        Ok(Self {
            duration,
            max_bytes,
            state: Arc::new(Mutex::new(State::default())),
        })
    }

    /// Expiry releases only grace leases, not consumer input leases.
    pub fn reap(&self) {
        self.with_reaped(|_| ());
    }

    fn with_reaped<R>(&self, operation: impl FnOnce(&mut State) -> R) -> R {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let expired = state.reap(Instant::now());
        let result = operation(&mut state);
        drop(state);
        // Release CAS pins outside the grace mutex.
        drop(expired);
        result
    }

    #[cfg(test)]
    fn fits(&self, contents: &Contents) -> Result<bool> {
        self.with_reaped(|state| Ok(state.admission_total(contents, self.max_bytes)?.is_some()))
    }

    fn try_commit(&self, lease: Arc<ResultLease>) -> Result<Option<Instant>> {
        let mut lease = Some(lease);
        self.with_reaped(|state| {
            // Read the current allocation snapshot under the grace mutex so
            // concurrent admissions cannot restore an older observation.
            let contents = lease
                .as_ref()
                .context("missing grace lease")?
                .allocated_blobs()?;
            let Some(total) = state.admission_total(&contents, self.max_bytes)? else {
                return Ok(None);
            };
            let expires = Instant::now()
                .checked_add(self.duration)
                .context("grace deadline overflow")?;
            for (&id, &size) in &contents {
                state.refs.entry(id).or_insert((size, 0)).1 += 1;
            }
            state.bytes = total;
            state.results.push_back(ProtectedResult {
                expires,
                contents,
                _lease: lease.take().context("missing grace lease")?,
            });
            Ok(Some(expires))
        })
    }

    // Durable worker publication is mandatory; the grace tier only extends
    // the lifetime of an already committed result.
    pub(super) async fn publish(
        &self,
        store: NativeStore,
        fingerprint: ActionFingerprint,
        captured: &mut CapturedExecution,
        publication_deadline: Instant,
        check: &super::LeaseCheck<'_>,
    ) -> Result<RetainedOutput> {
        let manifest = captured
            .successful_result()
            .context("failed execution cannot be retained")?
            .clone();
        let staging_store = store.clone();
        let (manifest, mut existing) = tokio::task::spawn_blocking(move || {
            let existing = staging_store.reserve_upload(&manifest)?;
            Ok::<_, anyhow::Error>((manifest, existing))
        })
        .await??;
        let mut staged = captured.seal_staged(existing.missing()).await?;
        let mut delay = Duration::from_millis(10);
        loop {
            check()?;
            ensure!(
                Instant::now() < publication_deadline,
                "worker result resident admission deadline exceeded"
            );
            let admission_store = store.clone();
            let (pins, staged_group, admitted) = tokio::task::spawn_blocking(move || {
                let admitted = admission_store.admit_captured_group(&mut existing, &mut staged);
                (existing, staged, admitted)
            })
            .await?;
            existing = pins;
            staged = staged_group;
            match admitted {
                Ok(()) => break,
                Err(error)
                    if error.is::<crate::build_runtime::StageSpaceExhausted>()
                        || error.is::<crate::build_runtime::NativeServiceBusy>() =>
                {
                    let remaining = publication_deadline.saturating_duration_since(Instant::now());
                    ensure!(
                        !remaining.is_zero(),
                        "worker result resident admission deadline exceeded"
                    );
                    tokio::time::sleep(delay.min(remaining)).await;
                    delay = (delay * 2).min(Duration::from_millis(200));
                }
                Err(error) => return Err(error),
            }
        }
        check()?;
        let lease = Arc::new(
            store
                .publish_pinned_async(fingerprint, manifest, staged, ActionMode::Refresh, existing)
                .await?,
        );
        let deadline = if lease.manifest().blobs()?.is_empty() {
            None
        } else {
            self.try_commit(Arc::clone(&lease))?
        };
        Ok(RetainedOutput { lease, deadline })
    }
}

pub(super) struct RetainedOutput {
    pub lease: Arc<ResultLease>,
    pub deadline: Option<Instant>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{Artifact, BlobRef, Eviction, ResultManifest};

    fn result(
        store: &NativeStore,
        bytes: &[u8],
        marker: &[u8],
    ) -> Result<(ActionFingerprint, ResultLease)> {
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: u64::try_from(bytes.len())?,
        };
        let manifest = ResultManifest {
            outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        };
        let fingerprint = ActionFingerprint {
            schema: "test".into(),
            components: BTreeMap::from([("marker".into(), ContentId::of(marker))]),
        };
        let lease = store.publish_pinned(
            &fingerprint,
            &manifest,
            vec![store.stage_expected(blob, bytes)?],
            ActionMode::Refresh,
        )?;
        Ok((fingerprint, lease))
    }

    #[test]
    fn reconciled_allocation_preserves_existing_leases_and_admission_budget() -> Result<()> {
        let shared = ContentId::of(b"shared");
        let new = ContentId::of(b"new");
        let mut state = State {
            refs: BTreeMap::from([(shared, (8192, 2))]),
            bytes: 8192,
            ..State::default()
        };
        let observed = BTreeMap::from([(shared, 4096), (new, 4096)]);
        assert_eq!(state.admission_total(&observed, 8192)?, Some(8192));
        assert_eq!(state.bytes, 4096);
        assert_eq!(
            state.admission_total(&BTreeMap::from([(new, 4097)]), 8192)?,
            None
        );
        // A later upward settlement may put existing leases above budget.
        // Decline the extension, but keep both outstanding references.
        let grown = BTreeMap::from([(shared, 12288)]);
        assert_eq!(state.admission_total(&grown, 8192)?, None);
        assert_eq!(state.bytes, 12288);
        assert_eq!(
            state.admission_total(&BTreeMap::from([(new, 1)]), 8192)?,
            None
        );
        // Old result snapshots retain their earlier charge, but releasing
        // them must subtract the current charge exactly once.
        let original = BTreeMap::from([(shared, 8192)]);
        state.release(&original);
        assert_eq!(
            state.admission_total(&BTreeMap::from([(new, 1)]), 8192)?,
            None
        );
        state.release(&original);
        assert_eq!(
            state.admission_total(&BTreeMap::from([(new, 8192)]), 8192)?,
            Some(8192)
        );
        Ok(())
    }

    #[test]
    fn full_grace_declines_new_content_without_waiting_or_evicting_protected_results() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let (first, lease) = result(&store, b"12345678", b"a")?;
        let allocation = lease.allocated_blobs()?.values().sum::<u64>();
        let pool = ArtifactGrace::new(Duration::from_secs(300), allocation)?;
        assert!(pool.try_commit(Arc::new(lease))?.is_some());
        let (second, lease) = result(&store, b"abcdefgh", b"b")?;
        assert!(!pool.fits(&lease.allocated_blobs()?)?);
        assert!(pool.try_commit(Arc::new(lease))?.is_none());
        assert_eq!(store.evict(first.key()?)?, Eviction::Pinned);
        assert!(matches!(
            store.evict(second.key()?)?,
            Eviction::Removed { .. }
        ));
        // A duplicate consumes zero additional bytes even when full.
        let (duplicate, lease) = result(&store, b"12345678", b"c")?;
        assert!(pool.try_commit(Arc::new(lease))?.is_some());
        assert_eq!(store.evict(first.key()?)?, Eviction::Pinned);
        assert_eq!(store.evict(duplicate.key()?)?, Eviction::Pinned);
        let mut state = pool.state.lock().unwrap();
        assert_eq!(state.bytes, allocation);
        let expired = state.reap(Instant::now() + Duration::from_secs(301));
        assert_eq!(state.bytes, 0);
        drop(state);
        drop(expired);
        assert!(matches!(
            store.evict(first.key()?)?,
            Eviction::Removed { .. }
        ));
        assert!(matches!(
            store.evict(duplicate.key()?)?,
            Eviction::Removed { .. }
        ));
        let (replacement, lease) = result(&store, b"abcdefgh", b"replacement")?;
        assert!(pool.try_commit(Arc::new(lease))?.is_some());
        assert_eq!(store.evict(replacement.key()?)?, Eviction::Pinned);
        Ok(())
    }
}
