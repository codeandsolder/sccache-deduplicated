//! Durable enrollment authorization, independent of certificate lifetime.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Mutex, RwLock, RwLockReadGuard},
};

use anyhow::{Context, Result, ensure};

use serde::{Deserialize, Serialize};

use super::{PeerId, Role};

const REGISTRY_LIMIT: u64 = 16 * 1024 * 1024;
const REGISTRY_MAGIC: &[u8] = b"SCCACHE-REGISTRY-POSTCARD-1\0";
const PREVIOUS_NODE_MAGIC: &[u8] = b"SCCREG02";

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Record {
    role: Role,
    revoked: bool,
}

type Records = BTreeMap<PeerId, Record>;

const fn codec() -> sccache_binary_codec::Codec {
    sccache_binary_codec::encoding().with_limit(REGISTRY_LIMIT - REGISTRY_MAGIC.len() as u64)
}

fn publish(
    path: &Path,
    records: &RwLock<Records>,
    updated: Records,
    revocations: Option<&tokio::sync::watch::Sender<u64>>,
) -> Result<()> {
    let bytes = codec().encode(&updated)?;
    ensure!(
        bytes.len() as u64 <= REGISTRY_LIMIT - REGISTRY_MAGIC.len() as u64,
        "enrollment registry too large"
    );
    sccache_atomic_file::replace(path, sccache_atomic_file::Durability::File, |file| {
        file.write_all(REGISTRY_MAGIC)?;
        Ok(file.write_all(&bytes)?)
    })?;
    // Readers see the previous committed state until the in-memory publication.
    // Once renamed, install the new state even if the directory sync fails.
    let previous = {
        let mut current = records
            .write()
            .map_err(|_| anyhow::anyhow!("enrollment registry poisoned"))?;
        std::mem::replace(&mut *current, updated)
    };
    drop(previous);
    if let Some(revisions) = revocations {
        revisions.send_modify(|revision| *revision = revision.wrapping_add(1));
    }
    sccache_atomic_file::sync_parent(path)?;
    Ok(())
}

fn lock_registry(path: &Path) -> Result<fs::File> {
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lock");
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)?;
    lock.try_lock()
        .context("enrollment registry already in use")?;
    Ok(lock)
}

fn decode_registry(bytes: &[u8]) -> Result<Records> {
    let payload = bytes
        .strip_prefix(REGISTRY_MAGIC)
        .context("unsupported enrollment registry format; offline migration required")?;
    Ok(codec().decode(payload)?)
}

// Only the explicit offline upgrade command understands the previous layout.
// Its fixed record width allows strict length validation before any allocation.
fn decode_previous_registry(bytes: &[u8]) -> Result<Records> {
    const WIDTH: usize = 37;
    let (bytes, unified) = bytes
        .strip_prefix(PREVIOUS_NODE_MAGIC)
        .map_or((bytes, false), |body| (body, true));
    let (count, payload) = bytes
        .split_first_chunk::<8>()
        .context("truncated previous enrollment registry")?;
    let count = u64::from_le_bytes(*count);
    let (entries, remainder) = payload.as_chunks::<WIDTH>();
    ensure!(
        remainder.is_empty() && count == entries.len() as u64,
        "invalid previous enrollment registry length"
    );
    let mut records = Records::new();
    for record in entries {
        let id = PeerId::from_digest(record[..32].try_into()?);
        let retired_submission = match u32::from_le_bytes(record[32..36].try_into()?) {
            1 => false,
            2 if !unified => true,
            _ => anyhow::bail!("invalid previous enrollment role"),
        };
        let revoked = match record[36] {
            0 => false,
            1 => true,
            _ => anyhow::bail!("invalid previous enrollment revocation flag"),
        };
        ensure!(
            records
                .last_key_value()
                .is_none_or(|(previous, _)| *previous < id),
            "previous enrollment registry is not strictly ordered"
        );
        records.insert(
            id,
            Record {
                role: Role::Node,
                revoked: revoked || retired_submission,
            },
        );
    }
    Ok(records)
}

/// One scheduler-owned registry; its persistent tombstones prevent re-enrollment
/// of a revoked key using an otherwise valid bootstrap credential.
pub struct Registry {
    path: PathBuf,
    records: RwLock<Records>,
    // Serialize the entire read-modify-persist transaction without holding
    // the read-side authorization lock over filesystem operations.
    writers: Mutex<()>,
    revocations: tokio::sync::watch::Sender<u64>,
    _lock: fs::File,
}

impl Registry {
    /// Initialize a new durable empty registry before creating a cluster CA.
    /// Never call this to recover an established cluster.
    ///
    /// # Errors
    /// Returns an error if the records cannot be initialized or opened.
    pub fn initialize(path: &Path) -> Result<Self> {
        Self::open_inner(path, true)
    }

    /// Open durable enrollment records; never recover missing or corrupt data as empty.
    ///
    /// # Errors
    /// Returns an error for unreadable or invalid persisted records.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_inner(path, false)
    }

    /// Convert either the retired split-role registry or the marked unified
    /// node registry while the scheduler is stopped. Preserve executor keys
    /// and all tombstones; permanently retire separate submission identities.
    /// # Errors
    /// Returns an error for a locked, missing, invalid or unwritable registry.
    pub fn migrate(path: &Path) -> Result<bool> {
        let _lock = lock_registry(path)?;
        let bytes = sccache_bounded_io::read_file(fs::File::open(path)?, REGISTRY_LIMIT)
            .context("read offline enrollment registry")?;
        if bytes.starts_with(REGISTRY_MAGIC) {
            decode_registry(&bytes)?;
            return Ok(false);
        }
        let updated = decode_previous_registry(&bytes)?;
        publish(path, &RwLock::new(Records::new()), updated, None)?;
        Ok(true)
    }

    fn open_inner(path: &Path, initialize: bool) -> Result<Self> {
        let lock = lock_registry(path)?;
        let records = match fs::File::open(path) {
            Ok(file) => RwLock::new(decode_registry(&sccache_bounded_io::read_file(
                file,
                REGISTRY_LIMIT,
            )?)?),
            Err(error) if initialize && error.kind() == std::io::ErrorKind::NotFound => {
                let records = RwLock::new(Records::new());
                publish(path, &records, Records::new(), None)?;
                records
            }
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            path: path.to_owned(),
            records,
            writers: Mutex::new(()),
            revocations: tokio::sync::watch::channel(0).0,
            _lock: lock,
        })
    }

    fn read_records(&self) -> Result<RwLockReadGuard<'_, Records>> {
        ensure!(
            !self.writers.is_poisoned(),
            "enrollment registry writer poisoned"
        );
        self.records
            .read()
            .map_err(|_| anyhow::anyhow!("enrollment registry poisoned"))
    }

    pub(crate) fn register(&self, id: PeerId, role: Role) -> Result<()> {
        let _writer = self
            .writers
            .lock()
            .map_err(|_| anyhow::anyhow!("enrollment registry writer poisoned"))?;
        let records = self.read_records()?;
        if let Some(record) = records.get(&id) {
            ensure!(
                !record.revoked && record.role == role,
                "enrollment key revoked or bound to another role"
            );
            return Ok(());
        }
        let mut updated = records.clone();
        drop(records);
        updated.insert(
            id,
            Record {
                role,
                revoked: false,
            },
        );
        publish(&self.path, &self.records, updated, None)
    }

    /// Check authorization for a verified TLS principal.
    ///
    /// # Errors
    /// Returns an error if the registry is unavailable.
    pub fn is_active(&self, id: PeerId, role: Role) -> Result<bool> {
        let records = self.read_records()?;
        Ok(records
            .get(&id)
            .is_some_and(|record| !record.revoked && record.role == role))
    }

    /// Snapshot enrolled identities, including revoked and currently idle peers.
    ///
    /// # Errors
    /// Returns an error if the registry is unavailable.
    pub fn members(&self) -> Result<Vec<(PeerId, Role, bool)>> {
        let records = self.read_records()?;
        let members = records
            .iter()
            .map(|(&id, record)| (id, record.role, record.revoked))
            .collect();
        drop(records);
        Ok(members)
    }

    /// Snapshot permanent revocations for authenticated worker distribution.
    ///
    /// # Errors
    /// Returns an error if the registry is unavailable.
    pub fn revoked(&self) -> Result<Vec<PeerId>> {
        let records = self.read_records()?;
        Ok(records
            .iter()
            .filter_map(|(&id, record)| record.revoked.then_some(id))
            .collect())
    }

    /// Return the current permanent tombstones, or wait for a committed change.
    /// A reconnect must request an initial snapshot (`None`).
    /// # Errors
    /// Registry access or the subscription failed.
    pub async fn watch_revocations(&self, after: Option<u64>) -> Result<(u64, Vec<PeerId>)> {
        let mut changes = self.revocations.subscribe();
        loop {
            let revision = *changes.borrow_and_update();
            if after != Some(revision) {
                return Ok((revision, self.revoked()?));
            }
            changes.changed().await?;
        }
    }

    /// Permanently revoke an enrolled key, including future renewal.
    ///
    /// # Errors
    /// Returns an error if the key does not exist or persistence fails.
    pub fn revoke(&self, id: PeerId) -> Result<()> {
        let _writer = self
            .writers
            .lock()
            .map_err(|_| anyhow::anyhow!("enrollment registry writer poisoned"))?;
        let mut updated = self.read_records()?.clone();
        let record = updated.get_mut(&id).context("unknown enrollment key")?;
        if record.revoked {
            return Ok(());
        }
        record.revoked = true;
        publish(&self.path, &self.records, updated, Some(&self.revocations))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn offline_migration_preserves_executor_keys_and_permanent_revocations() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("registry.bin");
        let worker = PeerId::from_digest([1; 32]);
        let revoked = PeerId::from_digest([2; 32]);
        let client = PeerId::from_digest([3; 32]);
        // Original fixed-int layout: peer -> (role discriminant, revoked).
        let mut original = 3_u64.to_le_bytes().to_vec();
        for (id, role, revoked) in [
            (worker, 1_u32, false),
            (revoked, 1, true),
            (client, 2, false),
        ] {
            original.extend_from_slice(id.digest());
            original.extend_from_slice(&role.to_le_bytes());
            original.push(u8::from(revoked));
        }
        fs::write(&path, &original)?;
        assert!(Registry::open(&path).is_err());
        let lock = lock_registry(&path)?;
        assert!(Registry::migrate(&path).is_err());
        drop(lock);
        assert!(Registry::migrate(&path)?);
        assert!(!Registry::migrate(&path)?);
        let registry = Registry::open(&path)?;
        assert!(registry.is_active(worker, Role::Node)?);
        for id in [revoked, client] {
            assert!(!registry.is_active(id, Role::Node)?);
            assert!(registry.register(id, Role::Node).is_err());
        }
        assert_eq!(registry.revoked()?, vec![revoked, client]);
        Ok(())
    }

    #[test]
    fn migration_preserves_unified_node_registry_and_rejects_split_roles_in_it() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("registry.bin");
        let active = PeerId::from_digest([4; 32]);
        let revoked = PeerId::from_digest([5; 32]);
        let mut previous = PREVIOUS_NODE_MAGIC.to_vec();
        previous.extend_from_slice(&2_u64.to_le_bytes());
        for (id, tombstone) in [(active, false), (revoked, true)] {
            previous.extend_from_slice(id.digest());
            previous.extend_from_slice(&1_u32.to_le_bytes());
            previous.push(u8::from(tombstone));
        }
        let mut corrupt = previous.clone();
        corrupt[PREVIOUS_NODE_MAGIC.len() + 8 + 32] = 2;
        fs::write(&path, &corrupt)?;
        assert!(Registry::migrate(&path).is_err());
        assert_eq!(fs::read(&path)?, corrupt);
        fs::write(&path, &previous)?;
        assert!(Registry::open(&path).is_err());
        assert!(Registry::migrate(&path)?);
        assert!(!Registry::migrate(&path)?);
        let registry = Registry::open(&path)?;
        assert!(registry.is_active(active, Role::Node)?);
        assert_eq!(registry.revoked()?, vec![revoked]);
        assert!(registry.register(revoked, Role::Node).is_err());
        Ok(())
    }

    #[test]
    fn migration_rejects_malformed_registry_without_replacing_it() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("registry.bin");
        let malformed = [1, 0, 0];
        fs::write(&path, malformed)?;
        assert!(Registry::migrate(&path).is_err());
        assert_eq!(fs::read(path)?, malformed);
        Ok(())
    }

    #[test]
    fn authorization_remains_available_during_a_writer_transaction() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let registry = Registry::initialize(&directory.path().join("registry.bin"))?;
        let peer = PeerId::from_digest([1; 32]);
        registry.register(peer, Role::Node)?;
        let writer = registry
            .writers
            .lock()
            .map_err(|_| anyhow::anyhow!("enrollment registry writer poisoned"))?;
        thread::scope(|scope| {
            let (sender, receiver) = mpsc::channel();
            let registry = &registry;
            scope.spawn(move || {
                let _ = sender.send(registry.is_active(peer, Role::Node));
            });
            let authorized = receiver.recv_timeout(Duration::from_secs(5));
            drop(writer);
            assert!(authorized??);
            Ok::<_, anyhow::Error>(())
        })?;
        registry.revoke(peer)?;
        assert!(!registry.is_active(peer, Role::Node)?);
        Ok(())
    }

    #[tokio::test]
    async fn revocation_watch_delivers_committed_changes_without_polling() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let registry = Registry::initialize(&directory.path().join("registry.bin"))?;
        let peer = PeerId::from_digest([9; 32]);
        registry.register(peer, Role::Node)?;
        let (revision, revoked) = registry.watch_revocations(None).await?;
        assert_eq!(revoked, [] as [PeerId; 0]);
        let waiting = registry.watch_revocations(Some(revision));
        tokio::pin!(waiting);
        assert!(futures::poll!(&mut waiting).is_pending());
        registry.revoke(peer)?;
        let (next, revoked) = tokio::time::timeout(Duration::from_secs(2), waiting).await??;
        assert_ne!(next, revision);
        assert_eq!(revoked, [peer]);
        assert!(!registry.is_active(peer, Role::Node)?);
        assert_eq!(registry.watch_revocations(None).await?, (next, vec![peer]));
        Ok(())
    }

    #[test]
    fn concurrent_registry_mutations_preserve_every_committed_record() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("registry.bin");
        let registry = Registry::initialize(&path)?;
        let revoked = PeerId::from_digest([0; 32]);
        registry.register(revoked, Role::Node)?;
        thread::scope(|scope| {
            let registry = &registry;
            let workers = (1..=4)
                .map(|index| {
                    scope.spawn(move || {
                        registry.register(PeerId::from_digest([index; 32]), Role::Node)
                    })
                })
                .collect::<Vec<_>>();
            registry.revoke(revoked)?;
            for worker in workers {
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("registry mutation panicked"))??;
            }
            Ok::<_, anyhow::Error>(())
        })?;
        drop(registry);
        let registry = Registry::open(&path)?;
        assert_eq!(registry.members()?.len(), 5);
        assert_eq!(registry.revoked()?, vec![revoked]);
        for index in 1..=4 {
            assert!(registry.is_active(PeerId::from_digest([index; 32]), Role::Node)?);
        }
        Ok(())
    }
}
