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

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Record {
    role: Role,
    revoked: bool,
}

type Records = BTreeMap<PeerId, Record>;

fn codec() -> sccache_binary_codec::Codec {
    sccache_binary_codec::encoding().with_limit(REGISTRY_LIMIT - REGISTRY_MAGIC.len() as u64)
}

fn publish(path: &Path, records: &RwLock<Records>, updated: Records) -> Result<()> {
    let bytes = codec().encode(&updated)?;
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
    let (count, payload) = bytes
        .split_first_chunk::<8>()
        .context("truncated previous enrollment registry")?;
    let count = u64::from_le_bytes(*count);
    ensure!(
        payload.len() % WIDTH == 0 && count == (payload.len() / WIDTH) as u64,
        "invalid previous enrollment registry length"
    );
    let mut records = Records::new();
    for record in payload.chunks_exact(WIDTH) {
        let id = PeerId::from_digest(record[..32].try_into()?);
        let role = match u32::from_le_bytes(record[32..36].try_into()?) {
            0 => Role::Scheduler,
            1 => Role::Worker,
            2 => Role::Client,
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
        records.insert(id, Record { role, revoked });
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

    /// Convert an offline pre-postcard registry in place, preserving all roles
    /// and revocation tombstones. Current-format registries are validated and
    /// left unchanged. Ordinary startup never accepts the previous format.
    ///
    /// # Errors
    /// Returns an error if the registry is locked, missing, invalid, or cannot
    /// be atomically replaced.
    pub fn migrate_offline(path: &Path) -> Result<()> {
        let _lock = lock_registry(path)?;
        let bytes = sccache_bounded_io::read_file(fs::File::open(path)?, REGISTRY_LIMIT)
            .context("read offline enrollment registry")?;
        if bytes.starts_with(REGISTRY_MAGIC) {
            decode_registry(&bytes)?;
            return Ok(());
        }
        let updated = decode_previous_registry(&bytes)?;
        publish(path, &RwLock::new(Records::new()), updated)
    }

    fn open_inner(path: &Path, initialize: bool) -> Result<Self> {
        let lock = lock_registry(path)?;
        let records = match fs::File::open(path) {
            Ok(file) => {
                let bytes = sccache_bounded_io::read_file(file, REGISTRY_LIMIT)
                    .context("read enrollment registry")?;
                RwLock::new(decode_registry(&bytes)?)
            }
            Err(error) if initialize && error.kind() == std::io::ErrorKind::NotFound => {
                let records = RwLock::new(Records::new());
                publish(path, &records, Records::new())?;
                records
            }
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            path: path.to_owned(),
            records,
            writers: Mutex::new(()),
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
        publish(&self.path, &self.records, updated)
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
        record.revoked = true;
        publish(&self.path, &self.records, updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn offline_migration_preserves_roles_and_revocations_and_refuses_corruption() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("registry.bin");
        let mut previous = 2_u64.to_le_bytes().to_vec();
        previous.extend_from_slice(&[1; 32]);
        previous.extend_from_slice(&1_u32.to_le_bytes());
        previous.push(0);
        previous.extend_from_slice(&[2; 32]);
        previous.extend_from_slice(&2_u32.to_le_bytes());
        previous.push(1);
        fs::write(&path, &previous[..previous.len() - 1])?;
        assert!(Registry::migrate_offline(&path).is_err());
        assert_eq!(fs::read(&path)?, previous[..previous.len() - 1]);
        fs::write(&path, &previous)?;
        assert!(Registry::open(&path).is_err());
        Registry::migrate_offline(&path)?;
        let registry = Registry::open(&path)?;
        let active = PeerId::from_digest([1; 32]);
        let revoked = PeerId::from_digest([2; 32]);
        assert!(registry.is_active(active, Role::Worker)?);
        assert!(!registry.is_active(active, Role::Client)?);
        assert!(!registry.is_active(revoked, Role::Client)?);
        assert!(registry.register(revoked, Role::Client).is_err());
        assert_eq!(registry.revoked()?, vec![revoked]);
        assert!(Registry::migrate_offline(&path).is_err());
        drop(registry);
        let migrated = fs::read(&path)?;
        Registry::migrate_offline(&path)?;
        assert_eq!(fs::read(&path)?, migrated);
        Ok(())
    }

    #[test]
    fn authorization_remains_available_during_a_writer_transaction() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let registry = Registry::initialize(&directory.path().join("registry.bin"))?;
        let peer = PeerId::from_digest([1; 32]);
        registry.register(peer, Role::Worker)?;
        let writer = registry
            .writers
            .lock()
            .map_err(|_| anyhow::anyhow!("enrollment registry writer poisoned"))?;
        thread::scope(|scope| {
            let (sender, receiver) = mpsc::channel();
            let registry = &registry;
            scope.spawn(move || {
                let _ = sender.send(registry.is_active(peer, Role::Worker));
            });
            let authorized = receiver.recv_timeout(Duration::from_secs(5));
            drop(writer);
            assert!(authorized??);
            Ok::<_, anyhow::Error>(())
        })?;
        registry.revoke(peer)?;
        assert!(!registry.is_active(peer, Role::Worker)?);
        Ok(())
    }

    #[test]
    fn concurrent_registry_mutations_preserve_every_committed_record() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("registry.bin");
        let registry = Registry::initialize(&path)?;
        let revoked = PeerId::from_digest([0; 32]);
        registry.register(revoked, Role::Worker)?;
        thread::scope(|scope| {
            let registry = &registry;
            let workers = (1..=4)
                .map(|index| {
                    scope.spawn(move || {
                        registry.register(PeerId::from_digest([index; 32]), Role::Client)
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
            assert!(registry.is_active(PeerId::from_digest([index; 32]), Role::Client)?);
        }
        Ok(())
    }
}
