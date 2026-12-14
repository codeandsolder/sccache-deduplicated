//! Range-partitioned copy-on-write job inventory. A scheduler generation
//! shares all untouched chunks; a sparse mutation copies at most one chunk
//! and the small ordered directory. Serialization is the same sorted map
//! of exact job IDs, not the in-memory partition layout.
use super::JobId;
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeMap};
use std::{collections::BTreeMap, ops::Index, sync::Arc};

// A scheduler issues sequential IDs; 256-ID ranges bound cloning work while
// keeping the directory compact for a full 65,536-reservation inventory.
const CHUNK_SHIFT: u32 = 8;
type Chunks<V> = BTreeMap<u64, Arc<BTreeMap<JobId, V>>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobMap<V> {
    chunks: Option<Arc<Chunks<V>>>,
    len: usize,
}

impl<V> Default for JobMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> JobMap<V> {
    #[must_use = "the empty job inventory is returned"]
    pub const fn new() -> Self {
        Self {
            chunks: None,
            len: 0,
        }
    }

    #[must_use = "the count includes every job in every chunk"]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use = "the empty inventory contains no job records"]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    const fn key(id: JobId) -> u64 {
        id.0 >> CHUNK_SHIFT
    }

    #[must_use = "the job record belongs to this snapshot"]
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "map key lookups borrow the key, like the underlying ordered map and Index implementation"
    )]
    pub fn get(&self, id: &JobId) -> Option<&V> {
        self.chunks.as_ref()?.get(&Self::key(*id))?.get(id)
    }

    #[must_use = "the inventory records whether a job is present"]
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "map key lookups borrow the key, like the underlying ordered map and Index implementation"
    )]
    pub fn contains_key(&self, id: &JobId) -> bool {
        self.get(id).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&JobId, &V)> {
        self.chunks
            .iter()
            .flat_map(|chunks| chunks.values())
            .flat_map(|chunk| chunk.iter())
    }

    pub fn keys(&self) -> impl Iterator<Item = &JobId> {
        self.iter().map(|(id, _)| id)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, value)| value)
    }

    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

impl<V: Clone> JobMap<V> {
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "map key lookups borrow the key, like the underlying ordered map and Index implementation"
    )]
    pub fn get_mut(&mut self, id: &JobId) -> Option<&mut V> {
        if !self.contains_key(id) {
            return None;
        }
        let chunks = Arc::make_mut(self.chunks.as_mut()?);
        Arc::make_mut(chunks.get_mut(&Self::key(*id))?).get_mut(id)
    }

    pub fn insert(&mut self, id: JobId, value: V) -> Option<V> {
        let chunks = Arc::make_mut(self.chunks.get_or_insert_with(Arc::default));
        let chunk = Arc::make_mut(chunks.entry(Self::key(id)).or_default());
        let previous = chunk.insert(id, value);
        if previous.is_none() {
            self.len += 1;
        }
        previous
    }

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "map key lookups borrow the key, like the underlying ordered map and Index implementation"
    )]
    pub fn remove(&mut self, id: &JobId) -> Option<V> {
        if !self.contains_key(id) {
            return None;
        }
        let chunks = Arc::make_mut(self.chunks.as_mut()?);
        let key = Self::key(*id);
        let chunk = Arc::make_mut(chunks.get_mut(&key)?);
        let removed = chunk.remove(id)?;
        if chunk.is_empty() {
            chunks.remove(&key);
        }
        self.len -= 1;
        if self.len == 0 {
            self.chunks = None;
        }
        Some(removed)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&JobId, &mut V)> {
        self.chunks
            .iter_mut()
            .flat_map(|chunks| Arc::make_mut(chunks).values_mut())
            .flat_map(|chunk| Arc::make_mut(chunk).iter_mut())
    }
}

impl<V> Index<&JobId> for JobMap<V> {
    type Output = V;
    fn index(&self, id: &JobId) -> &V {
        &self.chunks.as_slice()[0][&Self::key(*id)][id]
    }
}

impl<V: Clone> FromIterator<(JobId, V)> for JobMap<V> {
    fn from_iter<T: IntoIterator<Item = (JobId, V)>>(iter: T) -> Self {
        let mut map = Self::new();
        for (id, value) in iter {
            map.insert(id, value);
        }
        map
    }
}

impl<V: Clone, const N: usize> From<[(JobId, V); N]> for JobMap<V> {
    fn from(values: [(JobId, V); N]) -> Self {
        values.into_iter().collect()
    }
}

impl<V: Serialize> Serialize for JobMap<V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.len))?;
        for (id, value) in self.iter() {
            map.serialize_entry(id, value)?;
        }
        map.end()
    }
}

impl<'de, V: Clone + Deserialize<'de>> Deserialize<'de> for JobMap<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(BTreeMap::<JobId, V>::deserialize(deserializer)?
            .into_iter()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_edits_preserve_previous_inventory_and_wire_order() -> anyhow::Result<()> {
        let expected = (0..4096_u64)
            .map(|id| (JobId(id), id))
            .collect::<BTreeMap<_, _>>();
        let mut map: JobMap<_> = expected.clone().into_iter().collect();
        let before = map.clone();
        map.insert(JobId(1024), 123_456);
        map.remove(&JobId(1025));
        assert_eq!(map.len(), expected.len() - 1);
        assert_eq!(map.get(&JobId(1024)), Some(&123_456));
        assert_eq!(before.get(&JobId(1024)), Some(&1024));
        assert_eq!(before.get(&JobId(1025)), Some(&1025));
        let encoded = sccache_cluster_identity::mesh::encode(&before)?;
        assert_eq!(encoded, sccache_cluster_identity::mesh::encode(&expected)?);
        let decoded: JobMap<u64> = sccache_cluster_identity::mesh::decode(&encoded)?;
        assert_eq!(decoded, before);
        assert_eq!(
            before
                .iter()
                .map(|(&id, &value)| (id, value))
                .collect::<BTreeMap<_, _>>(),
            expected
        );
        let old = before
            .chunks
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing original chunks"))?;
        let new = map
            .chunks
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing modified chunks"))?;
        assert!(Arc::ptr_eq(&old[&0], &new[&0]));
        assert!(!Arc::ptr_eq(&old[&4], &new[&4]));
        Ok(())
    }
}
