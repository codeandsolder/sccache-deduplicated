//! Bounded compiler-input trace evidence, independent of cache identity.
use crate::build_runtime::ContentId;
use crate::{server::activity, util::CompilerKeyHasher};
use std::{collections::BTreeMap, ffi::OsStr};

// Keep independent identities for each role even for large input sets.
// Four bounded roles fit the existing 512-field trace evidence envelope.
pub(super) const MAX_PER_ROLE: usize = 128;

pub(super) fn label(role: &str, name: &OsStr) -> String {
    format!("{role}/{}", blake3::hash(name.as_encoded_bytes()).to_hex())
}

pub(super) fn bounded_role(
    role: &str,
    records: BTreeMap<String, ContentId>,
) -> Vec<(String, ContentId)> {
    if records.len() <= MAX_PER_ROLE {
        return records.into_iter().collect();
    }
    // A deterministic partition, not a truncated sample: every selected
    // input contributes even when there are more than 128 distinct names.
    let mut buckets = BTreeMap::<u8, CompilerKeyHasher>::new();
    for (name, digest) in records {
        let bucket = blake3::hash(name.as_bytes()).as_bytes()[0] % 128;
        let target = buckets.entry(bucket).or_default();
        target.delimiter(name.as_bytes());
        target.delimiter(digest.as_bytes());
    }
    buckets
        .into_iter()
        .map(|(bucket, digest)| (format!("{role}-bucket/{bucket:02x}"), digest.finish()))
        .collect()
}

pub(super) fn indexed_fields(
    role: &str,
    values: impl Iterator<Item = ContentId>,
) -> Vec<(String, ContentId)> {
    bounded_role(
        role,
        values
            .enumerate()
            .map(|(index, digest)| (format!("{role}/{index:08x}"), digest))
            .collect(),
    )
}

pub(super) fn emit(kind: &str, digest: ContentId, fields: Vec<(String, ContentId)>) {
    activity::key_evidence(
        kind,
        &digest.to_hex(),
        fields
            .into_iter()
            .map(|(name, id)| (name, id.to_hex()))
            .collect(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_ordered_roles_remain_bounded_and_cover_every_input() {
        let count = MAX_PER_ROLE + 1;
        let fields = |changed| {
            indexed_fields(
                "arguments",
                (0..count).map(|index| {
                    ContentId::of(&(index + usize::from(index == changed)).to_le_bytes())
                }),
            )
        };
        let original = fields(usize::MAX);
        assert!(original.len() <= MAX_PER_ROLE);
        for changed in 0..count {
            assert_ne!(
                original,
                fields(changed),
                "argument {changed} was discarded"
            );
        }
        assert_eq!(original, fields(usize::MAX));
    }
}
