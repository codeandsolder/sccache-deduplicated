//! Bounded compiler-input trace evidence, independent of cache identity.
use crate::{
    server::activity,
    util::{CompilerKeyDigest, CompilerKeyHasher},
};
use std::{collections::BTreeMap, ffi::OsStr};

// Keep independent identities for each role even for large input sets.
// Four bounded roles fit the existing 512-field trace evidence envelope.
pub(super) const MAX_PER_ROLE: usize = 128;

pub(super) fn label(role: &str, name: &OsStr) -> String {
    format!("{role}/{}", blake3::hash(name.as_encoded_bytes()).to_hex())
}

pub(super) fn bounded_role(role: &str, records: BTreeMap<String, String>) -> Vec<(String, String)> {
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
        .map(|(bucket, digest)| {
            (
                format!("{role}-bucket/{bucket:02x}"),
                digest.finish_evidence(),
            )
        })
        .collect()
}

pub(super) fn indexed_fields(
    role: &str,
    values: impl Iterator<Item = String>,
) -> Vec<(String, String)> {
    bounded_role(
        role,
        values
            .enumerate()
            .map(|(index, digest)| (format!("{role}/{index:08x}"), digest))
            .collect(),
    )
}

pub(super) fn emit(kind: &str, digest: CompilerKeyDigest, fields: Vec<(String, String)>) {
    activity::key_evidence(kind, &digest.canonical_hex(), fields);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_ordered_roles_remain_bounded_and_cover_every_input() {
        let fields = |changed| {
            indexed_fields(
                "arguments",
                (0..1000).map(|index| {
                    blake3::hash(&(index + usize::from(index == changed)).to_le_bytes())
                        .to_hex()
                        .to_string()
                }),
            )
        };
        let original = fields(usize::MAX);
        assert!(original.len() <= MAX_PER_ROLE);
        assert_ne!(original, fields(999));
        assert_eq!(original, fields(usize::MAX));
    }
}
