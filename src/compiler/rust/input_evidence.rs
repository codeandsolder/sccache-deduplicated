//! Detailed, bounded evidence for differences inside Rust frontend key fields.
//! This is diagnostic only: no extra input, file read or key modification.

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    hash::Hash,
    path::PathBuf,
};

use crate::{
    server::activity,
    util::{Digest, HashToDigest},
};

use super::observed_environment_key;

// Keep individual extern and environment identities even for large source
// graphs. The combined bound fits the existing trace evidence envelope.
const MAX_PER_ROLE: usize = 128;

fn label(role: &str, name: &OsStr) -> String {
    format!("{role}/{}", blake3::hash(name.as_encoded_bytes()).to_hex())
}

fn bounded_role(role: &str, records: BTreeMap<String, String>) -> Vec<(String, String)> {
    if records.len() <= MAX_PER_ROLE {
        return records.into_iter().collect();
    }
    // A deterministic partition, not a truncated sample: every selected
    // input contributes even when there are more than 128 distinct names.
    let mut buckets = BTreeMap::<u8, Digest>::new();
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

fn role_fields<T>(
    role: &str,
    records: &[T],
    name: impl Fn(&T) -> &OsStr,
    feed: impl Fn(&mut Digest, &T),
) -> Vec<(String, String)> {
    // All three key input groups are sorted by logical name. Fold repeated
    // names in key order without allocating a large hasher per source file.
    let fields = records
        .chunk_by(|a, b| name(a) == name(b))
        .map(|group| {
            let mut digest = Digest::new();
            for entry in group {
                feed(&mut digest, entry);
            }
            (label(role, name(&group[0])), digest.finish())
        })
        .collect();
    bounded_role(role, fields)
}

fn fields(
    sources: &[(PathBuf, String)],
    externs: &[(String, String)],
    environment: &[(OsString, Option<OsString>)],
    canonical_execution: Option<&[(OsString, OsString)]>,
) -> Vec<(String, String)> {
    role_fields(
        "source",
        sources,
        |(path, _)| path.as_os_str(),
        |digest, (_, hash)| {
            digest.delimiter(hash.as_bytes());
        },
    )
    .into_iter()
    .chain(role_fields(
        "extern",
        externs,
        |(name, _)| OsStr::new(name),
        |digest, (_, hash)| {
            // Empty denotes an unselected/name-only binding, not a file.
            digest.delimiter(hash.as_bytes());
        },
    ))
    .chain(role_fields(
        "environment",
        environment,
        |(name, _)| name.as_os_str(),
        |digest, (name, observed)| {
            observed_environment_key(name, observed.as_deref(), canonical_execution)
                .as_deref()
                .hash(&mut HashToDigest { digest });
        },
    ))
    .collect()
}

pub(super) fn record(
    frontend_key: &str,
    sources: &[(PathBuf, String)],
    externs: &[(String, String)],
    environment: &[(OsString, Option<OsString>)],
    canonical_execution: Option<&[(OsString, OsString)]>,
) {
    if activity::trace_context().is_none() {
        return;
    }
    let fields = fields(sources, externs, environment, canonical_execution);
    activity::key_evidence(
        "rust-input-details-v1",
        frontend_key,
        fields
            .iter()
            .map(|(name, digest)| (name.as_str(), digest.clone()))
            .collect(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_identify_the_selected_input_role() {
        let sources = vec![(PathBuf::from("/build/src.rs"), "source-digest".into())];
        let externs = vec![("dep".into(), "metadata-a".into())];
        let env = vec![
            ("CLIPPY_CONF_DIR".into(), Some("/physical/a".into())),
            ("ABSENT".into(), None),
        ];
        let canonical = vec![("CLIPPY_CONF_DIR".into(), "/clippy-config".into())];
        let baseline = fields(&sources, &externs, &env, Some(&canonical));
        let changed_extern = vec![("dep".into(), "metadata-b".into())];
        let changed = fields(&sources, &changed_extern, &env, Some(&canonical));
        let difference = baseline
            .iter()
            .zip(&changed)
            .filter(|(a, b)| a != b)
            .collect::<Vec<_>>();
        assert_eq!(difference.len(), 1);
        assert!(difference[0].0.0.starts_with("extern/"));
        let mut relocated = env.clone();
        relocated[0].1 = Some("/physical/b".into());
        assert_eq!(
            baseline,
            fields(&sources, &externs, &relocated, Some(&canonical))
        );
        relocated[1].1 = Some("".into());
        assert_ne!(
            baseline,
            fields(&sources, &externs, &relocated, Some(&canonical))
        );
        assert!(
            baseline
                .iter()
                .all(|(name, value)| !name.contains("src.rs") && value.len() == 64)
        );
    }

    #[test]
    fn large_source_sets_are_bounded_without_discarding_changes() {
        let mut sources = (0..1000)
            .map(|i| (PathBuf::from(format!("/build/{i}.rs")), "same".into()))
            .collect::<Vec<_>>();
        let externs = vec![("dep".into(), "metadata".into())];
        sources.sort();
        let before = fields(&sources, &externs, &[], None);
        assert!(before.len() <= MAX_PER_ROLE + 1);
        assert!(before.iter().any(|(name, _)| name.starts_with("extern/")));
        sources[999].1 = "changed".into();
        let after = fields(&sources, &externs, &[], None);
        assert_ne!(before, after);
        assert_eq!(before.iter().zip(after).filter(|(a, b)| *a != b).count(), 1);
    }
}
