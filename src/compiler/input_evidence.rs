//! Bounded compiler-input trace evidence, independent of cache identity.
use crate::build_runtime::ContentId;
use crate::{server::activity, util::CompilerKeyHasher};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    ffi::{OsStr, OsString},
};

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

/// Keep option names visible while hashing all values and occurrences. An
/// insertion or removal should not turn every following option into a change.
/// Positional evidence still records inter-option ordering independently.
pub(super) fn c_option_families(
    arguments: &[OsString],
    canonical: &[Cow<'_, [u8]>],
) -> Vec<(String, ContentId)> {
    use super::{
        args::{ArgsIter, Argument},
        clang, gcc,
    };
    let mut groups = BTreeMap::<String, CompilerKeyHasher>::new();
    let consumed = std::cell::Cell::new(0);
    let tokens = arguments
        .iter()
        .cloned()
        .inspect(|_| consumed.set(consumed.get() + 1));
    let mut offset = 0;
    for argument in ArgsIter::new(tokens, (gcc::ARGS, clang::ARGS)).with_double_dashes() {
        let end = consumed.get();
        let family = match argument {
            Ok(Argument::Raw(_)) => "operand".into(),
            Ok(Argument::UnknownFlag(flag)) => option_family(&flag),
            Ok(Argument::Flag(flag, _) | Argument::WithValue(flag, _, _)) => {
                option_family(OsStr::new(flag))
            }
            Err(_) => "unclassified".into(),
        };
        let group = groups.entry(format!("option/{family}")).or_default();
        // Hash exactly the consumed key tokens, rather than reserializing
        // the parsed argument (which may have a different spelling).
        group.update(&((end - offset) as u128).to_le_bytes());
        for bytes in &canonical[offset..end] {
            super::c::hash_length_prefixed(group, bytes);
        }
        offset = end;
    }
    bounded_role(
        "option",
        groups
            .into_iter()
            .map(|(name, hash)| (name, hash.finish()))
            .collect(),
    )
}

fn option_family(flag: &OsStr) -> String {
    let Some(flag) = flag.to_str() else {
        return "unknown".into();
    };
    let name = flag.split(['=', ',']).next().unwrap_or(flag);
    if name.len() > 100
        || !name.starts_with('-')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return "unknown".into();
    }
    if matches!(
        name,
        "-O" | "-O0" | "-O1" | "-O2" | "-O3" | "-Og" | "-Os" | "-Oz" | "-Ofast"
    ) {
        return "-O".into();
    }
    if matches!(name, "-g" | "-g0" | "-g1" | "-g2" | "-g3") {
        return "-g".into();
    }
    if let Some((prefix, suffix)) = ["-f", "-m", "-W"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix).map(|suffix| (*prefix, suffix)))
    {
        return format!("{prefix}{}", suffix.strip_prefix("no-").unwrap_or(suffix));
    }
    name.into()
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
