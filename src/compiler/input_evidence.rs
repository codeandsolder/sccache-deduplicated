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
    bounded_role_with_limit(role, records, MAX_PER_ROLE)
}

pub(super) fn bounded_role_with_limit(
    role: &str,
    records: BTreeMap<String, ContentId>,
    limit: usize,
) -> Vec<(String, ContentId)> {
    if records.len() <= limit {
        return records.into_iter().collect();
    }
    // A deterministic partition, not a truncated sample: every selected
    // input contributes even when the role exceeds its field budget.
    let mut buckets = BTreeMap::<usize, CompilerKeyHasher>::new();
    for (name, digest) in records {
        let bucket = usize::from(blake3::hash(name.as_bytes()).as_bytes()[0]) % limit;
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

/// Compare realized argv independently of the frontend's projected identity.
/// The token multiset distinguishes reordering from additions and removals;
/// option families additionally associate separated operands with their flags.
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(super) fn native_argument_fields(
    command: &crate::build_runtime::CommandSpec,
    gnu_driver: bool,
) -> anyhow::Result<Vec<(String, ContentId)>> {
    use std::os::unix::ffi::OsStringExt as _;
    let mut fields = vec![("command/arguments".into(), command.argument_digest()?)];
    let mut counts = BTreeMap::<ContentId, u64>::new();
    let positional = indexed_fields(
        "argument",
        command.arguments.iter().map(|arg| {
            let digest = ContentId::of(arg);
            *counts.entry(digest).or_default() += 1;
            digest
        }),
    );
    fields.extend(positional);
    fields.extend(bounded_role(
        "token",
        counts
            .into_iter()
            .map(|(digest, count)| {
                (
                    format!("token/{}", digest.to_hex()),
                    ContentId::of(&count.to_le_bytes()),
                )
            })
            .collect(),
    ));
    if gnu_driver {
        let arguments = command
            .arguments
            .iter()
            .cloned()
            .map(OsString::from_vec)
            .collect::<Vec<_>>();
        let exact = command
            .arguments
            .iter()
            .map(|arg| Cow::Borrowed(arg.as_slice()))
            .collect::<Vec<_>>();
        fields.extend(c_option_families(&arguments, &exact));
    }
    Ok(fields)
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

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    #[test]
    fn native_argument_evidence_distinguishes_values_order_and_multiplicity() -> anyhow::Result<()>
    {
        use crate::build_runtime::{BuildPath, CommandSpec};
        let mut command = CommandSpec {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o022,
            stdin: None,
            executable: BuildPath::new(b"/bin/cc".to_vec())?,
            arguments: vec![b"-I".to_vec(), b"/one".to_vec(), b"-O2".to_vec(), vec![255]],
            cwd: BuildPath::new(b"/src".to_vec())?,
            environment: BTreeMap::new(),
        };
        let fields = |command: &CommandSpec, gnu| -> anyhow::Result<BTreeMap<_, _>> {
            Ok(native_argument_fields(command, gnu)?.into_iter().collect())
        };
        let initial = fields(&command, true)?;
        assert_eq!(
            initial["command/arguments"],
            command.input_components()?["command/arguments"]
        );
        assert_eq!(initial["argument/00000003"], ContentId::of(&[255]));
        command.arguments[1] = b"/two".to_vec();
        let changed = fields(&command, true)?;
        assert_ne!(initial["option/-I"], changed["option/-I"]);
        assert_eq!(initial["option/-O"], changed["option/-O"]);
        assert_eq!(initial["option/operand"], changed["option/operand"]);
        assert_ne!(initial["command/arguments"], changed["command/arguments"]);
        command.arguments.rotate_left(2);
        let reordered = fields(&command, true)?;
        let tokens = |evidence: &BTreeMap<String, ContentId>| {
            evidence
                .iter()
                .filter(|(k, _)| k.starts_with("token/"))
                .map(|(k, v)| (k.clone(), *v))
                .collect::<BTreeMap<_, _>>()
        };
        assert_eq!(tokens(&changed), tokens(&reordered));
        assert_ne!(changed["command/arguments"], reordered["command/arguments"]);
        assert_eq!(changed["option/-I"], reordered["option/-I"]);
        command.arguments.push(b"-O2".to_vec());
        let repeated = fields(&command, true)?;
        assert_ne!(tokens(&reordered), tokens(&repeated));
        assert_ne!(reordered["option/-O"], repeated["option/-O"]);
        assert!(
            fields(&command, false)?
                .keys()
                .all(|key| !key.starts_with("option/"))
        );
        command.arguments = (0_u32..1024).map(|i| i.to_string().into_bytes()).collect();
        let large = fields(&command, true)?;
        assert!(large.len() <= 1 + MAX_PER_ROLE * 3);
        assert!(large.keys().any(|key| key.starts_with("argument-bucket/")));
        assert!(large.keys().any(|key| key.starts_with("token-bucket/")));
        command.arguments[1023] = b"changed".to_vec();
        let mutated = fields(&command, true)?;
        assert_ne!(large["option/operand"], mutated["option/operand"]);
        assert_ne!(large, mutated);
        Ok(())
    }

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
