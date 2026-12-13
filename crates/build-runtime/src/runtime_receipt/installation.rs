//! The pinned rustc driver probes the two optional source installations while
//! building session options. The companion certifies the actual startup
//! thread, phase and effective virtual-source policy. Only the complete
//! compiler probe sequence is independent of the action's inputs.

use super::{
    LookupKind, LookupOutcome, ObservedPath, RuntimeObservation, RuntimeReceipt,
    source_protocol::SourceAccess,
};
use std::{collections::BTreeSet, os::unix::ffi::OsStrExt, path::Path};

fn path(value: &ObservedPath) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(value.as_bytes()))
}

fn lookup<'a>(
    observation: &'a RuntimeObservation,
    expected: &Path,
) -> Option<(&'a LookupKind, &'a LookupOutcome)> {
    let RuntimeObservation::Lookup {
        path: observed,
        kind,
        source_access: Some(SourceAccess::Startup),
        outcome,
        ..
    } = observation
    else {
        return None;
    };
    (observed.as_bytes() == expected.as_os_str().as_bytes()).then_some((kind, outcome))
}

fn metadata<'a>(
    observation: &'a RuntimeObservation,
    expected: &Path,
    follow: bool,
) -> Option<&'a LookupOutcome> {
    let (kind, outcome) = lookup(observation, expected)?;
    match kind {
        LookupKind::Metadata { flags, .. }
            if (*flags & libc::AT_SYMLINK_NOFOLLOW as u64 == 0) == follow =>
        {
            Some(outcome)
        }
        _ => None,
    }
}

// rustc_session::config::build_session_options first calls symlink_metadata
// on the component root, optionally reads its link, then calls is_file on
// the sentinel below the resulting root. A relative bootstrap link target
// is interpreted relative to rustc's cwd, not the link's parent.
fn component(
    observations: &[RuntimeObservation],
    root: &Path,
    confirm: &str,
    cwd: &Path,
) -> Option<usize> {
    let outcome = metadata(observations.first()?, root, false)?;
    let mut consumed = 1;
    let mut candidate = root.to_owned();
    if matches!(outcome, LookupOutcome::Success { .. }) {
        loop {
            let Some((LookupKind::Readlink { capacity }, outcome)) = observations
                .get(consumed)
                .and_then(|entry| lookup(entry, root))
            else {
                break;
            };
            consumed += 1;
            match outcome {
                LookupOutcome::Error(_) => break,
                LookupOutcome::Success {
                    link: Some(target), ..
                } => {
                    // std retries with a larger buffer when readlink fills it.
                    if u64::try_from(target.len()).ok()? == *capacity {
                        continue;
                    }
                    let target = Path::new(std::ffi::OsStr::from_bytes(target));
                    candidate = cwd.join(target);
                    break;
                }
                _ => return None,
            }
        }
        // A truncated link without its subsequent complete result is not
        // a proof of the compiler's eventual probe operand.
        if consumed > 1
            && matches!(
                lookup(observations.get(consumed - 1)?, root),
                Some((LookupKind::Readlink { capacity }, LookupOutcome::Success { link: Some(target), .. }))
                    if u64::try_from(target.len()).ok()? == *capacity
            )
        {
            return None;
        }
    }
    metadata(observations.get(consumed)?, &candidate.join(confirm), true)?;
    Some(consumed + 1)
}

fn sequence(observations: &[RuntimeObservation], sysroot: &Path, cwd: &Path) -> Option<usize> {
    let std = component(
        observations,
        &sysroot.join("lib/rustlib/src/rust"),
        "library/std/src/lib.rs",
        cwd,
    )?;
    let compiler = component(
        observations.get(std..)?,
        &sysroot.join("lib/rustlib/rustc-src/rust"),
        "compiler/rustc/src/main.rs",
        cwd,
    )?;
    Some(std + compiler)
}

/// Return the indices of the unique complete probe sequence in the certified
/// startup phase. Identical lookups outside that phase, ordinary source reads
/// and even unrelated startup metadata remain ordinary dependencies.
pub(super) fn qualified_probes(receipt: &RuntimeReceipt) -> BTreeSet<usize> {
    let mut begin = None;
    for (index, observation) in receipt.observations.iter().enumerate() {
        match observation {
            RuntimeObservation::SourceStartupBegin { cwd } => begin = Some((index + 1, path(cwd))),
            RuntimeObservation::SourceStartupEnd {
                virtual_sysroot: Some(sysroot),
            } => {
                let Some((start, cwd)) = begin else {
                    return BTreeSet::new();
                };
                let startup = &receipt.observations[start..index];
                let mut matches = (0..startup.len()).filter_map(|offset| {
                    sequence(&startup[offset..], path(sysroot), cwd)
                        .map(|count| (start + offset)..(start + offset + count))
                });
                let Some(probes) = matches.next() else {
                    return BTreeSet::new();
                };
                return if matches.next().is_none() {
                    probes.collect()
                } else {
                    BTreeSet::new()
                };
            }
            RuntimeObservation::SourceStartupEnd {
                virtual_sysroot: None,
            } => break,
            _ => {}
        }
    }
    BTreeSet::new()
}
