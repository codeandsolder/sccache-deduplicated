//! Detailed, bounded evidence for differences inside Rust frontend key fields.
//! This is diagnostic only: no extra input, file read or key modification.

use std::{
    ffi::{OsStr, OsString},
    hash::Hash,
    path::PathBuf,
};

use super::super::input_evidence::{bounded_role, emit, label};
use crate::{
    server::activity,
    util::{Digest, HashToDigest},
};

fn role_fields<T>(
    role: &str,
    records: &[T],
    name: impl Fn(&T) -> &OsStr,
    feed: impl Fn(&mut Digest, &T),
) -> Vec<(String, String)> {
    // Named input groups are sorted by logical name. Fold repeated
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

/// Keep each candidate independently comparable with the CAS content ID.
/// Compiler input digests use low-nibble-first hex, unlike CAS paths.
fn extern_fields(externs: &[(String, String)]) -> Vec<(String, String)> {
    let records = externs
        .chunk_by(|a, b| a.0 == b.0)
        .flat_map(|group| {
            let name = label("extern", OsStr::new(&group[0].0));
            group.iter().enumerate().map(move |(index, (_, hash))| {
                let field = format!("{name}/{index:04x}");
                let digest =
                    if hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                        hash.as_bytes()
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .flat_map(|pair| [char::from(pair[1]), char::from(pair[0])])
                            .collect()
                    } else {
                        // Name-only operands are distinguishable from file content.
                        let mut digest = Digest::new();
                        digest.delimiter(b"rust-name-only-extern-v1");
                        digest.delimiter(hash.as_bytes());
                        digest.finish()
                    };
                (field, digest)
            })
        })
        .collect();
    bounded_role("extern", records)
}

fn fields(
    sources: &[(PathBuf, String)],
    externs: &[(String, String)],
    environment: &[(OsString, Option<OsString>)],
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
    .chain(extern_fields(externs))
    .chain(role_fields(
        "environment",
        environment,
        |(name, _)| name.as_os_str(),
        |digest, (_, observed)| {
            observed.as_deref().hash(&mut HashToDigest { digest });
        },
    ))
    .collect()
}

pub(super) fn record(
    frontend_key: &str,
    sources: &[(PathBuf, String)],
    externs: &[(String, String)],
    environment: &[(OsString, Option<OsString>)],
) {
    if activity::trace_context().is_none() {
        return;
    }
    let fields = fields(sources, externs, environment);
    emit("rust-input-details-v2", frontend_key, fields);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::input_evidence::MAX_PER_ROLE;

    #[test]
    fn explicit_candidates_report_individual_cas_ids() {
        let id_a = blake3::hash(b"a");
        let id_b = blake3::hash(b"b");
        let bindings = [
            ("dep".into(), crate::util::hex(id_a.as_bytes())),
            ("dep".into(), crate::util::hex(id_b.as_bytes())),
            ("unused".into(), String::new()),
        ];
        let evidence = extern_fields(&bindings);
        assert_eq!(evidence.len(), 3);
        assert!(evidence.iter().any(|(_, id)| id == id_a.to_hex().as_str()));
        assert!(evidence.iter().any(|(_, id)| id == id_b.to_hex().as_str()));
    }

    #[test]
    fn changes_identify_the_selected_input_role() {
        let sources = vec![(PathBuf::from("/build/src.rs"), "source-digest".into())];
        let externs = vec![("dep".into(), "metadata-a".into())];
        let env = vec![
            ("CLIPPY_CONF_DIR".into(), Some("/physical/a".into())),
            ("ABSENT".into(), None),
        ];
        let baseline = fields(&sources, &externs, &env);
        let changed_extern = vec![("dep".into(), "metadata-b".into())];
        let changed = fields(&sources, &changed_extern, &env);
        let difference = baseline
            .iter()
            .zip(&changed)
            .filter(|(a, b)| a != b)
            .collect::<Vec<_>>();
        assert_eq!(difference.len(), 1);
        assert!(difference[0].0.0.starts_with("extern/"));
        let mut relocated = env;
        relocated[0].1 = Some("/physical/b".into());
        assert_ne!(baseline, fields(&sources, &externs, &relocated));
        relocated[1].1 = Some("".into());
        assert_ne!(baseline, fields(&sources, &externs, &relocated));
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
        let before = fields(&sources, &externs, &[]);
        assert!(before.len() <= MAX_PER_ROLE + 1);
        assert!(before.iter().any(|(name, _)| name.starts_with("extern/")));
        sources[999].1 = "changed".into();
        let after = fields(&sources, &externs, &[]);
        assert_ne!(before, after);
        assert_eq!(before.iter().zip(after).filter(|(a, b)| *a != b).count(), 1);
    }
}
