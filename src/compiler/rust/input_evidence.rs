//! Detailed, bounded evidence for differences inside Rust frontend key fields.
//! This is diagnostic only: no extra input, file read or key modification.

use crate::build_runtime::ContentId;
use std::{
    ffi::{OsStr, OsString},
    hash::Hash,
    path::PathBuf,
};

use super::super::input_evidence::{bounded_role, emit, label};
use super::input_roles::ExternIdentity;
use crate::{
    server::activity,
    util::{CompilerKeyHasher, HashToDigest},
};

fn role_fields<T>(
    role: &str,
    records: &[T],
    name: impl Fn(&T) -> &OsStr,
    feed: impl Fn(&mut CompilerKeyHasher, &T),
) -> Vec<(String, ContentId)> {
    // Named input groups are sorted by logical name. Fold repeated
    // names in key order without allocating a large hasher per source file.
    let fields = records
        .chunk_by(|a, b| name(a) == name(b))
        .map(|group| {
            let mut digest = CompilerKeyHasher::new();
            for entry in group {
                feed(&mut digest, entry);
            }
            (label(role, name(&group[0])), digest.finish())
        })
        .collect();
    bounded_role(role, fields)
}

/// Keep each selected candidate independently comparable to its raw CAS ID.
fn extern_fields(externs: &[(String, ExternIdentity)]) -> Vec<(String, ContentId)> {
    let records = externs
        .chunk_by(|a, b| a.0 == b.0)
        .flat_map(|group| {
            let name = label("extern", OsStr::new(&group[0].0));
            group.iter().enumerate().map(move |(index, (_, identity))| {
                let field = format!("{name}/{index:04x}");
                let digest = match identity {
                    ExternIdentity::Selected(id) => *id,
                    _ => {
                        let mut digest = CompilerKeyHasher::new();
                        digest.delimiter(b"rust-name-only-extern-v2");
                        identity.hash(&mut digest);
                        digest.finish()
                    }
                };
                (field, digest)
            })
        })
        .collect();
    bounded_role("extern", records)
}

fn fields(
    sources: &[(PathBuf, ContentId)],
    externs: &[(String, ExternIdentity)],
    environment: &[(OsString, Option<OsString>)],
) -> Vec<(String, ContentId)> {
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
    frontend_key: ContentId,
    sources: &[(PathBuf, ContentId)],
    externs: &[(String, ExternIdentity)],
    environment: &[(OsString, Option<OsString>)],
) {
    if activity::trace_context().is_none() {
        return;
    }
    emit(
        "rust-input-details-v4",
        frontend_key,
        fields(sources, externs, environment),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::input_evidence::MAX_PER_ROLE;

    fn selected(bytes: &[u8]) -> ExternIdentity {
        ExternIdentity::Selected(ContentId::of(bytes))
    }

    #[test]
    fn explicit_semantic_markers_are_distinct() {
        let markers = [
            ("pathless".into(), ExternIdentity::Pathless),
            ("unselected".into(), ExternIdentity::Unselected),
        ];
        let evidence = extern_fields(&markers);
        assert_eq!(evidence.len(), 2);
        assert_ne!(evidence[0].1, evidence[1].1);
    }

    #[test]
    fn explicit_candidates_report_individual_cas_ids() {
        let id_a = blake3::hash(b"a");
        let id_b = blake3::hash(b"b");
        let bindings = [
            (
                "dep".into(),
                ExternIdentity::Selected(ContentId(*id_a.as_bytes())),
            ),
            (
                "dep".into(),
                ExternIdentity::Selected(ContentId(*id_b.as_bytes())),
            ),
            ("unused".into(), ExternIdentity::Pathless),
        ];
        let evidence = extern_fields(&bindings);
        assert_eq!(evidence.len(), 3);
        assert!(
            evidence
                .iter()
                .any(|(_, id)| id.as_bytes() == id_a.as_bytes())
        );
        assert!(
            evidence
                .iter()
                .any(|(_, id)| id.as_bytes() == id_b.as_bytes())
        );
    }

    #[test]
    fn changes_identify_the_selected_input_role() {
        let sources = vec![(
            PathBuf::from("/build/src.rs"),
            ContentId::of(b"source-digest"),
        )];
        let externs = vec![("dep".into(), selected(b"metadata-a"))];
        let env = vec![
            ("CLIPPY_CONF_DIR".into(), Some("/physical/a".into())),
            ("ABSENT".into(), None),
        ];
        let baseline = fields(&sources, &externs, &env);
        let changed_extern = vec![("dep".into(), selected(b"metadata-b"))];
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
                .all(|(name, value)| !name.contains("src.rs") && value.as_bytes().len() == 32)
        );
    }

    #[test]
    fn large_source_sets_are_bounded_without_discarding_changes() {
        let mut sources = (0..1000)
            .map(|i| {
                (
                    PathBuf::from(format!("/build/{i}.rs")),
                    ContentId::of(b"same"),
                )
            })
            .collect::<Vec<_>>();
        let externs = vec![("dep".into(), selected(b"metadata"))];
        sources.sort();
        let before = fields(&sources, &externs, &[]);
        assert!(before.len() <= MAX_PER_ROLE + 1);
        assert!(before.iter().any(|(name, _)| name.starts_with("extern/")));
        sources[999].1 = ContentId::of(b"changed");
        let after = fields(&sources, &externs, &[]);
        assert_ne!(before, after);
        assert_eq!(before.iter().zip(after).filter(|(a, b)| *a != b).count(), 1);
    }
}
