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
    util::{CompilerKeyDigest, CompilerKeyHasher, HashToDigest},
};

fn role_fields<T>(
    role: &str,
    records: &[T],
    name: impl Fn(&T) -> &OsStr,
    feed: impl Fn(&mut CompilerKeyHasher, &T),
) -> Vec<(String, String)> {
    // Named input groups are sorted by logical name. Fold repeated
    // names in key order without allocating a large hasher per source file.
    let fields = records
        .chunk_by(|a, b| name(a) == name(b))
        .map(|group| {
            let mut digest = CompilerKeyHasher::new();
            for entry in group {
                feed(&mut digest, entry);
            }
            (label(role, name(&group[0])), digest.finish_evidence())
        })
        .collect();
    bounded_role(role, fields)
}

/// Keep each selected candidate independently comparable to its raw CAS ID.
fn extern_fields(externs: &[(String, String)]) -> Option<Vec<(String, String)>> {
    let records = externs
        .chunk_by(|a, b| a.0 == b.0)
        .flat_map(|group| {
            let name = label("extern", OsStr::new(&group[0].0));
            group.iter().enumerate().map(move |(index, (_, hash))| {
                let field = format!("{name}/{index:04x}");
                let digest = match hash.as_str() {
                    "" | super::input_roles::UNSELECTED_EXTERN => {
                        // These are explicit semantic markers, not content.
                        let mut digest = CompilerKeyHasher::new();
                        digest.delimiter(b"rust-name-only-extern-v1");
                        digest.delimiter(hash.as_bytes());
                        digest.finish_evidence()
                    }
                    text => CompilerKeyDigest::from_key_text(text)?.canonical_hex(),
                };
                Some((field, digest))
            })
        })
        .collect::<Option<_>>()?;
    Some(bounded_role("extern", records))
}

fn fields(
    sources: &[(PathBuf, String)],
    externs: &[(String, String)],
    environment: &[(OsString, Option<OsString>)],
) -> Option<Vec<(String, String)>> {
    Some(
        role_fields(
            "source",
            sources,
            |(path, _)| path.as_os_str(),
            |digest, (_, hash)| {
                digest.delimiter(hash.as_bytes());
            },
        )
        .into_iter()
        .chain(extern_fields(externs)?)
        .chain(role_fields(
            "environment",
            environment,
            |(name, _)| name.as_os_str(),
            |digest, (_, observed)| {
                observed.as_deref().hash(&mut HashToDigest { digest });
            },
        ))
        .collect(),
    )
}

pub(super) fn record(
    frontend_key: CompilerKeyDigest,
    sources: &[(PathBuf, String)],
    externs: &[(String, String)],
    environment: &[(OsString, Option<OsString>)],
) {
    if activity::trace_context().is_none() {
        return;
    }
    if let Some(fields) = fields(sources, externs, environment) {
        emit("rust-input-details-v3", frontend_key, fields);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::input_evidence::MAX_PER_ROLE;
    use anyhow::{Context, Result};

    fn key_text(bytes: &[u8]) -> String {
        CompilerKeyDigest::from_content(crate::build_runtime::ContentId::of(bytes)).key_text()
    }

    #[test]
    fn only_explicit_semantic_markers_are_not_content_digests() -> Result<()> {
        let invalid = [("dep".into(), "not a digest".into())];
        assert_eq!(extern_fields(&invalid), None);
        let markers = [
            ("pathless".into(), String::new()),
            (
                "unselected".into(),
                super::super::input_roles::UNSELECTED_EXTERN.into(),
            ),
        ];
        let evidence = extern_fields(&markers).context("valid semantic markers")?;
        assert_eq!(evidence.len(), 2);
        assert_ne!(evidence[0].1, evidence[1].1);
        Ok(())
    }

    #[test]
    fn explicit_candidates_report_individual_cas_ids() -> Result<()> {
        let id_a = blake3::hash(b"a");
        let id_b = blake3::hash(b"b");
        let bindings = [
            (
                "dep".into(),
                CompilerKeyDigest::from_content(crate::build_runtime::ContentId(*id_a.as_bytes()))
                    .key_text(),
            ),
            (
                "dep".into(),
                CompilerKeyDigest::from_content(crate::build_runtime::ContentId(*id_b.as_bytes()))
                    .key_text(),
            ),
            ("unused".into(), String::new()),
        ];
        let evidence = extern_fields(&bindings).context("valid candidate identities")?;
        assert_eq!(evidence.len(), 3);
        assert!(evidence.iter().any(|(_, id)| id == id_a.to_hex().as_str()));
        assert!(evidence.iter().any(|(_, id)| id == id_b.to_hex().as_str()));
        Ok(())
    }

    #[test]
    fn changes_identify_the_selected_input_role() -> Result<()> {
        let sources = vec![(PathBuf::from("/build/src.rs"), "source-digest".into())];
        let externs = vec![("dep".into(), key_text(b"metadata-a"))];
        let env = vec![
            ("CLIPPY_CONF_DIR".into(), Some("/physical/a".into())),
            ("ABSENT".into(), None),
        ];
        let baseline = fields(&sources, &externs, &env).context("valid evidence")?;
        let changed_extern = vec![("dep".into(), key_text(b"metadata-b"))];
        let changed = fields(&sources, &changed_extern, &env).context("valid evidence")?;
        let difference = baseline
            .iter()
            .zip(&changed)
            .filter(|(a, b)| a != b)
            .collect::<Vec<_>>();
        assert_eq!(difference.len(), 1);
        assert!(difference[0].0.0.starts_with("extern/"));
        let mut relocated = env;
        relocated[0].1 = Some("/physical/b".into());
        assert_ne!(
            baseline,
            fields(&sources, &externs, &relocated).context("valid evidence")?
        );
        relocated[1].1 = Some("".into());
        assert_ne!(
            baseline,
            fields(&sources, &externs, &relocated).context("valid evidence")?
        );
        assert!(
            baseline
                .iter()
                .all(|(name, value)| !name.contains("src.rs") && value.len() == 64)
        );
        Ok(())
    }

    #[test]
    fn large_source_sets_are_bounded_without_discarding_changes() -> Result<()> {
        let mut sources = (0..1000)
            .map(|i| (PathBuf::from(format!("/build/{i}.rs")), "same".into()))
            .collect::<Vec<_>>();
        let externs = vec![("dep".into(), key_text(b"metadata"))];
        sources.sort();
        let before = fields(&sources, &externs, &[]).context("valid evidence")?;
        assert!(before.len() <= MAX_PER_ROLE + 1);
        assert!(before.iter().any(|(name, _)| name.starts_with("extern/")));
        sources[999].1 = "changed".into();
        let after = fields(&sources, &externs, &[]).context("valid evidence")?;
        assert_ne!(before, after);
        assert_eq!(before.iter().zip(after).filter(|(a, b)| *a != b).count(), 1);
        Ok(())
    }
}
