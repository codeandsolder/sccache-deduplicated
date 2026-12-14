//! Prepare a successful script's exact output closure for qualification or
//! verified delivery. This is intentionally not an action-cache admission
//! decision: a script's observable input/effect closure must be proven first.

use super::{
    ContentSources, OpenedBlob, PinnedInput, PreparedContent, PreparedFile, ReferenceBlobProvider,
    regular_source_stat,
};
use crate::{Artifact, BlobRef, Checkpoint, ContentId, ResultManifest, ScriptCompletion, TreePath};
use anyhow::{Context, Result};
use std::{collections::BTreeMap, fs::File};

/// Exact content and metadata of a completed script.
///
/// Uses the ordinary result manifest and direct content readers, without
/// an additional cache or archive. A receiver must verify transferred bytes; a capture is not authorization
/// to publish or reuse an action.
pub struct PreparedScriptResult {
    manifest: ResultManifest,
    content: PreparedContent,
}

impl ScriptCompletion {
    /// Capture the generated tree and both original streams, without
    /// reopening their output paths. Count logical bytes (not unique blobs)
    /// before reading each file. Retained tree content may be supplied by
    /// the existing authorized reference provider.
    ///
    /// The caller must keep the entire output tree quiescent and validate
    /// any retained references before admitting the result. Ordinary
    /// non-reusable scripts do not need to prepare a result.
    ///
    /// # Errors
    /// Unsupported entries, changed files, inconsistent references,
    /// cancellation or exhausted logical result budget.
    pub fn prepare_result(
        self,
        max_bytes: u64,
        check: &mut Checkpoint<'_>,
        mut resolve: impl FnMut(
            &PinnedInput,
            &TreePath,
        ) -> Result<Option<(BlobRef, ReferenceBlobProvider)>>,
    ) -> Result<PreparedScriptResult> {
        let Self {
            tree,
            stdout,
            stderr,
        } = self;
        let mut remaining = max_bytes;
        let mut charge = |size| -> Result<()> {
            remaining = remaining
                .checked_sub(size)
                .context("native result byte limit exceeded")?;
            Ok(())
        };
        let mut sources = ContentSources::default();
        let stdout = capture_diagnostic(stdout, &mut sources, &mut charge, check)?;
        let stderr = capture_diagnostic(stderr, &mut sources, &mut charge, check)?;
        let tree = sources.capture_directory(&tree, check, |input, path| {
            charge(input.size()?)?;
            resolve(input, path)
        })?;
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                crate::ScriptOutputs::GENERATED.into(),
                Artifact::Tree(tree),
            )]),
            stdout,
            stderr,
        };
        let content = sources.finish(&manifest.blobs()?)?;
        check()?;
        Ok(PreparedScriptResult { manifest, content })
    }
}

fn capture_diagnostic(
    file: File,
    sources: &mut ContentSources,
    charge: &mut impl FnMut(u64) -> Result<()>,
    check: &mut Checkpoint<'_>,
) -> Result<Option<BlobRef>> {
    check()?;
    let stat = regular_source_stat(&file)?;
    let input = PinnedInput::from_observation(file, stat);
    let size = input.size()?;
    charge(size)?;
    if size == 0 {
        input.verify()?;
        return Ok(None);
    }
    // Diagnostics are already readable descriptors; positional hashing
    // neither reopens their path nor changes their shared file offset.
    let blob = crate::source::hash_file(input.file(), &stat, check)?;
    check()?;
    sources.add_file(blob, PreparedFile::pinned(input))?;
    Ok(Some(blob))
}

impl PreparedScriptResult {
    /// The same result schema used by isolated native worker execution.
    #[must_use = "the manifest identifies the exact captured output"]
    pub const fn manifest(&self) -> &ResultManifest {
        &self.manifest
    }

    /// Candidate retained tree content; each reference still requires
    /// authorization by its supplying session.
    pub fn referenced_blobs(&self) -> impl Iterator<Item = BlobRef> + '_ {
        self.content.referenced_blobs()
    }

    /// Candidate sessions for the exact retained blob, without fetching it.
    pub fn retained_sessions(
        &self,
        blob: BlobRef,
    ) -> impl Iterator<Item = crate::wire::Ticket> + '_ {
        self.content.retained_sessions(blob)
    }

    /// Reopen a captured stream or tree blob without consulting the output
    /// pathname. Other identical sources may supply the same content.
    ///
    /// # Errors
    /// Unknown digest, changed source or unavailable retained content.
    pub fn open_blob_source(&self, id: ContentId) -> Result<OpenedBlob> {
        self.content.open_blob_source(id)
    }
}

#[cfg(all(test, feature = "store"))]
mod tests {
    use super::*;
    use crate::{
        ActionFingerprint, ActionMode, BuildPath, CommandSpec, ExecutionRoot, ExecutionSpec,
        NativeStore, ScriptOutputs, TreeEntry, TreeMetadata, TreeRecipe, materialize_tree,
    };
    use anyhow::ensure;
    use std::{
        fs,
        io::{Read, Seek, SeekFrom},
        os::unix::fs::{PermissionsExt as _, symlink},
    };

    fn fixture(root: &std::path::Path) -> Result<ScriptCompletion> {
        let tree = root.join("out");
        fs::create_dir_all(tree.join("nested"))?;
        fs::write(tree.join("nested/generated"), b"generated bytes")?;
        fs::set_permissions(
            tree.join("nested/generated"),
            fs::Permissions::from_mode(0o751),
        )?;
        fs::hard_link(tree.join("nested/generated"), tree.join("nested/alias"))?;
        symlink("nested/generated", tree.join("link"))?;
        symlink("missing", tree.join("dangling"))?;
        fs::write(tree.join("duplicate"), b"generated bytes")?;
        fs::write(
            root.join("stdout"),
            b"cargo::rustc-link-search=native=/a\ncargo::rustc-link-search=native=/b\n",
        )?;
        fs::write(root.join("stderr"), b"generated bytes")?;
        let mut stdout = File::open(root.join("stdout"))?;
        stdout.seek(SeekFrom::Start(7))?;
        Ok(ScriptCompletion {
            tree: File::open(tree)?,
            stdout,
            stderr: File::open(root.join("stderr"))?,
        })
    }

    fn script_fixture_spec(input: crate::TreeId) -> Result<ExecutionSpec> {
        let outputs = ScriptOutputs {
            tree: BuildPath::new(b"/out".to_vec())?,
            stdout: BuildPath::new(b"/stdout".to_vec())?,
            stderr: BuildPath::new(b"/stderr".to_vec())?,
        };
        Ok(ExecutionSpec {
            unkeyed_environment: std::collections::BTreeSet::new(),
            late_link: None,
            runtime_dependencies: crate::wire::RuntimeDependencies::Static,
            incremental_auxiliary: None,
            rust_argument_offset: None,
            incremental_toolchain: None,
            early_outputs: std::collections::BTreeSet::new(),
            compiler_result: None,
            working_inputs: std::collections::BTreeSet::new(),
            working_producer: None,
            scratch: std::collections::BTreeSet::new(),
            platform: ContentId::of(b"fixture"),
            root: ExecutionRoot {
                id: input,
                recipe: TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [input]),
            },
            mounts: BTreeMap::new(),
            command: CommandSpec {
                address_space: crate::AddressSpaceLayout::Inherited,
                argv0: None,
                umask: 0o022,
                stdin: None,
                executable: BuildPath::new(b"/bin/sh".to_vec())?,
                arguments: vec![],
                cwd: BuildPath::new(b"/src".to_vec())?,
                environment: BTreeMap::from([(b"OUT_DIR".to_vec(), b"/out".to_vec())]),
            },
            outputs: outputs.result_outputs(),
        })
    }

    #[test]
    fn exact_script_outputs_roundtrip_through_existing_result_store() -> Result<()> {
        let root = tempfile::tempdir()?;
        let completion = fixture(root.path())?;
        let expected_stdout = fs::read(root.path().join("stdout"))?;
        let expected_stderr = fs::read(root.path().join("stderr"))?;
        let expected_tree = NativeStore::open(&root.path().join("oracle-store"))?
            .capture_tree(&root.path().join("out"))?
            .manifest()
            .clone();
        // Renaming before capture must not substitute a different stream.
        fs::rename(
            root.path().join("stdout"),
            root.path().join("original-stdout"),
        )?;
        fs::write(root.path().join("stdout"), b"replacement")?;
        let prepared = completion.prepare_result(4096, &mut || Ok(()), |_, _| Ok(None))?;
        let manifest = prepared.manifest();
        let Artifact::Tree(tree) = &manifest.outputs[crate::ScriptOutputs::GENERATED] else {
            anyhow::bail!("generated output must retain exact metadata");
        };
        assert_eq!(tree, &expected_tree);
        assert!(
            matches!(tree.entries[b"nested/alias".as_slice()], TreeEntry::File { metadata, .. } if metadata.mode == 0o751)
        );
        assert_eq!(
            manifest.logical_bytes()?,
            u64::try_from(expected_stdout.len() + 3 * expected_stderr.len())?
        );
        assert_eq!(manifest.blobs()?.len(), 2);
        // The same declared outputs are accepted by the worker's result
        // validator. Diagnostic streams are not extra filesystem artifacts.
        let spec = script_fixture_spec(expected_tree.id()?)?;
        assert_eq!(spec.validate_result(manifest, None)?, manifest.blobs()?);

        // Only this fixture establishes a synthetic action identity. A
        // normal script must never infer an input fingerprint from outputs.
        let store = NativeStore::open(&root.path().join("store"))?;
        let fingerprint = ActionFingerprint {
            schema: "script-fixture".into(),
            components: BTreeMap::new(),
        };
        let reserved = store.reserve_upload(manifest)?;
        let staged = reserved
            .missing()
            .iter()
            .map(|blob| {
                store.stage_expected(*blob, prepared.open_blob_source(blob.id)?.into_reader())
            })
            .collect::<Result<Vec<_>>>()?;
        let lease = store.publish_pinned(&fingerprint, manifest, staged, ActionMode::Reuse)?;
        drop(prepared);
        drop(reserved);
        fs::remove_dir_all(root.path().join("out"))?;
        let result = lease.manifest();
        for (reference, expected) in [
            (result.stdout, expected_stdout),
            (result.stderr, expected_stderr),
        ] {
            let mut bytes = Vec::new();
            lease
                .open_blob(reference.context("missing captured diagnostic")?.id)?
                .read_to_end(&mut bytes)?;
            assert_eq!(bytes, expected);
        }
        let Artifact::Tree(tree) = &result.outputs[crate::ScriptOutputs::GENERATED] else {
            anyhow::bail!("missing generated tree");
        };
        let restored = materialize_tree(tree, root.path(), &mut || Ok(()), |blob, path, _| {
            let mut source = lease.open_blob(blob.id)?;
            let mut destination = File::create(path)?;
            std::io::copy(&mut source, &mut destination)?;
            Ok(())
        })?;
        let actual = store.capture_tree(restored.root())?;
        assert_eq!(actual.manifest(), &expected_tree);
        Ok(())
    }

    fn run_cold(
        root: &std::path::Path,
        value: &str,
        path_dependent: bool,
    ) -> Result<PreparedScriptResult> {
        fs::create_dir_all(root.join("out"))?;
        let stdout = File::create(root.join("stdout"))?;
        let stderr = File::create(root.join("stderr"))?;
        let script = r#"
set -eu
mkdir out/sub
printf '%s' "$VALUE" > out/sub/data
if test -f feature; then cat feature >> out/sub/data; else printf missing >> out/sub/data; fi
if test "$PATH_DEPENDENT" = yes; then printf '%s' "$OUT_DIR" >> out/sub/data; fi
chmod 751 out/sub/data
ln out/sub/data out/sub/alias
ln -s sub/data out/link
printf 'cargo::rustc-link-search=native=/a\ncargo::rustc-link-search=native=/b\n'
printf 'diagnostic' >&2
# The fixture explicitly establishes deterministic file metadata. Production
# capture preserves timestamps, it does not normalize away clock effects.
touch -h -d @12345 out/sub/data out/link out/sub out
"#;
        let status = std::process::Command::new("/bin/sh")
            .current_dir(root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("OUT_DIR", root.join("out"))
            .env("VALUE", value)
            .env("PATH_DEPENDENT", if path_dependent { "yes" } else { "no" })
            .args(["-c", script])
            .stdout(stdout)
            .stderr(stderr)
            .status()?;
        ensure!(status.success(), "cold script failed: {status}");
        ScriptCompletion {
            tree: File::open(root.join("out"))?,
            stdout: File::open(root.join("stdout"))?,
            stderr: File::open(root.join("stderr"))?,
        }
        .prepare_result(4096, &mut || Ok(()), |_, _| Ok(None))
    }

    #[test]
    fn independent_cold_scripts_expose_environment_negative_lookup_and_path_effects() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let a = run_cold(&root.path().join("a"), "value", false)?;
        let b = run_cold(&root.path().join("b"), "value", false)?;
        assert_eq!(a.manifest().id()?, b.manifest().id()?);
        let env_changed = run_cold(&root.path().join("env"), "other", false)?;
        assert_ne!(a.manifest().id()?, env_changed.manifest().id()?);
        let feature = root.path().join("feature");
        fs::create_dir(&feature)?;
        fs::write(feature.join("feature"), b"present")?;
        let lookup_changed = run_cold(&feature, "value", false)?;
        assert_ne!(a.manifest().id()?, lookup_changed.manifest().id()?);
        let path_a = run_cold(&root.path().join("path-a"), "value", true)?;
        let path_b = run_cold(&root.path().join("path-b"), "value", true)?;
        assert_ne!(path_a.manifest().id()?, path_b.manifest().id()?);
        Ok(())
    }

    #[test]
    fn result_capture_counts_duplicate_files_and_streams_and_checks_cancellation() -> Result<()> {
        let root = tempfile::tempdir()?;
        let completion = fixture(root.path())?;
        let logical = fs::metadata(root.path().join("stdout"))?.len()
            + 3 * fs::metadata(root.path().join("stderr"))?.len();
        let exact = completion.prepare_result(logical, &mut || Ok(()), |_, _| Ok(None))?;
        assert_eq!(exact.manifest().logical_bytes()?, logical);
        let reopen = || -> Result<ScriptCompletion> {
            Ok(ScriptCompletion {
                tree: File::open(root.path().join("out"))?,
                stdout: File::open(root.path().join("stdout"))?,
                stderr: File::open(root.path().join("stderr"))?,
            })
        };
        assert!(
            reopen()?
                .prepare_result(logical - 1, &mut || Ok(()), |_, _| Ok(None))
                .is_err_and(|error| error.to_string().contains("byte limit"))
        );
        assert!(
            reopen()?
                .prepare_result(logical, &mut || anyhow::bail!("cancelled"), |_, _| Ok(None))
                .is_err_and(|error| error.to_string().contains("cancelled"))
        );
        let blob = exact.manifest().stdout.context("missing stdout")?;
        fs::write(root.path().join("stdout"), b"changed")?;
        assert!(exact.open_blob_source(blob.id).is_err());
        Ok(())
    }

    #[test]
    fn changed_diagnostic_can_use_an_independent_identical_tree_file() -> Result<()> {
        let root = tempfile::tempdir()?;
        let prepared =
            fixture(root.path())?.prepare_result(4096, &mut || Ok(()), |_, _| Ok(None))?;
        let blob = prepared.manifest().stderr.context("missing diagnostic")?;
        fs::write(root.path().join("stderr"), b"replacement")?;
        let mut bytes = Vec::new();
        prepared
            .open_blob_source(blob.id)?
            .into_reader()
            .read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"generated bytes");
        // With no remaining source, the old digest cannot be supplied.
        fs::remove_dir_all(root.path().join("out"))?;
        assert!(prepared.open_blob_source(blob.id).is_err());
        Ok(())
    }

    #[test]
    fn result_capture_uses_retained_tree_content_without_reading_it() -> Result<()> {
        let root = tempfile::tempdir()?;
        let tree = root.path().join("out");
        fs::create_dir(&tree)?;
        fs::write(tree.join("retained"), b"xxxx")?;
        fs::write(root.path().join("empty"), b"")?;
        let blob = BlobRef {
            id: ContentId::of(b"data"),
            size: 4,
        };
        let completion = ScriptCompletion {
            tree: File::open(&tree)?,
            stdout: File::open(root.path().join("empty"))?,
            stderr: File::open(root.path().join("empty"))?,
        };
        let prepared = completion.prepare_result(4, &mut || Ok(()), |_, _| {
            Ok(Some((
                blob,
                ReferenceBlobProvider::retained(crate::wire::Ticket([3; 32]), move |requested| {
                    ensure!(requested == blob, "unexpected blob");
                    Ok(crate::OpenedBlob::Reader(Box::new(std::io::Cursor::new(
                        b"data",
                    ))))
                }),
            )))
        })?;
        assert!(prepared.manifest().stdout.is_none());
        assert!(prepared.manifest().stderr.is_none());
        assert_eq!(prepared.referenced_blobs().collect::<Vec<_>>(), [blob]);
        assert_eq!(
            prepared.retained_sessions(blob).collect::<Vec<_>>(),
            [crate::wire::Ticket([3; 32])]
        );
        let mut bytes = Vec::new();
        prepared
            .open_blob_source(blob.id)?
            .into_reader()
            .read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"data");
        Ok(())
    }
}
