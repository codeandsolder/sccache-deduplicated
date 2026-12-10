//! Opt-in, run-scoped metadata journal. Store each tree and result manifest
//! once, independent of how often the compiler reuses it. The action record
//! is the final publication marker; readers verify all referenced objects.

use sccache_binary_codec::encoding;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use serde::{Serialize, de::DeserializeOwned};

use super::{ActionProvenance, FrontendEvidence, Origin, ProvenanceGraph};
use crate::{ContentId, ExecutionSpec, PreparedTree, ResultManifest};

/// A caller-owned directory dedicated to one build observation session.
///
/// This journal contains metadata only. It is not a cache or proof that
/// every compilation in a build was observed; the runner must check that.
pub struct ProvenanceJournal {
    root: PathBuf,
    limit: u64,
}

impl ProvenanceJournal {
    /// Open an explicitly configured journal directory.
    ///
    /// # Errors
    /// Invalid paths, unsupported bounds or directory creation errors fail.
    pub fn open(root: PathBuf, limit: u64) -> Result<Self> {
        ensure!(root.is_absolute(), "provenance directory must be absolute");
        ensure!(
            limit > 0 && limit < u64::MAX,
            "invalid provenance metadata limit"
        );
        const FORMAT: &[u8] = b"sccache-provenance-postcard-v1\n";
        fs::create_dir_all(&root)?;
        let marker = root.join("format");
        if !object_exists(&marker, FORMAT.len() as u64)? {
            for kind in ["trees", "results", "actions"] {
                match fs::read_dir(root.join(kind)) {
                    Ok(mut entries) => ensure!(
                        entries.next().is_none() || object_exists(&marker, FORMAT.len() as u64)?,
                        "unversioned provenance journal: use a new directory"
                    ),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            sccache_atomic_file::create_if_absent(
                &marker,
                sccache_atomic_file::Durability::Atomic,
                |temporary| {
                    temporary.as_file_mut().write_all(FORMAT)?;
                    Ok(())
                },
            )?;
        }
        ensure!(
            sccache_bounded_io::read_file(File::open(&marker)?, FORMAT.len() as u64)? == FORMAT,
            "unsupported provenance journal format"
        );
        for kind in ["trees", "results", "actions"] {
            fs::create_dir_all(root.join(kind))?;
        }
        Ok(Self { root, limit })
    }

    /// Publish metadata after the native result has been verified and
    /// delivered. Concurrent compilers use atomic no-clobber publication.
    ///
    /// # Errors
    /// Missing input trees, invalid results and I/O errors fail the capture.
    pub fn record(
        &self,
        spec: &ExecutionSpec,
        inputs: &[PreparedTree],
        result: &ResultManifest,
        origin: Origin,
        frontend: FrontendEvidence,
    ) -> Result<ContentId> {
        let mut record = ActionProvenance::new(spec, result, origin)?;
        record.set_frontend(frontend)?;
        let mut published = BTreeSet::new();
        for input in inputs {
            if record.input_trees().contains(&input.id()) {
                let mut references = input.referenced_blobs().peekable();
                if references.peek().is_some() {
                    let target = record.references.entry(input.id()).or_default();
                    for blob in references {
                        target.insert(blob.id, blob.size);
                    }
                }
                if published.insert(input.id()) {
                    self.write("trees", ContentId(input.id().0), input.manifest())?;
                }
            }
        }
        ensure!(
            &published == record.input_trees(),
            "provenance capture missing declared input trees"
        );
        self.write("results", ContentId(record.result().0), result)?;
        let id = record.id()?;
        self.write("actions", id, &record)?;
        Ok(id)
    }

    /// Load a completed, trusted observation session. Every action and
    /// referenced tree/result is independently verified. Concurrent writes
    /// are atomic, but the caller must close the build before loading it.
    ///
    /// # Errors
    /// Corrupt records, incomplete references or malformed objects fail.
    pub fn graph(&self) -> Result<ProvenanceGraph> {
        let mut graph = ProvenanceGraph::default();
        for entry in fs::read_dir(self.root.join("actions"))? {
            let entry = entry?;
            // Unpublished temporaries from interrupted writers are not
            // action records; never read them as if they were committed.
            let name = entry.file_name();
            let name = name.to_str().context("non-UTF8 provenance object name")?;
            if name.starts_with(".tmp") {
                continue;
            }
            ensure!(
                entry.file_type()?.is_file(),
                "invalid provenance action entry"
            );
            let id = ContentId(*blake3::Hash::from_hex(name)?.as_bytes());
            let record: ActionProvenance = self.read("actions", id)?;
            ensure!(record.id()? == id, "provenance action digest mismatch");
            let result: ResultManifest = self.read("results", ContentId(record.result().0))?;
            graph.insert_loaded(&record, &result, |tree| {
                self.read("trees", ContentId(tree.0))
            })?;
        }
        Ok(graph)
    }

    fn path(&self, kind: &str, id: ContentId) -> PathBuf {
        self.root
            .join(kind)
            .join(blake3::Hash::from_bytes(id.0).to_hex().as_str())
    }

    fn write(&self, kind: &str, id: ContentId, value: &impl Serialize) -> Result<()> {
        let path = self.path(kind, id);
        // A content name can already be present from another compiler.
        // The consuming graph verifies the bytes before admitting evidence.
        if object_exists(&path, self.limit)? {
            return Ok(());
        }
        let created = sccache_atomic_file::create_if_absent(
            &path,
            sccache_atomic_file::Durability::Atomic,
            |temporary| {
                let mut writer = BufWriter::new(temporary.as_file_mut());
                encoding()
                    .with_limit(self.limit)
                    .encode_into(&mut writer, value)?;
                writer.flush()?;
                drop(writer);
                ensure!(
                    temporary.as_file().metadata()?.len() <= self.limit,
                    "provenance object exceeds metadata limit"
                );
                Ok(())
            },
        )?;
        if !created {
            ensure!(
                object_exists(&path, self.limit)?,
                "provenance object disappeared"
            );
        }
        Ok(())
    }

    fn read<T: DeserializeOwned>(&self, kind: &str, id: ContentId) -> Result<T> {
        let path = self.path(kind, id);
        ensure!(
            object_exists(&path, self.limit)?,
            "missing provenance object"
        );
        let bytes = sccache_bounded_io::read_file(File::open(&path)?, self.limit)
            .context("read provenance object")?;
        Ok(sccache_binary_codec::decode(&bytes, self.limit)?)
    }
}

fn object_exists(path: &Path, limit: u64) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file() && metadata.len() <= limit,
                "invalid provenance object"
            );
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}
