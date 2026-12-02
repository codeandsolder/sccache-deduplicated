//! Opt-in, run-scoped metadata journal. Store each tree and result manifest
//! once, independent of how often the compiler reuses it. The action record
//! is the final publication marker; readers verify all referenced objects.

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use bincode::Options;
use serde::{Serialize, de::DeserializeOwned};
use tempfile::NamedTempFile;

use super::{ActionProvenance, CoordinateMappings, Origin, ProvenanceGraph};
use crate::{ContentId, ExecutionSpec, PreparedTree, ResultManifest, identity::encoding};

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
        coordinates: CoordinateMappings,
    ) -> Result<ContentId> {
        let mut record = ActionProvenance::new(spec, result, origin)?;
        record.set_coordinates(coordinates)?;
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
        let parent = path.parent().context("provenance object has no parent")?;
        let mut temporary = NamedTempFile::new_in(parent)?;
        {
            let mut writer = BufWriter::new(temporary.as_file_mut());
            encoding()
                .with_limit(self.limit)
                .serialize_into(&mut writer, value)?;
            writer.flush()?;
        }
        ensure!(
            temporary.as_file().metadata()?.len() <= self.limit,
            "provenance object exceeds metadata limit"
        );
        match temporary.persist_noclobber(&path) {
            Ok(_) => Ok(()),
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                ensure!(
                    object_exists(&path, self.limit)?,
                    "provenance object disappeared"
                );
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    fn read<T: DeserializeOwned>(&self, kind: &str, id: ContentId) -> Result<T> {
        let path = self.path(kind, id);
        ensure!(
            object_exists(&path, self.limit)?,
            "missing provenance object"
        );
        let mut bytes = Vec::new();
        File::open(&path)?
            .take(self.limit + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            u64::try_from(bytes.len())? <= self.limit,
            "provenance object exceeds metadata limit"
        );
        Ok(encoding().with_limit(self.limit).deserialize(&bytes)?)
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
