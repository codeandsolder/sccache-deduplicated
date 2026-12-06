//! A bounded filesystem witness for deterministic compiler probes.
//!
//! Record both followed and unfollowed identities, including absent paths.
//! The existing installed-file race window also applies to lookup witnesses:
//! a recently mutated inode cannot establish a reusable observation.
use crate::file_version::{FileVersion, version_is_mature};
use rustix::{
    fs::{Stat, lstat, stat},
    io::Errno,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

const MAX_PATHS: usize = 2048;
const MAX_PATH_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Stamp {
    Present(FileVersion),
    Absent(Errno),
}

impl Stamp {
    fn capture(result: rustix::io::Result<Stat>) -> Option<Self> {
        match result {
            Ok(stat)
                if version_is_mature(&stat)
                    && matches!(
                        rustix::fs::FileType::from_raw_mode(stat.st_mode),
                        rustix::fs::FileType::RegularFile
                            | rustix::fs::FileType::Directory
                            | rustix::fs::FileType::Symlink
                    ) =>
            {
                Some(Self::Present(FileVersion::from(&stat)))
            }
            Err(error @ (Errno::NOENT | Errno::NOTDIR)) => Some(Self::Absent(error)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Lookup {
    followed: Stamp,
    lexical: Stamp,
}

impl Lookup {
    fn capture(path: &Path) -> Option<Self> {
        Some(Self {
            followed: Stamp::capture(stat(path))?,
            lexical: Stamp::capture(lstat(path))?,
        })
    }
}

/// Physical filesystem evidence of one compiler query. A witness is reusable
/// only if every observed path still denotes the same mature inode or the
/// same absence. Unreconstructible and externally mutable inputs disqualify it.
#[derive(Debug, Default)]
pub struct ProbeWitness {
    paths: BTreeMap<PathBuf, Lookup>,
    path_bytes: usize,
    volatile: bool,
}

impl ProbeWitness {
    pub(super) fn invalidate(&mut self) {
        self.volatile = true;
        self.paths.clear();
    }

    pub(super) fn observe(&mut self, path: &Path) {
        if self.volatile {
            return;
        }
        let Some(observation) = Lookup::capture(path) else {
            self.invalidate();
            return;
        };
        if let Some(previous) = self.paths.get(path) {
            if *previous != observation {
                self.invalidate();
            }
            return;
        }
        let bytes = self
            .path_bytes
            .saturating_add(path.as_os_str().as_encoded_bytes().len());
        if self.paths.len() >= MAX_PATHS || bytes > MAX_PATH_BYTES {
            self.invalidate();
            return;
        }
        self.path_bytes = bytes;
        self.paths.insert(path.to_owned(), observation);
    }

    pub(super) fn verify_open(&mut self, path: &Path, descriptor: &Path) {
        if self.volatile {
            return;
        }
        let observed = Stamp::capture(stat(descriptor));
        if self
            .paths
            .get(path)
            .is_none_or(|lookup| observed.as_ref() != Some(&lookup.followed))
        {
            self.invalidate();
        }
    }

    pub(super) fn verify_failure(&mut self, path: &Path, result: i64) {
        if self.volatile {
            return;
        }
        let consistent = self.paths.get(path).is_some_and(|lookup| {
            [&lookup.followed, &lookup.lexical].into_iter().any(|stamp| {
                matches!(stamp, Stamp::Absent(error) if -i64::from(error.raw_os_error()) == result)
            })
        });
        if !consistent {
            self.invalidate();
        }
    }

    /// Check every recorded success and failure against the current namespace.
    #[must_use]
    pub fn is_current(&self) -> bool {
        !self.volatile
            && !self.paths.is_empty()
            && self
                .paths
                .iter()
                .all(|(path, original)| Lookup::capture(path).as_ref() == Some(original))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn absence_is_revalidated_and_witness_budget_is_bounded() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("not-present");
        let mut witness = ProbeWitness::default();
        witness.observe(&path);
        assert!(witness.is_current());
        std::fs::write(&path, b"now present")?;
        assert!(!witness.is_current());
        let mut witness = ProbeWitness::default();
        for index in 0..=MAX_PATHS {
            witness.observe(&directory.path().join(index.to_string()));
        }
        assert!(!witness.is_current());
        assert!(witness.paths.is_empty());
        Ok(())
    }
}
