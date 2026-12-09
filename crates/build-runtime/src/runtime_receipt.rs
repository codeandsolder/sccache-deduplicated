//! Evidence from the actual compiler namespace.
//!
//! An observation receipt is
//! not a cache authorization: its consumer must resolve the observed names
//! and outcomes against the caller's inputs, including absence and mutations.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub mod namespace;

crate::tree::validated_path!(
    /// Absolute observed Linux path in byte spelling. Unlike a tree path,
    /// this preserves traversal and trailing slash semantics.
    ObservedPath
);

impl ObservedPath {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.as_bytes().starts_with(b"/") && !self.as_bytes().contains(&0),
            "invalid observed absolute path"
        );
        Ok(())
    }
}

/// Lookup semantics required to distinguish e.g. stat from lstat, and
/// failed executable search from failed regular-file search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LookupKind {
    Open { flags: u64, resolve: u64 },
    Metadata { flags: u64, mask: u64 },
    Access { mode: u64, flags: u64 },
    Readlink { capacity: u64 },
    Execute { flags: u64 },
    Enumerate,
    ChangeDirectory,
    Filesystem,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LookupOutcome {
    Success {
        /// The actual descriptor name returned by a successful open.
        resolved: Option<ObservedPath>,
        /// The exact readlink bytes, including truncation.
        link: Option<Vec<u8>>,
    },
    Error(i32),
}

/// The name/type bytes in a returned directory record. Inode and opaque
/// directory cookies are not path identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntry {
    pub name: Vec<u8>,
    pub kind: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationKind {
    CreateDirectory,
    Remove,
    Rename { flags: u64 },
    Hardlink { flags: u64 },
    Symlink,
    Truncate,
    Metadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeObservation {
    Lookup {
        path: ObservedPath,
        kind: LookupKind,
        outcome: LookupOutcome,
    },
    Directory {
        path: ObservedPath,
        entries: Vec<DirectoryEntry>,
        end: bool,
    },
    Mutation {
        path: ObservedPath,
        target: Option<ObservedPath>,
        kind: MutationKind,
        outcome: LookupOutcome,
    },
    Executed {
        path: ObservedPath,
        image: ObservedPath,
        /// The invoked spelling and each intermediate shebang interpreter.
        chain: Vec<ObservedPath>,
        interpreter: Option<ObservedPath>,
    },
}

/// Ordered runtime evidence. Only a completed tracer can construct this
/// receipt on the worker; validation at the origin is a separate operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeReceipt {
    pub observations: Vec<RuntimeObservation>,
}
