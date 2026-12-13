//! Evidence from the actual compiler namespace.
//!
//! An observation receipt is
//! not a cache authorization: its consumer must resolve the observed names
//! and outcomes against the caller's inputs, including absence and mutations.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[cfg(all(target_os = "linux", feature = "mapping"))]
mod installation;
pub(crate) mod kernel;
pub mod namespace;
pub mod overlay;
pub mod source_protocol;

/// Installation filename for the exact admitted compiler companion ABI.
pub const SOURCE_COMPANION_NAME: &str = "sccache-rustc-provenance-v3";
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub mod validation;

crate::tree::validated_path!(
    /// Absolute observed Linux path in byte spelling. Unlike a tree path,
    /// this preserves traversal and trailing slash semantics.
    ObservedPath
);

impl ObservedPath {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.as_bytes().starts_with(b"/") && !self.as_bytes().contains(&0),
            "invalid observed absolute path"
        );
        Ok(())
    }
}

impl Serialize for source_protocol::SourceAccess {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_u64(*self as u64)
    }
}

impl<'de> Deserialize<'de> for source_protocol::SourceAccess {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = u64::deserialize(deserializer)?;
        Self::decode(value)
            .ok_or_else(|| serde::de::Error::custom("invalid compiler source access"))
    }
}

/// Lookup semantics required to distinguish e.g. stat from lstat, and
/// failed executable search from failed regular-file search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LookupKind {
    Open {
        flags: u64,
        resolve: u64,
        /// Canonical starting dirfd for scoped or relative `NO_XDEV` lookup.
        boundary: Option<crate::BuildPath>,
        /// The unrebased operand was absolute. BENEATH rejects it even
        /// when its spelling happens to be inside the descriptor root.
        absolute_operand: bool,
    },
    Metadata {
        flags: u64,
        mask: u64,
    },
    Access {
        mode: u64,
        flags: u64,
    },
    Readlink {
        capacity: u64,
    },
    Execute {
        flags: u64,
        /// An empty execveat operand names the fd itself, not a symlink path.
        by_descriptor: bool,
        /// On ENOENT after resolving the invoked file, the actual kernel
        /// interpreter chain, ending in the missing interpreter name.
        missing_interpreters: Vec<ObservedPath>,
        /// The kernel cannot expose an execveat script through a close-on-exec dirfd.
        inaccessible_script: bool,
    },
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
        /// Attempt-local identity of a regular inode or symlink opened by the tracee.
        opened: Option<u64>,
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

/// Logical entry indices identify pages in canonical directories; kernel
/// pseudo-filesystem cookies remain opaque.
///
/// Task and descriptor identify a stream within this attempt only; they
/// never participate in persistent action identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryCursor {
    pub task: i32,
    pub descriptor: i32,
    pub start: i64,
    pub next: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationKind {
    CreateDirectory,
    CreateNode { mode: u32 },
    Remove,
    Rename { flags: u64 },
    Hardlink { flags: u64 },
    Symlink { target: Vec<u8> },
    Truncate,
    Metadata { follow_final: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeObservation {
    /// Start of the admitted driver's pre-session argument/configuration phase.
    SourceStartupBegin { cwd: ObservedPath },
    /// The actual compiler options at the end of startup. A virtual sysroot
    /// certifies that neither source-translation mode can consume the probes.
    SourceStartupEnd {
        virtual_sysroot: Option<ObservedPath>,
    },
    /// Successfully loaded local source in the compiler's analysis inventory.
    AnalyzedSource { path: ObservedPath },
    /// The compiler finished emitting its analysis inventory.
    AnalysisComplete,
    /// The compiler returned success after completing code generation/linking.
    CompilationComplete,
    /// Metadata observed through an existing inode, independent of its
    /// current pathname or the scope in which it was originally opened.
    DescriptorMetadata {
        opened: u64,
        source_access: Option<source_protocol::SourceAccess>,
    },
    /// A file created without a pathname by a kernel file constructor.
    AnonymousFile { opened: u64 },
    Lookup {
        path: ObservedPath,
        kind: LookupKind,
        /// Qualified compiler loader scope for this exact operand. This is
        /// not permission to disregard independent opaque accesses.
        source_access: Option<source_protocol::SourceAccess>,
        outcome: LookupOutcome,
        kernel_entries: std::collections::BTreeMap<crate::BuildPath, overlay::PathKind>,
    },
    Directory {
        path: ObservedPath,
        entries: Vec<DirectoryEntry>,
        end: bool,
        cursor: DirectoryCursor,
        kernel_entries: std::collections::BTreeMap<crate::BuildPath, overlay::PathKind>,
    },
    /// The logical extent returned by a directory `SEEK_END` operation.
    DirectoryExtent {
        path: ObservedPath,
        extent: u64,
        kernel_entries: std::collections::BTreeMap<crate::BuildPath, overlay::PathKind>,
    },
    Mutation {
        path: ObservedPath,
        target: Option<ObservedPath>,
        kind: MutationKind,
        outcome: LookupOutcome,
        kernel_entries: std::collections::BTreeMap<crate::BuildPath, overlay::PathKind>,
    },
    Executed {
        path: ObservedPath,
        image: ObservedPath,
        /// The invoked spelling and each intermediate shebang interpreter.
        chain: Vec<ObservedPath>,
        interpreter: Option<ObservedPath>,
        /// Attempt-local token for the installed image, including deleted inodes.
        opened: u64,
        /// Aliases captured before exec can close or replace the descriptor table.
        kernel_entries: std::collections::BTreeMap<crate::BuildPath, overlay::PathKind>,
    },
}

/// Ordered runtime evidence. Only a completed tracer can construct this
/// receipt on the worker; validation at the origin is a separate operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeReceipt {
    /// Initial worker-owned private views. Their topology is needed to
    /// replay actual operations, but these are not caller input candidates.
    /// The origin must authorize every mount from the execution spec.
    pub private_mounts: std::collections::BTreeMap<crate::BuildPath, crate::TreeManifest>,
    /// Proof accompanying a restored incremental work-product session.
    /// This is not authorization: the origin compares it against the
    /// current execution's external dependency evidence.
    pub incremental_guard: Option<crate::ContentId>,
    pub observations: Vec<RuntimeObservation>,
}

impl RuntimeReceipt {
    /// Whether a lookup depended on the execution's mount boundaries.
    #[cfg(all(target_os = "linux", feature = "mapping"))]
    #[must_use = "mount-sensitive receipts require a layout identity"]
    pub fn observes_mount_crossing(&self) -> bool {
        self.observations.iter().any(|observation| {
            matches!(
                observation,
                RuntimeObservation::Lookup { kind: LookupKind::Open { resolve, .. }, .. }
                    if resolve & libc::RESOLVE_NO_XDEV != 0
            )
        })
    }

    /// The declaration must explicitly authorize the compiler that
    /// generated source provenance. Untagged receipts are always valid.
    ///
    /// # Errors
    /// The receipt carries source roles without an admitted source driver.
    pub fn validate_source_authority(&self, authorized: bool) -> Result<()> {
        ensure!(
            authorized
                || !self.observations.iter().any(|entry| matches!(
                    entry,
                    RuntimeObservation::Lookup {
                        source_access: Some(_),
                        ..
                    } | RuntimeObservation::DescriptorMetadata {
                        source_access: Some(_),
                        ..
                    } | RuntimeObservation::AnalyzedSource { .. }
                        | RuntimeObservation::AnalysisComplete
                        | RuntimeObservation::CompilationComplete
                        | RuntimeObservation::SourceStartupBegin { .. }
                        | RuntimeObservation::SourceStartupEnd { .. }
                )),
            "unqualified compiler source provenance"
        );
        Ok(())
    }

    /// Completed source inventory, if the admitted compiler finished both
    /// analysis and compilation. An early receipt may carry an unfinished
    /// inventory, but it must never authorize incremental work products.
    #[must_use = "an absent inventory is not proof of compiler ownership"]
    pub fn analyzed_sources(&self) -> Option<std::collections::BTreeSet<&ObservedPath>> {
        self.observations
            .iter()
            .any(|entry| matches!(entry, RuntimeObservation::CompilationComplete))
            .then(|| {
                self.observations
                    .iter()
                    .filter_map(|entry| match entry {
                        RuntimeObservation::AnalyzedSource { path } => Some(path),
                        _ => None,
                    })
                    .collect()
            })
    }

    fn validate_analysis_inventory(&self) -> Result<()> {
        use std::collections::BTreeSet;
        let mut loaded = BTreeSet::new();
        let mut analyzed = BTreeSet::new();
        let mut analysis_complete = false;
        let mut compilation_complete = false;
        for entry in &self.observations {
            match entry {
                RuntimeObservation::Lookup {
                    path,
                    kind: LookupKind::Open { .. },
                    source_access:
                        Some(
                            source_protocol::SourceAccess::Text
                            | source_protocol::SourceAccess::Binary,
                        ),
                    outcome: LookupOutcome::Success { .. },
                    ..
                } => {
                    loaded.insert(path);
                }
                RuntimeObservation::AnalyzedSource { path } => {
                    path.validate()?;
                    ensure!(
                        !analysis_complete && loaded.contains(path) && analyzed.insert(path),
                        "invalid analyzed source"
                    );
                }
                RuntimeObservation::AnalysisComplete => {
                    ensure!(!analysis_complete, "duplicate analysis completion");
                    analysis_complete = true;
                }
                RuntimeObservation::CompilationComplete => {
                    ensure!(
                        analysis_complete && !compilation_complete,
                        "invalid compilation completion"
                    );
                    compilation_complete = true;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn validate_startup(&self) -> Result<()> {
        use source_protocol::SourceAccess;
        let mut started = false;
        let mut ended = false;
        for observation in &self.observations {
            match observation {
                RuntimeObservation::SourceStartupBegin { cwd } => {
                    ensure!(!started, "duplicate compiler startup");
                    cwd.validate()?;
                    started = true;
                }
                RuntimeObservation::SourceStartupEnd { virtual_sysroot } => {
                    ensure!(started && !ended, "unpaired compiler startup end");
                    if let Some(path) = virtual_sysroot {
                        path.validate()?;
                    }
                    ended = true;
                }
                RuntimeObservation::Lookup {
                    source_access: Some(SourceAccess::Startup),
                    ..
                } => {
                    ensure!(started && !ended, "startup lookup outside compiler startup");
                }
                RuntimeObservation::DescriptorMetadata {
                    source_access: Some(SourceAccess::Startup),
                    ..
                } => {
                    anyhow::bail!("descriptor metadata is not a startup probe");
                }
                RuntimeObservation::Lookup {
                    source_access: Some(_),
                    ..
                }
                | RuntimeObservation::DescriptorMetadata {
                    source_access: Some(_),
                    ..
                }
                | RuntimeObservation::AnalyzedSource { .. }
                | RuntimeObservation::AnalysisComplete
                | RuntimeObservation::CompilationComplete => {
                    ensure!(!started || ended, "compiler analysis before startup ended");
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn validate_private_mounts(&self) -> Result<()> {
        for (path, manifest) in &self.private_mounts {
            ensure!(
                path.as_bytes() != b"/"
                    && !self
                        .private_mounts
                        .keys()
                        .any(|other| other != path && path.within(other.as_bytes())),
                "invalid private runtime mount topology"
            );
            manifest.validate()?;
        }
        Ok(())
    }

    /// Check evidence shape independently of namespace resolution.
    ///
    /// # Errors
    /// Missing execution evidence, malformed directory records, inconsistent
    /// lookup results or malformed mutation operands.
    pub fn validate(&self) -> Result<()> {
        self.validate_private_mounts()?;
        self.validate_analysis_inventory()?;
        self.validate_startup()?;
        ensure!(
            self.incremental_guard.is_none()
                || self
                    .private_mounts
                    .keys()
                    .any(|path| path.as_bytes() == crate::RUST_INCREMENTAL_DIRECTORY.as_bytes()),
            "incremental guard without a private incremental mount"
        );
        let mut executed = false;
        let mut descriptors = std::collections::BTreeSet::new();
        for observation in &self.observations {
            match observation {
                RuntimeObservation::SourceStartupBegin { .. }
                | RuntimeObservation::SourceStartupEnd { .. }
                | RuntimeObservation::AnalyzedSource { .. }
                | RuntimeObservation::AnalysisComplete
                | RuntimeObservation::CompilationComplete => {}
                RuntimeObservation::DescriptorMetadata { opened, .. } => ensure!(
                    descriptors.contains(opened),
                    "metadata refers to an unobserved descriptor"
                ),
                RuntimeObservation::AnonymousFile { opened } => ensure!(
                    descriptors.insert(*opened),
                    "duplicate observed open identity"
                ),
                RuntimeObservation::Executed {
                    path,
                    chain,
                    opened,
                    kernel_entries,
                    ..
                } => {
                    validate_kernel_entries(kernel_entries, &descriptors)?;
                    ensure!(
                        descriptors.insert(*opened),
                        "duplicate observed executable identity"
                    );
                    ensure!(
                        chain.first() == Some(path) && chain.len() <= 8,
                        "invalid executable chain"
                    );
                    executed = true;
                }
                RuntimeObservation::Lookup {
                    kind,
                    source_access,
                    outcome,
                    kernel_entries,
                    ..
                } => {
                    validate_source_access(*source_access, kind)?;
                    validate_kernel_entries(kernel_entries, &descriptors)?;
                    outcome.validate_lookup(kind)?;
                    if let LookupOutcome::Success {
                        opened: Some(opened),
                        ..
                    } = outcome
                    {
                        ensure!(
                            descriptors.insert(*opened),
                            "duplicate observed open identity"
                        );
                    }
                }
                RuntimeObservation::Directory {
                    entries,
                    end,
                    cursor,
                    kernel_entries,
                    ..
                } => {
                    validate_kernel_entries(kernel_entries, &descriptors)?;
                    validate_directory_page(entries, *cursor, *end)?;
                }
                RuntimeObservation::DirectoryExtent {
                    extent,
                    kernel_entries,
                    ..
                } => {
                    ensure!(
                        *extent >= 2 && i64::try_from(*extent).is_ok(),
                        "invalid directory extent"
                    );
                    validate_kernel_entries(kernel_entries, &descriptors)?;
                }
                RuntimeObservation::Mutation {
                    kind,
                    target,
                    outcome,
                    kernel_entries,
                    ..
                } => {
                    validate_kernel_entries(kernel_entries, &descriptors)?;
                    outcome.validate_mutation(kind, target.as_ref())?;
                }
            }
        }
        ensure!(executed, "runtime receipt contains no execution");
        Ok(())
    }
}

fn validate_source_access(
    access: Option<source_protocol::SourceAccess>,
    kind: &LookupKind,
) -> Result<()> {
    let Some(access) = access else {
        return Ok(());
    };
    if access == source_protocol::SourceAccess::Startup {
        ensure!(
            matches!(
                kind,
                LookupKind::Metadata { .. } | LookupKind::Readlink { .. }
            ),
            "startup candidate must be a named metadata or readlink operation"
        );
        return Ok(());
    }
    ensure!(
        matches!(
            kind,
            LookupKind::Open { .. } | LookupKind::Metadata { .. } | LookupKind::Access { .. }
        ),
        "source access must describe a loader lookup"
    );
    if let LookupKind::Open { flags, .. } = kind {
        ensure!(
            access != source_protocol::SourceAccess::Exists,
            "existence probe cannot claim file content"
        );
        // Linux native open flags (both supported ABIs).
        ensure!(
            flags & 0x0040_0243 == 0,
            "source loader cannot claim a writable open"
        );
    }
    Ok(())
}

fn validate_directory_page(
    entries: &[DirectoryEntry],
    cursor: DirectoryCursor,
    end: bool,
) -> Result<()> {
    ensure!(
        cursor.task > 0 && cursor.descriptor >= 0 && (!end || cursor.start == cursor.next),
        "invalid directory cursor"
    );
    ensure!(end == entries.is_empty(), "invalid directory end marker");
    for entry in entries {
        ensure!(
            !entry.name.is_empty()
                && entry.name.len() <= 255
                && !entry.name.contains(&0)
                && !entry.name.contains(&b'/')
                && entry.kind <= 15,
            "invalid directory record"
        );
    }
    Ok(())
}

fn validate_kernel_entries(
    entries: &std::collections::BTreeMap<crate::BuildPath, overlay::PathKind>,
    descriptors: &std::collections::BTreeSet<u64>,
) -> Result<()> {
    for (path, entry) in entries {
        ensure!(
            kernel::mounted(path),
            "kernel evidence outside mounted pseudo-filesystem"
        );
        entry.validate_kernel_entry(path)?;
        if let overlay::PathKind::DescriptorLink { opened, .. } = entry {
            ensure!(
                descriptors.contains(opened),
                "descriptor link refers to an unobserved open"
            );
        }
    }
    Ok(())
}

impl LookupOutcome {
    fn validate_lookup(&self, kind: &LookupKind) -> Result<()> {
        self.validate()?;
        if let Self::Success {
            resolved,
            link,
            opened,
        } = self
        {
            ensure!(
                (resolved.is_none() && opened.is_none()) || matches!(kind, LookupKind::Open { .. }),
                "unexpected resolved descriptor"
            );
            match kind {
                LookupKind::Readlink { capacity } => {
                    let link = link
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("missing readlink result"))?;
                    ensure!(
                        u64::try_from(link.len())? <= *capacity,
                        "readlink result exceeds capacity"
                    );
                }
                _ => ensure!(link.is_none(), "unexpected readlink result"),
            }
        }
        Ok(())
    }

    fn validate_mutation(&self, kind: &MutationKind, target: Option<&ObservedPath>) -> Result<()> {
        self.validate()?;
        if let MutationKind::Symlink { target } = kind {
            ensure!(
                !target.contains(&0)
                    && (!matches!(self, Self::Success { .. }) || !target.is_empty()),
                "invalid generated symlink target"
            );
        }
        ensure!(
            target.is_some()
                == matches!(
                    kind,
                    MutationKind::Rename { .. } | MutationKind::Hardlink { .. }
                ),
            "invalid mutation operands"
        );
        if let Self::Success {
            resolved,
            link,
            opened,
        } = self
        {
            ensure!(
                resolved.is_none() && link.is_none() && opened.is_none(),
                "unexpected mutation result"
            );
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        if let Self::Error(errno) = self {
            ensure!((1..=4095).contains(errno), "invalid observed errno");
        }
        Ok(())
    }
}
