//! A bounded filesystem witness for deterministic compiler probes.
//!
//! Record both followed and unfollowed identities, including absent paths.
//! Mutable observations retain the installed-file race window. A retained
//! producer attachment instead carries the mount-issued content incarnation,
//! independently of timestamp age. Consumers authenticate its lease.
use crate::file_version::{FileVersion, version_is_mature};
use rustix::{
    fs::{Access, AtFlags, CWD, Stat, accessat, lstat, stat},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const MAX_PATHS: usize = 2048;
const MAX_PATH_BYTES: usize = 128 * 1024;

// Capability probes retain small inline records; source translation units
// use the independently bounded CAS artifact budget.
#[derive(Debug, Default, Serialize, Deserialize)]
enum Budget {
    #[default]
    Capability,
    Source,
}

impl Budget {
    const fn limits(&self) -> (usize, usize) {
        match self {
            Self::Capability => (MAX_PATHS, MAX_PATH_BYTES),
            Self::Source => (65_536, 16 * 1024 * 1024),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Stamp {
    Present(FileVersion),
    Absent(i32),
    #[cfg(feature = "store")]
    Retained(FileVersion, crate::intermediate_fs::ReferenceObservation),
}

impl Stamp {
    fn version(&self) -> Option<FileVersion> {
        match self {
            Self::Present(version) => Some(*version),
            #[cfg(feature = "store")]
            Self::Retained(version, _) => Some(*version),
            Self::Absent(_) => None,
        }
    }

    #[cfg(feature = "store")]
    fn retained(&self) -> bool {
        matches!(self, Self::Retained(..))
    }

    fn capture_path(
        path: &Path,
        result: rustix::io::Result<Stat>,
        follow: bool,
        previous: Option<&Self>,
    ) -> Option<Self> {
        #[cfg(feature = "store")]
        if let Ok(stat) = &result
            && rustix::fs::FileType::from_raw_mode(stat.st_mode)
                == rustix::fs::FileType::RegularFile
            && (!version_is_mature(stat)
                || previous.is_some_and(Self::retained)
                || rustix::fs::statfs(path).is_ok_and(|fs| fs.f_type == libc::FUSE_SUPER_MAGIC))
        {
            // Pin the exact regular inode, not the name a second time.
            // Revalidate both metadata and the mount-issued incarnation at
            // every observation, including the actual tracee descriptor.
            let input = crate::PinnedInput::open(path, follow).ok()?;
            let version = FileVersion::from(stat);
            if FileVersion::from(&input.file().metadata().ok()?) != version {
                return None;
            }
            if let Some(observation) =
                crate::intermediate_fs::intermediate_observation(&input).ok()?
            {
                return Some(Self::Retained(version, observation));
            }
        }
        #[cfg(not(feature = "store"))]
        let _ = (path, follow, previous);
        Self::capture(result)
    }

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
            Err(error @ (Errno::NOENT | Errno::NOTDIR)) => Some(Self::Absent(error.raw_os_error())),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Lookup {
    followed: Stamp,
    lexical: Stamp,
    accesses: BTreeMap<(u32, u32), i32>,
    // A readlink of a query-opened descriptor can expose the resolved name.
    resolved_name: Option<OsString>,
}

impl Lookup {
    fn capture(path: &Path, previous: Option<&Self>) -> Option<Self> {
        // A final component that is not a symlink has the same
        // followed and unfollowed identity. Use one observation for both
        // instead of resolving the entire pathname twice. This also covers
        // ENOENT and ENOTDIR: lstat failed before reaching a final symlink.
        let result = lstat(path);
        let symlink = result.as_ref().is_ok_and(|metadata| {
            rustix::fs::FileType::from_raw_mode(metadata.st_mode) == rustix::fs::FileType::Symlink
        });
        let lexical = Stamp::capture_path(path, result, false, previous.map(|p| &p.lexical))?;
        let followed = if symlink {
            Stamp::capture_path(path, stat(path), true, previous.map(|p| &p.followed))?
        } else {
            lexical.clone()
        };
        Some(Self {
            followed,
            lexical,
            accesses: BTreeMap::new(),
            resolved_name: None,
        })
    }
    fn same_identity(&self, other: &Self) -> bool {
        self.followed == other.followed && self.lexical == other.lexical
    }

    fn is_current(&self, path: &Path) -> bool {
        Self::capture(path, Some(self)).is_some_and(|current| self.same_identity(&current))
            && self.resolved_name.as_ref().is_none_or(|name| {
                std::fs::canonicalize(path).is_ok_and(|resolved| resolved.as_os_str() == name)
            })
            && self.accesses.len() <= 16
            && self
                .accesses
                .iter()
                .all(|(&(mode, flags), &result)| access_result(path, mode, flags) == Some(result))
    }
}

fn access_result(path: &Path, mode: u32, flags: u32) -> Option<i32> {
    let access = Access::from_bits_retain(mode);
    let at = AtFlags::from_bits_retain(flags);
    // Unknown access semantics are not reusable. The actual descriptor
    // path is absolute, so an original AT_EMPTY_PATH needs no empty name.
    if mode & !(Access::READ_OK | Access::WRITE_OK | Access::EXEC_OK).bits() != 0
        || flags & !(AtFlags::EACCESS | AtFlags::SYMLINK_NOFOLLOW | AtFlags::EMPTY_PATH).bits() != 0
    {
        return None;
    }
    Some(
        accessat(CWD, path, access, at - AtFlags::EMPTY_PATH)
            .err()
            .map_or(0, |error| -error.raw_os_error()),
    )
}

// A cwd lookup binds directory identity and canonical spelling, not
// unrelated directory contents. If the compiler actually stats or reads the
// directory, its stronger ordinary observations still apply.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WorkingDirectory {
    requested: OsString,
    canonical: OsString,
    device: u64,
    inode: u64,
}

impl WorkingDirectory {
    fn capture(path: &Path) -> Option<Self> {
        if !path.is_absolute() {
            return None;
        }
        let canonical = std::fs::canonicalize(path).ok()?;
        let metadata = std::fs::metadata(path).ok()?;
        if !metadata.is_dir() {
            return None;
        }
        Some(Self {
            requested: path.as_os_str().to_owned(),
            canonical: canonical.into_os_string(),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    fn is_current(&self) -> bool {
        Self::capture(Path::new(&self.requested)).as_ref() == Some(self)
    }

    fn matches_descriptor(&self, path: &Path) -> bool {
        std::fs::metadata(path).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.dev() == self.device && metadata.ino() == self.inode
        }) && std::fs::read_link(path).is_ok_and(|actual| actual.as_os_str() == self.canonical)
    }
}

/// Physical filesystem evidence of one compiler query.
///
/// A witness is reusable only if every observed path still denotes the same
/// mature inode, retained attachment or absence. Unreconstructible or
/// unsettled mutable inputs disqualify it.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ProbeWitness {
    budget: Budget,
    program: Option<OsString>,
    cwd: Option<WorkingDirectory>,
    cwd_sensitive: bool,
    paths: BTreeMap<OsString, Lookup>,
    proc_descriptor_accesses: BTreeMap<(u32, u32), i32>,
    path_bytes: usize,
    volatile: bool,
    // If a fresh mutable dependency prevented capture, a capture hint must
    // be reconsidered as soon as this path becomes an immutable attachment.
    unsettled: Option<PathBuf>,
}

impl ProbeWitness {
    pub(super) fn source() -> Self {
        Self {
            budget: Budget::Source,
            ..Self::default()
        }
    }

    pub(super) fn bind_launch(&mut self, program: &Path, cwd: &Path) {
        if !program.is_absolute() {
            self.invalidate();
            return;
        }
        self.observe(program);
        self.program = Some(program.as_os_str().to_owned());
        self.cwd = WorkingDirectory::capture(cwd);
        if self.cwd.is_none() {
            self.invalidate();
        }
    }

    pub(super) fn verify_launch(&mut self, program: &Path, cwd: &Path) {
        if self.volatile {
            return;
        }
        if !self
            .cwd
            .as_ref()
            .is_some_and(|binding| binding.matches_descriptor(cwd))
        {
            self.invalidate();
            return;
        }
        if let Some(requested) = self.program.clone() {
            self.verify_open(Path::new(&requested), program);
        } else {
            self.invalidate();
        }
    }

    pub(super) const fn observe_cwd(&mut self) {
        self.cwd_sensitive = true;
    }

    /// A successful trace can omit the launch directory only when none of
    /// its operations depended on that directory.
    #[must_use = "reuse requires a witness applicable to the caller directory"]
    pub fn applies_to(&self, cwd: &Path) -> bool {
        !self.cwd_sensitive
            || self
                .cwd
                .as_ref()
                .is_some_and(|binding| binding.requested == cwd.as_os_str())
    }

    /// Validate the consumer's launch directory and the retained observations.
    ///
    /// # Errors
    /// The caller's query deadline or cancellation was reached.
    pub fn validate_in(
        &self,
        cwd: &Path,
        control: &crate::QueryControl<'_>,
    ) -> anyhow::Result<bool> {
        control.check()?;
        if self.cwd.is_none()
            || !self.applies_to(cwd)
            || !cwd.is_absolute()
            || !cwd.is_dir()
            || accessat(CWD, cwd, Access::EXEC_OK, AtFlags::EACCESS).is_err()
        {
            return Ok(false);
        }
        self.validate(control)
    }

    /// Absolute spellings retained by the physical lookup witness.
    pub fn observed_paths(&self) -> impl Iterator<Item = &Path> {
        self.paths.keys().map(Path::new)
    }

    /// True if the inode is already part of the observed input closure.
    /// A replayed output must never truncate an alias of any such input.
    #[must_use = "output aliases cannot be replayed as independent files"]
    pub fn contains_inode(&self, version: FileVersion) -> bool {
        self.paths.values().any(|lookup| {
            [&lookup.followed, &lookup.lexical]
                .into_iter()
                .any(|stamp| {
                    stamp.version().is_some_and(|observed| {
                        observed.inode_identity() == version.inode_identity()
                    })
                })
        })
    }

    /// The actual retained dependencies still require authorization by the
    /// consuming native compiler client. No content is fetched by this iterator.
    #[cfg(feature = "store")]
    pub fn retained_references(
        &self,
    ) -> impl Iterator<Item = crate::intermediate_fs::IntermediateReference> + '_ {
        self.paths
            .values()
            .filter_map(|lookup| match &lookup.followed {
                Stamp::Retained(_, observed) => Some(observed.reference),
                _ => None,
            })
    }

    /// The path whose recent mutable metadata prevented witness capture.
    #[must_use]
    pub fn unsettled_path(&self) -> Option<&Path> {
        self.unsettled.as_deref()
    }

    /// Whether a previously unsettled lookup can now establish evidence.
    /// This checks the actual attachment rather than waiting for its age.
    #[must_use]
    pub fn lookup_ready(path: &Path) -> bool {
        Lookup::capture(path, None).is_some()
    }

    pub(super) const fn viable(&self) -> bool {
        !self.volatile
    }

    pub(super) fn invalidate(&mut self) {
        self.volatile = true;
        self.paths.clear();
    }

    pub(super) fn observe(&mut self, path: &Path) {
        if self.volatile {
            return;
        }
        let previous = self.paths.get(path.as_os_str());
        let Some(observation) = Lookup::capture(path, previous) else {
            if stat(path).is_ok_and(|stat| !version_is_mature(&stat)) {
                self.unsettled = Some(path.to_owned());
            }
            self.invalidate();
            return;
        };
        if let Some(previous) = previous {
            if !previous.same_identity(&observation) {
                self.invalidate();
            }
            return;
        }
        let bytes = self
            .path_bytes
            .saturating_add(path.as_os_str().as_encoded_bytes().len());
        let (max_paths, max_path_bytes) = self.budget.limits();
        if self.paths.len() >= max_paths || bytes > max_path_bytes {
            self.invalidate();
            return;
        }
        self.path_bytes = bytes;
        self.paths.insert(path.as_os_str().to_owned(), observation);
    }

    pub(super) fn verify_open(&mut self, path: &Path, descriptor: &Path) {
        if self.volatile {
            return;
        }
        let Some(lookup) = self.paths.get(path.as_os_str()) else {
            self.invalidate();
            return;
        };
        let result = stat(descriptor);
        if result.is_err() {
            self.invalidate();
            return;
        }
        let expected = if result.as_ref().ok().map(FileVersion::from) == lookup.lexical.version() {
            &lookup.lexical
        } else {
            &lookup.followed
        };
        let observed = Stamp::capture_path(descriptor, result, true, Some(expected));
        if observed.as_ref() != Some(expected) {
            self.invalidate();
        }
    }

    pub(super) fn verify_descriptor_name(&mut self, path: &Path, descriptor: &Path, name: PathBuf) {
        self.verify_open(path, descriptor);
        if self.volatile {
            return;
        }
        if !name.is_absolute() || std::fs::canonicalize(path).ok().as_ref() != Some(&name) {
            self.invalidate();
            return;
        }
        let Some(lookup) = self.paths.get_mut(path.as_os_str()) else {
            self.invalidate();
            return;
        };
        if lookup
            .resolved_name
            .as_ref()
            .is_some_and(|previous| previous != name.as_os_str())
        {
            self.invalidate();
        } else {
            lookup.resolved_name = Some(name.into_os_string());
        }
    }

    pub(super) fn verify_version(&mut self, path: &Path, version: Option<FileVersion>) {
        if self.volatile {
            return;
        }
        let consistent = version.is_some_and(|version| {
            self.paths.get(path.as_os_str()).is_some_and(|lookup| {
                lookup.followed.version() == Some(version)
                    || lookup.lexical.version() == Some(version)
            })
        });
        if !consistent {
            self.invalidate();
        }
    }

    pub(super) fn verify_access(&mut self, path: &Path, mode: u64, flags: u64, result: i64) {
        if self.volatile {
            return;
        }
        let key = u32::try_from(mode).ok().zip(u32::try_from(flags).ok());
        let Some((mode, flags)) = key else {
            self.invalidate();
            return;
        };
        let Some(result) = i32::try_from(result)
            .ok()
            .filter(|result| access_result(path, mode, flags) == Some(*result))
        else {
            self.invalidate();
            return;
        };
        let Some(lookup) = self.paths.get_mut(path.as_os_str()) else {
            self.invalidate();
            return;
        };
        let key = (mode, flags);
        if lookup
            .accesses
            .get(&key)
            .is_some_and(|previous| *previous != result)
            || (lookup.accesses.len() >= 16 && !lookup.accesses.contains_key(&key))
        {
            self.invalidate();
            return;
        }
        lookup.accesses.insert(key, result);
    }

    /// Procfs self-descriptor directory metadata is intentionally volatile.
    /// The compiler's availability check is nevertheless a real input.
    pub(super) fn verify_proc_descriptor_access(&mut self, mode: u64, flags: u64, result: i64) {
        if self.volatile {
            return;
        }
        let key = u32::try_from(mode).ok().zip(u32::try_from(flags).ok());
        let Some((mode, flags)) = key else {
            self.invalidate();
            return;
        };
        let Some(result) = i32::try_from(result).ok().filter(|result| {
            access_result(Path::new("/proc/self/fd"), mode, flags) == Some(*result)
        }) else {
            self.invalidate();
            return;
        };
        let key = (mode, flags);
        if self
            .proc_descriptor_accesses
            .get(&key)
            .is_some_and(|previous| *previous != result)
            || (self.proc_descriptor_accesses.len() >= 16
                && !self.proc_descriptor_accesses.contains_key(&key))
        {
            self.invalidate();
        } else {
            self.proc_descriptor_accesses.insert(key, result);
        }
    }

    pub(super) fn verify_failure(&mut self, path: &Path, result: i64) {
        if self.volatile {
            return;
        }
        let consistent = self.paths.get(path.as_os_str()).is_some_and(|lookup| {
            [&lookup.followed, &lookup.lexical]
                .into_iter()
                .any(|stamp| matches!(stamp, Stamp::Absent(error) if -i64::from(*error) == result))
        });
        if !consistent {
            self.invalidate();
        }
    }

    /// Check recorded success and failure against the current namespace.
    ///
    /// # Errors
    /// The caller's query deadline or cancellation was reached.
    pub fn validate(&self, control: &crate::QueryControl<'_>) -> anyhow::Result<bool> {
        control.check()?;
        let (max_paths, max_path_bytes) = self.budget.limits();
        if self.volatile
            || (self.cwd_sensitive && !self.cwd.as_ref().is_some_and(WorkingDirectory::is_current))
            || self.paths.is_empty()
            || self.proc_descriptor_accesses.len() > 16
            || self
                .proc_descriptor_accesses
                .iter()
                .any(|(&(mode, flags), &result)| {
                    access_result(Path::new("/proc/self/fd"), mode, flags) != Some(result)
                })
            || self.paths.len() > max_paths
            || self.path_bytes > max_path_bytes
            || self
                .paths
                .keys()
                .map(|path| path.as_encoded_bytes().len())
                .sum::<usize>()
                != self.path_bytes
        {
            return Ok(false);
        }
        for (path, original) in &self.paths {
            control.check()?;
            if !original.is_current(Path::new(path)) {
                #[cfg(feature = "mapping")]
                log::debug!(
                    "compiler filesystem witness changed at {}",
                    Path::new(path).display()
                );
                return Ok(false);
            }
        }
        control.check()?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn working_directory_binding_rejects_reselected_symlink_without_relative_lookups() -> Result<()>
    {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir()?;
        let a = root.path().join("a");
        let b = root.path().join("b");
        let cwd = root.path().join("cwd");
        std::fs::create_dir(&a)?;
        std::fs::create_dir(&b)?;
        symlink(&a, &cwd)?;
        let binding = WorkingDirectory::capture(&cwd)
            .ok_or_else(|| anyhow::anyhow!("missing cwd binding"))?;
        assert!(binding.is_current());
        std::fs::write(a.join("unrelated"), b"unrelated edit")?;
        assert!(binding.is_current());
        std::fs::remove_file(&cwd)?;
        symlink(&b, &cwd)?;
        assert!(!binding.is_current());
        Ok(())
    }

    #[test]
    fn lookup_revalidates_ordinary_paths_and_both_symlink_identities() -> Result<()> {
        use std::{fs, os::unix::fs::symlink, time::Duration};

        let root = tempfile::tempdir()?;
        let file = root.path().join("file");
        let target = root.path().join("target");
        let link = root.path().join("link");
        let dangling = root.path().join("dangling");
        let missing = root.path().join("missing");
        let not_directory = file.join("child");
        let listing = root.path().join("listing");
        let same_size = root.path().join("same-size");
        fs::create_dir(&listing)?;
        fs::write(listing.join("one"), b"entry")?;
        fs::write(&same_size, b"before")?;
        fs::write(&file, b"file")?;
        fs::write(&target, b"target")?;
        symlink(&target, &link)?;
        symlink(&missing, &dangling)?;
        // Mature all installed identities together before capturing them.
        std::thread::sleep(Duration::from_secs(3));
        let paths = [
            &file,
            &link,
            &dangling,
            &missing,
            &not_directory,
            &listing,
            &same_size,
        ];
        let observations = paths
            .iter()
            .map(|path| {
                Lookup::capture(path, None)
                    .ok_or_else(|| anyhow::anyhow!("missing lookup for {}", path.display()))
            })
            .collect::<Result<Vec<_>>>()?;
        for (path, observation) in paths.iter().zip(&observations) {
            assert!(observation.is_current(path));
            // Compare against the kernel's independent followed and
            // unfollowed observations, including failed lookups.
            assert_eq!(
                Some(&observation.followed),
                Stamp::capture(stat(*path)).as_ref()
            );
            assert_eq!(
                Some(&observation.lexical),
                Stamp::capture(lstat(*path)).as_ref()
            );
        }

        // An ordinary pathname becoming a symlink is a lexical change,
        // even when it follows the very same original inode.
        let renamed = root.path().join("renamed");
        fs::rename(&file, &renamed)?;
        symlink(&renamed, &file)?;
        assert!(!observations[0].is_current(&file));
        // A target mutation invalidates a link whose own inode did not change.
        fs::write(&target, b"updated target")?;
        assert!(!observations[1].is_current(&link));
        // The target of a dangling link can appear without changing the link.
        fs::create_dir(&missing)?;
        assert!(!observations[2].is_current(&dangling));
        assert!(!observations[3].is_current(&missing));
        assert!(observations[4].is_current(&not_directory));
        // Directory enumeration changes even though its entry count does not.
        fs::rename(listing.join("one"), listing.join("two"))?;
        assert!(!observations[5].is_current(&listing));
        // Preserve size and mtime deliberately; ctime still invalidates it.
        let modified = fs::metadata(&same_size)?.modified()?;
        fs::write(&same_size, b"after!")?;
        fs::File::open(&same_size)?.set_times(fs::FileTimes::new().set_modified(modified))?;
        assert!(!observations[6].is_current(&same_size));
        Ok(())
    }

    #[cfg(feature = "store")]
    #[test]
    #[ignore = "requires a real /dev/fuse mount and fusermount3"]
    fn fresh_producer_attachments_are_reusable_without_fetching() -> Result<()> {
        use crate::intermediate_fs::{
            IntermediateContent, IntermediateReference, attach_intermediate, create_intermediate,
            mount_intermediates,
        };
        use std::{
            fs,
            io::Write,
            sync::Arc,
            time::{Duration, Instant},
        };
        struct Content;
        impl IntermediateContent for Content {
            fn authorize(&self, _: IntermediateReference) -> Result<()> {
                Ok(())
            }
            fn fetch(&self, _: IntermediateReference, _: &mut dyn Write) -> Result<()> {
                anyhow::bail!("witness must not fetch content")
            }
        }
        let root = tempfile::tempdir()?;
        let mount = root.path().join("mount");
        let backing = root.path().join("backing");
        let scratch = root.path().join("scratch");
        for path in [&mount, &backing, &scratch] {
            fs::create_dir(path)?;
        }
        let session = crate::wire::Ticket([41; 32]);
        let _mount = mount_intermediates(&mount, &backing, &scratch, session, Arc::new(Content))?;
        let file = mount.join("artifact");
        let reference = IntermediateReference {
            session,
            blob: crate::BlobRef {
                id: crate::ContentId::of(b"producer"),
                size: 8,
            },
        };
        fs::File::create(&file)?;
        let mut unsettled = ProbeWitness::default();
        unsettled.observe(&file);
        assert_eq!(unsettled.unsettled_path(), Some(file.as_path()));
        assert!(!ProbeWitness::lookup_ready(&file));
        let descriptor = fs::File::open(&file)?;
        attach_intermediate(&descriptor, reference)?;
        drop(descriptor);
        let control = crate::QueryControl {
            deadline: Instant::now() + Duration::from_secs(10),
            output_limit: 0,
            cancelled: &|| false,
        };
        assert!(ProbeWitness::lookup_ready(&file));
        let mut witness = ProbeWitness::default();
        witness.observe(&file);
        assert_eq!(
            witness.retained_references().collect::<Vec<_>>(),
            vec![reference]
        );
        assert!(witness.validate(&control)?);
        assert!(witness.validate(&control)?);
        let original = crate::intermediate_fs::intermediate_path_observation(&file, false)?
            .ok_or_else(|| anyhow::anyhow!("missing producer observation"))?;

        // A new hardlink changes observable metadata even if bytes are unchanged.
        let alias = mount.join("alias");
        fs::hard_link(&file, &alias)?;
        assert_eq!(
            crate::intermediate_fs::intermediate_path_observation(&alias, false)?,
            Some(original)
        );
        assert!(!witness.validate(&control)?);
        fs::remove_file(alias)?;
        let mut witness = ProbeWitness::default();
        witness.observe(&file);
        assert!(witness.validate(&control)?);

        // Republish identical bytes on the same inode. The attachment must
        // change even if the backing filesystem has not advanced its clock.
        fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&file)?;
        let descriptor = fs::File::open(&file)?;
        attach_intermediate(&descriptor, reference)?;
        drop(descriptor);
        let republished = crate::intermediate_fs::intermediate_path_observation(&file, false)?
            .ok_or_else(|| anyhow::anyhow!("missing republished observation"))?;
        assert_eq!(original.reference, republished.reference);
        assert_ne!(original, republished);
        assert!(!witness.validate(&control)?);
        let mut witness = ProbeWitness::default();
        witness.observe(&file);
        assert!(witness.validate(&control)?);
        let replacement = mount.join("replacement");
        create_intermediate(&replacement, reference)?;
        fs::rename(replacement, &file)?;
        assert!(!witness.validate(&control)?);
        Ok(())
    }

    #[test]
    fn cancelled_validation_is_not_a_stale_witness() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let directory = tempfile::tempdir()?;
        let mut witness = ProbeWitness::default();
        for index in 0..16 {
            witness.observe(&directory.path().join(index.to_string()));
        }
        let checkpoints = AtomicUsize::new(0);
        let control = crate::QueryControl {
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
            output_limit: 0,
            cancelled: &|| checkpoints.fetch_add(1, Ordering::Relaxed) >= 4,
        };
        assert!(witness.validate(&control).is_err());
        assert!(witness.validate(&crate::QueryControl {
            cancelled: &|| false,
            ..control
        })?);
        Ok(())
    }

    #[test]
    fn absence_is_revalidated_and_witness_budget_is_bounded() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("not-present");
        let control = crate::QueryControl {
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
            output_limit: 0,
            cancelled: &|| false,
        };
        let mut witness = ProbeWitness::default();
        witness.observe(&path);
        assert!(witness.validate(&control)?);
        std::fs::write(&path, b"now present")?;
        assert!(!witness.validate(&control)?);
        let mut witness = ProbeWitness::default();
        for index in 0..=MAX_PATHS {
            witness.observe(&directory.path().join(index.to_string()));
        }
        assert!(!witness.validate(&control)?);
        assert!(witness.paths.is_empty());
        Ok(())
    }

    #[test]
    fn source_witness_retains_large_lookup_closure_and_revalidates_absence() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut witness = ProbeWitness::source();
        for index in 0..=MAX_PATHS {
            witness.observe(&directory.path().join(index.to_string()));
        }
        let control = crate::QueryControl {
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(10),
            output_limit: 0,
            cancelled: &|| false,
        };
        assert!(witness.validate(&control)?);
        std::fs::write(directory.path().join(MAX_PATHS.to_string()), b"new header")?;
        assert!(!witness.validate(&control)?);
        Ok(())
    }
}
