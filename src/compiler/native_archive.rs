//! Selected native archive inputs and deterministic worker serialization.
//! All uses share the same member and index semantics; only the bytes actually
//! consumed by the compiler determine the identity.
use crate::build_runtime::ContentId;
use crate::errors::{Context, Result};
use crate::util::{CompilerKeyHasher, debug_display, fmt_duration_as_secs, hash_input_batch};
#[cfg(test)]
use fs_err as fs;
use object::read::archive::ArchiveFile;
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use std::{
    ffi::OsStr,
    io::Read as _,
    path::{Path, PathBuf},
    str, time,
};

/// A selected thin member is both a semantic input and a worker input. The
/// literal archive name matters because rustc preserves it when bundling.
#[derive(Debug)]
pub struct ThinArchiveMember {
    pub name: PathBuf,
    pub path: PathBuf,
}

#[derive(Debug)]
pub struct ArchiveIdentity {
    pub digest: ContentId,
    pub external_members: Vec<ThinArchiveMember>,
    /// If present, these exact canonical bytes replace the original in the worker.
    pub generated: Option<Vec<u8>>,
}

/// Archive identity depends on how the compiler consumes the selected file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveUse {
    /// Rebuild an archive from ordered loose object members.
    Members,
    /// Embed the original archive bytes in an rlib wrapper object.
    Packed,
    /// Pass an archive directly to the linker, preserving its symbol index.
    Link,
}

/// Hash only the representation consumed by each selected archive request.
/// Thin archive members needed by the compiler are also returned for packaging.
pub async fn hash_all_archives(
    files: &[(PathBuf, ArchiveUse)],
    pool: &tokio::runtime::Handle,
    macho_target: Option<object::Architecture>,
    normalize_serialization: bool,
    source_files: &[PathBuf],
) -> Result<Vec<ArchiveIdentity>> {
    let start = time::Instant::now();
    let count = files.len();
    let observed = if normalize_serialization
        && files.iter().any(|(_, usage)| *usage != ArchiveUse::Members)
    {
        source_files
            .iter()
            .filter_map(|path| path.canonicalize().ok())
            .collect::<std::collections::HashSet<_>>()
    } else {
        std::collections::HashSet::new()
    };
    let hashes = hash_input_batch(files, pool, move |(path, usage)| {
        let normalize = normalize_serialization
            && *usage != ArchiveUse::Members
            && !observed.contains(&path.canonicalize()?);
        hash_archive(path, macho_target, *usage, normalize)
    })
    .await?;
    trace!(
        "Hashed {count} archives in {}",
        fmt_duration_as_secs(&start.elapsed())
    );
    Ok(hashes)
}

// Owned bytes remain safe if the caller rewrites the file. Bound the
// read by the opened descriptor's initial length, not a pathname size
// hint, and reject a short or growing input rather than hashing a prefix.
fn read_archive_file(path: &Path) -> Result<Vec<u8>> {
    let file = sccache_bounded_io::open_regular(path)?;
    let size = file.metadata()?.len();
    let bytes = sccache_bounded_io::read_file(file, size)?;
    anyhow::ensure!(
        bytes.len() as u64 == size,
        "archive length changed during read"
    );
    Ok(bytes)
}

fn hash_archive(
    path: &Path,
    macho_target: Option<object::Architecture>,
    usage: ArchiveUse,
    normalize_serialization: bool,
) -> Result<ArchiveIdentity> {
    // Use owned memory: another process may truncate or rewrite the archive.
    let mut archive = read_archive_file(path)
        .with_context(|| format!("Failed to read archive: {}", debug_display(path)))?;
    if usage != ArchiveUse::Members {
        // rustc writes the full archive into .bundled_lib and the basename
        // into rmeta-link. Normalize the bytes actually delivered to rustc,
        // never just pretend two distinct wrapper objects are identical.
        let name = path
            .file_name()
            .and_then(OsStr::to_str)
            .context("packed archive name is not UTF-8")?;
        let changed = normalize_serialization && {
            if let Some(canonical) = canonical_gnu_archive(path, &archive)? {
                let changed = canonical != archive;
                archive = canonical;
                changed
            } else {
                normalize_archive_headers(&mut archive)
            }
        };
        let mut digest = CompilerKeyHasher::new();
        digest.delimiter(match usage {
            ArchiveUse::Packed => b"packed-native-archive-v2",
            ArchiveUse::Link => b"linked-native-archive-v2",
            ArchiveUse::Members => unreachable!(),
        });
        digest.update(&(name.len() as u128).to_le_bytes());
        digest.update(name.as_bytes());
        digest.update(blake3::hash(&archive).as_bytes());
        let external_members =
            if usage == ArchiveUse::Link && archive.starts_with(&object::archive::THIN_MAGIC) {
                let members = hash_archive_members(path, &archive, macho_target)?;
                digest.update(members.digest.as_bytes());
                members.external_members
            } else {
                Vec::new()
            };
        return Ok(ArchiveIdentity {
            digest: digest.finish(),
            external_members,
            generated: changed.then_some(archive),
        });
    }
    hash_archive_members(path, &archive, macho_target)
}

/// Normalize the serialization of a selected direct linker archive without
/// changing member offsets, index entries, or thin-member resolution. The
/// caller must establish that it is not also an independently observed file.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn normalized_link_archive(path: &Path) -> Result<Option<Vec<u8>>> {
    let mut bytes = read_archive_file(path)?;
    Ok(normalize_archive_headers(&mut bytes).then_some(bytes))
}

/// Canonicalize only header fields that describe archive creation rather than
/// the member contents or symbol lookup. Preserve the format, layout, member
/// names, offsets and symbol tables exactly. The normalization is transactional:
/// unrecognized or malformed layouts are left byte-for-byte unchanged.
fn normalize_archive_headers(data: &mut [u8]) -> bool {
    let Some(headers) = archive_header_ranges(data) else {
        return false;
    };
    let mut changed = false;
    for (offset, special) in headers {
        let header = &mut data[offset..offset + 60];
        for (start, end, value) in [
            (16, 28, b"0".as_slice()),
            (28, 34, b"0"),
            (34, 40, b"0"),
            (40, 48, if special { b"0" } else { b"644" }),
        ] {
            let field = &mut header[start..end];
            if !field.starts_with(value) || field[value.len()..].iter().any(|byte| *byte != b' ') {
                field.fill(b' ');
                field[..value.len()].copy_from_slice(value);
                changed = true;
            }
        }
    }
    changed
}

fn archive_header_ranges(data: &[u8]) -> Option<Vec<(usize, bool)>> {
    // All validation precedes mutation, including the final leaf in a
    // deeply nested FAT container. Keep traversal on a heap work stack.
    let mut pending = vec![(0, data)];
    let mut headers = Vec::new();
    while let Some((base, slice)) = pending.pop() {
        if let Ok(fat) = MachOFatFile32::parse(slice) {
            append_fat_slices(slice, base, fat.arches(), &mut pending)?;
        } else if let Ok(fat) = MachOFatFile64::parse(slice) {
            append_fat_slices(slice, base, fat.arches(), &mut pending)?;
        } else {
            regular_header_ranges(slice, base, &mut headers)?;
        }
    }
    Some(headers)
}

fn regular_header_ranges(data: &[u8], base: usize, headers: &mut Vec<(usize, bool)>) -> Option<()> {
    let archive = ArchiveFile::parse(data).ok()?;
    if !data.starts_with(&object::archive::MAGIC) && !data.starts_with(&object::archive::THIN_MAGIC)
    {
        // AIX and z/OS have different header encodings; preserve the exact
        // serialized input rather than rewriting fields with Unix rules.
        return None;
    }
    let mut offset = 8usize;
    while offset < data.len() {
        let header = data.get(offset..offset.checked_add(60)?)?;
        if header[58..60] != object::archive::TERMINATOR {
            return None;
        }
        let name = str::from_utf8(&header[..16]).ok()?.trim_end_matches(' ');
        let special = matches!(
            name,
            "/" | "//"
                | "/SYM64/"
                | "__.SYMDEF"
                | "__.SYMDEF SORTED"
                | "__.SYMDEF_64"
                | "__.SYMDEF_64 SORTED"
                | "/<ECSYMBOLS>/"
        );
        let size = str::from_utf8(&header[48..58])
            .ok()?
            .trim()
            .parse::<usize>()
            .ok()?;
        // A BSD extended member name is part of the stored data. Thin
        // archives use GNU names and omit ordinary member bodies entirely.
        let stored = if archive.is_thin() && !special {
            0
        } else {
            size
        };
        if archive.is_thin() && name.starts_with("#1/") {
            return None;
        }
        headers.push((base.checked_add(offset)?, special));
        offset = offset
            .checked_add(60)?
            .checked_add(stored)?
            .checked_add(stored % 2)?;
    }
    (offset == data.len()).then_some(())
}

fn append_fat_slices<'a, A: FatArch>(
    data: &'a [u8],
    base: usize,
    arches: &[A],
    pending: &mut Vec<(usize, &'a [u8])>,
) -> Option<()> {
    let first_slice = 8usize.checked_add(arches.len().checked_mul(std::mem::size_of::<A>())?)?;
    let mut ranges = Vec::with_capacity(arches.len());
    for arch in arches {
        let slice = arch.data(data).ok()?;
        let start = slice.as_ptr().addr().checked_sub(data.as_ptr().addr())?;
        let end = start.checked_add(slice.len())?;
        // A nonempty proper subrange cannot overlap its parent's header.
        // Empty slices cannot contain an archive and are invalid too.
        if start < first_slice || start == end || end > data.len() {
            return None;
        }
        ranges.push(start..end);
    }
    // Sort once and check adjacent intervals instead of rescanning every
    // previously visited slice for every new architecture entry.
    ranges.sort_unstable_by_key(|range| range.start);
    if ranges.windows(2).any(|pair| pair[0].end > pair[1].start) {
        return None;
    }
    for range in ranges.into_iter().rev() {
        pending.push((base.checked_add(range.start)?, data.get(range)?));
    }
    Some(())
}

fn hash_archive_members(
    path: &Path,
    archive: &[u8],
    macho_target: Option<object::Architecture>,
) -> Result<ArchiveIdentity> {
    if let Ok(fat) = MachOFatFile32::parse(archive) {
        return hash_fat_archive(path, archive, fat.arches(), macho_target);
    }
    if let Ok(fat) = MachOFatFile64::parse(archive) {
        return hash_fat_archive(path, archive, fat.arches(), macho_target);
    }
    hash_regular_archive(path, archive)
}

fn hash_fat_archive<A: FatArch>(
    path: &Path,
    data: &[u8],
    arches: &[A],
    target: Option<object::Architecture>,
) -> Result<ArchiveIdentity> {
    // rustc's macOS archive builder chooses the first matching architecture
    // (not the CPU subtype), then treats its slice as an ordinary archive.
    if let Some(selected) =
        target.and_then(|target| arches.iter().find(|arch| arch.architecture() == target))
    {
        return hash_regular_archive(path, selected.data(data)?);
    }
    // Unknown/non-macOS consumers cannot be equated to an arbitrary slice.
    // Keep architecture association and slice boundaries explicit.
    let mut digest = CompilerKeyHasher::new();
    digest.delimiter(b"fat-archive-v2");
    let mut external_members = Vec::new();
    for arch in arches {
        digest.update(&arch.cputype().0.to_le_bytes());
        digest.update(&arch.cpusubtype().0.to_le_bytes());
        let slice = hash_regular_archive(path, arch.data(data)?)?;
        digest.update(slice.digest.as_bytes());
        external_members.extend(slice.external_members);
    }
    Ok(ArchiveIdentity {
        digest: digest.finish(),
        external_members,
        generated: None,
    })
}

fn hash_regular_archive(path: &Path, data: &[u8]) -> Result<ArchiveIdentity> {
    let archive = ArchiveFile::parse(data)?;
    let mut digest = CompilerKeyHasher::new();
    digest.delimiter(b"archive-members-v2");
    let mut external_members = Vec::new();
    for entry in archive.members() {
        let entry = entry?;
        let name = entry.name();
        digest.update(&(name.len() as u128).to_le_bytes());
        digest.update(name);
        let content = if entry.is_thin() {
            // rustc uses the member's UTF-8 name verbatim and resolves it
            // relative to the selected archive's parent, including ../.
            let name = PathBuf::from(str::from_utf8(name)?);
            let member_path = path.parent().context("archive has no parent")?.join(&name);
            let file = sccache_bounded_io::open_regular(&member_path).with_context(|| {
                format!(
                    "Failed to open thin archive member {}",
                    debug_display(&member_path)
                )
            })?;
            let size = file.metadata()?.len();
            let limit = size.saturating_add(1);
            let mut reader = file.take(limit);
            let mut member_hash = blake3::Hasher::new();
            member_hash.update_reader(&mut reader)?;
            anyhow::ensure!(
                limit - reader.limit() == size,
                "thin archive member length changed during read"
            );
            external_members.push(ThinArchiveMember {
                name,
                path: member_path,
            });
            member_hash.finalize()
        } else {
            blake3::hash(entry.data(data)?)
        };
        digest.update(content.as_bytes());
    }
    Ok(ArchiveIdentity {
        digest: digest.finish(),
        external_members,
        generated: None,
    })
}

fn canonical_gnu_archive(path: &Path, data: &[u8]) -> Result<Option<Vec<u8>>> {
    sccache_build::archive::canonical_gnu_archive(data, |name| {
        read_archive_file(
            &path
                .parent()
                .context("archive has no parent")?
                .join(str::from_utf8(name)?),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sccache_build::archive::{GnuMember, write_gnu_archive};
    use std::borrow::Cow;
    fn archive_bytes(name: &[u8], data: &[u8], mtime: u64) -> anyhow::Result<Vec<u8>> {
        let mut builder = ar::Builder::new(Vec::new());
        let mut header = ar::Header::new(name.to_vec(), u64::try_from(data.len())?);
        header.set_mtime(mtime);
        builder.append(&header, data)?;
        Ok(builder.into_inner()?)
    }

    #[test]
    fn archive_identity_frames_members_and_ignores_timestamps() -> anyhow::Result<()> {
        let path = Path::new("/lib.a");
        let digest = |name: &[u8], data: &[u8], time| -> anyhow::Result<ContentId> {
            Ok(super::hash_regular_archive(path, &archive_bytes(name, data, time)?)?.digest)
        };
        assert_eq!(digest(b"a", b"bc", 1)?, digest(b"a", b"bc", 2)?);
        assert_ne!(digest(b"a", b"bc", 1)?, digest(b"ab", b"c", 1)?);
        Ok(())
    }

    #[test]
    fn canonical_archive_preserves_symbol_targets_and_member_order() -> Result<()> {
        let members: [GnuMember<'_>; 3] = [
            (b"a-very-long-object-name.o", Cow::Borrowed(b"first")),
            (b"a-very-long-object-name.o", Cow::Borrowed(b"second")),
            (b"other.o", Cow::Borrowed(b"third")),
        ];
        let symbols: &[(&[u8], usize)] = &[(b"same", 0), (b"same", 1), (b"other", 2)];
        let bytes = write_gnu_archive(&members, Some(symbols))?;
        let archive = ArchiveFile::parse(bytes.as_slice())?;
        let mut index = archive.symbols()?.context("missing symbol index")?;
        for (expected_name, ordinal) in symbols {
            let symbol = index.next().context("missing indexed symbol")??;
            assert_eq!(symbol.name(), *expected_name);
            let member = archive.member(symbol.offset())?;
            assert_eq!(member.name(), members[*ordinal].0);
            assert_eq!(member.data(bytes.as_slice())?, members[*ordinal].1.as_ref());
        }
        assert!(index.next().is_none(), "unexpected extra indexed symbol");
        let mut actual = archive.members();
        for (name, contents) in &members {
            let member = actual.next().context("missing archive member")??;
            assert_eq!(member.name(), *name);
            assert_eq!(member.data(bytes.as_slice())?, contents.as_ref());
        }
        assert!(actual.next().is_none(), "unexpected extra archive member");
        let mut modified = bytes.clone();
        for (offset, _) in archive_header_ranges(&bytes).context("invalid headers")? {
            modified[offset + 16..offset + 28].copy_from_slice(b"123456      ");
        }
        let path = Path::new("/lib.a");
        assert_eq!(canonical_gnu_archive(path, &modified)?, Some(bytes.clone()));
        assert_eq!(canonical_gnu_archive(path, &bytes)?, Some(bytes.clone()));
        assert_ne!(
            write_gnu_archive(&members, Some(&[(b"same", 1), (b"same", 0), (b"other", 2)]))?,
            bytes
        );
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn linked_archive_header_normalization_stabilizes_actual_tree_identity() -> Result<()> {
        use crate::dist::pkg::ToolchainPackageBuilder;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("libprobe.a");
        let alias = temp.path().join("alias.a");
        std::os::unix::fs::symlink(&path, &alias)?;
        let capture = |data: &[u8], timestamp| -> Result<_> {
            let archive = archive_bytes(b"probe.o", data, timestamp)?;
            fs::write(&path, &archive)?;
            let mut builder = ToolchainPackageBuilder::new();
            if let Some(bytes) = normalized_link_archive(&path)? {
                builder.add_file_bytes(&alias, bytes)?;
            } else {
                builder.add_file(alias.clone())?;
            }
            // A second spelling of the same archive must not replace the
            // canonical serialization or remove its symlink.
            builder.add_file(path.clone())?;
            builder.into_native_mapping()?.prepare()
        };
        let first = capture(b"first", 100)?;
        let second = capture(b"first", 200)?;
        assert_eq!(first.id(), second.id());
        assert_ne!(first.id(), capture(b"second", 300)?.id());
        assert!(
            first
                .manifest()
                .entries
                .values()
                .any(|entry| matches!(entry, crate::build_runtime::TreeEntry::Symlink { .. }))
        );
        let blob = first
            .manifest()
            .entries
            .values()
            .find_map(|entry| match entry {
                crate::build_runtime::TreeEntry::File { blob, .. } => Some(blob),
                _ => None,
            })
            .context("missing archive contents")?;
        let mut stored = Vec::new();
        std::io::Read::read_to_end(&mut first.open_blob(blob.id)?, &mut stored)?;
        let archive = ArchiveFile::parse(stored.as_slice())?;
        let member = archive
            .members()
            .next()
            .context("missing archive member")??;
        assert_eq!(member.name(), b"probe.o");
        assert_eq!(member.data(stored.as_slice())?, b"first");
        assert_eq!(&stored[8 + 16..8 + 28], b"0           ");
        assert_eq!(&stored[8 + 40..8 + 48], b"644     ");
        Ok(())
    }

    #[test]
    fn packed_archives_normalize_only_unobserved_serialization() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("libprobe.a");
        let first = archive_bytes(b"probe.o", b"object", 100)?;
        let second = archive_bytes(b"probe.o", b"object", 200)?;
        fs::write(&path, first)?;
        let normalized = hash_archive(&path, None, ArchiveUse::Packed, true)?;
        let observed = hash_archive(&path, None, ArchiveUse::Packed, false)?;
        fs::write(&path, second)?;
        let normalized_again = hash_archive(&path, None, ArchiveUse::Packed, true)?;
        assert_eq!(normalized.digest, normalized_again.digest);
        assert_eq!(normalized.generated, normalized_again.generated);
        assert_ne!(
            observed.digest,
            hash_archive(&path, None, ArchiveUse::Packed, false)?.digest
        );
        Ok(())
    }

    #[test]
    fn fat_archive_identity_selects_the_compiler_architecture() -> anyhow::Result<()> {
        use object::macho::{CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_MAGIC};
        let fat = |arm: &[u8]| -> anyhow::Result<Vec<u8>> {
            let x86 = archive_bytes(b"x86.o", b"x86 bytes", 0)?;
            let arm = archive_bytes(b"arm.o", arm, 0)?;
            let mut output = Vec::new();
            output.extend(FAT_MAGIC.to_be_bytes());
            output.extend(2u32.to_be_bytes());
            let mut offset = 48u32;
            for (cpu, bytes) in [(CPU_TYPE_X86_64.0, &x86), (CPU_TYPE_ARM64.0, &arm)] {
                let size = u32::try_from(bytes.len())?;
                for field in [cpu, 0, offset, size, 0] {
                    output.extend(field.to_be_bytes());
                }
                offset += size;
            }
            output.extend(x86);
            output.extend(arm);
            Ok(output)
        };
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("fat.a");
        std::fs::write(&path, fat(b"old arm")?)?;
        let x86 = super::hash_archive(
            &path,
            Some(object::Architecture::X86_64),
            super::ArchiveUse::Members,
            false,
        )?
        .digest;
        let arm = super::hash_archive(
            &path,
            Some(object::Architecture::Aarch64),
            super::ArchiveUse::Members,
            false,
        )?
        .digest;
        let all = super::hash_archive(&path, None, super::ArchiveUse::Members, false)?.digest;
        std::fs::write(&path, fat(b"new arm")?)?;
        assert_eq!(
            x86,
            super::hash_archive(
                &path,
                Some(object::Architecture::X86_64),
                super::ArchiveUse::Members,
                false
            )?
            .digest
        );
        assert_ne!(
            arm,
            super::hash_archive(
                &path,
                Some(object::Architecture::Aarch64),
                super::ArchiveUse::Members,
                false
            )?
            .digest
        );
        assert_ne!(
            all,
            super::hash_archive(&path, None, super::ArchiveUse::Members, false)?.digest
        );
        Ok(())
    }

    // A FAT32 wrapper containing one archive (or another wrapper) in
    // an aligned, non-overlapping slice. Construct headers in linear time.
    fn nested_fat_archive(leaf: &[u8], depth: usize) -> Result<Vec<u8>> {
        let header_size = 28;
        let mut bytes = Vec::with_capacity(header_size * depth + leaf.len());
        for remaining in (0..depth).rev() {
            let size = u32::try_from(header_size * remaining + leaf.len())?;
            for field in [0xcafe_babe_u32, 1, 0x0100_0007, 0, 28, size, 0] {
                bytes.extend(field.to_be_bytes());
            }
        }
        bytes.extend(leaf);
        Ok(bytes)
    }

    #[test]
    fn deep_fat_archive_normalization_preserves_container_headers() -> Result<()> {
        let leaf = archive_bytes(b"object.o", b"payload", 1234)?;
        let depth = 8192;
        let mut archive = nested_fat_archive(&leaf, depth)?;
        let prefix = depth * 28;
        let original_headers = archive[..prefix].to_vec();
        let mut expected = leaf;
        assert!(normalize_archive_headers(&mut expected));
        assert!(normalize_archive_headers(&mut archive));
        assert_eq!(&archive[..prefix], original_headers);
        assert_eq!(&archive[prefix..], expected);
        assert!(!normalize_archive_headers(&mut archive));
        Ok(())
    }

    fn wide_fat_archive(leaf: &[u8], count: u32) -> Result<Vec<u8>> {
        // Deliberately put architecture entries in reverse physical order.
        // Slice ordering is independent of the order of the FAT table.
        let stride = u32::try_from(leaf.len().next_multiple_of(4))?;
        let header_size = 8 + count * 20;
        let size = u32::try_from(leaf.len())?;
        let mut bytes = Vec::new();
        bytes.extend(0xcafe_babe_u32.to_be_bytes());
        bytes.extend(count.to_be_bytes());
        for index in (0..count).rev() {
            for field in [
                0x0100_0007_u32,
                index,
                header_size + index * stride,
                size,
                2,
            ] {
                bytes.extend(field.to_be_bytes());
            }
        }
        for _ in 0..count {
            bytes.extend_from_slice(leaf);
            bytes.resize(bytes.len() + (stride - size) as usize, 0);
        }
        Ok(bytes)
    }

    #[test]
    fn wide_fat_archive_normalization_validates_all_slices_before_writing() -> Result<()> {
        let leaf = archive_bytes(b"object.o", b"payload", 999)?;
        let count = 4096;
        let mut archive = wide_fat_archive(&leaf, count)?;
        let header_size = 8 + count as usize * 20;
        let stride = leaf.len().next_multiple_of(4);
        let mut expected = leaf;
        assert!(normalize_archive_headers(&mut expected));

        // Corrupt the last leaf after a long prefix of valid leaves.
        let mut malformed = archive.clone();
        let last = header_size + (count as usize - 1) * stride;
        malformed[last] = 0;
        let original = malformed.clone();
        assert!(!normalize_archive_headers(&mut malformed));
        assert_eq!(malformed, original);

        // A second architecture pointing at an existing slice is also
        // invalid, even though each referenced archive parses correctly.
        let mut overlap = archive.clone();
        overlap.copy_within(16..20, 36);
        let original = overlap.clone();
        assert!(!normalize_archive_headers(&mut overlap));
        assert_eq!(overlap, original);

        let headers = archive[..header_size].to_vec();
        assert!(normalize_archive_headers(&mut archive));
        assert_eq!(&archive[..header_size], headers);
        for slice in archive[header_size..].chunks_exact(stride) {
            assert_eq!(&slice[..expected.len()], expected);
        }
        assert!(!normalize_archive_headers(&mut archive));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn archive_and_thin_member_reads_reject_special_files() -> Result<()> {
        use std::{os::unix::fs::symlink, process::Command};
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let fifo = root.join("member.o");
        anyhow::ensure!(
            Command::new("mkfifo").arg(&fifo).status()?.success(),
            "create FIFO"
        );
        let archive = root.join("archive.a");
        symlink(&fifo, &archive)?;
        assert!(hash_archive(&archive, None, ArchiveUse::Members, false).is_err());
        fs::remove_file(&archive)?;
        let thin = format!(
            "!<thin>\n{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "member.o/", 0, 0, 0, "644", 3
        );
        fs::write(&archive, thin)?;
        assert!(hash_archive(&archive, None, ArchiveUse::Members, false).is_err());
        assert!(hash_archive(&archive, None, ArchiveUse::Packed, true).is_err());
        fs::remove_file(&fifo)?;
        fs::write(root.join("actual.o"), b"abc")?;
        symlink(root.join("actual.o"), &fifo)?;
        let observed = hash_archive(&archive, None, ArchiveUse::Members, false)?;
        assert_eq!(observed.external_members[0].path, fifo);
        assert_eq!(
            observed.digest,
            hash_regular_archive(&archive, &archive_bytes(b"member.o", b"abc", 0)?)?.digest
        );
        Ok(())
    }

    #[test]
    fn thin_archive_identity_reads_external_member_bytes() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let archive_path = temp.path().join("thin.a");
        let member = temp.path().join("member.o");
        // A GNU thin archive stores a member header but no inline member body.
        let mut thin = b"!<thin>\n".to_vec();
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "member.o/", 0, 0, 0, "644", 3
        );
        thin.extend(header.as_bytes());
        std::fs::write(&archive_path, &thin)?;
        std::fs::write(&member, b"old")?;
        let first = super::hash_archive(&archive_path, None, super::ArchiveUse::Members, false)?;
        assert_eq!(first.external_members.len(), 1);
        assert_eq!(first.external_members[0].path, member);
        assert_eq!(
            first.digest,
            super::hash_regular_archive(&archive_path, &archive_bytes(b"member.o", b"old", 0)?,)?
                .digest
        );
        let packed = hash_archive(&archive_path, None, ArchiveUse::Packed, true)?;
        let bytes = packed
            .generated
            .context("thin archive must be materialized")?;
        let archive = ArchiveFile::parse(bytes.as_slice())?;
        assert!(!archive.is_thin());
        assert_eq!(
            archive
                .members()
                .next()
                .context("missing member")??
                .data(bytes.as_slice())?,
            b"old"
        );
        std::fs::write(&member, b"new")?;
        assert_ne!(
            packed.digest,
            hash_archive(&archive_path, None, ArchiveUse::Packed, true)?.digest
        );
        let second = super::hash_archive(&archive_path, None, super::ArchiveUse::Members, false)?;
        assert_ne!(first.digest, second.digest);
        assert_eq!(std::fs::read(&archive_path)?, thin);
        std::fs::remove_file(member)?;
        assert!(
            super::hash_archive(&archive_path, None, super::ArchiveUse::Members, false).is_err()
        );
        Ok(())
    }
}

#[cfg(all(test, feature = "dist-client", target_os = "linux"))]
mod projection_tests;
#[cfg(all(
    test,
    feature = "dist-client",
    feature = "dist-server",
    target_os = "linux"
))]
pub use projection_tests::projection_archive_fixture;
