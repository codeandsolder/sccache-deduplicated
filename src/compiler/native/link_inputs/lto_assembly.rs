//! GCC slim LTO delays inline assembly until the link. Inspect only GIMPLE
//! function string tables and memoize their filenames by the object content
//! ID. There is no compiler probe, sidecar or dependency on the original C.
use super::{BTreeSet, LinkInputs, Path, PathBuf, Result};
use crate::compiler::{c, canonical_native, native::NativePreparation};
use anyhow::ensure;
use object::{FileKind, Object as _, ObjectSection as _, ReadRef, read::ReadCache};
use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt as _;

const MAX_STRING_TABLE: u64 = 64 * 1024 * 1024;

fn function_strings(mut stream: impl io::Read, little: bool) -> Result<Vec<Vec<u8>>> {
    let mut header = [0; 12];
    stream.read_exact(&mut header)?;
    let word = |p: usize| {
        let v = [header[p], header[p + 1], header[p + 2], header[p + 3]];
        u64::from(if little {
            u32::from_le_bytes(v)
        } else {
            u32::from_be_bytes(v)
        })
    };
    let skip = word(0) + word(8);
    let len = word(4);
    ensure!(
        skip <= 512 * 1024 * 1024,
        "GCC LTO function body exceeds metadata limit"
    );
    if len == 0 {
        return Ok(Vec::new());
    }
    ensure!(
        len <= MAX_STRING_TABLE,
        "GCC LTO function string table exceeds metadata limit"
    );
    ensure!(
        io::copy(&mut stream.by_ref().take(skip), &mut io::sink())? == skip,
        "truncated GCC LTO body"
    );
    let mut strings = Vec::new();
    stream.take(len).read_to_end(&mut strings)?;
    ensure!(
        u64::try_from(strings.len())? == len,
        "truncated GCC LTO string table"
    );
    Ok(c::assembly_template_files(&strings))
}

fn member<'a, R: ReadRef<'a>>(data: R, result: &mut BTreeSet<Vec<u8>>) -> Result<()> {
    let Ok(file) = object::File::parse(data) else {
        return Ok(());
    };
    for section in file.sections() {
        let name = section.name_bytes()?;
        let Some(symbol) = name.strip_prefix(b".gnu.lto_") else {
            continue;
        };
        // Named functions, not IPA, declarations, options or symbol tables.
        if symbol.starts_with(b".") {
            continue;
        }
        ensure!(
            section.size() <= 512 * 1024 * 1024,
            "GCC LTO function section exceeds metadata limit"
        );
        let bytes = section.data()?;
        let paths = if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            let mut decoder = zstd::stream::read::Decoder::new(bytes)?;
            decoder.window_log_max(27)?;
            function_strings(decoder, file.is_little_endian())?
        } else if bytes.first().is_some_and(|b| b & 0x0f == 8)
            && bytes
                .get(..2)
                .is_some_and(|b| u16::from_be_bytes([b[0], b[1]]).is_multiple_of(31))
        {
            function_strings(
                flate2::read::ZlibDecoder::new(bytes),
                file.is_little_endian(),
            )?
        } else {
            // Uncompressed WPA function stream.
            function_strings(bytes, file.is_little_endian())?
        };
        result.extend(paths);
    }
    Ok(())
}

fn inspect(path: &Path) -> Result<BTreeSet<Vec<u8>>> {
    let cache = ReadCache::new(sccache_bounded_io::open_regular(path)?);
    let mut result = BTreeSet::new();
    if matches!(FileKind::parse(&cache), Ok(FileKind::Archive)) {
        let archive = object::read::archive::ArchiveFile::parse(&cache)?;
        for entry in archive.members() {
            let entry = entry?;
            if !entry.is_thin() {
                let (offset, size) = entry.file_range();
                member(cache.range(offset, size), &mut result)?;
            }
        }
    } else {
        member(&cache, &mut result)?;
    }
    Ok(result)
}

fn candidates(root: &Path, template: &[u8]) -> Result<Vec<PathBuf>> {
    let pattern = Path::new(std::ffi::OsStr::from_bytes(template));
    let path = root.join(pattern);
    if !template.contains(&b'%') {
        return Ok(path.is_file().then_some(path).into_iter().collect());
    }
    let Some(name) = pattern.file_name().and_then(std::ffi::OsStr::to_str) else {
        return Ok(Vec::new());
    };
    let Some(directory) = path.parent().filter(|p| p.is_dir()) else {
        return Ok(Vec::new());
    };
    let mut segments = String::new();
    let mut tail = name;
    while let Some((before, after)) = tail.split_once('%') {
        segments.push_str(&glob::Pattern::escape(before));
        if let Some(after) = after.strip_prefix('%') {
            segments.push('%');
            tail = after;
            continue;
        }
        let operand = after
            .strip_prefix(|c: char| c.is_ascii_alphabetic())
            .unwrap_or(after);
        let suffix = operand.trim_start_matches(|c: char| c.is_ascii_digit());
        if suffix.len() == operand.len() {
            return Ok(Vec::new());
        }
        segments.push('*');
        tail = suffix;
    }
    segments.push_str(&glob::Pattern::escape(tail));
    let pattern = glob::Pattern::new(&segments)?;
    let mut selected = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| pattern.matches(name))
            && entry.path().is_file()
        {
            selected.push(entry.path());
        }
    }
    Ok(selected)
}

pub(super) fn inputs(
    input: &LinkInputs,
    native: Option<&NativePreparation>,
    cwd: &Path,
    files: &BTreeSet<PathBuf>,
) -> Result<BTreeSet<PathBuf>> {
    let host_root = input.physical(cwd)?;
    let mut selected = BTreeSet::new();
    for path in files {
        let host = input.physical(path)?;
        if !canonical_native::project_coordinate(&host) || !host.is_file() {
            continue;
        }
        let templates = if let Some(native) = native {
            let digests = &native.client.toolchain_digests;
            let blob = digests.file_digest(&host)?;
            let key = sccache_binary_codec::encoding().digest(b"gcc-lto-asm-strings-v1", &blob)?;
            native.installed_tree_memo().memo_value(key, || {
                let templates = inspect(&host)?;
                ensure!(
                    digests.file_digest(&host)? == blob,
                    "GCC LTO input changed while reading"
                );
                Ok(templates)
            })?
        } else {
            inspect(&host)?
        };
        for template in templates {
            for path in candidates(&host_root, &template)? {
                let logical = path
                    .strip_prefix(&host_root)
                    .map_or_else(|_| path.clone(), |p| cwd.join(p));
                selected.insert(logical);
            }
        }
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::{Result, function_strings};

    #[test]
    fn exact_string_table_and_truncation() -> Result<()> {
        let data = b".incbin \"payload-%c0.bin\"\0";
        let length = u32::try_from(data.len())?;
        for little in [true, false] {
            let word = |n: u32| {
                if little {
                    n.to_le_bytes()
                } else {
                    n.to_be_bytes()
                }
            };
            let mut section: Vec<_> = [word(3), word(length), word(2)].concat();
            section.extend_from_slice(b"12345");
            section.extend_from_slice(data);
            assert_eq!(
                function_strings(section.as_slice(), little)?,
                [b"payload-%c0.bin".to_vec()]
            );
            section.pop();
            assert!(function_strings(section.as_slice(), little).is_err());
            assert!(function_strings(&section[..11], little).is_err());
            section[4..8].copy_from_slice(&word(u32::MAX));
            assert!(function_strings(section.as_slice(), little).is_err());
        }
        Ok(())
    }
}
