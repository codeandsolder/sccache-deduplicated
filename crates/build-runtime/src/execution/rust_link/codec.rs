//! Decoder for rustc's versioned, private rlink serialization. The schema is
//! qualified against rust-lang/rust 064405c5f and 65ce8611f. Only explicitly
//! typed, link-irrelevant fields are rewritten; the remaining bytes (including
//! encoded crate metadata, library ordering and all paths to dependencies)
//! are copied verbatim.
use crate::archive::{ProjectionReader, Segment};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    io::{BufReader, Read, Seek, SeekFrom},
    ops::Range,
};

const HEADER: &[u8; 12] = b"rustlink\0\0\0\x01";
const FOOTER: &[u8; 13] = b"rust-end-file";
pub(super) const CANONICAL_NONCE: &str = "0000000";
// Linux rejects path operands at PATH_MAX bytes, including the terminating NUL.
const MAX_PATH_BYTES: usize = 4095;
const QUALIFIED: &[&str] = &[
    "1.102.0-nightly (064405c5f 2026-12-02)",
    "1.102.0-nightly (65ce8611f 2026-11-18)",
];

pub(super) struct NormalizedLink {
    original_size: u64,
    pub size: u64,
    pub changed: bool,
    pub nonce_changed: bool,
    segments: Vec<Segment>,
    pub renames: BTreeMap<String, String>,
}

impl NormalizedLink {
    pub(super) fn reader<R: Read + Seek>(self, source: R) -> Result<ProjectionReader<R>> {
        ProjectionReader::from_segments(source, self.original_size, self.size, self.segments)
    }
}

struct Edit {
    range: Range<u64>,
    replacement: Vec<Segment>,
}

struct ModulePath {
    range: Range<u64>,
    extension: &'static str,
    path: String,
}

struct Decoder<'a, 'b, R> {
    source: BufReader<&'a mut R>,
    check: &'a mut crate::Checkpoint<'b>,
    next_checkpoint: u64,
    size: u64,
    pos: u64,
    edits: Vec<Edit>,
    paths: Vec<ModulePath>,
    dwarf: bool,
}

impl<'a, 'b, R: Read + Seek> Decoder<'a, 'b, R> {
    fn new(source: &'a mut R, size: u64, check: &'a mut crate::Checkpoint<'b>) -> Result<Self> {
        check()?;
        ensure!(
            source.seek(SeekFrom::End(0))? == size,
            "rlink source length mismatch"
        );
        source.rewind()?;
        Ok(Self {
            source: BufReader::new(source),
            check,
            next_checkpoint: 64 * 1024,
            size,
            pos: 0,
            edits: Vec::new(),
            paths: Vec::new(),
            dwarf: false,
        })
    }

    fn advance(&mut self, n: u64) -> Result<()> {
        self.pos = self.pos.checked_add(n).context("rlink offset overflow")?;
        ensure!(self.pos <= self.size, "truncated rlink");
        if self.pos >= self.next_checkpoint {
            (self.check)()?;
            self.next_checkpoint = self.pos.saturating_add(64 * 1024);
        }
        Ok(())
    }

    fn read(&mut self, bytes: &mut [u8]) -> Result<()> {
        self.advance(u64::try_from(bytes.len())?)?;
        self.source.read_exact(bytes)?;
        Ok(())
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut bytes = [0; N];
        self.read(&mut bytes)?;
        Ok(bytes)
    }

    fn skip(&mut self, n: u64) -> Result<()> {
        self.advance(n)?;
        self.source.seek_relative(i64::try_from(n)?)?;
        Ok(())
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.fixed::<1>()?[0])
    }

    fn tag(&mut self, count: u8) -> Result<u8> {
        let tag = self.byte()?;
        ensure!(tag < count, "invalid rlink discriminant");
        Ok(tag)
    }

    fn number(&mut self) -> Result<u64> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            let payload = u64::from(byte & 0x7f);
            ensure!(shift != 63 || payload <= 1, "rlink integer overflow");
            value |= payload << shift;
            if byte & 0x80 == 0 {
                ensure!(shift == 0 || payload != 0, "noncanonical rlink integer");
                return Ok(value);
            }
        }
        anyhow::bail!("rlink integer overflow")
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::try_from(self.number()?)?)
    }

    fn crate_num(&mut self) -> Result<()> {
        self.u32()?;
        Ok(())
    }

    fn count(&mut self) -> Result<u64> {
        let count = self.number()?;
        // Every element in these particular collections consumes at least
        // one byte. Reject hostile lengths before allocating or iterating.
        ensure!(
            count <= self.size - self.pos,
            "invalid rlink collection length"
        );
        Ok(count)
    }

    fn string_end(&mut self) -> Result<()> {
        ensure!(self.byte()? == 0xc1, "invalid rlink string sentinel");
        Ok(())
    }

    fn read_string(&mut self, max_bytes: usize) -> Result<(Range<u64>, String)> {
        let n = usize::try_from(self.count()?)?;
        ensure!(n <= max_bytes, "rlink string exceeds its field limit");
        self.read_string_body(n)
    }

    fn read_string_body(&mut self, n: usize) -> Result<(Range<u64>, String)> {
        let start = self.pos;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(n)?;
        bytes.resize(n, 0);
        self.read(&mut bytes)?;
        let end = self.pos;
        self.string_end()?;
        Ok((start..end, String::from_utf8(bytes)?))
    }

    fn string(&mut self) -> Result<()> {
        let n = self.count()?;
        self.skip(n)?;
        self.string_end()
    }

    fn bytes(&mut self) -> Result<()> {
        let n = self.count()?;
        self.skip(n)
    }

    fn optional(&mut self, mut value: impl FnMut(&mut Self) -> Result<()>) -> Result<()> {
        if self.tag(2)? == 1 {
            value(self)?;
        }
        Ok(())
    }

    fn sequence(&mut self, mut item: impl FnMut(&mut Self) -> Result<()>) -> Result<()> {
        for _ in 0..self.count()? {
            item(self)?;
        }
        Ok(())
    }

    fn unordered(
        &mut self,
        mut key: impl FnMut(&mut Self) -> Result<u32>,
        mut value: impl FnMut(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let count = self.count()?;
        let start = self.pos;
        let mut entries = BTreeMap::new();
        let mut sorted = true;
        let mut previous = None;
        for _ in 0..count {
            let entry = self.pos;
            let key = key(self)?;
            value(self)?;
            ensure!(
                entries.insert(key, entry..self.pos).is_none(),
                "duplicate rlink unordered key"
            );
            sorted &= previous.is_none_or(|previous| previous < key);
            previous = Some(key);
        }
        if !sorted {
            self.edits.push(Edit {
                range: start..self.pos,
                replacement: entries.into_values().map(original_range).collect(),
            });
        }
        Ok(())
    }

    fn module(&mut self) -> Result<()> {
        self.string()?; // CGU name
        self.tag(2)?; // ModuleKind
        for ext in ["o", "asm.o", "dwo", "bc", "s", "ll"] {
            self.optional(|d| {
                let (range, path) = d.read_string(MAX_PATH_BYTES)?;
                d.paths.push(ModulePath {
                    range,
                    extension: ext,
                    path,
                });
                d.dwarf |= ext == "dwo";
                Ok(())
            })?;
        }
        Ok(())
    }

    fn span(&mut self) -> Result<()> {
        self.u32()?;
        self.u32()?;
        Ok(())
    }

    fn cfg_span(&mut self) -> Result<()> {
        let start = self.pos;
        let lo = self.u32()?;
        let hi = self.u32()?;
        // eval_config_entry consumes only the predicate's values, never its
        // source span. Raw global source-map coordinates depend on the
        // incremental query loading order and cannot be replayed as source
        // locations in a separate link-only session.
        if lo != 0 || hi != 0 {
            self.edits.push(Edit {
                range: start..self.pos,
                replacement: vec![Segment::Bytes(vec![0, 0])],
            });
        }
        Ok(())
    }

    fn cfg(&mut self) -> Result<()> {
        // CfgEntry is a recursive grammar. Track outstanding children of
        // each ancestor instead of using the host call stack or a fixed
        // depth limit; rustc accepts configurable recursion limits.
        let mut pending = Vec::new();
        loop {
            let children = match self.tag(6)? {
                0 | 1 => self.count()?, // all/any
                2 => 1,                 // not
                3 => {
                    self.tag(2)?;
                    0
                }
                4 => {
                    self.string()?;
                    self.optional(Self::string)?;
                    0
                }
                5 => {
                    self.optional(|d| d.skip(6))?; // RustcVersion: three u16s
                    0
                }
                _ => unreachable!(),
            };
            if children != 0 {
                pending.push(children);
                continue;
            }
            self.cfg_span()?;
            while let Some(remaining) = pending.last_mut() {
                *remaining -= 1;
                if *remaining != 0 {
                    break;
                }
                pending.pop();
                self.cfg_span()?;
            }
            if pending.is_empty() {
                return Ok(());
            }
        }
    }

    fn native_lib(&mut self) -> Result<()> {
        let modifiers = match self.tag(7)? {
            0 => 3,
            1..=3 => 1,
            _ => 0,
        };
        for _ in 0..modifiers {
            self.optional(|d| {
                d.tag(2)?;
                Ok(())
            })?;
        }
        self.string()?;
        self.optional(Self::cfg)?;
        self.tag(2)?; // verbatim
        self.sequence(Self::dll_import)
    }

    fn dll_import(&mut self) -> Result<()> {
        self.string()?;
        self.optional(|d| {
            if d.tag(4)? == 0 {
                d.skip(2)?;
            }
            Ok(())
        })?;
        if self.tag(4)? != 0 {
            self.number()?;
        } // calling convention argument size
        self.span()?; // diagnostic location, not a cfg predicate
        self.tag(3)?;
        self.number()?; // ABI Size (u64)
        Ok(())
    }

    fn crate_type(&mut self) -> Result<()> {
        self.tag(7)?;
        Ok(())
    }

    fn crate_type_key(&mut self) -> Result<u32> {
        Ok(u32::from(self.tag(7)?))
    }

    fn export_kind(&mut self) -> Result<()> {
        self.tag(3)?;
        Ok(())
    }

    fn lint_name(&mut self) -> Result<()> {
        self.optional(Self::string)?;
        self.string()
    }

    fn lint_level(&mut self) -> Result<()> {
        self.tag(6)?; // Level
        Ok(())
    }

    fn lint_spec(&mut self) -> Result<()> {
        self.lint_level()?;
        self.optional(|d| {
            // StableLintExpectationId: HirId (OwnerId/LocalDefId,
            // ItemLocalId), followed by the u16 lint index.
            d.u32()?;
            d.u32()?;
            d.u32()?;
            d.skip(2)?;
            Ok(())
        })?;
        match self.tag(3)? {
            0 => Ok(()),
            1 => {
                self.lint_name()?;
                self.span()?;
                self.optional(Self::string)
            }
            2 => {
                self.lint_name()?;
                self.lint_level()
            }
            _ => unreachable!(),
        }
    }

    fn crate_info(&mut self) -> Result<()> {
        self.string()?; // target CPU
        self.sequence(Self::string)?; // backend target features
        self.sequence(Self::crate_type)?;
        self.unordered(Self::crate_type_key, |d| {
            d.sequence(|d| {
                d.string()?;
                d.export_kind()?;
                d.optional(Self::string)
            })
        })?; // exported_symbols (UnordMap)
        self.sequence(|d| {
            d.crate_type()?;
            d.sequence(|d| {
                d.string()?;
                d.export_kind()
            })
        })?; // linked_symbols (IndexMap, order is meaningful)
        self.string()?; // local_crate_name
        self.optional(Self::crate_num)?; // compiler_builtins
        self.optional(Self::crate_num)?; // profiler_runtime
        self.unordered(Self::u32, |_| Ok(()))?; // is_no_builtins
        self.sequence(|d| {
            d.u32()?;
            d.sequence(Self::native_lib)
        })?; // native_libraries (IndexMap)
        self.unordered(Self::u32, Self::string)?; // crate_name
        self.sequence(Self::native_lib)?; // used_libraries
        self.unordered(Self::u32, |d| {
            for _ in 0..4 {
                d.optional(Self::string)?;
            }
            Ok(())
        })?; // used_crate_source
        self.sequence(Self::crate_num)?; // used_crates
        self.sequence(|d| {
            d.crate_type()?;
            d.sequence(|d| {
                d.tag(4)?;
                Ok(())
            })
        })?; // dependency_formats (IndexMap)
        self.sequence(|d| {
            d.string()?;
            let implementation = |d: &mut Self| {
                d.span()?;
                d.crate_num()
            };
            d.sequence(implementation)?;
            d.optional(implementation)
        })?; // eii_linkage, retain diagnostic spans
        self.optional(|d| {
            d.tag(2)?;
            Ok(())
        })?; // windows_subsystem
        self.sequence(|d| {
            d.bytes()?;
            d.tag(2)?;
            d.optional(Self::string)
        })?; // natvis_debugger_visualizers
        self.lint_spec()?;
        self.lint_spec()?;
        self.string()?; // metadata_symbol
        self.string()?; // symbol_rename_suffix
        self.sequence(Self::string)?; // each_linked_rlib_file_for_lto
        self.sequence(Self::string) // exported_symbols_for_lto
    }

    fn out_file(&mut self) -> Result<()> {
        if self.tag(2)? == 0 {
            self.string()?;
        }
        Ok(())
    }

    fn output_filenames(&mut self) -> Result<Option<(Range<u64>, String)>> {
        self.string()?; // out_directory
        self.string()?; // crate_stem
        self.string()?; // filestem
        self.optional(Self::out_file)?;
        self.optional(Self::string)?; // temps_directory
        let nonce = if self.tag(2)? == 1 {
            Some(self.read_string(CANONICAL_NONCE.len())?)
        } else {
            None
        };
        self.optional(Self::string)?; // explicit_dwo_out_directory
        self.sequence(|d| {
            d.tag(9)?;
            d.optional(Self::out_file)
        })?;
        Ok(nonce)
    }

    fn finish(
        mut self,
        renames: BTreeMap<String, String>,
        nonce_changed: bool,
    ) -> Result<NormalizedLink> {
        self.edits.sort_unstable_by_key(|edit| edit.range.start);
        let changed = !self.edits.is_empty();
        let mut segments = Vec::new();
        let mut pos = 0;
        let mut size = self.size;
        for edit in self.edits {
            ensure!(pos <= edit.range.start, "overlapping rlink edits");
            if pos < edit.range.start {
                segments.push(original_range(pos..edit.range.start));
            }
            size = size
                .checked_sub(edit.range.end - edit.range.start)
                .context("rlink projection underflow")?;
            for segment in edit.replacement {
                let length = match &segment {
                    Segment::Original { length, .. } => *length,
                    Segment::Bytes(bytes) => u64::try_from(bytes.len())?,
                };
                size = size
                    .checked_add(length)
                    .context("rlink projection overflow")?;
                segments.push(segment);
            }
            pos = edit.range.end;
        }
        if pos < self.size {
            segments.push(original_range(pos..self.size));
        }
        Ok(NormalizedLink {
            original_size: self.size,
            size,
            changed,
            nonce_changed,
            segments,
            renames,
        })
    }
}

const fn original_range(range: Range<u64>) -> Segment {
    Segment::Original {
        offset: range.start,
        length: range.end - range.start,
    }
}

/// Return an exact, replayable rlink for the known compiler schema. An
/// unqualified compiler revision is opaque: format version 1 alone does not
/// promise schema stability. Split DWARF carries filenames in object bytes;
/// those are not renamed by this codec.
pub(super) fn normalize(
    source: &mut (impl Read + Seek),
    size: u64,
    check: &mut crate::Checkpoint<'_>,
) -> Result<Option<NormalizedLink>> {
    if size < HEADER.len() as u64 {
        return Ok(None);
    }
    let mut d = Decoder::new(source, size, check)?;
    if d.fixed::<12>()? != *HEADER {
        return Ok(None);
    }
    let version_length = usize::try_from(d.count()?)?;
    if !QUALIFIED
        .iter()
        .any(|version| version.len() == version_length)
    {
        return Ok(None);
    }
    let (_, version) = d.read_string_body(version_length)?;
    if !QUALIFIED.contains(&version.as_str()) {
        return Ok(None);
    }
    d.sequence(Decoder::module)
        .context("rlink regular modules")?;
    d.optional(Decoder::module)
        .context("rlink allocator module")?;
    d.crate_info().context("rlink crate info")?;
    d.optional(Decoder::bytes).context("rlink stub metadata")?;
    d.bytes().context("rlink encoded metadata")?;
    let nonce = d.output_filenames().context("rlink output filenames")?;
    ensure!(
        d.fixed::<13>()? == *FOOTER && d.pos == size,
        "invalid rlink footer"
    );

    let Some((nonce, original)) = nonce else {
        return Ok(None);
    };
    if d.dwarf {
        return Ok(None);
    }
    ensure!(
        original.len() == 7
            && u32::from_str_radix(&original, 36).is_ok()
            && original
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase()),
        "invalid rustc invocation nonce"
    );
    let mut renames = BTreeMap::new();
    for ModulePath {
        range,
        extension,
        path,
    } in &d.paths
    {
        let suffix = format!(".{original}.rcgu.{extension}");
        let stem = path
            .strip_suffix(&suffix)
            .context("rlink module path does not match invocation nonce")?;
        let replacement = format!("{stem}.{CANONICAL_NONCE}.rcgu.{extension}");
        if replacement != *path {
            renames.insert(path.clone(), replacement);
            let start = range.start + u64::try_from(stem.len() + 1)?;
            d.edits.push(Edit {
                range: start..start + 7,
                replacement: vec![Segment::Bytes(CANONICAL_NONCE.as_bytes().to_vec())],
            });
        }
    }
    if original != CANONICAL_NONCE {
        d.edits.push(Edit {
            range: nonce,
            replacement: vec![Segment::Bytes(CANONICAL_NONCE.as_bytes().to_vec())],
        });
    }
    Ok(Some(d.finish(renames, original != CANONICAL_NONCE)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Cursor, process::Command};

    fn normalize_bytes(bytes: &[u8]) -> Result<Option<(Vec<u8>, BTreeMap<String, String>)>> {
        let mut source = Cursor::new(bytes);
        let Some(normalized) = normalize(&mut source, u64::try_from(bytes.len())?, &mut || Ok(()))?
        else {
            return Ok(None);
        };
        let renames = normalized.renames.clone();
        let mut output = Vec::new();
        normalized.reader(source)?.read_to_end(&mut output)?;
        Ok(Some((output, renames)))
    }

    #[test]
    fn unqualified_compiler_is_not_rewritten() -> Result<()> {
        let version = b"1.999.0-nightly (unqualified 2026-12-10)";
        let mut bytes = HEADER.to_vec();
        bytes.push(u8::try_from(version.len())?);
        bytes.extend_from_slice(version);
        bytes.push(0xc1);
        bytes.extend_from_slice(b"opaque");
        assert!(normalize_bytes(&bytes)?.is_none());
        Ok(())
    }

    #[test]
    fn qualified_truncated_serialization_is_rejected() -> Result<()> {
        let version = b"1.102.0-nightly (064405c5f 2026-12-02)";
        let mut bytes = HEADER.to_vec();
        bytes.push(u8::try_from(version.len())?);
        bytes.extend_from_slice(version);
        bytes.push(0xc1);
        assert!(normalize_bytes(&bytes).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires qualified nightly rustc"]
    fn real_incremental_rlink_is_replayable_and_identical() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir(root.join("out"))?;
        let source = root.join("input.rs");
        let write_source = |value| {
            fs::write(
                &source,
                format!(
                    r#"#![feature(link_cfg)]
#![allow(internal_features)]
#[link(name = "m", cfg(all(unix, not(target_os = "windows"))))]
unsafe extern "C" {{ fn cos(x: f64) -> f64; }}
pub fn value() -> u32 {{ {value} }}
pub fn other() -> u32 {{ 17 }}
fn main() {{
    assert_eq!(unsafe {{ cos(std::hint::black_box(0.0)) }}, 1.0);
    println!("{{}}", value());
}}"#
                ),
            )
        };
        let compiler = Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()?;
        ensure!(compiler.status.success(), "rustc sysroot lookup failed");
        let rustc = std::path::PathBuf::from(std::str::from_utf8(&compiler.stdout)?.trim())
            .join("bin/rustc");
        let compile = || -> Result<()> {
            let result = Command::new(&rustc)
                .current_dir(root)
                .args([
                    "--crate-name=input",
                    "--crate-type=bin",
                    "--edition=2024",
                    "--emit=link,dep-info",
                    "--out-dir=out",
                    "-Ccodegen-units=16",
                    "-Cincremental=state",
                    "-Zno-link",
                    "input.rs",
                ])
                .output()?;
            ensure!(
                result.status.success(),
                "rustc failed: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            Ok(())
        };
        let capture_and_replay = || -> Result<(Vec<u8>, Vec<u8>)> {
            let path = root.join("out/input.rlink");
            let raw = fs::read(&path)?;
            let (normalized, renames) =
                normalize_bytes(&raw)?.context("fixture compiler schema not qualified")?;
            ensure!(!renames.is_empty(), "expected actual nonce changes");
            let (again, further_renames) =
                normalize_bytes(&normalized)?.context("normalized rlink schema")?;
            assert_eq!(again, normalized);
            assert!(further_renames.is_empty());

            for (old, new) in &renames {
                fs::rename(root.join(old), root.join(new))?;
            }
            fs::write(&path, &normalized)?;
            let replay = Command::new(&rustc)
                .current_dir(root)
                .args([
                    "--crate-name=input",
                    "--crate-type=bin",
                    "--edition=2024",
                    "--emit=link,dep-info",
                    "--out-dir=out",
                    "-Ccodegen-units=16",
                    "-Zlink-only",
                    "out/input.rlink",
                ])
                .output()?;
            ensure!(
                replay.status.success(),
                "link replay failed: {}",
                String::from_utf8_lossy(&replay.stderr)
            );
            let exe = root.join("out/input");
            let run = Command::new(&exe).output()?;
            assert!(run.status.success());
            assert_eq!(run.stdout, b"43\n");
            let linked = fs::read(exe)?;
            fs::remove_dir_all(root.join("out"))?;
            fs::create_dir(root.join("out"))?;
            Ok((normalized, linked))
        };
        write_source(42)?;
        compile()?;
        fs::remove_dir_all(root.join("out"))?;
        fs::create_dir(root.join("out"))?;
        write_source(43)?;
        compile()?;
        let warm = capture_and_replay()?;
        fs::remove_dir_all(root.join("state"))?;
        compile()?;
        let cold = capture_and_replay()?;
        assert_eq!(warm, cold);
        Ok(())
    }

    #[test]
    #[ignore = "requires qualified nightly rustc"]
    fn metadata_bearing_rlink_preserves_link_and_consumer() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir(root.join("out"))?;
        fs::write(root.join("input.rs"), "pub fn value() -> u32 { 43 }")?;
        let compiler = Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()?;
        ensure!(compiler.status.success(), "rustc sysroot lookup failed");
        let rustc = std::path::PathBuf::from(std::str::from_utf8(&compiler.stdout)?.trim())
            .join("bin/rustc");
        let run = |args: &[&str]| -> Result<()> {
            let result = Command::new(&rustc).current_dir(root).args(args).output()?;
            ensure!(
                result.status.success(),
                "rustc failed: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            Ok(())
        };
        run(&[
            "--crate-name=input",
            "--crate-type=dylib",
            "--edition=2024",
            "--emit=link,metadata",
            "--out-dir=out",
            "-Ccodegen-units=16",
            "-Cincremental=state",
            "-Cdebuginfo=2",
            "-Zno-link",
            "input.rs",
        ])?;
        let artifact = root.join("out/input.rlink");
        let raw = fs::read(&artifact)?;
        let (normalized, renames) =
            normalize_bytes(&raw)?.context("fixture compiler schema not qualified")?;
        assert!(!renames.is_empty());
        fs::create_dir(root.join("backup"))?;
        for entry in fs::read_dir(root.join("out"))? {
            let entry = entry?;
            fs::copy(entry.path(), root.join("backup").join(entry.file_name()))?;
        }
        let link = [
            "--crate-name=input",
            "--crate-type=dylib",
            "--edition=2024",
            "--emit=link,metadata",
            "--out-dir=out",
            "-Ccodegen-units=16",
            "-Cdebuginfo=2",
            "-Zlink-only",
            "out/input.rlink",
        ];
        run(&link)?;
        let reference = fs::read(root.join("out/libinput.so"))?;
        let metadata = fs::read(root.join("out/libinput.rmeta"))?;
        fs::remove_dir_all(root.join("out"))?;
        fs::rename(root.join("backup"), root.join("out"))?;
        for (old, new) in renames {
            fs::rename(root.join(old), root.join(new))?;
        }
        fs::write(&artifact, normalized)?;
        run(&link)?;
        assert_eq!(
            blake3::hash(&fs::read(root.join("out/libinput.so"))?),
            blake3::hash(&reference)
        );
        assert_eq!(fs::read(root.join("out/libinput.rmeta"))?, metadata);
        fs::write(
            root.join("consumer.rs"),
            "fn main() { assert_eq!(input::value(), 43); }",
        )?;
        run(&[
            "--edition=2024",
            "--emit=metadata",
            "--extern",
            "input=out/libinput.so",
            "--out-dir=out",
            "consumer.rs",
        ])?;
        Ok(())
    }
}
