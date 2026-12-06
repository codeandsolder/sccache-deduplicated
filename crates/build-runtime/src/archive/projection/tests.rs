use super::*;
use crate::archive::{GnuMember, write_gnu_archive};
use anyhow::Context;
use object::{Object, ObjectSection, read::archive::ArchiveFile};
use std::{borrow::Cow, io::Cursor};

fn reference(bytes: &[u8]) -> Result<BlobRef> {
    Ok(BlobRef {
        id: ContentId::of(bytes),
        size: u64::try_from(bytes.len())?,
    })
}

/// Construct valid, tiny ELF wrappers using the standard fixed header layout.
/// Nonmetadata sections include an actual GNU note and the string table.
fn wrapper(wide: bool, big: bool, metadata: &[u8], note: u32) -> Vec<u8> {
    let endian = if big {
        object::Endianness::Big
    } else {
        object::Endianness::Little
    };
    use object::Endian as _;
    let word = if wide { 8 } else { 4 };
    let header = 40 + 3 * word;
    let record = 16 + 6 * word;
    let put16 =
        |b: &mut [u8], at: usize, n: u16| b[at..at + 2].copy_from_slice(&endian.write_u16(n));
    let put32 =
        |b: &mut [u8], at: usize, n: u32| b[at..at + 4].copy_from_slice(&endian.write_u32(n));
    let putword = |b: &mut [u8], at: usize, n: usize| {
        if wide {
            b[at..at + 8].copy_from_slice(&endian.write_u64(n as u64));
        } else {
            b[at..at + 4]
                .copy_from_slice(&endian.write_u32(u32::try_from(n).expect("tiny fixture")));
        }
    };
    let mut bytes = vec![0; header];
    bytes[..7].copy_from_slice(&[
        0x7f,
        b'E',
        b'L',
        b'F',
        if wide { 2 } else { 1 },
        if big { 2 } else { 1 },
        1,
    ]);
    put16(&mut bytes, 16, 1); // ET_REL
    put16(&mut bytes, 18, if wide { 62 } else { 3 });
    put32(&mut bytes, 20, 1);
    put16(
        &mut bytes,
        28 + 3 * word,
        u16::try_from(header).expect("header"),
    );
    put16(
        &mut bytes,
        34 + 3 * word,
        u16::try_from(record).expect("record"),
    );
    put16(&mut bytes, 36 + 3 * word, 4);
    put16(&mut bytes, 38 + 3 * word, 3);
    let metadata_offset = bytes.len();
    bytes.extend_from_slice(metadata);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    let note_offset = bytes.len();
    for value in [4, 4, 1] {
        bytes.extend_from_slice(&endian.write_u32(value));
    }
    bytes.extend_from_slice(b"GNU\0");
    bytes.extend_from_slice(&endian.write_u32(note));
    let strings = b"\0.rmeta\0.note.gnu.property\0.shstrtab\0";
    let string_offset = bytes.len();
    bytes.extend_from_slice(strings);
    bytes.resize(bytes.len().next_multiple_of(word), 0);
    let table = bytes.len();
    putword(&mut bytes, 24 + 2 * word, table);
    bytes.resize(table + record * 4, 0);
    for (index, (name, kind, flags, offset, length, alignment)) in [
        (1, 1, 0x8000_0000, metadata_offset, metadata.len(), 1),
        (8, 7, 2, note_offset, 20, 4),
        (27, 3, 0, string_offset, strings.len(), 1),
    ]
    .into_iter()
    .enumerate()
    {
        let section = &mut bytes[table + (index + 1) * record..table + (index + 2) * record];
        put32(section, 0, name);
        put32(section, 4, kind);
        putword(section, 8, flags);
        putword(section, 8 + 2 * word, offset);
        putword(section, 8 + 3 * word, length);
        putword(section, 16 + 4 * word, alignment);
    }
    bytes
}

fn archive(wide: bool, big: bool, payload: &[u8], note: u32) -> Result<Vec<u8>> {
    let mut metadata = b"rust\0\0\0\x0c".to_vec();
    metadata.resize(40, 0);
    metadata.extend_from_slice(payload);
    let members: [GnuMember<'_>; 3] = [
        (
            b"lib.rmeta",
            Cow::Owned(wrapper(wide, big, &metadata, note)),
        ),
        (b"lib.rmeta-link", Cow::Borrowed(b"link role metadata")),
        (
            b"a-very-long-object-member-name.o",
            Cow::Owned(vec![42; 256 * 1024]),
        ),
    ];
    write_gnu_archive(&members, Some(&[(b"code", 2)]))
}

fn derive(bytes: &[u8]) -> Result<ArchiveProjection> {
    ArchiveProjection::derive(reference(bytes)?, bytes)?.context("expected metadata projection")
}

#[test]
fn projection_preserves_wrapper_properties_and_index_for_both_classes_and_endians() -> Result<()> {
    for wide in [false, true] {
        for big in [false, true] {
            let first = archive(wide, big, b"small metadata", 123)?;
            let second = archive(wide, big, &[7; 4096], 123)?;
            let a = derive(&first)?;
            let b = derive(&second)?;
            assert_eq!(a.projected(), b.projected());
            assert_ne!(a.original(), b.original());
            assert_ne!(
                a.projected(),
                derive(&archive(wide, big, b"small metadata", 124)?)?.projected()
            );
            verify_projected_archive(&first, &a)?;
            let encoded = bincode::serialize(&a)?;
            assert!(
                encoded.len() < 2048,
                "recipe copied the large object member"
            );
            let decoded: ArchiveProjection = bincode::deserialize(&encoded)?;
            assert_eq!(a, decoded);
        }
    }
    Ok(())
}

fn verify_projected_archive(source: &[u8], projection: &ArchiveProjection) -> Result<()> {
    let mut output = Vec::new();
    projection.materialize(reference(source)?, &mut Cursor::new(source), &mut output)?;
    assert_eq!(reference(&output)?, projection.projected());
    let archive = ArchiveFile::parse(output.as_slice())?;
    let members = archive
        .members()
        .collect::<object::read::Result<Vec<_>>>()?;
    let names = members
        .iter()
        .map(|member| member.name())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            b"lib.rmeta".as_slice(),
            b"lib.rmeta-link",
            b"a-very-long-object-member-name.o"
        ]
    );
    let object = object::File::parse(members[0].data(output.as_slice())?)?;
    assert!(
        object
            .section_by_name(".rmeta")
            .context("metadata section missing")?
            .data()?
            .is_empty()
    );
    let original = ArchiveFile::parse(source)?;
    let wrapper = original
        .members()
        .next()
        .context("missing original wrapper")??;
    let original = object::File::parse(wrapper.data(source)?)?;
    let note = |obj: &object::File<'_>| -> Result<Vec<u8>> {
        Ok(obj
            .section_by_name(".note.gnu.property")
            .context("native note missing")?
            .data()?
            .to_vec())
    };
    assert_eq!(note(&object)?, note(&original)?);
    assert_eq!(members[1].data(output.as_slice())?, b"link role metadata");
    let symbol = archive
        .symbols()?
        .context("missing archive index")?
        .next()
        .context("missing symbol")??;
    assert_eq!(symbol.name(), b"code");
    assert_eq!(
        archive.member(symbol.offset())?.data(output.as_slice())?,
        vec![42; 256 * 1024]
    );
    Ok(())
}

#[test]
fn recipe_rejects_wrong_source_and_corrupted_ranges() -> Result<()> {
    let mut source = archive(true, false, b"metadata", 0)?;
    let projection = derive(&source)?;
    let original = projection.original();
    let mut incorrect = original;
    incorrect.id = ContentId::of(b"wrong");
    assert!(
        projection
            .materialize(incorrect, &mut Cursor::new(&source), &mut io::sink())
            .is_err()
    );
    let mut bad = projection.clone();
    bad.version += 1;
    assert!(
        bad.materialize(original, &mut Cursor::new(&source), &mut io::sink())
            .is_err()
    );
    let Segment::Original { offset, .. } = projection
        .segments
        .iter()
        .find(|segment| matches!(segment, Segment::Original { .. }))
        .context("no retained object")?
    else {
        anyhow::bail!("expected range")
    };
    source[usize::try_from(*offset)?] ^= 1;
    assert!(
        projection
            .materialize(original, &mut Cursor::new(&source), &mut io::sink())
            .is_err()
    );
    assert!(ArchiveProjection::derive(original, &source).is_err());
    let mut bad = projection;
    bad.segments.push(Segment::Original {
        offset: u64::MAX,
        length: 1,
    });
    assert!(
        bad.materialize(original, &mut Cursor::new(&source), &mut io::sink())
            .is_err()
    );
    Ok(())
}

#[test]
fn non_rust_or_independently_indexed_metadata_is_not_projected() -> Result<()> {
    let mut metadata = b"rust\0\0\0\x0c".to_vec();
    metadata.resize(80, 0);
    let valid = wrapper(true, false, &metadata, 0);
    for (members, symbols) in [
        (
            vec![(b"lib.rmeta".as_slice(), Cow::Borrowed(valid.as_slice()))],
            vec![(b"observable".as_slice(), 0)],
        ),
        (
            vec![(b"lib.rmeta".as_slice(), Cow::Borrowed(valid.as_slice())); 2],
            vec![],
        ),
        (
            vec![(
                b"lib.rmeta".as_slice(),
                Cow::Borrowed(b"not a Rust object".as_slice()),
            )],
            vec![],
        ),
    ] {
        let bytes = write_gnu_archive(&members, Some(&symbols))?;
        assert!(ArchiveProjection::derive(reference(&bytes)?, &bytes)?.is_none());
    }
    let mut allocated = valid;
    // SHF_ALLOC makes the metadata a runtime section, not compiler-only data.
    let table = usize::try_from(u64::from_le_bytes(allocated[40..48].try_into()?))?;
    allocated[table + 64 + 8..table + 64 + 16].copy_from_slice(&0x8000_0002_u64.to_le_bytes());
    let bytes = write_gnu_archive(&[(b"lib.rmeta", Cow::Owned(allocated))], Some(&[]))?;
    assert!(ArchiveProjection::derive(reference(&bytes)?, &bytes)?.is_none());
    Ok(())
}

#[test]
fn seekable_projection_reads_across_every_segment_boundary() -> Result<()> {
    let source = archive(true, false, &[7; 4096], 12)?;
    let recipe = derive(&source)?;
    let mut expected = Vec::new();
    recipe.materialize(recipe.original(), &mut Cursor::new(&source), &mut expected)?;
    let mut reader = recipe.reader(recipe.original(), Cursor::new(&source))?;
    let mut boundary = 0u64;
    for segment in &recipe.segments {
        boundary += u64::try_from(segment.len()?)?;
        let start = boundary.saturating_sub(3);
        let end = (boundary + 3).min(recipe.projected().size);
        reader.seek(SeekFrom::Start(start))?;
        let mut bytes = vec![0; usize::try_from(end - start)?];
        reader.read_exact(&mut bytes)?;
        assert_eq!(
            bytes,
            expected[usize::try_from(start)?..usize::try_from(end)?]
        );
    }
    reader.seek(SeekFrom::End(1))?;
    assert_eq!(reader.read(&mut [0])?, 0);
    reader.seek(SeekFrom::End(-2))?;
    let mut last = [0; 2];
    reader.read_exact(&mut last)?;
    assert_eq!(last, expected[expected.len() - 2..]);
    assert!(reader.seek(SeekFrom::Current(i64::MIN)).is_err());
    Ok(())
}

#[cfg(all(unix, feature = "store"))]
#[test]
fn owner_can_stage_projected_bytes_directly_from_a_pinned_cas_reader() -> Result<()> {
    use crate::{MappedTree, NativeStore, TreeMetadata, TreePath};
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(temp.path())?;
    let source = archive(true, false, &[7; 4096], 12)?;
    let original = reference(&source)?;
    let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
    mapping.add_bytes(
        TreePath::new(b"library.rlib".to_vec())?,
        source,
        TreeMetadata::compiler_file(0o644),
    )?;
    let lease = mapping.prepare()?.import(&store)?;
    let recipe = ArchiveProjection::derive_verified(original, &mut lease.open_blob(original.id)?)?
        .context("expected metadata projection")?;
    let projected = recipe.projected();
    let staged = store.stage_expected(
        projected,
        recipe.reader(original, lease.open_blob(original.id)?)?,
    )?;
    assert_eq!(staged.reference(), projected);
    Ok(())
}
