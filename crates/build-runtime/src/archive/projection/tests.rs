use super::*;
use crate::archive::{GnuMember, write_gnu_archive};
use anyhow::Context;
use object::{
    Endian as _, Object, ObjectSection,
    read::archive::{ArchiveFile, ArchiveMember},
};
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
    archive_with_object(wide, big, payload, note, vec![42; 256 * 1024])
}

#[cfg(all(unix, feature = "store"))]
pub fn small_test_archive(payload: &[u8]) -> Result<Vec<u8>> {
    archive_with_object(true, false, payload, 12, vec![42; 16])
}

fn archive_with_object(
    wide: bool,
    big: bool,
    payload: &[u8],
    note: u32,
    object: Vec<u8>,
) -> Result<Vec<u8>> {
    let mut metadata = b"rust\0\0\0\x0c".to_vec();
    metadata.resize(40, 0);
    metadata.extend_from_slice(payload);
    let members: [GnuMember<'_>; 3] = [
        (
            b"lib.rmeta",
            Cow::Owned(wrapper(wide, big, &metadata, note)),
        ),
        (b"lib.rmeta-link", Cow::Borrowed(b"link role metadata")),
        (b"a-very-long-object-member-name.o", Cow::Owned(object)),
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
            let encoded = sccache_binary_codec::encoding().encode(&a)?;
            assert!(
                encoded.len() < 2048,
                "recipe copied the large object member"
            );
            assert_eq!(
                encoded,
                sccache_binary_codec::encoding().encode(&(
                    a.version,
                    a.original,
                    a.projected,
                    &a.layout.segments
                ))?
            );
            let decoded: ArchiveProjection = sccache_binary_codec::encoding().decode(&encoded)?;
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
    let names = members.iter().map(ArchiveMember::name).collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            b"lib.rmeta".as_slice(),
            b"lib.rmeta-link",
            b"a-very-long-object-member-name.o"
        ]
    );
    let object = object::File::parse(members[0].data(output.as_slice())?)?;
    assert_eq!(
        object
            .section_by_name(".rmeta")
            .context("metadata section missing")?
            .data()?,
        b""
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
    let invalid_version = sccache_binary_codec::encoding().encode(&(
        2_u8,
        original,
        projection.projected(),
        &projection.layout.segments,
    ))?;
    assert!(
        sccache_binary_codec::encoding()
            .decode::<ArchiveProjection>(&invalid_version)
            .is_err()
    );
    let Segment::Original { offset, .. } = projection
        .layout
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
    let mut invalid_segments = projection.layout.segments.clone();
    invalid_segments.push(Segment::Original {
        offset: u64::MAX,
        length: 1,
    });
    let encoded = sccache_binary_codec::encoding().encode(&(
        1_u8,
        original,
        projection.projected(),
        invalid_segments,
    ))?;
    assert!(
        sccache_binary_codec::encoding()
            .decode::<ArchiveProjection>(&encoded)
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
    for segment in &recipe.layout.segments {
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
    let mut second = recipe.reader(recipe.original(), Cursor::new(&source))?;
    drop(recipe);
    second.read_exact(&mut last)?;
    assert_eq!(last, expected[..2]);
    assert_eq!(reader.stream_position()?, u64::try_from(expected.len())?);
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

#[cfg(all(unix, feature = "store"))]
mod owners {
    use super::*;
    use crate::{
        NativeStore, OwnerLeases, OwnerProjection,
        owner_test_support::publish,
        wire::{OwnerLeaseReply, OwnerLeaseRequest, OwnerObject, Ticket},
    };
    use std::{sync::Arc, time::Duration};

    fn retain(leases: &OwnerLeases, manifest: crate::ResultManifest) -> Result<Ticket> {
        let group = Ticket(rand::random());
        assert!(matches!(
            leases.handle(OwnerLeaseRequest::Acquire {
                group,
                create: true,
                object: OwnerObject::Result {
                    id: manifest.id()?,
                    manifest: Arc::new(manifest),
                },
            })?,
            OwnerLeaseReply::Acquired(_)
        ));
        Ok(group)
    }

    fn release(leases: &OwnerLeases, group: Ticket) -> Result<()> {
        assert_eq!(
            leases.handle(OwnerLeaseRequest::Release { group })?,
            OwnerLeaseReply::Released
        );
        Ok(())
    }

    #[test]
    fn exact_original_authorizes_projection_and_open_reader_survives_release() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let source = archive(true, false, b"compiler metadata", 9)?;
        let original = reference(&source)?;
        let expected = derive(&source)?;
        let projected = expected.projected();
        let (action, manifest) = publish(&store, "original archive", &source)?;
        let (_, other_manifest) = publish(&store, "other file", b"unrelated")?;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), 64 * 1024)?;
        let group = retain(&leases, manifest)?;
        let other = retain(&leases, other_manifest)?;

        assert!(leases.project_archive(other, original).is_err());
        assert!(
            leases
                .project_archive(
                    group,
                    BlobRef {
                        size: original.size + 1,
                        ..original
                    }
                )
                .is_err()
        );
        assert!(leases.open_projected(projected)?.is_none());
        assert_eq!(
            leases.project_archive(group, original)?,
            OwnerProjection::Projected(projected)
        );
        assert_eq!(
            leases.project_archive(group, original)?,
            OwnerProjection::Projected(projected)
        );
        assert!(leases.project_archive(other, original).is_err());
        assert!(leases.project_archive(group, projected).is_err());
        assert!(
            leases
                .open_projected(BlobRef {
                    size: projected.size + 1,
                    ..projected
                })
                .is_err()
        );
        // The derived blob has never been published or duplicated into CAS.
        assert!(store.open_available_blob(projected)?.is_none());
        assert_eq!(
            store.cache_distribution()?.delivery_demand.in_epoch.objects,
            0
        );
        let mut reader = leases
            .open_projected(projected)?
            .context("missing live projection")?;
        let delivered = store.cache_distribution()?.delivery_demand.in_epoch;
        assert_eq!(delivered.objects, 1);
        assert_eq!(delivered.logical_bytes, original.size);
        assert_eq!(delivered.touches, 1);
        store.evict(action.key()?)?;
        store.collect_garbage(32)?;
        assert!(store.open_available_blob(original)?.is_some());
        release(&leases, group)?;
        store.collect_garbage(32)?;
        assert!(store.open_available_blob(original)?.is_none());
        assert!(leases.open_projected(projected)?.is_none());
        assert_eq!(
            leases.project_archive(group, original)?,
            OwnerProjection::Expired
        );
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual)?;
        assert_eq!(reference(&actual)?, projected);
        // Cached recipe metadata cannot authorize a different lease or pin bytes.
        assert!(leases.project_archive(other, original).is_err());
        release(&leases, other)?;
        Ok(())
    }

    #[test]
    fn distinct_originals_share_projected_identity_until_last_owner_releases() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let a = archive(true, false, b"first metadata", 9)?;
        let b = archive(true, false, b"second metadata", 9)?;
        let original_a = reference(&a)?;
        let original_b = reference(&b)?;
        let projected = derive(&a)?.projected();
        let (action_a, manifest_a) = publish(&store, "first", &a)?;
        let (action_b, manifest_b) = publish(&store, "second", &b)?;
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), 64 * 1024)?;
        let group_a = retain(&leases, manifest_a)?;
        let group_b = retain(&leases, manifest_b)?;
        std::thread::scope(|scope| -> Result<()> {
            let workers = (0..8)
                .map(|index| {
                    let leases = &leases;
                    scope.spawn(move || {
                        let (ticket, original) = if index % 2 == 0 {
                            (group_a, original_a)
                        } else {
                            (group_b, original_b)
                        };
                        leases.project_archive(ticket, original)
                    })
                })
                .collect::<Vec<_>>();
            for worker in workers {
                assert_eq!(
                    worker
                        .join()
                        .map_err(|_| anyhow::anyhow!("projection worker panicked"))??,
                    OwnerProjection::Projected(projected)
                );
            }
            Ok(())
        })?;
        store.evict(action_a.key()?)?;
        store.evict(action_b.key()?)?;
        release(&leases, group_a)?;
        store.collect_garbage(32)?;
        assert!(store.open_available_blob(original_a)?.is_none());
        let mut data = Vec::new();
        leases
            .open_projected(projected)?
            .context("remaining owner")?
            .read_to_end(&mut data)?;
        assert_eq!(reference(&data)?, projected);
        release(&leases, group_b)?;
        store.collect_garbage(32)?;
        assert!(leases.open_projected(projected)?.is_none());
        assert!(store.open_available_blob(original_b)?.is_none());
        Ok(())
    }

    #[test]
    fn concurrent_groups_charge_one_shared_recipe() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let source = archive(true, false, b"compiler metadata", 9)?;
        let original = reference(&source)?;
        let recipe = derive(&source)?;
        let projected = recipe.projected();
        let (_, manifest) = publish(&store, "archive", &source)?;
        // Two one-blob groups and two projection bindings, but only one
        // allocated recipe. There is no room for a duplicated recipe.
        let limit = 2 * 1536 + 2 * 256 + recipe.retained_bytes()?;
        let leases = OwnerLeases::new(store, Duration::from_secs(60), limit)?;
        let a = retain(&leases, manifest.clone())?;
        let b = retain(&leases, manifest.clone())?;
        for group in [a, b, a, b] {
            assert_eq!(
                leases.project_archive(group, original)?,
                OwnerProjection::Projected(projected)
            );
        }
        release(&leases, a)?;
        assert!(leases.open_projected(projected)?.is_some());
        let c = retain(&leases, manifest)?;
        assert_eq!(
            leases.project_archive(c, original)?,
            OwnerProjection::Projected(projected)
        );
        release(&leases, b)?;
        release(&leases, c)?;
        assert!(leases.open_projected(projected)?.is_none());
        Ok(())
    }

    #[test]
    fn projection_capacity_does_not_evict_original_group_or_publish_derived_content() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let source = archive(true, false, b"compiler metadata", 9)?;
        let original = reference(&source)?;
        let (_, manifest) = publish(&store, "archive", &source)?;
        let projected = derive(&source)?.projected();
        let leases = OwnerLeases::new(store.clone(), Duration::from_secs(60), 1536)?;
        let group = retain(&leases, manifest)?;
        assert_eq!(
            leases.project_archive(group, original)?,
            OwnerProjection::Capacity
        );
        assert!(leases.open_projected(projected)?.is_none());
        assert!(matches!(
            leases.handle(OwnerLeaseRequest::Renew { group })?,
            OwnerLeaseReply::Renewed(_)
        ));
        assert!(store.open_available_blob(original)?.is_some());
        release(&leases, group)?;
        Ok(())
    }

    #[test]
    fn unprojectable_bytes_remain_exact_and_expired_groups_cannot_serve() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let (_, plain) = publish(&store, "ordinary file", b"not an archive")?;
        let source = archive(true, false, b"compiler metadata", 9)?;
        let original = reference(&source)?;
        let (_, manifest) = publish(&store, "archive", &source)?;
        let projected = derive(&source)?.projected();
        let leases = OwnerLeases::new(store, Duration::from_secs(1), 64 * 1024)?;
        let plain_group = retain(&leases, plain)?;
        for _ in 0..2 {
            assert_eq!(
                leases.project_archive(plain_group, reference(b"not an archive")?)?,
                OwnerProjection::Unchanged
            );
        }
        let group = retain(&leases, manifest)?;
        assert_eq!(
            leases.project_archive(group, original)?,
            OwnerProjection::Projected(projected)
        );
        std::thread::sleep(Duration::from_millis(1100));
        assert!(leases.open_projected(projected)?.is_none());
        assert_eq!(
            leases.project_archive(group, original)?,
            OwnerProjection::Expired
        );
        Ok(())
    }
}

#[test]
fn large_symbol_name_stream_is_an_original_range() -> Result<()> {
    let mut metadata = b"rust\0\0\0\x0c".to_vec();
    metadata.resize(40, 0);
    metadata.extend_from_slice(b"compiler-only bytes");
    let wrapper = wrapper(true, false, &metadata, 12);
    let projected_wrapper = elf::project(&wrapper).context("expected projected wrapper")?;
    let objects = [b"first code".as_slice(), b"second code"];
    let names = (0..4096)
        .map(|index| {
            format!("_RNv_{index:04}_{}", "long_mangled_rust_symbol_".repeat(7)).into_bytes()
        })
        .collect::<Vec<_>>();
    let symbols = names
        .iter()
        .enumerate()
        .map(|(index, name)| (name.as_slice(), 1 + index % 2))
        .collect::<Vec<_>>();
    let members = |wrapper: &[u8]| {
        [
            (b"lib.rmeta".as_slice(), Cow::Owned(wrapper.to_vec())),
            (b"first.o".as_slice(), Cow::Borrowed(objects[0])),
            (b"second.o".as_slice(), Cow::Borrowed(objects[1])),
        ]
    };
    let source = write_gnu_archive(&members(&wrapper), Some(&symbols))?;
    let expected = write_gnu_archive(&members(&projected_wrapper), Some(&symbols))?;
    let recipe = derive(&source)?;
    let names_len = symbols
        .iter()
        .map(|(name, _)| name.len() + 1)
        .sum::<usize>();
    let names_offset = u64::try_from(68 + 4 * (symbols.len() + 1))?;
    let range_length = u64::try_from(names_len)?;
    assert!(recipe.layout.segments.iter().any(|segment| matches!(
        segment, Segment::Original { offset, length } if
            *offset == names_offset && *length == range_length
    )));
    let encoded = sccache_binary_codec::encoding().encode(&recipe)?;
    eprintln!(
        "symbol names: {names_len} bytes, entire recipe: {} bytes",
        encoded.len()
    );
    assert!(encoded.len() < names_len / 8, "symbol names were copied");
    let mut actual = Vec::new();
    recipe.materialize(recipe.original(), &mut Cursor::new(&source), &mut actual)?;
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn gnu64_symbol_names_reuse_original_range_after_index_narrowing() -> Result<()> {
    // A valid small GNU64 archive need not keep its original 64-bit index
    // width. Keep duplicate symbol names, recompute offsets, and ignore
    // extra padding inside the original index body.
    let metadata = b"rust\0\0\0\x0c\0\0\0\0";
    let mut payload = metadata.to_vec();
    payload.resize(40, 0);
    let original_wrapper = wrapper(true, false, &payload, 12);
    let members = [
        (b"lib.rmeta".as_slice(), Cow::Owned(original_wrapper)),
        (b"one.o".as_slice(), Cow::Borrowed(b"one".as_slice())),
        (b"two.o".as_slice(), Cow::Borrowed(b"two".as_slice())),
    ];
    let symbols = [
        (b"same".as_slice(), 1),
        (b"same".as_slice(), 2),
        (b"odd".as_slice(), 2),
    ];
    let narrow = write_gnu_archive(&members, Some(&symbols))?;
    let old_len: usize = std::str::from_utf8(&narrow[56..66])?.trim_ascii().parse()?;
    let old = &narrow[68..68 + old_len];
    let count = usize::try_from(u32::from_be_bytes(old[..4].try_into()?))?;
    let words = count + 1;
    let extra_padding = 2;
    let delta = u64::try_from(4 * words + extra_padding)?;
    let mut index = u64::try_from(count)?.to_be_bytes().to_vec();
    for offset in old[4..words * 4].as_chunks::<4>().0 {
        index.extend_from_slice(&(u64::from(u32::from_be_bytes(*offset)) + delta).to_be_bytes());
    }
    index.extend_from_slice(&old[words * 4..]);
    index.extend_from_slice(&[0; 2]);
    let mut wide = object::archive::MAGIC.to_vec();
    super::super::append_gnu_record(&mut wide, b"/SYM64/", &index, true)?;
    wide.extend_from_slice(&narrow[68 + old_len + old_len % 2..]);
    let expected = derive(&narrow)?;
    let actual = derive(&wide)?;
    assert_eq!(actual.projected(), expected.projected());
    let name_offset = u64::try_from(68 + 8 * words)?;
    let name_len = u64::try_from(old_len - 4 * words)?;
    assert!(actual.layout.segments.iter().any(|segment| matches!(
        segment, Segment::Original { offset, length } if *offset == name_offset && *length == name_len
    )));
    actual.materialize(actual.original(), &mut Cursor::new(&wide), &mut io::sink())?;
    Ok(())
}
