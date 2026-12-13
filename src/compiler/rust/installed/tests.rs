use super::super::fixture_rust_toolchain;
use super::*;
use crate::{
    build_runtime::{
        ContentId, InstallationMount, NativeStore, SourceDigestCache, TreeEntry, TreeManifest,
        TreeMetadata, TreePath, TreeRecipe,
    },
    server::shared::{
        digests::{MemoTransport, test_transport},
        installations::{Installations, VerifiedRoot},
        probe_store::ProbeStore,
    },
};
use anyhow::bail;
use fs_err as fs;
use std::{
    ffi::OsString,
    num::NonZeroUsize,
    os::unix::{
        ffi::OsStringExt,
        fs::{PermissionsExt, symlink},
    },
    process,
    sync::Arc,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

const HOST: &str = "x86_64-unknown-linux-gnu";
const CROSS: &str = "wasm32-unknown-unknown";

struct Fixture {
    sysroot: PathBuf,
    library: PathBuf,
    nested: PathBuf,
    selected_link: PathBuf,
    second_target: PathBuf,
    ignored_target: PathBuf,
    ledger_target: PathBuf,
}

impl Fixture {
    fn new(root: &Path) -> Result<Self> {
        let sysroot = root.join("sysroot");
        let rustlib = sysroot.join("lib/rustlib");
        let host = rustlib.join(HOST).join("lib");
        let nested = host.join("nested");
        fs::create_dir_all(nested.join("empty"))?;
        let library = host.join("libstd.rlib");
        fs::write(&library, b"aaaa")?;
        fs::hard_link(&library, host.join("hardlink.rlib"))?;
        fs::write(
            host.join(OsString::from_vec(b"nonunicode-\xff.rlib".to_vec())),
            b"raw name",
        )?;
        let cross = rustlib.join(CROSS).join("lib");
        fs::create_dir_all(&cross)?;
        fs::write(cross.join("libstd.rlib"), b"cross")?;
        for target in [HOST, CROSS] {
            fs::write(
                rustlib.join(format!("manifest-rust-std-{target}")),
                b"installed",
            )?;
        }
        let custom = rustlib.join("custom");
        fs::create_dir(&custom)?;
        fs::write(custom.join("extension"), b"extension")?;
        // Negative followed lookup, not just absence of a directory entry:
        // the ledger can become present without changing rustlib membership.
        let ledger_target = root.join("ledger-target");
        symlink(&ledger_target, rustlib.join("manifest-rust-std-custom"))?;
        let first = root.join("first");
        let second_target = root.join("second");
        fs::write(&first, b"same external bytes")?;
        fs::write(&second_target, b"same external bytes")?;
        let selected_link = sysroot.join("lib/selected.so");
        symlink(&first, &selected_link)?;
        let ignored_target = root.join("ignored-target");
        fs::create_dir(&ignored_target)?;
        symlink(&ignored_target, nested.join("ignored-link"))?;
        fs::create_dir(sysroot.join("bin"))?;
        fs::copy("/bin/true", sysroot.join("bin/rustc"))?;
        Ok(Self {
            sysroot,
            library,
            nested,
            selected_link,
            second_target,
            ignored_target,
            ledger_target,
        })
    }

    fn packager(&self, target: &str) -> RustToolchainPackager {
        fixture_rust_toolchain(&self.sysroot, HOST, target, self.sysroot.join("bin/rustc"))
    }
}

fn fresh(packager: &RustToolchainPackager) -> Result<PreparedTree> {
    let mut builder = packager.base_builder(packager.installation_alias().as_deref());
    packager.add_libraries(
        RustToolchainScope::Compiler,
        &packager.target,
        &mut builder,
        |_, _| {},
    )?;
    builder.into_native_mapping()?.prepare()
}

fn compose(layers: &[PreparedTree], bind_hardlinks: bool) -> Result<TreeManifest> {
    let mut recipe = TreeRecipe::union(
        TreeMetadata::COMPILER_DIRECTORY,
        layers.iter().map(PreparedTree::id),
    );
    if bind_hardlinks {
        recipe.capture_hardlinks(layers)?;
    }
    recipe.compose_prepared(layers)
}

fn layer_ids(layers: &[PreparedTree]) -> Vec<crate::build_runtime::TreeId> {
    layers.iter().map(PreparedTree::id).collect()
}

fn no_capture(_: MappedTree) -> Result<PreparedTree> {
    bail!("warm installed tree unexpectedly reconstructed its inventory")
}

#[test]
fn installed_rust_tree_reuses_across_private_executors_and_invalidates_changes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let fixtures = (0..7)
        .map(|index| Fixture::new(&root.join(index.to_string())))
        .collect::<Result<Vec<_>>>()?;
    // One maturity window for all independent mutation cases.
    std::thread::sleep(Duration::from_secs(4));
    let store = Arc::new(ProbeStore::default());
    let scope = ContentId::of(b"installed-tree-test");
    let (writer, writer_thread) = test_transport(scope, Arc::clone(&store))?;
    let (reader, reader_thread) = test_transport(scope, store)?;
    let writer = ProbeMemo::shared(writer);
    let reader = ProbeMemo::shared(reader);
    let mut original = Vec::new();
    for fixture in &fixtures {
        let packager = fixture.packager(HOST);
        let (cold, _) = packager.memo_libraries(
            RustToolchainScope::Compiler,
            packager.installation_alias().as_deref(),
            &writer,
            MappedTree::prepare,
        )?;
        let (warm, _) = packager.memo_libraries(
            RustToolchainScope::Compiler,
            packager.installation_alias().as_deref(),
            &reader,
            no_capture,
        )?;
        assert_eq!(layer_ids(&cold), layer_ids(&warm));
        assert_eq!(compose(&cold, false)?, *fresh(&packager)?.manifest());
        assert_eq!(compose(&cold, true)?, compose(&warm, true)?);
        original.push(cold[0].id());
    }

    // Same-size rewrite with original mtime; ctime still invalidates.
    let modified = fs::metadata(&fixtures[0].library)?.modified()?;
    fs::write(&fixtures[0].library, b"bbbb")?;
    fs::File::open(&fixtures[0].library)?
        .set_times(std::fs::FileTimes::new().set_modified(modified))?;
    fs::write(fixtures[1].nested.join("empty/new.rlib"), b"new file")?;
    fs::remove_file(fixtures[2].library.clone())?;
    fs::remove_file(&fixtures[3].selected_link)?;
    symlink(&fixtures[3].second_target, &fixtures[3].selected_link)?;
    fs::write(
        &fixtures[4].ledger_target,
        b"now classified as an installed target",
    )?;
    fs::remove_dir(&fixtures[5].ignored_target)?;
    fs::write(&fixtures[5].ignored_target, b"now a selected file")?;
    fs::set_permissions(&fixtures[6].library, std::fs::Permissions::from_mode(0o755))?;

    for (fixture, previous) in fixtures.iter().zip(original) {
        let packager = fixture.packager(HOST);
        let captures = AtomicUsize::new(0);
        let (actual, _) = packager.memo_libraries(
            RustToolchainScope::Compiler,
            packager.installation_alias().as_deref(),
            &reader,
            |mapping| {
                captures.fetch_add(1, Ordering::Relaxed);
                mapping.prepare()
            },
        )?;
        assert_eq!(captures.load(Ordering::Relaxed), 1);
        assert_ne!(previous, actual[0].id());
        assert_eq!(compose(&actual, false)?, *fresh(&packager)?.manifest());
    }
    drop(writer);
    drop(reader);
    writer_thread.join().expect("writer broker panicked")?;
    reader_thread.join().expect("reader broker panicked")?;
    Ok(())
}

#[test]
fn installed_rust_tree_matches_complete_inventory_for_target_and_explicit_aliases() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let fixture = Fixture::new(&temp.path().canonicalize()?)?;
    let alias = temp.path().join("additional-alias");
    symlink(&fixture.library, &alias)?;
    let ledger = fixture.sysroot.join("lib/rustlib/components");
    fs::write(&ledger, b"explicitly selected ledger")?;
    std::thread::sleep(Duration::from_secs(4));
    let memo = ProbeMemo::default();
    for canonical in [true, false] {
        for target in [HOST, CROSS] {
            let make = || {
                let mut packager = fixture.packager(target);
                packager.canonical = canonical;
                packager.declared_inputs =
                    vec![fixture.library.clone(), alias.clone(), ledger.clone()];
                packager
            };
            let packager = make();
            let (installed, files) = packager.memo_libraries(
                RustToolchainScope::Compiler,
                packager.installation_alias().as_deref(),
                &memo,
                MappedTree::prepare,
            )?;
            let runtime = packager
                .runtime_builder(
                    RustToolchainScope::Compiler,
                    None,
                    packager.installation_alias().as_deref(),
                    Some((&installed, &files)),
                )?
                .into_native_toolchain()?
                .mapping
                .prepare()?;
            for tree in &installed {
                tree.validate_installation_overlap(&runtime)?;
            }
            let mut layers = installed;
            layers.push(runtime);
            let split = compose(&layers, false)?;
            let complete = make()
                .package_builder(RustToolchainScope::Compiler, None)?
                .into_native_toolchain()?
                .mapping
                .prepare()?;
            assert_eq!(split.id()?, complete.id());
            assert_eq!(&split, complete.manifest());
            assert_eq!(compose(&layers, true)?, compose(&[complete], true)?);
            let logical = |path: &str| -> Result<TreePath> {
                let path = if canonical {
                    Path::new("rust").join(path)
                } else {
                    fixture.sysroot.strip_prefix("/")?.join(path)
                };
                TreePath::new(path.as_os_str().as_encoded_bytes().to_vec())
            };
            let cross = logical(&format!("lib/rustlib/{CROSS}/lib/libstd.rlib"))?;
            assert_eq!(split.entries.contains_key(&cross), target == CROSS);
            assert!(matches!(
                split.entries.get(&logical("lib/rustlib/components")?),
                Some(TreeEntry::File { .. })
            ));
        }
    }
    Ok(())
}

#[test]
fn installed_rust_tree_shares_host_inventory_across_targets() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let fixture = Fixture::new(&temp.path().canonicalize()?)?;
    std::thread::sleep(Duration::from_secs(4));
    let memo = ProbeMemo::default();
    let host = fixture.packager(HOST);
    let cross = fixture.packager(CROSS);
    let (host_tree, _) = host.memo_libraries(
        RustToolchainScope::Compiler,
        None,
        &memo,
        MappedTree::prepare,
    )?;
    let host_lib = TreePath::new(format!("rust/lib/rustlib/{HOST}/lib/libstd.rlib").into_bytes())?;
    let cross_lib =
        TreePath::new(format!("rust/lib/rustlib/{CROSS}/lib/libstd.rlib").into_bytes())?;
    let captures = AtomicUsize::new(0);
    let (cross_tree, _) =
        cross.memo_libraries(RustToolchainScope::Compiler, None, &memo, |mapping| {
            let tree = mapping.prepare()?;
            assert!(!tree.manifest().entries.contains_key(&host_lib));
            assert!(tree.manifest().entries.contains_key(&cross_lib));
            captures.fetch_add(1, Ordering::Relaxed);
            Ok(tree)
        })?;
    assert_eq!(captures.load(Ordering::Relaxed), 1);
    assert_eq!(cross_tree.len(), 2);
    assert_eq!(host_tree.len(), 1);
    assert_eq!(host_tree[0].id(), cross_tree[0].id());
    assert_eq!(compose(&cross_tree, false)?, *fresh(&cross)?.manifest());
    assert_eq!(compose(&host_tree, false)?, *fresh(&host)?.manifest());

    // Warm concurrent callers must reconstruct neither selected inventory.
    std::thread::scope(|scope| -> Result<()> {
        let callers = [&host, &cross, &host, &cross].map(|packager| {
            let memo = &memo;
            scope.spawn(move || {
                packager
                    .memo_libraries(RustToolchainScope::Compiler, None, memo, no_capture)
                    .map(|(trees, _)| layer_ids(&trees))
            })
        });
        for (caller, expected) in callers.into_iter().zip([
            layer_ids(&host_tree),
            layer_ids(&cross_tree),
            layer_ids(&host_tree),
            layer_ids(&cross_tree),
        ]) {
            assert_eq!(
                caller.join().expect("concurrent caller panicked")?,
                expected
            );
        }
        Ok(())
    })?;
    fs::write(
        fixture
            .sysroot
            .join(format!("lib/rustlib/{CROSS}/lib/libstd.rlib")),
        b"updated cross",
    )?;
    let (host_again, _) =
        host.memo_libraries(RustToolchainScope::Compiler, None, &memo, no_capture)?;
    assert_eq!(layer_ids(&host_again), layer_ids(&host_tree));
    let (updated, _) = cross.memo_libraries(
        RustToolchainScope::Compiler,
        None,
        &memo,
        MappedTree::prepare,
    )?;
    assert_eq!(updated[0].id(), cross_tree[0].id());
    assert_ne!(updated[1].id(), cross_tree[1].id());
    assert_eq!(compose(&updated, false)?, *fresh(&cross)?.manifest());
    Ok(())
}

#[test]
fn installed_rust_tree_rechecks_freshly_selected_overlap() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let fixture = Fixture::new(&temp.path().canonicalize()?)?;
    std::thread::sleep(Duration::from_secs(4));
    let mut packager = fixture.packager(HOST);
    packager.declared_inputs = vec![fixture.library.clone()];
    let (installed, files) = packager.memo_libraries(
        RustToolchainScope::Compiler,
        None,
        &ProbeMemo::default(),
        MappedTree::prepare,
    )?;
    fs::write(&fixture.library, b"bbbb")?;
    let runtime = packager
        .runtime_builder(
            RustToolchainScope::Compiler,
            None,
            None,
            Some((&installed, &files)),
        )?
        .into_native_toolchain()?
        .mapping
        .prepare()?;
    assert!(
        installed
            .iter()
            .any(|tree| tree.validate_installation_overlap(&runtime).is_err())
    );
    Ok(())
}

#[test]
fn installed_rust_tree_retains_large_inventory_in_managed_cas() -> Result<()> {
    use crate::build_runtime::BlobRef;
    use std::io::Read as _;

    let temp = tempfile::tempdir()?;
    let fixture = Fixture::new(&temp.path().canonicalize()?.join("fixture"))?;
    let mut directory = fixture.nested.clone();
    for letter in ['a', 'b', 'c', 'd'] {
        directory.push(letter.to_string().repeat(200));
    }
    fs::create_dir_all(&directory)?;
    for index in 0..1024_u32 {
        fs::write(
            directory.join(format!("lib{index}.rlib")),
            index.to_le_bytes(),
        )?;
    }
    let store = NativeStore::open(&temp.path().join("store"))?;
    let probes = Arc::new(ProbeStore::with_store(Some(store.clone())));
    let scope = ContentId::of(b"large installed inventory");
    let (writer, writer_thread) = test_transport(scope, Arc::clone(&probes))?;
    let (reader, reader_thread) = test_transport(scope, probes)?;
    let writer = ProbeMemo::shared(writer);
    let reader = ProbeMemo::shared(reader);
    let packager = fixture.packager(HOST);
    std::thread::sleep(Duration::from_secs(4));

    let (cold, _) = packager.memo_libraries(
        RustToolchainScope::Compiler,
        None,
        &writer,
        MappedTree::prepare,
    )?;
    drop(writer);
    writer_thread.join().expect("writer broker panicked")?;
    let (warm, _) =
        packager.memo_libraries(RustToolchainScope::Compiler, None, &reader, no_capture)?;
    assert_eq!(layer_ids(&cold), layer_ids(&warm));
    assert_eq!(compose(&warm, false)?, *fresh(&packager)?.manifest());

    // Establish the exact retention root of this oversized observation,
    // then evict it through the ordinary CAS path. A stale inline marker
    // must not be sufficient to reuse the installation.
    let key = packager.installed_key(RustToolchainScope::Compiler, None, None)?;
    let retained = reader.artifact(key, |offer| {
        let Offer::Retained(Some(candidate)) = offer else {
            bail!("oversized installed inventory was not retained");
        };
        let record = candidate.decode::<Record>(&mut || Ok(()))?;
        assert!(record.inline().is_none());
        let mut bytes = Vec::new();
        probe_artifact::encode(&record)?.read_to_end(&mut bytes)?;
        let blob = BlobRef {
            id: ContentId::of(&bytes),
            size: bytes.len() as u64,
        };
        Ok((
            NativeStore::blob_retention_manifest(blob)?.id()?,
            ArtifactUpdate::Keep,
        ))
    })?;
    store.evict_tree(retained)?;
    assert!(store.lookup_tree(retained)?.is_none());
    let captures = AtomicUsize::new(0);
    let (recovered, _) =
        packager.memo_libraries(RustToolchainScope::Compiler, None, &reader, |mapping| {
            captures.fetch_add(1, Ordering::Relaxed);
            mapping.prepare()
        })?;
    assert_eq!(captures.load(Ordering::Relaxed), 1);
    assert_eq!(layer_ids(&cold), layer_ids(&recovered));
    let (warm, _) =
        packager.memo_libraries(RustToolchainScope::Compiler, None, &reader, no_capture)?;
    assert_eq!(layer_ids(&recovered), layer_ids(&warm));
    drop(reader);
    reader_thread.join().expect("reader broker panicked")?;
    Ok(())
}

/// Compare the real shared-memo path against a fresh executor performing
/// the same installation selection with the existing descriptor digest memo.
/// The actual installed host/cross libraries, not synthetic bytes, are used.
#[test]
#[ignore = "benchmarks the installed Rust host and cross toolchains"]
fn installed_rust_tree_real_toolchain_benchmark() -> Result<()> {
    let rustc = |args: &[&str]| -> Result<String> {
        let output = process::Command::new("rustc").args(args).output()?;
        anyhow::ensure!(output.status.success(), "rustc query failed");
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    };
    let sysroot = PathBuf::from(rustc(&["--print", "sysroot"])?).canonicalize()?;
    let version = rustc(&["-vV"])?;
    let host = version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .context("missing rustc host")?;
    let rustlib = sysroot.join("lib/rustlib");
    let mut targets = vec![host.to_owned()];
    let mut cross = fs::read_dir(&rustlib)?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            (name != host
                && entry.path().is_dir()
                && rustlib.join(format!("manifest-rust-std-{name}")).is_file())
            .then_some(name)
        })
        .collect::<Vec<_>>();
    cross.sort();
    targets.extend(cross.iter().take(1).cloned());
    anyhow::ensure!(
        targets.len() > 1,
        "install at least one cross target for the qualification benchmark"
    );
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let mounted_root = temp.path().canonicalize()?.join("managed-installation");
    fs::create_dir(&mounted_root)?;
    let provisioning = Instant::now();
    let lease = store.capture_tree(&sysroot)?;
    let mount = InstallationMount::new(lease, &mounted_root, false)?;
    let installed_targets = std::iter::once(host.to_owned()).chain(cross).collect();
    let probes = Arc::new(
        ProbeStore::with_store(Some(store))
            .with_installations(Installations::fixture(mount, installed_targets)?),
    );
    eprintln!(
        "installed-toolchain benchmark: mounted generation provisioned in {:?}",
        provisioning.elapsed()
    );
    let (transport, thread) =
        test_transport(ContentId::of(b"real-installed-tree"), probes.clone())?;
    let descriptor_count = Arc::new(AtomicUsize::new(0));
    let cache = benchmark_cache(transport.digest_provider(), Arc::clone(&descriptor_count));
    let memo = ProbeMemo::shared(transport.clone());
    for target in targets {
        let baseline =
            benchmark_mutable(&sysroot, host, &target, &memo, &cache, &descriptor_count)?;
        benchmark_managed(
            &mounted_root,
            host,
            &target,
            &transport,
            &cache,
            &descriptor_count,
            &baseline,
        )?;
        benchmark_concurrent(&mounted_root, host, &target, &probes, &baseline)?;
    }
    drop(memo);
    drop(cache);
    drop(transport);
    thread.join().expect("benchmark broker panicked")?;
    Ok(())
}

fn benchmark_cache(
    provider: crate::build_runtime::DescriptorDigestProvider,
    descriptor_count: Arc<AtomicUsize>,
) -> impl Fn() -> SourceDigestCache {
    move || {
        let provider = Arc::clone(&provider);
        let count = Arc::clone(&descriptor_count);
        SourceDigestCache::new(NonZeroUsize::new(32768).unwrap()).with_descriptor_provider(Some(
            Arc::new(move |files, resolve| {
                count.fetch_add(files.len(), Ordering::Relaxed);
                provider(files, resolve)
            }),
        ))
    }
}

fn benchmark_concurrent(
    mounted_root: &Path,
    host: &str,
    target: &str,
    probes: &Arc<ProbeStore>,
    baseline: &TreeManifest,
) -> Result<()> {
    let mut samples = std::thread::scope(|scope| -> Result<Vec<Duration>> {
        let callers = (0..4)
            .map(|_| {
                let probes = Arc::clone(probes);
                scope.spawn(move || {
                    let (transport, broker) =
                        test_transport(ContentId::of(b"real-installed-tree"), probes)?;
                    let descriptors = Arc::new(AtomicUsize::new(0));
                    let cache =
                        benchmark_cache(transport.digest_provider(), Arc::clone(&descriptors));
                    let result = benchmark_managed(
                        mounted_root,
                        host,
                        target,
                        &transport,
                        &cache,
                        &descriptors,
                        baseline,
                    );
                    drop(cache);
                    drop(transport);
                    broker.join().expect("benchmark broker panicked")?;
                    result
                })
            })
            .collect::<Vec<_>>();
        let mut samples = Vec::new();
        for caller in callers {
            samples.extend(caller.join().expect("benchmark caller panicked")?);
        }
        Ok(samples)
    })?;
    samples.sort_unstable();
    let mean = samples.iter().sum::<Duration>() / u32::try_from(samples.len())?;
    let p95 = samples[samples.len() * 95 / 100 - 1];
    eprintln!(
        "concurrent managed-installation benchmark: target={target} callers=4 actions={} mean={mean:?} p95={p95:?}",
        samples.len()
    );
    Ok(())
}

fn benchmark_mutable(
    sysroot: &Path,
    host: &str,
    target: &str,
    memo: &ProbeMemo,
    cache: &impl Fn() -> SourceDigestCache,
    descriptor_count: &AtomicUsize,
) -> Result<TreeManifest> {
    let packager = || {
        let mut packager = fixture_rust_toolchain(sysroot, host, target, sysroot.join("bin/rustc"));
        // Modern closed compiler actions preserve virtual source paths.
        packager.virtual_source_locations = true;
        packager
    };
    let scope = RustToolchainScope::Compiler;
    let prepare = |warm: bool| -> Result<(TreeManifest, Duration)> {
        let packager = packager();
        let alias = packager.installation_alias();
        let digests = cache();
        let library_start = Instant::now();
        let before = descriptor_count.load(Ordering::Relaxed);
        let (mut installed, files) =
            packager.memo_libraries(scope, alias.as_deref(), memo, |mapping| {
                if warm {
                    no_capture(mapping)
                } else {
                    mapping.prepare_with_cache(&digests, None)
                }
            })?;
        let library_time = library_start.elapsed();
        if warm {
            assert_eq!(
                descriptor_count.load(Ordering::Relaxed),
                before,
                "warm installation layer performed descriptor IPC"
            );
        }
        let runtime = packager
            .runtime_builder(scope, None, alias.as_deref(), Some((&installed, &files)))?
            .into_native_toolchain()?
            .mapping
            .prepare_with_cache(&digests, None)?;
        for tree in &installed {
            tree.validate_installation_overlap(&runtime)?;
        }
        installed.push(runtime);
        Ok((compose(&installed, true)?, library_time))
    };
    let start = Instant::now();
    let (cold_manifest, cold_library) = prepare(false)?;
    let cold = start.elapsed();
    descriptor_count.store(0, Ordering::Relaxed);
    let start = Instant::now();
    for _ in 0..5 {
        let baseline = packager()
            .package_builder(scope, None)?
            .into_native_toolchain()?
            .mapping
            .prepare_with_cache(&cache(), None)?;
        assert_eq!(compose(&[baseline], true)?, cold_manifest);
    }
    let baseline = start.elapsed() / 5;
    let baseline_descriptors = descriptor_count.swap(0, Ordering::Relaxed) / 5;
    let start = Instant::now();
    let mut warm_library = Duration::ZERO;
    for _ in 0..20 {
        let (warm, library_time) = prepare(true)?;
        assert_eq!(warm, cold_manifest);
        warm_library += library_time;
    }
    let warm = start.elapsed() / 20;
    let warm_descriptors = descriptor_count.swap(0, Ordering::Relaxed) / 20;
    eprintln!(
        "installed-toolchain benchmark: target={target} entries={} cold={cold:?} baseline={baseline:?} warm={warm:?} cold_libraries={cold_library:?} warm_libraries={:?} baseline_descriptors={baseline_descriptors} warm_descriptors={warm_descriptors} warm_library_descriptors=0",
        cold_manifest.entries.len(),
        warm_library / 20
    );

    Ok(cold_manifest)
}

fn benchmark_managed(
    mounted_root: &Path,
    host: &str,
    target: &str,
    transport: &MemoTransport,
    cache: &impl Fn() -> SourceDigestCache,
    descriptor_count: &AtomicUsize,
    cold_manifest: &TreeManifest,
) -> Result<Vec<Duration>> {
    let scope = RustToolchainScope::Compiler;
    // A private executor obtains a fresh generation proof on each
    // request. Count the complete toolchain closure, not just the
    // metadata selection after an already-decoded proof.
    let mut managed_times = Vec::new();
    let mut managed_library = Duration::ZERO;
    let mut managed_library_descriptors = 0;
    for _ in 0..20 {
        let start = Instant::now();
        let descriptor = std::fs::File::open(mounted_root)?;
        let proof = transport
            .installation(&descriptor)?
            .context("missing real installation proof")?;
        let root = VerifiedRoot::new(mounted_root.to_owned(), descriptor, proof)?;
        let mut packager =
            fixture_rust_toolchain(mounted_root, host, target, mounted_root.join("bin/rustc"));
        packager.virtual_source_locations = true;
        let digests = cache();
        let before = descriptor_count.load(Ordering::Relaxed);
        let mut installed = packager.managed_libraries(scope, None, &root, |mapping| {
            mapping.prepare_with_cache(&digests, None)
        })?;
        managed_library_descriptors += descriptor_count.load(Ordering::Relaxed) - before;
        managed_library += start.elapsed();
        let builder = packager.runtime_builder(scope, None, None, None)?;
        root.prefetch(builder.reference_sources())?;
        let runtime = builder
            .into_native_toolchain_with(|file, mapping, destination| {
                root.add_reference(file, mapping, destination)
            })?
            .mapping
            .prepare_with_cache(&digests, None)?;
        root.validate()?;
        for tree in &installed {
            tree.validate_installation_overlap(&runtime)?;
        }
        installed.push(runtime);
        let composed = compose(&installed, true)?;
        managed_times.push(start.elapsed());
        assert_eq!(
            &composed, cold_manifest,
            "managed toolchain changed the selected closure"
        );
    }
    let managed_descriptors = descriptor_count.swap(0, Ordering::Relaxed) / managed_times.len();
    managed_times.sort_unstable();
    let managed_mean = managed_times.iter().sum::<Duration>() / 20;
    let p95 = managed_times[18];
    eprintln!(
        "managed-installation benchmark: target={target} mean={managed_mean:?} p95={p95:?} warm_libraries={:?} warm_descriptors={managed_descriptors} warm_library_descriptors={}",
        managed_library / 20,
        managed_library_descriptors / 20,
    );
    assert_eq!(
        managed_library_descriptors, 0,
        "ordinary managed installation libraries performed digest descriptor IPC"
    );
    Ok(managed_times)
}

#[test]
fn managed_generation_selects_exact_cas_libraries_and_rejects_unregistered_roots() -> Result<()> {
    use crate::build_runtime::Eviction;

    let temp = tempfile::tempdir()?;
    let fixture = Fixture::new(&temp.path().canonicalize()?)?;
    // Exercise byte-prefix ordering, symlink resolution and shared inode
    // identity across independently selected target/runtime layers.
    for name in ["custom-extra", "custom0"] {
        let extension = fixture.sysroot.join("lib/rustlib").join(name);
        fs::create_dir(&extension)?;
        fs::write(extension.join("value"), name.as_bytes())?;
    }
    fs::create_dir(fixture.sysroot.join("lib/rustlib/empty-extension"))?;
    // The generation index does not transport this ignored source tree.
    // An explicitly selected deep input can still be resolved exactly.
    let deep = fixture.sysroot.join("lib/rustlib/src/extra/deeper");
    fs::create_dir_all(deep.join("a"))?;
    fs::write(deep.join("a/value"), b"deep file")?;
    fs::write(deep.join("a-extra"), b"prefix neighbor")?;
    fs::write(deep.join("a0"), b"next neighbor")?;
    fs::hard_link(deep.join("a/value"), deep.join("alias"))?;
    // Original package components lack the generated Rustup ledger. The
    // recipe, not a filename heuristic, identifies the selected cross std.
    let cross_ledger = fixture
        .sysroot
        .join(format!("lib/rustlib/manifest-rust-std-{CROSS}"));
    let ledger_bytes = fs::read(&cross_ledger)?;
    fs::remove_file(&cross_ledger)?;
    let mounted_root = temp.path().canonicalize()?.join("mounted");
    fs::create_dir(&mounted_root)?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let lease = store.capture_tree(&fixture.sysroot)?;
    fs::write(&cross_ledger, ledger_bytes)?;
    let generation = lease.id();
    let mount = InstallationMount::new(lease, &mounted_root, false)?;
    let probes = Arc::new(
        ProbeStore::with_store(Some(store.clone())).with_installations(Installations::fixture(
            mount,
            BTreeSet::from([HOST.into(), CROSS.into()]),
        )?),
    );
    let (transport, broker) = test_transport(ContentId::of(b"installation-proof"), probes.clone())?;
    assert!(
        transport
            .installation(&std::fs::File::open(&fixture.sysroot)?)?
            .is_none()
    );
    let descriptor = std::fs::File::open(&mounted_root)?;
    let proof = transport
        .installation(&descriptor)?
        .context("missing live mount proof")?;
    let root = VerifiedRoot::new(mounted_root.clone(), descriptor, proof)?;
    assert_managed_selection(&root, &fixture, &mounted_root)?;
    assert_deep_installation_lookup(&root)?;

    assert!(fs::write(mounted_root.join("lib/illegal-write"), b"no").is_err());
    assert!(matches!(store.evict_tree(generation)?, Eviction::Pinned));

    // An existing but unrelated CAS blob is not part of this generation.
    // Request it last: a rejected exchange retires the memo connection.
    let unrelated = store.stage(&b"unrelated CAS content"[..])?;
    let blob = unrelated.reference();
    let unrelated_tree = store.publish_tree_pinned(
        &NativeStore::blob_retention_manifest(blob)?,
        vec![unrelated],
    )?;
    let (other, other_broker) =
        test_transport(ContentId::of(b"installation-proof"), probes.clone())?;
    let other_proof = other
        .installation(&std::fs::File::open(&mounted_root)?)?
        .context("missing generation proof")?;
    assert!((other_proof.libraries)(&[unrelated_tree.id()]).is_err());
    drop(other_proof);
    drop(other);
    other_broker.join().expect("installation broker panicked")?;
    assert!(root.proof.provider.open(blob).is_err());

    // Drop the transport and its providers before joining the broker.
    drop(root);
    drop(transport);
    broker.join().expect("installation broker panicked")?;
    drop(probes);
    assert!(matches!(
        store.evict_tree(generation)?,
        Eviction::Removed { .. }
    ));
    Ok(())
}

fn assert_deep_installation_lookup(root: &VerifiedRoot) -> Result<()> {
    let path = Path::new("lib/rustlib/src/extra/deeper");
    let relative = path.as_os_str().as_encoded_bytes();
    let value = root.path().join(path).join("a/value");
    let alias = root.path().join(path).join("alias");
    let missing = root.path().join(path).join("absent");
    root.prefetch([value.as_path(), alias.as_path(), missing.as_path()].into_iter())?;
    let children = root.children(relative)?;
    let names = children.keys().map(TreePath::as_bytes).collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            b"lib/rustlib/src/extra/deeper/a".as_slice(),
            b"lib/rustlib/src/extra/deeper/a-extra",
            b"lib/rustlib/src/extra/deeper/a0",
            b"lib/rustlib/src/extra/deeper/alias",
        ]
    );
    let descendants = root.descendants(relative)?;
    assert_eq!(descendants.len(), 5);
    assert!(
        root.entry(b"lib/rustlib/src/extra/deeper/absent")?
            .is_none()
    );
    let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
    assert!(root.add_reference(&value, &mut mapping, TreePath::new(b"value".to_vec())?)?);
    assert!(root.add_reference(&alias, &mut mapping, TreePath::new(b"alias".to_vec())?)?);
    let prepared = mapping.prepare()?;
    assert!(
        prepared
            .referenced_blobs()
            .any(|blob| blob.id == ContentId::of(b"deep file"))
    );
    assert!(
        compose(&[prepared], true)?
            .entries
            .values()
            .any(|entry| matches!(entry, TreeEntry::Hardlink(_)))
    );
    Ok(())
}

fn assert_managed_selection(
    root: &VerifiedRoot,
    fixture: &Fixture,
    mounted_root: &Path,
) -> Result<()> {
    use std::io::Read as _;
    let cross_id = root
        .proof
        .index
        .libraries
        .get(format!("lib/rustlib/{CROSS}").as_bytes())
        .context("missing precomputed cross component")?
        .tree
        .context("missing cross library tree")?;
    let host_id = root
        .proof
        .index
        .libraries
        .get(format!("lib/rustlib/{HOST}").as_bytes())
        .context("missing precomputed host component")?
        .tree
        .context("missing host library tree")?;
    let mut previous_common: Option<Vec<crate::build_runtime::TreeId>> = None;
    for target in [HOST, CROSS] {
        let packager =
            fixture_rust_toolchain(mounted_root, HOST, target, mounted_root.join("bin/rustc"));
        let selected = packager.managed_libraries(
            RustToolchainScope::Compiler,
            None,
            root,
            MappedTree::prepare,
        )?;
        let ordinary = fresh(&fixture.packager(target))?;
        assert_eq!(compose(&selected, false)?, *ordinary.manifest());
        assert_eq!(compose(&selected, true)?, compose(&[ordinary], true)?);
        let ids = layer_ids(&selected);
        assert!(
            ids.contains(&host_id),
            "host component tree not reused directly"
        );
        if let Some(previous) = &previous_common {
            assert!(
                ids.starts_with(previous),
                "common component identities changed"
            );
            assert!(ids.contains(&cross_id));
        } else {
            assert!(!ids.contains(&cross_id));
            previous_common = Some(ids);
        }
        let blob = selected[0]
            .referenced_blobs()
            .find(|blob| blob.id == ContentId::of(b"aaaa"))
            .context("missing installed file reference")?;
        assert!(selected[0].open_local_source(blob.id).is_err());
        let mut bytes = Vec::new();
        selected[0].open_blob(blob.id)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"aaaa");
        // External dependency selection still runs through ordinary discovery.
        let runtime = packager
            .runtime_builder(RustToolchainScope::Compiler, None, None, None)?
            .into_native_toolchain_with(|file, mapping, destination| {
                root.add_reference(file, mapping, destination)
            })?
            .mapping
            .prepare()?;
        for layer in &selected {
            layer.validate_installation_overlap(&runtime)?;
        }
        let mut all = selected;
        all.push(runtime);
        let complete = fixture
            .packager(target)
            .package_builder(RustToolchainScope::Compiler, None)?
            .into_native_toolchain()?
            .mapping
            .prepare()?;
        assert_eq!(compose(&all, true)?, compose(&[complete], true)?);
    }
    assert_literal_selection(root, mounted_root)
}

fn assert_literal_selection(root: &VerifiedRoot, mounted_root: &Path) -> Result<()> {
    // Literal roots retain their actual coordinates using metadata
    // relocation of the same selected component trees. The cross action
    // also includes the host, so the ordinary oracle needs no ledger.
    let mut literal =
        fixture_rust_toolchain(mounted_root, HOST, CROSS, mounted_root.join("bin/rustc"));
    literal.canonical = false;
    let selected = literal.managed_libraries(
        RustToolchainScope::Compiler,
        None,
        root,
        MappedTree::prepare,
    )?;
    let ordinary = fresh(&literal)?;
    assert_eq!(compose(&selected, true)?, compose(&[ordinary], true)?);
    drop(selected);

    Ok(())
}
