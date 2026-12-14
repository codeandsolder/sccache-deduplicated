//! Discover native linker dependencies separately from codegen. All
//! discovered paths are represented in the immutable task input tree.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
pub(super) mod auxiliary;
mod closure;
pub(super) mod compile;
mod driver;
mod elf;
pub(super) mod relocation;

use crate::{
    build_runtime::{ContentId, MappedTree, PreparedTree, SourceDigestCache, TreeEntry, TreePath},
    compiler::rust_target::LinkTargetSpec,
    dist::{PathTransformer, pkg},
};

/// Rust's CLI flavor names describe hints for the target's linker family.
/// In particular the stable spelling "gcc" means a compiler driver even
/// when the target defaults to a direct linker, and does not disable LLD.
fn flavor_with_hints(base: &str, cc: Option<bool>, lld: Option<bool>) -> &str {
    let cc = cc.unwrap_or_else(|| base.ends_with("-cc"));
    let lld = lld.unwrap_or_else(|| base.contains("lld"));
    match (base.split('-').next(), cc, lld) {
        (Some("gnu"), true, true) => "gnu-lld-cc",
        (Some("gnu"), true, false) => "gnu-cc",
        (Some("gnu"), false, true) => "gnu-lld",
        (Some("gnu"), false, false) => "gnu",
        (Some("darwin"), true, true) => "darwin-lld-cc",
        (Some("darwin"), true, false) => "darwin-cc",
        (Some("darwin"), false, true) => "darwin-lld",
        (Some("darwin"), false, false) => "darwin",
        (Some("wasm"), true, _) => "wasm-lld-cc",
        (Some("wasm"), false, _) => "wasm-lld",
        (Some("unix"), true, _) => "unix-cc",
        (Some("unix"), false, _) => "unix",
        (Some("msvc"), _, true) => "msvc-lld",
        (Some("msvc"), _, false) => "msvc",
        _ => base,
    }
}

fn cli_linker_flavor<'a>(base: &'a str, cli: &str) -> &'a str {
    let (cc, lld) = match cli {
        "gcc" => (Some(true), None),
        "ld" => (Some(false), Some(false)),
        "ld.lld" | "ld64.lld" | "lld-link" | "wasm-ld" => (Some(false), Some(true)),
        "em" | "em-cc" => (Some(true), Some(true)),
        "bpf" => (None, None),
        "llbc" => return "llbc",
        "unix" | "unix-cc" => (Some(cli.ends_with("-cc")), None),
        _ => (Some(cli.ends_with("-cc")), Some(cli.contains("lld"))),
    };
    flavor_with_hints(base, cc, lld)
}

fn infer_linker_flavor<'a>(base: &'a str, name: &OsStr) -> &'a str {
    let Some(stem) = Path::new(name).file_stem().and_then(OsStr::to_str) else {
        return base;
    };
    let stem = stem
        .rsplit_once('-')
        .filter(|(_, suffix)| !suffix.is_empty() && suffix.chars().all(char::is_numeric))
        .map_or(stem, |(stem, _)| stem);
    let matches_suffix = |suffix: &str| {
        stem == suffix
            || stem
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('-'))
    };
    if stem == "llvm-bitcode-linker" {
        return "llbc";
    }
    let hints = if stem == "emcc"
        || ["gcc", "g++", "clang", "clang++"]
            .iter()
            .any(|suffix| matches_suffix(suffix))
    {
        (true, false)
    } else if matches_suffix("wasm-ld")
        || matches!(stem, "ld.lld" | "lld" | "rust-lld" | "lld-link")
    {
        (false, true)
    } else if matches_suffix("ld") || stem == "link" {
        (false, false)
    } else {
        return base;
    };
    flavor_with_hints(base, Some(hints.0), Some(hints.1))
}

fn default_linker(flavor: &str) -> &'static OsStr {
    OsStr::new(match flavor {
        "em-cc" => "emcc",
        "msvc" => "link.exe",
        "bpf" => "bpf-linker",
        "llbc" => "llvm-bitcode-linker",
        flavor if flavor.ends_with("-cc") => "cc",
        flavor if flavor.contains("lld") => "rust-lld",
        _ => "ld",
    })
}

fn selected_linker<'a>(
    options: &'a super::super::rust::NativeLinkDiscovery,
    spec: &'a LinkTargetSpec,
) -> Result<(&'a OsStr, &'a str)> {
    let base = spec
        .linker_flavor
        .as_deref()
        .context("target does not declare linker flavor")?;
    let flavor = options.flavor.as_deref().map_or_else(
        || {
            options
                .linker
                .as_deref()
                .map_or(base, |name| infer_linker_flavor(base, name))
        },
        |cli| cli_linker_flavor(base, cli),
    );
    let flavor = flavor_with_hints(flavor, None, options.lld);
    // A CLI linker/flavor pair takes precedence over the target's linker.
    // In particular a flavor-only override must use that flavor's default.
    let name = options
        .linker
        .as_deref()
        .or_else(|| {
            options
                .flavor
                .is_none()
                .then(|| spec.linker.as_deref().map(OsStr::new))
                .flatten()
        })
        .unwrap_or_else(|| default_linker(flavor));
    Ok((name, flavor))
}

#[test]
fn rust_linker_selection_respects_cli_flavors_and_target_family() -> Result<()> {
    use super::super::rust::NativeLinkDiscovery;

    for (base, cli, name, lld, expected_flavor, expected_name) in [
        ("gnu-lld-cc", Some("gcc"), None, None, "gnu-lld-cc", "cc"),
        (
            "gnu",
            Some("gcc"),
            Some("wrapper"),
            None,
            "gnu-cc",
            "wrapper",
        ),
        ("gnu-lld-cc", Some("ld"), None, None, "gnu", "ld"),
        ("gnu-cc", Some("ld.lld"), None, None, "gnu-lld", "rust-lld"),
        (
            "gnu-lld-cc",
            None,
            Some("aarch64-linux-gnu-gcc-14"),
            None,
            "gnu-cc",
            "aarch64-linux-gnu-gcc-14",
        ),
        // rustc uses file_stem, including on Unix: ld.lld has stem ld.
        ("gnu-cc", None, Some("ld.lld"), None, "gnu", "ld.lld"),
        (
            "gnu-cc",
            None,
            Some("ld.lld.exe"),
            None,
            "gnu-lld",
            "ld.lld.exe",
        ),
        ("gnu-lld-cc", Some("gcc"), None, Some(false), "gnu-cc", "cc"),
        ("msvc", Some("lld-link"), None, None, "msvc-lld", "rust-lld"),
        ("wasm-lld", Some("gcc"), None, None, "wasm-lld-cc", "cc"),
        ("darwin-lld", Some("gcc"), None, None, "darwin-lld-cc", "cc"),
    ] {
        let options = NativeLinkDiscovery {
            linker: name.map(Into::into),
            flavor: cli.map(Into::into),
            lld,
            ..NativeLinkDiscovery::default()
        };
        let spec = serde_json::from_value(serde_json::json!({"linker-flavor":base}))?;
        let (actual_name, actual_flavor) = selected_linker(&options, &spec)?;
        assert_eq!(actual_flavor, expected_flavor);
        assert_eq!(actual_name, OsStr::new(expected_name));
    }
    let spec = serde_json::from_value(
        serde_json::json!({"linker-flavor":"gnu-lld-cc","linker":"target-driver"}),
    )?;
    let options = NativeLinkDiscovery {
        flavor: Some("ld".into()),
        ..NativeLinkDiscovery::default()
    };
    assert_eq!(selected_linker(&options, &spec)?, (OsStr::new("ld"), "gnu"));
    Ok(())
}

#[test]
fn rust_target_and_alias_selection_are_shared_by_relay_and_captured_driver() -> Result<()> {
    use crate::config::{CompilerAlias, CompilerAliases};
    use std::{fs, os::unix::fs::PermissionsExt};
    let temp = tempfile::tempdir()?;
    let cwd = temp.path().canonicalize()?;
    let compiler = cwd.join("rustc");
    fs::write(
        &compiler,
        br#"#!/bin/sh
printf x >> queries
printf '%s' '{"linker-flavor":"gnu-lld","os":"linux","arch":"x86_64"}'
"#,
    )?;
    fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755))?;
    let alias = cwd.join("launcher");
    let linker = cwd.join("ld.lld");
    let bytes = b"#!/bin/sh\nprintf '%s\\n' 'LLD 23.1.4 (compatible with GNU linkers)'\n";
    fs::write(&alias, bytes)?;
    fs::write(&linker, bytes)?;
    fs::set_permissions(&linker, fs::Permissions::from_mode(0o755))?;
    let aliases = CompilerAliases(
        std::iter::once((
            alias.clone(),
            CompilerAlias {
                compiler: linker.clone(),
                blake3: blake3::hash(bytes).to_hex().to_string(),
            },
        ))
        .collect(),
    );
    let transformer = PathTransformer::new();
    let mut inputs = LinkInputs::new(compiler, cwd.clone(), Vec::new(), &transformer);
    let mut argument = OsString::from("-Clinker=");
    argument.push(alias);
    inputs.prepare_rust_target(
        &[argument.clone(), "-Clinker-flavor=ld.lld".into()],
        2,
        &aliases,
        None,
    )?;
    let capture = super::link_capture::CapturedInvocation {
        arguments: vec!["-o".into(), "program".into()],
        cwd: cwd.clone(),
        environment: BTreeMap::new(),
        responses: BTreeMap::new(),
        live: None,
        existing_paths: BTreeMap::new(),
    };
    for _ in 0..2 {
        assert_eq!(inputs.relay()?, Some(("ld.lld".into(), 2)));
        let plan = driver::DriverPlan::discover(&inputs, &capture, &BTreeSet::new())?;
        assert_eq!(plan.executable, linker);
        assert!(plan.tools.contains(&linker));
    }
    assert_eq!(fs::read(cwd.join("queries"))?, b"x");
    let builtin = LinkTargetSpec {
        linker: None,
        linker_flavor: Some("gnu-lld".into()),
        os: Some("linux".into()),
        arch: Some("x86_64".into()),
        ..LinkTargetSpec::default()
    };
    inputs.prepare_rust_target(
        &[argument, "-Clinker-flavor=ld.lld".into()],
        2,
        &aliases,
        Some(&builtin),
    )?;
    assert_eq!(inputs.relay()?, Some(("ld.lld".into(), 2)));
    assert_eq!(fs::read(cwd.join("queries"))?, b"x");

    Ok(())
}

#[test]
#[ignore = "requires installed GCC and Linux filesystem tracing"]
fn gcc_link_plugin_selection_reuses_captured_driver_plan() -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let cwd = scratch.path().canonicalize()?;
    let gcc = which::which("gcc")?;
    let environment = BTreeMap::from([
        (
            "PATH".into(),
            std::env::var_os("PATH").context("missing PATH")?,
        ),
        ("LC_ALL".into(), "C".into()),
    ]);
    let transformer = PathTransformer::new();
    // Rust has already selected GCC as the linker. The original Rust
    // compiler must never be invoked to determine GCC's installed plugin.
    let mut input = LinkInputs::new(
        cwd.join("unavailable-rustc"),
        cwd.clone(),
        environment.clone().into_iter().collect(),
        &transformer,
    );
    input.rust_target = Some(RustLinkTarget {
        name: gcc.into_os_string(),
        flavor: "gnu-cc".into(),
        native: true,
        expected: 1,
    });
    let object = cwd.join("worker.o");
    let generated = BTreeSet::from([object.clone()]);
    let mut capture = super::link_capture::CapturedInvocation {
        arguments: vec![
            "-fuse-ld=bfd".into(),
            object.into_os_string(),
            "-o".into(),
            "program".into(),
        ],
        cwd,
        environment,
        responses: BTreeMap::new(),
        live: None,
        existing_paths: BTreeMap::new(),
    };
    let plan = driver::DriverPlan::discover(&input, &capture, &generated)?;
    let mut closure =
        input.discover_link_closure(&plan, &capture, plan.search.clone(), &|path| {
            generated.contains(path)
        })?;
    assert_eq!(closure.plugins.len(), 1);
    let implicit = closure.plugins[0].clone();
    assert!(LinkInputs::relocatable_plugin_selection(&plan, &closure));
    // Repeated relocation checks consume the existing plan, even when
    // the original compiler cannot execute a query.
    assert!(LinkInputs::relocatable_plugin_selection(&plan, &closure));
    closure.plugins.push(implicit.clone());
    assert!(!LinkInputs::relocatable_plugin_selection(&plan, &closure));
    closure.plugins = vec!["/other/liblto_plugin.so".into()];
    assert!(!LinkInputs::relocatable_plugin_selection(&plan, &closure));

    // Explicit injection is not an implicit driver role, even for the
    // same DSO. Disabling GCC's own plugin leaves exactly this request.
    capture.arguments.extend([
        "-fno-use-linker-plugin".into(),
        "-Xlinker".into(),
        "-plugin".into(),
        "-Xlinker".into(),
        implicit.clone(),
    ]);
    let explicit = driver::DriverPlan::discover(&input, &capture, &generated)?;
    let closure =
        input.discover_link_closure(&explicit, &capture, explicit.search.clone(), &|path| {
            generated.contains(path)
        })?;
    assert_eq!(closure.plugins, [implicit]);
    assert!(!LinkInputs::relocatable_plugin_selection(
        &explicit, &closure
    ));
    assert!(!capture.cwd.join("program").exists());
    Ok(())
}

#[derive(Default, serde::Serialize)]
pub(super) struct LinkRecords {
    files: BTreeMap<TreePath, ContentId>,
    aliases: BTreeMap<TreePath, Vec<u8>>,
    implementations: BTreeMap<TreePath, ContentId>,
}

impl LinkRecords {
    pub(super) fn record_file(&mut self, path: TreePath, content: ContentId) -> Result<()> {
        if let Some(previous) = self.files.insert(path, content) {
            ensure!(previous == content, "conflicting selected linker input");
        }
        Ok(())
    }

    pub(super) fn record_alias(&mut self, path: TreePath, target: Vec<u8>) {
        self.aliases.insert(path, target);
    }

    fn record_tree(&mut self, tree: &PreparedTree) -> Result<()> {
        let manifest = tree.manifest();
        for (path, entry) in &manifest.entries {
            if path.as_bytes() == b"etc/ld.so.cache" {
                continue;
            }
            let content = match entry {
                TreeEntry::Directory(_) => continue,
                TreeEntry::Symlink { target, .. } => {
                    self.record_alias(path.clone(), target.clone());
                    continue;
                }
                TreeEntry::File { blob, .. } => blob.id,
                TreeEntry::Hardlink(target) => {
                    let Some(TreeEntry::File { blob, .. }) = manifest.entries.get(target) else {
                        anyhow::bail!("selected linker hardlink has no file");
                    };
                    blob.id
                }
            };
            self.record_file(path.clone(), content)?;
        }
        Ok(())
    }
}

fn selected_link_identity(
    mut records: LinkRecords,
    executable: &crate::build_runtime::BuildPath,
    tools: &PreparedTree,
    inputs: &PreparedTree,
    environment: &BTreeMap<OsString, OsString>,
) -> Result<ContentId> {
    records.record_tree(&tools)?;
    records.record_tree(&inputs)?;
    // Search variables select files and tools; the selected contents
    // above are their result identity. Other linker variables can
    // directly affect output (e.g. LD_RUN_PATH or emulation).
    let effective = environment
        .iter()
        .filter(|(name, _)| {
            super::super::c_driver_environment::link_caller_variable(name)
                && !matches!(
                    name.to_str(),
                    Some(
                        "PATH"
                            | "LIBRARY_PATH"
                            | "LD_LIBRARY_PATH"
                            | "COMPILER_PATH"
                            | "GCC_EXEC_PREFIX"
                    )
                )
        })
        .collect::<BTreeMap<_, _>>();
    Ok(ContentId(sccache_binary_codec::encoding().digest(
        b"selected-native-link-inputs-v1\0",
        &(executable, records, effective),
    )?))
}

pub(super) struct DirectDriverPlan {
    pub tools: pkg::NativeToolchain,
    pub inputs: MappedTree,
    pub outputs: auxiliary::AuxiliaryOutputs,
    pub linker_companions: auxiliary::AuxiliaryOutputs,
    pub links: bool,
    pub relative_root: Option<PathBuf>,
    pub independent_output_arguments: Option<Vec<OsString>>,
    projected_arguments: Option<Vec<OsString>>,
    pub environment: BTreeMap<OsString, OsString>,
    selected: Option<LinkRecords>,
}

pub(super) struct CapturedInputs {
    executable: crate::build_runtime::BuildPath,
    pub environment: BTreeMap<OsString, OsString>,
    pub trees: Vec<PreparedTree>,
    pub outputs: auxiliary::AuxiliaryOutputs,
    pub linker_companions: auxiliary::AuxiliaryOutputs,
    pub coordinates: crate::dist::PathLayout,
    pub semantic: Option<ContentId>,
}

// Selected once from the invocation's actual Rust target specification.
// Alias selection is resolved before this immutable plan is published.
struct RustLinkTarget {
    name: OsString,
    flavor: String,
    native: bool,
    expected: usize,
}

impl CapturedInputs {
    pub(super) fn live_command(
        &self,
        capture: &super::link_capture::CapturedInvocation,
        original: &crate::build_runtime::CommandSpec,
    ) -> Result<crate::build_runtime::CommandSpec> {
        use std::os::unix::ffi::OsStrExt;
        Ok(crate::build_runtime::CommandSpec {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: self.executable.clone(),
            arguments: capture
                .arguments
                .iter()
                .map(|arg| arg.as_os_str().as_bytes().to_vec())
                .collect(),
            cwd: crate::build_runtime::BuildPath::new(capture.cwd.as_os_str().as_bytes().to_vec())?,
            environment: self
                .environment
                .iter()
                .map(|(key, value)| {
                    (
                        key.as_os_str().as_bytes().to_vec(),
                        value.as_os_str().as_bytes().to_vec(),
                    )
                })
                .collect(),
            stdin: None,
            umask: original.umask,
        })
    }
}

pub(super) struct LinkInputs {
    compiler: PathBuf,
    cwd: PathBuf,
    environment: Vec<(OsString, OsString)>,
    transformer: PathTransformer,
    linker_alias: Option<OsString>,
    rust_target: Option<RustLinkTarget>,
}

fn merge_link_snapshots(
    mut responses: BTreeMap<PathBuf, Vec<u8>>,
    metadata: BTreeMap<PathBuf, Vec<u8>>,
) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    for (path, bytes) in metadata {
        match responses.entry(path) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(bytes);
            }
            std::collections::btree_map::Entry::Occupied(entry) => {
                ensure!(
                    *entry.get() == bytes,
                    "linker metadata changed during discovery"
                );
            }
        }
    }
    Ok(responses)
}

fn combined_driver_outputs(
    mut auxiliary: auxiliary::AuxiliaryOutputs,
    link_outputs: BTreeMap<PathBuf, closure::OutputPresence>,
    compile_outputs: BTreeSet<PathBuf>,
) -> auxiliary::AuxiliaryOutputs {
    // Information-exit linker invocations can succeed without creating a
    // linked artifact. Still capture any actual side effects (LLD can
    // produce --reproduce archives), and never weaken compiler-stage
    // output requirements for compound driver actions.
    for (path, presence) in link_outputs {
        auxiliary.file(path, presence.required());
    }
    for path in compile_outputs {
        auxiliary.file(path, true);
    }
    auxiliary
}

#[test]
fn information_exit_keeps_possible_side_outputs_and_required_compile_outputs() {
    let path = PathBuf::from;
    let outputs = |presence| {
        [path("program"), path("map"), path("overlap")]
            .into_iter()
            .map(|path| (path, presence))
            .collect()
    };
    let result = combined_driver_outputs(
        auxiliary::AuxiliaryOutputs::default(),
        outputs(closure::OutputPresence::Optional),
        [path("overlap"), path("object.o")].into_iter().collect(),
    );
    assert!(!result.files[&path("program")].required);
    assert!(!result.files[&path("map")].required);
    assert!(result.files[&path("overlap")].required);
    assert!(result.files[&path("object.o")].required);
    let result = combined_driver_outputs(
        auxiliary::AuxiliaryOutputs::default(),
        outputs(closure::OutputPresence::Required),
        BTreeSet::new(),
    );
    assert!(result.files.values().all(|file| file.required));
}

/// The managed generation already supplies the selected compiler stages,
/// linker, and their installed libraries. Source and generated files belong
/// to the action's input mapping, not to the toolchain.
fn managed_driver_environment(
    input: &LinkInputs,
    driver: &driver::DriverPlan,
    closure: &closure::LinkClosure,
    capture: &super::link_capture::CapturedInvocation,
    environment: Option<&crate::server::shared::installations::ManagedEnvironment>,
) -> Result<bool> {
    let Some(environment) = environment else {
        return Ok(false);
    };
    if driver.opaque_driver
        || !LinkInputs::relocatable_plugin_selection(driver, closure)
        || capture.environment.iter().any(|(name, value)| {
            !value.is_empty()
                && matches!(
                    name.to_str(),
                    Some("LD_LIBRARY_PATH" | "LD_PRELOAD" | "LD_AUDIT")
                )
        })
    {
        return Ok(false);
    }
    for tool in std::iter::once(&driver.executable)
        .chain(&driver.tools)
        .chain(&driver.discovery.executed_files)
        .chain(&driver.discovery.interpreter_files)
    {
        if environment.file(tool)?.is_none() {
            return Ok(false);
        }
    }
    if driver.plugin_loader != driver::PluginLoader::Ignored {
        for plugin in &closure.plugins {
            if environment
                .file(&input.physical(Path::new(plugin))?)?
                .is_none()
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

#[cfg(all(
    test,
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn managed_compound_driver_uses_installed_tools_and_captures_external_ones() -> Result<()> {
    use crate::build_runtime::{InstallationMount, NativeStore};
    use crate::server::shared::{
        digests::test_transport,
        installations::{Installations, ManagedEnvironment},
        probe_store::ProbeStore,
    };
    use std::{fs, sync::Arc};

    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let source = root.join("source");
    fs::create_dir_all(source.join("bin"))?;
    // The generation contains the stages, not the action's source or objects.
    // These are not executable compilers: there must be no discovery process.
    for name in ["clang", "cc1", "as", "ld"] {
        fs::write(source.join("bin").join(name), name)?;
    }
    let store = NativeStore::open(&root.join("store"))?;
    let mounted = root.join("mounted");
    fs::create_dir(&mounted)?;
    let mount = InstallationMount::new(store.capture_tree(&source)?, &mounted, false)?;
    let probes = Arc::new(
        ProbeStore::with_store(Some(store))
            .with_installations(Installations::fixture(mount, BTreeSet::new())?),
    );
    let (transport, broker) = test_transport(
        crate::build_runtime::ContentId::of(b"compound-driver"),
        probes,
    )?;
    let managed =
        ManagedEnvironment::select(&mounted, |descriptor| transport.installation(descriptor))?
            .context("missing managed environment")?;
    let input = LinkInputs::new(
        "/bin/clang".into(),
        root.to_owned(),
        Vec::new(),
        &PathTransformer::new(),
    );
    let mut capture = super::link_capture::CapturedInvocation {
        arguments: vec!["main.c".into(), "-o".into(), "program".into()],
        cwd: root.to_owned(),
        environment: BTreeMap::new(),
        responses: BTreeMap::new(),
        live: None,
        existing_paths: BTreeMap::new(),
    };
    let mut driver = driver::DriverPlan {
        executable: "/bin/clang".into(),
        arguments: Vec::new(),
        links: true,
        linker: Some("/bin/ld".into()),
        plugin_loader: driver::PluginLoader::Ignored,
        native_elf_linker: true,
        opaque_driver: false,
        tools: ["/bin/clang", "/bin/cc1", "/bin/as", "/bin/ld"]
            .map(PathBuf::from)
            .into_iter()
            .collect(),
        gcc_lto: None,
        search: closure::LinkerSearch::default(),
        response_files: BTreeMap::new(),
        compilation: compile::CompileGraph {
            inputs: BTreeSet::from([root.join("main.c")]),
            generated: BTreeSet::from([root.join("main.o")]),
            tools: ["/bin/cc1", "/bin/as"]
                .map(PathBuf::from)
                .into_iter()
                .collect(),
            ..Default::default()
        },
        discovery: crate::compiler::discovery::DiscoveryPaths::default(),
    };
    let closure = closure::LinkClosure::default();
    let covered = |driver: &driver::DriverPlan,
                   capture: &super::link_capture::CapturedInvocation| {
        managed_driver_environment(&input, driver, &closure, capture, Some(&managed))
    };
    assert!(covered(&driver, &capture)?);
    let layout = managed.layout()?;
    let builder = pkg::ToolchainPackageBuilder::new();
    let retained =
        |builder: &pkg::ToolchainPackageBuilder, projected: Option<&Path>, path: &Path| {
            LinkInputs::retained_link_input(builder, Some(&layout), projected, path)
        };
    assert_eq!(
        retained(&builder, None, Path::new("/bin/clang"))?.map(|blob| blob.id),
        Some(crate::build_runtime::ContentId::of(b"clang"))
    );
    assert!(retained(&builder, None, Path::new("/bin/nonexistent"))?.is_none());
    assert!(retained(&builder, Some(Path::new("/bin")), Path::new("/bin/clang"))?.is_none());
    let custom = root.join("custom-assembler");
    driver.tools.insert(custom.clone());
    assert!(!covered(&driver, &capture)?);
    driver.tools.remove(&custom);
    capture
        .environment
        .insert("LD_LIBRARY_PATH".into(), root.as_os_str().to_owned());
    assert!(!covered(&driver, &capture)?);
    drop(layout);
    drop(managed);
    drop(transport);
    broker.join().expect("installation broker panicked")?;
    Ok(())
}

fn execution_environment(
    capture: &super::link_capture::CapturedInvocation,
    tools: &pkg::NativeToolchain,
    preserve_search: bool,
) -> BTreeMap<OsString, OsString> {
    use std::os::unix::ffi::OsStringExt as _;
    let mut environment = super::super::c_driver_environment::link_environment(
        &capture.arguments,
        capture
            .environment
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
        preserve_search,
    )
    .into_iter()
    .collect::<BTreeMap<_, _>>();
    if let Some(search) = &tools.search {
        if let Some(path) = &search.path {
            environment.insert("PATH".into(), OsString::from_vec(path.clone()));
        }
        environment.remove(OsStr::new("LD_LIBRARY_PATH"));
        if let Some(libraries) = &search.libraries {
            environment.insert(
                "LD_LIBRARY_PATH".into(),
                OsString::from_vec(libraries.clone()),
            );
        }
    }
    environment
}

/// A pure ELF link has an independent output name. Compound source
/// compilation can use that same contract after its frontend and complete
/// input closure have been qualified. Exclude side artifacts and shared or
/// relocatable compound outputs, whose naming contracts may differ.
fn independent_output_arguments(
    driver: &driver::DriverPlan,
    closure: &closure::LinkClosure,
    capture: &super::link_capture::CapturedInvocation,
    ordinary_inputs: &impl Fn() -> bool,
    compound: Option<(&compile::ProjectedSource, &Path)>,
) -> Option<Vec<OsString>> {
    if !driver.native_elf_linker
        || !driver.links
        || closure.information_exit
        || closure.outputs.len() != 1
        || closure
            .outputs
            .keys()
            .any(|path| closure.files.contains(path))
        || !driver.compilation.outputs.is_empty()
        || !driver.compilation.auxiliary.files.is_empty()
        || !driver.compilation.auxiliary.generated_dirs.is_empty()
        || !ordinary_inputs()
    {
        return None;
    }
    let (output, _) = closure.outputs.first_key_value()?;
    if let Some((source, root)) = compound {
        if !closure.executable {
            return None;
        }
        // Verify the typed original output before considering the projected
        // arguments. The driver's selected output may be forwarded or
        // overridden independently of its ordinary -o operand.
        relocation::independent_output_arguments(&capture.arguments, &capture.cwd, output)?;
        let cwd = Path::new(relocation::LOGICAL_ROOT).join(capture.cwd.strip_prefix(root).ok()?);
        let output = Path::new(relocation::LOGICAL_ROOT).join(output.strip_prefix(root).ok()?);
        relocation::independent_output_arguments(&source.arguments, &cwd, &output)
    } else if driver.compilation.tools.is_empty()
        && driver.compilation.generated.is_empty()
        && driver.compilation.inputs.is_empty()
    {
        relocation::independent_output_arguments(&capture.arguments, &capture.cwd, output)
    } else {
        None
    }
}

impl LinkInputs {
    pub(super) fn new(
        compiler: PathBuf,
        cwd: PathBuf,
        environment: Vec<(OsString, OsString)>,
        transformer: &PathTransformer,
    ) -> Self {
        Self {
            compiler,
            cwd,
            environment,
            transformer: transformer.fork_layout(),
            linker_alias: None,
            rust_target: None,
        }
    }

    /// Reconstruct the caller's linker search environment only for link
    /// actions. Codegen intentionally uses the compiler's own tool directory.
    /// Search directories are not mounted: the capture resolves individual
    /// tools and libraries and their exact immutable contents.
    pub(super) fn configure_link_search(
        &self,
        command: &mut crate::build_runtime::CommandSpec,
    ) -> Result<()> {
        use std::os::unix::ffi::OsStrExt;
        // Linux execvp uses this search path when PATH is absent.
        command
            .environment
            .insert(b"PATH".to_vec(), b"/bin:/usr/bin".to_vec());
        for (name, value) in &self.environment {
            if !super::super::c_driver_environment::link_caller_variable(name) {
                continue;
            }
            let logical = driver::map_environment_value(name, value, &|path| {
                Ok(PathBuf::from(
                    self.transformer
                        .logical_absolute_path(path)
                        .context("link search path has no native mapping")?,
                ))
            })?;
            command
                .environment
                .insert(name.as_bytes().to_vec(), logical.as_bytes().to_vec());
        }
        self.configure_link_alias(command);
        Ok(())
    }

    pub(super) fn configure_link_alias(&self, command: &mut crate::build_runtime::CommandSpec) {
        if let Some(argument) = &self.linker_alias {
            let position = command
                .arguments
                .iter()
                .position(|arg| arg == b"--")
                .unwrap_or(command.arguments.len());
            command
                .arguments
                .insert(position, argument.as_encoded_bytes().to_vec());
        }
    }

    fn physical(&self, logical: &Path) -> Result<PathBuf> {
        if logical.is_absolute() {
            Ok(self
                .transformer
                .to_local(logical.to_str().context("non-UTF8 logical linker input")?)?)
        } else {
            Ok(self.cwd.join(logical))
        }
    }

    fn target_spec(
        &self,
        options: &super::super::rust::NativeLinkDiscovery,
    ) -> Result<LinkTargetSpec> {
        let mut query = vec![
            OsString::from("-Z"),
            OsString::from("unstable-options"),
            OsString::from("--print"),
            OsString::from("target-spec-json"),
        ];
        if let Some(sysroot) = &options.sysroot {
            query.extend(["--sysroot".into(), self.physical(sysroot)?.into_os_string()]);
        }
        if let Some(name) = &options.crate_name {
            query.extend(["--crate-name".into(), name.into()]);
        }
        if let Some(target) = &options.target {
            query.push("--target".into());
            let target = Path::new(target);
            query.push(if target.extension().is_some_and(|ext| ext == "json") {
                self.physical(target)?.into_os_string()
            } else {
                target.as_os_str().to_owned()
            });
        }
        // This is a print-only metadata query, not source compilation.
        let mut environment = self.environment.clone();
        environment.push(("RUSTC_BOOTSTRAP".into(), "1".into()));
        let output = super::super::compiler_query::run_sync(
            &self.compiler,
            &self.cwd,
            environment,
            query,
            None,
            super::super::compiler_query::Reuse::Verified,
        )?;
        ensure!(
            output.status.success(),
            "query linker target {}: {}",
            self.compiler.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    /// Admit writable parents of explicit linker outputs before dispatch,
    /// without running the compiler or linker to discover them.
    pub(super) fn explicit_output_directories(&self, arguments: &[String]) -> Result<Vec<PathBuf>> {
        use crate::compiler::response_files::ResponseBudget;
        use std::os::unix::ffi::OsStrExt;
        let Some(target) = &self.rust_target else {
            return Ok(Vec::new());
        };
        let arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        let options = super::super::rust::native_link_discovery(&arguments)?;
        let mut words = options.pre_link_args;
        words.extend(options.link_args);
        let coff = matches!(target.flavor.as_str(), "msvc" | "msvc-lld");
        if target.flavor.ends_with("-cc") {
            // The driver receives its own options, not raw ld arguments.
            // Decode only the forwarding operands defined by the driver.
            let mut forwarded = Vec::new();
            let mut remaining = words.into_iter();
            while let Some(word) = remaining.next() {
                if word == "-Xlinker" {
                    forwarded.extend(remaining.next());
                } else if let Some(value) = word.as_bytes().strip_prefix(b"-Wl,") {
                    forwarded.extend(
                        value
                            .split(|byte| *byte == b',')
                            .map(OsStr::from_bytes)
                            .map(OsStr::to_owned),
                    );
                }
            }
            words = forwarded;
        }
        let reproduce = self
            .environment
            .iter()
            .rev()
            .find(|(name, _)| name == "LLD_REPRODUCE")
            .map(|(_, value)| Path::new(value));
        let syntax = closure::ResponseSyntax::for_linker(coff, &words)?;
        let mut budget = ResponseBudget::default();
        let (words, _) =
            closure::expand_response(&words, &self.cwd, syntax, &mut budget, |path| {
                Ok(closure::ResponseSource::File(self.physical(path)?))
            })?;
        let mut directories = BTreeSet::new();
        for path in closure::explicit_output_paths(words, coff, reproduce)? {
            if path.as_os_str().is_empty() || path == Path::new("-") || path.starts_with("/dev") {
                continue;
            }
            let Some(parent) = path.parent() else {
                continue;
            };
            let physical = self.physical(parent)?;
            // Optional or inactive outputs must not manufacture directories
            // that the caller did not create.
            if physical.is_dir() {
                directories.insert(physical);
            }
        }
        Ok(directories.into_iter().collect())
    }

    pub(super) fn prepare_rust_target(
        &mut self,
        arguments: &[OsString],
        expected: usize,
        aliases: &crate::config::CompilerAliases,
        builtin: Option<&LinkTargetSpec>,
    ) -> Result<()> {
        if expected == 0 {
            return Ok(());
        }
        let mut options = super::super::rust::native_link_discovery(arguments)?;
        let custom;
        let spec = if let Some(spec) = builtin {
            spec
        } else {
            custom = self.target_spec(&options)?;
            &custom
        };
        let (name, _) = selected_linker(&options, spec)?;
        if let Some(logical) = self.resolve_alias(name, aliases)? {
            let mut argument = OsString::from("-Clinker=");
            argument.push(&logical);
            self.linker_alias = Some(argument);
            options.linker = Some(logical);
        }
        let (name, flavor) = selected_linker(&options, spec)?;
        self.rust_target = Some(RustLinkTarget {
            name: name.to_owned(),
            flavor: flavor.to_owned(),
            native: spec.os.as_deref() == Some("linux")
                && spec.arch.as_deref().is_some_and(driver::native_arch),
            expected,
        });
        Ok(())
    }

    fn resolve_alias(
        &mut self,
        name: &OsStr,
        aliases: &crate::config::CompilerAliases,
    ) -> Result<Option<OsString>> {
        if aliases.0.is_empty() {
            return Ok(None);
        }
        let path = Path::new(name);
        let selected = if path.is_absolute() {
            self.physical(path)?
        } else if path.components().count() > 1 {
            self.cwd.join(path)
        } else {
            let path_env = self
                .environment
                .iter()
                .rev()
                .find(|(key, _)| key == "PATH")
                .map(|(_, value)| value);
            let Ok(path) = which::which_in(path, path_env, &self.cwd) else {
                // A rustc-private linker may be selected through the sysroot.
                return Ok(None);
            };
            path
        };
        let resolved = aliases.resolve(selected.clone())?;
        if selected == resolved {
            return Ok(None);
        }
        let logical = self
            .transformer
            .as_dist_abs(&resolved)
            .context("resolved linker has no native mapping")?;
        Ok(Some(OsString::from(logical)))
    }

    pub(super) fn relay(&self) -> Result<Option<(OsString, usize)>> {
        self.rust_target
            .as_ref()
            .map(|target| {
                Ok((
                    Path::new(&target.name)
                        .file_name()
                        .context("linker has no basename")?
                        .to_owned(),
                    target.expected,
                ))
            })
            .transpose()
    }

    pub(super) fn prepare_captured(
        &self,
        capture: &super::link_capture::CapturedInvocation,
        generated_paths: &BTreeSet<PathBuf>,
        cache: &SourceDigestCache,
        native: Option<&super::NativePreparation>,
        semantic: bool,
    ) -> Result<CapturedInputs> {
        let driver = driver::DriverPlan::discover(self, capture, generated_paths)?;
        let executable = crate::build_runtime::BuildPath::new(
            self.transformer
                .logical_absolute_path(&driver.executable)
                .context("resolved linker executable has no logical path")?
                .into_bytes(),
        )?;
        let DirectDriverPlan {
            tools,
            inputs,
            outputs,
            linker_companions,
            environment,
            mut selected,
            ..
        } = self.prepare_mappings(
            driver,
            capture,
            generated_paths,
            true,
            (native, false, semantic),
        )?;
        let inputs = if let Some(native) = native {
            native.prepare_link_mapping(inputs, false, selected.as_mut())?
        } else {
            inputs.prepare()?
        };
        let coordinates = tools.coordinates;
        let tools = if let Some(native) = native {
            native.prepare_link_mapping(tools.mapping, true, selected.as_mut())?
        } else {
            tools.mapping.prepare_with_cache(cache, None)?
        };
        let semantic = selected
            .map(|records| {
                selected_link_identity(records, &executable, &tools, &inputs, &environment)
            })
            .transpose()?;
        Ok(CapturedInputs {
            semantic,
            executable,
            environment,
            trees: vec![tools, inputs],
            outputs,
            linker_companions,
            coordinates,
        })
    }

    pub(super) fn prepare_direct(
        &self,
        capture: &super::link_capture::CapturedInvocation,
        stdin: Option<&[u8]>,
        native: &super::NativePreparation,
    ) -> Result<(DirectDriverPlan, Vec<OsString>)> {
        let driver = driver::DriverPlan::discover_direct(self, capture, stdin)?;
        let preserve_search = self.preserve_direct_search(&driver, capture)?;
        let managed = native.managed_environment()?.is_some();
        let relocate = stdin.is_none() && !preserve_search;
        let normalized_capture;
        let (driver, capture) = if relocate
            && !managed
            && let Some((candidate, effective_capture)) =
                self.canonical_direct_search(&driver, capture)
        {
            normalized_capture = effective_capture;
            (candidate, &normalized_capture)
        } else {
            (driver, capture)
        };
        if relocate
            && driver.native_elf_linker
            && driver.compilation.tools.is_empty()
            && driver.compilation.generated.is_empty()
            && driver.compilation.inputs.is_empty()
            && let Ok(arguments) =
                relocation::relative_driver_arguments(&capture.arguments, &capture.cwd)
            && arguments != capture.arguments
        {
            let candidate = super::link_capture::CapturedInvocation {
                arguments,
                ..capture.clone()
            };
            match self.try_relative_direct(&driver, capture, &candidate, native) {
                Ok(Some(plan)) => return Ok((plan, candidate.arguments)),
                Ok(None) => {}
                Err(error) => debug!("relative link candidate rejected: {error:#}"),
            }
        }
        let mut plan = self.prepare_mappings(
            driver,
            capture,
            &BTreeSet::new(),
            preserve_search,
            (Some(native), relocate, false),
        )?;
        let arguments = plan
            .projected_arguments
            .take()
            .unwrap_or_else(|| capture.arguments.clone());
        Ok((plan, arguments))
    }

    /// Reconstruct the executable search path from the actual selected
    /// driver and linker tools. Do not retain unrelated build-system bins.
    /// The candidate must select the same tools, linker arguments, files and
    /// library graph; this is also the PATH used by the worker.
    fn canonical_direct_search(
        &self,
        driver: &driver::DriverPlan,
        capture: &super::link_capture::CapturedInvocation,
    ) -> Option<(driver::DriverPlan, super::link_capture::CapturedInvocation)> {
        if !driver.native_elf_linker
            || driver.opaque_driver
            || !driver.compilation.tools.is_empty()
            || !driver.compilation.inputs.is_empty()
            || !driver.compilation.generated.is_empty()
            || !driver.compilation.auxiliary.files.is_empty()
        {
            return None;
        }
        let directories = driver
            .tools
            .iter()
            .map(|tool| tool.parent().filter(|path| path.is_absolute()))
            .collect::<Option<BTreeSet<_>>>()?;
        let path = std::env::join_paths(directories).ok()?;
        if capture.environment.get(OsStr::new("PATH")) == Some(&path) {
            return None;
        }
        let closure = self
            .discover_link_closure(driver, capture, driver.search.clone(), &|_| false)
            .ok()?;
        if closure.information_exit
            || closure.incomplete
            || closure.paths.opaque
            || !self.ordinary_link_inputs(&closure)
            || !Self::relocatable_plugin_selection(driver, &closure)
        {
            return None;
        }
        let mut candidate = capture.clone();
        candidate.environment.insert("PATH".into(), path);
        let selected = driver::DriverPlan::discover_direct(self, &candidate, None).ok()?;
        if self.preserve_direct_search(&selected, &candidate).ok()?
            || !relocation::equivalent_search_selection(driver, &selected)
        {
            return None;
        }
        let actual = self
            .discover_link_closure(&selected, &candidate, selected.search.clone(), &|_| false)
            .ok()?;
        closure
            .same_selection(&actual)
            .then_some((selected, candidate))
    }

    fn preserve_direct_search(
        &self,
        driver: &driver::DriverPlan,
        capture: &super::link_capture::CapturedInvocation,
    ) -> Result<bool> {
        let compiler = self.compiler.canonicalize()?;
        Ok(
            super::super::c_driver_environment::opaque_driver_extension(&capture.arguments)
                || driver
                    .discovery
                    .executed_files
                    .iter()
                    .any(|path| path.canonicalize().map_or(true, |path| path != compiler)),
        )
    }

    fn try_relative_direct(
        &self,
        original: &driver::DriverPlan,
        capture: &super::link_capture::CapturedInvocation,
        candidate: &super::link_capture::CapturedInvocation,
        native: &super::NativePreparation,
    ) -> Result<Option<DirectDriverPlan>> {
        // Re-run the actual driver only for an invocation whose typed paths
        // change. Require the exact same linker command and selected graph.
        // If any literal dependency prevents relocation, keep the original
        // command, not the rewritten spelling in a physical execution root.
        let candidate_driver = driver::DriverPlan::discover_direct(self, candidate, None)?;
        if self.preserve_direct_search(&candidate_driver, candidate)? {
            debug!("relative link candidate requires physical search environment");
            return Ok(None);
        }
        if !relocation::equivalent_driver_arguments(original, &candidate_driver, &capture.cwd)? {
            debug!(
                "relative link candidate driver differs: original={:?}, candidate={:?}",
                original.arguments, candidate_driver.arguments
            );
            return Ok(None);
        }
        let original_closure =
            self.discover_link_closure(original, capture, original.search.clone(), &|_| false)?;
        let candidate_closure = self.discover_link_closure(
            &candidate_driver,
            candidate,
            candidate_driver.search.clone(),
            &|_| false,
        )?;
        if original_closure.incomplete || !original_closure.same_selection(&candidate_closure) {
            debug!("relative link candidate selected different input closure");
            return Ok(None);
        }
        let plan = self.prepare_mappings(
            candidate_driver,
            candidate,
            &BTreeSet::new(),
            false,
            (Some(native), true, false),
        )?;
        Ok(plan.relative_root.is_some().then_some(plan))
    }

    /// Identify native archive consumers by observed inode identity rather
    /// than suffix, spelling, or matching bytes at unrelated paths.
    fn exclusive_archives(
        &self,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        generated: &dyn Fn(&Path) -> bool,
    ) -> Result<BTreeSet<PathBuf>> {
        use std::os::unix::fs::MetadataExt;
        let inode = |path: &Path| -> Result<_> {
            let metadata = std::fs::metadata(path)?;
            Ok((metadata.dev(), metadata.ino()))
        };
        let independent = driver
            .response_files
            .keys()
            .chain(&driver.compilation.inputs)
            .chain(&driver.discovery.opened_files)
            .chain(&driver.discovery.executed_files)
            .chain(&driver.discovery.interpreter_files)
            .chain(&closure.opaque_files)
            .chain(closure.files.difference(&closure.archives))
            .filter(|path| !generated(path))
            .map(|path| inode(&self.physical(path)?))
            .collect::<Result<BTreeSet<_>>>()?;
        let mut independent = independent;
        for output in closure.outputs.keys() {
            let path = self.physical(output)?;
            if path.is_file() {
                independent.insert(inode(&path)?);
            }
        }
        let mut selected = BTreeSet::new();
        for archive in &closure.archives {
            let path = self.physical(archive)?.canonicalize()?;
            if !independent.contains(&inode(&path)?) {
                selected.insert(path);
            }
        }
        Ok(selected)
    }

    fn normalize_archives(
        &self,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        preserve_search: bool,
        generated: &dyn Fn(&Path) -> bool,
        native: Option<&super::NativePreparation>,
    ) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
        let mut normalized = BTreeMap::new();
        if !preserve_search && !closure.paths.preserve_archive_bytes && !closure.archives.is_empty()
        {
            let environment = native
                .map(super::NativePreparation::managed_environment)
                .transpose()?
                .flatten();
            for path in self.exclusive_archives(driver, closure, generated)? {
                if let Some(environment) = &environment
                    && environment.file(&path)?.is_some()
                {
                    continue;
                }
                if let Some(bytes) = super::super::native_archive::normalized_link_archive(&path)? {
                    normalized.insert(path, bytes);
                }
            }
        }
        Ok(normalized)
    }

    fn linker_plugins(
        &self,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        tools: &mut pkg::ToolchainPackageBuilder,
        cwd: &Path,
    ) -> Result<Option<super::super::c_toolchain::LinkerPlugins>> {
        // LLVM lld accepts GNU plugin options for driver compatibility,
        // but implements LTO internally rather than dlopening them.
        if closure.plugins.is_empty() || driver.plugin_loader == driver::PluginLoader::Ignored {
            return Ok(None);
        }
        let linker = driver.linker.clone().context("missing plugin linker")?;
        let arguments = closure
            .plugins
            .iter()
            .map(|plugin| {
                let path = Path::new(plugin);
                if path.is_absolute() {
                    self.physical(path).map(PathBuf::into_os_string)
                } else {
                    Ok(plugin.clone())
                }
            })
            .collect::<Result<Vec<_>>>()?;
        if driver.plugin_loader == driver::PluginLoader::Deferred {
            // Deferred plugin loaders (e.g. mold) do not load a plugin
            // until they encounter actual LTO input. Preserve the explicitly
            // selected DSO; its execution-time dependency closure requires
            // observation of that real link, not an empty linker probe.
            for argument in arguments {
                let path = cwd.join(argument);
                if path.is_file() {
                    tools.add_file(path)?;
                }
            }
            return Ok(None);
        }
        Ok(Some(super::super::c_toolchain::LinkerPlugins {
            linker,
            arguments,
            gold: driver.plugin_loader == driver::PluginLoader::Gold,
        }))
    }

    fn package_builder(&self) -> pkg::ToolchainPackageBuilder {
        let mut builder = pkg::ToolchainPackageBuilder::new();
        for (physical, logical) in self.transformer.path_mappings() {
            builder.add_root_mapping(physical, PathBuf::from(logical));
        }
        builder
    }

    fn discover_link_closure(
        &self,
        driver: &driver::DriverPlan,
        capture: &super::link_capture::CapturedInvocation,
        search: closure::LinkerSearch,
        generated: &dyn Fn(&Path) -> bool,
    ) -> Result<closure::LinkClosure> {
        if driver.links {
            closure::LinkClosure::discover_prepared(
                driver.arguments.clone(),
                &capture.cwd,
                search,
                driver.response_files.keys().cloned().collect(),
                &|path| self.physical(path),
                &|path| {
                    if generated(path) {
                        return Ok(closure::LinkFileState::Generated);
                    }
                    capture.ensure_file_known(path)?;
                    Ok(if capture.shadowed(path) {
                        closure::LinkFileState::Shadowed
                    } else {
                        closure::LinkFileState::Caller
                    })
                },
                &|path, budget| {
                    if let Some(bytes) = capture.contents_snapshot(path)? {
                        budget.charge_argument(path.as_os_str())?;
                        budget.charge(u64::try_from(bytes.len())?)?;
                        Ok(bytes.to_vec())
                    } else {
                        budget.read(&self.physical(path)?)
                    }
                },
            )
        } else {
            Ok(closure::LinkClosure::default())
        }
    }

    /// The actual GCC driver already selected its implicit plugin in the
    /// collect2 plan. Explicit plugin extensions remain in their namespace.
    /// No secondary compiler query (or filesystem revalidation) is needed.
    fn relocatable_plugin_selection(
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
    ) -> bool {
        if closure.plugins.is_empty() || driver.plugin_loader == driver::PluginLoader::Ignored {
            return true;
        }
        let [plugin] = closure.plugins.as_slice() else {
            return false;
        };
        !driver.opaque_driver
            && driver.plugin_loader != driver::PluginLoader::Deferred
            && driver
                .gcc_lto
                .as_ref()
                .is_some_and(|lto| lto.selects_plugin(plugin))
    }

    fn relative_link_root(
        &self,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        capture: &super::link_capture::CapturedInvocation,
        environment: &BTreeMap<OsString, OsString>,
        ordinary_inputs: &dyn Fn() -> bool,
        source: Option<&compile::SourceObservation>,
    ) -> Option<PathBuf> {
        // Auxiliary reports can embed paths, unlike ordinary ELF output.
        if closure.incomplete
            || driver.compilation.incomplete
            || !driver.compilation.auxiliary.files.is_empty()
            || !driver.compilation.auxiliary.generated_dirs.is_empty()
            || !Self::relocatable_plugin_selection(driver, closure)
        {
            return None;
        }
        if driver.relocatable_coff_linker() {
            // The COFF resolver already examined every native object and
            // archive member; opaque formats and noninvariant PDB policies
            // are rejected by the shared path-role proof.
            return relocation::discover(driver, closure, capture, environment, &|| true, None);
        }
        let backend = match driver.plugin_loader {
            driver::PluginLoader::Bfd | driver::PluginLoader::Gold
                if driver.gcc_lto.is_some() && !closure.plugins.is_empty() =>
            {
                relocation::LinkCodegen::Gcc
            }
            driver::PluginLoader::Ignored => relocation::LinkCodegen::Llvm,
            _ => relocation::LinkCodegen::Native,
        };
        let relocatable = || {
            ordinary_inputs()
                || (backend != relocation::LinkCodegen::Native
                    && self.link_inputs_match(closure, backend))
        };
        relocation::discover(driver, closure, capture, environment, &relocatable, source)
    }

    /// Select a namespace for the complete driver invocation, including
    /// frontend observations when the driver generates its own link inputs.
    fn select_driver_coordinates(
        &self,
        driver: &mut driver::DriverPlan,
        closure: &closure::LinkClosure,
        capture: &super::link_capture::CapturedInvocation,
        environment: &BTreeMap<OsString, OsString>,
        ordinary_inputs: &dyn Fn() -> bool,
        source: Option<compile::SourceObservation>,
    ) -> (Option<PathBuf>, Option<compile::ProjectedSource>) {
        if closure.incomplete || driver.compilation.incomplete {
            return (None, None);
        }
        let source =
            source.or_else(|| observe_compound_source(driver, closure, capture, environment));
        let Some(root) = self.relative_link_root(
            driver,
            closure,
            capture,
            environment,
            ordinary_inputs,
            source.as_ref(),
        ) else {
            return (None, None);
        };
        let Some(source) = source else {
            return (Some(root), None);
        };
        match source.project(&driver.executable, capture, environment, &root, closure) {
            Ok(projected) => (Some(root), Some(projected)),
            Err(error) => {
                debug!("compound source coordinates rejected: {error:#}");
                (None, None)
            }
        }
    }

    fn prepare_link_toolchain(
        &self,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        capture: &super::link_capture::CapturedInvocation,
        generated: &dyn Fn(&Path) -> bool,
        preserve_search: bool,
    ) -> Result<pkg::NativeToolchain> {
        let environment = driver::environment(self, capture)?
            .into_iter()
            .collect::<Vec<_>>();
        let cwd = self.physical(&capture.cwd)?;
        let caller = environment
            .iter()
            .rev()
            .find(|(name, _)| name == "LD_LIBRARY_PATH")
            .map(|(_, value)| value.as_os_str());
        let compatible = |candidate: Option<&OsStr>| {
            if preserve_search {
                return candidate == caller;
            }
            if candidate == caller || !driver.links || !driver.search.bfd || !driver.search.native {
                return true;
            }
            // The linker may independently search this variable for
            // DT_NEEDED libraries. Compare all observed candidates in order
            // and the selected files, not just the set of file paths.
            let mut search = driver.search.clone();
            search.ld_library_path =
                candidate.map_or_else(Vec::new, |path| std::env::split_paths(path).collect());
            self.discover_link_closure(driver, capture, search, generated)
                .is_ok_and(|actual| actual.same_selection(closure))
        };
        let mut tools = self.package_builder();
        tools.add_common()?;
        let executables = driver.tools.iter().cloned().collect::<Vec<_>>();
        let plugins = self.linker_plugins(driver, closure, &mut tools, &cwd)?;
        let libraries = super::super::c_toolchain::prepare_loader_search_with(
            &mut tools,
            &executables,
            &environment,
            &cwd,
            plugins,
            &compatible,
        )?;
        tools.set_native_search(None, libraries);
        tools.into_native_toolchain()
    }

    fn ordinary_link_inputs(&self, closure: &closure::LinkClosure) -> bool {
        self.link_inputs_match(closure, relocation::LinkCodegen::Native)
    }

    fn link_inputs_match(
        &self,
        closure: &closure::LinkClosure,
        backend: relocation::LinkCodegen,
    ) -> bool {
        closure.files.iter().all(|path| {
            closure.paths.scripts.contains(path)
                || closure.opaque_files.contains(path)
                || self.physical(path).is_ok_and(|path| {
                    let matched = relocation::relocatable_input(&path, backend);
                    if !matched {
                        debug!(
                            "link relocation backend {backend:?} rejected input {}",
                            path.display()
                        );
                    }
                    matched
                })
        })
    }

    fn extend_deferred_lto(
        &self,
        driver: &mut driver::DriverPlan,
        closure: &closure::LinkClosure,
        capture: &super::link_capture::CapturedInvocation,
        generated_inputs: bool,
        ordinary_inputs: &impl Fn() -> bool,
    ) -> Result<()> {
        // A plugin can claim LTO from an archive, including a thin archive
        // whose members are already part of the closure. Generated or
        // otherwise unclassified inputs cannot prove the plugin inactive.
        if !closure.information_exit
            && driver.plugin_loader != driver::PluginLoader::Ignored
            && let Some(lto) = &driver.gcc_lto
            && (driver.opaque_driver
                || closure.paths.opaque
                || generated_inputs
                || !driver.compilation.generated.is_empty()
                || driver
                    .arguments
                    .iter()
                    .any(|arg| arg.as_encoded_bytes().starts_with(b"-flto"))
                || !ordinary_inputs())
        {
            let cwd = self.physical(&capture.cwd)?;
            let environment = driver::environment(self, capture)?;
            let discovered = lto.extend_tools(self, &cwd, &environment, &mut driver.tools)?;
            driver.discovery.files.extend(discovered.files);
            driver
                .discovery
                .opened_files
                .extend(discovered.opened_files);
            driver.discovery.directories.extend(discovered.directories);
            driver
                .discovery
                .executed_files
                .extend(discovered.executed_files);
            driver
                .discovery
                .interpreter_files
                .extend(discovered.interpreter_files);
        }
        Ok(())
    }

    fn add_existing_link_directories(
        &self,
        inputs: &mut pkg::ToolchainPackageBuilder,
        directories: impl IntoIterator<Item = PathBuf>,
    ) -> Result<()> {
        for directory in directories {
            let physical = self.physical(&directory)?;
            if physical.is_dir() {
                inputs.add_dir(&physical)?;
            }
        }
        Ok(())
    }

    fn retained_link_input(
        inputs: &pkg::ToolchainPackageBuilder,
        environment: Option<&crate::server::shared::installations::PreparedEnvironment>,
        relative_root: Option<&Path>,
        physical: &Path,
    ) -> Result<Option<crate::build_runtime::BlobRef>> {
        let Some(environment) = environment else {
            return Ok(None);
        };
        let unchanged = |path: &Path| {
            !relative_root.is_some_and(|root| path.starts_with(root))
                && path.strip_prefix("/").is_ok_and(|relative| {
                    inputs.native_path(path).is_ok_and(|destination| {
                        destination.as_bytes() == relative.as_os_str().as_encoded_bytes()
                    })
                })
        };
        if !unchanged(physical) {
            return Ok(None);
        }
        let Some((resolved, blob)) = environment.file_location(physical)? else {
            return Ok(None);
        };
        let resolved = Path::new(OsStr::from_bytes(resolved.as_bytes()));
        Ok(unchanged(resolved).then_some(blob))
    }

    fn add_selected_link_inputs(
        &self,
        inputs: &mut pkg::ToolchainPackageBuilder,
        driver: &mut driver::DriverPlan,
        closure: &mut closure::LinkClosure,
        generated_paths: &BTreeSet<PathBuf>,
        mut normalized: BTreeMap<PathBuf, Vec<u8>>,
        (environment, relative_root, selected): (
            Option<&crate::server::shared::installations::PreparedEnvironment>,
            Option<&Path>,
            Option<&mut LinkRecords>,
        ),
    ) -> Result<()> {
        let mut selected = selected;
        let generated = |path: &Path| {
            generated_paths.contains(path) || driver.compilation.generated.contains(path)
        };
        self.add_existing_link_directories(
            inputs,
            std::mem::take(&mut closure.directories)
                .into_iter()
                .chain(std::mem::take(&mut driver.discovery.directories))
                .chain(std::mem::take(&mut driver.compilation.directories))
                .chain(
                    closure
                        .outputs
                        .keys()
                        .filter(|path| closure.primary_output.as_ref() != Some(*path))
                        .filter_map(|path| path.parent().map(Path::to_owned)),
                ),
        )?;
        let mut files = std::mem::take(&mut closure.files);
        let snapshots = merge_link_snapshots(
            std::mem::take(&mut driver.response_files),
            std::mem::take(&mut closure.snapshots),
        )?;
        for (file, bytes) in snapshots {
            files.remove(&file);
            if !generated(&file) {
                // Package the exact bytes used to establish the execution
                // contract, not a later read of the same pathname.
                let physical = self.physical(&file)?;
                if let Some(blob) =
                    Self::retained_link_input(inputs, environment, relative_root, &physical)?
                        .filter(|blob| blob.id == ContentId::of(&bytes))
                {
                    if let Some(records) = selected.as_deref_mut() {
                        records.record_file(inputs.native_path(&physical)?, blob.id)?;
                    }
                } else {
                    inputs.add_file_bytes(&physical, bytes)?;
                }
            }
        }
        for file in files
            .into_iter()
            .chain(std::mem::take(&mut driver.compilation.inputs))
            .chain(
                std::mem::take(&mut driver.discovery.files)
                    .into_iter()
                    .filter(|file| !closure.outputs.contains_key(file)),
            )
            .chain(std::mem::take(&mut driver.discovery.executed_files))
            .chain(std::mem::take(&mut driver.discovery.interpreter_files))
        {
            if !generated(&file) {
                let physical = self.physical(&file)?;
                if let Some(blob) =
                    Self::retained_link_input(inputs, environment, relative_root, &physical)?
                {
                    if let Some(records) = selected.as_deref_mut() {
                        records.record_file(inputs.native_path(&physical)?, blob.id)?;
                    }
                    continue;
                }
                if !normalized.is_empty()
                    && let Some(bytes) = normalized.remove(&physical.canonicalize()?)
                {
                    inputs.add_file_bytes(&physical, bytes)?;
                } else {
                    inputs.add_file(physical)?;
                }
            }
        }
        Ok(())
    }

    fn prepare_selected_link_toolchain(
        &self,
        managed: bool,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        capture: &super::link_capture::CapturedInvocation,
        generated: &dyn Fn(&Path) -> bool,
        preserve_search: bool,
    ) -> Result<pkg::NativeToolchain> {
        if managed {
            self.package_builder().into_native_toolchain()
        } else {
            self.prepare_link_toolchain(driver, closure, capture, generated, preserve_search)
        }
    }

    fn managed_link_records(
        &self,
        driver: &driver::DriverPlan,
        closure: &closure::LinkClosure,
        capture: &super::link_capture::CapturedInvocation,
        environment: &crate::server::shared::installations::ManagedEnvironment,
        records: &mut LinkRecords,
    ) -> Result<()> {
        let builder = self.package_builder();
        let cwd = self.physical(&capture.cwd)?;
        let loader_env = driver::environment(self, capture)?
            .into_iter()
            .collect::<Vec<_>>();
        let mut selected_tools = driver.tools.clone();
        selected_tools.insert(driver.executable.clone());
        selected_tools.extend(driver.linker.iter().cloned());
        let mut files = BTreeSet::new();
        for tool in &selected_tools {
            files.insert(tool.clone());
            if let Some(identity) = environment.compiler_identity(tool) {
                // A provisioned compiler package includes its runtime
                // implementation, independent of unrelated image packages.
                records
                    .implementations
                    .insert(builder.native_path(tool)?, identity);
            } else {
                files.extend(super::super::dynamic_dependencies::selected_runtime_files(
                    tool,
                    &loader_env,
                    &cwd,
                )?);
            }
        }
        files.extend(driver.discovery.executed_files.iter().cloned());
        files.extend(driver.discovery.interpreter_files.iter().cloned());
        if driver.plugin_loader != driver::PluginLoader::Ignored {
            for plugin in &closure.plugins {
                files.insert(self.physical(Path::new(plugin))?);
            }
        }
        for file in files {
            // The cache file is just a lookup index. Actual selected
            // shared-library contents, not unrelated cache entries, matter.
            if file == Path::new("/etc/ld.so.cache") {
                continue;
            }
            let blob = environment.file(&file)?.with_context(|| {
                format!(
                    "managed selected linker file is unavailable: {}",
                    file.display()
                )
            })?;
            records.record_file(builder.native_path(&file)?, blob.id)?;
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one driver planning transaction shares its selected closure and coordinate state"
    )]
    fn prepare_mappings(
        &self,
        mut driver: driver::DriverPlan,
        capture: &super::link_capture::CapturedInvocation,
        generated_paths: &BTreeSet<PathBuf>,
        preserve_search: bool,
        (native, relocate, semantic): (Option<&super::NativePreparation>, bool, bool),
    ) -> Result<DirectDriverPlan> {
        let relocate_relative = native.filter(|_| relocate);
        let mut selected = semantic.then(LinkRecords::default);
        // Captured generated paths are created by rustc itself in the final
        // action. All other paths have to be resolved in the caller's view.
        let generated = |path: &Path| {
            generated_paths.contains(path) || driver.compilation.generated.contains(path)
        };
        let mut closure =
            self.discover_link_closure(&driver, capture, driver.search.clone(), &generated)?;
        let preserve_search =
            preserve_search || closure.incomplete || driver.compilation.incomplete;
        let environment_layout = native
            .map(super::NativePreparation::managed_environment)
            .transpose()?
            .flatten();
        let mut managed = managed_driver_environment(
            self,
            &driver,
            &closure,
            capture,
            environment_layout.as_deref(),
        )?;
        let needs_lto_discovery = if managed
            && let Some(environment) = &environment_layout
            && let Some(lto) = &driver.gcc_lto
            && driver.plugin_loader != driver::PluginLoader::Ignored
        {
            !lto.managed_tools(self, capture, environment)?
        } else {
            false
        };
        // Share the section-header proof with link relocation; a large
        // archive need not be inspected twice just to classify the inputs.
        let ordinary = std::cell::OnceCell::new();
        let ordinary_inputs = || *ordinary.get_or_init(|| self.ordinary_link_inputs(&closure));
        if !managed || needs_lto_discovery {
            self.extend_deferred_lto(
                &mut driver,
                &closure,
                capture,
                !generated_paths.is_empty(),
                &ordinary_inputs,
            )?;
            if managed {
                managed = managed_driver_environment(
                    self,
                    &driver,
                    &closure,
                    capture,
                    environment_layout.as_deref(),
                )?;
            }
        }
        let generated = |path: &Path| {
            generated_paths.contains(path) || driver.compilation.generated.contains(path)
        };
        if managed
            && let Some(records) = selected.as_mut()
            && let Some(environment) = environment_layout.as_ref()
        {
            self.managed_link_records(&driver, &closure, capture, environment, records)?;
        }
        let tools = self.prepare_selected_link_toolchain(
            managed,
            &driver,
            &closure,
            capture,
            &generated,
            preserve_search,
        )?;
        // Decide relocation using exactly the worker's effective environment.
        // The verified loader closure replaces the caller's search path, and
        // ordinary driver execution does not retain orchestration variables.
        let mut environment =
            execution_environment(capture, &tools, preserve_search || driver.opaque_driver);
        let project_source = relocate_relative.is_some()
            && driver.native_elf_linker
            && !driver.opaque_driver
            && !closure.information_exit
            && !closure.incomplete;
        let source = driver.compilation.resolve_pending_source(
            &driver.executable,
            &self.physical(&capture.cwd)?,
            &environment,
            project_source,
        )?;
        let (mut relative_root, compound) = relocate_relative.map_or((None, None), |_| {
            self.select_driver_coordinates(
                &mut driver,
                &closure,
                capture,
                &environment,
                &ordinary_inputs,
                source,
            )
        });
        let generated = |path: &Path| {
            generated_paths.contains(path) || driver.compilation.generated.contains(path)
        };
        let independent_output_arguments = relative_root.as_deref().and_then(|root| {
            independent_output_arguments(
                &driver,
                &closure,
                capture,
                &ordinary_inputs,
                compound.as_ref().map(|source| (source, root)),
            )
        });
        let mut inputs = self.package_builder();
        if compound.is_some() {
            inputs.add_dir(&capture.cwd)?;
        }
        let normalized = self.normalize_archives(
            &driver,
            &closure,
            preserve_search || driver.compilation.incomplete,
            &generated,
            native,
        )?;
        let retained_environment = environment_layout
            .as_ref()
            .map(|environment| environment.layout())
            .transpose()?;
        // A projected root may be an alias of its real directory. Match the
        // same coordinate used by the package builder's relocation.
        let projected_root = relative_root
            .as_ref()
            .map(|root| root.canonicalize().unwrap_or_else(|_| root.clone()));
        self.add_selected_link_inputs(
            &mut inputs,
            &mut driver,
            &mut closure,
            generated_paths,
            normalized,
            (
                retained_environment.as_deref(),
                projected_root.as_deref(),
                selected.as_mut(),
            ),
        )?;
        let linker_companions = linker_companion_outputs(&closure);
        let (inputs, projected_arguments) =
            finish_driver_mapping(inputs, compound, &mut relative_root, &mut environment)?;
        Ok(DirectDriverPlan {
            selected,
            tools,
            inputs,
            projected_arguments,
            outputs: combined_driver_outputs(
                driver.compilation.auxiliary,
                closure.outputs,
                driver.compilation.outputs,
            ),
            linker_companions,
            links: driver.links,
            independent_output_arguments: relative_root.as_ref().and(independent_output_arguments),
            relative_root,
            environment,
        })
    }
}

fn linker_companion_outputs(closure: &closure::LinkClosure) -> auxiliary::AuxiliaryOutputs {
    let mut linker_companions = auxiliary::AuxiliaryOutputs::default();
    for (path, presence) in &closure.outputs {
        if closure.primary_output.as_ref() != Some(path) {
            linker_companions.file(path.clone(), presence.required());
        }
    }
    linker_companions
}

fn observe_compound_source(
    driver: &mut driver::DriverPlan,
    closure: &closure::LinkClosure,
    capture: &super::link_capture::CapturedInvocation,
    environment: &BTreeMap<OsString, OsString>,
) -> Option<compile::SourceObservation> {
    let probe = driver.compilation.source_probe.as_ref()?;
    if !(driver.native_elf_linker || (probe.is_module() && !driver.links))
        || driver.opaque_driver
        || closure.information_exit
    {
        return None;
    }
    match probe.observe(
        &driver.executable,
        &capture.cwd,
        environment,
        &driver.compilation.generated,
        &driver.compilation.assembler_dirs,
    ) {
        Ok((source, paths)) => {
            driver.compilation.inputs.extend(
                paths
                    .files
                    .into_iter()
                    .chain(paths.executed_files)
                    .chain(paths.interpreter_files)
                    .filter(|path| path.is_file() && !driver.compilation.generated.contains(path)),
            );
            driver.compilation.directories.extend(paths.directories);
            driver.compilation.incomplete = source.is_none();
            source
        }
        Err(error) => {
            driver.compilation.incomplete = true;
            debug!("compound source observation rejected: {error:#}");
            None
        }
    }
}

fn finish_driver_mapping(
    inputs: pkg::ToolchainPackageBuilder,
    compound: Option<compile::ProjectedSource>,
    relative_root: &mut Option<PathBuf>,
    environment: &mut BTreeMap<OsString, OsString>,
) -> Result<(MappedTree, Option<Vec<OsString>>)> {
    let Some(root) = relative_root.as_ref() else {
        return Ok((inputs.into_native_mapping()?, None));
    };
    // Decide the immutable layout before admission, without keeping a second
    // physical execution contract around for speculative retries.
    let candidate = inputs
        .clone()
        .with_root_mapping(root.clone(), PathBuf::from(relocation::LOGICAL_ROOT))
        .and_then(pkg::ToolchainPackageBuilder::into_native_mapping)
        .and_then(|mut candidate| {
            if let Some(projected) = &compound {
                projected.prepare_generated_parents(&mut candidate)?;
            }
            Ok(candidate)
        });
    match candidate {
        Ok(candidate) => {
            let arguments = compound.map(|projected| {
                *environment = projected.environment;
                projected.arguments
            });
            Ok((candidate, arguments))
        }
        Err(error) => {
            debug!("driver coordinate mapping unavailable: {error:#}");
            *relative_root = None;
            Ok((inputs.into_native_mapping()?, None))
        }
    }
}
