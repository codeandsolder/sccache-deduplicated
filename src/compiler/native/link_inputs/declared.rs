//! Rust links execute with the selected SDK and explicit inputs already
//! mounted. No linker invocation is intercepted or replayed.
use super::{LinkInputs, RustLinkTarget, auxiliary::AuxiliaryOutputs, closure, driver};
use crate::{
    build_runtime::{ContentId, PreparedTree, TreeEntry, TreePath},
    compiler::{native::NativePreparation, response_files::ResponseBudget},
    dist::pkg,
    server::shared::installations::PreparedEnvironment,
};
use anyhow::{Context as _, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

#[derive(Default)]
pub(super) struct Fragment {
    pub(super) outputs: BTreeSet<PathBuf>,
    files: BTreeSet<PathBuf>,
    search: BTreeSet<PathBuf>,
    responses: BTreeMap<PathBuf, Vec<u8>>,
    tools: BTreeSet<PathBuf>,
    sdk_roots: BTreeSet<PathBuf>,
    linker_words: Vec<OsString>,
    native_search: Vec<PathBuf>,
}

fn driver_words(words: Vec<OsString>, fragment: &mut Fragment) -> Vec<OsString> {
    let mut forwarded = Vec::new();
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        let bytes = word.as_bytes();
        if bytes == b"-Xlinker" {
            forwarded.extend(words.next());
        } else if let Some(value) = bytes.strip_prefix(b"-Wl,") {
            forwarded.extend(
                value
                    .split(|byte| *byte == b',')
                    .map(OsStr::from_bytes)
                    .map(OsStr::to_owned),
            );
        } else if matches!(bytes, b"-L" | b"-l") {
            forwarded.push(word);
            forwarded.extend(words.next());
        } else if matches!(
            bytes,
            b"-specs" | b"--specs" | b"-B" | b"--sysroot" | b"-isysroot" | b"--gcc-toolchain"
        ) {
            if let Some(value) = words.next() {
                let path = PathBuf::from(value);
                if matches!(bytes, b"-specs" | b"--specs") {
                    fragment.files.insert(path);
                } else {
                    fragment.sdk_roots.insert(path);
                }
            }
        } else if let Some(path) = bytes
            .strip_prefix(b"-specs=")
            .or_else(|| bytes.strip_prefix(b"--specs="))
        {
            fragment
                .files
                .insert(PathBuf::from(OsStr::from_bytes(path)));
        } else if let Some(path) = bytes
            .strip_prefix(b"-B")
            .or_else(|| bytes.strip_prefix(b"--sysroot="))
            .or_else(|| bytes.strip_prefix(b"--gcc-toolchain="))
            .or_else(|| bytes.strip_prefix(b"-isysroot"))
        {
            fragment
                .sdk_roots
                .insert(PathBuf::from(OsStr::from_bytes(path)));
        } else if let Some(name) = bytes.strip_prefix(b"-fuse-ld=") {
            let name = match name {
                b"bfd" => b"ld.bfd".to_vec(),
                b"gold" => b"ld.gold".to_vec(),
                b"lld" => b"ld.lld".to_vec(),
                b"mold" => b"ld.mold".to_vec(),
                other => other.to_vec(),
            };
            fragment
                .tools
                .insert(PathBuf::from(OsString::from_vec(name)));
        } else if bytes.starts_with(b"-L") || bytes.starts_with(b"-l") || !bytes.starts_with(b"-") {
            forwarded.push(word);
        }
    }
    forwarded
}

impl LinkInputs {
    pub(super) fn declared_fragment(&self, arguments: &[OsString]) -> Result<Fragment> {
        let Some(target) = &self.rust_target else {
            return Ok(Fragment::default());
        };
        let options = crate::compiler::rust::native_link_discovery(arguments)?;
        let mut fragment = Fragment {
            native_search: options.native_search,
            ..Fragment::default()
        };
        fragment
            .search
            .extend(fragment.native_search.iter().cloned());
        let mut words = options.pre_link_args;
        words.extend(options.link_args);
        let coff = matches!(target.flavor.as_str(), "msvc" | "msvc-lld");
        let mut budget = ResponseBudget::default();
        if target.flavor.ends_with("-cc") {
            let (expanded, responses) = closure::expand_response(
                &words,
                &self.cwd,
                closure::ResponseSyntax::Gnu,
                &mut budget,
                |path| Ok(closure::ResponseSource::File(self.physical(path)?)),
            )?;
            fragment.responses.extend(responses);
            words = driver_words(expanded, &mut fragment);
        }
        if coff {
            words = driver::coff_environment_arguments(
                words,
                &self.environment.iter().cloned().collect(),
                &mut budget,
            )?;
        }
        let syntax = closure::ResponseSyntax::for_linker(coff, &words)?;
        let (words, responses) =
            closure::expand_response(&words, &self.cwd, syntax, &mut budget, |path| {
                Ok(closure::ResponseSource::File(self.physical(path)?))
            })?;
        fragment.responses.extend(responses);
        let reproduce = self
            .environment
            .iter()
            .rev()
            .find(|(name, _)| name == "LLD_REPRODUCE")
            .map(|(_, value)| Path::new(value));
        let declared = closure::declared_paths(words.clone(), coff, reproduce)?;
        fragment.outputs = declared.outputs;
        fragment.linker_words = words;
        fragment.files.extend(declared.files);
        fragment.search.extend(declared.search);
        Ok(fragment)
    }
}

fn link_file(path: &Path) -> bool {
    path.extension().is_some_and(|ext| {
        [
            "a", "so", "lib", "dll", "dylib", "o", "obj", "ld", "lds", "tbd",
        ]
        .iter()
        .any(|name| ext.eq_ignore_ascii_case(name))
    }) || path
        .file_name()
        .is_some_and(|name| name.as_bytes().windows(4).any(|part| part == b".so."))
}

/// Native search directories contain libraries which can be selected by
/// compiler-emitted metadata as well as by an explicit linker argument.
fn search_candidates(directory: &Path) -> Result<BTreeSet<PathBuf>> {
    let mut files = BTreeSet::new();
    if directory.is_dir() {
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if link_file(&path) && path.is_file() {
                files.insert(path);
            }
        }
    }
    Ok(files)
}

/// Only inspect actual containers. Ordinary ELF, COFF and regular archives
/// already have their complete contents in the declared input file.
fn external_container(path: &Path) -> Result<bool> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut prefix = [0; 64];
    let length = file.read(&mut prefix)?;
    let prefix = &prefix[..length];
    Ok(prefix.starts_with(b"!<thin>\n")
        || (!prefix.is_empty()
            && prefix
                .iter()
                .all(|byte| byte.is_ascii_graphic() || byte.is_ascii_whitespace())
            && !prefix.starts_with(b"!<arch>\n")
            && object::FileKind::parse(prefix).is_err()))
}

fn capture_sdk_root(builder: &mut pkg::ToolchainPackageBuilder, root: &Path) -> Result<()> {
    if root == Path::new("/") {
        return Ok(());
    }
    for relative in ["lib", "lib64", "usr/lib", "usr/lib64", "bin", "usr/bin"] {
        let directory = root.join(relative);
        if !directory.is_dir() {
            continue;
        }
        for entry in walkdir::WalkDir::new(directory).follow_links(false) {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() && (link_file(path) || relative.ends_with("bin")) {
                builder.add_file(path.to_owned())?;
            }
        }
    }
    Ok(())
}

/// The unmanaged developer/CI installation has no admitted SDK image.
/// Inventory the installed tool's package dependencies, never run it to
/// discover a link. The package database, not an invocation, owns this fact.
/// GCC's private collect2 may live under libexec; omitting it silently
/// replaces rustc's selected bundled LLD with the default system linker.
#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn installed_sdk_files(
    native: &NativePreparation,
    tools: &BTreeSet<PathBuf>,
) -> Result<Vec<PathBuf>> {
    let database = PathBuf::from("/var/lib/dpkg/status");
    if !database.try_exists()? {
        // Minimal caller images can supply the native compiler and sysroot
        // without exposing a host package database. Use only visible entries.
        return super::gnu_sdk::base_files();
    }
    let digest = native
        .installed_file_digests(&[database])
        .context("read installed Debian SDK database")?[0]
        .id;
    let key =
        sccache_binary_codec::encoding().digest(b"rust-native-debian-sdk-v2", &(digest, tools))?;
    native.installed_tree_memo().memo_value(key, || {
        let output = std::process::Command::new("/bin/sh")
            .arg("-ec").arg(r#"
owners=$(
    for tool do
        dpkg-query -S "$(readlink -f "$tool")" 2>/dev/null | sed -n '1s/: .*//p'
    done
    printf '%s\n' libc6-dev
)
# Installed package dependency information; no executable discovery.
packages=$(apt-cache depends --installed --recurse --important $owners | awk '/^[[:alnum:]][[:alnum:]+.:-]*$/ {print}' | sort -u)
{ dpkg-query -L $packages $owners 2>/dev/null || :; } | sort -u
"#).arg("sdk").args(tools).output()?;
        ensure!(output.status.success(), "installed native SDK inventory failed");
        Ok(output.stdout.split(|byte| *byte == b'\n')
            .filter(|path| path.starts_with(b"/usr/lib/") || path.starts_with(b"/usr/libexec/") || path.starts_with(b"/lib/") || path.starts_with(b"/lib64/") || path.starts_with(b"/usr/bin/") || path.starts_with(b"/bin/"))
            .map(|path| PathBuf::from(OsStr::from_bytes(path)))
            .filter(|path| path.is_file() && (link_file(path) || path.starts_with("/usr/bin") || path.starts_with("/bin") || path.file_name().is_some_and(|name| !name.as_bytes().contains(&b'.'))))
            .collect::<BTreeSet<_>>().into_iter().collect())
    })
}

#[cfg(not(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn installed_sdk_files(_: &NativePreparation, _: &BTreeSet<PathBuf>) -> Result<Vec<PathBuf>> {
    anyhow::bail!("native linking requires an admitted SDK on this platform")
}

fn tool_paths(
    input: &LinkInputs,
    target: &RustLinkTarget,
    fragment: &Fragment,
) -> Result<BTreeSet<PathBuf>> {
    let environment = input
        .environment
        .iter()
        .cloned()
        .collect::<BTreeMap<_, _>>();
    let mut tools = BTreeSet::new();
    // rust-lld is part of the selected Rust release and rustc supplies its
    // own private linker search directory. Do not select a PATH substitute.
    if target.name != "rust-lld" {
        tools.insert(driver::locate(
            &target.name,
            &input.cwd,
            &environment,
            input,
        )?);
    }
    // An explicitly selected native GNU compiler driver is not the final
    // linker. Its private collect2 searches for the unsuffixed executable,
    // which can be a distro alternatives alias absent from package lists.
    if target.native
        && target.flavor == "gnu-cc"
        && let Ok(ld) = driver::locate(OsStr::new("ld"), &input.cwd, &environment, input)
    {
        tools.insert(ld);
    }
    for tool in &fragment.tools {
        tools.insert(driver::locate(
            tool.as_os_str(),
            &input.cwd,
            &environment,
            input,
        )?);
    }
    Ok(tools)
}

fn declared_tools(
    native: &NativePreparation,
    target: &RustLinkTarget,
    tools: &BTreeSet<PathBuf>,
    managed: Option<&crate::server::shared::installations::ManagedEnvironment>,
    builder: &mut pkg::ToolchainPackageBuilder,
) -> Result<BTreeSet<ContentId>> {
    let mut sdk = BTreeSet::new();
    if let Some(environment) = managed {
        for tool in tools {
            if let Some(id) = environment.compiler_identity(tool).or_else(|| {
                tool.canonicalize()
                    .ok()
                    .and_then(|path| environment.compiler_identity(&path))
            }) {
                sdk.insert(id);
            } else if let Some(blob) = environment.file(tool)? {
                sdk.insert(blob.id);
            } else {
                // External tools are ordinary declared files. Their SDK
                // dependencies must be supplied by explicit roots.
                builder.add_file(tool.clone())?;
            }
        }
    } else if target.native || target.flavor.ends_with("-cc") || !tools.is_empty() {
        for path in installed_sdk_files(native, tools)?
            .into_iter()
            .chain(tools.iter().cloned())
        {
            builder
                .add_file(path.clone())
                .with_context(|| format!("stage Rust SDK file {}", path.display()))?;
        }
    }
    Ok(sdk)
}

pub(in crate::compiler::native) struct DeclaredLink {
    pub tree: PreparedTree,
    pub identity: ContentId,
    pub outputs: AuxiliaryOutputs,
}

/// The managed namespace already contains this exact operand. Its selected
/// content is a dependency, but other files in that directory are not.
fn managed_operand(
    layout: Option<&PreparedEnvironment>,
    builder: &pkg::ToolchainPackageBuilder,
    physical: &Path,
) -> Result<Option<(TreePath, ContentId)>> {
    let Some(layout) = layout else {
        return Ok(None);
    };
    let destination = builder.native_path(physical)?;
    if physical.as_os_str().as_bytes().strip_prefix(b"/") != Some(destination.as_bytes()) {
        return Ok(None);
    }
    Ok(layout.file(physical)?.map(|blob| (destination, blob.id)))
}

impl LinkInputs {
    fn capture_declared_closure(
        &self,
        target: &RustLinkTarget,
        fragment: &mut Fragment,
        builder: &mut pkg::ToolchainPackageBuilder,
        layout: Option<&PreparedEnvironment>,
    ) -> Result<()> {
        let coff = matches!(target.flavor.as_str(), "msvc" | "msvc-lld");
        let mut words = std::mem::take(&mut fragment.linker_words);
        for path in &fragment.search {
            let directory = self.physical(path)?;
            if directory.is_dir() {
                builder.add_dir(&directory)?;
            }
            for file in search_candidates(&directory)? {
                // Already admitted SDK candidates do not need capture or
                // identity contributions just because they are available.
                // Explicitly selected operands are collected below.
                if managed_operand(layout, builder, &file)?.is_some() {
                    continue;
                }
                if !coff && external_container(&file)? {
                    words.push(file.clone().into_os_string());
                }
                fragment.files.insert(file);
            }
        }
        if coff || words.is_empty() {
            return Ok(());
        }
        let search = closure::LinkerSearch {
            missing: closure::MissingInputPolicy::Observed,
            coff,
            default_paths: fragment.native_search.clone(),
            coff_library_path: fragment.native_search.clone(),
            ..closure::LinkerSearch::default()
        };
        let selected = closure::LinkClosure::discover_prepared(
            words,
            &self.cwd,
            search,
            BTreeSet::new(),
            &|path| self.physical(path),
            &|_| Ok(closure::LinkFileState::Caller),
            &|path, budget| budget.read(&self.physical(path)?),
        )?;
        fragment.files.extend(selected.files);
        fragment.responses.extend(selected.snapshots);
        for path in selected.directories {
            let path = self.physical(&path)?;
            if path.is_dir() {
                builder.add_dir(&path)?;
            }
        }
        Ok(())
    }

    fn declare_environment_paths(&self, fragment: &mut Fragment) {
        for (name, value) in &self.environment {
            match name.to_str() {
                Some("LIBRARY_PATH" | "LD_LIBRARY_PATH") => {
                    fragment.search.extend(std::env::split_paths(value));
                    if name == "LIBRARY_PATH" {
                        fragment.native_search.extend(std::env::split_paths(value));
                    }
                }
                Some("LIB") => fragment.search.extend(
                    value
                        .as_bytes()
                        .split(|byte| *byte == b';')
                        .map(OsStr::from_bytes)
                        .map(PathBuf::from),
                ),
                Some("STAGING_DIR" | "SDKROOT" | "GCC_EXEC_PREFIX" | "COMPILER_RT_PATH")
                    if !value.is_empty() =>
                {
                    fragment.sdk_roots.insert(PathBuf::from(value));
                }
                Some("COMPILER_PATH") => fragment.sdk_roots.extend(std::env::split_paths(value)),
                _ => {}
            }
        }
    }

    fn capture_declared_files(
        &self,
        builder: &mut pkg::ToolchainPackageBuilder,
        layout: Option<&PreparedEnvironment>,
        inputs: BTreeSet<PathBuf>,
        responses: BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<BTreeMap<TreePath, ContentId>> {
        let mut selected = BTreeMap::new();
        for path in inputs {
            let physical = self.physical(&path)?;
            if let Some((path, identity)) = managed_operand(layout, builder, &physical)? {
                selected.insert(path, identity);
            } else if physical.is_file() {
                builder.add_file(physical)?;
            }
        }
        for (path, bytes) in responses {
            builder.add_file_bytes(&self.physical(&path)?, bytes)?;
        }
        Ok(selected)
    }

    pub(in crate::compiler::native) fn prepare_declared(
        &self,
        native: &NativePreparation,
        arguments: &[OsString],
    ) -> Result<Option<DeclaredLink>> {
        let Some(target) = &self.rust_target else {
            return Ok(None);
        };
        let mut fragment = self
            .declared_fragment(arguments)
            .context("resolve Rust linker arguments and response files")?;
        let tools =
            tool_paths(self, target, &fragment).context("locate declared Rust linker tools")?;
        let mut builder = self.package_builder();
        let managed = native.managed_environment()?;
        let sdk = declared_tools(native, target, &tools, managed.as_deref(), &mut builder)
            .context("prepare Rust link SDK and tool aliases")?;
        self.declare_environment_paths(&mut fragment);
        for root in &fragment.sdk_roots {
            capture_sdk_root(&mut builder, &self.physical(root)?)?;
        }
        let layout = managed
            .as_ref()
            .map(|environment| environment.layout())
            .transpose()?;
        self.capture_declared_closure(target, &mut fragment, &mut builder, layout.as_deref())
            .context("resolve declared Rust native-library closure")?;
        let mut files = self
            .capture_declared_files(
                &mut builder,
                layout.as_deref(),
                fragment.files,
                fragment.responses,
            )
            .context("capture declared Rust linker files")?;
        let tree = native
            .prepare_toolchain_mapping(builder.into_native_mapping()?)
            .context("prepare declared Rust linker tree")?;
        // Bind declared native input names and bytes; directory timestamps and
        // the complete image identity do not partition Rust result reuse.
        files.extend(
            tree.manifest()
                .entries
                .iter()
                .filter_map(|(path, entry)| match entry {
                    TreeEntry::File { blob, .. } => Some((path.clone(), blob.id)),
                    _ => None,
                }),
        );
        let environment = self
            .environment
            .iter()
            .filter(|(name, _)| {
                crate::compiler::c_driver_environment::link_caller_variable(name)
                    && !matches!(
                        name.to_str(),
                        Some("PATH" | "COMPILER_PATH" | "LD_LIBRARY_PATH")
                    )
            })
            .map(|(name, value)| (name, value))
            .collect::<BTreeMap<_, _>>();
        // Preserve the existing key encoding for unchanged explicit inputs,
        // including unmanaged builds. Only the removed SDK inventory and
        // newly selected managed operands change the key's contents.
        let files = files.into_iter().collect::<Vec<_>>();
        let identity = ContentId(sccache_binary_codec::encoding().digest(
            b"declared-rust-link-v1",
            &(&target.name, &target.flavor, sdk, files, environment),
        )?);
        let mut outputs = AuxiliaryOutputs::default();
        for path in fragment.outputs {
            if self.physical(&path)?.parent().is_some_and(Path::is_dir) {
                outputs.file(path, false);
            }
        }
        Ok(Some(DeclaredLink {
            tree,
            identity,
            outputs,
        }))
    }
}

#[test]
fn managed_search_path_only_keys_declared_library() -> Result<()> {
    use crate::build_runtime::{MappedTree, TreeMetadata};

    let dir = tempfile::tempdir()?;
    let cwd = dir.path().canonicalize()?;
    let selected = cwd.join("libselected.a");
    let unrelated = cwd.join("libunrelated.a");
    // Search candidates must exist at the caller; the managed identities
    // are authoritative and do not require reading either file again.
    std::fs::write(&selected, b"selected")?;
    std::fs::write(&unrelated, b"unrelated")?;
    let input = LinkInputs::new(
        "/bin/false".into(),
        cwd.clone(),
        Vec::new(),
        &crate::dist::PathTransformer::new(),
    );
    let target = RustLinkTarget {
        name: "ld".into(),
        flavor: "gnu".into(),
        native: true,
    };
    let run = |selected_bytes: &[u8], unrelated_bytes: &[u8]| -> Result<_> {
        let mut builder = input.package_builder();
        let mut image = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        for (path, bytes) in [(&selected, selected_bytes), (&unrelated, unrelated_bytes)] {
            image.add_bytes(
                builder.native_path(path)?,
                bytes.to_vec(),
                TreeMetadata::compiler_file(0o644),
            )?;
        }
        let layout = PreparedEnvironment::whole(image.prepare()?);
        let mut fragment = Fragment {
            files: BTreeSet::from([selected.clone()]),
            search: BTreeSet::from([cwd.clone()]),
            ..Fragment::default()
        };
        input.capture_declared_closure(&target, &mut fragment, &mut builder, Some(&layout))?;
        let files = input.capture_declared_files(
            &mut builder,
            Some(&layout),
            fragment.files,
            fragment.responses,
        )?;
        let staged = builder.into_native_mapping()?.prepare()?;
        assert!(
            staged
                .manifest()
                .entries
                .values()
                .all(|entry| matches!(entry, TreeEntry::Directory(_)))
        );
        Ok(files)
    };
    let first = run(b"selected", b"unrelated")?;
    assert_eq!(first, run(b"selected", b"changed unrelated")?);
    assert_ne!(first, run(b"changed selected", b"unrelated")?);
    assert_eq!(first.len(), 1);
    Ok(())
}
