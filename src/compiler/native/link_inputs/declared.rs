//! Rust links execute with the selected SDK and explicit inputs already
//! mounted. No linker invocation is intercepted or replayed.
use super::{LinkInputs, RustLinkTarget, auxiliary::AuxiliaryOutputs, closure, driver};
use crate::{
    build_runtime::{ContentId, PreparedTree, TreeEntry},
    compiler::{native::NativePreparation, response_files::ResponseBudget},
    dist::pkg,
};
use anyhow::{Result, ensure};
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
        let mut fragment = Fragment::default();
        fragment.search.extend(options.native_search);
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
        fragment.outputs = closure::explicit_output_paths(words.clone(), coff, reproduce)?;
        let declared = closure::declared_paths(words, coff)?;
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

/// Explicit native search directories belong to the action, not the SDK.
/// Capture their library candidates without walking unrelated source files.
fn capture_search(builder: &mut pkg::ToolchainPackageBuilder, directory: &Path) -> Result<()> {
    if directory.is_dir() {
        builder.add_dir(directory)?;
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if link_file(&path) && path.is_file() {
                builder.add_file(path)?;
            }
        }
    }
    Ok(())
}

fn capture_sdk_root(builder: &mut pkg::ToolchainPackageBuilder, root: &Path) -> Result<()> {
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
#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn installed_sdk_files(
    native: &NativePreparation,
    tools: &BTreeSet<PathBuf>,
) -> Result<Vec<PathBuf>> {
    let database = PathBuf::from("/var/lib/dpkg/status");
    let digest = native.installed_file_digests(&[database])?[0].id;
    let key =
        sccache_binary_codec::encoding().digest(b"rust-native-debian-sdk-v1", &(digest, tools))?;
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
            .filter(|path| path.starts_with(b"/usr/lib/") || path.starts_with(b"/lib/") || path.starts_with(b"/lib64/") || path.starts_with(b"/usr/bin/") || path.starts_with(b"/bin/"))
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

pub(in crate::compiler::native) struct DeclaredLink {
    pub tree: PreparedTree,
    pub identity: ContentId,
    pub outputs: AuxiliaryOutputs,
}

impl LinkInputs {
    fn declare_environment_paths(&self, fragment: &mut Fragment) {
        for (name, value) in &self.environment {
            match name.to_str() {
                Some("LIBRARY_PATH" | "LD_LIBRARY_PATH") => {
                    fragment.search.extend(std::env::split_paths(value));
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

    pub(in crate::compiler::native) fn prepare_declared(
        &self,
        native: &NativePreparation,
        arguments: &[OsString],
    ) -> Result<Option<DeclaredLink>> {
        let Some(target) = &self.rust_target else {
            return Ok(None);
        };
        let mut fragment = self.declared_fragment(arguments)?;
        let tools = tool_paths(self, target, &fragment)?;
        let mut builder = self.package_builder();
        let managed = native.managed_environment()?;
        let mut sdk = BTreeSet::new();
        if let Some(environment) = &managed {
            for tool in &tools {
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
            if target.native {
                sdk.insert(
                    environment
                        .layout()?
                        .native_sdk_identity(target.arch.as_deref())?,
                );
            }
        } else if target.native || target.flavor.ends_with("-cc") || !tools.is_empty() {
            for path in installed_sdk_files(native, &tools)?
                .into_iter()
                .chain(tools.iter().cloned())
            {
                builder.add_file(path)?;
            }
        }
        self.declare_environment_paths(&mut fragment);
        for root in &fragment.sdk_roots {
            capture_sdk_root(&mut builder, &self.physical(root)?)?;
        }
        for path in &fragment.search {
            capture_search(&mut builder, &self.physical(path)?)?;
        }
        for path in fragment.files {
            let path = self.physical(&path)?;
            if path.is_file() {
                builder.add_file(path)?;
            }
        }
        for (path, bytes) in fragment.responses {
            builder.add_file_bytes(&self.physical(&path)?, bytes)?;
        }
        let tree = native.prepare_toolchain_mapping(builder.into_native_mapping()?)?;
        // Bind declared native input names and bytes; directory timestamps and
        // the complete image identity do not partition Rust result reuse.
        let files = tree
            .manifest()
            .entries
            .iter()
            .filter_map(|(path, entry)| match entry {
                TreeEntry::File { blob, .. } => Some((path, blob.id)),
                _ => None,
            })
            .collect::<Vec<_>>();
        let environment = self
            .environment
            .iter()
            .filter(|(name, _)| {
                crate::compiler::c_driver_environment::link_caller_variable(name)
                    && !matches!(
                        name.to_str(),
                        Some("PATH" | "COMPILER_PATH" | "LIBRARY_PATH" | "LD_LIBRARY_PATH")
                    )
            })
            .map(|(name, value)| (name, value))
            .collect::<BTreeMap<_, _>>();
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
