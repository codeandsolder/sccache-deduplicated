//! Result identity for a graph-declared Rust compilation. Use the already
//! captured source/artifact contents; execution and delivery coordinates
//! are not result identity. No compiler is consulted.
use super::{ARGS, ArgData, ArgsIter, Argument, IntoArg, operands};
use crate::{
    build_runtime::{
        CommandSpec, CompilerPlanRequest, ContentId, PreparedTree, TreeEntry, TreeLayer,
        TreeManifest,
        runtime_receipt::{
            ObservedPath,
            namespace::{ManifestNamespace, ManifestObject, NamespaceLookup},
        },
    },
    dist::PathLayout,
};
use anyhow::{Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

/// Logical namespaces ordered by specificity. These are coordinates for
/// selected input roles, independent of the caller's checkout and lease.
struct Coordinates {
    roots: Vec<(PathBuf, PathBuf)>,
}

impl Coordinates {
    fn new(
        plan: &CompilerPlanRequest,
        layout: &PathLayout,
        command: &CommandSpec,
        arguments: &[Argument<ArgData>],
    ) -> Self {
        let mut roots = vec![(
            layout.runtime_logical_path(plan.source.as_path()),
            PathBuf::from("/source"),
        )];
        if command.cwd.as_path() != roots[0].0 {
            roots.push((
                command.cwd.as_path().to_owned(),
                PathBuf::from("/workspace"),
            ));
        }
        if let Some(generated) = &plan.generated {
            roots.push((
                layout.runtime_logical_path(generated.as_path()),
                PathBuf::from("/generated"),
            ));
        }
        for name in [
            b"CARGO_TARGET_DIR".as_slice(),
            b"CARGO_BUILD_BUILD_DIR",
            b"CARGO_HOME",
        ] {
            if let Some(value) = command.environment.get(name) {
                let role = if name == b"CARGO_HOME" {
                    "/cargo"
                } else {
                    "/build"
                };
                roots.push((PathBuf::from(OsStr::from_bytes(value)), PathBuf::from(role)));
            }
        }
        for (index, link) in arguments
            .iter()
            .filter_map(|arg| match arg.get_data() {
                Some(ArgData::LinkPath(link)) => Some(link),
                _ => None,
            })
            .enumerate()
        {
            // Search roles and order matter; the physical directory name does not.
            let path = command.cwd.as_path().join(&link.path);
            if !roots.iter().any(|(root, _)| path.starts_with(root)) {
                roots.push((path, PathBuf::from(format!("/search/{index}"))));
            }
        }
        roots.sort_by_key(|(root, _)| std::cmp::Reverse(root.components().count()));
        Self { roots }
    }

    fn mapped(&self, path: &Path) -> Option<PathBuf> {
        self.roots.iter().find_map(|(root, logical)| {
            path.strip_prefix(root)
                .ok()
                .map(|suffix| logical.join(suffix))
        })
    }

    fn file(&self, path: &Path) -> PathBuf {
        self.mapped(path).unwrap_or_else(|| {
            let source = self
                .roots
                .iter()
                .find(|(_, logical)| logical == Path::new("/source"))
                .map_or_else(|| Path::new("/"), |(root, _)| root.as_path());
            let common = source
                .ancestors()
                .find(|ancestor| path.starts_with(ancestor))
                .unwrap_or_else(|| Path::new("/"));
            let up = source
                .strip_prefix(common)
                .map_or(0, |suffix| suffix.components().count());
            Path::new("/external")
                .join(up.to_string())
                .join(path.strip_prefix(common).unwrap_or(path))
        })
    }

    fn env(&self, value: &[u8]) -> Vec<u8> {
        let path = Path::new(OsStr::from_bytes(value));
        self.mapped(path)
            .map_or_else(|| value.to_vec(), |path| path.into_os_string().into_vec())
    }
}

fn file_id(namespace: &ManifestNamespace<'_>, path: &Path) -> Result<Option<ContentId>> {
    let lookup = namespace.resolve(
        &ObservedPath::new(path.as_os_str().as_bytes().to_vec())?,
        true,
    )?;
    Ok(match lookup {
        NamespaceLookup::Present {
            object: ManifestObject::Entry(TreeEntry::File { blob, .. }),
            ..
        } => Some(blob.id),
        _ => None,
    })
}

type Records = BTreeSet<(Vec<u8>, ContentId)>;

/// Resolve logical file entries using the admitted manifest. Ignore modes,
/// timestamp, directory membership and hardlink layout in the result key.
fn records(
    tree: &PreparedTree,
    coordinates: &Coordinates,
    registry: Option<&TreeLayer>,
    files: &mut Records,
    extern_files: &BTreeSet<PathBuf>,
) -> Result<()> {
    let manifest = tree.manifest();
    let namespace = ManifestNamespace::new(manifest, BTreeMap::new())?;
    for (path, entry) in &manifest.entries {
        if matches!(entry, TreeEntry::Directory(_)) {
            continue;
        }
        let absolute = Path::new("/").join(OsStr::from_bytes(path.as_bytes()));
        let logical = if let Some(layer) = registry {
            let from = layer
                .source
                .as_ref()
                .context("missing registry source root")?;
            let from = Path::new("/").join(OsStr::from_bytes(from.as_bytes()));
            let Ok(relative) = absolute.strip_prefix(from) else {
                continue;
            };
            Path::new("/source").join(relative)
        } else {
            coordinates.file(&absolute)
        };
        let id = if let TreeEntry::File { blob, .. } = entry {
            blob.id
        } else {
            let Some(id) = file_id(&namespace, &absolute)? else {
                continue;
            };
            id
        };
        if registry.is_none() && extern_files.contains(&absolute) {
            continue;
        }
        files.insert((logical.into_os_string().into_vec(), id));
    }
    Ok(())
}

fn environment(
    plan: &CompilerPlanRequest,
    command: &CommandSpec,
    coordinates: &Coordinates,
    names: &crate::dist::pkg::RustSourceEnvironment,
) -> BTreeMap<Vec<u8>, Vec<u8>> {
    command
        .environment
        .iter()
        .filter(|(name, _)| {
            names.literal.contains(*name)
                || names.coordinates.contains(*name)
                || plan.environment_inputs.contains(*name)
                || matches!(
                    name.as_slice(),
                    b"RUSTC_BOOTSTRAP"
                        | b"RUST_MODFILE"
                        | b"CLIPPY_ARGS"
                        | b"CLIPPY_CONF_DIR"
                        | b"CLIPPY_DISABLE_DOCS_LINKS"
                        | b"CARGO_PKG_RUST_VERSION"
                        | b"CARGO_PRIMARY_PACKAGE"
                )
                || matches!(
                    name.as_slice(),
                    b"CARGO_PKG_NAME"
                        | b"CARGO_PKG_VERSION"
                        | b"CARGO_CRATE_NAME"
                        | b"CARGO_BIN_NAME"
                )
        })
        .map(|(name, value)| {
            let value = if names.literal.contains(name) || plan.environment_inputs.contains(name) {
                value.clone()
            } else {
                coordinates.env(value)
            };
            (name.clone(), value)
        })
        .collect()
}

type ArgumentPairs = Vec<(OsString, Option<OsString>)>;
type Externs = BTreeSet<(String, Option<ContentId>)>;
type Search = Vec<(String, Vec<u8>)>;
struct Arguments {
    pairs: ArgumentPairs,
    externs: Externs,
    extern_files: BTreeSet<PathBuf>,
    search: Search,
}

/// Bind externs by name and actual bytes, not artifact directory or filename.
/// Normalize the other typed path operands without interpreting arbitrary
/// argument values as paths.
fn arguments(
    command: &CommandSpec,
    parsed: Vec<Argument<ArgData>>,
    manifest: &TreeManifest,
    coordinates: &Coordinates,
) -> Result<Arguments> {
    let namespace = ManifestNamespace::new(manifest, BTreeMap::new())?;
    let cwd = command.cwd.as_path();
    let mut pairs = Vec::new();
    let mut externs = BTreeSet::new();
    let mut search = Vec::new();
    let mut target = None;
    let mut extern_files = BTreeSet::new();
    for mut argument in parsed {
        if let Some(ArgData::Extern(binding)) = argument.get_data() {
            let id = binding
                .value
                .as_ref()
                .map(|path| {
                    let path = cwd.join(path);
                    extern_files.insert(path.clone());
                    file_id(&namespace, &path)?.context("missing declared Rust extern")
                })
                .transpose()?;
            externs.insert((binding.key.clone(), id));
            continue;
        }
        if let Some(ArgData::LinkPath(link)) = argument.get_data() {
            if !matches!(link.kind.as_str(), "dependency" | "crate") {
                // Native search order can select libraries with the same name.
                search.push((
                    link.kind.clone(),
                    coordinates
                        .file(&cwd.join(&link.path))
                        .into_os_string()
                        .into_vec(),
                ));
            }
            continue;
        }
        if matches!(
            argument.flag_str(),
            Some("--remap-path-prefix" | "--remap-path-scope")
        ) || matches!(
            argument.get_data(),
            Some(ArgData::OutDir(_) | ArgData::OutputFile(_))
        ) {
            continue;
        }
        if matches!(argument.flag_str(), Some("--error-format" | "--json"))
            || matches!(argument.get_data(), Some(ArgData::CodeGen(option))
                if super::option_is(&option.key, "incremental"))
            || matches!(argument.get_data(), Some(ArgData::Unstable(option))
                if super::option_is(&option.key, "remap-cwd-prefix")
                    || super::option_is(&option.key, "remap-path-scope"))
        {
            continue;
        }
        if let Some(ArgData::Sysroot(_)) = argument.get_data() {
            // Selected implementation and target libraries bind the sysroot.
            continue;
        }
        operands::map_paths(&mut argument, |role, path| {
            let absolute = cwd.join(path);
            Some(if role == operands::Role::Output {
                PathBuf::from("/output")
            } else if role == operands::Role::File
                && let Some(id) = file_id(&namespace, &absolute).ok()?
            {
                Path::new("/input")
                    .join(id.to_hex())
                    .join(absolute.file_name()?)
            } else {
                coordinates.file(&absolute)
            })
        })
        .context("normalize declared Rust path operand")?;
        let flag = argument.flag_or_raw().to_owned();
        let value = match argument {
            Argument::WithValue(_, value, _) => Some(value.into_arg_os_string()),
            _ => None,
        };
        if flag == "--target" {
            target = value;
        } else {
            pairs.push((flag, value));
        }
    }
    Ok(Arguments {
        pairs: super::super::rust_key_arguments::normalize(&pairs, target.as_deref()),
        externs,
        extern_files,
        search,
    })
}

pub(in crate::compiler) fn key(
    plan: &CompilerPlanRequest,
    command: &CommandSpec,
    layout: &PathLayout,
    tree: &PreparedTree,
    registry: Option<&(PreparedTree, TreeLayer)>,
    observed: crate::dist::pkg::RustSourceEnvironment,
) -> Result<ContentId> {
    let parsed = ArgsIter::new(
        command
            .arguments
            .iter()
            .map(|argument| OsString::from_vec(argument.clone())),
        ARGS,
    )
    .with_double_dashes()
    .collect::<std::result::Result<Vec<_>, _>>()?;
    let coordinates = Coordinates::new(plan, layout, command, &parsed);
    let arguments = arguments(command, parsed, tree.manifest(), &coordinates)?;
    let mut files = BTreeSet::new();
    records(
        tree,
        &coordinates,
        None,
        &mut files,
        &arguments.extern_files,
    )?;
    if let Some((tree, layer)) = registry {
        records(
            tree,
            &coordinates,
            Some(layer),
            &mut files,
            &arguments.extern_files,
        )?;
    }
    let environment = environment(plan, command, &coordinates, &observed);
    let pairs = arguments
        .pairs
        .into_iter()
        .map(|(flag, value)| (flag.into_vec(), value.map(OsString::into_vec)))
        .collect::<Vec<_>>();
    Ok(ContentId(sccache_binary_codec::encoding().digest(
        b"declared-rust-semantic-inputs-v3\0",
        &(
            pairs,
            arguments.externs,
            arguments.search,
            files,
            environment,
        ),
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{AddressSpaceLayout, BuildPath, MappedTree, TreeMetadata, TreePath};

    fn identity(
        root: &str,
        filename: &str,
        source: &[u8],
        dependency: &[u8],
        (observed, unrelated, declared): (&str, &str, &str),
        alias: &str,
    ) -> Result<ContentId> {
        let path = |suffix: &str| BuildPath::new(format!("{root}/{suffix}").into_bytes());
        let artifact = format!("{root}/target/{filename}");
        let plan = CompilerPlanRequest {
            source: path("source")?,
            registry: None,
            cargo_metadata: None,
            environment_inputs: BTreeSet::from([b"BUILD_SETTING".to_vec()]),
            source_exclusions: BTreeSet::new(),
            artifacts: BTreeSet::from([BuildPath::new(artifact.as_bytes().to_vec())?]),
            artifact_directories: BTreeSet::from([path("target")?]),
            generated: None,
            dep_info: None,
            outputs: BTreeSet::from([path("target/out.rlib")?]),
            early_outputs: BTreeSet::new(),
        };
        let mut mapped = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        for (file, bytes) in [
            (format!("{root}/source/lib.rs"), source),
            (artifact.clone(), dependency),
        ] {
            mapped.add_bytes(
                TreePath::new(file.trim_start_matches('/').as_bytes().to_vec())?,
                bytes.to_vec(),
                TreeMetadata::compiler_file(0o644),
            )?;
        }
        let tree = mapped.prepare()?;
        let command = CommandSpec {
            address_space: AddressSpaceLayout::Inherited,
            umask: 0o022,
            executable: BuildPath::new(b"/rust/bin/rustc".to_vec())?,
            argv0: None,
            stdin: None,
            cwd: path("source")?,
            arguments: [
                "lib.rs".to_owned(),
                "--crate-name=example".into(),
                "--crate-type=rlib".into(),
                format!("--extern={alias}={artifact}"),
                format!("--out-dir={root}/target"),
                format!("--remap-path-prefix={root}=/logical"),
            ]
            .into_iter()
            .map(String::into_bytes)
            .collect(),
            environment: BTreeMap::from([
                (b"OBSERVED".to_vec(), observed.as_bytes().to_vec()),
                (b"UNRELATED".to_vec(), unrelated.as_bytes().to_vec()),
                (b"BUILD_SETTING".to_vec(), declared.as_bytes().to_vec()),
                (
                    b"CARGO_TARGET_DIR".to_vec(),
                    format!("{root}/target").into_bytes(),
                ),
            ]),
        };
        key(
            &plan,
            &command,
            &PathLayout::default(),
            &tree,
            None,
            crate::dist::pkg::RustSourceEnvironment {
                literal: super::super::planned_source::source_facts(source).environment,
                ..Default::default()
            },
        )
    }

    #[test]
    fn declared_results_share_checkouts_and_track_real_inputs() -> Result<()> {
        let source = br#"const S: &str = env!("OBSERVED");"#;
        let baseline = identity(
            "/a",
            "libdep-a.rlib",
            source,
            b"dep",
            ("one", "x", "setting"),
            "dep",
        )?;
        assert_eq!(
            baseline,
            identity(
                "/b",
                "libdep-b.rlib",
                source,
                b"dep",
                ("one", "y", "setting"),
                "dep"
            )?
        );
        assert_ne!(
            identity(
                "/a",
                "libdep-a.rlib",
                source,
                b"dep",
                ("/a/source", "x", "setting"),
                "dep"
            )?,
            identity(
                "/b",
                "libdep-b.rlib",
                source,
                b"dep",
                ("/b/source", "x", "setting"),
                "dep"
            )?,
        );
        for (src, dep, observed, declared, alias) in [
            (
                source.as_slice(),
                b"changed".as_slice(),
                "one",
                "setting",
                "dep",
            ),
            (
                source.as_slice(),
                b"dep".as_slice(),
                "two",
                "setting",
                "dep",
            ),
            (
                source.as_slice(),
                b"dep".as_slice(),
                "one",
                "changed",
                "dep",
            ),
            (
                source.as_slice(),
                b"dep".as_slice(),
                "one",
                "setting",
                "renamed",
            ),
            (
                b"fn changed() {}".as_slice(),
                b"dep".as_slice(),
                "one",
                "setting",
                "dep",
            ),
        ] {
            assert_ne!(
                baseline,
                identity(
                    "/a",
                    "libdep-a.rlib",
                    src,
                    dep,
                    (observed, "x", declared),
                    alias
                )?
            );
        }
        Ok(())
    }

    #[test]
    fn literal_environment_names_follow_rust_tokens() -> Result<()> {
        let source = r##"
            // env!("COMMENT")
            const A: &str = "env!(\"STRING\")";
            mod nested { const B: Option<&str> = option_env!(r#"ACTUAL"#); }
            const C: &str = env!("ESCAPED\x5fNAME", "required");
        "##;
        let names = super::super::planned_source::source_facts(source.as_bytes()).environment;
        assert_eq!(
            names,
            BTreeSet::from([b"ACTUAL".to_vec(), b"ESCAPED_NAME".to_vec()])
        );
        Ok(())
    }
}
