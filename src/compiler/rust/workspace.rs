//! Cargo's metadata lints observe the workspace, not just the current crate.
//! Ask Cargo which packages and targets exist and retain its observed manifest
//! and configuration inputs. Do not copy unselected workspace source trees.
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::OsString,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::super::canonical_paths::CanonicalRustPaths;

use crate::{
    compiler::{c::hash_length_prefixed, discovery::DiscoveryPaths},
    util::CompilerKeyHasher,
};

#[derive(Deserialize)]
struct Metadata {
    workspace_root: PathBuf,
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    manifest_path: PathBuf,
    targets: Vec<Target>,
    readme: Option<PathBuf>,
    license_file: Option<PathBuf>,
}

#[derive(Deserialize)]
struct Target {
    src_path: PathBuf,
}

/// Cargo metadata observes the presence of targets and package documentation.
///
/// The compiler separately discovers the contents it actually consumes.
#[derive(Clone, Default)]
pub(super) struct Inputs {
    root: PathBuf,
    metadata: Option<Value>,
    toolchain_files: BTreeSet<PathBuf>,
    pub files: Vec<PathBuf>,
    pub presence_paths: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
}

impl Inputs {
    pub const fn is_empty(&self) -> bool {
        self.files.is_empty() && self.presence_paths.is_empty() && self.directories.is_empty()
    }

    /// The metadata query must still see these paths at their original
    /// locations. Cargo itself is independently packaged with the toolchain.
    fn physical_files(&self) -> impl Iterator<Item = &Path> {
        self.files
            .iter()
            .filter(|path| !self.toolchain_files.contains(*path))
            .map(PathBuf::as_path)
    }

    pub fn physical_paths(&self) -> impl Iterator<Item = &Path> {
        std::iter::once(self.root.as_path())
            .chain(self.physical_files())
            .chain(self.presence_paths.iter().map(PathBuf::as_path))
            .chain(self.directories.iter().map(PathBuf::as_path))
    }

    /// Ancestors of the relocated workspace are not metadata inputs in the
    /// projected namespace. Required parents of external literal files are
    /// still created by the same input-placement planner.
    pub fn projected_directories<'a>(
        &'a self,
        paths: &'a CanonicalRustPaths,
    ) -> impl Iterator<Item = &'a PathBuf> {
        self.directories.iter().filter(|directory| {
            paths.to_canonical(directory) != **directory || !self.root.starts_with(directory)
        })
    }

    pub fn hash_identity(
        &self,
        digest: &mut CompilerKeyHasher,
        canonical: Option<&CanonicalRustPaths>,
        realized: Option<&[u8]>,
    ) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        let coordinate = |path: &Path| {
            canonical.map_or_else(|| path.to_owned(), |paths| paths.to_canonical(path))
        };
        // One graph identity regardless of whether relocation was verified.
        // The serialized graph is the observed value, not a proof-status bit.
        digest.delimiter(b"cargo-metadata-realized-graph-v1");
        hash_length_prefixed(
            digest,
            coordinate(&self.root).as_os_str().as_encoded_bytes(),
        );
        for (domain, inputs) in [
            (
                b"files".as_slice(),
                self.physical_files().collect::<Vec<_>>(),
            ),
            (
                b"presence".as_slice(),
                self.presence_paths.iter().map(PathBuf::as_path).collect(),
            ),
        ] {
            digest.delimiter(domain);
            let logical = inputs.into_iter().map(coordinate).collect::<BTreeSet<_>>();
            digest.update(&(logical.len() as u128).to_le_bytes());
            for path in logical {
                hash_length_prefixed(digest, path.as_os_str().as_encoded_bytes());
            }
        }
        let physical_graph;
        let graph = if let Some(realized) = realized {
            realized
        } else {
            physical_graph = self.metadata.as_ref().map(serde_json::to_vec).transpose()?;
            physical_graph.as_deref().unwrap_or_default()
        };
        hash_length_prefixed(digest, graph);
        Ok(())
    }

    /// Reuse a realized graph from the actual workspace inputs already
    /// hashed for the action. The graph is independent of the current
    /// crate's source/extern closure and the physical checkout coordinates.
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn memoized_projection(
        &self,
        cargo: &Path,
        cwd: &Path,
        environment: &[(OsString, OsString)],
        observed: &HashSet<OsString>,
        paths: &CanonicalRustPaths,
        identities: &[(PathBuf, crate::build_runtime::ContentId)],
    ) -> Result<Vec<u8>> {
        let project = || self.verify_projection(cargo, cwd, environment, observed, paths);
        let Some(memo) = super::super::preparation::probe_memo() else {
            return project();
        };
        let Ok(key) = self.projection_key(cargo, cwd, environment, observed, paths, identities)
        else {
            return project();
        };
        memo.memo_value(key, project)
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn projection_key(
        &self,
        cargo: &Path,
        cwd: &Path,
        environment: &[(OsString, OsString)],
        observed: &HashSet<OsString>,
        paths: &CanonicalRustPaths,
        identities: &[(PathBuf, crate::build_runtime::ContentId)],
    ) -> Result<[u8; 32]> {
        // Use the actual placement, including the resolved coordinates of
        // aliases. Presence-only files deliberately exclude their contents.
        let coordinate = |path: &Path| -> Result<_> {
            ensure!(
                paths.native_input_is_visible(path),
                "Cargo metadata path cannot be projected: {}",
                path.display()
            );
            Ok((
                paths.to_canonical(path),
                paths.to_canonical(&path.canonicalize()?),
            ))
        };
        let files = identities
            .iter()
            .map(|(path, digest)| Ok((coordinate(path)?, *digest)))
            .collect::<Result<BTreeSet<_>>>()?;
        let presence = self
            .presence_paths
            .iter()
            .map(|path| coordinate(path))
            .collect::<Result<BTreeSet<_>>>()?;
        let directories = self
            .projected_directories(paths)
            .map(|path| coordinate(path))
            .collect::<Result<BTreeSet<_>>>()?;
        let graph = serde_json::to_vec(&relocate_metadata(
            self.metadata
                .clone()
                .context("missing observed Cargo metadata")?,
            Some(paths),
        )?)?;
        Ok(sccache_binary_codec::encoding().digest(
            b"sccache-cargo-workspace-projection-v1",
            &(
                paths.to_canonical(cargo),
                paths.canonical_cwd(cwd),
                coordinate(&self.root)?,
                paths.env_to_canonical_preserving(environment, observed),
                files,
                presence,
                directories,
                graph,
            ),
        )?)
    }

    /// Check Cargo against the same sparse input placement as the worker.
    /// No compatibility aliases or whole-workspace mounts are exposed.
    /// A failed proof retains the physical graph, not a local compilation.
    pub fn verify_projection(
        &self,
        cargo: &Path,
        cwd: &Path,
        environment: &[(OsString, OsString)],
        observed: &HashSet<OsString>,
        paths: &CanonicalRustPaths,
    ) -> Result<Vec<u8>> {
        use crate::build_runtime::sandbox::SandboxInvocation;
        use crate::dist::{
            PathTransformer,
            pkg::{CompilerInputs, InputRole},
        };
        let _interval = crate::server::activity::TraceInterval::new(
            crate::server::activity::IntervalKind::CargoMetadataProjection,
        );

        let original = self
            .metadata
            .as_ref()
            .context("missing observed Cargo metadata")?;
        if let Some(path) = self
            .physical_paths()
            .find(|path| !paths.native_input_is_visible(path))
        {
            anyhow::bail!(
                "Cargo metadata path cannot be projected: {}",
                path.display()
            );
        }
        let mut transformer = PathTransformer::new();
        paths.add_to_transformer(&mut transformer);
        let mut plan = CompilerInputs::new(transformer);
        for path in &self.files {
            plan.file(path, None)?;
        }
        let mut generated = BTreeMap::new();
        self.add_presence_files(&mut generated, &self.files)?;
        for path in &self.presence_paths {
            plan.file_with_role(
                path,
                |resolved| generated.get(resolved).cloned(),
                InputRole::Shared,
            )?;
        }
        for path in self
            .projected_directories(paths)
            .map(PathBuf::as_path)
            .chain([self.root.as_path(), cwd])
        {
            plan.directory(path)?;
        }
        // Include the actual dynamic loader selection in addition to
        // successful userspace filesystem observations.
        for path in
            crate::compiler::dynamic_dependencies::selected_runtime_files(cargo, environment, cwd)?
        {
            plan.file(&path, None)?;
        }
        let invocation = SandboxInvocation::new(
            paths.to_canonical(cargo).into_os_string(),
            metadata_arguments(),
            &paths.canonical_cwd(cwd),
            paths.env_to_canonical_preserving(environment, observed),
            0o022,
        )?;
        let output = super::super::preparation::with_discovery_control(|control| {
            plan.projected_discovery(&invocation, control)
        })
        .context("canonical Cargo metadata query failed")?;
        let actual: Value = serde_json::from_slice(&output.stdout)?;
        let mut expected = relocate_metadata(original.clone(), Some(paths))?;
        reconcile_output_directories(
            &mut expected,
            original,
            &actual,
            paths,
            environment,
            observed,
        );
        let normalized_actual = relocate_metadata(actual.clone(), None)?;
        ensure!(
            normalized_actual == expected,
            "canonical Cargo metadata differs from the original graph: {:?}",
            normalized_actual
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(k, v)| expected.get(*k) != Some(*v))
                .map(|(k, _)| k)
                .collect::<Vec<_>>()
        );
        Ok(serde_json::to_vec(&actual)?)
    }

    /// The same physical file may be discovered through a different alias
    /// or be covered by an explicitly declared directory. Content inputs
    /// always take precedence over a metadata-only presence marker.
    pub fn add_presence_files<'a>(
        &self,
        generated: &mut BTreeMap<PathBuf, Vec<u8>>,
        content: impl IntoIterator<Item = &'a PathBuf>,
    ) -> Result<()> {
        if self.presence_paths.is_empty() {
            return Ok(());
        }
        let mut files = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for path in content {
            let physical = path.canonicalize()?;
            if physical.is_dir() {
                directories.insert(physical);
            } else {
                files.insert(physical);
            }
        }
        for path in &self.presence_paths {
            let physical = path.canonicalize()?;
            if !files.contains(&physical)
                && !directories
                    .iter()
                    .any(|directory| physical.starts_with(directory))
            {
                generated.entry(physical).or_default();
            }
        }
        Ok(())
    }
}

fn metadata_arguments() -> Vec<OsString> {
    [
        "metadata",
        "--offline",
        "--no-deps",
        "--format-version",
        "1",
    ]
    .map(OsString::from)
    .to_vec()
}

/// Cargo output-directory defaults are not package graph edges. Permit only
/// the exact workspace-relative default or the independently selected
/// intermediate root synthesized for the actual compiler environment. The
/// realized metadata still contributes both paths to the result identity.
fn reconcile_output_directories(
    expected: &mut Value,
    original: &Value,
    actual: &Value,
    paths: &CanonicalRustPaths,
    environment: &[(OsString, OsString)],
    observed: &HashSet<OsString>,
) {
    for field in ["target_directory", "build_directory"] {
        if let Some(relative) = original
            .get(field)
            .and_then(Value::as_str)
            .and_then(|path| {
                original
                    .get("workspace_root")
                    .and_then(Value::as_str)
                    .and_then(|root| Path::new(path).strip_prefix(root).ok())
            })
            && let Some(root) = original.get("workspace_root").and_then(Value::as_str)
            && let Some(realized) = actual.get(field).and_then(Value::as_str)
            && Path::new(realized) == paths.to_canonical(Path::new(root)).join(relative)
        {
            expected[field] = Value::String(realized.to_owned());
        }
    }
    if !observed.contains(std::ffi::OsStr::new("CARGO_BUILD_BUILD_DIR"))
        && let Some(directory) = paths.implicit_build_directory(environment)
        && actual
            .get("build_directory")
            .and_then(Value::as_str)
            .is_some_and(|realized| directory == realized)
    {
        expected["build_directory"] = actual["build_directory"].clone();
    }
}

/// Relocate only Cargo's typed path and package-ID fields. Arbitrary user
/// metadata, URLs, descriptions, feature names and other strings are not
/// rewritten. Compare the complete response, including every unknown field.
fn relocate_metadata(mut value: Value, paths: Option<&CanonicalRustPaths>) -> Result<Value> {
    fn path(value: &mut Value, paths: Option<&CanonicalRustPaths>) -> Result<()> {
        if let (Some(text), Some(paths)) = (value.as_str(), paths) {
            let physical = Path::new(text);
            if physical.is_absolute() {
                *value = Value::String(
                    paths
                        .to_canonical(physical)
                        .to_str()
                        .context("non-UTF8 metadata path")?
                        .to_owned(),
                );
            }
        }
        Ok(())
    }
    for field in ["workspace_root", "target_directory", "build_directory"] {
        if let Some(value) = value.get_mut(field) {
            path(value, paths)?;
        }
    }
    let mut ids = BTreeMap::new();
    if let Some(packages) = value.get_mut("packages").and_then(Value::as_array_mut) {
        for package in packages {
            if let Some((original, normalized)) = normalized_package_id(package, paths)? {
                package["id"] = Value::String(normalized.clone());
                ids.insert(original, normalized);
            }
            for field in ["manifest_path", "readme", "license_file"] {
                if let Some(value) = package.get_mut(field) {
                    path(value, paths)?;
                }
            }
            for (collection, field) in [("targets", "src_path"), ("dependencies", "path")] {
                if let Some(entries) = package.get_mut(collection).and_then(Value::as_array_mut) {
                    for entry in entries {
                        if let Some(value) = entry.get_mut(field) {
                            path(value, paths)?;
                        }
                    }
                }
            }
        }
    }
    for field in ["workspace_members", "workspace_default_members"] {
        if let Some(members) = value.get_mut(field).and_then(Value::as_array_mut) {
            for member in members {
                if let Some(normalized) = member.as_str().and_then(|id| ids.get(id)) {
                    *member = Value::String(normalized.clone());
                }
            }
        }
    }
    Ok(value)
}

/// Cargo abbreviates the name in a path package ID when it matches the last
/// path component. A relocated root can change that abbreviation, without
/// changing the package. Decode the ID against its actual name and version,
/// then compare the unambiguous full spelling, including every member reference.
fn normalized_package_id(
    package: &Value,
    paths: Option<&CanonicalRustPaths>,
) -> Result<Option<(String, String)>> {
    let Some(id) = package.get("id").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Some(text) = id.strip_prefix("path+") else {
        return Ok(None);
    };
    let original = url::Url::parse(text)?;
    let physical = original
        .to_file_path()
        .map_err(|()| anyhow::anyhow!("invalid Cargo path package ID"))?;
    let name = package
        .get("name")
        .and_then(Value::as_str)
        .context("missing package name")?;
    let version = package
        .get("version")
        .and_then(Value::as_str)
        .context("missing package version")?;
    let full = format!("{name}@{version}");
    ensure!(
        original.fragment() == Some(full.as_str())
            || (original.fragment() == Some(version)
                && physical
                    .file_name()
                    .is_some_and(|component| component == name)),
        "unrecognized Cargo path package ID spelling"
    );
    let logical = paths.map_or_else(|| physical.clone(), |paths| paths.to_canonical(&physical));
    let mut mapped = url::Url::from_file_path(logical)
        .map_err(|()| anyhow::anyhow!("invalid relocated package ID"))?;
    mapped.set_fragment(Some(&full));
    Ok(Some((id.to_owned(), format!("path+{mapped}"))))
}

pub(super) fn discover(
    cargo: &Path,
    cwd: &Path,
    environment: Vec<(OsString, OsString)>,
) -> Result<Inputs> {
    let private = tempfile::Builder::new()
        .prefix("sccache-cargo-workspace-")
        .tempdir()?;
    let mut environment = environment.into_iter().collect::<BTreeMap<_, _>>();
    // Match the native compiler's private HOME, not the user's persistent
    // Cargo cache, and keep the query non-networked.
    environment.insert("HOME".into(), private.path().as_os_str().into());
    let args = metadata_arguments();
    let (output, observed) =
        DiscoveryPaths::query(cargo, &args, cwd, &environment, private.path(), None)?;
    ensure!(
        output.status.success(),
        "Cargo workspace metadata discovery failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: Value =
        serde_json::from_slice(&output.stdout).context("decode Cargo workspace metadata")?;
    let mut inputs = collect_inputs(cargo, serde_json::from_value(metadata.clone())?, observed)?;
    inputs.metadata = Some(metadata);
    Ok(inputs)
}

fn collect_inputs(cargo: &Path, metadata: Metadata, observed: DiscoveryPaths) -> Result<Inputs> {
    let mut files = BTreeSet::from([metadata.workspace_root.join("Cargo.toml"), cargo.to_owned()]);
    let mut presence_paths = BTreeSet::new();
    for package in metadata.packages {
        let directory = package
            .manifest_path
            .parent()
            .context("package manifest parent")?;
        presence_paths.extend(package.targets.into_iter().map(|target| target.src_path));
        presence_paths.extend(
            package
                .readme
                .into_iter()
                .chain(package.license_file)
                .map(|path| directory.join(path)),
        );
        files.insert(package.manifest_path);
    }
    // Cargo can report optional paths that do not currently exist.
    presence_paths.retain(|path| path.is_file());
    // Metadata without dependency resolution still opens external path
    // dependency manifests and checks their inferred targets. Capture
    // the actual successful observations, not just packages in the JSON
    // response or a fixed set of manifest/config filenames.
    let toolchain = cargo
        .parent()
        .and_then(Path::parent)
        .context("Cargo toolchain root")?
        .canonicalize()?;
    let opened = observed
        .opened_files
        .iter()
        .filter_map(|path| path.canonicalize().ok())
        .collect::<BTreeSet<_>>();
    let mut toolchain_files = BTreeSet::from([cargo.to_owned()]);
    // Kernel-opened executable images and ELF interpreters do not necessarily
    // have an ordinary open observation. They are graph execution inputs.
    let images = observed
        .executed_files
        .iter()
        .chain(&observed.interpreter_files)
        .cloned()
        .collect::<BTreeSet<_>>();
    for path in observed
        .files
        .into_iter()
        .chain(observed.executed_files)
        .chain(observed.interpreter_files)
    {
        let resolved = path.canonicalize()?;
        let runtime = resolved.starts_with(&toolchain)
            && !matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("Cargo.toml" | "Cargo.lock")
            );
        if runtime {
            toolchain_files.insert(path.clone());
        }
        if runtime || images.contains(&path) || opened.contains(&resolved) {
            files.insert(path);
        } else {
            // Preserve a real file for the metadata query without making
            // unrelated target/documentation contents compile inputs.
            presence_paths.insert(path);
        }
    }
    for path in &presence_paths {
        if opened.contains(&path.canonicalize()?) {
            files.insert(path.clone());
        }
    }
    let directories = observed
        .directories
        .into_iter()
        .filter(|path| {
            path.canonicalize()
                .is_ok_and(|resolved| !resolved.starts_with(&toolchain))
        })
        .collect();
    Ok(Inputs {
        root: metadata.workspace_root,
        metadata: None,
        toolchain_files,
        files: files.into_iter().collect(),
        presence_paths: presence_paths.into_iter().collect(),
        directories,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn metadata_path_identity_tracks_presence_not_contents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let target = root.join("sibling/src/lib.rs");
        fs::create_dir_all(target.parent().context("target parent")?)?;
        fs::write(&target, b"pub fn first() {}")?;
        let mut inputs = Inputs {
            root: root.to_owned(),
            metadata: Some(serde_json::json!({"workspace_root": root, "packages": []})),
            presence_paths: vec![target.clone()],
            ..Inputs::default()
        };
        let key = |inputs: &Inputs, realized: Option<&[u8]>| -> Result<_> {
            let mut digest = CompilerKeyHasher::new();
            inputs.hash_identity(&mut digest, None, realized)?;
            Ok(digest.finish())
        };
        let before = key(&inputs, None)?;
        let observed = serde_json::to_vec(&inputs.metadata)?;
        assert_eq!(before, key(&inputs, Some(&observed))?);
        assert_ne!(before, key(&inputs, Some(b"{}"))?);
        fs::write(&target, b"pub fn second() {}")?;
        assert_eq!(before, key(&inputs, None)?);
        let mut generated = BTreeMap::new();
        inputs.add_presence_files(&mut generated, [])?;
        assert_eq!(generated.get(&target.canonicalize()?), Some(&Vec::new()));
        inputs.presence_paths.push(root.join("sibling/src/main.rs"));
        assert_ne!(before, key(&inputs, None)?);
        Ok(())
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    const PACKAGE: &str = "[package]\nname = \"workspace\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\n";
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    const DEPENDENCY: &str =
        "[package]\nname = \"dependency\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn workspace_fixture(workspace: &Path) -> Result<Vec<(OsString, OsString)>> {
        for directory in ["src", "dependency/src", "target"] {
            fs::create_dir_all(workspace.join(directory))?;
        }
        fs::write(
            workspace.join("Cargo.toml"),
            format!("{PACKAGE}dependency = {{ path = \"dependency\" }}\n"),
        )?;
        fs::write(workspace.join("dependency/Cargo.toml"), DEPENDENCY)?;
        fs::write(workspace.join("src/lib.rs"), "pub fn example() {}")?;
        fs::write(
            workspace.join("dependency/src/lib.rs"),
            "pub fn dependency() {}",
        )?;
        fs::write(workspace.join("target/CACHEDIR.TAG"), "")?;
        Ok(vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                workspace.as_os_str().to_owned(),
            ),
            (
                "CARGO_TARGET_DIR".into(),
                workspace.join("target").into_os_string(),
            ),
            ("HOME".into(), "/tmp".into()),
            ("PATH".into(), "/usr/bin:/bin".into()),
        ])
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn realize_fixture(
        cargo: &Path,
        workspace: &Path,
        environment: &[(OsString, OsString)],
        paths: &CanonicalRustPaths,
    ) -> Result<Vec<u8>> {
        let environment = super::super::compiler_execution_environment(
            environment,
            &HashSet::new(),
            "workspace",
            true,
        );
        let graph = discover(cargo, workspace, environment.clone())?;
        let identities = graph
            .files
            .iter()
            .map(|path| Ok((path.clone(), CompilerKeyHasher::path_sync(path)?)))
            .collect::<Result<Vec<_>>>()?;
        graph.memoized_projection(
            cargo,
            workspace,
            &environment,
            &HashSet::new(),
            paths,
            &identities,
        )
    }

    #[tokio::test]
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[ignore = "requires Linux Bubblewrap and managed Cargo toolchain"]
    async fn verifies_metadata_projection_and_rejects_missing_absolute_input() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let dependency = workspace.join("dependency");
        let env = workspace_fixture(&workspace)?;
        let rustc = std::process::Command::new("rustup")
            .args(["which", "rustc"])
            .output()?;
        ensure!(rustc.status.success(), "locate rust sysroot");
        let rustc = PathBuf::from(std::str::from_utf8(&rustc.stdout)?.trim());
        let sysroot = rustc
            .parent()
            .and_then(Path::parent)
            .context("rust sysroot")?;
        let cargo = sysroot.join("bin/cargo");
        let mut paths =
            CanonicalRustPaths::from_env(&env, &workspace, sysroot).context("canonical roots")?;
        paths.allow_literal_inputs();

        let memo = std::sync::Arc::new(super::super::super::probe_memo::ProbeMemo::default());
        let admission = super::super::super::preparation::Admission::default()
            .with_probes(std::sync::Arc::clone(&memo));
        admission
            .scope(async {
                let expected = realize_fixture(&cargo, &workspace, &env, &paths)
                    .context("relative dependency must project")?;
                let first = memo.hits();
                assert_eq!(realize_fixture(&cargo, &workspace, &env, &paths)?, expected);
                assert_eq!(memo.hits(), first + 1);

                let second = root.join("independent");
                let second_env = workspace_fixture(&second)?;
                let mut second_paths = CanonicalRustPaths::from_env(&second_env, &second, sysroot)
                    .context("independent canonical roots")?;
                second_paths.allow_literal_inputs();
                let project_second =
                    || realize_fixture(&cargo, &second, &second_env, &second_paths);
                assert_eq!(project_second()?, expected);
                assert_eq!(memo.hits(), first + 2);

                // Cargo observes the target's presence, not the contents of its
                // source body. A manifest edit, in contrast, changes the graph.
                fs::write(second.join("src/lib.rs"), "pub fn changed() {}")?;
                assert_eq!(project_second()?, expected);
                assert_eq!(memo.hits(), first + 3);
                // --no-deps need not read the nonmember dependency's
                // manifest at all. Change a field in the observed workspace
                // package instead, and require the new graph.
                let manifest = second.join("Cargo.toml");
                let previous = fs::read_to_string(&manifest)?;
                fs::write(&manifest, previous.replace("0.1.0", "0.2.0"))?;
                assert_ne!(project_second()?, expected);
                assert_eq!(memo.hits(), first + 3);

                let lease = root.join("lease");
                let output = lease.join("debug/deps");
                fs::create_dir_all(&output)?;
                fs::write(lease.join("CACHEDIR.TAG"), "")?;
                let mut lease_paths = CanonicalRustPaths::from_env_with_output_dir(
                    &env,
                    &workspace,
                    sysroot,
                    Some(&output),
                    None,
                )
                .context("canonical intermediate roots")?;
                lease_paths.allow_literal_inputs();
                let realized = realize_fixture(&cargo, &workspace, &env, &lease_paths)
                    .context("independent intermediate lease must project")?;
                let realized: Value = serde_json::from_slice(&realized)?;
                assert_eq!(realized["build_directory"], "/intermediate");

                // An absolute path in the manifest is not a relocatable edge.
                fs::write(
                    workspace.join("Cargo.toml"),
                    format!(
                        "{PACKAGE}dependency = {{ path = {:?} }}\n",
                        dependency.to_str().context("dependency path")?,
                    ),
                )?;
                assert!(realize_fixture(&cargo, &workspace, &env, &paths).is_err());
                Ok(())
            })
            .await
    }

    #[test]
    fn metadata_observations_retain_external_targets_and_opened_config() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let workspace = root.join("workspace");
        let dependency = root.join("dependency");
        let config = root.join("config");
        let cargo = root.join("toolchain/bin/cargo");
        for directory in [
            &workspace,
            &dependency,
            &config,
            cargo.parent().context("cargo parent")?,
        ] {
            fs::create_dir_all(directory)?;
        }
        let manifest = workspace.join("Cargo.toml");
        let external_manifest = dependency.join("Cargo.toml");
        let external_target = dependency.join("lib.rs");
        let config_file = config.join("included-config.toml");
        let runtime = cargo.with_file_name("rustc");
        for file in [
            &manifest,
            &external_manifest,
            &external_target,
            &config_file,
            &cargo,
            &runtime,
        ] {
            fs::write(file, b"fixture")?;
        }
        let observed = DiscoveryPaths {
            files: BTreeSet::from([
                external_manifest.clone(),
                external_target.clone(),
                config_file.clone(),
                runtime.clone(),
            ]),
            opened_files: BTreeSet::from([external_manifest.clone(), config_file.clone()]),
            directories: BTreeSet::from([dependency.clone(), config]),
            executed_files: BTreeSet::new(),
            interpreter_files: BTreeSet::new(),
            first_followup_exec: None,
        };
        let inputs = collect_inputs(
            &cargo,
            Metadata {
                workspace_root: workspace,
                packages: Vec::new(),
            },
            observed,
        )?;
        assert!(inputs.files.contains(&external_manifest));
        assert!(inputs.files.contains(&config_file));
        assert!(inputs.files.contains(&runtime));
        assert!(!inputs.files.contains(&external_target));
        assert!(inputs.presence_paths.contains(&external_target));
        assert!(inputs.directories.contains(&dependency));
        assert!(!inputs.physical_paths().any(|path| path == runtime));
        assert!(inputs.physical_paths().any(|path| path == external_target));
        Ok(())
    }

    #[test]
    fn independently_consumed_target_aliases_and_directories_retain_contents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let dir = root.join("src");
        fs::create_dir(&dir)?;
        let target = dir.join("lib.rs");
        fs::write(&target, b"real input")?;
        let alias = root.join("alias.rs");
        symlink(&target, &alias)?;
        let inputs = Inputs {
            root: root.to_owned(),
            presence_paths: vec![target],
            ..Inputs::default()
        };
        for content in [&alias, &dir] {
            let mut generated = BTreeMap::new();
            inputs.add_presence_files(&mut generated, [content])?;
            assert!(generated.is_empty());
        }
        Ok(())
    }
}
