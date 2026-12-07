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
        verified: Option<&[u8]>,
    ) {
        if self.is_empty() {
            return;
        }
        if let (Some(paths), Some(realized)) = (canonical, verified) {
            digest.delimiter(b"cargo-metadata-realized-graph-v1");
            let root = paths.to_canonical(&self.root);
            hash_length_prefixed(digest, root.as_os_str().as_encoded_bytes());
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
                let logical = inputs
                    .into_iter()
                    .map(|path| paths.to_canonical(path))
                    .collect::<BTreeSet<_>>();
                digest.update(&(logical.len() as u128).to_le_bytes());
                for path in logical {
                    hash_length_prefixed(digest, path.as_os_str().as_encoded_bytes());
                }
            }
            hash_length_prefixed(digest, realized);
            return;
        }
        // Preserve the literal graph identity when the proposed namespace
        // cannot realize Cargo's observed graph.
        digest.delimiter(b"cargo-metadata-physical-graph-v1");
        hash_length_prefixed(digest, self.root.as_os_str().as_encoded_bytes());
        digest.update(&(self.physical_files().count() as u128).to_le_bytes());
        for path in self.physical_files() {
            hash_length_prefixed(digest, path.as_os_str().as_encoded_bytes());
        }
        digest.delimiter(b"cargo-metadata-path-presence-v2");
        digest.update(&(self.presence_paths.len() as u128).to_le_bytes());
        for path in &self.presence_paths {
            hash_length_prefixed(digest, path.as_os_str().as_encoded_bytes());
        }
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

        let original = self
            .metadata
            .as_ref()
            .context("missing observed Cargo metadata")?;
        ensure!(
            paths.to_canonical(&self.root) != self.root,
            "workspace is not relocated"
        );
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
        let scratch = tempfile::tempdir()?;
        let root = scratch.path().join("root");
        std::fs::create_dir(&root)?;
        let plan = plan.discovery_sandbox(&root)?;
        let invocation = SandboxInvocation::new(
            paths.to_canonical(cargo).into_os_string(),
            metadata_arguments(),
            &paths.canonical_cwd(cwd),
            paths.env_to_canonical_preserving(environment, observed),
            0o022,
        )?;
        let output = plan
            .discovery_command(
                Path::new("/usr/bin/bwrap"),
                &invocation,
                tempfile::tempfile()?,
            )?
            .output()?;
        ensure!(
            output.status.success(),
            "canonical Cargo metadata query failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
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
    for path in observed.files {
        let resolved = path.canonicalize()?;
        let runtime = resolved.starts_with(&toolchain)
            && !matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("Cargo.toml" | "Cargo.lock")
            );
        if runtime {
            toolchain_files.insert(path.clone());
        }
        if runtime || opened.contains(&resolved) {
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
            presence_paths: vec![target.clone()],
            ..Inputs::default()
        };
        let key = |inputs: &Inputs| {
            let mut digest = CompilerKeyHasher::new();
            inputs.hash_identity(&mut digest, None, None);
            digest.finish_key()
        };
        let before = key(&inputs);
        fs::write(&target, b"pub fn second() {}")?;
        assert_eq!(before, key(&inputs));
        let mut generated = BTreeMap::new();
        inputs.add_presence_files(&mut generated, [])?;
        assert_eq!(generated.get(&target.canonicalize()?), Some(&Vec::new()));
        inputs.presence_paths.push(root.join("sibling/src/main.rs"));
        assert_ne!(before, key(&inputs));
        Ok(())
    }

    #[test]
    #[ignore = "requires Linux Bubblewrap and managed Cargo toolchain"]
    fn verifies_metadata_projection_and_rejects_missing_absolute_input() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let workspace = root.join("workspace");
        let dependency = workspace.join("dependency");
        let target = workspace.join("target");
        for directory in [
            workspace.join("src"),
            dependency.join("src"),
            target.clone(),
        ] {
            fs::create_dir_all(directory)?;
        }
        let manifest = workspace.join("Cargo.toml");
        let dependency_manifest =
            "[package]\nname = \"dependency\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
        fs::write(dependency.join("Cargo.toml"), dependency_manifest)?;
        fs::write(workspace.join("src/lib.rs"), "pub fn example() {}")?;
        fs::write(dependency.join("src/lib.rs"), "pub fn dependency() {}")?;
        fs::write(target.join("CACHEDIR.TAG"), "")?;
        let package = "[package]\nname = \"workspace\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\n";
        let rustc = std::process::Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()?;
        ensure!(rustc.status.success(), "locate rust sysroot");
        let sysroot = PathBuf::from(std::str::from_utf8(&rustc.stdout)?.trim());
        let cargo = sysroot.join("bin/cargo");
        let env = vec![
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            (
                "SCCACHE_CANONICAL_BUILD_ROOT".into(),
                workspace.clone().into_os_string(),
            ),
            ("CARGO_TARGET_DIR".into(), target.into_os_string()),
            ("HOME".into(), "/tmp".into()),
            ("PATH".into(), "/usr/bin:/bin".into()),
        ];
        let mut paths =
            CanonicalRustPaths::from_env(&env, &workspace, &sysroot).context("canonical roots")?;
        paths.allow_workspace_projection();
        let execution_environment =
            super::super::compiler_execution_environment(&env, &HashSet::new(), "workspace", true);
        fs::write(
            &manifest,
            format!("{package}dependency = {{ path = \"dependency\" }}\n"),
        )?;
        let inputs = discover(&cargo, &workspace, execution_environment.clone())?;
        inputs
            .verify_projection(
                &cargo,
                &workspace,
                &execution_environment,
                &HashSet::new(),
                &paths,
            )
            .context("relative dependency must project")?;
        let lease = root.join("lease");
        let output = lease.join("debug/deps");
        fs::create_dir_all(&output)?;
        fs::write(lease.join("CACHEDIR.TAG"), "")?;
        let mut lease_paths = CanonicalRustPaths::from_env_with_output_dir(
            &env,
            &workspace,
            &sysroot,
            Some(&output),
            None,
        )
        .context("canonical intermediate roots")?;
        lease_paths.allow_workspace_projection();
        let realized = inputs
            .verify_projection(
                &cargo,
                &workspace,
                &execution_environment,
                &HashSet::new(),
                &lease_paths,
            )
            .context("independent intermediate lease must project")?;
        let realized: Value = serde_json::from_slice(&realized)?;
        assert_eq!(realized["build_directory"], "/intermediate");

        // The same dependency expressed as an absolute checkout path must
        // not be silently rewritten when Cargo will actually read that path.
        fs::write(
            &manifest,
            format!(
                "{package}dependency = {{ path = {:?} }}\n",
                dependency.to_str().context("dependency path")?
            ),
        )?;
        let inputs = discover(&cargo, &workspace, execution_environment.clone())?;
        assert!(
            inputs
                .verify_projection(
                    &cargo,
                    &workspace,
                    &execution_environment,
                    &HashSet::new(),
                    &paths
                )
                .is_err()
        );
        Ok(())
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
