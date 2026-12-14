//! Runtime package requirements independent of the build frontend.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
};
#[cfg(feature = "dist-client")]
use std::{
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStringExt as _,
};

#[cfg(feature = "dist-client")]
pub mod profile;

pub const DECLARATION: &str = ".sccache-runtime-packages";

// Declarations and runtime session markers are replayable metadata, not
// byte streams. Follow intentional aliases, but reject dangling aliases and
// replaced special files rather than silently treating them as absent.
fn read_optional_text(path: &Path) -> Result<Option<String>> {
    let Some(mut file) = sccache_bounded_io::open_optional_regular(path)
        .with_context(|| format!("open runtime metadata {}", path.display()))?
    else {
        return Ok(None);
    };
    let mut text = String::new();
    file.read_to_string(&mut text)
        .with_context(|| format!("read runtime metadata {}", path.display()))?;
    Ok(Some(text))
}

fn read_declaration(path: &Path, declarations: &mut BTreeSet<String>) -> Result<()> {
    if let Some(content) = read_optional_text(path)? {
        declarations.extend(content.lines().map(str::to_owned));
    }
    Ok(())
}

/// Locate the worktree containing a package, rather than inheriting an
/// unrelated `GIT_DIR` from the process which launched the build. A gitfile
/// covers linked worktrees, submodules and separately stored Git directories.
#[cfg(feature = "dist-client")]
#[derive(Default)]
struct RepositoryRoots(BTreeMap<PathBuf, Option<PathBuf>>);

#[cfg(feature = "dist-client")]
impl RepositoryRoots {
    fn find(&mut self, directory: &Path) -> Result<Option<PathBuf>> {
        let directory = directory.canonicalize()?;
        let mut visited = Vec::new();
        let mut result = None;
        for ancestor in directory.ancestors() {
            if let Some(root) = self.0.get(ancestor) {
                result.clone_from(root);
                break;
            }
            visited.push(ancestor.to_owned());
            if worktree_marker(ancestor)? {
                result = Some(ancestor.to_owned());
                break;
            }
        }
        for path in visited {
            self.0.insert(path, result.clone());
        }
        Ok(result)
    }
}

#[cfg(feature = "dist-client")]
fn worktree_marker(root: &Path) -> Result<bool> {
    let marker = root.join(".git");
    let metadata = match fs::metadata(&marker) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let gitdir = if metadata.is_dir() {
        marker
    } else if metadata.is_file() {
        let contents = sccache_bounded_io::read_file(fs::File::open(&marker)?, 64 * 1024)?;
        let Some(path) = contents.strip_prefix(b"gitdir: ") else {
            return Ok(false);
        };
        let path = path.trim_ascii_end();
        if path.is_empty() {
            return Ok(false);
        }
        root.join(std::ffi::OsString::from_vec(path.to_vec()))
    } else {
        return Ok(false);
    };
    if !gitdir.join("HEAD").is_file() {
        return Ok(false);
    }
    let common = match fs::File::open(gitdir.join("commondir")) {
        Ok(file) => {
            let bytes = sccache_bounded_io::read_file(file, 64 * 1024)?;
            gitdir.join(std::ffi::OsString::from_vec(
                bytes.trim_ascii_end().to_vec(),
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => gitdir,
        Err(error) => return Err(error.into()),
    };
    Ok(common.join("objects").is_dir()
        && (common.join("refs").is_dir() || common.join("reftable").is_dir()))
}

/// Return the two worktree roots needed by a runtime launch. A single
/// repository walk serves both the command's cwd and an explicit project.
#[cfg(feature = "dist-client")]
pub fn write_runtime_roots(arguments: &[OsString], mut output: impl io::Write) -> Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let [cwd, project] = arguments else {
        anyhow::bail!("expected runtime working and project directories");
    };
    let mut repositories = RepositoryRoots::default();
    for directory in [cwd, project] {
        let directory = Path::new(directory).canonicalize()?;
        ensure!(directory.is_dir(), "runtime root is not a directory");
        let root = repositories.find(&directory)?.unwrap_or(directory);
        output.write_all(root.as_os_str().as_bytes())?;
        output.write_all(b"\0")?;
    }
    Ok(())
}

// Every active compilation domain must support dlopen before the lighter
// runtime library can replace the development package.
pub fn active_packages<K: Ord>(units: impl IntoIterator<Item = (K, bool)>) -> BTreeMap<K, bool> {
    let mut active = BTreeMap::<K, bool>::new();
    for (id, dlopen) in units {
        active
            .entry(id)
            .and_modify(|all| *all &= dlopen)
            .or_insert(dlopen);
    }
    active
}

#[derive(Deserialize)]
pub struct RuntimeConfiguration {
    packages: Vec<String>,
}

#[derive(Default)]
pub struct Requirements {
    paths: BTreeSet<PathBuf>,
    packages: BTreeSet<String>,
}

impl Requirements {
    pub fn add_configuration(&mut self, config: Option<&RuntimeConfiguration>) -> Result<()> {
        if let Some(config) = config {
            self.add_metadata(config.packages.iter().map(|package| Some(package.as_str())))?;
        }
        Ok(())
    }

    pub fn add_paths(&mut self, directory: &Path, repository: Option<&Path>) {
        self.paths.insert(directory.join(DECLARATION));
        if let Some(root) = repository {
            self.paths.insert(root.join(DECLARATION));
        }
    }

    #[cfg(feature = "dist-client")]
    fn add_pinned_paths(&mut self, directory: &Path, root: &Path) -> Result<()> {
        ensure!(
            directory.starts_with(root),
            "package directory escapes pinned Git source"
        );
        self.add_paths(directory, Some(root));
        // A pinned checkout may contain Git submodules. Their declarations
        // are additional inputs, without searching beyond the pinned source.
        for ancestor in directory
            .ancestors()
            .take_while(|ancestor| *ancestor != root)
        {
            match fs::symlink_metadata(ancestor.join(".git")) {
                Ok(metadata) if metadata.is_file() || metadata.is_dir() => {
                    self.paths.insert(ancestor.join(DECLARATION));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("inspect Git marker in {}", ancestor.display()));
                }
            }
        }
        Ok(())
    }

    pub fn add_metadata<'a>(
        &mut self,
        entries: impl IntoIterator<Item = Option<&'a str>>,
    ) -> Result<()> {
        for entry in entries {
            let entry = entry.context("runtime package declaration must be a string")?;
            ensure!(
                !entry.contains(['\n', '\r']),
                "runtime package declaration must be one line"
            );
            self.packages.insert(entry.to_owned());
        }
        Ok(())
    }

    pub fn add_fontconfig(&mut self, name: &str, source: Option<&str>, major: u64, dlopen: bool) {
        // Reviewed mapping for the published fontconfig sys crate. Its
        // Linux build script queries pkg-config rather than vendoring it.
        if name == "yeslogic-fontconfig-sys"
            && source == Some("registry+https://github.com/rust-lang/crates.io-index")
            && major == 6
        {
            self.packages.insert(
                if dlopen {
                    "libfontconfig1"
                } else {
                    "libfontconfig-dev"
                }
                .to_owned(),
            );
        }
    }

    pub fn finish(mut self) -> Result<BTreeSet<String>> {
        for path in self.paths {
            read_declaration(&path, &mut self.packages)?;
        }
        Ok(self.packages)
    }
}

#[cfg(feature = "dist-client")]
fn native_declarations(
    graph: &sccache_rust_build::Graph,
    units: impl IntoIterator<Item = usize>,
    environment: &BTreeMap<OsString, OsString>,
    workspace_root: &Path,
    configuration: Option<&RuntimeConfiguration>,
) -> Result<BTreeSet<String>> {
    let active = active_packages(units.into_iter().map(|index| {
        let unit = &graph.units[index];
        (unit.package, unit.features.contains("dlopen"))
    }));
    let force_dlopen = environment.contains_key(OsStr::new("RUST_FONTCONFIG_DLOPEN"));
    let mut requirements = Requirements::default();
    let mut repositories = RepositoryRoots::default();
    requirements.add_configuration(configuration)?;
    requirements.add_paths(workspace_root, None);
    for (index, dlopen) in active {
        let manifest = &graph.packages[index];
        let source = graph.sources[index].as_deref();
        match source {
            None => {
                requirements.add_paths(
                    &manifest.root,
                    repositories.find(&manifest.root)?.as_deref(),
                );
            }
            Some(source) if source.starts_with("git+") => {
                requirements.add_pinned_paths(&manifest.root, graph.source_roots[index].path())?;
            }
            Some(_) => requirements.add_paths(&manifest.root, None),
        }
        if let Some(value) = manifest
            .metadata
            .as_ref()
            .and_then(|value| value.get("sccache-runtime"))
        {
            let entries = value
                .get("packages")
                .and_then(toml::Value::as_array)
                .context("package.metadata.sccache-runtime.packages must be an array")?;
            requirements.add_metadata(entries.iter().map(toml::Value::as_str))?;
        }
        requirements.add_fontconfig(
            &manifest.package.name,
            source,
            manifest.package.version.major,
            force_dlopen || dlopen,
        );
    }
    requirements.finish()
}

#[cfg(feature = "dist-client")]
pub fn native_request(
    graph: &sccache_rust_build::Graph,
    units: impl IntoIterator<Item = usize>,
    settings: &sccache_rust_build::Settings,
    workspace_root: &Path,
) -> Result<profile::ProfileRequest> {
    let configuration: Option<RuntimeConfiguration> = settings
        .document
        .get("sccache-runtime")
        .cloned()
        .map(toml::Value::try_into)
        .transpose()
        .context("invalid sccache-runtime configuration")?;
    let declarations = native_declarations(
        graph,
        units,
        &settings.environment,
        workspace_root,
        configuration.as_ref(),
    )?;
    profile::ProfileRequest::parse(declarations.iter().map(String::as_str))
}

#[cfg(all(test, feature = "dist-client"))]
mod tests {
    use super::*;
    use std::process::Command;

    fn native_manifest(
        root: &Path,
        name: &str,
        metadata: &str,
    ) -> Result<sccache_rust_build::Manifest> {
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            format!(
                "[package]\nname = \"{name}\"\nversion = \"6.0.0\"\nedition = \"2024\"\n{metadata}\n"
            ),
        )?;
        sccache_rust_build::Manifest::load(root, None)
    }

    #[test]
    fn repository_root_preserves_raw_path_bytes_and_trailing_newlines() -> Result<()> {
        // tmpfs permits non-UTF-8 pathnames even on hosts whose regular
        // project filesystem has UTF-8-only names enabled.
        let temp = tempfile::tempdir_in("/dev/shm")?;
        for name in [b"newline\n".as_slice(), b"nonunicode-\xff"] {
            let root = temp.path().join(OsString::from_vec(name.to_vec()));
            let member = root.join("member");
            fs::create_dir_all(&member)?;
            ensure!(
                Command::new("git")
                    .args(["init", "-q"])
                    .current_dir(&root)
                    .status()?
                    .success(),
                "initialize repository fixture"
            );
            assert_eq!(RepositoryRoots::default().find(&member)?, Some(root));
        }
        Ok(())
    }

    #[test]
    fn repository_discovery_shares_ancestors_without_crossing_nested_worktrees() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let outer = root.join("outer");
        let nested = outer.join("nested");
        let linked = root.join("linked");
        let common = outer.join(".git");
        fs::create_dir_all(common.join("objects"))?;
        fs::create_dir_all(common.join("refs"))?;
        fs::write(common.join("HEAD"), "ref: refs/heads/main\n")?;
        fs::create_dir_all(nested.join("pkg"))?;
        let nested_git = common.join("modules/nested");
        fs::create_dir_all(nested_git.join("objects"))?;
        fs::create_dir_all(nested_git.join("refs"))?;
        fs::write(nested_git.join("HEAD"), "ref: refs/heads/main\n")?;
        fs::write(nested.join(".git"), "gitdir: ../.git/modules/nested\n")?;
        let linked_git = common.join("worktrees/linked");
        fs::create_dir_all(&linked_git)?;
        fs::write(linked_git.join("HEAD"), "ref: refs/heads/linked\n")?;
        fs::write(linked_git.join("commondir"), "../..\n")?;
        fs::create_dir_all(linked.join("pkg"))?;
        fs::write(
            linked.join(".git"),
            "gitdir: ../outer/.git/worktrees/linked\n",
        )?;
        fs::create_dir_all(outer.join("other/pkg"))?;
        let mut roots = RepositoryRoots::default();
        assert_eq!(roots.find(&outer.join("other/pkg"))?, Some(outer.clone()));
        assert_eq!(roots.find(&nested.join("pkg"))?, Some(nested));
        assert_eq!(roots.find(&linked.join("pkg"))?, Some(linked.clone()));
        assert_eq!(roots.find(&root)?, None);
        let mut output = Vec::new();
        write_runtime_roots(
            &[
                outer.join("other/pkg").into_os_string(),
                linked.join("pkg").into_os_string(),
            ],
            &mut output,
        )?;
        let expected = [
            outer.as_os_str().as_encoded_bytes(),
            b"\0",
            linked.as_os_str().as_encoded_bytes(),
            b"\0",
        ]
        .concat();
        assert_eq!(output, expected);

        Ok(())
    }

    #[test]
    fn runtime_metadata_distinguishes_absence_from_special_or_dangling_files() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join(DECLARATION);
        let target = temp.path().join("metadata");
        let mut declarations = BTreeSet::new();
        read_declaration(&path, &mut declarations)?;
        assert!(declarations.is_empty());
        assert!(profile::ProfileRequest::load_session(&path)?.is_none());

        symlink(&target, &path)?;
        assert!(read_declaration(&path, &mut declarations).is_err());
        assert!(profile::ProfileRequest::load_session(&path).is_err());
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &target,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )?;
        assert!(read_declaration(&path, &mut declarations).is_err());
        assert!(profile::ProfileRequest::load_session(&path).is_err());
        fs::remove_file(&target)?;
        fs::write(&target, "pkg-config\n")?;
        read_declaration(&path, &mut declarations)?;
        assert_eq!(declarations, BTreeSet::from(["pkg-config".to_owned()]));
        Ok(())
    }

    #[test]
    fn native_execution_rejects_changed_workspace_profile_requirements() -> Result<()> {
        use sccache_rust_build::{BuildDomain, Graph, Unit};
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let manifest = native_manifest(&root.join("member"), "member", "")?;
        let graph = Graph {
            packages: vec![manifest.into()],
            sources: vec![None],
            source_roots: vec![sccache_build::CompilerSource::Filesystem(root.clone())],
            units: vec![Unit {
                package: 0,
                domain: BuildDomain::Target,
                features: BTreeSet::new(),
                edges: vec![],
                root: true,
            }],
            roots: vec![0],
        };
        let declaration = root.join(DECLARATION);
        fs::write(&declaration, "pkg-config\n")?;
        let mut settings = sccache_rust_build::Settings::default();
        settings.document = toml::from_str("[sccache-runtime]\npackages=['qemu-user']")?;
        let provisioned = native_request(&graph, [0], &settings, &root)?;
        assert_eq!(
            provisioned.declarations().collect::<Vec<_>>(),
            ["pkg-config", "qemu-user"]
        );
        fs::write(&declaration, "pkg-config\nlibfontconfig-dev\n")?;
        let actual = native_request(&graph, [0], &settings, &root)?;
        let error = provisioned
            .require(&actual)
            .err()
            .context("changed profile requirement accepted")?;
        assert!(error.to_string().contains("libfontconfig-dev"));
        fs::write(&declaration, "pkg-config\n")?;
        settings.document = toml::from_str("[sccache-runtime]\npackages=['qemu-user','ripgrep']")?;
        let actual = native_request(&graph, [0], &settings, &root)?;
        assert!(provisioned.require(&actual).is_err());
        Ok(())
    }

    #[test]
    fn native_requirements_use_active_units_pinned_roots_and_effective_environment() -> Result<()> {
        use sccache_rust_build::{BuildDomain, Graph as NativeGraph, Unit as NativeUnit};
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let pinned = root.join("pinned");
        let git = native_manifest(
            &pinned.join("submodule/nested"),
            "pinned-dependency",
            "[package.metadata.sccache-runtime]\npackages=['pkg-config']",
        )?;
        let font = native_manifest(
            &root.join("registry/fontconfig"),
            "yeslogic-fontconfig-sys",
            "",
        )?;
        let inactive = native_manifest(
            &root.join("inactive"),
            "inactive",
            "[package.metadata.sccache-runtime]\npackages=[1]",
        )?;
        fs::write(pinned.join(DECLARATION), "libpinned-dev\n")?;
        fs::write(
            pinned.join("submodule/.git"),
            "gitdir: ../.git/modules/submodule\n",
        )?;
        fs::write(
            pinned.join("submodule").join(DECLARATION),
            "libsubmodule-dev\n",
        )?;
        fs::write(git.root.join(DECLARATION), "libnested-dev\n")?;
        fs::write(
            root.join("registry").join(DECLARATION),
            "libunrelated-dev\n",
        )?;
        let unit = |package, domain, features: BTreeSet<String>| NativeUnit {
            package,
            domain,
            features,
            edges: Vec::new(),
            root: false,
        };
        let graph = NativeGraph {
            source_roots: vec![pinned, font.root.clone(), inactive.root.clone()].into_iter().map(sccache_build::CompilerSource::Filesystem).collect(),
            packages: vec![git.into(), font.into(), inactive.into()],
            sources: vec![
                Some("git+https://example.invalid/repository#0123456789012345678901234567890123456789".into()),
                Some("registry+https://github.com/rust-lang/crates.io-index".into()),
                None,
            ],
            units: vec![
                unit(0, BuildDomain::Target, BTreeSet::new()),
                unit(1, BuildDomain::Host, BTreeSet::from(["dlopen".into()])),
                unit(1, BuildDomain::Target, BTreeSet::new()),
                unit(2, BuildDomain::Target, BTreeSet::new()),
            ],
            roots: vec![0],
        };
        let expected = |font: &str| {
            [
                "libpinned-dev",
                "libnested-dev",
                "libsubmodule-dev",
                "pkg-config",
                font,
            ]
            .map(str::to_owned)
            .into_iter()
            .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            native_declarations(&graph, [0, 1, 2], &BTreeMap::new(), &root, None)?,
            expected("libfontconfig-dev")
        );
        assert_eq!(
            native_declarations(&graph, [0, 1], &BTreeMap::new(), &root, None)?,
            expected("libfontconfig1")
        );
        let env = BTreeMap::from([(OsString::from("RUST_FONTCONFIG_DLOPEN"), OsString::new())]);
        assert_eq!(
            native_declarations(&graph, [2, 0, 1], &env, &root, None)?,
            expected("libfontconfig1")
        );
        assert!(native_declarations(&graph, [], &env, &root, None)?.is_empty());
        let error = native_declarations(&graph, [3], &env, &root, None)
            .err()
            .context("invalid active declaration accepted")?;
        assert!(
            error
                .to_string()
                .contains("runtime package declaration must be a string")
        );
        Ok(())
    }
}
