//! One native workspace and configuration snapshot shared by build planning
//! and metadata queries. Invocation values are explicit, not daemon globals.
use crate::{Settings, Workspace, WorkspaceInputs, workspace_io::Reader};
use anyhow::{Result, ensure};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
};

fn selected_manifest(reader: &mut Reader, manifest: Option<&Path>, cwd: &Path) -> Result<PathBuf> {
    ensure!(
        cwd.is_absolute(),
        "workspace discovery requires an absolute working directory"
    );
    if let Some(path) = manifest {
        return Ok(cwd.join(path));
    }
    for directory in cwd.ancestors() {
        let candidate = directory.join("Cargo.toml");
        if reader.is_file(&candidate)? {
            return Ok(candidate);
        }
    }
    anyhow::bail!("no Rust manifest found")
}

/// Locate the selected manifest (or its workspace's root manifest) without
/// resolving registry dependencies, loading compiler configuration or running
/// any build operations.
///
/// # Errors
/// Missing manifest, invalid workspace membership or changed filesystem inputs.
pub fn locate_project(manifest: Option<&Path>, cwd: &Path, workspace: bool) -> Result<PathBuf> {
    let mut reader = Reader::default();
    let manifest = sccache_build::lexical_path(&selected_manifest(&mut reader, manifest, cwd)?);
    ensure!(
        manifest.file_name() == Some(std::ffi::OsStr::new("Cargo.toml"))
            && reader.is_file(&manifest)?,
        "manifest path must name an existing Cargo.toml file: {}",
        manifest.display()
    );
    let root = if workspace {
        Workspace::discover_with(&mut reader, &manifest)?
            .root
            .join("Cargo.toml")
    } else {
        manifest
    };
    ensure!(
        reader.inputs.validate()?,
        "workspace inputs changed during discovery"
    );
    Ok(root)
}

#[derive(Debug)]
pub struct WorkspaceSnapshot {
    pub workspace: Workspace,
    pub settings: Settings,
    pub inputs: WorkspaceInputs,
}

impl WorkspaceSnapshot {
    /// Discover a workspace and its configuration using one memoized reader.
    /// # Errors
    /// Invalid manifests, configuration or filesystem queries.
    pub fn discover(
        manifest: Option<&Path>,
        cwd: &Path,
        import_root: Option<&Path>,
        environment: BTreeMap<OsString, OsString>,
    ) -> Result<Self> {
        let mut reader = Reader::default();
        let manifest = selected_manifest(&mut reader, manifest, cwd)?;
        let workspace = Workspace::discover_with(&mut reader, &manifest)?;
        let import = import_root.map(|path| cwd.join(path));
        let settings = Settings::load_with(&mut reader, cwd, import.as_deref(), environment)?;
        ensure!(
            reader.inputs.validate()?,
            "workspace inputs changed during discovery"
        );
        Ok(Self {
            workspace,
            settings,
            inputs: reader.inputs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct Fixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let temp = tempfile::tempdir()?;
            let root = temp.path().canonicalize()?;
            fs::create_dir_all(root.join("members/one/src/bin"))?;
            fs::write(
                root.join("Cargo.toml"),
                "[workspace]\nmembers=['members/*']\nresolver='3'\n[workspace.package]\nversion='1.0.0'\nedition='2024'\n",
            )?;
            fs::write(
                root.join("members/one/Cargo.toml"),
                "[package]\nname='one'\nversion.workspace=true\nedition.workspace=true\n",
            )?;
            fs::write(root.join("members/one/src/lib.rs"), "pub fn old() {}")?;
            Ok(Self { _temp: temp, root })
        }

        fn snapshot(&self) -> Result<WorkspaceSnapshot> {
            WorkspaceSnapshot::discover(None, &self.root, None, BTreeMap::new())
        }
    }

    #[test]
    fn locate_project_distinguishes_selected_and_workspace_manifests() -> Result<()> {
        let fixture = Fixture::new()?;
        let root = &fixture.root;
        let member = root.join("members/one");
        let nested = member.join("src/bin");
        let root_manifest = root.join("Cargo.toml");
        let member_manifest = member.join("Cargo.toml");
        assert_eq!(locate_project(None, root, false)?, root_manifest);
        assert_eq!(locate_project(None, root, true)?, root_manifest);
        assert_eq!(locate_project(None, &nested, false)?, member_manifest);
        assert_eq!(locate_project(None, &nested, true)?, root_manifest);
        let explicit = Some(Path::new("members/one/../one/Cargo.toml"));
        assert_eq!(locate_project(explicit, root, false)?, member_manifest);
        assert_eq!(locate_project(explicit, root, true)?, root_manifest);
        let package = fs::read_to_string(&member_manifest)?;
        fs::write(&member_manifest, format!("{package}workspace='../..'\n"))?;
        assert_eq!(locate_project(None, &member, true)?, root_manifest);

        assert!(!root.join("Cargo.lock").exists());
        assert!(!root.join("target").exists());
        assert!(locate_project(Some(Path::new("members/one")), root, false).is_err());
        assert!(locate_project(Some(Path::new("missing/Cargo.toml")), root, false).is_err());
        Ok(())
    }

    #[test]
    fn locate_project_only_loads_workspace_for_workspace_queries() -> Result<()> {
        let fixture = Fixture::new()?;
        let orphan = fixture.root.join("orphan");
        fs::create_dir_all(orphan.join("src"))?;
        let manifest = orphan.join("Cargo.toml");
        fs::write(&manifest, "[not a valid manifest")?;
        assert_eq!(locate_project(None, &orphan, false)?, manifest);
        assert!(locate_project(None, &orphan, true).is_err());
        fs::write(
            &manifest,
            "[package]\nname='orphan'\nversion='1.0.0'\nedition='2024'\n",
        )?;
        fs::write(orphan.join("src/lib.rs"), "")?;
        assert!(locate_project(None, &orphan, true).is_err());
        assert_eq!(locate_project(None, &orphan, false)?, manifest);
        assert!(!fixture.root.join("Cargo.lock").exists());
        assert!(!orphan.join("Cargo.lock").exists());
        Ok(())
    }

    #[test]
    fn content_and_presence_inputs_have_distinct_invalidation() -> Result<()> {
        let fixture = Fixture::new()?;
        let snapshot = fixture.snapshot()?;
        let root = fixture.root.join("members/one");
        let source = root.join("src/lib.rs");
        assert!(
            snapshot
                .inputs
                .files()
                .any(|path| path == root.join("Cargo.toml"))
        );
        assert!(snapshot.inputs.presence_files().any(|path| path == source));
        fs::write(&source, "pub fn changed() {}")?;
        assert!(snapshot.inputs.validate()?);
        let manifest = root.join("Cargo.toml");
        let original = fs::read_to_string(&manifest)?;
        let modified = fs::metadata(&manifest)?.modified()?;
        fs::write(&manifest, original.replace("name='one'", "name='two'"))?;
        fs::File::open(&manifest)?.set_times(fs::FileTimes::new().set_modified(modified))?;
        assert!(!snapshot.inputs.validate()?);
        assert_eq!(snapshot.workspace.package(&root)?.package.name, "one");
        assert_eq!(
            fixture.snapshot()?.workspace.package(&root)?.package.name,
            "two"
        );
        Ok(())
    }

    #[test]
    fn inferred_target_and_workspace_glob_changes_are_detected() -> Result<()> {
        let fixture = Fixture::new()?;
        let snapshot = fixture.snapshot()?;
        let bin = fixture.root.join("members/one/src/bin/extra.rs");
        fs::write(&bin, "fn main() {}")?;
        assert!(!snapshot.inputs.validate()?);
        let snapshot = fixture.snapshot()?;
        let member = fixture.root.join("members/two");
        fs::create_dir_all(member.join("src"))?;
        fs::write(
            member.join("Cargo.toml"),
            "[package]\nname='two'\nversion='1.0.0'\n",
        )?;
        fs::write(member.join("src/lib.rs"), "")?;
        assert!(!snapshot.inputs.validate()?);
        let snapshot = fixture.snapshot()?;
        assert_eq!(snapshot.workspace.members.len(), 2);
        fs::remove_file(bin)?;
        assert!(!snapshot.inputs.validate()?);
        Ok(())
    }

    #[test]
    fn workspace_membership_observations_ignore_nonpackage_build_outputs() -> Result<()> {
        let fixture = Fixture::new()?;
        fs::write(
            fixture.root.join("Cargo.toml"),
            "[workspace]\nmembers=['members/*']\nresolver='3'\n[workspace.package]\nversion='1.0.0'\nedition='2024'\n",
        )?;
        let snapshot = fixture.snapshot()?;
        let output = fixture.root.join("members/target");
        fs::create_dir_all(&output)?;
        fs::write(output.join("build.log"), "build output")?;
        assert!(snapshot.inputs.validate()?);
        fs::write(
            output.join("Cargo.toml"),
            "[package]\nname='new-member'\nversion='1.0.0'\n",
        )?;
        assert!(!snapshot.inputs.validate()?);
        Ok(())
    }

    #[test]
    fn independently_observed_manifest_changes_cannot_be_merged() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut first = fixture.snapshot()?.inputs;
        let manifest = fixture.root.join("members/one/Cargo.toml");
        fs::write(
            manifest,
            "[package]\nname='changed'\nversion.workspace=true\nedition.workspace=true\n",
        )?;
        let second = fixture.snapshot()?.inputs;
        assert!(first.merge(&second).is_err());
        Ok(())
    }

    #[test]
    fn configuration_priority_and_invocation_environment_are_explicit() -> Result<()> {
        let fixture = Fixture::new()?;
        let config = fixture.root.join(".cargo");
        fs::create_dir(&config)?;
        fs::write(
            config.join("config.toml"),
            "[build]\ntarget-dir='configured'\n",
        )?;
        let env = BTreeMap::from([("CARGO_TARGET_DIR".into(), "invocation-target".into())]);
        let snapshot = WorkspaceSnapshot::discover(None, &fixture.root, None, env)?;
        assert_eq!(
            snapshot.settings.target_dir(),
            Some(Path::new("invocation-target"))
        );
        assert!(snapshot.inputs.validate()?);
        fs::write(config.join("config"), "[build]\ntarget-dir='preferred'\n")?;
        assert!(!snapshot.inputs.validate()?);
        assert_eq!(
            fixture.snapshot()?.settings.target_dir(),
            Some(fixture.root.join("preferred").as_path())
        );
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn symlink_retargeting_invalidates_metadata_only_inputs() -> Result<()> {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new()?;
        let source = fixture.root.join("members/one/src/lib.rs");
        let first = fixture.root.join("first.rs");
        let second = fixture.root.join("second.rs");
        fs::write(&first, "")?;
        fs::write(&second, "")?;
        fs::remove_file(&source)?;
        symlink(&first, &source)?;
        let snapshot = fixture.snapshot()?;
        fs::remove_file(&source)?;
        symlink(&second, &source)?;
        assert!(!snapshot.inputs.validate()?);
        Ok(())
    }
}
