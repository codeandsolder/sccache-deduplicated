//! Native retained output trees for execution outside the build image.

use anyhow::{Context, Result, bail, ensure};
use sccache_build::FileVersion;
use sccache_rust_build::Planner;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::{CString, OsStr, OsString},
    fs::{self, File},
    io::{self, Read as _, Write},
    os::fd::AsRawFd as _,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
};
use walkdir::WalkDir;

const MANIFEST: &str = "manifest.json";
const PENDING_MANIFEST: &str = "manifest.pending.json";
const RUNTIME_SESSION: &str = "/run/sccache-runtime-session";
const DESTINATION_SESSION: &str = "/run/sccache-native-destination";

#[derive(Debug, Serialize, Deserialize)]
struct Artifact {
    package: String,
    name: String,
    kind: Vec<String>,
    test: bool,
    path: PathBuf,
    cwd: PathBuf,
    library_dirs: Vec<PathBuf>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RuntimeFile {
    blake3: String,
    mode: u32,
    resolved: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
struct Bundle {
    root: PathBuf,
    runtime: String,
    toolchain: String,
    artifacts: Vec<Artifact>,
    // Relative paths remain valid only at the original absolute bundle root.
    files: BTreeMap<PathBuf, RuntimeFile>,
}

fn relative(root: &Path, path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "Build returned a relative path: {}",
        path.display()
    );
    let relative = path.strip_prefix(root).with_context(|| {
        format!(
            "Build output {} is outside destination {}",
            path.display(),
            root.display()
        )
    })?;
    ensure!(
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_))),
        "invalid destination-relative path: {}",
        relative.display()
    );
    Ok(relative.to_path_buf())
}

fn output_path(root: &Path, path: &Path) -> Result<PathBuf> {
    let relative = relative(root, path)?;
    ensure!(
        fs::canonicalize(path)?.starts_with(root),
        "Build output resolves outside destination: {}",
        path.display()
    );
    Ok(relative)
}

// Observe the actual opened inode, not the result of a separate pathname
// check. A retained bundle has an unchanged, caller-owned namespace; this
// validates each observation, not an atomic snapshot of all runtime files.
fn observe_file<T>(
    root: &Path,
    path: &Path,
    read: impl FnOnce(&mut File, &fs::Metadata, PathBuf) -> Result<T>,
) -> Result<T> {
    relative(root, path)?;
    let mut file = sccache_bounded_io::open_regular(path)
        .with_context(|| format!("open destination output {}", path.display()))?;
    let metadata = file.metadata()?;
    let version = FileVersion::from(&metadata);
    let resolved = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let resolved_relative = relative(root, &resolved)
        .context("opened destination output is outside the retained bundle")?;
    let result = read(&mut file, &metadata, resolved_relative)?;
    ensure!(
        FileVersion::from(&file.metadata()?) == version
            && fs::canonicalize(path)? == resolved
            && FileVersion::from(&fs::metadata(path)?) == version,
        "destination output changed during observation: {}",
        path.display()
    );
    Ok(result)
}

fn digest(root: &Path, path: &Path) -> Result<RuntimeFile> {
    observe_file(root, path, |file, metadata, resolved| {
        let mut hasher = blake3::Hasher::new();
        let size = io::copy(&mut file.take(metadata.len()), &mut hasher)?;
        ensure!(size == metadata.len(), "destination output size changed");
        Ok(RuntimeFile {
            blake3: hasher.finalize().to_hex().to_string(),
            mode: metadata.permissions().mode() & 0o7777,
            resolved,
        })
    })
}

fn runtime_file(path: &Path, metadata: &fs::Metadata) -> bool {
    metadata.is_file()
        && (metadata.permissions().mode() & 0o111 != 0
            || path.file_name().is_some_and(|name| {
                let name = name.as_bytes();
                name.ends_with(b".so") || name.windows(4).any(|part| part == b".so.")
            }))
}

/// A build script can produce arbitrary runtime data, and a test can open a
/// child executable. Retain the complete trees at their
/// original paths, and identify runtime outputs without hashing Rust's
/// non-executable incremental/object cache.
fn runtime_files(
    root: &Path,
    out_dirs: &BTreeSet<PathBuf>,
    artifacts: &[Artifact],
) -> Result<BTreeMap<PathBuf, RuntimeFile>> {
    let mut files = BTreeMap::new();
    for tree in ["build", "target"] {
        let path = root.join(tree);
        if !path.exists() {
            continue;
        }
        for entry in WalkDir::new(&path).follow_links(false) {
            let entry = entry?;
            let path = entry.path();
            let metadata = if entry.file_type().is_symlink() {
                match fs::metadata(path) {
                    Ok(metadata) => metadata,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                }
            } else {
                fs::symlink_metadata(path)?
            };
            let generated = out_dirs.iter().any(|dir| path.starts_with(dir));
            if runtime_file(path, &metadata) || (generated && metadata.is_file()) {
                files.insert(relative(root, path)?, digest(root, path)?);
            }
        }
    }
    for artifact in artifacts {
        let path = root.join(&artifact.path);
        let observed = match files.entry(artifact.path.clone()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => entry.insert(digest(root, &path)?),
        };
        ensure!(
            observed.mode & 0o111 != 0,
            "Build executable is not executable: {}",
            path.display()
        );
    }
    Ok(files)
}

/// Validate the supervisor-owned destination before claiming any output.
pub(super) fn validate_root(root: &Path) -> Result<()> {
    ensure!(
        Path::new(RUNTIME_SESSION).is_file(),
        "destination materialization requires the managed immutable runtime"
    );
    ensure!(
        fs::read(DESTINATION_SESSION).context("read supervisor destination ownership")?
            == root.as_os_str().as_bytes(),
        "destination does not match the supervisor-owned directory"
    );
    ensure!(
        root.is_absolute() && fs::canonicalize(root)? == root,
        "destination must be canonical"
    );
    ensure!(
        fs::read_dir(root)?.next().is_none(),
        "destination is not empty"
    );
    Ok(())
}

pub(super) fn record(root: &Path, planner: &Planner<'_>, toolchain: &str) -> Result<i32> {
    let runtime = sccache_bounded_io::open_regular(Path::new(RUNTIME_SESSION))
        .and_then(io::read_to_string)
        .context("read managed runtime identity")?;
    let mut artifacts = planner
        .retained_executables()?
        .into_iter()
        .map(|artifact| {
            Ok(Artifact {
                package: artifact.package,
                name: artifact.name,
                kind: artifact.kind,
                test: artifact.test,
                path: output_path(root, &artifact.path)?,
                cwd: artifact.cwd,
                library_dirs: artifact.library_dirs,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    artifacts.sort_by(|a, b| a.path.cmp(&b.path));
    artifacts.dedup_by(|a, b| a.path == b.path);
    ensure!(
        !artifacts.is_empty(),
        "build produced no runnable destination artifacts"
    );
    let files = runtime_files(root, &planner.retained_generated_directories(), &artifacts)?;
    let bundle = Bundle {
        root: root.to_path_buf(),
        runtime,
        toolchain: toolchain.to_owned(),
        artifacts,
        files,
    };
    let mut manifest = tempfile::NamedTempFile::new_in(root)?;
    serde_json::to_writer_pretty(&mut manifest, &bundle)?;
    manifest.write_all(b"\n")?;
    manifest.as_file().sync_all()?;
    manifest.persist_noclobber(root.join(PENDING_MANIFEST))?;
    show(&bundle);
    Ok(0)
}

fn load(root: &Path) -> Result<Bundle> {
    let root = fs::canonicalize(root)?;
    let bundle: Bundle = observe_file(&root, &root.join(MANIFEST), |file, metadata, _| {
        Ok(serde_json::from_reader(file.take(metadata.len()))?)
    })?;
    ensure!(
        bundle.root == root,
        "destination bundle cannot be relocated: built at {}",
        bundle.root.display()
    );
    for (path, file) in &bundle.files {
        relative(&root, &root.join(path))?;
        relative(&root, &root.join(&file.resolved))?;
    }
    for artifact in &bundle.artifacts {
        ensure!(
            bundle.files.contains_key(&artifact.path),
            "unidentified executable"
        );
    }
    Ok(bundle)
}

fn show(bundle: &Bundle) {
    for (index, artifact) in bundle.artifacts.iter().enumerate() {
        eprintln!(
            "{index}: {} ({}) {}",
            artifact.name,
            artifact.kind.join(","),
            bundle.root.join(&artifact.path).display()
        );
    }
}

fn admit_device(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "device must be an absolute path");
    let metadata = fs::metadata(path)
        .with_context(|| format!("required device unavailable: {}", path.display()))?;
    let kind = if metadata.file_type().is_char_device() {
        "char"
    } else if metadata.file_type().is_block_device() {
        "block"
    } else {
        bail!("not a hardware device: {}", path.display());
    };
    let name = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: name is a live NUL-terminated path; faccessat does not open the device.
    let access = unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            name.as_ptr(),
            libc::R_OK | libc::W_OK,
            libc::AT_EACCESS,
        )
    };
    ensure!(
        access == 0,
        "required device is not accessible: {}: {}",
        path.display(),
        io::Error::last_os_error()
    );
    let major = libc::major(metadata.rdev());
    let minor = libc::minor(metadata.rdev());
    let sysfs = PathBuf::from(format!("/sys/dev/{kind}/{major}:{minor}"));
    let identity = fs::canonicalize(sysfs.join("device"))
        .or_else(|_| fs::canonicalize(&sysfs))
        .context("required device has no kernel identity")?;
    let driver = fs::read_link(identity.join("driver")).ok();
    let uevent = fs::read_to_string(identity.join("uevent")).unwrap_or_default();
    eprintln!(
        "destination device {} {kind} {major}:{minor} {} driver={} {}",
        path.display(),
        identity.display(),
        driver
            .as_deref()
            .and_then(Path::file_name)
            .unwrap_or_default()
            .to_string_lossy(),
        uevent.lines().collect::<Vec<_>>().join(" ")
    );
    Ok(())
}

fn verify_files(bundle: &Bundle) -> Result<()> {
    for (relative, expected) in &bundle.files {
        let path = bundle.root.join(relative);
        ensure!(
            &digest(&bundle.root, &path)? == expected,
            "destination output changed: {}",
            path.display()
        );
    }
    Ok(())
}

fn execute(root: &Path, args: &[OsString]) -> Result<i32> {
    ensure!(
        !Path::new(RUNTIME_SESSION).exists(),
        "destination execution must run on the host, not inside the build runtime"
    );
    let bundle = load(root)?;
    let (index, rest) = args.split_first().context("missing artifact index")?;
    let index: usize = index.to_str().context("invalid artifact index")?.parse()?;
    let artifact = bundle
        .artifacts
        .get(index)
        .context("unknown artifact index")?;
    let mut args = rest.iter();
    let mut cwd = None;
    let mut admitted = false;
    let mut devices = Vec::new();
    loop {
        match args.next().map(OsString::as_os_str) {
            Some(arg) if arg == "--host" => {
                ensure!(
                    !admitted && devices.is_empty(),
                    "select host mode or required devices, not both"
                );
                admitted = true;
            }
            Some(arg) if arg == "--require-device" => {
                ensure!(!admitted, "select host mode or required devices, not both");
                devices.push(PathBuf::from(
                    args.next().context("missing required device path")?,
                ));
            }
            Some(arg) if arg == "--cwd" => {
                ensure!(cwd.is_none(), "working directory specified twice");
                cwd = Some(PathBuf::from(
                    args.next().context("missing working directory")?,
                ));
            }
            Some(arg) if arg == "--" => break,
            _ => bail!(
                "expected --host or --require-device PATH, optional --cwd DIR, then -- and program arguments"
            ),
        }
    }
    ensure!(
        admitted || !devices.is_empty(),
        "explicit destination hardware admission is required"
    );
    for device in &devices {
        admit_device(device)?;
    }
    verify_files(&bundle)?;
    let path = bundle.root.join(&artifact.path);
    output_path(&bundle.root, &path)?;
    eprintln!(
        "destination host={} image={} artifact={} blake3={}",
        fs::read_to_string("/proc/sys/kernel/hostname")?.trim(),
        bundle.runtime.lines().next().unwrap_or_default(),
        path.display(),
        bundle.files[&artifact.path].blake3
    );
    let mut command = Command::new(path);
    command
        .args(args)
        .current_dir(cwd.as_deref().unwrap_or(&artifact.cwd));
    let inherited_library_path = env::var_os("LD_LIBRARY_PATH");
    let library_dirs = artifact.library_dirs.iter().cloned().chain(
        inherited_library_path
            .as_ref()
            .into_iter()
            .flat_map(env::split_paths),
    );
    command.env("LD_LIBRARY_PATH", env::join_paths(library_dirs)?);
    Err(command.exec()).context("execute destination artifact")
}

pub(super) fn run_if_requested() -> Option<Result<i32>> {
    let mut args = env::args_os().skip(1);
    let flag = args.next()?;
    if !matches!(
        flag.to_str(),
        Some("--native-destination-list" | "--native-destination-exec")
    ) {
        return None;
    }
    Some((|| {
        let root = args.next().context("missing destination bundle path")?;
        let root = Path::new(&root);
        if flag == "--native-destination-list" {
            ensure!(
                args.next().is_none(),
                "unexpected arguments after bundle path"
            );
            serde_json::to_writer_pretty(io::stdout().lock(), &load(root)?)?;
            println!();
            Ok(0)
        } else {
            execute(root, &args.collect::<Vec<_>>())
        }
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_bundle_retains_child_identity_and_generated_data() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path().canonicalize()?;
        let out = root.join("build/debug/build/fixture/out");
        let target = root.join("target/debug");
        fs::create_dir_all(&out)?;
        fs::create_dir_all(&target)?;
        let harness = target.join("harness");
        let child = out.join("child");
        let data = out.join("generated-data");
        let intermediate = root.join("build/debug/libfixture.rlib");
        fs::write(&harness, b"harness")?;
        fs::write(&child, b"nested executable")?;
        fs::write(&data, b"runtime data")?;
        fs::write(&intermediate, b"compiler-only intermediate")?;
        for path in [&harness, &child] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        }
        let artifacts = vec![Artifact {
            package: "fixture".into(),
            name: "harness".into(),
            kind: vec!["test".into()],
            test: true,
            path: relative(&root, &harness)?,
            cwd: root.clone(),
            library_dirs: Vec::new(),
        }];
        let files = runtime_files(&root, &BTreeSet::from([out]), &artifacts)?;
        let bundle = Bundle {
            root: root.clone(),
            runtime: "fixture".into(),
            toolchain: "fixture".into(),
            artifacts,
            files,
        };
        verify_files(&bundle)?;
        fs::write(&intermediate, b"unrelated intermediate")?;
        verify_files(&bundle)?;
        fs::write(&data, b"changed")?;
        assert!(verify_files(&bundle).is_err());
        fs::write(&data, b"runtime data")?;
        verify_files(&bundle)?;
        fs::write(&child, b"different executable")?;
        assert!(verify_files(&bundle).is_err());
        Ok(())
    }

    #[test]
    fn destination_snapshot_rejects_special_files_changed_modes_and_alias_targets() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let bundle_root = root.join("bundle");
        fs::create_dir(&bundle_root)?;
        let first = bundle_root.join("first");
        let second = bundle_root.join("second");
        let outside = root.join("outside");
        let alias = bundle_root.join("runtime");
        for path in [&first, &second, &outside] {
            fs::write(path, b"same bytes")?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        }
        symlink("first", &alias)?;
        let observed = digest(&bundle_root, &alias)?;
        assert_eq!(observed.resolved, Path::new("first"));
        assert_eq!(observed.mode, 0o755);
        let bundle = Bundle {
            root: bundle_root.clone(),
            runtime: "fixture".into(),
            toolchain: "fixture".into(),
            artifacts: Vec::new(),
            files: BTreeMap::from([(PathBuf::from("runtime"), observed)]),
        };
        verify_files(&bundle)?;
        // Persist and reload the identity, not only the in-memory snapshot.
        let manifest = bundle_root.join(MANIFEST);
        serde_json::to_writer(File::create_new(&manifest)?, &bundle)?;
        let bundle = load(&bundle_root)?;
        verify_files(&bundle)?;
        fs::set_permissions(&first, fs::Permissions::from_mode(0o644))?;
        assert!(verify_files(&bundle).is_err());
        fs::set_permissions(&first, fs::Permissions::from_mode(0o755))?;
        verify_files(&bundle)?;
        fs::remove_file(&alias)?;
        symlink("second", &alias)?;
        assert!(verify_files(&bundle).is_err());
        fs::remove_file(&alias)?;
        symlink(&outside, &alias)?;
        assert!(digest(&bundle_root, &alias).is_err());
        fs::remove_file(&alias)?;
        ensure!(
            Command::new("mkfifo").arg(&alias).status()?.success(),
            "create FIFO"
        );
        assert!(verify_files(&bundle).is_err());
        fs::remove_file(&manifest)?;
        fs::rename(&alias, manifest)?;
        assert!(load(&bundle_root).is_err());
        Ok(())
    }

    #[test]
    fn destination_bundle_rejects_relocation_and_escaped_output() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let bundle = Bundle {
            root: root.join("different-root"),
            runtime: "fixture".into(),
            toolchain: "fixture".into(),
            artifacts: Vec::new(),
            files: BTreeMap::new(),
        };
        serde_json::to_writer(File::create(root.join(MANIFEST))?, &bundle)?;
        assert!(load(&root).is_err());
        assert!(relative(&root, &root.join("../escaped")).is_err());
        assert!(relative(&root, Path::new("/unrelated")).is_err());
        assert!(admit_device(&root).is_err());
        Ok(())
    }
}
