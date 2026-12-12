//! Explicitly retained Cargo output trees for execution outside the build image.

use super::{cargo_command, command_index_with_directory, exit_code, toolchain};
use anyhow::{Context, Result, bail, ensure};
use sccache_build::FileVersion;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::{CString, OsStr, OsString},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read as _, Write},
    os::fd::AsRawFd as _,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use walkdir::WalkDir;

const MANIFEST: &str = "manifest.json";
const PENDING_MANIFEST: &str = "manifest.pending.json";
const RUNTIME_SESSION: &str = "/run/sccache-runtime-session";

#[derive(Debug, Deserialize)]
struct CargoTarget {
    name: String,
    kind: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CargoProfile {
    test: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
enum CargoMessage {
    CompilerArtifact {
        package_id: String,
        manifest_path: PathBuf,
        target: CargoTarget,
        profile: CargoProfile,
        executable: Option<PathBuf>,
    },
    BuildScriptExecuted {
        out_dir: PathBuf,
        linked_paths: Vec<String>,
    },
    BuildFinished {
        success: bool,
    },
    CompilerMessage {
        message: Diagnostic,
    },
    #[serde(other)]
    Other,
}

#[derive(Debug, Deserialize)]
struct Diagnostic {
    rendered: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Artifact {
    package: String,
    name: String,
    kind: Vec<String>,
    test: bool,
    path: PathBuf,
    cwd: PathBuf,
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
    library_dirs: BTreeSet<PathBuf>,
    rust_libdir: PathBuf,
}

fn relative(root: &Path, path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "Cargo returned a relative path: {}",
        path.display()
    );
    let relative = path.strip_prefix(root).with_context(|| {
        format!(
            "Cargo output {} is outside destination {}",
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
        "Cargo output resolves outside destination: {}",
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

/// Cargo does not enumerate every file generated by build scripts or every
/// child executable a test may open. Retain the complete trees at their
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
            let generated = out_dirs.iter().any(|dir| path.starts_with(dir))
                || (tree == "build"
                    && path.strip_prefix(root).is_ok_and(|relative| {
                        relative.components().any(|part| part.as_os_str() == "out")
                    }));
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
            "Cargo executable is not executable: {}",
            path.display()
        );
    }
    Ok(files)
}

fn build_arguments(root: &Path, args: &mut Vec<OsString>) -> Result<(OsString, bool, PathBuf)> {
    let selection = toolchain(args)?;
    let mut cwd = env::current_dir()?;
    let index = command_index_with_directory(args, |path| cwd.push(path))
        .context("missing Cargo build or test command")?;
    let command = args[index].as_os_str();
    let test = matches!(command.to_str(), Some("test" | "t"));
    ensure!(
        test || matches!(command.to_str(), Some("build" | "b")),
        "destination materialization accepts only cargo build or cargo test --no-run"
    );
    let cwd = fs::canonicalize(cwd).context("resolve Cargo working directory")?;
    ensure!(cwd.is_dir(), "Cargo working directory is not a directory");
    for arg in args.iter() {
        let value = arg.to_str().context("non-Unicode Cargo argument")?;
        ensure!(
            value != "--",
            "pass program/test arguments to the destination runner instead"
        );
        ensure!(
            ![
                "--target-dir",
                "--artifact-dir",
                "--out-dir",
                "--message-format"
            ]
            .iter()
            .any(|flag| value == *flag
                || value
                    .strip_prefix(flag)
                    .is_some_and(|rest| rest.starts_with('='))),
            "destination materialization owns Cargo output paths and message format: {value}"
        );
    }
    if test && !args.iter().any(|arg| arg == "--no-run") {
        args.push("--no-run".into());
    }
    args.insert(0, format!("+{}", selection.to_string_lossy()).into());
    let end = args.len();
    super::runtime_profile::insert_config(
        args,
        end,
        format!(
            "build.build-dir={}",
            toml::Value::String(
                root.join("build")
                    .to_str()
                    .context("non-Unicode destination path")?
                    .into()
            )
        )
        .into(),
        super::runtime_profile::ConfigPriority::Override,
    );
    args.extend([
        "--target-dir".into(),
        root.join("target").into_os_string(),
        "--message-format=json-render-diagnostics".into(),
    ]);
    Ok((selection, test, cwd))
}

#[derive(Default)]
struct BuildOutputs {
    artifacts: Vec<Artifact>,
    out_dirs: BTreeSet<PathBuf>,
    library_dirs: BTreeSet<PathBuf>,
    success: bool,
}

impl BuildOutputs {
    fn observe(
        &mut self,
        root: &Path,
        cwd: &Path,
        test: bool,
        message: CargoMessage,
    ) -> Result<()> {
        match message {
            CargoMessage::CompilerArtifact {
                package_id,
                manifest_path,
                target,
                profile,
                executable: Some(path),
            } if !target.kind.iter().any(|kind| kind == "custom-build") => {
                let relative = output_path(root, &path)?;
                let is_test = profile.test
                    || target
                        .kind
                        .iter()
                        .any(|kind| matches!(kind.as_str(), "test" | "bench"));
                let directory = if test {
                    manifest_path
                        .parent()
                        .context("missing test package directory")?
                        .to_path_buf()
                } else {
                    cwd.to_path_buf()
                };
                if let Some(parent) = path.parent() {
                    self.library_dirs.insert(parent.to_path_buf());
                    if let Some(profile_dir) = parent.parent()
                        && matches!(
                            parent.file_name().and_then(OsStr::to_str),
                            Some("examples" | "deps")
                        )
                    {
                        self.library_dirs.insert(profile_dir.to_path_buf());
                        self.library_dirs.insert(profile_dir.join("deps"));
                    }
                }
                self.artifacts.push(Artifact {
                    package: package_id,
                    name: target.name,
                    kind: target.kind,
                    test: is_test,
                    path: relative,
                    cwd: directory,
                });
            }
            CargoMessage::BuildScriptExecuted {
                out_dir,
                linked_paths,
            } => {
                output_path(root, &out_dir)?;
                self.out_dirs.insert(out_dir);
                // Cargo only injects generated search paths into the
                // runtime loader; system library paths belong to the host.
                for linked in linked_paths {
                    let path = PathBuf::from(
                        linked
                            .split_once('=')
                            .map_or(linked.as_str(), |(_, path)| path),
                    );
                    if path.is_absolute() && path.starts_with(root) {
                        self.library_dirs.insert(path);
                    }
                }
            }
            CargoMessage::BuildFinished { success } => self.success = success,
            CargoMessage::CompilerMessage { message } => {
                if let Some(rendered) = message.rendered {
                    io::stderr().write_all(rendered.as_bytes())?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn read(
        root: &Path,
        cwd: &Path,
        test: bool,
        stdout: impl BufRead,
        mut log: impl Write,
    ) -> Result<Self> {
        let mut outputs = Self::default();
        for line in stdout.split(b'\n') {
            let line = line?;
            log.write_all(&line)?;
            log.write_all(b"\n")?;
            if !line.starts_with(b"{") {
                io::stdout().write_all(&line)?;
                io::stdout().write_all(b"\n")?;
                continue;
            }
            let message = serde_json::from_slice(&line).context("decode Cargo build message")?;
            outputs.observe(root, cwd, test, message)?;
        }
        Ok(outputs)
    }
}

fn capture_build(
    root: &Path,
    cwd: &Path,
    test: bool,
    args: Vec<OsString>,
) -> Result<(i32, BuildOutputs)> {
    let log = File::create_new(root.join("cargo-messages.jsonl"))?;
    let mut child = cargo_command(args, None)?
        // Nested Cargo uses a workspace-partitioned retained directory too.
        .env(
            "CARGO_BUILD_BUILD_DIR",
            root.join("build/nested/{workspace-path-hash}"),
        )
        .stdout(Stdio::piped())
        .spawn()
        .context("start managed Cargo build")?;
    let result = child
        .stdout
        .take()
        .context("missing Cargo stdout")
        .and_then(|stdout| BuildOutputs::read(root, cwd, test, BufReader::new(stdout), log));
    if result.is_err() {
        let _ = child.kill();
    }
    let status = exit_code(child.wait().context("wait for Cargo build")?)?;
    Ok((status, result?))
}

fn record(root: &Path, mut args: Vec<OsString>) -> Result<i32> {
    let runtime = sccache_bounded_io::open_regular(Path::new(RUNTIME_SESSION))
        .and_then(io::read_to_string)
        .context("destination materialization must run inside the managed immutable runtime")?;
    ensure!(
        root.is_absolute() && fs::canonicalize(root)? == root,
        "destination must be canonical"
    );
    ensure!(
        fs::read_dir(root)?.next().is_none(),
        "destination is not empty"
    );
    let (selection, test, cwd) = build_arguments(root, &mut args)?;
    let toolchain = selection
        .to_str()
        .context("non-Unicode Rust toolchain")?
        .to_owned();

    let rust_libdir = Command::new("rustup")
        .args([
            OsStr::new("run"),
            &selection,
            OsStr::new("rustc"),
            OsStr::new("--print"),
            OsStr::new("target-libdir"),
        ])
        .output()
        .context("query selected Rust runtime libraries")?;
    ensure!(
        rust_libdir.status.success(),
        "rustc --print target-libdir failed"
    );
    let rust_libdir = PathBuf::from(std::str::from_utf8(&rust_libdir.stdout)?.trim_end());
    ensure!(
        rust_libdir.is_absolute(),
        "Rust library path is not absolute"
    );

    let (status, outputs) = capture_build(root, &cwd, test, args)?;
    if status != 0 {
        return Ok(status);
    }
    let BuildOutputs {
        mut artifacts,
        out_dirs,
        mut library_dirs,
        success,
    } = outputs;
    ensure!(success, "Cargo did not report a successful build");
    artifacts.sort_by(|a, b| a.path.cmp(&b.path));
    artifacts.dedup_by(|a, b| a.path == b.path);
    ensure!(
        !artifacts.is_empty(),
        "Cargo produced no runnable destination artifacts"
    );
    let files = runtime_files(root, &out_dirs, &artifacts)?;
    for path in files.keys() {
        if path.file_name().is_some_and(|name| {
            let name = name.as_bytes();
            name.ends_with(b".so") || name.windows(4).any(|part| part == b".so.")
        }) && let Some(parent) = path.parent()
        {
            library_dirs.insert(root.join(parent));
        }
    }
    let bundle = Bundle {
        root: root.to_path_buf(),
        runtime,
        toolchain,
        artifacts,
        files,
        library_dirs,
        rust_libdir,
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
    let library_dirs = bundle
        .library_dirs
        .iter()
        .cloned()
        .chain(std::iter::once(bundle.rust_libdir))
        .chain(
            inherited_library_path
                .as_ref()
                .into_iter()
                .flat_map(env::split_paths),
        );
    command.env("LD_LIBRARY_PATH", env::join_paths(library_dirs)?);
    Err(command.exec()).context("execute destination artifact")
}

pub(super) fn dispatch(flag: &OsStr, args: &[OsString]) -> Option<Result<i32>> {
    let run = || -> Result<i32> {
        let (root, args) = args
            .split_first()
            .context("missing destination bundle path")?;
        let root = Path::new(root);
        match flag.to_str() {
            Some("--cargo-destination-record") => {
                let Some((separator, args)) = args.split_first() else {
                    bail!("missing -- and Cargo build arguments");
                };
                ensure!(separator == "--", "missing -- before Cargo build arguments");
                record(root, args.to_vec())
            }
            Some("--cargo-destination-list") => {
                ensure!(args.is_empty(), "unexpected arguments after bundle path");
                serde_json::to_writer_pretty(io::stdout().lock(), &load(root)?)?;
                println!();
                Ok(0)
            }
            Some("--cargo-destination-exec") => execute(root, args),
            _ => unreachable!(),
        }
    };
    match flag.to_str() {
        Some(
            "--cargo-destination-record" | "--cargo-destination-list" | "--cargo-destination-exec",
        ) => Some(run()),
        _ => None,
    }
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
        }];
        let files = runtime_files(&root, &BTreeSet::from([out]), &artifacts)?;
        let bundle = Bundle {
            root: root.clone(),
            runtime: "fixture".into(),
            toolchain: "fixture".into(),
            artifacts,
            files,
            library_dirs: BTreeSet::new(),
            rust_libdir: root,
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
            library_dirs: BTreeSet::new(),
            rust_libdir: root,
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
    fn destination_build_never_accepts_execution_or_output_overrides() -> Result<()> {
        let root = Path::new("/destination");
        for args in [
            vec!["+fixture", "run"],
            vec!["+fixture", "test", "--", "--nocapture"],
            vec!["+fixture", "build", "--target-dir=/elsewhere"],
            vec!["+fixture", "build", "--message-format", "short"],
        ] {
            let mut args = args.into_iter().map(OsString::from).collect();
            assert!(build_arguments(root, &mut args).is_err());
        }
        let mut args = ["+fixture", "--offline", "test", "--test", "integration"]
            .map(OsString::from)
            .to_vec();
        let (_, test, _) = build_arguments(root, &mut args)?;
        assert!(test);
        assert!(args.contains(&OsString::from("--no-run")));
        assert!(args.contains(&OsString::from("/destination/target")));
        Ok(())
    }

    #[test]
    fn destination_preserves_effective_compiler_configuration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let pin: toml::Value = toml::from_str(include_str!("../../rust-toolchain.toml"))?;
        let channel = pin["toolchain"]["channel"]
            .as_str()
            .context("missing toolchain")?;
        let config_file = root.join("caller.toml");
        fs::write(&config_file, "[build]\nrustflags=['--cfg=destination']\n")?;
        let mut args = vec![
            format!("+{channel}").into(),
            "--config".into(),
            config_file.into_os_string(),
            "--config=build.build-dir='/caller'".into(),
            "build".into(),
        ];
        build_arguments(&root, &mut args)?;
        // Observe the actual Cargo configuration, without invoking a compiler.
        let command = super::super::command_index(&args).context("missing build command")?;
        // Remove the destination-only output selectors, retaining the CLI
        // configuration on both sides of the command as Cargo sees it.
        args.truncate(args.len() - 3);
        args.splice(command..=command, ["config", "get"].map(OsString::from));
        args.extend(["-Zunstable-options", "--format=json-value", "build"].map(OsString::from));
        let output = cargo_command(args, None)?.current_dir(&root).output()?;
        ensure!(
            output.status.success(),
            "Cargo config: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let config: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert!(
            config["rustflags"]
                .as_array()
                .context("missing configured rustflags")?
                .iter()
                .any(|flag| flag == "--cfg=destination")
        );
        assert_eq!(
            config["build-dir"],
            root.join("build").to_str().context("build path")?
        );
        Ok(())
    }

    #[test]
    fn destination_build_preserves_global_options_aliases_and_effective_cwd() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let project = root.join("project with spaces");
        fs::create_dir(&project)?;
        let mut args = vec![
            "+fixture".into(),
            "--config".into(),
            "net.offline=true".into(),
            "-Zunstable-options".into(),
            "-C".into(),
            project.clone().into_os_string(),
            "--color".into(),
            "never".into(),
            "t".into(),
            "--test".into(),
            "integration".into(),
        ];
        let (_, test, cwd) = build_arguments(&root, &mut args)?;
        assert!(test);
        assert_eq!(cwd, project);
        assert!(args.contains(&OsString::from("--no-run")));
        let mut args = vec![
            "+fixture".into(),
            "-Zunstable-options".into(),
            format!("-C{}", project.display()).into(),
            "b".into(),
        ];
        let (_, test, cwd) = build_arguments(&root, &mut args)?;
        assert!(!test);
        assert_eq!(cwd, project);
        assert!(!args.contains(&OsString::from("--no-run")));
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
            library_dirs: BTreeSet::new(),
            rust_libdir: root.clone(),
        };
        serde_json::to_writer(File::create(root.join(MANIFEST))?, &bundle)?;
        assert!(load(&root).is_err());
        assert!(relative(&root, &root.join("../escaped")).is_err());
        assert!(relative(&root, Path::new("/unrelated")).is_err());
        assert!(admit_device(&root).is_err());
        Ok(())
    }
}
