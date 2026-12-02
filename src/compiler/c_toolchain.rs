//! Package-owned C compiler search environment. Ask the actual ELF
//! interpreter which dependencies it selects, then reconstruct a search
//! contract that selects those same files without the host's ld.so.cache.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process,
};

use anyhow::ensure;
use object::{
    Object,
    read::{ReadCache, elf::ProgramHeader},
};

use crate::{
    dist::pkg::ToolchainPackageBuilder,
    errors::{Context, Result},
};

struct LoaderProbe {
    executable: PathBuf,
    interpreter: Option<PathBuf>,
    plugins: Option<LinkerPlugins>,
}

/// The actual host linker owns plugin loading, including the state of
/// already-loaded SONAMEs and transitive plugin RUNPATH resolution.
#[derive(Clone, Debug)]
pub(super) struct LinkerPlugins {
    pub linker: PathBuf,
    pub arguments: Vec<OsString>,
    pub gold: bool,
}

type Selection = BTreeMap<Vec<u8>, PathBuf>;

impl LoaderProbe {
    fn open(executable: PathBuf) -> Result<Self> {
        let cache = ReadCache::new(fs_err::File::open(&executable)?);
        let file = object::File::parse(&cache).with_context(|| {
            format!(
                "compiler helper {} is not a supported ELF executable; automatic packaging requires a declared executable closure",
                executable.display()
            )
        })?;
        let interpreter = match &file {
            object::File::Elf32(elf) => elf
                .elf_program_headers()
                .iter()
                .find(|header| header.p_type(elf.endian()) == object::elf::PT_INTERP)
                .map(|header| header.data(elf.endian(), &cache)),
            object::File::Elf64(elf) => elf
                .elf_program_headers()
                .iter()
                .find(|header| header.p_type(elf.endian()) == object::elf::PT_INTERP)
                .map(|header| header.data(elf.endian(), &cache)),
            _ => anyhow::bail!("non-ELF compiler helper {}", executable.display()),
        };
        let interpreter = interpreter
            .map(|data| -> Result<_> {
                let bytes =
                    data.map_err(|()| anyhow::anyhow!("invalid ELF interpreter segment"))?;
                let path = PathBuf::from(OsStr::from_bytes(
                    bytes
                        .strip_suffix(b"\0")
                        .context("unterminated ELF interpreter")?,
                ));
                ensure!(path.is_absolute(), "nonabsolute ELF interpreter");
                Ok(path)
            })
            .transpose()?;
        if interpreter.is_none() {
            ensure!(
                file.imports()?.next().is_none(),
                "ELF helper without interpreter has unresolved imports"
            );
        }
        Ok(Self {
            executable,
            interpreter,
            plugins: None,
        })
    }

    fn resolve(
        &self,
        environment: &[(OsString, OsString)],
        cwd: &Path,
        loader_path: Option<&OsStr>,
        host_cache: bool,
    ) -> Result<Selection> {
        let Some(interpreter) = &self.interpreter else {
            ensure!(
                self.plugins.is_none(),
                "plugin linker has no dynamic ELF interpreter"
            );
            return Ok(Selection::new());
        };
        let environment = loader_environment(environment, loader_path);
        let mut command = process::Command::new(interpreter);
        command.current_dir(cwd).env_clear().envs(&environment);
        let prefix = loader_prefix(interpreter, host_cache);
        command.args(&prefix);
        let output = command
            .arg("--list")
            .arg(&self.executable)
            .stdin(process::Stdio::piped())
            .output()?;
        ensure!(
            output.status.success(),
            "loader could not resolve {}: {}",
            self.executable.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut selected = parse_selection(&output.stdout, cwd)?;
        selected.insert(b"\0interpreter".to_vec(), interpreter.clone());
        if let Some(plugins) = &self.plugins {
            selected.extend(plugins.resolve(interpreter, &prefix, &environment, cwd)?);
        }
        Ok(selected)
    }
}

fn loader_environment(
    environment: &[(OsString, OsString)],
    loader_path: Option<&OsStr>,
) -> BTreeMap<OsString, OsString> {
    let mut result = environment
        .iter()
        .filter(|(name, _)| name != "LD_LIBRARY_PATH")
        .cloned()
        .collect::<BTreeMap<_, _>>();
    if let Some(path) = loader_path {
        result.insert("LD_LIBRARY_PATH".into(), path.to_owned());
    }
    result
}

fn musl_loader(interpreter: &Path) -> bool {
    interpreter
        .file_name()
        .is_some_and(|name| name.as_encoded_bytes().starts_with(b"ld-musl-"))
}

fn loader_prefix(interpreter: &Path, host_cache: bool) -> Vec<OsString> {
    // The host cache is deliberately absent from the immutable worker.
    if !host_cache && !musl_loader(interpreter) {
        vec!["--inhibit-cache".into()]
    } else {
        Vec::new()
    }
}

impl LinkerPlugins {
    fn resolve(
        &self,
        interpreter: &Path,
        prefix: &[OsString],
        environment: &BTreeMap<OsString, OsString>,
        cwd: &Path,
    ) -> Result<Selection> {
        use super::discovery::DiscoveryPaths;
        let private = tempfile::Builder::new()
            .prefix("sccache-plugin-load-")
            .tempdir()?;
        let mut arguments = prefix.to_vec();
        arguments.push(self.linker.as_os_str().to_owned());
        for plugin in &self.arguments {
            arguments.extend(["--plugin".into(), plugin.clone()]);
        }
        // BFD dlopens plugins during option parsing, before --version exits.
        // Gold defers loading until after parsing. With no input files it
        // loads them but cannot perform any link or LTO code generation.
        if self.gold {
            arguments.extend(["-r".into(), "-o".into(), "/dev/null".into()]);
        } else {
            arguments.push("--version".into());
        }
        let mut environment = environment.clone();
        environment.insert("LC_ALL".into(), "C".into());
        environment.insert("TMPDIR".into(), private.path().as_os_str().to_owned());
        // Capture glibc's ordered library initialization as well as successful
        // opens. This distinguishes alternate SONAME selection/load order
        // even if two plugin configurations touch the same file set.
        environment.remove(OsStr::new("LD_DEBUG_OUTPUT"));
        environment.remove(OsStr::new("LD_DEBUG"));
        let tracee_environment = if musl_loader(interpreter) {
            &[][..]
        } else {
            &["LD_DEBUG=files"][..]
        };
        let (output, observed) = DiscoveryPaths::query_with_tracee_environment(
            interpreter,
            &arguments,
            cwd,
            &environment,
            private.path(),
            None,
            tracee_environment,
        )?;
        let expected = if self.gold {
            gold_empty_probe(&output)
        } else {
            output.status.success()
        };
        ensure!(
            expected,
            "linker plugin loader probe failed for {}: {}",
            self.linker.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut selected = Selection::new();
        for path in observed.opened_files {
            let key = [b"\0plugin-read:".as_slice(), path.as_os_str().as_bytes()].concat();
            selected.insert(key, path);
        }
        for (index, path) in initialized_libraries(&output.stderr, cwd)?
            .into_iter()
            .enumerate()
        {
            let key = [b"\0plugin-init:".as_slice(), &index.to_be_bytes()].concat();
            selected.insert(key, path);
        }
        Ok(selected)
    }
}

fn gold_empty_probe(output: &process::Output) -> bool {
    // Ignore glibc's diagnostic lines, but never confuse a plugin load
    // error followed by the expected no-input diagnostic with success.
    if output.status.code() != Some(1) {
        return false;
    }
    let mut diagnostics = output
        .stderr
        .split(|byte| *byte == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty())
        .filter(|line| {
            !line
                .iter()
                .position(|byte| *byte == b':')
                .is_some_and(|end| line[..end].iter().all(u8::is_ascii_digit))
        });
    diagnostics
        .next()
        .is_some_and(|line| line.ends_with(b": fatal error: no input files"))
        && diagnostics.next().is_none()
}

fn initialized_libraries(stderr: &[u8], cwd: &Path) -> Result<Vec<PathBuf>> {
    stderr
        .split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let separator = line.iter().position(|byte| *byte == b':')?;
            let path = line[separator + 1..]
                .trim_ascii()
                .strip_prefix(b"calling init: ")?;
            (!path.is_empty()).then(|| {
                let path = cwd.join(Path::new(OsStr::from_bytes(path)));
                ensure!(
                    path.is_file(),
                    "loader initialized unavailable object {}",
                    path.display()
                );
                Ok(path)
            })
        })
        .collect()
}

fn parse_selection(output: &[u8], cwd: &Path) -> Result<Selection> {
    let mut result = BTreeMap::new();
    for line in output.split(|&byte| byte == b'\n') {
        let line = line.trim_ascii();
        let Some(end) = line.windows(2).rposition(|part| part == b" (") else {
            ensure!(
                !line.ends_with(b"=> not found"),
                "unresolved ELF dependency"
            );
            continue;
        };
        let entry = &line[..end];
        let (name, path) = if let Some(split) = entry.windows(3).position(|part| part == b" =>") {
            (&entry[..split], entry[split + 3..].trim_ascii())
        } else if entry.starts_with(b"/") {
            (entry, entry)
        } else {
            // Linux's virtual DSO has no package file.
            continue;
        };
        if path.is_empty() {
            continue;
        }
        let path = cwd.join(Path::new(OsStr::from_bytes(path)));
        ensure!(
            path.is_file(),
            "loader returned unavailable dependency {}",
            path.display()
        );
        result.insert(name.to_vec(), path);
    }
    Ok(result)
}

fn resolve(
    probes: &[LoaderProbe],
    environment: &[(OsString, OsString)],
    cwd: &Path,
    path: Option<&OsStr>,
    host_cache: bool,
) -> Result<Vec<Selection>> {
    probes
        .iter()
        .map(|probe| probe.resolve(environment, cwd, path, host_cache))
        .collect()
}

fn canonical_selection(selections: &[Selection]) -> Result<Vec<Selection>> {
    selections
        .iter()
        .map(|selection| {
            selection
                .iter()
                .map(|(name, path)| {
                    let path = path.canonicalize()?;
                    let key = if name.starts_with(b"\0plugin-read:") {
                        [b"\0plugin-read:".as_slice(), path.as_os_str().as_bytes()].concat()
                    } else {
                        name.clone()
                    };
                    Ok((key, path))
                })
                .collect()
        })
        .collect()
}

/// Build an explicit search list from the dependencies actually selected,
/// then verify the entire transitive resolution. The common case needs no
/// library-path override at all. Never examine unrelated build directories.
fn search_contract(
    probes: &[LoaderProbe],
    environment: &[(OsString, OsString)],
    cwd: &Path,
    compatible: &dyn Fn(Option<&OsStr>) -> bool,
) -> Result<(Option<Vec<u8>>, Vec<Selection>)> {
    let caller = environment
        .iter()
        .rev()
        .find(|(name, _)| name == "LD_LIBRARY_PATH")
        .map(|(_, value)| value.as_os_str());
    let expected = resolve(probes, environment, cwd, caller, true)?;
    let canonical = canonical_selection(&expected)?;
    let equivalent = |path: Option<&OsStr>| -> Option<Vec<Selection>> {
        let actual = resolve(probes, environment, cwd, path, false).ok()?;
        (canonical_selection(&actual).ok()? == canonical && compatible(path)).then_some(actual)
    };
    if let Some(selected) = equivalent(None) {
        return Ok((None, selected));
    }

    // Only directories of selected dependency files can be relevant. The
    // loader's configured directories are represented explicitly, rather
    // than shipping a host-global cache or a Cargo-specific blacklist.
    let mut selected_dirs = BTreeSet::new();
    for selection in &expected {
        for path in selection.values() {
            selected_dirs.insert(path.parent().context("library has no parent")?.to_owned());
        }
    }
    let mut entries = selected_dirs
        .into_iter()
        .map(|path| path.as_os_str().as_bytes().to_vec())
        .collect::<Vec<_>>();
    // Preserve selection precedence if different helper libraries have
    // colliding names, or the linker uses this same variable for DT_NEEDED
    // lookup. Consider the original caller search before adding directories.
    let joined = |entries: &[Vec<u8>]| entries.join(&b':');
    let equivalent_entries = |entries: &[Vec<u8>]| {
        let path = joined(entries);
        equivalent((!entries.is_empty()).then(|| OsStr::from_bytes(&path)))
    };
    if equivalent_entries(&entries).is_none() {
        let mut priority = caller.map_or_else(Vec::new, |path| {
            path.as_bytes()
                .split(|&byte| matches!(byte, b':' | b';'))
                .map(<[u8]>::to_vec)
                .collect()
        });
        if equivalent_entries(&priority).is_none() {
            priority.append(&mut entries);
        }
        entries = priority;
    }
    if equivalent_entries(&entries).is_none() {
        // An opaque consumer may require the exact original spelling,
        // including semicolon delimiters and duplicate/empty components.
        let selected = equivalent(caller).context(
            "could not reconstruct caller ELF and linker selection without host loader cache",
        )?;
        return Ok((caller.map(|path| path.as_bytes().to_vec()), selected));
    }
    // Remove redundant entries by comparing the actual loader output for
    // every selected executable, not by guessing from directory existence.
    let mut index = entries.len();
    while index != 0 {
        index -= 1;
        let removed = entries.remove(index);
        if equivalent_entries(&entries).is_none() {
            entries.insert(index, removed);
        }
    }
    let selected = equivalent_entries(&entries).context(
        "could not reconstruct caller ELF and linker selection without host loader cache",
    )?;
    Ok(((!entries.is_empty()).then(|| joined(&entries)), selected))
}

/// Resolve the actual loader-selected files in requested-library-name order.
/// Result identity can use this without constructing a delivery package.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) fn selected_loader_files(
    executable: &Path,
    environment: &[(OsString, OsString)],
    cwd: &Path,
) -> Result<Vec<PathBuf>> {
    let path = environment
        .iter()
        .rev()
        .find(|(name, _)| name == "LD_LIBRARY_PATH")
        .map(|(_, value)| value.as_os_str());
    Ok(LoaderProbe::open(executable.to_owned())?
        .resolve(environment, cwd, path, true)?
        .into_values()
        .collect())
}

/// The native platform supplies the core language and OS runtime. All other
/// selected libraries are compiler dependencies, even when a distribution
/// installs them in the system library directory. Private overrides remain
/// compiler inputs regardless of their library names.
#[cfg(any(test, target_arch = "x86_64", target_arch = "aarch64"))]
fn is_compiler_code_library(path: &Path, private_root: Option<&Path>) -> bool {
    if private_root.is_some_and(|root| path.starts_with(root)) {
        return true;
    }
    if path.starts_with("/usr/local")
        || !["/usr/lib", "/lib", "/lib64", "/usr/lib64"]
            .iter()
            .any(|root| path.starts_with(root))
    {
        return true;
    }
    !path.file_name().is_some_and(|name| {
        [
            b"ld-linux-".as_slice(),
            b"ld-musl-",
            b"libc.so.",
            b"libm.so.",
            b"libpthread.so.",
            b"librt.so.",
            b"libdl.so.",
            b"libgcc_s.so.",
            b"libstdc++.so.",
            b"libresolv.so.",
        ]
        .iter()
        .any(|prefix| name.as_bytes().starts_with(prefix))
    })
}

/// Resolve only actually loaded compiler code. Ignore unrelated installed
/// libraries, path aliases, and the fixed platform's ordinary system runtime.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) fn selected_compiler_libraries(
    executable: &Path,
    environment: &[(OsString, OsString)],
    cwd: &Path,
    private_root: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let mut seen = BTreeSet::new();
    let mut selected = Vec::new();
    for path in selected_loader_files(executable, environment, cwd)? {
        let path = path.canonicalize()?;
        if is_compiler_code_library(&path, private_root) && seen.insert(path.clone()) {
            selected.push(path);
        }
    }
    Ok(selected)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) fn prepare_loader_search(
    builder: &mut ToolchainPackageBuilder,
    executables: &[PathBuf],
    environment: &[(OsString, OsString)],
    cwd: &Path,
) -> Result<Option<Vec<u8>>> {
    prepare_loader_search_with(builder, executables, environment, cwd, None, &|_| true)
}

/// Reconstruct the search environment only when both the loader and its
/// consumer observe equivalent inputs. In particular GNU ld interprets
/// `LD_LIBRARY_PATH` independently of the ELF loader.
pub(super) fn prepare_loader_search_with(
    builder: &mut ToolchainPackageBuilder,
    executables: &[PathBuf],
    environment: &[(OsString, OsString)],
    cwd: &Path,
    plugins: Option<LinkerPlugins>,
    compatible: &dyn Fn(Option<&OsStr>) -> bool,
) -> Result<Option<Vec<u8>>> {
    ensure!(
        !environment.iter().any(|(name, value)| {
            matches!(name.to_str(), Some("LD_PRELOAD" | "LD_AUDIT")) && !value.is_empty()
        }),
        "arbitrary loader extensions require an explicit executable closure"
    );
    let mut probes = executables
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(LoaderProbe::open)
        .collect::<Result<Vec<_>>>()?;
    if let Some(plugins) = plugins {
        let probe = probes
            .iter_mut()
            .find(|probe| probe.executable == plugins.linker)
            .context("selected plugin linker is absent from tool closure")?;
        probe.plugins = Some(plugins);
    }
    let (libraries, selected) = search_contract(&probes, environment, cwd, compatible)?;
    for (probe, closure) in probes.iter().zip(selected) {
        if let Some(name) = probe.interpreter.as_ref().and_then(|path| path.file_name())
            && let Some(prefix) = name.as_bytes().strip_suffix(b".so.1")
            && prefix.starts_with(b"ld-musl-")
        {
            let config = Path::new("/etc")
                .join(OsStr::from_bytes(prefix))
                .with_extension("path");
            if config.is_file() {
                builder.add_file(config)?;
            }
        }
        let libraries = closure.into_values().collect::<Vec<_>>();
        builder.add_resolved_executable(&probe.executable, &libraries)?;
    }
    Ok(libraries)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) fn prepare_search(
    builder: &mut ToolchainPackageBuilder,
    executables: &[PathBuf],
    helpers: &[(OsString, PathBuf)],
    environment: &[(OsString, OsString)],
    cwd: &Path,
) -> Result<()> {
    let libraries = prepare_loader_search(builder, executables, environment, cwd)?;
    for (name, path) in helpers {
        builder.add_native_helper(name, path)?;
        builder.add_native_helper(path.file_name().context("helper has no basename")?, path)?;
    }
    builder.set_native_search(Some(b"/__sccache/toolchain/bin".to_vec()), libraries);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn selected_compiler_code_includes_distribution_and_private_libraries() {
        for path in [
            "/usr/lib/libclang-cpp.so.23.1",
            "/usr/lib/libLLVM.so.23.1",
            "/usr/lib/libisl.so.23",
            "/usr/lib/libmpc.so.3",
            "/usr/lib/libcustom.so",
            "/usr/lib/libzstd.so.1",
            "/usr/local/lib/libcustom.so",
            "/opt/compiler/lib/libcustom.so",
        ] {
            assert!(is_compiler_code_library(Path::new(path), None), "{path}");
        }
        assert!(!is_compiler_code_library(
            Path::new("/usr/lib/libc.so.6"),
            None
        ));
        assert!(!is_compiler_code_library(
            Path::new("/usr/lib/libstdc++.so.6"),
            None
        ));
        assert!(is_compiler_code_library(
            Path::new("/usr/lib/custom/libcode.so"),
            Some(Path::new("/usr/lib/custom"))
        ));
    }

    #[test]
    fn loader_selection_parser_preserves_requested_names() -> Result<()> {
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("libprobe.so"), b"fixture")?;
        let selection = parse_selection(
            b"linux-vdso.so.1 (0x123)\nlibprobe.so => libprobe.so (0x456)\n",
            temp.path(),
        )?;
        assert_eq!(
            selection[b"libprobe.so".as_slice()],
            temp.path().join("libprobe.so")
        );
        Ok(())
    }

    #[test]
    fn plugin_probe_diagnostics_distinguish_loaded_files_and_failure() -> Result<()> {
        use std::os::unix::process::ExitStatusExt as _;
        let root = tempfile::tempdir()?;
        fs::write(root.path().join("plugin.so"), b"fixture")?;
        let stderr = b" 123: calling init: plugin.so\n 123: calling fini: plugin.so\nld.gold: fatal error: no input files\n";
        let output = process::Output {
            status: process::ExitStatus::from_raw(1 << 8),
            stdout: Vec::new(),
            stderr: stderr.to_vec(),
        };
        assert_eq!(
            initialized_libraries(stderr, root.path())?,
            [root.path().join("plugin.so")]
        );
        assert!(gold_empty_probe(&output));
        let mut failure = output;
        failure
            .stderr
            .extend_from_slice(b"ld.gold: error: cannot load plugin\n");
        assert!(!gold_empty_probe(&failure));
        Ok(())
    }

    #[test]
    #[ignore = "requires a native ELF loader"]
    fn loader_search_respects_independent_consumer_path_observations() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let needed = root.join("needed");
        let unused = root.join("unused");
        fs::create_dir(&needed)?;
        fs::create_dir(&unused)?;
        let caller = std::env::join_paths([&unused, &needed])?;
        let environment = [("LD_LIBRARY_PATH".into(), caller.clone())];
        let probes = [LoaderProbe::open(PathBuf::from("/bin/sh"))?];
        let (ordinary, expected) = search_contract(&probes, &environment, root, &|_| true)?;
        assert!(ordinary.is_none());
        let (constrained, actual) = search_contract(&probes, &environment, root, &|candidate| {
            candidate.is_some_and(|path| std::env::split_paths(path).any(|p| p == needed))
        })?;
        assert_eq!(constrained.as_deref(), Some(needed.as_os_str().as_bytes()));
        assert_eq!(
            canonical_selection(&actual)?,
            canonical_selection(&expected)?
        );
        let (preserved, _) = search_contract(&probes, &environment, root, &|candidate| {
            candidate == Some(caller.as_os_str())
        })?;
        assert_eq!(preserved.as_deref(), Some(caller.as_bytes()));
        Ok(())
    }

    #[test]
    #[ignore = "requires a real ELF C compiler"]
    fn custom_shared_library_selection_survives_search_reconstruction() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let compiler = which::which("cc")?;
        for (directory, value) in [("one", 11), ("two", 22)] {
            let dir = root.join(directory);
            fs::create_dir(&dir)?;
            let source = dir.join("probe.c");
            fs::write(&source, format!("int probe(void) {{ return {value}; }}"))?;
            let output = process::Command::new(&compiler)
                .args(["-shared", "-fPIC", "-Wl,-soname,libprobe.so"])
                .arg(&source)
                .arg("-o")
                .arg(dir.join("libprobe.so"))
                .output()?;
            ensure!(
                output.status.success(),
                "fixture library failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let source = root.join("main.c");
        let executable = root.join("probe");
        fs::write(
            &source,
            "int probe(void); int main(void) { return probe(); }",
        )?;
        let output = process::Command::new(&compiler)
            .arg(&source)
            .arg(format!("-L{}", root.join("one").display()))
            .arg("-lprobe")
            .arg("-o")
            .arg(&executable)
            .output()?;
        ensure!(
            output.status.success(),
            "fixture executable failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let probes = [LoaderProbe::open(executable.clone())?];
        for (directory, value) in [("one", 11), ("two", 22)] {
            let lib = root.join(directory);
            let caller = format!("{}:{}", root.join("unused").display(), lib.display());
            let environment = [("LD_LIBRARY_PATH".into(), caller.into())];
            let (path, selected) = search_contract(&probes, &environment, root, &|_| true)?;
            let path = path.context("selected custom library lost its search path")?;
            assert_eq!(path, lib.as_os_str().as_bytes());
            assert_eq!(
                selected[0][b"libprobe.so".as_slice()],
                lib.join("libprobe.so")
            );
            let status = process::Command::new(&executable)
                .env_clear()
                .env("LD_LIBRARY_PATH", OsStr::from_bytes(&path))
                .status()?;
            assert_eq!(status.code(), Some(value));
        }
        Ok(())
    }
}
