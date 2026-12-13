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

use crate::{
    dist::pkg::ToolchainPackageBuilder,
    errors::{Context, Result},
};

use super::dynamic_dependencies::{
    ElfLoader, Selection, loader_environment, loader_prefix, musl_loader, selected_libraries,
    selection_files,
};

struct LoaderProbe {
    loader: ElfLoader,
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

impl LoaderProbe {
    #[cfg(test)]
    fn open(executable: PathBuf, cwd: &Path) -> Result<Self> {
        Ok(Self {
            loader: ElfLoader::open(executable, cwd)?,
            plugins: None,
        })
    }

    fn resolve(
        &self,
        environment: &BTreeMap<OsString, OsString>,
        cwd: &Path,
        host_cache: bool,
    ) -> Result<Selection> {
        let mut selected = self.loader.resolve(environment, cwd, host_cache)?;
        if let Some(plugins) = &self.plugins {
            let interpreter = self
                .loader
                .interpreter
                .as_ref()
                .context("plugin linker has no dynamic ELF interpreter")?;
            let prefix = loader_prefix(interpreter, host_cache);
            selected.extend(plugins.resolve(interpreter, &prefix, environment, cwd)?);
        }
        Ok(selected)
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
        if !musl_loader(interpreter) {
            environment.insert("LD_DEBUG".into(), "files".into());
        }
        let (output, observed) = DiscoveryPaths::query_in_environment(
            interpreter,
            &arguments,
            cwd,
            &environment,
            private.path(),
            None,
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

fn resolve(
    probes: &[LoaderProbe],
    environment: &[(OsString, OsString)],
    cwd: &Path,
    path: Option<&OsStr>,
    host_cache: bool,
) -> Result<Vec<Selection>> {
    let environment = loader_environment(environment, path);
    probes
        .iter()
        .map(|probe| probe.resolve(&environment, cwd, host_cache))
        .collect()
}

fn canonicalize_selection(selection: &Selection) -> Result<Selection> {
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
}

fn canonical_selection(selections: &[Selection]) -> Result<Vec<Selection>> {
    selections.iter().map(canonicalize_selection).collect()
}

/// Reject a candidate as soon as one executable observes a different
/// closure. The returned selections retain their original path spellings
/// and order for packaging, rather than the canonical comparison keys.
fn verify_selections(
    expected: &[Selection],
    actual: impl ExactSizeIterator<Item = Result<Selection>>,
) -> Option<Vec<Selection>> {
    if actual.len() != expected.len() {
        return None;
    }
    let mut verified = Vec::with_capacity(expected.len());
    for (expected, actual) in expected.iter().zip(actual) {
        let actual = actual.ok()?;
        if canonicalize_selection(&actual).ok()? != *expected {
            return None;
        }
        verified.push(actual);
    }
    Some(verified)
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
    select_verified_search(&expected, caller, |path| {
        let environment = loader_environment(environment, path);
        let actual = verify_selections(
            &canonical,
            probes
                .iter()
                .map(|probe| probe.resolve(&environment, cwd, false)),
        )?;
        compatible(path).then_some(actual)
    })
}

type SearchSelection = (Option<Vec<u8>>, Vec<Selection>);

fn selected_library_directories(expected: &[Selection]) -> Result<Vec<Vec<u8>>> {
    let mut directories = BTreeSet::new();
    for selection in expected {
        for path in selection.values() {
            directories.insert(path.parent().context("library has no parent")?);
        }
    }
    Ok(directories
        .into_iter()
        .map(|path| path.as_os_str().as_bytes().to_vec())
        .collect())
}

fn search_path(entries: &[Vec<u8>]) -> Option<Vec<u8>> {
    (!entries.is_empty()).then(|| entries.join(&b':'))
}

/// Keep the actual resolution returned by the accepted candidate. Every
/// rejected path is checked at most once during this reconstruction; nothing
/// is retained between independent toolchain preparations.
fn select_verified_search(
    expected: &[Selection],
    caller: Option<&OsStr>,
    mut equivalent: impl FnMut(Option<&OsStr>) -> Option<Vec<Selection>>,
) -> Result<SearchSelection> {
    // Bound per-candidate rejection metadata to a content identity, rather
    // than retaining a quadratic number of bytes of overlapping paths.
    let mut rejected = BTreeSet::new();
    let mut attempt = |path: Option<Vec<u8>>| -> Option<SearchSelection> {
        let id = path.as_deref().map(crate::build_runtime::ContentId::of);
        if rejected.contains(&id) {
            return None;
        }
        equivalent(path.as_deref().map(OsStr::from_bytes)).map_or_else(
            || {
                rejected.insert(id);
                None
            },
            |selected| Some((path, selected)),
        )
    };
    if let Some(selected) = attempt(None) {
        return Ok(selected);
    }

    // Only directories of selected dependency files can be relevant. The
    // loader's configured directories are represented explicitly, rather
    // than shipping a host-global cache or a Cargo-specific blacklist.
    let mut entries = selected_library_directories(expected)?;
    let mut selected = attempt(search_path(&entries));

    // Preserve selection precedence if different helper libraries have
    // colliding names, or the linker uses this same variable for DT_NEEDED
    // lookup. Consider the original caller search before adding directories.
    if selected.is_none() {
        let mut priority = caller.map_or_else(Vec::new, |path| {
            path.as_bytes()
                .split(|&byte| matches!(byte, b':' | b';'))
                .map(<[u8]>::to_vec)
                .collect()
        });
        selected = attempt(search_path(&priority));
        if selected.is_none() {
            priority.append(&mut entries);
            selected = attempt(search_path(&priority));
        }
        entries = priority;
    }
    let Some(mut selected) = selected else {
        // An opaque consumer may require the exact original spelling,
        // including semicolon delimiters and duplicate/empty components.
        return attempt(caller.map(|path| path.as_bytes().to_vec())).context(
            "could not reconstruct caller ELF and linker selection without host loader cache",
        );
    };
    // Remove redundant entries by comparing the actual loader output for
    // every selected executable, not by guessing from directory existence.
    for index in (0..entries.len()).rev() {
        let removed = entries.remove(index);
        if let Some(candidate) = attempt(search_path(&entries)) {
            selected = candidate;
        } else {
            entries.insert(index, removed);
        }
    }
    Ok(selected)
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
    compiler_code_paths(
        &selected_libraries(executable, environment, cwd)?,
        private_root,
    )
}

/// Project the verified runtime closure onto compiler implementation code,
/// excluding only the fixed platform's ordinary system runtime.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) fn compiler_code_paths(
    libraries: &[PathBuf],
    private_root: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let mut seen = BTreeSet::new();
    let mut selected = Vec::new();
    for path in libraries {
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

/// A planned executable can itself be a kernel interpreter chain. Package
/// every script and probe the eventual ELF interpreter without assuming
/// that the invoked pathname refers directly to machine code.
fn executable_loader_probes(
    builder: &mut ToolchainPackageBuilder,
    executables: &[PathBuf],
    cwd: &Path,
    observe: &mut dyn FnMut(&Path, &[PathBuf]) -> Result<()>,
) -> Result<Vec<LoaderProbe>> {
    let mut requested = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut probes = Vec::new();
    for executable in executables {
        if !requested.insert(executable) {
            continue;
        }
        let (scripts, loader) = ElfLoader::chain(executable, cwd)?;
        for script in scripts {
            observe(&script, &[])?;
            builder.add_file(script)?;
        }
        if seen.insert(loader.executable.clone()) {
            probes.push(LoaderProbe {
                loader,
                plugins: None,
            });
        }
    }
    Ok(probes)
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
    prepare_loader_search_observed(
        builder,
        executables,
        environment,
        cwd,
        plugins,
        compatible,
        &mut |_, _| Ok(()),
    )
}

fn prepare_loader_search_observed(
    builder: &mut ToolchainPackageBuilder,
    executables: &[PathBuf],
    environment: &[(OsString, OsString)],
    cwd: &Path,
    plugins: Option<LinkerPlugins>,
    compatible: &dyn Fn(Option<&OsStr>) -> bool,
    observe: &mut dyn FnMut(&Path, &[PathBuf]) -> Result<()>,
) -> Result<Option<Vec<u8>>> {
    ensure!(
        !environment.iter().any(|(name, value)| {
            matches!(name.to_str(), Some("LD_PRELOAD" | "LD_AUDIT")) && !value.is_empty()
        }),
        "arbitrary loader extensions require an explicit executable closure"
    );
    let mut probes = executable_loader_probes(builder, executables, cwd, observe)?;
    if let Some(plugins) = plugins {
        let probe = probes
            .iter_mut()
            .find(|probe| probe.loader.executable == plugins.linker)
            .context("selected plugin linker is absent from tool closure")?;
        probe.plugins = Some(plugins);
    }
    let (libraries, selected) = {
        use crate::server::activity::{IntervalKind, TraceInterval};
        let _interval = TraceInterval::new(IntervalKind::NativeLoaderSearch);
        search_contract(&probes, environment, cwd, compatible)?
    };
    for (probe, closure) in probes.iter().zip(selected) {
        if let Some(config) = probe.loader.configuration_file() {
            builder.add_file(config)?;
        }
        let libraries = selection_files(closure)?;
        observe(&probe.loader.executable, &libraries)?;
        builder.add_resolved_executable(&probe.loader.executable, &libraries, cwd)?;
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
    observe: &mut dyn FnMut(&Path, &[PathBuf]) -> Result<()>,
) -> Result<()> {
    let libraries = prepare_loader_search_observed(
        builder,
        executables,
        environment,
        cwd,
        None,
        &|_| true,
        observe,
    )?;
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

    fn fixture_selection() -> Vec<Selection> {
        vec![BTreeMap::from([
            (b"liba.so".to_vec(), PathBuf::from("/a/liba.so")),
            (b"libb.so".to_vec(), PathBuf::from("/b/libb.so")),
        ])]
    }

    fn assert_search_attempts(
        caller: Option<&OsStr>,
        accepts: impl Fn(Option<&[u8]>) -> bool,
        expected_path: Option<&[u8]>,
        expected_attempts: &[Option<&[u8]>],
    ) -> Result<()> {
        let mut attempts = Vec::new();
        let (path, selected) = select_verified_search(&fixture_selection(), caller, |path| {
            let path = path.map(OsStrExt::as_bytes);
            attempts.push(path.map(<[u8]>::to_vec));
            accepts(path).then(|| {
                vec![BTreeMap::from([(
                    b"verified".to_vec(),
                    PathBuf::from(OsStr::from_bytes(path.unwrap_or(b"<default>"))),
                )])]
            })
        })?;
        assert_eq!(path.as_deref(), expected_path);
        assert_eq!(
            selected[0][b"verified".as_slice()].as_os_str().as_bytes(),
            expected_path.unwrap_or(b"<default>"),
        );
        assert_eq!(
            attempts.iter().map(Option::as_deref).collect::<Vec<_>>(),
            expected_attempts,
        );
        Ok(())
    }

    #[test]
    fn loader_search_retains_verified_resolution_without_repeated_probes() -> Result<()> {
        assert_search_attempts(None, |path| path.is_none(), None, &[None])?;
        assert_search_attempts(
            None,
            |path| path.is_some_and(|p| p.starts_with(b"/a")),
            Some(b"/a"),
            &[None, Some(b"/a:/b"), Some(b"/a")],
        )?;
        // A consumer may only accept the caller's exact semicolon spelling.
        assert_search_attempts(
            Some(OsStr::new("/x;/y")),
            |path| path == Some(b"/x;/y"),
            Some(b"/x;/y"),
            &[
                None,
                Some(b"/a:/b"),
                Some(b"/x:/y"),
                Some(b"/x:/y:/a:/b"),
                Some(b"/x;/y"),
            ],
        )?;
        // A redundant entry can produce the same rejected path twice.
        assert_search_attempts(
            Some(OsStr::new("/x:/x")),
            |path| path == Some(b"/x:/x"),
            Some(b"/x:/x"),
            &[None, Some(b"/a:/b"), Some(b"/x:/x"), Some(b"/x")],
        )?;
        Ok(())
    }

    #[test]
    fn loader_candidate_rejection_stops_at_first_different_selection() -> Result<()> {
        use std::{cell::Cell, os::unix::fs::symlink};
        let temp = tempfile::tempdir()?;
        let first = temp.path().join("first");
        let alias = temp.path().join("alias");
        let other = temp.path().join("other");
        fs::write(&first, b"one")?;
        fs::write(&other, b"two")?;
        symlink(&first, &alias)?;
        let selection = |path: &Path| BTreeMap::from([(b"lib.so".to_vec(), path.to_owned())]);
        let expected = vec![selection(&first); 4];
        let expected = canonical_selection(&expected)?;
        let attempted = Cell::new(0);
        let actual = [
            alias.as_path(),
            other.as_path(),
            first.as_path(),
            first.as_path(),
        ];
        let result = verify_selections(
            &expected,
            actual.iter().map(|path| {
                attempted.set(attempted.get() + 1);
                Ok(selection(path))
            }),
        );
        assert!(result.is_none());
        assert_eq!(attempted.get(), 2);

        let actual = vec![selection(&alias); 4];
        assert_eq!(
            verify_selections(&expected, actual.iter().cloned().map(Ok)),
            Some(actual)
        );
        assert!(verify_selections(&expected, std::iter::once(Ok(selection(&first)))).is_none());
        assert!(
            verify_selections(&expected, (0..4).map(|_| anyhow::bail!("probe failed"))).is_none()
        );
        Ok(())
    }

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
        let probes = [LoaderProbe::open(PathBuf::from("/bin/sh"), root)?];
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
        let probes = [LoaderProbe::open(executable.clone(), root)?];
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
