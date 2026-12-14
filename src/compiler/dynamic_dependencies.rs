//! Resolve the transitive ELF runtime closure using the interpreter selected
//! by the executable, never a separate shell script or host loader guess.
use crate::errors::{Context, Result};
use anyhow::ensure;
use object::{
    Object,
    read::{
        ReadCache, ReadRef,
        elf::{Dyn, ElfFile, FileHeader, ProgramHeader},
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::Output,
};

#[cfg(any(
    test,
    not(all(
        feature = "dist-client",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
use std::process::Command;

pub(super) type Selection = BTreeMap<Vec<u8>, PathBuf>;

pub(super) struct ElfLoader {
    pub executable: PathBuf,
    pub interpreter: Option<PathBuf>,
}

fn requires_external_libraries<'data, Elf: FileHeader, R: ReadRef<'data>>(
    file: &ElfFile<'data, Elf, R>,
    data: R,
) -> Result<bool> {
    for header in file.elf_program_headers() {
        if let Some(dynamic) = header.dynamic(file.endian(), data)? {
            for entry in dynamic {
                let tag = entry.tag(file.endian());
                if tag == object::elf::DT_NULL {
                    break;
                }
                if tag == object::elf::DT_NEEDED {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

impl ElfLoader {
    pub(super) fn open(executable: PathBuf, cwd: &Path) -> Result<Self> {
        ensure!(cwd.is_absolute(), "ELF probe cwd must be absolute");
        let cache = ReadCache::new(fs_err::File::open(cwd.join(&executable))?);
        let file = object::File::parse(&cache)
            .with_context(|| format!("unsupported ELF executable {}", executable.display()))?;
        let interpreter = crate::build_runtime::executable::elf_interpreter(&file, &cache)?
            .map(|path| cwd.join(path));
        if interpreter.is_none() {
            // Static PIE has PT_DYNAMIC, but cannot require external DSOs.
            // Imported symbols alone are insufficient: a DT_NEEDED DSO can
            // have only initialization side effects and no symbol imports.
            let needed = match &file {
                object::File::Elf32(elf) => requires_external_libraries(elf, &cache)?,
                object::File::Elf64(elf) => requires_external_libraries(elf, &cache)?,
                _ => anyhow::bail!("unsupported executable format"),
            };
            ensure!(
                !needed && file.imports()?.next().is_none(),
                "ELF helper without interpreter has unresolved imports or dependencies"
            );
            ensure!(
                matches!(
                    file.kind(),
                    object::ObjectKind::Executable | object::ObjectKind::Dynamic
                ),
                "not an ELF executable"
            );
        }
        Ok(Self {
            executable,
            interpreter,
        })
    }

    pub(super) fn chain(executable: &Path, cwd: &Path) -> Result<(Vec<PathBuf>, Self)> {
        let mut scripts =
            crate::build_runtime::executable::interpreter_chain(executable, cwd, None)?;
        let image = scripts.pop().context("missing terminal executable")?;
        Ok((scripts, Self::open(image, cwd)?))
    }

    pub(super) fn configuration_file(&self) -> Option<PathBuf> {
        let name = self.interpreter.as_ref()?.file_name()?;
        let prefix = name.as_bytes().strip_suffix(b".so.1")?;
        if !prefix.starts_with(b"ld-musl-") {
            return None;
        }
        let path = Path::new("/etc")
            .join(OsStr::from_bytes(prefix))
            .with_extension("path");
        path.is_file().then_some(path)
    }

    pub(super) fn resolve(
        &self,
        environment: &BTreeMap<OsString, OsString>,
        cwd: &Path,
        host_cache: bool,
    ) -> Result<Selection> {
        let Some(interpreter) = &self.interpreter else {
            return Ok(Selection::new());
        };
        let mut arguments = loader_prefix(interpreter, host_cache);
        arguments.extend([
            OsString::from("--list"),
            cwd.join(&self.executable).into_os_string(),
        ]);
        let output = resolve_loader(
            interpreter,
            &cwd.join(&self.executable),
            arguments,
            environment,
            cwd,
        )?;
        ensure!(
            output.status.success(),
            "loader could not resolve {}: {}",
            self.executable.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut selected = parse_selection(&output.stdout, cwd)?;
        ensure!(
            interpreter.is_file(),
            "ELF interpreter is unavailable: {}",
            interpreter.display()
        );
        selected.insert(b"\0interpreter".to_vec(), interpreter.clone());
        Ok(selected)
    }
}

/// `--list` runs the ELF interpreter, not the application. Retain the
/// loader's inputs, rather than a build system's environment. Audit and
/// preload modules can execute arbitrary code, so retain their environment.
pub(super) fn loader_probe_environment(
    environment: &BTreeMap<OsString, OsString>,
) -> BTreeMap<OsString, OsString> {
    if environment.iter().any(|(name, value)| {
        matches!(name.to_str(), Some("LD_PRELOAD" | "LD_AUDIT")) && !value.is_empty()
    }) {
        return environment.clone();
    }
    let mut reduced = environment
        .iter()
        .filter(|(name, _)| {
            name.as_encoded_bytes().starts_with(b"LD_") || *name == "GLIBC_TUNABLES"
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect::<BTreeMap<_, _>>();
    reduced.insert("LC_ALL".into(), "C".into());
    reduced
}

/// Execute the actual interpreter with its exact effective search inputs.
/// Verified lookup witnesses cover both selected files and unsuccessful
/// candidates; a changed library search path is never a cached selection.
fn resolve_loader(
    interpreter: &Path,
    executable: &Path,
    arguments: Vec<OsString>,
    environment: &BTreeMap<OsString, OsString>,
    cwd: &Path,
) -> Result<Output> {
    let environment = loader_probe_environment(environment);
    #[cfg(all(
        feature = "dist-client",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        // A managed tool and immutable system image already identify all
        // default loader search inputs. Share the result across executors;
        // overridden searches retain their usual lookup semantics.
        if !environment.iter().any(|(name, value)| {
            !value.is_empty()
                && (name.as_encoded_bytes().starts_with(b"LD_") || name == "GLIBC_TUNABLES")
        }) && let Some(memo) = super::preparation::probe_memo()
            && let Some(identity) = memo.managed_fact_identity(executable)?
        {
            let invocation = super::probe_memo::Invocation::from_environment(
                interpreter,
                cwd,
                environment,
                arguments,
                None,
            );
            return memo.host_facts().run_immutable(&invocation, identity);
        }
        super::compiler_query::run_sync(
            interpreter,
            cwd,
            environment,
            arguments,
            None,
            super::compiler_query::Reuse::Verified,
        )
    }
    #[cfg(not(all(
        feature = "dist-client",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = executable;
        let mut command = Command::new(interpreter);
        command
            .current_dir(cwd)
            .env_clear()
            .envs(environment)
            .args(arguments);
        super::compiler_query::capture(command, cwd, None)
    }
}

#[cfg(feature = "dist-client")]
pub(super) fn loader_environment(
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

pub(super) fn musl_loader(interpreter: &Path) -> bool {
    interpreter
        .file_name()
        .is_some_and(|name| name.as_encoded_bytes().starts_with(b"ld-musl-"))
}

pub(super) fn loader_prefix(interpreter: &Path, host_cache: bool) -> Vec<OsString> {
    // The host cache is deliberately absent from the immutable worker.
    if !host_cache && !musl_loader(interpreter) {
        vec!["--inhibit-cache".into()]
    } else {
        Vec::new()
    }
}

pub(super) fn parse_selection(output: &[u8], cwd: &Path) -> Result<Selection> {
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
        let (name, path) = if let Some(split) = entry.windows(4).position(|part| part == b" => ") {
            (&entry[..split], &entry[split + 4..])
        } else if entry.contains(&b'/') {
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

/// Actual ELF library selection in requested-name order. Compiler identity
/// uses this projection without including interpreter configuration files.
#[cfg(feature = "dist-client")]
pub(super) fn selected_libraries(
    executable: &Path,
    environment: &[(OsString, OsString)],
    cwd: &Path,
) -> Result<Vec<PathBuf>> {
    let environment = environment.iter().cloned().collect::<BTreeMap<_, _>>();
    let selected = ElfLoader::open(executable.to_owned(), cwd)?.resolve(&environment, cwd, true)?;
    selection_files(selected)
}

/// Known literal loader inputs that must be established before an observed
/// worker attempt. This does not make them immutable toolchain members:
/// the actual execution still determines whether they belong in the closure.
/// # Errors
/// An unsupported or unavailable executable cannot be inspected.
pub fn runtime_bootstrap_file(executable: &Path, cwd: &Path) -> Result<Option<PathBuf>> {
    let (_, loader) = ElfLoader::chain(executable, cwd)?;
    Ok(loader.interpreter.as_ref().and_then(|interpreter| {
        // Supported GNU host ABIs use the ELF loader's literal cache path.
        // Do not seed this file for a static executable or a musl loader.
        interpreter
            .file_name()
            .filter(|name| name.as_encoded_bytes().starts_with(b"ld-linux"))
            .map(|_| PathBuf::from("/etc/ld.so.cache"))
    }))
}

/// Discover runtime files required by the executable, including its
/// kernel shebang chain, ELF interpreter, selected DSOs and loader config.
/// # Errors
/// Returns an error on unsupported executables, unresolved dependencies,
/// or cancelled/failed loader discovery.
pub fn selected_runtime_files(
    executable: &Path,
    environment: &[(OsString, OsString)],
    cwd: &Path,
) -> Result<Vec<PathBuf>> {
    let (scripts, loader) = ElfLoader::chain(executable, cwd)?;
    let environment = environment.iter().cloned().collect::<BTreeMap<_, _>>();
    let mut files = selection_files(loader.resolve(&environment, cwd, true)?)?;
    files.extend(loader.configuration_file());
    if !scripts.is_empty() {
        files.extend(scripts.into_iter().skip(1));
        files.push(loader.executable);
    }
    Ok(files)
}

pub(super) fn selection_files(selected: Selection) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut seen = BTreeSet::new();
    for (name, path) in selected {
        let requested = Path::new(OsStr::from_bytes(&name));
        if seen.insert(path.clone()) {
            files.push(path);
        }
        if requested.is_absolute() && seen.insert(requested.to_owned()) {
            ensure!(
                requested.is_file(),
                "loader requested unavailable dependency {}",
                requested.display()
            );
            files.push(requested.to_owned());
        }
    }
    Ok(files)
}

#[cfg(test)]
pub(super) fn ldd_oracle(executable: &Path) -> Result<Vec<PathBuf>> {
    let output = Command::new("/usr/bin/ldd")
        .env_clear()
        .arg(executable)
        .output()?;
    ensure!(
        output.status.success(),
        "ldd oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?
        .lines()
        .filter_map(|line| {
            let (entry, _) = line.trim().rsplit_once(" (")?;
            let path = PathBuf::from(entry.split_once(" => ").map_or(entry, |(_, path)| path));
            path.is_absolute().then_some(path)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn loader_selection_retains_aliases_and_raw_path_bytes() -> Result<()> {
        // The raw-byte filename is intentional. A UTF-8-only ZFS dataset
        // (including the managed host's /tmp) cannot represent this fixture.
        let temp = tempfile::tempdir_in("/dev/shm")?;
        let cwd = temp.path();
        let name = OsStr::from_bytes(b"lib\xff with space.so");
        let file = cwd.join(name);
        fs::write(&file, [])?;
        let mut output = b"linux-vdso.so.1 (0x123)\nlibfoo.so => ".to_vec();
        output.extend_from_slice(name.as_bytes());
        output.extend_from_slice(b" (0x456)\n");
        assert_eq!(
            parse_selection(&output, cwd)?,
            BTreeMap::from([(b"libfoo.so".to_vec(), file)])
        );
        let relative = cwd.join("relative library.so ");
        fs::write(&relative, [])?;
        assert_eq!(
            parse_selection(b"./relative library.so  (0x123)\n", cwd)?
                .into_values()
                .collect::<Vec<_>>(),
            [cwd.join("./relative library.so ")]
        );
        assert!(parse_selection(b"libmissing.so => not found\n", cwd).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires a native ELF loader and ldd oracle"]
    fn native_loader_matches_independent_ldd_oracle() -> Result<()> {
        let cwd = std::env::current_dir()?;
        for executable in [PathBuf::from("/bin/sh"), std::env::current_exe()?] {
            let expected = ldd_oracle(&executable)?
                .into_iter()
                .map(|path| path.canonicalize())
                .collect::<std::io::Result<BTreeSet<_>>>()?;
            let actual = selected_runtime_files(&executable, &[], &cwd)?
                .into_iter()
                .map(|path| path.canonicalize())
                .collect::<std::io::Result<BTreeSet<_>>>()?;
            assert_eq!(actual, expected, "{}", executable.display());
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires Linux ptrace and GCC"]
    fn loader_uses_embedded_interpreter_and_relative_needed_path() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let interpreter = ElfLoader::open("/bin/sh".into(), root)?
            .interpreter
            .context("shell has no interpreter")?;
        let alias = root.join("custom-loader");
        symlink(interpreter, &alias)?;
        fs::write(root.join("library.c"), "int provided(void) { return 73; }")?;
        fs::write(
            root.join("main.c"),
            "extern int provided(void); int main(void) { return provided(); }",
        )?;
        let build = |args: &[OsString]| -> Result<()> {
            let output = Command::new("/usr/bin/gcc")
                .current_dir(root)
                .args(args)
                .output()?;
            ensure!(
                output.status.success(),
                "GCC fixture: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(())
        };
        build(
            &[
                "-shared",
                "-fPIC",
                "library.c",
                "-o",
                "relative library.so ",
            ]
            .map(OsString::from),
        )?;
        let mut args = [
            "main.c",
            "./relative library.so ",
            "-o",
            "program",
            "-Xlinker",
            "--dynamic-linker",
            "-Xlinker",
        ]
        .map(OsString::from)
        .to_vec();
        args.push(alias.as_os_str().to_owned());
        build(&args)?;
        let program = root.join("program");
        assert_eq!(
            Command::new(&program).current_dir(root).status()?.code(),
            Some(73)
        );
        let files = selected_runtime_files(&program, &[], root)?;
        assert!(files.contains(&alias), "{files:?}");
        assert!(
            files.contains(&root.join("./relative library.so ")),
            "{files:?}"
        );

        fs::write(root.join("static.c"), "void _start(void) { for (;;) {} }")?;
        build(
            &[
                "-nostdlib",
                "-static-pie",
                "-Wl,-e,_start",
                "static.c",
                "-o",
                "static",
            ]
            .map(OsString::from),
        )?;
        assert_eq!(
            selected_runtime_files(&root.join("static"), &[], root)?,
            [] as [PathBuf; 0]
        );
        let inner = root.join("inner");
        let outer = root.join("outer");
        fs::write(&inner, "#!/bin/sh\nexit 0\n")?;
        fs::write(&outer, format!("#!{}\n", inner.display()))?;
        let files = selected_runtime_files(&outer, &[], root)?;
        assert!(files.contains(&inner));
        assert!(files.contains(&PathBuf::from("/bin/sh")));
        fs::write(&inner, format!("#!{}\n", outer.display()))?;
        assert!(selected_runtime_files(&outer, &[], root).is_err());
        Ok(())
    }
}
