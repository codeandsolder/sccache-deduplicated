//! Profile-authorized static objects for ordinary managed C compilation.
//! A decline preserves the existing native compiler pipeline. No compiler
//! output is fabricated or placed in its byte-exact result cache.
use super::{
    Language,
    args::{ArgsIter, Argument},
    c::ParsedArguments,
    clang,
    gcc::{self, ArgData},
};
use crate::{build_runtime::ContentId, server::shared::installations::ManagedEnvironment};
use compiler_probe_parser::{
    admission::{Admitted, Request},
    namespace::{Lookup, Namespace},
};
use std::{
    ffi::OsString,
    fs,
    io::{ErrorKind, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::Output,
    sync::Arc,
};

const SOURCE_LIMIT: u64 = 128 * 1024;
const HEADER_LIMIT: u64 = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(super) struct Candidate {
    input: PathBuf,
    output: PathBuf,
    options: Vec<String>,
}

impl Candidate {
    /// The ordinary parsed action owns the input/output contract. Preserve
    /// the original option ordering, including options that the ordinary
    /// compiler result key might normally erase after preprocessing.
    pub fn from_parsed(parsed: &ParsedArguments, original: &[OsString]) -> Option<Self> {
        if parsed.language != Language::C
            || parsed.compilation_flag != "-c"
            || parsed.outputs.len() != 1
            || !parsed.dependency_args.is_empty()
            || parsed.depfile.is_some()
            || !parsed.extra_hash_files.is_empty()
            || !parsed.extra_dist_files.is_empty()
            || !parsed.named_module_files.is_empty()
            || parsed.profile_generate
            || super::canonical_native::observes_invocation(parsed)
        {
            return None;
        }
        let output = parsed.outputs.get("obj")?;
        if output.optional {
            return None;
        }
        let mut options = Vec::new();
        let mut source = false;
        let mut compile = false;
        let mut destination = false;
        for arg in
            ArgsIter::new(original.iter().cloned(), (gcc::ARGS, clang::ARGS)).with_double_dashes()
        {
            let arg = arg.ok()?;
            match &arg {
                Argument::Raw(value) if !source && Path::new(value) == parsed.input => {
                    source = true;
                }
                Argument::Raw(_) => return None,
                _ => match arg.get_data() {
                    Some(ArgData::StdinInput) if !source && parsed.input == Path::new("-") => {
                        source = true;
                    }
                    Some(ArgData::DoCompilation) if !compile && arg.flag_or_raw() == "-c" => {
                        compile = true;
                    }
                    Some(ArgData::Output(_)) if !destination => destination = true,
                    Some(ArgData::Language(value)) if value == "c" => {}
                    _ => {
                        for value in arg.iter_os_strings() {
                            options.push(value.into_string().ok()?);
                        }
                    }
                },
            }
        }
        if !compile || !source
            // A -w operand of another option is not a quiet compilation.
            || !options.iter().any(|option| option == "-w")
            || !compiler_probe_parser::admission::supports_options(&options)
        {
            return None;
        }
        Some(Self {
            input: parsed.input.clone(),
            output: output.path.clone(),
            options,
        })
    }
}

fn ordinary_environment(env: &[(OsString, OsString)]) -> bool {
    if !env
        .iter()
        .any(|(name, value)| name == "PATH" && !value.is_empty())
        || !super::static_probe::ordinary_environment(env)
    {
        return false;
    }
    env.iter().all(|(name, value)| {
        if value.is_empty() {
            return true;
        }
        match name.to_str() {
            Some("PATH") => {
                let mut entries = std::env::split_paths(value);
                std::env::split_paths(compiler_probe_parser::profile_evidence::CAPTURE_PATH)
                    .all(|expected| entries.next().as_deref() == Some(expected.as_path()))
                    && entries.all(|entry| entry.is_absolute())
            }
            Some(
                "CPATH" | "C_INCLUDE_PATH" | "CPLUS_INCLUDE_PATH" | "OBJC_INCLUDE_PATH"
                | "LIBRARY_PATH" | "STAGING_DIR" | "COMPILER_RT_PATH" | "XDG_CONFIG_HOME"
                | "XDG_DATA_HOME",
            ) => false,
            _ => true,
        }
    })
}

struct Snapshot {
    canonical: PathBuf,
    text: Arc<str>,
    metadata: fs::Metadata,
}
fn same_inode(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
fn read_regular(path: &Path, limit: u64) -> Option<Snapshot> {
    use super::static_probe::{read_regular_bytes, same_version};
    let (bytes, metadata) = read_regular_bytes(path, limit)?;
    let canonical = path.canonicalize().ok()?;
    if !same_version(&metadata, &fs::metadata(&canonical).ok()?)
        || !same_version(&metadata, &fs::metadata(path).ok()?)
    {
        return None;
    }
    Some(Snapshot {
        canonical,
        text: String::from_utf8(bytes).ok()?.into(),
        metadata,
    })
}

fn missing(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_err_and(|e| matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory))
}

struct InvocationNamespace<'a>(&'a ManagedEnvironment);
impl Namespace for InvocationNamespace<'_> {
    fn lookup(&self, path: &Path) -> Lookup {
        if super::preparation::checkpoint().is_err() || !path.is_absolute() {
            return Lookup::Unknown;
        }
        // GCC may consume a sibling precompiled header even if the source
        // header itself is missing. This evaluator does not decode PCHs.
        let mut pch = path.as_os_str().to_os_string();
        pch.push(".gch");
        if !missing(Path::new(&pch)) {
            return Lookup::Unknown;
        }
        let Ok(expected) = self.0.layout().and_then(|l| l.file_location(path)) else {
            return Lookup::Unknown;
        };
        match (expected, read_regular(path, HEADER_LIMIT)) {
            (None, None) if missing(path) => Lookup::Missing,
            (expected, Some(snapshot)) => {
                if let Some((canonical, blob)) = expected
                    && (canonical.as_path() != snapshot.canonical
                        || blob.size != snapshot.text.len() as u64
                        || blob.id != ContentId::of(snapshot.text.as_bytes()))
                {
                    return Lookup::Unknown;
                }
                Lookup::File {
                    canonical: snapshot.canonical,
                    contents: snapshot.text,
                }
            }
            _ => Lookup::Unknown,
        }
    }
}

fn output_is_independent(output: &Path, source: Option<&Snapshot>) -> bool {
    if output == Path::new("/dev/null") || output == Path::new("/dev/stdout") {
        return true;
    }
    match fs::symlink_metadata(output) {
        Ok(meta) => {
            meta.is_file()
                && meta.nlink() == 1
                && source.is_none_or(|source| !same_inode(&source.metadata, &meta))
        }
        Err(error) => error.kind() == ErrorKind::NotFound,
    }
}

fn stage_object(
    output: &Path,
    bytes: &[u8],
    validate: impl FnOnce() -> bool,
) -> anyhow::Result<Option<Vec<u8>>> {
    if output == Path::new("/dev/null") {
        return Ok((super::discovery::sandbox_null_input(output)? && validate()).then(Vec::new));
    }
    if output == Path::new("/dev/stdout") {
        return Ok(validate().then(|| bytes.to_vec()));
    }
    let Some(parent) = output.parent() else {
        return Ok(None);
    };
    if !parent.is_dir() {
        return Ok(None);
    }
    let Some(umask) = crate::util::current_umask() else {
        return Ok(None);
    };
    let mut directories = crate::output_staging::StageDirectories::default();
    let (staged, mut file) = directories.create(parent)?;
    file.write_all(bytes)?;
    file.set_permissions(fs::Permissions::from_mode(0o666 & !umask))?;
    drop(file);
    if !validate() {
        return Ok(None);
    }
    staged.persist(output)?;
    Ok(Some(Vec::new()))
}

/// A tiny result is cheaper to regenerate than to store under a new cache
/// domain. Ordinary failed or unmodelled probes still compile once globally.
pub(super) fn synthesize(
    managed: &ManagedEnvironment,
    executable: &Path,
    executable_digest: ContentId,
    cwd: &Path,
    candidate: &Candidate,
    stdin: Option<&[u8]>,
    environment: &[(OsString, OsString)],
) -> anyhow::Result<Option<(ContentId, Output)>> {
    if !ordinary_environment(environment) {
        return Ok(None);
    }
    let Some(compiler) = managed.compiler(executable)? else {
        return Ok(None);
    };
    if compiler.digest != executable_digest
        || !matches!(
            compiler.driver,
            crate::build_runtime::CompilerDriver::Gcc { cxx: false, .. }
        )
    {
        return Ok(None);
    }
    let Some(profile) = managed.static_probe_profile(compiler.digest)? else {
        return Ok(None);
    };
    let input = cwd.join(&candidate.input);
    let output = cwd.join(&candidate.output);
    let snapshot;
    let (source, source_path, source_snapshot) = if candidate.input == Path::new("-") {
        let Some(source) = stdin.and_then(|s| std::str::from_utf8(s).ok()) else {
            return Ok(None);
        };
        (source, cwd.join(".sccache-stdin"), None)
    } else if input == Path::new("/dev/null") && stdin.is_none() {
        if !super::discovery::sandbox_null_input(&input)? {
            return Ok(None);
        }
        ("", input.clone(), None)
    } else if stdin.is_none() {
        snapshot = read_regular(&input, SOURCE_LIMIT);
        let Some(snapshot) = snapshot.as_ref() else {
            return Ok(None);
        };
        (snapshot.text.as_ref(), input.clone(), Some(snapshot))
    } else {
        return Ok(None);
    };
    if !output_is_independent(&output, source_snapshot) || input == output {
        return Ok(None);
    }
    let namespace = InvocationNamespace(managed);
    let Ok(Admitted { artifact, receipt }) = profile.admit(
        Request {
            driver: compiler.digest.0,
            generation: managed.id().0,
            language: compiler_probe_parser::Language::C,
            source,
            source_path: &source_path,
            options: &candidate.options,
        },
        &namespace,
    ) else {
        return Ok(None);
    };
    // Do not publish a result for a changed caller source, include lookup,
    // or output that has become an alias of an observed source file.
    let validate = || {
        super::preparation::checkpoint().is_ok()
            && output_is_independent(&output, source_snapshot)
            && source_snapshot.is_none_or(|initial| {
                read_regular(&input, SOURCE_LIMIT).is_some_and(|current| {
                    current.canonical == initial.canonical && current.text == initial.text
                })
            })
            && receipt.validates(source, &namespace)
    };
    let identity = ContentId(receipt.identity()?);
    let Some(stdout) = stage_object(&output, &artifact.bytes, validate)? else {
        return Ok(None);
    };
    Ok(Some((
        identity,
        Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout,
            stderr: Vec::new(),
        },
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_quiet_single_c_object_contracts_are_eligible() {
        let parsed = ParsedArguments::test_compile("test.c", "test.o", Language::C);
        let args = |args: &[&str]| args.iter().copied().map(OsString::from).collect::<Vec<_>>();
        let supported = args(&[
            "-c", "test.c", "-o", "test.o", "-w", "-O0", "-D", "NAME=7", "-UOTHER",
        ]);
        let candidate = Candidate::from_parsed(&parsed, &supported).unwrap();
        assert_eq!(candidate.options, ["-w", "-O0", "-D", "NAME=7", "-UOTHER"]);
        for flags in [
            vec!["-c", "test.c", "-o", "test.o", "-Werror"],
            vec!["-c", "test.c", "-o", "test.o", "-w", "-MD"],
            vec!["-c", "test.c", "-o", "test.o", "-w", "-include", "user.h"],
            vec![
                "-c",
                "test.c",
                "-o",
                "test.o",
                "-w",
                "-fplugin=extension.so",
            ],
        ] {
            assert!(Candidate::from_parsed(&parsed, &args(&flags)).is_none());
        }
    }
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercise one managed generation from profile installation through header-sensitive artifact publication"
    )]
    fn managed_profile_produces_header_dependent_objects_without_a_compiler() -> anyhow::Result<()>
    {
        use crate::build_runtime::{CompilerDriver, InstallationMount, NativeStore, TreePath};
        use crate::server::shared::{
            digests::test_transport, installations::Installations, probe_store::ProbeStore,
        };
        use anyhow::Context as _;
        use compiler_probe_parser::{
            Profile,
            admission::{Context, DriverProfile},
            artifact::{FunctionPolicy, ObjectConfig, Target},
            options::{ClassificationRules, OptionCatalog, OptionSpec},
        };
        use object::{Object, ObjectSection, ObjectSymbol};
        use std::collections::{BTreeMap, BTreeSet};

        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let image = root.join("image");
        let profiles = image.join("usr/share/sccache/probe-profiles");
        fs::create_dir_all(&profiles)?;
        fs::create_dir_all(image.join("bin"))?;
        let driver = b"not an executable compiler";
        let digest = ContentId::of(driver);
        fs::write(image.join("bin/gcc"), driver)?;
        fs::set_permissions(image.join("bin/gcc"), fs::Permissions::from_mode(0o755))?;
        let mut profile = Profile::lp64();
        profile.macros_complete = true;
        profile.include_dirs_complete = true;
        let release = DriverProfile {
            schema: 3,
            driver: digest.0,
            catalog: OptionCatalog {
                options: BTreeMap::from([(
                    "-w".into(),
                    OptionSpec {
                        classification: ClassificationRules {
                            detailed: true,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            },
            contexts: vec![Context {
                options: vec!["-w".into()],
                profile,
                object: ObjectConfig {
                    target: Target::X86_64,
                    common: false,
                    no_plt: false,
                    unwind: false,
                },
                functions: FunctionPolicy::None,
            }],
        };
        fs::write(
            profiles.join(format!("{}.json", digest.to_hex())),
            serde_json::to_vec(&release)?,
        )?;
        let store = NativeStore::open(&root.join("store"))?;
        let mounted = root.join("mounted");
        fs::create_dir(&mounted)?;
        let mount = InstallationMount::new(store.capture_tree(&image)?, &mounted, false)?;
        let descriptors = BTreeMap::from([(
            TreePath::new(b"bin/gcc".to_vec())?,
            CompilerDriver::Gcc {
                version: "fixture".into(),
                cxx: false,
            },
        )]);
        let probes = Arc::new(ProbeStore::with_store(Some(store)).with_installations(
            Installations::fixture_with_compilers(mount, BTreeSet::new(), descriptors)?,
        ));
        let (transport, broker) =
            test_transport(ContentId::of(b"static-profile-admission"), probes)?;
        let managed =
            ManagedEnvironment::select(&mounted, |descriptor| transport.installation(descriptor))?
                .context("missing managed fixture")?;
        let work = root.join("work");
        fs::create_dir(&work)?;
        fs::write(
            work.join("test.c"),
            b"#include \"sizes.h\"\nunsigned long value = sizeof(word);\n",
        )?;
        let header = work.join("sizes.h");
        let args = ["-w", "-c", "test.c", "-o", "test.o"].map(OsString::from);
        let parsed = ParsedArguments::test_compile("test.c", "test.o", Language::C);
        let environment = vec![(
            "PATH".into(),
            compiler_probe_parser::profile_evidence::CAPTURE_PATH.into(),
        )];
        let run = || {
            synthesize(
                &managed,
                Path::new("/bin/gcc"),
                digest,
                &work,
                &Candidate::from_parsed(&parsed, &args).context("fixture rejected")?,
                None,
                &environment,
            )
        };
        let read = || -> anyhow::Result<u64> {
            let bytes = fs::read(work.join("test.o"))?;
            let file = object::File::parse(bytes.as_slice())?;
            let symbol = file
                .symbols()
                .find(|s| s.name().is_ok_and(|name| name == "value"))
                .context("missing object value")?;
            let section =
                file.section_by_index(symbol.section_index().context("missing section")?)?;
            let start = usize::try_from(symbol.address() - section.address())?;
            Ok(u64::from_le_bytes(
                section.data()?[start..start + 8].try_into()?,
            ))
        };
        fs::write(&header, b"typedef unsigned long word;")?;
        let (first, output) = run()?.context("first static compilation declined")?;
        assert!(output.status.success());
        assert_eq!(read()?, 8);
        fs::write(&header, b"typedef unsigned int word;")?;
        let (second, output) = run()?.context("changed header static compilation declined")?;
        assert!(output.status.success());
        assert_ne!(first, second);
        assert_eq!(read()?, 4);
        fs::remove_file(&header)?;
        assert!(run()?.is_none());
        assert_eq!(read()?, 4);
        drop(managed);
        drop(transport);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("fixture broker panicked"))??;
        Ok(())
    }

    #[test]
    fn staged_static_output_is_not_published_if_input_changes() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.o");
        fs::write(&path, b"old result")?;
        assert!(stage_object(&path, b"object", || false)?.is_none());
        assert_eq!(fs::read(&path)?, b"old result");
        assert_eq!(stage_object(&path, b"object", || true)?, Some(Vec::new()));
        assert_eq!(fs::read(&path)?, b"object");
        Ok(())
    }
}
