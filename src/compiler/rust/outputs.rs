//! Query rustc's own output-name resolution without publishing caller files.
//! Redirect directory roots, not individual basenames, so single/multiple
//! emit semantics (including -o precedence) are exactly those of rustc.
use super::super::compiler_query::{CompilerQuery, QueryArguments, Reuse};
use super::{
    ArgData, ArgDisposition, Argument, BTreeSet, CommandCreatorSync, Context, Emit, OsString,
    OutDir, OutputFile, ParsedArguments, Path, PathBuf, Result, WalkDir, fs,
};
use anyhow::ensure;
use std::{collections::BTreeMap, sync::Arc};

#[cfg(all(feature = "dist-client", target_os = "linux"))]
mod declared;
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) use declared::declared;

/// Rustc's Linux packed DWARF companion is named by appending to the final
/// executable or shared-library path; it is not listed by --print=file-names.
/// No file is emitted when codegen produces no debug information.
pub(super) fn add_packed_debug_companions(
    arguments: &[Argument<ArgData>],
    outputs: &mut std::collections::HashMap<String, super::ArtifactDescriptor>,
) {
    let packed = arguments.iter().rev().find_map(|arg| match arg.get_data() {
        Some(ArgData::CodeGen(option)) if super::option_is(&option.key, "split-debuginfo") => {
            Some(option.value.as_deref() == Some("packed"))
        }
        _ => None,
    });
    if packed != Some(true) {
        return;
    }
    let companions = outputs
        .iter()
        .filter(|(_, artifact)| {
            !matches!(
                artifact.path.extension().and_then(std::ffi::OsStr::to_str),
                Some("rlib" | "rmeta" | "a" | "o" | "bc" | "ll" | "s" | "d")
            )
        })
        .map(|(name, artifact)| {
            let mut path = artifact.path.clone().into_os_string();
            path.push(".dwp");
            (
                format!("{name}.dwp"),
                super::ArtifactDescriptor {
                    path: path.into(),
                    optional: true,
                },
            )
        })
        .collect::<Vec<_>>();
    outputs.extend(companions);
}

pub(super) struct Probe {
    pub(super) scratch: Arc<tempfile::TempDir>,
    roots: BTreeMap<PathBuf, PathBuf>,
    pub(super) arguments: Vec<Argument<ArgData>>,
    artificial: Option<PathBuf>,
    dep_stdout: bool,
    explicit_link: Option<PathBuf>,
}

impl Probe {
    fn new(parsed: &ParsedArguments, cwd: &Path) -> Result<Self> {
        Self::prepare(parsed, &parsed.arguments, cwd, false)
    }

    /// The dependency query uses exactly the same private output layout as
    /// output discovery. Keep the requested link kind so rustc selects the
    /// actual linkable dependencies instead of metadata-only dependencies.
    pub(super) fn combined(
        parsed: &ParsedArguments,
        arguments: &[Argument<ArgData>],
        cwd: &Path,
    ) -> Result<Self> {
        Self::prepare(parsed, arguments, cwd, true)
    }

    fn prepare(
        parsed: &ParsedArguments,
        arguments: &[Argument<ArgData>],
        cwd: &Path,
        combined: bool,
    ) -> Result<Self> {
        let scratch = Arc::new(
            tempfile::Builder::new()
                .prefix("sccache-rust-outputs-")
                .tempdir()?,
        );
        let mut roots = BTreeMap::new();
        let mut relocate_directory = |directory: &Path| -> Result<PathBuf> {
            let physical = cwd.join(directory).canonicalize().with_context(|| {
                format!(
                    "resolve Rust output directory {}",
                    cwd.join(directory).display()
                )
            })?;
            if let Some((existing, _)) = roots.iter().find(|(_, original)| **original == physical) {
                return Ok(PathBuf::from(existing));
            }
            let private = scratch.path().join(format!("root-{}", roots.len()));
            fs::create_dir(&private)?;
            roots.insert(private.clone(), physical);
            Ok(private)
        };
        let explicit_link = explicit_link_destination(arguments);
        let explicit_link_file = explicit_link
            .as_deref()
            .filter(|path| *path != Path::new("-"))
            .map(|path| relocate_file(path, &mut relocate_directory))
            .transpose()?;
        // rustc's dep-info writer uses default crate-type names for named
        // link emits. Put those synthetic rules in an unmapped directory,
        // and give all other emit kinds their real destinations explicitly.
        // Thus link-aware discovery does not invent an output or depend on
        // rustc's internal ordering of output kinds.
        let hidden_link = if combined && explicit_link.is_some() {
            let directory = scratch.path().join("link");
            fs::create_dir(&directory)?;
            Some(directory)
        } else {
            None
        };
        let OutputArguments {
            mut args,
            emits,
            mut dep_stdout,
        } = relocate_arguments(
            parsed,
            arguments,
            hidden_link.as_deref(),
            &mut relocate_directory,
        )?;
        let mut rewritten = rewrite_emits(
            parsed,
            arguments,
            &emits,
            explicit_link.as_deref(),
            hidden_link.as_deref(),
            &mut relocate_directory,
            &mut dep_stdout,
        )?;
        let mut extra = Vec::new();
        if combined && dep_stdout {
            // Reserve stdout for expanded Rust when native-library discovery
            // also uses it. Dep-info redirected from stdout is not an output.
            rewritten.retain(|entry| entry != "dep-info=-");
        }
        let artificial = (!parsed.emit.contains("dep-info") || combined && dep_stdout)
            .then(|| scratch.path().join("probe.d"));
        if let Some(path) = &artificial {
            rewritten.push(format!("dep-info={}", path.display()));
        }
        if !rewritten.is_empty() {
            extra.push(Argument::WithValue(
                "--emit",
                Emit(rewritten.join(",")),
                ArgDisposition::Separated,
            ));
        }
        extra
            .extend(["-Zno-analysis", "-Zno-codegen"].map(|arg| Argument::UnknownFlag(arg.into())));
        if combined {
            extra.push(Argument::UnknownFlag("-Zbinary-dep-depinfo".into()));
        }
        // A trailing option separator must not turn discovery flags into inputs.
        let position = args
            .iter()
            .position(|arg| arg.flag_or_raw() == "--")
            .unwrap_or(args.len());
        args.splice(position..position, extra);
        Ok(Self {
            scratch,
            roots,
            arguments: args,
            artificial,
            dep_stdout: dep_stdout && !combined,
            explicit_link: explicit_link_file,
        })
    }

    fn destination(&self, path: &Path) -> Option<PathBuf> {
        self.roots.iter().find_map(|(private, physical)| {
            path.strip_prefix(private)
                .ok()
                .map(|relative| physical.join(relative))
        })
    }

    fn finish(&self, stdout: &[u8]) -> Result<Vec<String>> {
        self.read(stdout).map(|(outputs, _)| outputs)
    }

    /// Pretty-printing honors -o even in a no-codegen invocation. Consume
    /// that private source output before reading the dependency records.
    /// The dependency rules still identify the real output filenames.
    pub(super) fn take_expanded_source(&self, stdout: Vec<u8>) -> Result<Vec<u8>> {
        let path = self
            .arguments
            .iter()
            .rev()
            .find_map(|arg| match arg.get_data() {
                Some(OutputFile(path)) => Some(path),
                _ => None,
            });
        if let Some(path) = path.filter(|path| *path != Path::new("-")) {
            ensure!(
                path.starts_with(self.scratch.path()),
                "expanded output is not private"
            );
            let source = fs::read(path)?;
            fs::remove_file(path)?;
            Ok(source)
        } else {
            Ok(stdout)
        }
    }

    /// The no-codegen invocation writes only dep-info. Read it once and
    /// return both its output rules and the dependency records.
    pub(super) fn read(&self, stdout: &[u8]) -> Result<(Vec<String>, String)> {
        if let Some(path) = &self.artificial {
            ensure!(
                path.is_file(),
                "rustc did not write the private output discovery file"
            );
        }
        let mut outputs = BTreeSet::new();
        let mut dependency = None;
        for entry in WalkDir::new(self.scratch.path()).min_depth(1) {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            if let Some(destination) = self.destination(entry.path()) {
                outputs.insert(destination);
            }
            let text = fs::read_to_string(entry.path())?;
            self.targets(&text, &mut outputs)?;
            ensure!(
                dependency.replace(text).is_none(),
                "multiple Rust dependency files"
            );
        }
        if self.dep_stdout {
            let text = std::str::from_utf8(stdout)?;
            self.targets(text, &mut outputs)?;
            ensure!(
                dependency.replace(text.to_owned()).is_none(),
                "multiple Rust dependency files"
            );
        }
        let dependency =
            dependency.context("rustc output discovery produced no dependency information")?;
        if let Some(path) = &self.explicit_link {
            outputs.insert(
                self.destination(path)
                    .context("explicit link output lost its mapping")?,
            );
        }
        outputs.remove(Path::new("/dev/null"));
        let outputs = outputs
            .into_iter()
            .map(|path| {
                path.into_os_string()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("non-UTF8 Rust output path"))
            })
            .collect::<Result<_>>()?;
        Ok((outputs, dependency))
    }

    fn targets(&self, text: &str, outputs: &mut BTreeSet<PathBuf>) -> Result<()> {
        // rustc writes target names literally, unlike escaped prerequisites.
        // Reuse the dependency parser, including empty rules and arbitrary
        // colons, spaces and backslashes in filenames.
        for target in super::dep_info_rules(text)?.targets {
            if let Some(path) = self.destination(Path::new(target)) {
                outputs.insert(path);
            }
        }
        Ok(())
    }
}

struct OutputArguments {
    args: Vec<Argument<ArgData>>,
    emits: BTreeMap<String, Option<String>>,
    dep_stdout: bool,
}

fn relocate_arguments(
    parsed: &ParsedArguments,
    arguments: &[Argument<ArgData>],
    hidden_link: Option<&Path>,
    relocate_directory: &mut impl FnMut(&Path) -> Result<PathBuf>,
) -> Result<OutputArguments> {
    let mut args = Vec::with_capacity(arguments.len());
    let mut has_out_dir = false;
    let mut dep_stdout = false;
    let mut emits = BTreeMap::new();
    for mut arg in arguments.iter().cloned() {
        match &mut arg {
            Argument::WithValue(_, OutDir(path), _) => {
                has_out_dir = true;
                *path = if let Some(hidden) = hidden_link {
                    hidden.to_owned()
                } else {
                    relocate_directory(path)?
                };
            }
            Argument::WithValue(_, OutputFile(path), _) if *path != Path::new("-") => {
                *path = relocate_file(path, relocate_directory)?;
            }
            Argument::WithValue(_, OutputFile(path), _) if *path == Path::new("-") => {
                dep_stdout = parsed.emit.len() == 1 && parsed.emit.contains("dep-info");
            }
            Argument::WithValue(_, Emit(value), _) => {
                // Rustc merges repeated --emit occurrences by kind.
                // Do not touch superseded destinations.
                for entry in value.split(',') {
                    let (kind, path) = entry
                        .split_once('=')
                        .map_or((entry, None), |(kind, path)| (kind, Some(path)));
                    emits.insert(kind.to_owned(), path.map(str::to_owned));
                }
                continue;
            }
            _ => {}
        }
        args.push(arg);
    }
    if !has_out_dir {
        let position = args
            .iter()
            .position(|arg| arg.flag_or_raw() == "--")
            .unwrap_or(args.len());
        args.insert(
            position,
            Argument::WithValue(
                "--out-dir",
                OutDir(if let Some(hidden) = hidden_link {
                    hidden.to_owned()
                } else {
                    relocate_directory(Path::new("."))?
                }),
                ArgDisposition::Separated,
            ),
        );
    }
    if emits.is_empty() {
        emits.insert("link".to_owned(), None);
    }
    Ok(OutputArguments {
        args,
        emits,
        dep_stdout,
    })
}

fn rewrite_emits(
    parsed: &ParsedArguments,
    arguments: &[Argument<ArgData>],
    emits: &BTreeMap<String, Option<String>>,
    explicit_link: Option<&Path>,
    hidden_link: Option<&Path>,
    relocate_directory: &mut impl FnMut(&Path) -> Result<PathBuf>,
    dep_stdout: &mut bool,
) -> Result<Vec<String>> {
    let extra_filename = arguments
        .iter()
        .rev()
        .find_map(|arg| match arg.get_data() {
            Some(ArgData::CodeGen(option)) if super::option_is(&option.key, "extra-filename") => {
                option.value.as_deref()
            }
            _ => None,
        })
        .unwrap_or_default();
    let mut rewritten = Vec::new();
    for (kind, path) in emits {
        let path = path.as_deref();
        if kind == "link" && explicit_link.is_some() {
            if let Some(hidden) = hidden_link {
                let destination = explicit_link.context("missing named link output")?;
                if destination == Path::new("-") {
                    rewritten.push("link=-".to_owned());
                } else {
                    let file = destination
                        .file_name()
                        .context("missing link output filename")?;
                    rewritten.push(format!("link={}", hidden.join(file).display()));
                }
            }
            continue;
        }
        let destination =
            match path {
                Some("-") => {
                    *dep_stdout |= kind == "dep-info";
                    rewritten.push(format!("{kind}=-"));
                    continue;
                }
                Some(path) => Some(PathBuf::from(path)),
                None if hidden_link.is_some() => Some(parsed.output_dir.join(
                    default_nonlink_name(kind, &parsed.crate_name, extra_filename)?,
                )),
                None => None,
            };
        if let Some(path) = destination {
            let private = relocate_file(&path, relocate_directory)?;
            rewritten.push(format!("{kind}={}", private.display()));
        } else {
            rewritten.push(kind.clone());
        }
    }
    Ok(rewritten)
}

/// rustc's dependency writer reports default crate-type names for linking
/// unless an output file option was present, even when a named link emit
/// overrides them in the actual linker. The effective last emit is authoritative.
fn explicit_link_destination(args: &[Argument<ArgData>]) -> Option<PathBuf> {
    if args
        .iter()
        .any(|arg| matches!(arg.get_data(), Some(OutputFile(_))))
    {
        return None;
    }
    args.iter()
        .filter_map(|arg| match arg.get_data() {
            Some(Emit(value)) => Some(value),
            _ => None,
        })
        .flat_map(|value| value.split(','))
        .rfind(|item| *item == "link" || item.starts_with("link="))
        .and_then(|item| item.strip_prefix("link=").map(PathBuf::from))
}

/// Non-link default filenames are target-independent (rustc's
/// `OutputFilenames::output_path`). Only a named link without `-o` uses this:
/// its default link rules must be isolated from the other requested emits.
fn default_nonlink_name(kind: &str, name: &str, extra: &str) -> Result<String> {
    let (prefix, extension) = match kind {
        "asm" => ("", "s"),
        "llvm-bc" => ("", "bc"),
        "llvm-ir" => ("", "ll"),
        "dep-info" => ("", "d"),
        "metadata" => ("lib", "rmeta"),
        "mir" => ("", "mir"),
        "obj" => ("", "o"),
        "thin-link-bitcode" => ("", "indexing.o"),
        _ => anyhow::bail!("unknown Rust output kind {kind}"),
    };
    Ok(format!("{prefix}{name}{extra}.{extension}"))
}

fn relocate_file(
    path: &Path,
    directory: &mut impl FnMut(&Path) -> Result<PathBuf>,
) -> Result<PathBuf> {
    let name = path.file_name().context("missing Rust output file name")?;
    let parent = path.parent().context("missing Rust output parent")?;
    Ok(directory(parent)?.join(name))
}

// The private output probe is created only on a miss. Its scratch paths
// never enter the retained output contract.
#[cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
async fn discover_retained(
    parsed: &ParsedArguments,
    stdin: Option<&[u8]>,
    executable: &Path,
    cwd: &Path,
    env: &[(OsString, OsString)],
    key: [u8; 32],
    memo: Arc<super::super::probe_memo::ProbeMemo>,
) -> Result<Vec<String>> {
    let parsed = parsed.clone();
    let stdin = stdin.map(<[u8]>::to_vec);
    let executable = executable.to_owned();
    let cwd = cwd.to_owned();
    let env = env.to_vec();
    super::super::preparation::blocking(&tokio::runtime::Handle::current(), move || {
        memo.memo_value(key, || {
            let probe = Probe::new(&parsed, &cwd)?;
            let arguments = probe
                .arguments
                .iter()
                .flat_map(Argument::iter_os_strings)
                .collect::<Vec<_>>();
            let prepared = super::super::rust_response::prepare(&executable, &arguments)?;
            let output = crate::util::successful_output(super::super::compiler_query::run_sync(
                &executable,
                &cwd,
                env,
                prepared.args.to_vec(),
                stdin,
                Reuse::CaptureOnly,
            )?)?;
            probe.finish(&output.stdout)
        })
    })
    .await?
}

pub(super) async fn discover<T: CommandCreatorSync>(
    parsed: &ParsedArguments,
    stdin: Option<&[u8]>,
    creator: &T,
    executable: &Path,
    cwd: &Path,
    env: &[(OsString, OsString)],
    identity: Option<[u8; 32]>,
) -> Result<Vec<String>> {
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    let _interval = crate::server::activity::TraceInterval::new(
        crate::server::activity::IntervalKind::RustOutputDiscovery,
    );
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if let Some(key) = identity
        && let Some(memo) = super::super::preparation::probe_memo()
    {
        return discover_retained(parsed, stdin, executable, cwd, env, key, memo).await;
    }
    let _ = identity;
    let probe = Probe::new(parsed, cwd)?;
    let arguments = probe
        .arguments
        .iter()
        .flat_map(Argument::iter_os_strings)
        .collect::<Vec<_>>();
    let mut prepared = QueryArguments::from(super::super::rust_response::prepare(
        executable, &arguments,
    )?);
    prepared.retain(Arc::clone(&probe.scratch));
    let output = CompilerQuery {
        executable,
        cwd,
        environment: env,
        pool: &tokio::runtime::Handle::current(),
    }
    .run_checked(
        creator,
        prepared,
        stdin.map(<[u8]>::to_vec),
        Reuse::CaptureOnly,
    )
    .await?;
    probe.finish(&output.stdout)
}

#[cfg(test)]
mod tests {
    use super::super::{CompilerArguments, NativeLinkPolicy, parse_arguments};
    use super::*;

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[tokio::test]
    #[ignore = "requires installed rustc and Linux ptrace"]
    async fn exact_output_contract_retains_names_and_tracks_source_changes() -> Result<()> {
        use crate::build_runtime::ContentId;
        use crate::compiler::{preparation::Admission, probe_memo::ProbeMemo};
        let rustc = std::process::Command::new("rustup")
            .args(["which", "rustc"])
            .output()?;
        ensure!(rustc.status.success(), "rustc not installed");
        let rustc = PathBuf::from(std::str::from_utf8(&rustc.stdout)?.trim());
        let root = tempfile::tempdir()?;
        let cwd = root.path().canonicalize()?;
        fs::create_dir(cwd.join("out"))?;
        let arguments = [
            "--crate-type=rlib",
            "--emit=link",
            "--out-dir=out",
            "lib.rs",
        ]
        .map(OsString::from);
        let CompilerArguments::Ok(parsed) =
            parse_arguments(&arguments, &cwd, NativeLinkPolicy::Split)
        else {
            anyhow::bail!("implicit output contract not parsed");
        };
        let memo = Arc::new(ProbeMemo::default());
        let admission = Admission::default().with_probes(Arc::clone(&memo));
        let creator = crate::test::utils::new_creator();
        let environment = [("RUSTC_BOOTSTRAP".into(), "1".into())];
        admission
            .scope(async {
                for (name, hits) in [("first", 1), ("second", 2)] {
                    let bytes = format!("#![crate_name = \"{name}\"]\npub fn f() {{}}");
                    fs::write(cwd.join("lib.rs"), &bytes)?;
                    let key = sccache_binary_codec::encoding().digest(
                        b"test output contract",
                        &(&arguments, ContentId::of(bytes.as_bytes())),
                    )?;
                    for _ in 0..2 {
                        let actual = discover(
                            &parsed,
                            None,
                            &creator,
                            &rustc,
                            &cwd,
                            &environment,
                            Some(key),
                        )
                        .await?;
                        assert_eq!(
                            actual,
                            [cwd.join(format!("out/lib{name}.rlib"))
                                .to_string_lossy()
                                .into_owned()]
                        );
                    }
                    assert_eq!(
                        memo.hits(),
                        hits,
                        "unchanged output contract ran rustc again"
                    );
                }
                Ok(())
            })
            .await
    }

    #[test]
    fn named_link_outputs_override_dep_info_defaults() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let cwd = scratch.path().canonicalize()?;
        fs::create_dir(cwd.join("explicit"))?;
        fs::create_dir(cwd.join("default"))?;
        fs::write(cwd.join("sample.rs"), "pub fn f() {}")?;
        for (extra, expected) in [
            (
                &["--emit=link=explicit/library.so"][..],
                vec!["explicit/library.so"],
            ),
            (
                &[
                    "--emit=link=missing/old",
                    "--emit=link=explicit/library.so,metadata=explicit/library.rmeta",
                ][..],
                vec!["explicit/library.so", "explicit/library.rmeta"],
            ),
            (&["--emit=link=-"][..], vec![]),
            (
                &[
                    "--emit=link=explicit/library.so,metadata",
                    "-Cextra-filename=-tag",
                ][..],
                vec!["explicit/library.so", "default/libsample-tag.rmeta"],
            ),
            (
                &["--emit=link=explicit/library.so", "-o", "default/other.so"][..],
                vec!["explicit/library.so"],
            ),
        ] {
            let args = [
                "--crate-name",
                "sample",
                "--crate-type=cdylib",
                "--out-dir=default",
                "--emit=dep-info=explicit/probe.d",
                "sample.rs",
            ]
            .into_iter()
            .chain(extra.iter().copied())
            .map(OsString::from)
            .collect::<Vec<_>>();
            let CompilerArguments::Ok(parsed) =
                parse_arguments(&args, &cwd, NativeLinkPolicy::Split)
            else {
                anyhow::bail!("exact output invocation rejected: {extra:?}");
            };
            let expected = expected
                .into_iter()
                .chain(["explicit/probe.d"])
                .map(|path| cwd.join(path))
                .collect::<BTreeSet<_>>();
            for combined in [false, true] {
                let probe = if combined {
                    Probe::combined(&parsed, &parsed.arguments, &cwd)?
                } else {
                    Probe::new(&parsed, &cwd)?
                };
                let output = std::process::Command::new("rustc")
                    .env("RUSTC_BOOTSTRAP", "1")
                    .current_dir(&cwd)
                    .args(probe.arguments.iter().flat_map(Argument::iter_os_strings))
                    .output()?;
                ensure!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let (actual, dependency) = probe.read(&output.stdout)?;
                assert_eq!(
                    actual
                        .into_iter()
                        .map(PathBuf::from)
                        .collect::<BTreeSet<_>>(),
                    expected,
                    "{extra:?}, combined={combined}"
                );
                assert!(
                    super::super::dep_info_rules(&dependency)?
                        .source_paths(&cwd)
                        .contains(&cwd.join("sample.rs"))
                );
            }
        }
        Ok(())
    }
}
