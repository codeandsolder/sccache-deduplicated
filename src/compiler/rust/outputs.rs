//! Query rustc's own output-name resolution without publishing caller files.
//! Redirect directory roots, not individual basenames, so single/multiple
//! emit semantics (including -o precedence) are exactly those of rustc.
use super::super::compiler_query::{CompilerQuery, QueryArguments, Reuse};
use super::{
    ArgData, ArgDisposition, Argument, BTreeSet, CommandCreatorSync, Context, Emit, OsString,
    OutDir, OutputFile, ParsedArguments, Path, PathBuf, Result, WalkDir, decode_make_prerequisite,
    fs,
};
use anyhow::ensure;
use std::{collections::BTreeMap, sync::Arc};

struct Probe {
    scratch: Arc<tempfile::TempDir>,
    roots: BTreeMap<PathBuf, PathBuf>,
    arguments: Vec<Argument<ArgData>>,
    artificial: Option<PathBuf>,
    dep_stdout: bool,
    explicit_link: Option<PathBuf>,
}

impl Probe {
    fn new(parsed: &ParsedArguments, cwd: &Path) -> Result<Self> {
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
        let explicit_link = explicit_link_destination(&parsed.arguments);
        let explicit_link_file = explicit_link
            .as_deref()
            .filter(|path| *path != Path::new("-"))
            .map(|path| relocate_file(path, &mut relocate_directory))
            .transpose()?;
        let mut args = Vec::with_capacity(parsed.arguments.len());
        let mut has_out_dir = false;
        let mut has_emit = false;
        let mut dep_stdout = false;
        for mut arg in parsed.arguments.clone() {
            match &mut arg {
                Argument::WithValue(_, OutDir(path), _) => {
                    has_out_dir = true;
                    *path = relocate_directory(path)?;
                }
                Argument::WithValue(_, OutputFile(path), _) if *path != Path::new("-") => {
                    *path = relocate_file(path, &mut relocate_directory)?;
                }
                Argument::WithValue(_, OutputFile(path), _) if *path == Path::new("-") => {
                    dep_stdout = parsed.emit.len() == 1 && parsed.emit.contains("dep-info");
                }
                Argument::WithValue(_, Emit(value), _) => {
                    has_emit = true;
                    let rewritten = rewrite_emit(
                        value,
                        explicit_link.is_some(),
                        &mut relocate_directory,
                        &mut dep_stdout,
                    )?;
                    if rewritten.is_empty() {
                        continue;
                    }
                    *value = rewritten;
                }
                _ => {}
            }
            args.push(arg);
        }
        let mut extra = Vec::new();
        if !has_out_dir {
            extra.push(Argument::WithValue(
                "--out-dir",
                OutDir(relocate_directory(Path::new("."))?),
                ArgDisposition::Separated,
            ));
        }
        if !has_emit {
            extra.push(Argument::WithValue(
                "--emit",
                Emit("link".into()),
                ArgDisposition::Separated,
            ));
        }
        let artificial =
            (!parsed.emit.contains("dep-info")).then(|| scratch.path().join("probe.d"));
        if let Some(path) = &artificial {
            extra.push(Argument::WithValue(
                "--emit",
                Emit(format!("dep-info={}", path.display())),
                ArgDisposition::Separated,
            ));
        }
        extra
            .extend(["-Zno-analysis", "-Zno-codegen"].map(|arg| Argument::UnknownFlag(arg.into())));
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
            dep_stdout,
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

    fn collect(&self, stdout: &[u8]) -> Result<Vec<String>> {
        let mut files = Vec::new();
        for entry in WalkDir::new(self.scratch.path()).min_depth(1) {
            let entry = entry?;
            if entry.file_type().is_file() {
                files.push(entry.into_path());
            }
        }
        let mut outputs = BTreeSet::new();
        for file in &files {
            if let Some(destination) = self.destination(file) {
                outputs.insert(destination);
            }
            let text = fs::read_to_string(file)?;
            self.targets(&text, &mut outputs);
        }
        if self.dep_stdout {
            self.targets(std::str::from_utf8(stdout)?, &mut outputs);
        }
        ensure!(
            !files.is_empty() || self.dep_stdout,
            "rustc output discovery produced no dependency information"
        );
        if let Some(path) = &self.explicit_link {
            outputs.insert(
                self.destination(path)
                    .context("explicit link output lost its mapping")?,
            );
        }
        outputs.remove(Path::new("/dev/null"));
        outputs
            .into_iter()
            .map(|path| {
                path.into_os_string()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("non-UTF8 Rust output path"))
            })
            .collect()
    }

    fn targets(&self, text: &str, outputs: &mut BTreeSet<PathBuf>) {
        // Every real output name in this discovery invocation is under one
        // of the private mapped roots. Prerequisites never are. Rustc writes
        // one target per rule; the suffix may be empty for stdin-only source.
        let prefix = self.scratch.path().to_string_lossy();
        for line in text
            .lines()
            .filter(|line| line.starts_with(prefix.as_ref()))
        {
            // Path components can contain colons, so prefer the exact
            // prerequisite suffix, falling back only to a terminal colon.
            let name = line
                .rsplit_once(": ")
                .map(|(name, _)| name)
                .or_else(|| line.strip_suffix(':'));
            if let Some(name) = name
                && let Some(path) = self.destination(Path::new(&decode_make_prerequisite(name)))
            {
                outputs.insert(path);
            }
        }
    }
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

fn rewrite_emit(
    value: &str,
    omit_link: bool,
    relocate_directory: &mut impl FnMut(&Path) -> Result<PathBuf>,
    dep_stdout: &mut bool,
) -> Result<String> {
    let mut rewritten = Vec::new();
    for entry in value.split(',') {
        let kind = entry.split_once('=').map_or(entry, |(kind, _)| kind);
        if omit_link && kind == "link" {
            continue;
        }
        if let Some((kind, path)) = entry.split_once('=') {
            if path == "-" {
                *dep_stdout |= kind == "dep-info";
                rewritten.push(entry.to_owned());
            } else {
                let path = relocate_file(Path::new(path), relocate_directory)?;
                rewritten.push(format!(
                    "{kind}={}",
                    path.to_str().context("non-UTF8 output path")?
                ));
            }
        } else {
            rewritten.push(entry.to_owned());
        }
    }
    Ok(rewritten.join(","))
}

fn relocate_file(
    path: &Path,
    directory: &mut impl FnMut(&Path) -> Result<PathBuf>,
) -> Result<PathBuf> {
    let name = path.file_name().context("missing Rust output file name")?;
    let parent = path.parent().context("missing Rust output parent")?;
    Ok(directory(parent)?.join(name))
}

pub(super) async fn discover<T: CommandCreatorSync>(
    parsed: &ParsedArguments,
    stdin: Option<&[u8]>,
    creator: &T,
    executable: &Path,
    cwd: &Path,
    env: &[(OsString, OsString)],
) -> Result<Vec<String>> {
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
    if let Some(path) = &probe.artificial {
        ensure!(
            path.is_file(),
            "rustc did not write the private output discovery file"
        );
    }
    probe.collect(&output.stdout)
}

#[cfg(test)]
mod tests {
    use super::super::{CompilerArguments, NativeLinkPolicy, parse_arguments};
    use super::*;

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
            let probe = Probe::new(&parsed, &cwd)?;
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
            let actual = probe
                .collect(&output.stdout)?
                .into_iter()
                .map(PathBuf::from)
                .collect::<BTreeSet<_>>();
            let expected = expected
                .into_iter()
                .chain(["explicit/probe.d"])
                .map(|path| cwd.join(path))
                .collect::<BTreeSet<_>>();
            assert_eq!(actual, expected, "{extra:?}");
        }
        Ok(())
    }
}
