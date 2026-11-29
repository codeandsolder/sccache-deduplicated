//! Query rustc's own output-name resolution without publishing caller files.
//! Redirect directory roots, not individual basenames, so single/multiple
//! emit semantics (including -o precedence) are exactly those of rustc.
use super::{
    ArgData, ArgDisposition, Argument, BTreeSet, CommandCreatorSync, Context, Emit, OsStrExt,
    OsString, OutDir, OutputFile, ParsedArguments, Path, PathBuf, Result, RunCommand, WalkDir,
    decode_make_prerequisite, fs, run_input_output,
};
use anyhow::ensure;
use std::collections::BTreeMap;

struct Probe {
    scratch: tempfile::TempDir,
    roots: BTreeMap<PathBuf, PathBuf>,
    arguments: Vec<Argument<ArgData>>,
    artificial: Option<PathBuf>,
    dep_stdout: bool,
}

impl Probe {
    fn new(parsed: &ParsedArguments, cwd: &Path) -> Result<Self> {
        let scratch = tempfile::Builder::new()
            .prefix("sccache-rust-outputs-")
            .tempdir()?;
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
        let mut args = parsed.arguments.clone();
        let mut has_out_dir = false;
        let mut has_emit = false;
        let mut dep_stdout = false;
        for arg in &mut args {
            match arg {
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
                    let mut rewritten = Vec::new();
                    for entry in value.split(',') {
                        if let Some((kind, path)) = entry.split_once('=') {
                            if path == "-" {
                                dep_stdout |= kind == "dep-info";
                                rewritten.push(entry.to_owned());
                            } else {
                                let path = relocate_file(Path::new(path), &mut relocate_directory)?;
                                rewritten.push(format!(
                                    "{kind}={}",
                                    path.to_str().context("non-UTF8 output path")?
                                ));
                            }
                        } else {
                            rewritten.push(entry.to_owned());
                        }
                    }
                    *value = rewritten.join(",");
                }
                _ => {}
            }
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
            .position(|arg| arg.to_os_string() == "--")
            .unwrap_or(args.len());
        args.splice(position..position, extra);
        Ok(Self {
            scratch,
            roots,
            arguments: args,
            artificial,
            dep_stdout,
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
    let prepared = super::super::rust_response::prepare(executable, &arguments)?;
    let mut command = creator.clone().new_command_sync(executable);
    command
        .args(&prepared.args)
        .env_clear()
        .envs(env.to_vec())
        .current_dir(cwd);
    let output = run_input_output(command, stdin.map(<[u8]>::to_vec)).await?;
    if let Some(path) = &probe.artificial {
        ensure!(
            path.is_file(),
            "rustc did not write the private output discovery file"
        );
    }
    probe.collect(&output.stdout)
}
