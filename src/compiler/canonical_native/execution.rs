//! Realize the source coordinate policy in the worker's filesystem, rather
//! than pretending serialized compiler state has already remapped filenames.
use super::{NativeSourcePaths, PrefixMap, PreprocessedAnalysis, rewrite_linemarkers};
use crate::compiler::{NativeCommand, args::ArgsIter, clang, gcc};
use crate::dist::{PathTransformer, pkg::CompilerInputs};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub(in crate::compiler) struct ExecutionProjection {
    maps: Vec<PrefixMap>,
}

impl ExecutionProjection {
    pub(in crate::compiler) fn new(paths: &NativeSourcePaths) -> Self {
        Self {
            maps: paths.maps.clone(),
        }
    }

    pub(in crate::compiler) fn configure(&self, transformer: &mut PathTransformer) {
        for map in &self.maps {
            transformer.add_root_mapping(PathBuf::from(&map.physical), &map.canonical);
        }
    }

    fn path(&self, path: &Path) -> Option<String> {
        if path.is_absolute() {
            for map in self.maps.iter().rev() {
                if let Ok(suffix) = path.strip_prefix(&map.physical) {
                    return Path::new(&map.canonical)
                        .join(suffix)
                        .to_str()
                        .map(str::to_owned);
                }
            }
        }
        path.to_str().map(str::to_owned)
    }

    fn prefix_option(&self, token: &str) -> Option<String> {
        for option in [
            "-fdebug-prefix-map=",
            "-ffile-prefix-map=",
            "-fmacro-prefix-map=",
            "-fprofile-prefix-map=",
        ] {
            if let Some((source, destination)) = token
                .strip_prefix(option)
                .and_then(|value| value.split_once('='))
            {
                let mut mapped = self.path(Path::new(source))?;
                if source.ends_with('/') && !mapped.ends_with('/') {
                    mapped.push('/');
                }
                return Some(format!("{option}{mapped}={destination}"));
            }
        }
        None
    }

    fn arguments(&self, arguments: &[String]) -> Result<Vec<String>> {
        let mut result = Vec::new();
        for argument in ArgsIter::new(
            arguments.iter().map(OsString::from),
            (gcc::ARGS, clang::ARGS),
        )
        .with_double_dashes()
        {
            let argument = argument?;
            let tokens = argument
                .iter_strings(|path| self.path(path))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|error| anyhow::anyhow!("source projection argument: {error:?}"))?;
            // Toolchain selection is observed on the caller, independently of
            // the source filesystem. Do not relocate executable search roots.
            if matches!(
                argument.flag_or_raw().to_str(),
                Some(
                    "-B" | "--sysroot"
                        | "-isysroot"
                        | "-resource-dir"
                        | "-gcc-toolchain"
                        | "--gcc-toolchain"
                )
            ) {
                let original = argument.iter_os_strings().collect::<Vec<_>>();
                ensure!(
                    tokens
                        .iter()
                        .map(OsStr::new)
                        .eq(original.iter().map(OsString::as_os_str)),
                    "source layout overlaps compiler search roots"
                );
            }
            if tokens.len() == 1 {
                if let Some(mapped) = self.prefix_option(&tokens[0]) {
                    result.push(mapped);
                    continue;
                }
            }
            result.extend(tokens);
        }
        Ok(result)
    }

    pub(in crate::compiler) fn command(&self, command: &mut NativeCommand) -> Result<()> {
        // cc1 forwarding is a separate argument grammar; transform its
        // typed operands without treating arbitrary -D strings as paths.
        let mut result = Vec::new();
        let mut driver = Vec::new();
        let mut iter = command.arguments.iter().peekable();
        while let Some(token) = iter.next() {
            if token != "-Xclang" {
                driver.push(token.clone());
                continue;
            }
            result.extend(self.arguments(&std::mem::take(&mut driver))?);
            let mut forwarded = vec![iter.next().context("missing cc1 operand")?.clone()];
            while iter.peek().is_some_and(|next| *next == "-Xclang") {
                iter.next();
                forwarded.push(iter.next().context("missing cc1 operand")?.clone());
            }
            for token in self.arguments(&forwarded)? {
                result.extend(["-Xclang".to_owned(), token]);
            }
        }
        result.extend(self.arguments(&driver)?);
        command.arguments = result;
        for (name, value) in &mut command.env_vars {
            if matches!(
                name.as_str(),
                "CPATH" | "C_INCLUDE_PATH" | "CPLUS_INCLUDE_PATH" | "OBJC_INCLUDE_PATH"
            ) {
                let paths = std::env::split_paths(value.as_str())
                    .map(|path| {
                        self.path(&path)
                            .context("invalid projected environment path")
                            .map(PathBuf::from)
                    })
                    .collect::<Result<Vec<_>>>()?;
                *value = std::env::join_paths(paths)?
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("invalid projected environment"))?;
            }
        }
        Ok(())
    }

    /// The preprocessor cannot evaluate frontend-only filename builtins.
    /// Check the possible macro-map results for each real source marker
    /// independently of the debug mapping policy.
    pub(in crate::compiler) fn builtin_names_match(
        &self,
        original: &[u8],
        original_args: &[OsString],
        projected: &[String],
    ) -> bool {
        if ![b"__builtin_FILE".as_slice(), b"__builtin_source_location"]
            .iter()
            .any(|token| memchr::memmem::find(original, token).is_some())
        {
            return true;
        }
        let before = macro_maps(original_args.iter().map(|arg| arg.as_encoded_bytes()));
        let after = macro_maps(projected.iter().map(|arg| arg.as_bytes()));
        let mut matches = true;
        rewrite_linemarkers(original, |name| {
            if let Ok(name_str) = std::str::from_utf8(name)
                && let Some(mapped) = self.path(Path::new(name_str))
                && mapped.as_bytes() != name
            {
                let lhs = possible_macro_names(name, &before);
                let rhs = possible_macro_names(mapped.as_bytes(), &after);
                // When several overlapping maps would give different results,
                // their actual precedence may differ across compiler families.
                // Require a uniquely determined unchanged value.
                matches &= lhs.len() == 1 && lhs == rhs;
            }
            None
        });
        matches
    }

    /// Qualify the exact projected source closure with the compiler's own
    /// preprocessing before using the layout for codegen. Failed projection
    /// is not a cache hit: the original physical replay remains available.
    pub(in crate::compiler) fn verify(
        &self,
        paths: &super::super::discovery::DiscoveryPaths,
        physical_cwd: &Path,
        command: &NativeCommand,
        expected: &[u8],
    ) -> Result<()> {
        use crate::build_runtime::sandbox::SandboxInvocation;
        let mut transformer = PathTransformer::new();
        self.configure(&mut transformer);
        let mut inputs = CompilerInputs::new(transformer);
        inputs.directory(physical_cwd)?;
        for directory in &paths.directories {
            inputs.directory(directory)?;
        }
        let mut aliases = BTreeMap::new();
        for path in paths
            .files
            .iter()
            .chain(&paths.executed_files)
            .chain(&paths.interpreter_files)
        {
            let logical = self.path(path).context("unrepresentable input path")?;
            if logical != path.to_str().context("non-UTF8 input path")? {
                let real = path.canonicalize()?;
                if let Some(previous) = aliases.insert(real, logical.clone()) {
                    ensure!(
                        previous == logical,
                        "mapped alias would change source file identity"
                    );
                }
            }
            inputs.file(path, None)?;
        }
        let scratch = tempfile::tempdir()?;
        let root = scratch.path().join("root");
        std::fs::create_dir(&root)?;
        let plan = inputs.discovery_sandbox(&root)?;
        let mut arguments = Vec::new();
        for argument in ArgsIter::new(
            command.arguments.iter().map(OsString::from),
            (gcc::ARGS, clang::ARGS),
        )
        .with_double_dashes()
        {
            let argument = argument?;
            match argument.flag_str() {
                Some("-c") => arguments.push("-E".into()),
                Some("-o") => {}
                _ => arguments.extend(argument.iter_os_strings()),
            }
        }
        let invocation = SandboxInvocation::new(
            command.executable.clone().into(),
            arguments,
            Path::new(&command.cwd),
            command
                .env_vars
                .iter()
                .map(|(name, value)| (name.into(), value.into())),
            0o022,
        )?;
        let output = plan
            .discovery_command(
                Path::new("/usr/bin/bwrap"),
                &invocation,
                tempfile::tempfile()?,
            )?
            .output()?;
        ensure!(
            output.status.success(),
            "projected preprocessing failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        ensure!(
            output.stdout == expected,
            "projected preprocessing changed compiler-observed source"
        );
        Ok(())
    }
}

fn macro_maps<'a>(args: impl Iterator<Item = &'a [u8]>) -> Vec<(&'a [u8], &'a [u8])> {
    args.filter_map(|arg| {
        let map = arg
            .strip_prefix(b"-fmacro-prefix-map=")
            .or_else(|| arg.strip_prefix(b"-ffile-prefix-map="))?;
        let split = memchr::memchr(b'=', map)?;
        Some((&map[..split], &map[split + 1..]))
    })
    .collect()
}

fn possible_macro_names(
    name: &[u8],
    maps: &[(&[u8], &[u8])],
) -> std::collections::BTreeSet<Vec<u8>> {
    let mut results = maps
        .iter()
        .filter_map(|(from, to)| {
            name.strip_prefix(*from)
                .map(|suffix| [*to, suffix].concat())
        })
        .collect::<std::collections::BTreeSet<_>>();
    if results.is_empty() {
        results.insert(name.to_vec());
    }
    results
}

pub(in crate::compiler) fn expected_preprocessing(
    bytes: &[u8],
    paths: &NativeSourcePaths,
) -> Vec<u8> {
    PreprocessedAnalysis::new(bytes, Some(paths), true)
        .key_bytes
        .into_owned()
}
