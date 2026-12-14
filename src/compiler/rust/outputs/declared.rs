//! Derive output destinations from typed options and the selected target.
//! Stable dependency-only rustc invocations cannot use -Zno-codegen to
//! describe link outputs. No second compiler is needed for a known layout.
use super::super::super::rust_target::LinkTargetSpec;
use super::super::{ArgData, Argument, ParsedArguments, crate_types::EffectiveCrateTypes};
use anyhow::{Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

struct Layout<'a> {
    directory: PathBuf,
    single: Option<&'a Path>,
    emits: BTreeMap<&'a str, Option<&'a Path>>,
    extra: &'a str,
    output_file: Option<&'a Path>,
}

impl<'a> Layout<'a> {
    fn new(parsed: &ParsedArguments, args: &'a [Argument<ArgData>]) -> Self {
        let mut emits = BTreeMap::new();
        let mut output_file = None;
        let mut extra = "";
        for arg in args {
            match arg.get_data() {
                Some(ArgData::Emit(value)) => {
                    for entry in value.split(',') {
                        let (kind, path) = entry
                            .split_once('=')
                            .map_or((entry, None), |(kind, path)| (kind, Some(Path::new(path))));
                        emits.insert(kind, path);
                    }
                }
                Some(ArgData::OutputFile(path)) => output_file = Some(path.as_path()),
                Some(ArgData::CodeGen(option))
                    if super::super::option_is(&option.key, "extra-filename") =>
                {
                    extra = option.value.as_deref().unwrap_or_default()
                }
                _ => {}
            }
        }
        if emits.is_empty() {
            emits.insert("link", None);
        }
        let directory = output_file.map_or_else(
            || parsed.output_dir.clone(),
            |file| file.parent().unwrap_or(Path::new("")).to_owned(),
        );
        let single =
            output_file.filter(|_| emits.values().filter(|path| path.is_none()).count() <= 1);
        Self {
            directory,
            single,
            emits,
            extra,
            output_file,
        }
    }

    fn paths(
        &self,
        crate_name: &str,
        configured_name: Option<&str>,
        input_stem: &str,
        types: Option<&EffectiveCrateTypes>,
        target: Option<&LinkTargetSpec>,
        exact: bool,
    ) -> Option<BTreeSet<PathBuf>> {
        let stem = self
            .output_file
            .map_or(configured_name.unwrap_or(input_stem), |file| {
                if file == Path::new("-") {
                    ""
                } else {
                    file.file_stem()
                        .and_then(|stem| stem.to_str())
                        .unwrap_or_default()
                }
            });
        let metadata_name = configured_name.map_or_else(|| stem.replace('-', "_"), str::to_owned);
        let mut paths = BTreeSet::new();
        for (&kind, &explicit) in &self.emits {
            // Non-exact callers synthesize dep-info and metadata delivery
            // separately; their legacy artifact names are relative to out-dir.
            if !exact && kind != "link" {
                continue;
            }
            if let Some(path) = explicit.or(self.single) {
                paths.insert(path.to_owned());
            } else if kind == "link" {
                let types = types?;
                for kind in types.names() {
                    let name = linked_name(kind, crate_name, stem, self.extra, target)?;
                    paths.insert(self.directory.join(name));
                }
            } else {
                let path = nonlink_name(kind, stem, &metadata_name, self.extra)?;
                paths.insert(self.directory.join(path));
            }
        }
        paths.remove(Path::new("-"));
        paths.remove(Path::new("/dev/null"));
        Some(paths)
    }
}

fn nonlink_name(kind: &str, stem: &str, crate_name: &str, extra: &str) -> Option<PathBuf> {
    if kind == "metadata" {
        return Some(PathBuf::from(format!("lib{crate_name}{extra}.rmeta")));
    }
    let extension = match kind {
        "asm" => "s",
        "llvm-bc" => "bc",
        "llvm-ir" => "ll",
        "dep-info" => "d",
        "mir" => "mir",
        "obj" => "o",
        "thin-link-bitcode" => "indexing.o",
        _ => return None,
    };
    Some(PathBuf::from(format!("{stem}{extra}")).with_extension(extension))
}

fn linked_name(
    kind: &str,
    name: &str,
    stem: &str,
    extra: &str,
    target: Option<&LinkTargetSpec>,
) -> Option<PathBuf> {
    let path = match kind {
        "rlib" => format!("lib{name}{extra}.rlib"),
        "staticlib" => {
            let target = target?;
            let prefix = target.staticlib_prefix.as_deref().unwrap_or("lib");
            let suffix = target.staticlib_suffix.as_deref().unwrap_or(".a");
            format!("{prefix}{name}{extra}{suffix}")
        }
        "cdylib" | "dylib" | "proc-macro" | "sdylib" => {
            let target = target?;
            let prefix = target.dll_prefix.as_deref().unwrap_or("lib");
            let suffix = target.dll_suffix.as_deref().unwrap_or(".so");
            format!("{prefix}{name}{extra}{suffix}")
        }
        "bin" => {
            let target = target?;
            let suffix = target.exe_suffix.as_deref().unwrap_or("");
            // Rust's executable default first clears an extension from the
            // file stem, then installs the target-specific executable suffix.
            let path = PathBuf::from(format!("{stem}{extra}")).with_extension("");
            return Some(if let Some(suffix) = suffix.strip_prefix('.') {
                path.with_extension(suffix)
            } else if suffix.is_empty() {
                path
            } else {
                return None;
            });
        }
        _ => return None,
    };
    Some(PathBuf::from(path))
}

fn input_stem(args: &[Argument<ArgData>]) -> Option<&str> {
    args.iter().find_map(|arg| match arg {
        Argument::Raw(path) => Path::new(path).file_stem()?.to_str(),
        _ if matches!(arg.get_data(), Some(ArgData::Stdin)) => Some("rust_out"),
        _ => None,
    })
}

pub(in super::super) fn declared(
    parsed: &ParsedArguments,
    args: &[Argument<ArgData>],
    cwd: &Path,
    discovered: Option<&EffectiveCrateTypes>,
    target: Option<&LinkTargetSpec>,
) -> Result<Option<Vec<String>>> {
    if !parsed.exact_outputs
        && let Some(metadata) = &parsed.metadata_only_output
    {
        return Ok(Some(vec![metadata.clone()]));
    }
    let explicit_types = EffectiveCrateTypes::explicit(args);
    let types = discovered.or(explicit_types.as_ref());
    let layout = Layout::new(parsed, args);
    let crate_name = &parsed.crate_name;
    let input_stem = input_stem(args).unwrap_or(crate_name);
    let configured = args
        .iter()
        .any(|arg| matches!(arg.get_data(), Some(ArgData::CrateName(_))))
        || input_stem.replace('-', "_") != *crate_name;
    let Some(paths) = layout.paths(
        crate_name,
        Some(crate_name),
        input_stem,
        types,
        target,
        parsed.exact_outputs,
    ) else {
        return Ok(None);
    };
    // Without an explicit name, rustc's reported crate name may come from
    // either a source attribute or a normalized input stem. They only need
    // distinguishing when they produce different destinations.
    if !configured
        && layout
            .paths(
                crate_name,
                None,
                input_stem,
                types,
                target,
                parsed.exact_outputs,
            )
            .as_ref()
            != Some(&paths)
    {
        return Ok(None);
    }
    let names = paths
        .into_iter()
        .map(|path| {
            let name = path.file_name().context("missing Rust output file name")?;
            let path = if parsed.exact_outputs {
                let parent = cwd
                    .join(path.parent().context("missing Rust output parent")?)
                    .canonicalize()?;
                parent.join(name)
            } else {
                PathBuf::from(name)
            };
            path.into_os_string()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF8 Rust output path"))
        })
        .collect::<Result<_>>()?;
    Ok(Some(names))
}

#[cfg(test)]
mod tests {
    use super::super::super::{CompilerArguments, NativeLinkPolicy, parse_arguments};
    use super::*;
    use std::{ffi::OsString, fs};

    fn plan(
        cwd: &Path,
        arguments: &[&str],
        target: &LinkTargetSpec,
        resolved_name: &str,
    ) -> Result<Option<Vec<String>>> {
        let arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        let CompilerArguments::Ok(mut parsed) =
            parse_arguments(&arguments, cwd, NativeLinkPolicy::Whole)
        else {
            anyhow::bail!("invalid test arguments");
        };
        if parsed.crate_name.is_empty() {
            parsed.crate_name = resolved_name.to_owned();
        }
        let outputs = declared(&parsed, &parsed.arguments, cwd, None, Some(target))?;
        outputs
            .map(|outputs| {
                outputs
                    .into_iter()
                    .map(|name| {
                        let path = PathBuf::from(name);
                        Ok(path
                            .strip_prefix(cwd)
                            .unwrap_or(&path)
                            .to_str()
                            .context("output path")?
                            .to_owned())
                    })
                    .collect()
            })
            .transpose()
    }

    #[test]
    fn stable_output_names_follow_effective_emit_and_output_options() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cwd = root.path().canonicalize()?;
        fs::create_dir(cwd.join("out"))?;
        fs::create_dir(cwd.join("other"))?;
        let elf = LinkTargetSpec::default();
        for (extra, expected) in [
            (
                &["--emit=link,dep-info", "--out-dir=out"][..],
                vec!["out/libsample.rlib", "out/sample.d"],
            ),
            (
                &[
                    "--emit=link=other/chosen",
                    "--emit=link=out/chosen,dep-info=other/chosen.d",
                    "-o",
                    "out/ignored",
                ][..],
                vec!["other/chosen.d", "out/chosen"],
            ),
            (
                &[
                    "--emit=link,metadata,dep-info",
                    "-o",
                    "other/renamed.o",
                    "-Cextra-filename=-tag",
                ][..],
                vec![
                    "other/libsample-tag.rlib",
                    "other/libsample-tag.rmeta",
                    "other/renamed-tag.d",
                ],
            ),
            (
                &["--emit=metadata", "-o", "out/chosen"][..],
                vec!["out/chosen"],
            ),
            (&["--emit=dep-info=-,link=/dev/null"][..], vec![]),
        ] {
            let arguments = ["--crate-name=sample", "--crate-type=rlib", "sample.rs"]
                .into_iter()
                .chain(extra.iter().copied())
                .collect::<Vec<_>>();
            // Force exact delivery via an explicit output kind or destination.
            let actual = plan(&cwd, &arguments, &elf, "sample")?
                .context("expected declared output layout")?;
            let actual = actual.into_iter().collect::<BTreeSet<_>>();
            // The first invocation uses ordinary basename delivery; dep-info
            // is synthesized by the existing non-exact frontend.
            let expected = if extra[0] == "--emit=link,dep-info" && extra.len() == 2 {
                vec!["libsample.rlib"]
            } else {
                expected
            };
            assert_eq!(
                actual,
                expected.into_iter().map(str::to_owned).collect(),
                "{extra:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn stable_link_names_follow_selected_target_not_origin_os() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cwd = root.path().canonicalize()?;
        fs::create_dir(cwd.join("out"))?;
        let target = LinkTargetSpec {
            dll_prefix: Some(String::new()),
            dll_suffix: Some(".dll".into()),
            exe_suffix: Some(".exe".into()),
            staticlib_prefix: Some(String::new()),
            staticlib_suffix: Some(".lib".into()),
            ..LinkTargetSpec::default()
        };
        for (kind, filename) in [
            ("bin", "sample-tag.exe"),
            ("cdylib", "sample-tag.dll"),
            ("staticlib", "sample-tag.lib"),
        ] {
            let kind = format!("--crate-type={kind}");
            let actual = plan(
                &cwd,
                &[
                    "--crate-name=sample",
                    &kind,
                    "--emit=link,dep-info",
                    "--out-dir=out",
                    "-Cextra-filename=-tag",
                    "sample.rs",
                ],
                &target,
                "sample",
            )?
            .context("expected target layout")?;
            assert_eq!(
                actual.into_iter().collect::<BTreeSet<_>>(),
                [format!("out/{filename}"), "out/sample-tag.d".to_owned()]
                    .into_iter()
                    .collect()
            );
        }
        Ok(())
    }

    #[test]
    fn only_observable_implicit_name_ambiguity_requires_compiler_resolution() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cwd = root.path().canonicalize()?;
        let target = LinkTargetSpec::default();
        assert_eq!(
            plan(
                &cwd,
                &["--crate-type=bin", "--emit=link", "hyphen-name.rs"],
                &target,
                "hyphen_name"
            )?,
            None
        );
        assert_eq!(
            plan(
                &cwd,
                &["--crate-type=bin", "--emit=link=chosen", "hyphen-name.rs"],
                &target,
                "hyphen_name"
            )?,
            Some(vec!["chosen".to_owned()])
        );
        Ok(())
    }
}
