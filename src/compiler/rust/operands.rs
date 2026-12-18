//! Typed Rust filesystem operands. Values not interpreted as paths by rustc
//! must survive relocation byte-for-byte, including remap destinations.
use super::{ArgData, ArgTarget, Argument, CanonicalRustPaths, option_is};
use std::{
    ffi::OsStr,
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Source,
    File,
    SearchDirectory,
    Output,
    Prefix,
}

/// rustc splits from=to at the last equals sign, not the first.
pub(super) fn remap_prefix(value: &OsStr) -> Option<(&OsStr, &OsStr)> {
    let bytes = value.as_encoded_bytes();
    let split = bytes.iter().rposition(|&b| b == b'=')?;
    // SAFETY: both slices originate from this OsStr's encoded bytes, and
    // ASCII '=' delimits valid boundaries in the platform's encoding.
    Some(unsafe {
        (
            OsStr::from_encoded_bytes_unchecked(&bytes[..split]),
            OsStr::from_encoded_bytes_unchecked(&bytes[split + 1..]),
        )
    })
}

fn explicit_tool(value: &str) -> bool {
    let path = Path::new(value);
    path.is_absolute() || path.components().count() > 1
}

/// Arbitrary compiler extension/linker argument languages aren't rustc path
/// operands. Keep their exact namespace instead of guessing at their grammar.
pub(super) fn requires_physical_layout(arguments: &[Argument<ArgData>]) -> bool {
    arguments.iter().any(|arg| match arg.get_data() {
        Some(ArgData::CodeGen(option)) => ["link-arg", "link-args", "llvm-args"]
            .iter()
            .any(|name| option_is(&option.key, name)),
        Some(ArgData::Unstable(option)) => [
            "pre-link-arg",
            "pre-link-args",
            "llvm-plugins",
            "codegen-backend",
            "sanitizer-ignorelist",
            "sanitizer-dataflow-abilist",
            "dump-mir-dir",
            "metrics-dir",
            "nll-facts-dir",
            "remark-dir",
            "self-profile",
            "split-dwarf-out-dir",
            "temps-dir",
        ]
        .iter()
        .any(|name| option_is(&option.key, name)),
        _ => false,
    })
}

fn codegen_file(opt: &str, value: &str) -> bool {
    option_is(opt, "profile-use")
        || option_is(opt, "profile-sample-use")
        || ((option_is(opt, "linker") || option_is(opt, "dlltool")) && explicit_tool(value))
        || (option_is(opt, "linker-plugin-lto")
            && !matches!(
                value,
                "y" | "yes" | "on" | "true" | "n" | "no" | "off" | "false"
            ))
}

/// Apply one path mapping to the parsed operand, never to a serialized flag
/// or arbitrary literal. This is shared by physical preparation, hashing
/// and worker argv lowering.
pub(super) fn map_paths(
    argument: &mut Argument<ArgData>,
    mut map: impl FnMut(Role, &Path) -> Option<PathBuf>,
) -> Option<()> {
    match argument {
        Argument::Raw(input) => {
            if input != "-" {
                *input = map(Role::Source, Path::new(input))?.into_os_string();
            }
        }
        Argument::WithValue(_, ArgData::OutDir(path), _) => {
            *path = map(Role::SearchDirectory, path)?;
        }
        Argument::WithValue(_, ArgData::OutputFile(path), _) => {
            if path != Path::new("-") {
                *path = map(Role::Output, path)?;
            }
        }
        Argument::WithValue(_, ArgData::Emit(value), _) => {
            let mut mapped = Vec::new();
            for entry in value.split(',') {
                if let Some((kind, destination)) = entry.split_once('=')
                    && destination != "-"
                {
                    let path = map(Role::Output, Path::new(destination))?;
                    mapped.push(format!("{kind}={}", path.to_str()?));
                } else {
                    mapped.push(entry.to_owned());
                }
            }
            *value = mapped.join(",");
        }
        Argument::WithValue(
            _,
            ArgData::Sysroot(path) | ArgData::Target(ArgTarget::Path(path)),
            _,
        ) => {
            *path = map(Role::File, path)?;
        }
        Argument::WithValue(_, ArgData::Extern(extern_arg), _) => {
            if let Some(path) = &mut extern_arg.value {
                *path = map(Role::File, path)?;
            }
        }
        Argument::WithValue(_, ArgData::LinkPath(link_path), _) => {
            link_path.path = map(Role::SearchDirectory, &link_path.path)?;
        }
        Argument::WithValue(_, ArgData::CodeGen(option), _) => {
            if let Some(value) = &mut option.value
                && codegen_file(&option.key, value)
            {
                *value = map(Role::File, Path::new(value))?
                    .into_os_string()
                    .into_string()
                    .ok()?;
            }
        }
        Argument::WithValue("--remap-path-prefix", ArgData::PassThrough(value), _) => {
            let (from, to) = remap_prefix(value)?;
            // Relative prefixes are lexical source spellings, not cwd-relative
            // input files. Keep them exactly as provided.
            if Path::new(from).is_absolute() {
                let mut mapped = map(Role::Prefix, Path::new(from))?.into_os_string();
                mapped.push("=");
                mapped.push(to);
                *value = mapped;
            }
        }
        _ => {}
    }
    Some(())
}

/// An ordinary fully remapped Rust invocation can execute a source tree
/// at a stable cwd without changing its relative operand geometry.
/// Explicit absolute remap ancestors and escaped relative operands need
/// their original namespace instead.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn standalone_source_projection(
    cwd: &Path,
    arguments: &[Argument<ArgData>],
    inputs: impl IntoIterator<Item = impl AsRef<Path>>,
    literal_prerequisites: &[&Path],
) -> bool {
    use super::super::canonical_paths::physical_operand;
    if !super::super::canonical_native::project_coordinate(cwd) || cwd.components().count() <= 2 {
        return false;
    }
    let Ok(real_cwd) = cwd.canonicalize() else {
        return false;
    };
    // Dep-info reports absolute spellings consumed by source expansion,
    // such as include_str!(concat!(env!(...), ...)). Unlike typed argv
    // operands these are not rewritten when the working directory moves.
    // Preserve the entire affected physical subtree, including aliases.
    if literal_prerequisites.iter().any(|path| {
        path.starts_with(cwd)
            || path.starts_with(&real_cwd)
            || path
                .canonicalize()
                .is_ok_and(|path| path.starts_with(&real_cwd))
    }) {
        return false;
    }
    let topology_preserved = inputs.into_iter().all(|input| {
        let input = input.as_ref();
        let Ok(relative) = input.strip_prefix(cwd) else {
            return true;
        };
        let Some(expected) = physical_operand(&real_cwd, relative) else {
            return false;
        };
        expected.starts_with(&real_cwd)
            && input.canonicalize().is_ok_and(|actual| actual == expected)
    });
    topology_preserved
        && arguments.iter().all(|argument| {
            let mut argument = argument.clone();
            map_paths(&mut argument, |role, path| {
                let compatible = if role == Role::Prefix {
                    !path.is_absolute() || !cwd.starts_with(path) || path == cwd
                } else if path.is_absolute() {
                    role != Role::Source
                } else {
                    physical_operand(cwd, path).is_some_and(|resolved| resolved.starts_with(cwd))
                };
                compatible.then(|| path.to_owned())
            })
            .is_some()
        })
}

/// Preserve the actual geometry of typed operands before projecting
/// any other consumer. An escaped source path or explicit remap is not
/// a reason to discard independent output leases and toolchain mappings.
#[cfg(all(feature = "dist-client", target_os = "linux"))]
pub(super) fn constrain_layout(
    arguments: &[Argument<ArgData>],
    paths: &mut CanonicalRustPaths,
    cwd: &Path,
) -> bool {
    for argument in arguments {
        if matches!(argument.get_data(), Some(ArgData::Unstable(option)) if option_is(&option.key, "remap-cwd-prefix") && option.value.is_some())
            && !paths.constrain_remap_prefix(cwd)
        {
            return false;
        }
        let mut candidate = argument.clone();
        if map_paths(&mut candidate, |role, path| {
            let compatible = if role == Role::Prefix {
                paths.constrain_remap_prefix(path)
            } else if prepare_path(role, path, paths, cwd).is_some() {
                true
            } else {
                let physical = cwd.join(path);
                let coordinate = if role == Role::Output {
                    physical.parent().unwrap_or(&physical)
                } else {
                    &physical
                };
                paths.preserve_literal_namespaces(
                    std::iter::once(coordinate).chain(path.is_relative().then_some(cwd)),
                ) && prepare_path(role, path, paths, cwd).is_some()
            };
            compatible.then(|| path.to_owned())
        })
        .is_none()
        {
            return false;
        }
    }
    true
}

/// Resolve relative physical inputs before independent output/input roots
/// are installed. Preserve source spelling if the relocated cwd still
/// reaches exactly the same mapped file.
pub(super) fn prepare(
    arguments: &mut [Argument<ArgData>],
    canonical: &CanonicalRustPaths,
    cwd: &Path,
) -> Option<()> {
    for argument in arguments {
        if matches!(argument.get_data(), Some(ArgData::Unstable(option)) if option_is(&option.key, "remap-cwd-prefix") && option.value.is_some())
            && !canonical.remap_prefix_is_relocatable(cwd)
        {
            return None;
        }
        map_paths(argument, |role, path| {
            prepare_path(role, path, canonical, cwd)
        })?;
    }
    Some(())
}

fn prepare_path(
    role: Role,
    path: &Path,
    canonical: &CanonicalRustPaths,
    cwd: &Path,
) -> Option<PathBuf> {
    use super::super::canonical_paths::physical_operand;
    use crate::build_runtime::lexical_path;
    if role == Role::Prefix {
        return canonical
            .remap_prefix_is_relocatable(path)
            .then(|| path.to_owned());
    }
    if path.is_absolute() && !path.components().any(|c| c == Component::ParentDir) {
        return Some(path.to_owned());
    }
    physical_operand(cwd, path)
        .and_then(|physical| {
            if role == Role::Source {
                (!path.is_absolute()
                    && lexical_path(&canonical.canonical_cwd(cwd).join(path))
                        == canonical.to_canonical(&physical))
                .then(|| path.to_owned())
            } else {
                let known = match role {
                    Role::Output => physical
                        .parent()
                        .is_some_and(|parent| canonical.root_is_known(parent)),
                    Role::SearchDirectory => {
                        canonical.root_is_known(&physical)
                            || canonical.absent_directory_is_visible(&physical)
                    }
                    _ => canonical.root_is_known(&physical),
                };
                known.then_some(physical)
            }
        })
        .or_else(|| {
            let literal = cwd.join(path);
            let visible = if role == Role::Output {
                literal
                    .parent()
                    .is_some_and(|parent| canonical.literal_input_is_visible(parent))
            } else {
                canonical.literal_input_is_visible(&literal)
            };
            (visible && (path.is_absolute() || canonical.literal_input_is_visible(cwd)))
                .then(|| path.to_owned())
        })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::compiler::args::ArgDisposition;
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn standalone_projection_qualifies_real_source_geometry() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let cwd = root.join("source");
        std::fs::create_dir(&cwd)?;
        let source = cwd.join("lib.rs");
        std::fs::write(&source, b"pub fn value() -> u32 { 42 }")?;
        let args = [Argument::Raw("lib.rs".into())];
        assert!(standalone_source_projection(&cwd, &args, [&source], &[]));
        assert!(!standalone_source_projection(
            &cwd,
            &[Argument::Raw("../lib.rs".into())],
            [&source],
            &[]
        ));
        let payload = cwd.join("payload.txt");
        std::fs::write(&payload, b"absolute source dependency")?;
        assert!(!standalone_source_projection(
            &cwd,
            &args,
            [&source, &payload],
            &[payload.as_path()]
        ));
        let absolute = [Argument::Raw(source.clone().into_os_string())];
        assert!(!standalone_source_projection(
            &cwd,
            &absolute,
            [&source],
            &[]
        ));
        let alias = cwd.join("alias.rs");
        std::os::unix::fs::symlink(&source, &alias)?;
        assert!(!standalone_source_projection(&cwd, &args, [&alias], &[]));
        let remap = Argument::WithValue(
            "--remap-path-prefix",
            ArgData::PassThrough(format!("{}=/debug", root.display()).into()),
            ArgDisposition::Separated,
        );
        assert!(!standalone_source_projection(
            &cwd,
            &[args[0].clone(), remap],
            [&source],
            &[]
        ));
        Ok(())
    }

    #[test]
    fn only_typed_paths_relocate_and_non_unicode_bytes_survive() -> anyhow::Result<()> {
        let original = PathBuf::from(OsString::from_vec(b"/work/nonunicode-\xff.rs".to_vec()));
        let mut source = Argument::Raw(original.into_os_string());
        map_paths(&mut source, |_, path| {
            Some(Path::new("/build").join(path.strip_prefix("/work").ok()?))
        })
        .ok_or_else(|| anyhow::anyhow!("source mapping failed"))?;
        assert_eq!(
            source.flag_or_raw().as_encoded_bytes(),
            b"/build/nonunicode-\xff.rs"
        );
        let literal = OsString::from_vec(b"feature=\"/work/nonunicode-\xff.rs\"".to_vec());
        let mut cfg = Argument::WithValue(
            "--cfg",
            ArgData::PassThrough(literal.clone()),
            ArgDisposition::Separated,
        );
        map_paths(&mut cfg, |_, _| None)
            .ok_or_else(|| anyhow::anyhow!("literal was interpreted as a path"))?;
        assert_eq!(cfg.iter_os_strings().last(), Some(literal));
        let mut remap = Argument::WithValue(
            "--remap-path-prefix",
            ArgData::PassThrough("/work/a=b=/work/literal".into()),
            ArgDisposition::Separated,
        );
        map_paths(&mut remap, |_, path| {
            Some(Path::new("/build").join(path.strip_prefix("/work").ok()?))
        })
        .ok_or_else(|| anyhow::anyhow!("remap mapping failed"))?;
        assert_eq!(
            remap.iter_os_strings().last().as_deref(),
            Some(OsStr::new("/build/a=b=/work/literal"))
        );
        let mut profile = Argument::WithValue(
            "-C",
            ArgData::CodeGen(super::super::ArgAssignment {
                key: "profile_use".into(),
                value: Some("/work/profile".into()),
            }),
            ArgDisposition::Separated,
        );
        map_paths(&mut profile, |_, path| {
            Some(Path::new("/build").join(path.strip_prefix("/work").ok()?))
        })
        .ok_or_else(|| anyhow::anyhow!("profile mapping failed"))?;
        assert_eq!(
            profile.iter_os_strings().last().as_deref(),
            Some(OsStr::new("profile_use=/build/profile"))
        );
        Ok(())
    }
}

#[cfg(all(test, unix))]
#[test]
fn remap_scope_must_survive_independent_output_roots() -> anyhow::Result<()> {
    use crate::compiler::args::ArgDisposition;
    use anyhow::Context as _;
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let target = root.join("target");
    let source = root.join("src");
    let rust = root.join("toolchain");
    for path in [&target, &source, &rust] {
        std::fs::create_dir_all(path)?;
    }
    let env = [
        ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
        (
            "SCCACHE_CANONICAL_BUILD_ROOT".into(),
            root.as_os_str().to_owned(),
        ),
        (
            "SCCACHE_CANONICAL_TARGET_ROOT".into(),
            target.as_os_str().to_owned(),
        ),
    ];
    let paths =
        CanonicalRustPaths::from_env(&env, root, &rust).context("canonical paths unavailable")?;
    let remap = |path: &Path| {
        Argument::WithValue(
            "--remap-path-prefix",
            ArgData::PassThrough(format!("{}=/literal", path.display()).into()),
            ArgDisposition::Separated,
        )
    };
    assert!(prepare(&mut [remap(&source)], &paths, root).is_some());
    assert!(prepare(&mut [remap(root)], &paths, root).is_none());
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    {
        let external = tempfile::tempdir()?;
        let lease = external.path().join("lease");
        let output = lease.join("debug/deps");
        std::fs::create_dir_all(&output)?;
        std::fs::write(lease.join("CACHEDIR.TAG"), b"")?;
        let mut paths =
            CanonicalRustPaths::from_env_with_output_dir(&env, root, &rust, Some(&output), None)
                .context("canonical paths unavailable")?;
        paths.allow_literal_inputs();
        let mut args = [remap(root)];
        assert!(constrain_layout(&args, &mut paths, root));
        assert!(prepare(&mut args, &paths, root).is_some());
        // The root remap still covers the nested target, while the
        // unrelated intermediate lease remains independently relocated.
        assert_eq!(
            paths.to_canonical(&target),
            paths.to_canonical(root).join("target")
        );
        assert_eq!(paths.to_canonical(&lease), Path::new("/intermediate"));
    }
    Ok(())
}
