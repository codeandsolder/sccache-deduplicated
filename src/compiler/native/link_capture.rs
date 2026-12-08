//! Capture rustc's actual native linker command as a scheduler-owned action.
//! The relay records arguments but never invokes a real linker. A planning
//! result is separate from the final link result and cannot publish binaries.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use crate::{
    build_runtime::{
        BuildPath, MappedTree, OutputKind, OutputSpec, SourceDigestCache, TreeMetadata, TreePath,
    },
    dist::pkg,
};

use super::CompilerPlan;

const CAPTURE_ROOT: &str = "/__sccache_link_capture";
const CAPTURE_OUTPUT: &str = "/__sccache_link_capture/out";
const OUTPUT_NAME: &str = "link-invocation";

// The shell is itself part of the task's immutable CAS toolchain. The relay
// returns success to prevent rustc from retrying a different linker. Rustc may
// subsequently try to process a nonexistent executable (e.g. packed DWARF).
// The outer wrapper accepts only a complete, single invocation capture.
const RELAY: &str = r#"set -eu
base=/__sccache_link_capture/out
n=0
while :; do
    out="$base/invocation-$n"
    if /usr/bin/mkdir "$out" 2>/dev/null; then break; fi
    test -d "$out" || exit 1
    n=$((n + 1))
done
printf '%s\0' "$#" "$@" > "$out/argv"
pwd -P > "$out/cwd"
/usr/bin/env -0 > "$out/environment"
i=0
search_next=0
: > "$out/existing-paths"
record_file() {
    if [ -f "$1" ]; then
        printf '%s\0' "$1" >> "$out/existing-paths"
    fi
}
record_operand() {
    record_file "$1"
    case "$1" in
        @*) record_file "${1#@}" ;;
        -*=*) record_file "${1#*=}" ;;
        -T?*|-R?*) record_file "${1#??}" ;;
        /*:*|-*:*) value=${1#*:}
            record_file "$value"
            case "$value" in
                @*) record_file "${value#@}" ;;
                *=*) record_file "${value#*=}" ;;
            esac ;;
    esac
}
for arg do
    case "$arg" in
        @*) file=${arg#@}
            if [ -f "$file" ]; then
                /usr/bin/cat -- "$file" > "$out/response-$i"
            fi ;;
        -Wl,*) # Driver commas delimit linker arguments, including attached paths.
            remaining=${arg#-Wl,}
            while :; do
                record_operand "${remaining%%,*}"
                case "$remaining" in
                    *,*) remaining=${remaining#*,} ;;
                    *) break ;;
                esac
            done ;;
    esac
    record_operand "$arg"
    # Only generated native libraries in rustc's private writable search
    # directories need existence capture. All declared project and installed
    # libraries are resolved by exact name against the origin's inputs.
    directory=
    if [ "$search_next" = 1 ]; then
        directory=$arg
        search_next=0
    else
        case "$arg" in
            -L) search_next=1 ;;
            -L?*) directory=${arg#-L} ;;
            /[lL][iI][bB][pP][aA][tT][hH]:*|-[lL][iI][bB][pP][aA][tT][hH]:*) directory=${arg#*:} ;;
        esac
    fi
    if [ -n "$directory" ] && [ -d "$directory" ]; then
        resolved_directory=$(cd -P -- "$directory" && pwd -P)
        if private_search "$resolved_directory"; then
            for file in "$directory"/*; do
                if [ -f "$file" ]; then
                    printf '%s\0' "$file" >> "$out/existing-paths"
                fi
            done
        fi
    fi
    i=$((i + 1))
done
# Resolve paths in the actual worker namespace, not on the origin where
# generated directories and symlink targets may not exist. NUL-delimited
# records preserve arbitrary path bytes; batch the resolver invocations.
/usr/bin/xargs -0 -r /usr/bin/realpath -e -z -- < "$out/existing-paths" > "$out/resolved-paths"
: > "$out/complete"
"#;

const LIVE_WAIT: &str = r#"
/usr/bin/mkfifo -m 600 "$out/reply"
exec 3<>"$out/reply"
printf '%s\n' "$n" > "$base/requests"
read -r kind value <&3
exec 3>&-
/usr/bin/cat "$out/stdout"
/usr/bin/cat "$out/stderr" >&2
case "$kind" in
    exit) exit "$value" ;;
    signal) kill -"$value" "$$"; exit 1 ;;
    *) exit 1 ;;
esac
"#;

const WRAPPER: &str = r#"
expected=$1
shift
if "$@"; then :; fi
out=/__sccache_link_capture/out
n=0
for dir in "$out"/invocation-*; do
    test -f "$dir/complete" && test -s "$dir/argv" || exit 1
    n=$((n + 1))
done
test "$n" -eq "$expected"
"#;

pub(super) struct LinkCapture {
    destination: PathBuf,
    expected: usize,
}

#[derive(Clone)]
pub(super) struct CapturedInvocation {
    pub arguments: Vec<OsString>,
    pub cwd: PathBuf,
    pub environment: BTreeMap<OsString, OsString>,
    pub responses: BTreeMap<usize, Vec<u8>>,
    pub existing_paths: BTreeMap<PathBuf, PathBuf>,
}

fn relay_script(plan: &CompilerPlan) -> Result<Vec<u8>> {
    // A search root can only be enumerated if it is inside a private
    // generated output or scratch tree. The shell patterns quote all
    // path bytes; only the trailing descendant wildcard is active.
    let mut private = BTreeSet::from([PathBuf::from("/tmp")]);
    for output in plan.spec.outputs.values() {
        let path = Path::new(OsStr::from_bytes(output.path.as_bytes()));
        private.insert(if output.kind.is_tree() {
            path.to_owned()
        } else {
            path.parent().context("output has no parent")?.to_owned()
        });
    }
    private.extend(
        plan.spec
            .scratch
            .iter()
            .map(|path| PathBuf::from(OsStr::from_bytes(path.as_bytes()))),
    );
    let mut script = b"#!/bin/sh\nprivate_search() {\n    case \"$1\" in\n".to_vec();
    for root in private {
        ensure!(
            root.is_absolute() && root != Path::new("/"),
            "invalid private link root"
        );
        let mut quoted = vec![b'\''];
        for &byte in root.as_os_str().as_bytes() {
            if byte == b'\'' {
                quoted.extend_from_slice(b"'\\''");
            } else {
                quoted.push(byte);
            }
        }
        quoted.push(b'\'');
        script.extend_from_slice(b"        ");
        if root != Path::new("/tmp") {
            script.extend_from_slice(&quoted);
            script.push(b'|');
        }
        script.extend_from_slice(&quoted);
        script.extend_from_slice(b"/*) return 0 ;;\n");
    }
    script.extend_from_slice(b"    esac\n    return 1\n}\n");
    script.extend_from_slice(RELAY.as_bytes());
    Ok(script)
}

fn package_relay(
    plan: &mut CompilerPlan,
    basename: &OsStr,
    cache: &SourceDigestCache,
    live: bool,
) -> Result<PathBuf> {
    let mut components = Path::new(basename).components();
    ensure!(
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none(),
        "invalid linker relay basename"
    );
    let relay = Path::new(CAPTURE_ROOT).join("bin").join(basename);
    let directories = crate::build_runtime::TreeMetadata::COMPILER_DIRECTORY;
    let relative =
        |path: &Path| TreePath::new(path.strip_prefix("/")?.as_os_str().as_bytes().to_vec());
    let mut mapping = MappedTree::new(directories);
    mapping.add_directory(relative(Path::new(CAPTURE_OUTPUT))?)?;
    let mut script = relay_script(plan)?;
    if live {
        script.extend_from_slice(LIVE_WAIT.as_bytes());
    }
    mapping.add_bytes(
        relative(&relay)?,
        script,
        TreeMetadata {
            mode: 0o755,
            modified: directories.modified,
        },
    )?;
    let mut tools = pkg::ToolchainPackageBuilder::new();
    let mut utilities = vec![
        "/bin/sh",
        "/usr/bin/env",
        "/usr/bin/cat",
        "/usr/bin/mkdir",
        "/usr/bin/xargs",
        "/usr/bin/realpath",
    ];
    if live {
        utilities.push("/usr/bin/mkfifo");
    }
    for path in utilities {
        // These relay utilities are internal, with no caller-specific
        // loader search contract. Package the system runtime closure.
        tools.add_executable_and_deps(PathBuf::from(path), &[], Path::new("/"))?;
    }
    plan.extend_inputs(vec![
        mapping.prepare()?,
        tools
            .into_native_mapping()?
            .prepare_with_cache(cache, None)?,
    ])?;

    Ok(relay)
}

pub(super) fn configure_live(
    plan: &mut CompilerPlan,
    basename: &OsStr,
    expected: usize,
    cache: &SourceDigestCache,
) -> Result<()> {
    ensure!(
        expected > 0,
        "live relay must expect at least one invocation"
    );
    let relay = package_relay(plan, basename, cache, true)?;
    let control = BuildPath::new(CAPTURE_OUTPUT.as_bytes().to_vec())?;
    plan.spec.scratch.insert(control.clone());
    let mut relay_arguments = plan.spec.command.arguments.clone();
    let mut linker = b"-Clinker=".to_vec();
    linker.extend_from_slice(relay.as_os_str().as_bytes());
    let index = relay_arguments
        .iter()
        .position(|arg| arg == b"--")
        .unwrap_or(relay_arguments.len());
    relay_arguments.insert(index, linker);
    plan.spec.late_link = Some(crate::build_runtime::wire::LinkContinuation {
        control,
        relay_arguments,
        max_requests: u32::try_from(
            expected
                .checked_mul(4)
                .context("link request limit overflow")?,
        )?,
    });
    plan.spec.validate()
}

impl LinkCapture {
    pub(super) fn configure(
        mut plan: CompilerPlan,
        basename: &OsStr,
        expected: usize,
        scratch: &Path,
        cache: &SourceDigestCache,
    ) -> Result<(Self, CompilerPlan)> {
        ensure!(expected > 0, "capture must expect at least one invocation");
        let relay = package_relay(&mut plan, basename, cache, false)?;
        let compiler = plan.spec.command.executable.as_bytes().to_vec();
        let mut compiler_arguments = std::mem::take(&mut plan.spec.command.arguments);
        let mut linker = b"-Clinker=".to_vec();
        linker.extend_from_slice(relay.as_os_str().as_bytes());
        let index = compiler_arguments
            .iter()
            .position(|arg| arg == b"--")
            .unwrap_or(compiler_arguments.len());
        compiler_arguments.insert(index, linker);
        let mut arguments = vec![
            b"-c".to_vec(),
            WRAPPER.as_bytes().to_vec(),
            b"link-capture".to_vec(),
            expected.to_string().into_bytes(),
            compiler,
        ];
        arguments.extend(compiler_arguments);
        plan.spec.command.executable = BuildPath::new(b"/bin/sh".to_vec())?;
        plan.spec.command.arguments = arguments;
        // The shell wrapper owns its control prefix; only the compiler's
        // actual argument sequence may be encoded in rustc response files.
        plan.spec.rust_argument_offset = Some(5);
        // Original output directories are private scratch, not publication
        // targets. Capture must not upload another copy of codegen artifacts.
        for output in std::mem::take(&mut plan.spec.outputs).into_values() {
            let path = Path::new(OsStr::from_bytes(output.path.as_bytes()));
            let root = if output.kind.is_tree() {
                path
            } else {
                path.parent().context("output has no parent")?
            };
            plan.spec
                .scratch
                .insert(BuildPath::new(root.as_os_str().as_bytes().to_vec())?);
        }
        plan.spec.outputs.insert(
            OUTPUT_NAME.into(),
            OutputSpec {
                path: BuildPath::new(CAPTURE_OUTPUT.as_bytes().to_vec())?,
                required: true,
                kind: OutputKind::GeneratedTree,
            },
        );
        let destination = scratch.join("link-invocation");
        plan.destinations = BTreeMap::from([(OUTPUT_NAME.into(), destination.clone())]);
        plan.spec.validate()?;
        Ok((
            Self {
                destination,
                expected,
            },
            plan,
        ))
    }

    pub(super) fn read(&self) -> Result<Vec<CapturedInvocation>> {
        ensure!(
            std::fs::read_dir(&self.destination)?.count() == self.expected,
            "link capture invocation count mismatch"
        );
        (0..self.expected)
            .map(|index| {
                CapturedInvocation::read(&self.destination.join(format!("invocation-{index}")))
            })
            .collect()
    }
}

fn nul_fields(bytes: &[u8]) -> Result<Vec<&[u8]>> {
    ensure!(bytes.last() == Some(&0), "incomplete linker capture");
    Ok(bytes[..bytes.len() - 1].split(|byte| *byte == 0).collect())
}

fn resolved_paths(cwd: &Path, raw: &[u8], resolved: &[u8]) -> Result<BTreeMap<PathBuf, PathBuf>> {
    if raw.is_empty() && resolved.is_empty() {
        return Ok(BTreeMap::new());
    }
    let raw = nul_fields(raw)?;
    let resolved = nul_fields(resolved)?;
    ensure!(
        raw.len() == resolved.len(),
        "linker path resolution count mismatch"
    );
    let mut paths = BTreeMap::new();
    for (name, target) in raw.into_iter().zip(resolved) {
        let target = PathBuf::from(OsStr::from_bytes(target));
        ensure!(
            target.is_absolute()
                && target
                    .components()
                    .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
            "invalid resolved linker path"
        );
        let previous = paths.insert(cwd.join(OsStr::from_bytes(name)), target.clone());
        ensure!(
            previous.is_none_or(|previous| previous == target),
            "linker path resolution changed during capture"
        );
    }
    Ok(paths)
}

impl CapturedInvocation {
    pub(super) fn from_live(request: &crate::build_runtime::wire::LinkRequest) -> Self {
        let cwd = PathBuf::from(OsStr::from_bytes(request.cwd.as_bytes()));
        Self {
            arguments: request
                .arguments
                .iter()
                .map(|arg| OsString::from_vec(arg.clone()))
                .collect(),
            environment: request
                .environment
                .iter()
                .map(|(key, value)| {
                    (
                        OsString::from_vec(key.clone()),
                        OsString::from_vec(value.clone()),
                    )
                })
                .collect(),
            responses: request.responses.clone(),
            existing_paths: request
                .existing_paths
                .iter()
                .map(|(name, target)| {
                    (
                        cwd.join(OsStr::from_bytes(name)),
                        PathBuf::from(OsStr::from_bytes(target.as_bytes())),
                    )
                })
                .collect(),
            cwd,
        }
    }

    fn read(path: &Path) -> Result<Self> {
        ensure!(
            path.join("complete").is_file() && !path.join("duplicate").exists(),
            "linker capture is incomplete or ambiguous"
        );
        let raw = std::fs::read(path.join("argv"))?;
        let fields = nul_fields(&raw)?;
        let (count, arguments) = fields
            .split_first()
            .context("missing linker argument count")?;
        let count = std::str::from_utf8(count)?.parse::<usize>()?;
        ensure!(count == arguments.len(), "linker argument count mismatch");
        let arguments = arguments
            .iter()
            .map(|arg| OsString::from_vec(arg.to_vec()))
            .collect::<Vec<_>>();
        let mut cwd = std::fs::read(path.join("cwd"))?;
        ensure!(cwd.pop() == Some(b'\n'), "incomplete linker cwd");
        let cwd = PathBuf::from(OsString::from_vec(cwd));
        ensure!(cwd.is_absolute(), "linker cwd is not absolute");
        let raw = std::fs::read(path.join("environment"))?;
        let mut environment = BTreeMap::new();
        if !raw.is_empty() {
            for field in nul_fields(&raw)? {
                let split = field
                    .iter()
                    .position(|byte| *byte == b'=')
                    .context("invalid linker environment")?;
                let key = OsString::from_vec(field[..split].to_vec());
                ensure!(
                    !key.is_empty()
                        && environment
                            .insert(key, OsString::from_vec(field[split + 1..].to_vec()))
                            .is_none(),
                    "duplicate or empty linker environment name"
                );
            }
        }
        let mut responses = BTreeMap::new();
        for (index, arg) in arguments.iter().enumerate() {
            if !arg.as_bytes().starts_with(b"@") {
                continue;
            }
            match std::fs::read(path.join(format!("response-{index}"))) {
                Ok(bytes) => {
                    responses.insert(index, bytes);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let raw = std::fs::read(path.join("existing-paths"))?;
        let resolved = std::fs::read(path.join("resolved-paths"))?;
        let existing_paths = resolved_paths(&cwd, &raw, &resolved)?;
        Ok(Self {
            arguments,
            cwd,
            environment,
            responses,
            existing_paths,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_records_driver_wrapped_generated_file_operands() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let output = root.join("out");
        std::fs::create_dir(&output)?;
        for name in [
            "list with spaces",
            "ordering",
            "script",
            "definition",
            "symbols",
            "debug stream",
            "unreferenced",
        ] {
            std::fs::write(root.join(name), b"input")?;
        }
        let relay = RELAY.replace(CAPTURE_OUTPUT, output.to_str().context("non-UTF8 output")?);
        let status = std::process::Command::new("/bin/sh")
            .current_dir(root)
            .arg("-c")
            .arg(format!("private_search() {{ return 1; }}\n{relay}"))
            .arg("relay")
            .args([
                "-Wl,--version-script=list with spaces,--symbol-ordering-file,ordering",
                "-Wl,-Tscript",
                "/DEF:definition",
                "/order:@symbols",
                "/pdbstream:stream=debug stream",
            ])
            .status()?;
        assert!(status.success());
        let captured = CapturedInvocation::read(&output.join("invocation-0"))?;
        assert_eq!(
            captured.existing_paths,
            [
                "list with spaces",
                "ordering",
                "script",
                "definition",
                "symbols",
                "debug stream"
            ]
            .into_iter()
            .map(|name| (root.join(name), root.join(name)))
            .collect()
        );
        Ok(())
    }

    #[test]
    fn relay_resolves_parent_traversal_and_symlinks_in_capture_namespace() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        let output = root.join("out");
        std::fs::create_dir(&output)?;
        std::fs::create_dir(root.join("source"))?;
        std::fs::create_dir_all(root.join("generated/nested"))?;
        std::fs::write(root.join("generated/list\n"), b"input")?;
        std::os::unix::fs::symlink("../generated/nested", root.join("source/alias"))?;
        let relay = RELAY.replace(CAPTURE_OUTPUT, output.to_str().context("non-UTF8 output")?);
        let status = std::process::Command::new("/bin/sh")
            .current_dir(root.join("source"))
            .arg("-c")
            .arg(format!("private_search() {{ return 1; }}\n{relay}"))
            .arg("relay")
            .args([
                "-Wl,--version-script=../generated/list\n",
                "-Wl,--version-script=alias/../list\n",
            ])
            .status()?;
        assert!(status.success());
        let capture = CapturedInvocation::read(&output.join("invocation-0"))?;
        let resolved = root.join("generated/list\n");
        assert_eq!(
            capture.existing_paths,
            BTreeMap::from([
                (root.join("source/../generated/list\n"), resolved.clone()),
                (root.join("source/alias/../list\n"), resolved),
            ])
        );
        Ok(())
    }

    #[test]
    fn captured_invocation_preserves_argument_boundaries_and_response_bytes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path();
        std::fs::write(path.join("complete"), b"")?;
        std::fs::write(path.join("argv"), b"4\0-L\0/path with spaces\0\0@foo.rsp\0")?;
        std::fs::write(path.join("cwd"), b"/work\n")?;
        std::fs::write(path.join("environment"), b"PATH=/bin:/usr/bin\0VAR=a=b\0")?;
        std::fs::write(path.join("response-3"), b"\"a b\" -lm\n")?;
        std::fs::write(path.join("existing-paths"), b"relative.o\0/absolute.o\0")?;
        std::fs::write(
            path.join("resolved-paths"),
            b"/work/relative.o\0/absolute.o\0",
        )?;
        let capture = CapturedInvocation::read(path)?;
        assert_eq!(
            capture.arguments,
            ["-L", "/path with spaces", "", "@foo.rsp"]
        );
        assert_eq!(capture.cwd, Path::new("/work"));
        assert_eq!(capture.environment[OsStr::new("VAR")], "a=b");
        assert_eq!(capture.responses[&3], b"\"a b\" -lm\n");
        assert_eq!(
            capture.existing_paths,
            [
                (
                    PathBuf::from("/work/relative.o"),
                    PathBuf::from("/work/relative.o")
                ),
                (PathBuf::from("/absolute.o"), PathBuf::from("/absolute.o"))
            ]
            .into_iter()
            .collect()
        );
        std::fs::write(path.join("duplicate"), b"")?;
        assert!(CapturedInvocation::read(path).is_err());
        Ok(())
    }
}
