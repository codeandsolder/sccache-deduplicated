//! Capture rustc's actual native linker command in a live worker continuation.
//! The relay pauses until the origin has resolved the exact linker inputs.
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};

use crate::{
    build_runtime::{
        BuildPath, MappedTree, PreparedTree, SourceDigestCache, TreeManifest, TreeMetadata,
        TreePath,
        runtime_receipt::{
            ObservedPath,
            namespace::{ManifestNamespace, NamespaceLookup},
        },
        wire::{LinkProbe, LinkProbeKind, LinkProbeOutcome},
    },
    dist::pkg,
};

use super::CompilerPlan;

const CAPTURE_ROOT: &str = "/__sccache_link_capture";
const CAPTURE_OUTPUT: &str = "/__sccache_link_capture/out";

// The relay is part of the immutable toolchain. It records the exact
// invocation and waits for the worker to return real linker diagnostics.
const RELAY_HEADER: &str = r#"set -eu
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
: > "$out/existing-paths"
: > "$out/resolved-paths"
"#;

const RELAY_COMPLETE: &str = r#": > "$out/complete"
"#;

fn live_capture_script() -> Vec<u8> {
    format!("#!/bin/sh\n{RELAY_HEADER}{RELAY_COMPLETE}").into_bytes()
}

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

#[derive(Clone)]
pub(super) struct CapturedInvocation {
    pub arguments: Vec<OsString>,
    pub cwd: PathBuf,
    pub environment: BTreeMap<OsString, OsString>,
    pub responses: BTreeMap<usize, Vec<u8>>,
    pub live: Option<LiveLinkSnapshots>,
    pub existing_paths: BTreeMap<PathBuf, PathBuf>,
}

#[derive(Clone, Default)]
pub(super) struct LiveLinkSnapshots {
    responses: BTreeMap<PathBuf, Option<Vec<u8>>>,
    probed: BTreeSet<PathBuf>,
    shadowed: BTreeSet<PathBuf>,
    modified_inputs: BTreeSet<PathBuf>,
    pub(super) generated: BTreeSet<PathBuf>,
    scope: Option<Arc<LinkProbeScope>>,
}

/// Reuse the admitted namespace throughout all probes for one invocation.
/// Only possible writable paths need identity queries; ordinary immutable
/// toolchain and caller files are still planned against the origin.
pub(super) struct LinkProbeScope {
    root: Arc<TreeManifest>,
    mounts: BTreeMap<BuildPath, PreparedTree>,
    writable: BTreeSet<BuildPath>,
}

impl LinkProbeScope {
    pub(super) fn new(plan: &CompilerPlan) -> Result<Self> {
        let root = Arc::new(plan.spec.root.recipe.compose_prepared(&plan.inputs)?);
        let mounts = plan
            .spec
            .mounts
            .iter()
            .map(|(path, id)| {
                let tree = plan
                    .inputs
                    .iter()
                    .find(|tree| tree.id() == *id)
                    .context("missing live linker mount")?;
                Ok((path.clone(), tree.clone()))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let namespace = ManifestNamespace::new(
            &root,
            mounts
                .iter()
                .map(|(path, tree)| (path.clone(), tree.manifest()))
                .collect(),
        )?;
        let writable = namespace.writable_locations(&plan.spec)?;
        Ok(Self {
            root,
            mounts,
            writable,
        })
    }

    pub(super) fn contains_writable_path(&self, path: &BuildPath) -> bool {
        let immutable_mount = self
            .mounts
            .keys()
            .filter(|mount| path.within(mount.as_bytes()))
            .map(|mount| mount.as_bytes().len())
            .max()
            .unwrap_or(0);
        self.writable
            .iter()
            .any(|root| root.as_bytes().len() >= immutable_mount && path.within(root.as_bytes()))
    }

    /// Explicit mounts replace the root's hidden entries. Working-input
    /// layer exclusion is only necessary for paths in the composed root.
    pub(super) fn explicit_mount_contains(&self, path: &BuildPath) -> Option<bool> {
        self.mounts
            .iter()
            .find(|(mount, _)| path.within(mount.as_bytes()))
            .map(|(mount, tree)| {
                let suffix = &path.as_bytes()[mount.as_bytes().len()..];
                suffix.is_empty() || tree.manifest().entries.contains_key(&suffix[1..])
            })
    }

    fn namespace(&self) -> Result<ManifestNamespace<'_>> {
        ManifestNamespace::new(
            &self.root,
            self.mounts
                .iter()
                .map(|(path, tree)| (path.clone(), tree.manifest()))
                .collect(),
        )
    }

    fn may_be_writable(&self, path: &Path) -> Result<bool> {
        // A writable ancestor can replace a symlink during code generation.
        // Do not infer the final mount solely from the immutable spelling.
        let namespace = self.namespace()?;
        // Inspect every component visited, not just resolved lexical
        // ancestors. A writable intermediate symlink can be replaced even
        // when the entire original chain ends in an immutable directory.
        let observed = ObservedPath::new(path.as_os_str().as_bytes().to_vec())?;
        namespace.traverses_matching(&observed, |path| self.contains_writable_path(path))
    }

    /// The spelling itself can be generated even if the worker resolves it
    /// to an admitted immutable file. Do not try to open that alias in the
    /// origin namespace or classify its immutable referent as generated.
    pub(super) fn generated_alias(&self, operand: &Path, resolved: &BuildPath) -> Result<bool> {
        if operand.as_os_str().as_bytes() == resolved.as_bytes() {
            return Ok(false);
        }
        let observed = ObservedPath::new(operand.as_os_str().as_bytes().to_vec())?;
        let namespace = self.namespace()?;
        if matches!(namespace.resolve(&observed, true)?, NamespaceLookup::Present { path, .. } if path == *resolved)
        {
            return Ok(false);
        }
        namespace.traverses_matching(&observed, |path| self.contains_writable_path(path))
    }
}

/// The shared driver/linker planner needs another pathname from the paused
/// worker. This is a continuation, not a linker planning failure.
#[derive(Debug)]
pub(super) struct NeedLinkProbe(pub BTreeSet<LinkProbe>);

impl std::fmt::Display for NeedLinkProbe {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "worker linker probe required: {:?}", self.0)
    }
}

impl std::error::Error for NeedLinkProbe {}

/// Collect independent pathname demands without swallowing an actual
/// planning error or speculating about later search candidates.
pub(super) fn collect_probes<T>(
    operands: impl IntoIterator<Item = T>,
    mut probe: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    let mut pending = BTreeSet::new();
    for operand in operands {
        if let Err(error) = probe(operand) {
            let Some(need) = error.downcast_ref::<NeedLinkProbe>() else {
                return Err(error);
            };
            pending.extend(need.0.iter().cloned());
        }
    }
    if pending.is_empty() {
        Ok(())
    } else {
        Err(NeedLinkProbe(pending).into())
    }
}

fn need_probe(path: &Path, kind: LinkProbeKind) -> Result<NeedLinkProbe> {
    Ok(NeedLinkProbe(BTreeSet::from([LinkProbe {
        path: ObservedPath::new(path.as_os_str().as_bytes().to_vec())?,
        kind,
    }])))
}

fn package_relay(
    plan: &mut CompilerPlan,
    basename: &OsStr,
    cache: &SourceDigestCache,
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
    let mut script = live_capture_script();
    script.extend_from_slice(LIVE_WAIT.as_bytes());
    mapping.add_bytes(
        relative(&relay)?,
        script,
        TreeMetadata {
            mode: 0o755,
            modified: directories.modified,
        },
    )?;
    let mut tools = pkg::ToolchainPackageBuilder::new();
    for path in [
        "/bin/sh",
        "/usr/bin/env",
        "/usr/bin/cat",
        "/usr/bin/mkdir",
        "/usr/bin/mkfifo",
    ] {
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

fn insert_relay_argument(arguments: &mut Vec<Vec<u8>>, relay: &Path) {
    let mut linker = b"-Clinker=".to_vec();
    linker.extend_from_slice(relay.as_os_str().as_bytes());
    let index = arguments
        .iter()
        .position(|arg| arg == b"--")
        .unwrap_or(arguments.len());
    arguments.insert(index, linker);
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
    let relay = package_relay(plan, basename, cache)?;
    let control = BuildPath::new(CAPTURE_OUTPUT.as_bytes().to_vec())?;
    plan.spec.scratch.insert(control.clone());
    let mut relay_arguments = plan.spec.command.arguments.clone();
    insert_relay_argument(&mut relay_arguments, &relay);
    let replay_scope = plan
        .spec
        .compiler_result
        .map(|_| {
            let environment = plan
                .spec
                .command
                .environment
                .iter()
                .filter(|(name, _)| {
                    crate::compiler::c_driver_environment::link_caller_variable(OsStr::from_bytes(
                        name,
                    ))
                })
                .collect::<BTreeMap<_, _>>();
            Ok::<_, anyhow::Error>(crate::build_runtime::ContentId(
                sccache_binary_codec::encoding().digest(
                    b"native-link-lookup-coordinates-v1\0",
                    &(&plan.spec.command.cwd, environment),
                )?,
            ))
        })
        .transpose()?;
    plan.spec.late_link = Some(crate::build_runtime::wire::LinkContinuation {
        replay_scope,
        selected: Vec::new(),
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

impl CapturedInvocation {
    pub(super) fn from_request(request: &crate::build_runtime::LinkRequest) -> Result<Self> {
        request.validate()?;
        let cwd = PathBuf::from(OsStr::from_bytes(request.cwd.as_bytes()));
        // Different operand spellings can name the same path relative to
        // the captured cwd. Never silently replace a conflicting resolution.
        let mut existing_paths = BTreeMap::new();
        for (name, target) in &request.existing_paths {
            let path = cwd.join(OsStr::from_bytes(name));
            let target = PathBuf::from(OsStr::from_bytes(target.as_bytes()));
            if let Some(previous) = existing_paths.insert(path, target.clone()) {
                ensure!(
                    previous == target,
                    "linker path resolution changed during capture"
                );
            }
        }
        let mut live = LiveLinkSnapshots::default();
        for (probe, snapshot) in &request.snapshots {
            let path = PathBuf::from(OsStr::from_bytes(probe.path.as_bytes()));
            if let LinkProbeOutcome::Present(snapshot) = snapshot {
                let target = PathBuf::from(OsStr::from_bytes(snapshot.resolved.as_bytes()));
                if snapshot.modified_input {
                    live.modified_inputs.insert(target.clone());
                }
                if let Some(previous) = existing_paths.insert(path.clone(), target.clone()) {
                    ensure!(
                        previous == target,
                        "linker path resolution changed during capture"
                    );
                }
            }
            if *snapshot == LinkProbeOutcome::Shadowed {
                live.shadowed.insert(path.clone());
            }
            if probe.kind == LinkProbeKind::Contents {
                live.responses.insert(
                    path.clone(),
                    snapshot
                        .present()
                        .and_then(|snapshot| snapshot.bytes.clone()),
                );
            }
            live.probed.insert(path);
        }
        Ok(Self {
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
            live: Some(live),
            existing_paths,
            cwd,
        })
    }

    pub(super) fn modified_input(&self, path: &Path) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.modified_inputs.contains(path))
    }

    pub(super) fn configure_live_scope(
        &mut self,
        generated: BTreeSet<PathBuf>,
        scope: Arc<LinkProbeScope>,
    ) -> Result<()> {
        let live = self.live.as_mut().context("missing live linker capture")?;
        live.generated = generated;
        live.scope = Some(scope);
        Ok(())
    }

    /// Generated response bytes belong to this invocation. Caller-owned
    /// response files must instead be opened in the current origin view,
    /// including when replaying an older approved discovery.
    pub(super) fn use_captured_response(&self, path: &Path) -> bool {
        self.live
            .as_ref()
            .is_none_or(|live| live.generated.contains(path))
    }

    pub(super) fn contents_snapshot(&self, path: &Path) -> Result<Option<&[u8]>> {
        let Some(live) = &self.live else {
            return Ok(None);
        };
        ensure!(
            !live.shadowed.contains(path),
            "linker metadata is shadowed in the live worker namespace: {}",
            path.display()
        );
        match live.responses.get(path) {
            Some(snapshot) if self.use_captured_response(path) => Ok(snapshot.as_deref()),
            Some(_) => Ok(None),
            None => Err(need_probe(path, LinkProbeKind::Contents)?.into()),
        }
    }

    pub(super) fn shadowed(&self, path: &Path) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.shadowed.contains(path))
    }

    pub(super) fn ensure_file_known(&self, path: &Path) -> Result<()> {
        let Some(live) = &self.live else {
            return Ok(());
        };
        if !self.existing_paths.contains_key(path)
            && !live.generated.contains(path)
            && !live.probed.contains(path)
            && let Some(scope) = &live.scope
            && scope.may_be_writable(path)?
        {
            return Err(need_probe(path, LinkProbeKind::RegularFile)?.into());
        }
        Ok(())
    }

    #[cfg(test)]
    fn read(path: &Path, limit: u64) -> Result<Self> {
        use rustix::fs::{Mode, OFlags, open};
        let directory = std::fs::File::from(open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?);
        let mut capture =
            Self::from_request(&crate::build_runtime::LinkRequest::read(&directory, limit)?)?;
        // A completed offline capture cannot perform a live continuation.
        capture.live = None;
        Ok(capture)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_nested_mount_masks_writable_parent() -> Result<()> {
        use crate::build_runtime::TreeEntry;
        let root = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([
                (
                    TreePath::new(b"out".to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
                (
                    TreePath::new(b"out/mounted".to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
            ]),
        };
        let mut mounted = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        mounted.add_bytes(
            TreePath::new(b"input.o".to_vec())?,
            b"caller".to_vec(),
            TreeMetadata::compiler_file(0o644),
        )?;
        let mount = BuildPath::new(b"/out/mounted".to_vec())?;
        let input = BuildPath::new(b"/out/mounted/input.o".to_vec())?;
        let absent = BuildPath::new(b"/out/mounted/missing.o".to_vec())?;
        let mut scope = LinkProbeScope {
            root: Arc::new(root),
            mounts: BTreeMap::from([(mount.clone(), mounted.prepare()?)]),
            writable: BTreeSet::from([BuildPath::new(b"/out".to_vec())?]),
        };
        assert!(!scope.contains_writable_path(&input));
        assert!(!scope.contains_writable_path(&absent));
        assert_eq!(scope.explicit_mount_contains(&input), Some(true));
        assert_eq!(scope.explicit_mount_contains(&absent), Some(false));
        scope.writable.insert(mount);
        assert!(scope.contains_writable_path(&input));
        assert!(scope.contains_writable_path(&absent));
        assert_eq!(scope.explicit_mount_contains(&input), Some(true));
        Ok(())
    }

    #[test]
    fn writable_intermediate_alias_requires_live_probe() -> Result<()> {
        use crate::build_runtime::{TreeEntry, TreeTimestamp};
        let root = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([
                (
                    TreePath::new(b"project".to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
                (
                    TreePath::new(b"tmp".to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
                (
                    TreePath::new(b"lib".to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
                (
                    TreePath::new(b"project/alias".to_vec())?,
                    TreeEntry::Symlink {
                        target: b"/tmp/mutable".to_vec(),
                        modified: TreeTimestamp::COMPILER,
                    },
                ),
                (
                    TreePath::new(b"tmp/mutable".to_vec())?,
                    TreeEntry::Symlink {
                        target: b"/lib".to_vec(),
                        modified: TreeTimestamp::COMPILER,
                    },
                ),
            ]),
        };
        root.validate()?;
        let scope = LinkProbeScope {
            root: Arc::new(root),
            mounts: BTreeMap::new(),
            writable: BTreeSet::from([BuildPath::new(b"/tmp".to_vec())?]),
        };
        // Both existing and absent names can be redirected by replacing
        // the intermediate symlink. A direct immutable spelling cannot.
        assert!(scope.may_be_writable(Path::new("/project/alias"))?);
        assert!(scope.may_be_writable(Path::new("/project/alias/input.o"))?);
        assert!(scope.may_be_writable(Path::new("/project/alias/../lib/input.o"))?);
        assert!(!scope.may_be_writable(Path::new("/lib/input.o"))?);

        let admitted = BuildPath::new(b"/lib".to_vec())?;
        assert!(!scope.generated_alias(Path::new("/project/alias"), &admitted)?);
        assert!(scope.generated_alias(Path::new("/tmp/new-alias"), &admitted)?);
        assert!(!scope.generated_alias(Path::new("/project/new-alias"), &admitted)?);
        Ok(())
    }

    #[test]
    fn readonly_alias_into_private_mount_demands_generated_file_identity() -> Result<()> {
        use crate::build_runtime::{
            TreeEntry, TreeTimestamp,
            wire::{LinkRequest, LinkResponse, LinkResponseSnapshot},
        };
        let root = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([
                (
                    TreePath::new(b"project".to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
                (
                    TreePath::new(b"tmp".to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
                (
                    TreePath::new(b"project/generated".to_vec())?,
                    TreeEntry::Symlink {
                        target: b"/tmp".to_vec(),
                        modified: TreeTimestamp::COMPILER,
                    },
                ),
            ]),
        };
        root.validate()?;
        let scope = Arc::new(LinkProbeScope {
            root: Arc::new(root),
            mounts: BTreeMap::new(),
            writable: BTreeSet::from([BuildPath::new(b"/tmp".to_vec())?]),
        });
        let mut request = LinkRequest {
            arguments: vec![b"@link.rsp".to_vec()],
            cwd: BuildPath::new(b"/project".to_vec())?,
            environment: BTreeMap::new(),
            responses: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            existing_paths: BTreeMap::new(),
        };
        let path = Path::new("/project/generated/libgenerated.a");
        let mut capture = CapturedInvocation::from_request(&request)?;
        capture.configure_live_scope(BTreeSet::new(), Arc::clone(&scope))?;
        capture.ensure_file_known(Path::new("/project/ordinary.a"))?;
        let error = capture
            .ensure_file_known(path)
            .expect_err("missing generated file probe");
        let probe = error
            .downcast_ref::<NeedLinkProbe>()
            .context("wrong probe")?
            .0
            .first()
            .context("missing worker probe")?
            .clone();
        assert_eq!(probe.kind, LinkProbeKind::RegularFile);
        assert_eq!(probe.path.as_bytes(), path.as_os_str().as_bytes());
        request.append_response(LinkResponse {
            invocation: request.invocation_id()?,
            snapshots: BTreeMap::from([(
                probe,
                LinkProbeOutcome::Present(LinkResponseSnapshot {
                    resolved: BuildPath::new(b"/tmp/libgenerated.a".to_vec())?,
                    modified_input: false,
                    bytes: None,
                }),
            )]),
        })?;
        let mut capture = CapturedInvocation::from_request(&request)?;
        capture.configure_live_scope(BTreeSet::from([path.to_owned()]), scope)?;
        capture.ensure_file_known(path)?;
        assert_eq!(
            capture.existing_paths[path],
            Path::new("/tmp/libgenerated.a")
        );
        Ok(())
    }

    #[test]
    fn live_relay_captures_invocation_without_speculative_path_inventory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        let output = root.join("out");
        let libraries = root.join("libraries");
        std::fs::create_dir(&output)?;
        std::fs::create_dir(&libraries)?;
        for index in 0..64 {
            std::fs::write(libraries.join(format!("lib{index}.a")), b"unrelated")?;
        }
        std::fs::write(root.join("response"), b"@nested-response")?;
        std::fs::write(root.join("generated.o"), b"worker output")?;
        let relay = String::from_utf8(live_capture_script())?
            .replace(CAPTURE_OUTPUT, output.to_str().context("non-UTF8 output")?);
        let args = ["@response", "-L", "libraries", "-l17", "generated.o"];
        let status = std::process::Command::new("/bin/sh")
            .current_dir(&root)
            .env_clear()
            .arg("-c")
            .arg(relay)
            .arg("relay")
            .args(args)
            .status()?;
        assert!(status.success());
        let captured = CapturedInvocation::read(&output.join("invocation-0"), 4096)?;
        assert_eq!(captured.arguments, args.map(OsString::from));
        assert_eq!(captured.cwd, root);
        assert!(captured.existing_paths.is_empty());
        assert!(captured.responses.is_empty());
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
        let capture = CapturedInvocation::read(path, 4096)?;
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
        assert!(CapturedInvocation::read(path, 8).is_err());
        let request = crate::build_runtime::LinkRequest::read(&std::fs::File::open(path)?, 4096)?;
        let mut conflicting = request;
        conflicting.existing_paths.insert(
            b"/work/relative.o".to_vec(),
            BuildPath::new(b"/different.o".to_vec())?,
        );
        assert!(CapturedInvocation::from_request(&conflicting).is_err());
        std::fs::write(
            path.join("existing-paths"),
            b"relative.o\0/work/relative.o\0",
        )?;
        std::fs::write(
            path.join("resolved-paths"),
            b"/work/relative.o\0/different.o\0",
        )?;
        assert!(CapturedInvocation::read(path, 4096).is_err());
        std::fs::write(
            path.join("resolved-paths"),
            b"/work/relative.o\0/work/relative.o\0",
        )?;
        assert!(CapturedInvocation::read(path, 4096).is_ok());
        std::fs::write(path.join("duplicate"), b"")?;
        assert!(CapturedInvocation::read(path, 4096).is_err());
        Ok(())
    }
}
