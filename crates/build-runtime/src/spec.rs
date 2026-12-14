//! Portable declaration of a native build. Host materialization paths never
//! enter this identity; the worker constructs its command from these bytes.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    ActionFingerprint, Artifact, BlobRef, ContentId, OutputKind, ResultManifest, TreeId,
    TreeManifest, TreePath, TreeRecipe, identity::typed_digest, wire::ActionRequest,
};

crate::tree::validated_path!(
    /// Exact canonical absolute POSIX path, including non-UTF-8 names.
    ///
    /// # Examples
    ///
    /// ```
    /// use sccache_build::BuildPath;
    ///
    /// let output = BuildPath::new(b"/out/object.o".to_vec())?;
    /// assert_eq!(output.as_bytes(), b"/out/object.o");
    /// assert!(BuildPath::new(b"out/object.o".to_vec()).is_err());
    /// assert!(BuildPath::new(b"/out/../object.o".to_vec()).is_err());
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    BuildPath
);

impl BuildPath {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(self.0.starts_with(b"/"), "build path must be absolute");
        if self.0 != b"/" {
            TreePath::validate_bytes(&self.0[1..])?;
        }
        Ok(())
    }

    /// Whether this canonical path is equal to or below the absolute parent.
    #[must_use = "the containment result must be checked"]
    pub fn within(&self, parent: &[u8]) -> bool {
        parent == b"/"
            || self.0 == parent
            || self
                .0
                .strip_prefix(parent)
                .is_some_and(|suffix| suffix.starts_with(b"/"))
    }
}

/// A byte stream supplied to the process from an independently declared
/// immutable tree. This tree is not mounted into the execution namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandInput {
    pub tree: TreeId,
    pub blob: BlobRef,
}

// The portable declaration, observed linker invocation and Linux process
// constructor accept the same native byte domain, not UTF-8 strings.
pub fn validate_arguments<'a>(arguments: impl IntoIterator<Item = &'a [u8]>) -> Result<()> {
    ensure!(
        arguments.into_iter().all(|arg| !arg.contains(&0)),
        "argument contains NUL"
    );
    Ok(())
}

pub fn validate_environment_entry(name: &[u8], value: &[u8]) -> Result<()> {
    ensure!(
        !name.is_empty() && !name.contains(&0) && !name.contains(&b'='),
        "invalid environment name"
    );
    ensure!(!value.contains(&0), "environment value contains NUL");
    Ok(())
}

pub fn validate_umask(umask: u32) -> Result<()> {
    ensure!(umask <= 0o777, "invalid command umask");
    Ok(())
}

/// Address-space randomization policy for an isolated process and its
/// descendants. Fixed layouts are used only by qualified serializers
/// that persist virtual addresses, such as GCC's precompiled headers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressSpaceLayout {
    #[default]
    Inherited,
    NonRandomized,
}

/// Exact process inputs. Environment values are included in the action
/// fingerprint but not persisted in the scheduler's action index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub address_space: AddressSpaceLayout,
    pub umask: u32,
    pub executable: BuildPath,
    /// Explicit process name, independently of the executable coordinate.
    pub argv0: Option<Vec<u8>>,
    pub stdin: Option<CommandInput>,
    pub arguments: Vec<Vec<u8>>,
    pub cwd: BuildPath,
    pub environment: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl CommandSpec {
    /// Validate all command bytes, even after wire deserialization.
    ///
    /// # Errors
    /// Returns an error if paths, arguments or environment are invalid.
    pub fn validate(&self) -> Result<()> {
        validate_umask(self.umask)?;
        self.executable.validate()?;
        self.cwd.validate()?;
        ensure!(self.executable.0 != b"/", "root is not an executable");
        validate_arguments(self.argv0.iter().chain(&self.arguments).map(Vec::as_slice))?;
        for (name, value) in &self.environment {
            validate_environment_entry(name, value)?;
        }
        Ok(())
    }

    /// Digest of the exact ordered argument bytes, independent of other command fields.
    /// # Errors
    /// Returns an error if the argument vector cannot be encoded.
    pub fn argument_digest(&self) -> Result<ContentId> {
        Ok(ContentId(typed_digest(
            b"sccache-sandbox-argv-v1\0",
            &self.arguments,
        )?))
    }

    /// Auditable semantic command components.
    ///
    /// # Errors
    /// Returns an error for invalid or unencodable inputs.
    pub fn input_components(&self) -> Result<BTreeMap<String, ContentId>> {
        self.validate()?;
        let mut components = BTreeMap::from([
            (
                "command/executable".into(),
                ContentId::of(self.executable.as_bytes()),
            ),
            ("command/arguments".into(), self.argument_digest()?),
            ("command/cwd".into(), ContentId::of(self.cwd.as_bytes())),
            (
                "command/umask".into(),
                ContentId::of(&self.umask.to_le_bytes()),
            ),
        ]);
        if self.address_space == AddressSpaceLayout::NonRandomized {
            components.insert(
                "command/address-space".into(),
                ContentId::of(b"linux-addr-no-randomize-v1"),
            );
        }
        if let Some(argv0) = &self.argv0 {
            components.insert("command/argv0".into(), ContentId::of(argv0));
        }
        if let Some(stdin) = self.stdin {
            components.insert(
                "command/stdin".into(),
                ContentId(typed_digest(b"sccache-stdin-v1\0", &stdin.blob)?),
            );
        }
        for (name, value) in &self.environment {
            components.insert(
                format!("environment/{}", name.escape_ascii()),
                ContentId::of(value),
            );
        }
        Ok(components)
    }
}

/// One named output at its exact absolute sandbox path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputSpec {
    pub path: BuildPath,
    pub required: bool,
    pub kind: OutputKind,
}

impl OutputSpec {
    /// A named file inside a generated-files directory is
    /// independently validated and is excluded from that directory's result.
    #[must_use = "overlapping output declarations require an explicit contract"]
    pub fn generated_file_child<'a>(&self, child: &'a Self) -> Option<&'a [u8]> {
        if !matches!(
            self.kind,
            OutputKind::GeneratedFiles | OutputKind::GeneratedTree
        ) || child.kind.is_tree()
        {
            return None;
        }
        let name = child
            .path
            .as_bytes()
            .strip_prefix(self.path.as_bytes())?
            .strip_prefix(b"/")?;
        (!name.is_empty()).then_some(name)
    }
}

/// Canonical root filesystem identity and its independently replaceable delivery recipe.
///
/// Compilation identity depends on the composed filesystem, not on how its
/// verified input trees were split, ordered or obtained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRoot {
    pub id: TreeId,
    pub recipe: TreeRecipe,
}

impl ExecutionRoot {
    /// Resolve a recipe against the exact manifests that will be supplied.
    ///
    /// # Errors
    /// Returns an error if composition or hashing fails.
    pub fn resolve(recipe: TreeRecipe, packages: &BTreeMap<TreeId, &TreeManifest>) -> Result<Self> {
        let id = recipe.compose_checked_inputs(packages)?.id()?;
        Ok(Self { id, recipe })
    }

    /// Resolve directly from immutable prepared inputs. Their identities
    /// were checked at construction; the composed root is verified once.
    ///
    /// # Errors
    /// Missing inputs, conflicting entries or invalid composed root.
    #[cfg(all(target_os = "linux", feature = "mapping"))]
    pub fn resolve_prepared(recipe: TreeRecipe, packages: &[crate::PreparedTree]) -> Result<Self> {
        crate::PreparedComposition::new(recipe, packages)?.finish()
    }

    /// Check the declared identity against independently resolved content.
    ///
    /// # Errors
    /// Returns an error for a different composed filesystem.
    pub fn verify(&self, id: TreeId) -> Result<()> {
        ensure!(self.id == id, "native composed root digest mismatch");
        Ok(())
    }
}

/// Compiler-front-end identity of a reusable result.
///
/// The frontend owns semantic identity. The independently verified execution
/// declaration describes delivery and sandbox construction, not result reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilerResultIdentity {
    pub semantic: ContentId,
}

/// All declared inputs to a Linux native build.
///
/// Platform is a versioned execution-contract digest supplied by deployment
/// policy, checked against the worker before execution. It must distinguish
/// incompatible kernel/CPU/runtime assumptions; an arbitrary digest does not
/// establish reproducibility. The immutable root and mounts identify the
/// actual files, and scratch, output and namespace policy are schema-fixed.
///
/// # Examples
///
/// A compiler frontend may prove that two different delivery paths have the
/// same compiler result. The exact execution request remains distinct. This
/// is a declaration example; it does not execute the illustrative compiler.
///
/// ```
/// use sccache_build::{BuildPath, CompilerResultIdentity, ContentId, ExecutionSpec};
/// # use sccache_build::{BlobRef, CommandSpec, ExecutionRoot, OutputKind, OutputSpec,
/// #     TreeEntry, TreeManifest, TreeMetadata, TreePath, TreeRecipe};
/// # use std::collections::{BTreeMap, BTreeSet};
/// # fn example_spec() -> anyhow::Result<ExecutionSpec> {
/// #     let root = TreeManifest {
/// #         root: TreeMetadata::COMPILER_DIRECTORY,
/// #         entries: BTreeMap::from([(
/// #             TreePath::new(b"compiler".to_vec())?,
/// #             TreeEntry::File {
/// #                 blob: BlobRef { id: ContentId::of(b"example compiler"), size: 16 },
/// #                 metadata: TreeMetadata::compiler_file(0o755),
/// #             },
/// #         )]),
/// #     };
/// #     let id = root.id()?;
/// #     Ok(ExecutionSpec {
/// #         unkeyed_environment: BTreeSet::new(),
/// #         late_link: None,
/// #         runtime_dependencies: sccache_build::wire::RuntimeDependencies::Static,
/// #         rust_argument_offset: None,
/// #         early_outputs: std::collections::BTreeSet::new(),
/// #         compiler_result: None,
/// #         working_inputs: BTreeSet::new(), working_producer: None, scratch: BTreeSet::new(),
/// #         platform: ContentId::of(b"example-linux-runtime-v1"),
/// #         root: ExecutionRoot::resolve(
/// #             TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [id]),
/// #             &BTreeMap::from([(id, &root)]),
/// #         )?,
/// #         mounts: BTreeMap::new(),
/// #         command: CommandSpec {
/// #             address_space: sccache_build::AddressSpaceLayout::Inherited,
/// #             argv0: None,
/// #             umask: 0o022, stdin: None, executable: BuildPath::new(b"/compiler".to_vec())?,
/// #             arguments: vec![], cwd: BuildPath::new(b"/".to_vec())?, environment: BTreeMap::new(),
/// #         },
/// #         outputs: BTreeMap::from([("obj".into(), OutputSpec {
/// #             path: BuildPath::new(b"/first.o".to_vec())?, required: true, kind: OutputKind::File,
/// #         })]),
/// #     })
/// # }
/// let mut first = example_spec()?;
/// let mut second = first.clone();
/// second.outputs.get_mut("obj").unwrap().path = BuildPath::new(b"/second.o".to_vec())?;
/// let cache_key = |spec: &ExecutionSpec| spec.action_request()?.action_fingerprint()?.key();
/// assert_ne!(cache_key(&first)?, cache_key(&second)?);
///
/// // Only a frontend that has proved relocation-safe semantics may supply this.
/// let semantic = CompilerResultIdentity { semantic: ContentId::of(b"proven result inputs") };
/// first.compiler_result = Some(semantic);
/// second.compiler_result = Some(semantic);
/// assert_eq!(cache_key(&first)?, cache_key(&second)?);
/// assert_ne!(first.action_request()?, second.action_request()?);
/// # Ok::<(), anyhow::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionSpec {
    /// Execution-only environment inputs, whose values do not invalidate cached results.
    pub unkeyed_environment: BTreeSet<Vec<u8>>,
    pub late_link: Option<crate::wire::LinkContinuation>,
    pub runtime_dependencies: crate::wire::RuntimeDependencies,
    /// Offset of the logical Rust argv in the command (including wrapped compilers).
    pub rust_argument_offset: Option<usize>,
    /// Required immutable file outputs eligible for verified early delivery.
    pub early_outputs: BTreeSet<String>,
    pub compiler_result: Option<CompilerResultIdentity>,
    /// Root-relative destinations of recipe layers whose files belong to this
    /// action's generated output tree. Other input files remain immutable
    /// except at independently declared replacement-file output paths.
    pub working_inputs: BTreeSet<TreePath>,
    /// Verified logical action that produced this coherent working input set.
    pub working_producer: Option<crate::ActionKey>,
    /// Existing directories made privately writable but never captured as results.
    pub scratch: BTreeSet<BuildPath>,
    /// Host execution ABI for worker placement; the selected environment is
    /// represented by its exact root recipe and mounted CAS trees.
    pub platform: ContentId,
    pub root: ExecutionRoot,
    pub mounts: BTreeMap<BuildPath, TreeId>,
    pub command: CommandSpec,
    pub outputs: BTreeMap<String, OutputSpec>,
}

impl ExecutionSpec {
    #[must_use = "discovery actions require origin continuation"]
    pub const fn discovers_dependencies(&self) -> bool {
        self.runtime_dependencies
            .requires_discovery(self.late_link.is_some())
    }

    /// # Errors
    /// Invalid discovery request limits.
    pub fn dependency_limits(&self) -> Result<crate::wire::DependencyLimits> {
        crate::wire::DependencyLimits::new(
            self.late_link.as_ref(),
            self.runtime_dependencies,
            self.rust_incremental_enabled(),
            self.early_outputs.len(),
        )
    }

    /// Complete dependency discovery for a cache lookup or publication key.
    ///
    /// # Errors
    /// Missing discovery configuration or runtime approval.
    pub fn resolve_dependencies(&mut self, evidence: Option<ContentId>) -> Result<()> {
        self.runtime_dependencies = self
            .runtime_dependencies
            .resolved(self.late_link.is_some(), evidence)?;
        self.late_link = None;
        self.validate()
    }

    pub(crate) fn rust_response_offset(&self) -> Option<usize> {
        self.rust_argument_offset.filter(|&offset| {
            self.command
                .arguments
                .get(offset..)
                .is_some_and(|arguments| {
                    crate::rust_response::needs_response_file(arguments.iter().map(Vec::as_slice))
                })
        })
    }

    fn action_input_components(&self) -> Result<BTreeMap<String, ContentId>> {
        let mut components = self.command.input_components()?;
        for name in &self.unkeyed_environment {
            components.remove(&format!("environment/{}", name.escape_ascii()));
            components.insert(
                format!("environment-unkeyed/{}", name.escape_ascii()),
                ContentId::of(b"execution-only-environment-v1"),
            );
        }
        components.insert("platform".into(), self.platform);
        components.insert(
            "execution/logical-filesystem".into(),
            ContentId::of(b"logical-inode-device-allocation-statfs-v6"),
        );
        if self.runtime_dependencies != crate::wire::RuntimeDependencies::Static {
            components.insert(
                "execution/runtime-receipt".into(),
                ContentId::of(b"runtime-observation-v4"),
            );
        }
        if let Some(offset) = self.rust_response_offset() {
            components.insert(
                "command/rust-argument-offset".into(),
                ContentId::of(&u64::try_from(offset)?.to_le_bytes()),
            );
        }
        Ok(components)
    }

    /// Validate the complete declaration.
    ///
    /// # Errors
    /// Returns an error for invalid topology or process/output declarations.
    pub fn validate(&self) -> Result<()> {
        self.command.validate()?;
        for name in &self.unkeyed_environment {
            validate_environment_entry(name, b"")?;
        }
        if let Some(offset) = self.rust_argument_offset {
            ensure!(
                offset <= self.command.arguments.len(),
                "invalid Rust argument offset"
            );
            if offset != 0 {
                BuildPath::new(self.command.arguments[offset - 1].clone())?;
            }
        }
        ensure!(
            self.early_outputs.iter().all(|name| self
                .outputs
                .get(name)
                .is_some_and(|output| output.required && output.kind == OutputKind::File)),
            "early delivery requires a declared required file output"
        );
        self.root.recipe.validate()?;
        if let Some(continuation) = &self.late_link {
            continuation.validate()?;
            ensure!(
                self.scratch.contains(&continuation.control) && self.compiler_result.is_none(),
                "linker relay requires declared private scratch and exact action identity"
            );
        }
        self.dependency_limits()?;
        self.runtime_dependencies.validate_contract(
            self.compiler_result.is_some(),
            self.late_link.is_some(),
            &self.root,
        )?;
        self.validate_mounts_and_scratch()?;
        let mut paths = BTreeMap::new();
        for (name, output) in &self.outputs {
            ensure!(
                !name.is_empty() && !name.contains('\0'),
                "invalid output name"
            );
            output.path.validate()?;
            ensure!(
                output.path.as_bytes() != b"/"
                    && ![b"/proc".as_slice(), b"/dev"]
                        .iter()
                        .any(|reserved| output.path.within(reserved))
                    && !self
                        .mounts
                        .keys()
                        .any(|mount| mount.within(output.path.as_bytes())
                            && (mount != &output.path || !output.kind.is_tree())),
                "output conflicts with a reserved or mounted path"
            );
            ensure!(
                paths.insert(output.path.as_bytes(), output).is_none(),
                "duplicate output path"
            );
        }
        for (&path, output) in &paths {
            for (index, _) in path.iter().enumerate().filter(|(_, byte)| **byte == b'/') {
                if let Some(parent) = paths.get(&path[..index]) {
                    ensure!(
                        parent.generated_file_child(output).is_some(),
                        "overlapping output paths"
                    );
                }
            }
        }
        ensure!(
            self.compiler_result.is_none()
                || self
                    .outputs
                    .values()
                    .all(|output| output.kind != OutputKind::GeneratedFiles),
            "generated file sets require exact action identity"
        );
        self.rust_incremental_family()?;
        self.validate_working_inputs()
    }

    fn validate_mounts_and_scratch(&self) -> Result<()> {
        for target in self.mounts.keys() {
            target.validate()?;
            ensure!(
                target.0 != b"/"
                    && ![b"/proc".as_slice(), b"/dev", b"/tmp"]
                        .iter()
                        .any(|reserved| target.within(reserved)),
                "reserved build mount"
            );
            ensure!(
                !self
                    .mounts
                    .keys()
                    .any(|other| other != target && target.within(other.as_bytes())),
                "overlapping build mounts"
            );
        }
        for path in &self.scratch {
            path.validate()?;
            ensure!(
                path.as_bytes() != b"/"
                    && ![b"/proc".as_slice(), b"/dev"]
                        .iter().any(|reserved| path.within(reserved))
                    && !self.mounts.keys().any(|mount| path.within(mount.as_bytes()) || mount.within(path.as_bytes())),
                "scratch directory conflicts with reserved or mounted path"
            );
        }
        ensure!(
            self.scratch.is_empty()
                || self.compiler_result.is_none()
                || self.runtime_dependencies != crate::wire::RuntimeDependencies::Static,
            "private scratch requires exact or runtime-verified action identity"
        );
        Ok(())
    }

    fn validate_working_inputs(&self) -> Result<()> {
        ensure!(
            self.working_producer.is_none()
                || (!self.working_inputs.is_empty()
                    && self.runtime_dependencies != crate::wire::RuntimeDependencies::Static),
            "opaque working producer requires observed working inputs"
        );
        if !self.working_inputs.is_empty() {
            ensure!(
                self.compiler_result.is_none(),
                "working inputs require exact action identity"
            );
            for path in &self.working_inputs {
                let mut absolute = vec![b'/'];
                absolute.extend_from_slice(path.as_bytes());
                let absolute = BuildPath::new(absolute)?;
                ensure!(
                    self.root
                        .recipe
                        .layers
                        .iter()
                        .filter(|layer| layer.destination.as_ref() == Some(path))
                        .count()
                        == 1,
                    "working input must name exactly one root recipe layer"
                );
                ensure!(
                    self.outputs
                        .values()
                        .any(|output| output.kind == OutputKind::GeneratedTree
                            && absolute.within(output.path.as_bytes()))
                        || self
                            .scratch
                            .iter()
                            .any(|path| absolute.within(path.as_bytes())),
                    "working input must lie in a generated output tree or private scratch"
                );
                ensure!(
                    !self
                        .mounts
                        .keys()
                        .any(|mount| absolute.within(mount.as_bytes())
                            || mount.within(absolute.as_bytes())),
                    "working input conflicts with a mounted tree"
                );
            }
            ensure!(
                self.root.recipe.layers.iter().any(|layer| !layer
                    .destination
                    .as_ref()
                    .is_some_and(|path| self.working_inputs.contains(path))),
                "working inputs require an immutable root"
            );
        }
        Ok(())
    }

    /// Every declared input tree, including inputs not mounted in the namespace.
    #[must_use = "these identities define input staging"]
    pub fn input_trees(&self) -> BTreeSet<TreeId> {
        self.root
            .recipe
            .layers
            .iter()
            .map(|layer| layer.tree)
            .chain(self.mounts.values().copied())
            .chain(self.command.stdin.map(|stdin| stdin.tree))
            .collect()
    }

    /// Extend the original action with the origin-approved linker companions.
    /// No ordinary compiler output may be replaced by a continuation.
    ///
    /// # Errors
    /// An invalid or conflicting dynamic output declaration.
    pub fn with_link_outputs(&self, outputs: &crate::wire::LinkOutputs) -> Result<Self> {
        crate::wire::validate_link_outputs(outputs)?;
        ensure!(
            outputs.is_empty()
                || (self.late_link.is_some() && self.runtime_dependencies.observes()),
            "dynamic linker outputs require observed execution"
        );
        let mut spec = self.clone();
        for (name, output) in outputs {
            ensure!(
                spec.outputs.insert(name.clone(), output.clone()).is_none(),
                "linker output replaces a compiler declaration"
            );
        }
        spec.validate()?;
        Ok(spec)
    }

    /// Validate the complete result and return the requested content closure.
    ///
    /// Unlike constructing an action fingerprint, delivery needs only the
    /// declared output contract. None selects all outputs; a selection also
    /// validates unselected artifacts and includes diagnostics.
    ///
    /// # Errors
    /// Invalid declaration, missing or unexpected outputs, invalid artifact
    /// metadata, overlapping generated files or inconsistent content lengths.
    pub fn validate_result(
        &self,
        result: &ResultManifest,
        selected: Option<&BTreeSet<String>>,
    ) -> Result<BTreeMap<ContentId, u64>> {
        self.validate()?;
        ensure!(
            selected.is_none_or(|names| names.iter().all(|name| self.outputs.contains_key(name))),
            "undeclared selected result output"
        );
        result.validate_output_contract(
            self.outputs
                .iter()
                .filter(|(_, output)| output.required)
                .map(|(name, _)| name),
            |name| self.outputs.get(name).map(|output| output.kind),
        )?;
        for (name, artifact) in &result.outputs {
            if let Artifact::GeneratedFiles(tree) | Artifact::GeneratedTree(tree) = artifact {
                let directory = &self.outputs[name];
                ensure!(
                    self.outputs
                        .values()
                        .filter_map(|child| directory.generated_file_child(child))
                        .all(|child| !tree.entries.contains_key(child)),
                    "generated files overlap independently declared outputs"
                );
            }
        }
        selected.map_or_else(|| result.blobs(), |names| result.validated_selection(names))
    }

    fn generated_metadata_identity(&self) -> Option<ContentId> {
        self.outputs
            .values()
            .any(|output| {
                matches!(
                    output.kind,
                    OutputKind::GeneratedTree | OutputKind::GeneratedFiles
                )
            })
            .then(|| ContentId::of(b"compiler-generated-tree-metadata-v1"))
    }

    // Scope representation changes to the output contracts they affect.
    fn generated_output_identity(&self) -> BTreeMap<String, ContentId> {
        let mut components = BTreeMap::new();
        if let Some(metadata) = self.generated_metadata_identity() {
            components.insert("output/generated-metadata".into(), metadata);
        }
        if self.rust_incremental_split_link() {
            components.insert(
                "output/rust-link-opaque".into(),
                ContentId::of(b"rustc-incremental-opaque-tree-v1"),
            );
        }
        components
    }

    fn result_fingerprint(
        &self,
        components: &BTreeMap<String, ContentId>,
        incremental_mode: Option<ContentId>,
        output_identity: BTreeMap<String, ContentId>,
    ) -> Option<ActionFingerprint> {
        self.compiler_result.map(|identity| {
            let mut result_components =
                BTreeMap::from([("compiler/semantic".into(), identity.semantic)]);
            if let Some(mode) = incremental_mode {
                result_components.insert("compiler/incremental-mode".into(), mode);
            }
            result_components.insert(
                "execution/logical-filesystem".into(),
                components["execution/logical-filesystem"],
            );
            if self.runtime_dependencies != crate::wire::RuntimeDependencies::Static {
                // Runtime observations are scoped to this execution platform
                // and all independently mounted immutable namespaces.
                result_components.insert("platform".into(), self.platform);
                result_components.insert(
                    "execution/runtime-receipt".into(),
                    components["execution/runtime-receipt"],
                );
            }
            result_components.extend(
                components
                    .iter()
                    .filter(|(name, _)| name.starts_with("mount/"))
                    .map(|(name, digest)| (name.clone(), *digest)),
            );
            if let Some(layout) = components.get("command/address-space") {
                result_components.insert("command/address-space".into(), *layout);
            }
            if let Some(argv0) = components.get("command/argv0") {
                result_components.insert("command/argv0".into(), *argv0);
            }
            if let Some(scratch) = components.get("output/private-scratch") {
                result_components.insert("output/private-scratch".into(), *scratch);
            }
            if let Some(stdin) = components.get("command/stdin") {
                result_components.insert("command/stdin".into(), *stdin);
            }
            result_components.extend(
                components
                    .iter()
                    .filter(|(name, _)| name.starts_with("environment-unkeyed/"))
                    .map(|(name, digest)| (name.clone(), *digest)),
            );
            result_components.extend(output_identity);
            // A generated tree is not an independent relocatable file:
            // rustc's rlink contains logical paths to its generated objects.
            for (name, output) in &self.outputs {
                if output.kind == OutputKind::GeneratedTree {
                    result_components.insert(
                        format!("output/path/{name}"),
                        ContentId::of(output.path.as_bytes()),
                    );
                }
            }
            ActionFingerprint {
                schema: crate::result_identity::COMPILER_SCHEMA.into(),
                components: result_components,
            }
        })
    }

    /// Derive both exact execution and reusable result identity from the declaration.
    ///
    /// # Errors
    /// Returns an error for an invalid or unencodable specification.
    pub fn action_request(&self) -> Result<ActionRequest> {
        self.validate()?;
        let mut components = self.action_input_components()?;
        let incremental_mode = self
            .rust_incremental_enabled()
            .then(|| ContentId::of(b"rustc-incremental-v2"));
        if let Some(mode) = incremental_mode {
            components.insert("compiler/incremental-mode".into(), mode);
        }
        if !self.scratch.is_empty() {
            components.insert(
                "output/private-scratch".into(),
                ContentId(typed_digest(b"native-private-scratch-v1\0", &self.scratch)?),
            );
        }
        if !self.working_inputs.is_empty() {
            let layers = self
                .working_inputs
                .iter()
                .map(|path| {
                    self.root
                        .recipe
                        .layers
                        .iter()
                        .find(|layer| layer.destination.as_ref() == Some(path))
                        .ok_or_else(|| anyhow::anyhow!("missing working layer"))
                })
                .collect::<Result<Vec<_>>>()?;
            components.insert(
                "output/working-inputs".into(),
                ContentId(typed_digest(b"native-working-inputs-v1\0", &layers)?),
            );
        }
        let trees = self.input_trees();
        for (mount, tree) in &self.mounts {
            components.insert(
                format!("mount/{}", mount.as_bytes().escape_ascii()),
                ContentId(tree.0),
            );
        }
        let mut required_outputs = BTreeMap::new();
        let mut optional_outputs = BTreeMap::new();
        for (name, output) in &self.outputs {
            components.insert(
                format!("output/path/{name}"),
                ContentId::of(output.path.as_bytes()),
            );
            if output.required {
                required_outputs.insert(name.clone(), output.kind);
            } else {
                optional_outputs.insert(name.clone(), output.kind);
            }
        }
        let output_identity = self.generated_output_identity();
        components.extend(output_identity.iter().map(|(name, id)| (name.clone(), *id)));
        let result_fingerprint =
            self.result_fingerprint(&components, incremental_mode, output_identity);
        Ok(ActionRequest {
            late_link: self.late_link.clone(),
            runtime_dependencies: self.runtime_dependencies,
            incremental: self.rust_incremental_identity()?,
            working_producer: self
                .working_producer
                .map(|action| crate::wire::WorkingProducer {
                    action,
                    roots: self.working_inputs.clone(),
                }),
            early_outputs: self.early_outputs.clone(),
            result_fingerprint,
            fingerprint: ActionFingerprint {
                schema: crate::result_identity::EXECUTION_SCHEMA.into(),
                components,
            },
            root: self.root.clone(),
            input_trees: trees,
            required_outputs,
            optional_outputs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TreeMetadata, TreeTimestamp};
    use anyhow::Context;

    fn spec() -> Result<ExecutionSpec> {
        Ok(ExecutionSpec {
            unkeyed_environment: std::collections::BTreeSet::new(),
            late_link: None,
            runtime_dependencies: crate::wire::RuntimeDependencies::Static,
            rust_argument_offset: None,
            early_outputs: std::collections::BTreeSet::new(),
            compiler_result: None,
            working_inputs: std::collections::BTreeSet::new(),
            working_producer: None,
            scratch: std::collections::BTreeSet::new(),
            platform: ContentId::of(b"platform"),
            root: ExecutionRoot {
                id: TreeId([1; 32]),
                recipe: TreeRecipe::union(
                    TreeMetadata {
                        mode: 0o755,
                        modified: TreeTimestamp {
                            seconds: 1,
                            nanoseconds: 0,
                        },
                    },
                    [TreeId([1; 32])],
                ),
            },
            mounts: BTreeMap::from([(BuildPath::new(b"/src".to_vec())?, TreeId([2; 32]))]),
            command: CommandSpec {
                address_space: crate::AddressSpaceLayout::Inherited,
                argv0: None,
                umask: 0o022,
                stdin: None,
                executable: BuildPath::new(b"/bin/tool".to_vec())?,
                arguments: vec![b"-c".to_vec(), vec![255]],
                cwd: BuildPath::new(b"/src".to_vec())?,
                environment: BTreeMap::from([(b"LANG".to_vec(), Vec::new())]),
            },
            outputs: BTreeMap::from([(
                "object".into(),
                OutputSpec {
                    path: BuildPath::new(b"/out/object.o".to_vec())?,
                    required: true,
                    kind: crate::OutputKind::File,
                },
            )]),
        })
    }

    #[test]
    fn execution_only_environment_changes_execution_but_not_cache_identity() -> Result<()> {
        use crate::wire::RuntimeDependencies;
        let mut first = spec()?;
        let epoch = b"SOURCE_DATE_EPOCH".to_vec();
        first.unkeyed_environment.insert(epoch.clone());
        first
            .command
            .environment
            .insert(epoch.clone(), b"1700000000".to_vec());
        let mut second = first.clone();
        second
            .command
            .environment
            .insert(epoch.clone(), b"1800000000".to_vec());
        let mut absent = second.clone();
        absent.command.environment.remove(&epoch);
        for semantic in [
            None,
            Some(CompilerResultIdentity {
                semantic: ContentId::of(b"same source"),
            }),
        ] {
            first.compiler_result = semantic;
            second.compiler_result = semantic;
            absent.compiler_result = semantic;
            let key = |spec: &ExecutionSpec| spec.action_request()?.action_fingerprint()?.key();
            assert_ne!(first.command, second.command);
            assert_ne!(first.command, absent.command);
            for runtime in [
                RuntimeDependencies::Static,
                RuntimeDependencies::Observe { max_attempts: 2 },
                RuntimeDependencies::Verified {
                    evidence: ContentId::of(b"selected files"),
                },
            ] {
                first.runtime_dependencies = runtime;
                second.runtime_dependencies = runtime;
                absent.runtime_dependencies = runtime;
                assert_eq!(key(&first)?, key(&second)?);
                assert_eq!(key(&first)?, key(&absent)?);
                let mut changed = second.clone();
                changed
                    .command
                    .environment
                    .insert(b"LANG".to_vec(), b"C".to_vec());
                // Static semantic actions delegate environment identity
                // to the compiler frontend; observed actions also bind context.
                if semantic.is_none() || runtime != RuntimeDependencies::Static {
                    assert_ne!(key(&first)?, key(&changed)?);
                }
                changed = second.clone();
                changed.unkeyed_environment.clear();
                assert_ne!(key(&second)?, key(&changed)?);
            }
        }
        Ok(())
    }

    #[test]
    fn discovery_budget_does_not_change_reusable_identity() -> Result<()> {
        let mut initial = spec()?;
        let control = BuildPath::new(b"/relay".to_vec())?;
        initial.scratch.insert(control.clone());
        initial.late_link = Some(crate::wire::LinkContinuation {
            control,
            relay_arguments: vec![b"relay".to_vec()],
            max_requests: 4,
        });
        initial.runtime_dependencies =
            crate::wire::RuntimeDependencies::Observe { max_attempts: 4 };
        let original = initial.action_request()?;
        let mut limited = initial.clone();
        limited.runtime_dependencies =
            crate::wire::RuntimeDependencies::Observe { max_attempts: 1 };
        limited
            .late_link
            .as_mut()
            .context("missing relay")?
            .max_requests = 1;
        let limited_request = limited.action_request()?;
        assert_eq!(
            original.action_fingerprint()?,
            limited_request.action_fingerprint()?
        );
        assert_ne!(
            original.declaration_digest()?,
            limited_request.declaration_digest()?
        );
        assert_eq!(limited.dependency_limits()?.runtime_attempts, 1);
        assert_eq!(limited.dependency_limits()?.links_per_attempt, 1);
        limited
            .late_link
            .as_mut()
            .context("missing relay")?
            .relay_arguments
            .push(b"changed".to_vec());
        assert_ne!(
            original.action_fingerprint()?,
            limited.action_request()?.action_fingerprint()?
        );
        Ok(())
    }

    #[test]
    fn live_link_output_contract_matches_exact_worker_action() -> Result<()> {
        let mut initial = spec()?;
        let control = BuildPath::new(b"/relay".to_vec())?;
        initial.scratch.insert(control.clone());
        initial.late_link = Some(crate::wire::LinkContinuation {
            control,
            relay_arguments: vec![b"relay".to_vec()],
            max_requests: 4,
        });
        initial.runtime_dependencies =
            crate::wire::RuntimeDependencies::Observe { max_attempts: 4 };
        let path = BuildPath::new(b"/reports/program.map".to_vec())?;
        let name = crate::wire::link_output_name(&path);
        let mut companions = BTreeMap::from([(
            name.clone(),
            OutputSpec {
                path,
                kind: OutputKind::File,
                required: true,
            },
        )]);
        let original = initial.action_request()?;
        let mut compact = original.clone();
        let mut previous = BTreeMap::new();
        for required in [true, false] {
            companions
                .get_mut(&name)
                .context("missing companion")?
                .required = required;
            compact.replace_link_outputs(&previous, &companions)?;
            let exact = initial.with_link_outputs(&companions)?.action_request()?;
            assert_eq!(compact, exact);
            assert_ne!(
                compact.action_fingerprint()?.key()?,
                original.action_fingerprint()?.key()?
            );
            previous.clone_from(&companions);
        }
        compact.replace_link_outputs(&previous, &BTreeMap::new())?;
        assert_eq!(compact, original);
        Ok(())
    }

    #[test]
    fn opaque_working_inputs_share_discovery_but_not_execution_identity() -> Result<()> {
        let mut a = spec()?;
        a.runtime_dependencies = crate::wire::RuntimeDependencies::Observe { max_attempts: 4 };
        a.scratch.insert(BuildPath::new(b"/work".to_vec())?);
        let placement = TreePath::new(b"work".to_vec())?;
        a.working_inputs.insert(placement.clone());
        a.working_producer = Some(crate::ActionKey([8; 32]));
        a.root.recipe.layers.push(crate::TreeLayer {
            tree: TreeId([3; 32]),
            kind: crate::TreeLayerKind::Immutable,
            source: None,
            destination: Some(placement),
        });
        let mut b = a.clone();
        b.root.id = TreeId([4; 32]);
        b.root.recipe.layers[1].tree = TreeId([5; 32]);
        let request_a = a.action_request()?;
        let request_b = b.action_request()?;
        let key = |spec: &ExecutionSpec| spec.action_request()?.action_fingerprint()?.key();
        assert_eq!(key(&a)?, key(&b)?);
        assert_ne!(
            request_a.declaration_digest()?,
            request_b.declaration_digest()?
        );
        let mut changed = b.clone();
        changed.working_producer = Some(crate::ActionKey([9; 32]));
        assert_ne!(key(&a)?, key(&changed)?);
        changed = b.clone();
        changed.root.recipe.layers[0].tree = TreeId([6; 32]);
        changed.root.id = TreeId([7; 32]);
        assert_eq!(key(&a)?, key(&changed)?);
        assert_ne!(
            request_a.declaration_digest()?,
            changed.action_request()?.declaration_digest()?
        );
        changed = b.clone();
        changed
            .command
            .arguments
            .push(b"--changed-link-option".to_vec());
        assert_ne!(key(&a)?, key(&changed)?);
        let evidence = Some(ContentId::of(b"validated external observations"));
        a.resolve_dependencies(evidence)?;
        b.resolve_dependencies(evidence)?;
        // A replay of the same original coherent working tree and same
        // observed external closure must select the same completed result
        // even when an unrelated declared tree was changed.
        let mut external = a.clone();
        external.root.recipe.layers[0].tree = TreeId([6; 32]);
        external.root.id = TreeId([7; 32]);
        assert_eq!(key(&a)?, key(&external)?);
        external.runtime_dependencies = crate::wire::RuntimeDependencies::Verified {
            evidence: ContentId::of(b"changed observed external dependency"),
        };
        assert_ne!(key(&a)?, key(&external)?);
        assert_ne!(key(&a)?, key(&b)?);
        Ok(())
    }

    #[test]
    fn incremental_split_link_versions_the_generated_result_contract() -> Result<()> {
        let mut action = spec()?;
        action.command.executable = BuildPath::new(b"/bin/rustc".to_vec())?;
        action.rust_argument_offset = Some(0);
        action.command.arguments = vec![
            crate::RUST_INCREMENTAL_ARGUMENT.as_bytes().to_vec(),
            b"-Z".to_vec(),
            b"no-link".to_vec(),
            b"input.rs".to_vec(),
        ];
        action.compiler_result = Some(CompilerResultIdentity {
            semantic: ContentId::of(b"compiler semantic inputs"),
        });
        let output = action.outputs.get_mut("object").context("test output")?;
        output.kind = OutputKind::GeneratedTree;
        let split = action.action_request()?;
        let key = "output/rust-link-opaque";
        assert!(split.fingerprint.components.contains_key(key));
        assert!(split.action_fingerprint()?.components.contains_key(key));
        let mut legacy = split.clone();
        legacy.fingerprint.components.remove(key);
        legacy
            .result_fingerprint
            .as_mut()
            .context("result fingerprint")?
            .components
            .remove(key);
        assert_ne!(
            split.action_fingerprint()?.key()?,
            legacy.action_fingerprint()?.key()?
        );
        action.command.arguments[2] = b"link-only".to_vec();
        let link = action.action_request()?;
        assert!(!link.fingerprint.components.contains_key(key));
        assert!(!link.action_fingerprint()?.components.contains_key(key));
        Ok(())
    }

    #[test]
    fn incremental_family_shares_seeds_not_exact_results() -> Result<()> {
        let mut action = spec()?;
        action.command.executable = BuildPath::new(b"/bin/rustc".to_vec())?;
        action.command.arguments = vec![b"--extern".to_vec(), b"dependency=/deps/a.rlib".to_vec()];
        action.compiler_result = Some(CompilerResultIdentity {
            semantic: ContentId::of(b"first"),
        });
        let cold = action.action_request()?.action_fingerprint()?;
        action
            .command
            .arguments
            .insert(0, crate::RUST_INCREMENTAL_ARGUMENT.as_bytes().to_vec());
        let family = action
            .rust_incremental_family()?
            .context("missing family")?;
        let first = action.action_request()?.action_fingerprint()?;
        assert_ne!(cold, first);
        action.command.arguments[2] = b"dependency=/deps/b.rlib".to_vec();
        action.root.id = TreeId([9; 32]);
        action.compiler_result = Some(CompilerResultIdentity {
            semantic: ContentId::of(b"second"),
        });
        assert_eq!(action.rust_incremental_family()?, Some(family));
        assert_ne!(first, action.action_request()?.action_fingerprint()?);
        action.command.arguments[2] = b"other=/deps/b.rlib".to_vec();
        assert_ne!(action.rust_incremental_family()?, Some(family));
        action.command.arguments[2] = b"dependency=/deps/b.rlib".to_vec();
        let before_toolchain_update = action.rust_incremental_identity()?;
        action.root.recipe.layers[0].tree = TreeId([8; 32]);
        assert_eq!(action.rust_incremental_family()?, Some(family));
        assert_ne!(action.rust_incremental_identity()?, before_toolchain_update);
        Ok(())
    }

    #[test]
    fn incremental_sessions_require_the_same_dependency_contract() -> Result<()> {
        use crate::wire::RuntimeDependencies;
        let mut action = spec()?;
        action.command.executable = BuildPath::new(b"/bin/rustc".to_vec())?;
        action
            .command
            .arguments
            .insert(0, crate::RUST_INCREMENTAL_ARGUMENT.as_bytes().to_vec());
        let ordinary = action
            .rust_incremental_identity()?
            .context("static session")?;
        action.runtime_dependencies = RuntimeDependencies::Observe { max_attempts: 2 };
        let observed = action
            .rust_incremental_identity()?
            .context("observed session")?;
        assert_eq!(ordinary.family(), observed.family());
        assert_ne!(ordinary, observed);
        action.resolve_dependencies(Some(ContentId::of(b"verified closure")))?;
        assert_eq!(action.rust_incremental_identity()?, Some(observed));
        Ok(())
    }

    #[test]
    fn incremental_family_accepts_native_clippy_driver() -> Result<()> {
        let mut action = spec()?;
        action
            .command
            .arguments
            .insert(0, crate::RUST_INCREMENTAL_ARGUMENT.as_bytes().to_vec());
        action.command.executable = BuildPath::new(b"/rust/bin/clippy-driver".to_vec())?;
        let stock = action
            .rust_incremental_identity()?
            .context("stock Clippy family")?;
        action.command.executable = BuildPath::new(b"/rust/bin/sccache-clippy-driver".to_vec())?;
        let native = action
            .rust_incremental_identity()?
            .context("native Clippy family")?;
        assert_ne!(stock.family, native.family);
        action.command.arguments.extend([
            b"--sccache-clippy-metadata".to_vec(),
            b"/build/clippy-inputs/first.json".to_vec(),
        ]);
        let previous = action
            .rust_incremental_identity()?
            .context("native Clippy input")?;
        let previous_action = action.action_request()?.action_fingerprint()?;
        *action
            .command
            .arguments
            .last_mut()
            .context("missing Clippy input")? = b"/build/clippy-inputs/second.json".to_vec();
        let successor = action
            .rust_incremental_identity()?
            .context("updated Clippy input")?;
        assert_eq!(previous.family, successor.family);
        assert_ne!(previous.disambiguator, successor.disambiguator);
        assert_ne!(
            previous_action,
            action.action_request()?.action_fingerprint()?
        );
        Ok(())
    }

    #[test]
    fn incremental_family_supersedes_versioned_crate_and_generated_artifacts() -> Result<()> {
        let version = |version: &str, dir: &str, metadata: &str| -> Result<ExecutionSpec> {
            let mut action = spec()?;
            action.command.executable = BuildPath::new(b"/bin/rustc".to_vec())?;
            action.command.cwd = BuildPath::new(dir.as_bytes().to_vec())?;
            action.command.arguments = vec![
                crate::RUST_INCREMENTAL_ARGUMENT.as_bytes().to_vec(),
                b"--crate-name=widget".to_vec(),
                b"--crate-type=rlib".to_vec(),
                format!("-Cmetadata={metadata}").into_bytes(),
                b"-C".to_vec(),
                format!("extra-filename=-{metadata}").into_bytes(),
                format!("{dir}/src/lib.rs").into_bytes(),
                format!("--extern=dep=/target/libdep-{version}.rlib").into_bytes(),
                format!("--emit=metadata=/target/libwidget-{metadata}.rmeta").into_bytes(),
                format!("-Lnative=/target/build/native-{version}/out").into_bytes(),
                format!("--remap-path-prefix={dir}=.").into_bytes(),
            ];
            action.command.environment = BTreeMap::from([
                (b"CARGO_PKG_NAME".to_vec(), b"widget".to_vec()),
                (b"CARGO_PKG_VERSION".to_vec(), version.as_bytes().to_vec()),
                (b"CARGO_MANIFEST_DIR".to_vec(), dir.as_bytes().to_vec()),
                (
                    b"CARGO_MANIFEST_PATH".to_vec(),
                    format!("{dir}/Cargo.toml").into_bytes(),
                ),
                (
                    b"OUT_DIR".to_vec(),
                    format!("/target/build/widget-{metadata}/out").into_bytes(),
                ),
                (
                    b"DEP_NATIVE_ROOT".to_vec(),
                    format!("/target/native-{version}").into_bytes(),
                ),
            ]);
            Ok(action)
        };
        let local = version("1.0.0", "/build", "stable")?;
        let bumped = version("1.1.0", "/build", "stable")?;
        assert_eq!(
            local.rust_incremental_identity()?,
            bumped.rust_incremental_identity()?
        );
        assert_ne!(
            local.action_request()?.action_fingerprint()?,
            bumped.action_request()?.action_fingerprint()?
        );
        for (old, new) in [
            (
                "/cargo/registry/src/index/widget-1.0.0",
                "/cargo/registry/src/index/widget-1.1.0",
            ),
            (
                "/cargo/git/checkouts/widget-repo/abcdef1/member",
                "/cargo/git/checkouts/widget-repo/abcdef2/member",
            ),
        ] {
            let a = version("1.0.0", old, "first")?;
            let b = version("1.1.0", new, "second")?;
            let a_identity = a.rust_incremental_identity()?.context("missing family")?;
            let b_identity = b.rust_incremental_identity()?.context("missing family")?;
            assert_eq!(a_identity.family, b_identity.family);
            assert_ne!(a_identity.disambiguator, b_identity.disambiguator);
            assert_ne!(
                a.action_request()?.action_fingerprint()?,
                b.action_request()?.action_fingerprint()?
            );
        }
        let other = version("1.0.0", "/build/sibling", "stable")?;
        assert_ne!(
            local.rust_incremental_family()?,
            other.rust_incremental_family()?
        );
        let mut other = local.clone();
        other.command.arguments[2] = b"--crate-type=bin".to_vec();
        assert_ne!(
            local.rust_incremental_family()?,
            other.rust_incremental_family()?
        );
        Ok(())
    }

    const fn result_file(blob: BlobRef) -> Artifact {
        Artifact::File {
            blob,
            mode: Some(0o644),
        }
    }

    fn result_tree_spec() -> Result<ExecutionSpec> {
        let mut action = spec()?;
        action.outputs.insert(
            "tree".into(),
            OutputSpec {
                path: BuildPath::new(b"/out/tree".to_vec())?,
                required: false,
                kind: OutputKind::GeneratedTree,
            },
        );
        action.outputs.insert(
            "optional".into(),
            OutputSpec {
                path: BuildPath::new(b"/out/optional".to_vec())?,
                required: false,
                kind: OutputKind::File,
            },
        );
        Ok(action)
    }

    fn result_blob(bytes: &[u8]) -> Result<BlobRef> {
        Ok(BlobRef {
            id: ContentId::of(bytes),
            size: u64::try_from(bytes.len())?,
        })
    }

    fn result_fixture() -> Result<ResultManifest> {
        let object = result_blob(b"obj")?;
        Ok(ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([
                ("object".into(), result_file(object)),
                (
                    "tree".into(),
                    Artifact::GeneratedTree(TreeManifest {
                        root: TreeMetadata::COMPILER_DIRECTORY,
                        entries: BTreeMap::from([
                            (
                                TreePath::new(b"private".to_vec())?,
                                crate::TreeEntry::File {
                                    blob: result_blob(b"private")?,
                                    metadata: TreeMetadata::compiler_file(0o644),
                                },
                            ),
                            (
                                TreePath::new(b"shared".to_vec())?,
                                crate::TreeEntry::File {
                                    blob: object,
                                    metadata: TreeMetadata::compiler_file(0o644),
                                },
                            ),
                        ]),
                    }),
                ),
            ]),
            stdout: None,
            stderr: Some(result_blob(b"diagnostic")?),
        })
    }

    #[test]
    fn result_selection_matches_wire_contract() -> Result<()> {
        let action = result_tree_spec()?;
        let mut result = result_fixture()?;
        let object = result_blob(b"obj")?;
        let diagnostic = result_blob(b"diagnostic")?;
        let wire = action.action_request()?;
        wire.validate_result(&result)?;
        let selected = BTreeSet::from(["object".into(), "optional".into()]);
        assert_eq!(action.validate_result(&result, None)?, result.blobs()?);
        assert_eq!(
            action.validate_result(&result, Some(&selected))?,
            BTreeMap::from([(object.id, object.size), (diagnostic.id, diagnostic.size)])
        );
        assert_eq!(
            action.validate_result(&result, Some(&BTreeSet::new()))?,
            BTreeMap::from([(diagnostic.id, diagnostic.size)])
        );
        assert!(
            action
                .validate_result(&result, Some(&BTreeSet::from(["unknown".into()])))
                .is_err()
        );
        result.outputs.remove("object");
        assert!(
            action
                .validate_result(&result, Some(&BTreeSet::new()))
                .is_err()
        );
        assert!(wire.validate_result(&result).is_err());
        result.outputs.insert(
            "object".into(),
            Artifact::AppendFile {
                blob: object,
                mode: None,
            },
        );
        assert!(action.validate_result(&result, None).is_err());
        assert!(wire.validate_result(&result).is_err());
        result.outputs.insert("object".into(), result_file(object));
        result.outputs.insert("unknown".into(), result_file(object));
        assert!(action.validate_result(&result, None).is_err());
        assert!(wire.validate_result(&result).is_err());
        Ok(())
    }

    #[test]
    fn result_selection_rejects_invalid_unselected_artifacts() -> Result<()> {
        let action = result_tree_spec()?;
        let mut result = result_fixture()?;
        let selected = BTreeSet::from(["object".into()]);
        let object = result_blob(b"obj")?;
        let private = result_blob(b"private")?;
        let metadata = TreeMetadata::compiler_file(0o644);
        let path = TreePath::new(b"private".to_vec())?;
        let Some(Artifact::GeneratedTree(tree)) = result.outputs.get_mut("tree") else {
            anyhow::bail!("missing fixture tree");
        };
        // Isolate a cross-output conflict: the unselected tree is valid alone.
        tree.entries.remove(&TreePath::new(b"shared".to_vec())?);
        tree.entries.insert(
            path.clone(),
            crate::TreeEntry::File {
                blob: BlobRef { size: 4, ..object },
                metadata,
            },
        );
        tree.validate()?;
        assert!(action.validate_result(&result, Some(&selected)).is_err());
        let Some(Artifact::GeneratedTree(tree)) = result.outputs.get_mut("tree") else {
            anyhow::bail!("missing fixture tree");
        };
        tree.entries.insert(
            path.clone(),
            crate::TreeEntry::Hardlink(TreePath::new(b"absent".to_vec())?),
        );
        assert!(action.validate_result(&result, Some(&selected)).is_err());
        let Some(Artifact::GeneratedTree(tree)) = result.outputs.get_mut("tree") else {
            anyhow::bail!("missing fixture tree");
        };
        tree.entries.insert(
            path,
            crate::TreeEntry::File {
                blob: private,
                metadata,
            },
        );
        // Two unselected artifacts must also agree with each other.
        result.outputs.insert(
            "optional".into(),
            result_file(BlobRef { size: 8, ..private }),
        );
        assert!(action.validate_result(&result, Some(&selected)).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "controlled result metadata validation benchmark"]
    fn result_delivery_validation_benchmark() -> Result<()> {
        use std::{hint::black_box, time::Instant};

        let mut action = result_tree_spec()?;
        for index in 0..250 {
            action.command.arguments.push(
                format!("--extern dep{index}=/path/to/target/libdep{index}.rlib").into_bytes(),
            );
        }
        for index in 0..100 {
            action
                .command
                .environment
                .insert(format!("VARIABLE_{index}").into_bytes(), vec![b'x'; 200]);
        }
        let blob = BlobRef {
            id: ContentId::of(b"obj"),
            size: 3,
        };
        let mut entries = BTreeMap::new();
        for index in 0..10_000 {
            let name = format!("object-{index:06}");
            entries.insert(
                TreePath::new(name.as_bytes().to_vec())?,
                crate::TreeEntry::File {
                    blob: BlobRef {
                        id: ContentId::of(name.as_bytes()),
                        size: 1024,
                    },
                    metadata: TreeMetadata::compiler_file(0o644),
                },
            );
        }
        let result = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([
                ("object".into(), result_file(blob)),
                (
                    "tree".into(),
                    Artifact::GeneratedTree(TreeManifest {
                        root: TreeMetadata::COMPILER_DIRECTORY,
                        entries,
                    }),
                ),
            ]),
            stdout: None,
            stderr: Some(blob),
        };
        for selected in [
            BTreeSet::from(["object".into(), "tree".into()]),
            BTreeSet::from(["object".into()]),
        ] {
            let old = || -> Result<_> {
                action.action_request()?.validate_result(&result)?;
                let blobs = result.selected_blobs(&selected)?;
                action.action_request()?.validate_result(&result)?;
                Ok(blobs)
            };
            let new = || action.validate_result(&result, Some(&selected));
            assert_eq!(old()?, new()?);
            let start = Instant::now();
            for _ in 0..8 {
                black_box(old()?);
            }
            let old_time = start.elapsed() / 8;
            let start = Instant::now();
            for _ in 0..8 {
                black_box(new()?);
            }
            let new_time = start.elapsed() / 8;
            println!(
                "{} selected outputs: previous {old_time:?}, single validation {new_time:?}",
                selected.len()
            );
        }
        Ok(())
    }

    #[test]
    fn stdin_is_an_independent_declared_input_and_changes_both_keys() -> Result<()> {
        for semantic in [
            None,
            Some(CompilerResultIdentity {
                semantic: ContentId::of(b"compiler"),
            }),
        ] {
            let mut action = spec()?;
            action.compiler_result = semantic;
            let key = |spec: &ExecutionSpec| spec.action_request()?.action_fingerprint()?.key();
            let original = key(&action)?;
            let tree = TreeId([9; 32]);
            action.command.stdin = Some(CommandInput {
                tree,
                blob: BlobRef {
                    id: ContentId::of(b""),
                    size: 0,
                },
            });
            assert!(action.input_trees().contains(&tree));
            let empty = key(&action)?;
            assert_ne!(original, empty);
            action.command.stdin.as_mut().unwrap().blob = BlobRef {
                id: ContentId::of(b"hello"),
                size: 5,
            };
            assert_ne!(empty, key(&action)?);
        }
        Ok(())
    }

    #[test]
    fn private_scratch_is_keyed_and_not_an_output() -> Result<()> {
        let base = spec()?;
        let mut scratch = base.clone();
        scratch
            .scratch
            .insert(BuildPath::new(b"/tmp/build".to_vec())?);
        let request = scratch.action_request()?;
        assert_eq!(
            request.required_outputs,
            base.action_request()?.required_outputs
        );
        assert_ne!(
            request.action_fingerprint()?.key()?,
            base.action_request()?.action_fingerprint()?.key()?
        );
        scratch
            .scratch
            .insert(BuildPath::new(b"/src/nested".to_vec())?);
        assert!(scratch.validate().is_err());
        Ok(())
    }

    #[test]
    fn address_space_policy_separates_exact_and_compiler_result_keys() -> Result<()> {
        for semantic in [
            None,
            Some(CompilerResultIdentity {
                semantic: ContentId::of(b"qualified compiler inputs"),
            }),
        ] {
            let mut inherited = spec()?;
            inherited.compiler_result = semantic;
            let mut fixed = inherited.clone();
            fixed.command.address_space = AddressSpaceLayout::NonRandomized;
            let request = |spec: &ExecutionSpec| spec.action_request()?.action_fingerprint()?.key();
            assert_ne!(request(&inherited)?, request(&fixed)?);
            assert_ne!(
                inherited.command.input_components()?,
                fixed.command.input_components()?
            );
        }
        Ok(())
    }

    #[test]
    fn exact_execution_declaration_controls_the_key() -> Result<()> {
        let original = spec()?;
        let key = |spec: &ExecutionSpec| spec.action_request()?.action_fingerprint()?.key();
        let first = key(&original)?;
        let mut changed = original.clone();
        changed.command.umask = 0o077;
        assert_ne!(first, key(&changed)?);
        changed.command.umask = 0o1000;
        assert!(changed.validate().is_err());
        changed = original.clone();
        changed.command.environment.clear();
        assert_ne!(first, key(&changed)?);
        changed = original.clone();
        changed.root.id = TreeId([3; 32]);
        assert_ne!(first, key(&changed)?);
        changed = original.clone();
        changed.root.recipe.layers.push(crate::TreeLayer {
            kind: crate::TreeLayerKind::Immutable,
            tree: TreeId([4; 32]),
            source: None,
            destination: Some(TreePath::new(b"layer".to_vec())?),
        });
        assert_eq!(first, key(&changed)?);
        assert!(
            changed
                .action_request()?
                .input_trees
                .contains(&TreeId([4; 32]))
        );

        changed = original.clone();
        changed.platform = ContentId::of(b"other platform");
        assert_ne!(first, key(&changed)?);
        changed = original.clone();
        changed
            .outputs
            .get_mut("object")
            .context("test output")?
            .required = false;
        assert_ne!(first, key(&changed)?);
        changed = original.clone();
        changed
            .outputs
            .get_mut("object")
            .context("test output")?
            .kind = OutputKind::Tree;
        assert_ne!(first, key(&changed)?);
        changed = original;
        changed.mounts.clear();
        changed
            .mounts
            .insert(BuildPath::new(b"/other".to_vec())?, TreeId([2; 32]));
        assert_ne!(first, key(&changed)?);
        Ok(())
    }

    #[test]
    fn discovery_resolution_requires_the_same_approval_on_both_boundaries() -> Result<()> {
        use crate::wire::RuntimeDependencies;
        let evidence = ContentId::of(b"approved namespace");
        for (runtime, approval, accepted) in [
            (RuntimeDependencies::Static, None, false),
            (RuntimeDependencies::Static, Some(evidence), false),
            (
                RuntimeDependencies::Observe { max_attempts: 2 },
                None,
                false,
            ),
            (
                RuntimeDependencies::Observe { max_attempts: 2 },
                Some(evidence),
                true,
            ),
        ] {
            let mut action = spec()?;
            action.runtime_dependencies = runtime;
            let request = action.action_request()?;
            let resolved = request.resolved_dependencies(approval);
            assert_eq!(action.resolve_dependencies(approval).is_ok(), accepted);
            assert_eq!(resolved.is_ok(), accepted);
            if accepted {
                assert_eq!(
                    action.runtime_dependencies,
                    RuntimeDependencies::Verified { evidence }
                );
                assert_eq!(resolved?.runtime_dependencies, action.runtime_dependencies);
                assert!(!action.discovers_dependencies());
            }
        }
        Ok(())
    }

    #[test]
    fn exact_observed_result_identity_is_independent_of_unconsumed_root_bytes() -> Result<()> {
        use crate::wire::RuntimeDependencies;
        let mut initial = spec()?;
        initial.runtime_dependencies = RuntimeDependencies::Observe { max_attempts: 16 };
        let key = |spec: &ExecutionSpec| spec.action_request()?.action_fingerprint()?.key();
        let mut second = initial.clone();
        second.root.id = TreeId([9; 32]);
        second.root.recipe.layers[0].tree = TreeId([12; 32]);
        // Different speculative roots must consult the same discovery
        // history. Their exact worker declarations still differ.
        assert_eq!(key(&initial)?, key(&second)?);
        assert_ne!(
            initial.action_request()?.declaration_digest()?,
            second.action_request()?.declaration_digest()?
        );
        let evidence = ContentId::of(b"same verified namespace");
        initial.resolve_dependencies(Some(evidence))?;
        second.resolve_dependencies(Some(evidence))?;
        assert_eq!(key(&initial)?, key(&second)?);
        second.command.arguments.push(b"different".to_vec());
        assert_ne!(key(&initial)?, key(&second)?);
        second = initial.clone();
        second.runtime_dependencies = RuntimeDependencies::Verified {
            evidence: ContentId::of(b"changed namespace"),
        };
        assert_ne!(key(&initial)?, key(&second)?);
        Ok(())
    }

    #[test]
    fn observed_semantic_identity_requires_matching_execution_context_and_evidence() -> Result<()> {
        use crate::wire::RuntimeDependencies;
        let mut original = spec()?;
        original.compiler_result = Some(CompilerResultIdentity {
            semantic: ContentId::of(b"selected inputs"),
        });
        original.runtime_dependencies = RuntimeDependencies::Observe { max_attempts: 16 };
        let key = |spec: &ExecutionSpec| spec.action_request()?.action_fingerprint()?.key();
        let initial = key(&original)?;
        let mut changed = original.clone();
        changed.root.id = TreeId([9; 32]);
        changed.root.recipe.layers[0].tree = TreeId([12; 32]);
        assert_eq!(initial, key(&changed)?);
        changed.command.arguments.push(b"different".to_vec());
        assert_ne!(initial, key(&changed)?);
        changed = original.clone();
        changed
            .command
            .environment
            .insert(b"LANG".to_vec(), b"C".to_vec());
        assert_ne!(initial, key(&changed)?);
        let mut first = original.clone();
        first.resolve_dependencies(Some(ContentId::of(b"observed dependencies")))?;
        let mut second = original;
        second.resolve_dependencies(Some(ContentId::of(b"changed dependencies")))?;
        assert_ne!(initial, key(&first)?);
        assert_ne!(key(&first)?, key(&second)?);
        Ok(())
    }

    #[test]
    fn compiler_result_identity_is_independent_of_exact_execution() -> Result<()> {
        let mut original = spec()?;
        original.mounts.clear();
        let identity = CompilerResultIdentity {
            semantic: ContentId::of(b"compiler semantic inputs"),
        };
        original.compiler_result = Some(identity);
        let request = original.action_request()?;
        let key = request.action_fingerprint()?.key()?;
        let mut changed = original.clone();
        changed
            .command
            .environment
            .insert(b"CI_RUN_ID".to_vec(), b"new".to_vec());
        changed.command.cwd = BuildPath::new(b"/different-checkout".to_vec())?;
        changed.command.umask = 0o077;
        changed.platform = ContentId::of(b"different execution platform");
        changed.root.id = TreeId([9; 32]);
        changed.root.recipe.layers[0].tree = TreeId([12; 32]);
        changed
            .outputs
            .get_mut("object")
            .context("test output")?
            .path = BuildPath::new(b"/different/output".to_vec())?;
        let changed_request = changed.action_request()?;
        assert_ne!(request, changed_request);
        assert_eq!(key, changed_request.action_fingerprint()?.key()?);
        assert_eq!(
            request
                .action_fingerprint()?
                .components
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec![
                "compiler/semantic",
                "execution/logical-filesystem",
                "native/output-contract"
            ]
        );
        // A generated tree may embed its logical output directory.
        let mut generated = original.clone();
        generated
            .outputs
            .get_mut("object")
            .context("test output")?
            .kind = OutputKind::GeneratedTree;
        let generated_key = generated.action_request()?.action_fingerprint()?.key()?;
        generated
            .outputs
            .get_mut("object")
            .context("test output")?
            .path = BuildPath::new(b"/different/generated".to_vec())?;
        assert_ne!(
            generated_key,
            generated.action_request()?.action_fingerprint()?.key()?
        );
        changed.compiler_result = Some(CompilerResultIdentity {
            semantic: ContentId::of(b"changed input"),
        });
        assert_ne!(key, changed.action_request()?.action_fingerprint()?.key()?);
        changed.compiler_result = Some(identity);
        changed
            .outputs
            .get_mut("object")
            .context("test output")?
            .required = false;
        assert_ne!(key, changed.action_request()?.action_fingerprint()?.key()?);
        Ok(())
    }

    #[test]
    fn composed_filesystem_identity_is_independent_of_transport_layout() -> Result<()> {
        use crate::{BlobRef, TreeEntry};
        let mut action = spec()?;
        let metadata = action.root.recipe.directories;
        let path = TreePath::new(b"file".to_vec())?;
        let file = TreeManifest {
            root: metadata,
            entries: BTreeMap::from([(
                path.clone(),
                TreeEntry::File {
                    blob: BlobRef {
                        id: ContentId::of(b"contents"),
                        size: 8,
                    },
                    metadata,
                },
            )]),
        };
        let empty = TreeManifest {
            root: metadata,
            entries: BTreeMap::new(),
        };
        let file_id = file.id()?;
        let empty_id = empty.id()?;
        let packages = BTreeMap::from([(file_id, &file), (empty_id, &empty)]);
        let key = |spec: &ExecutionSpec| spec.action_request()?.action_fingerprint()?.key();
        action.root = ExecutionRoot::resolve(TreeRecipe::union(metadata, [file_id]), &packages)?;
        let original = key(&action)?;
        action.root =
            ExecutionRoot::resolve(TreeRecipe::union(metadata, [empty_id, file_id]), &packages)?;
        assert_eq!(key(&action)?, original);
        action.root =
            ExecutionRoot::resolve(TreeRecipe::union(metadata, [file_id, empty_id]), &packages)?;
        assert_eq!(key(&action)?, original);

        let mut modified = file.clone();
        let TreeEntry::File { metadata, .. } =
            modified.entries.get_mut(&path).context("missing file")?
        else {
            anyhow::bail!("not a file");
        };
        metadata.mode = 0o644;
        let changed_id = modified.id()?;
        action.root = ExecutionRoot::resolve(
            TreeRecipe::union(action.root.recipe.directories, [changed_id]),
            &BTreeMap::from([(changed_id, &modified)]),
        )?;
        assert_ne!(key(&action)?, original);
        Ok(())
    }

    #[test]
    fn rejects_noncanonical_paths_and_aliasing_outputs() -> Result<()> {
        for path in [
            b"relative".as_slice(),
            b"/../file",
            b"/a//b",
            b"/a/.",
            b"/a/",
            b"/a\0b",
        ] {
            assert!(BuildPath::new(path.to_vec()).is_err());
            let raw = sccache_binary_codec::encoding().encode(&path.to_vec())?;
            assert!(
                sccache_binary_codec::encoding()
                    .decode::<BuildPath>(&raw)
                    .is_err()
            );
        }
        for valid in [b"/".as_slice(), b"/ordinary/path", b"/non-utf8/\xff"] {
            let path = BuildPath::new(valid.to_vec())?;
            let encoded = sccache_binary_codec::encoding().encode(&path)?;
            assert_eq!(
                encoded,
                sccache_binary_codec::encoding().encode(&valid.to_vec())?
            );
            assert_eq!(
                sccache_binary_codec::encoding().decode::<BuildPath>(&encoded)?,
                path
            );
        }
        let mut invalid = spec()?;
        invalid
            .mounts
            .insert(BuildPath::new(b"/src/nested".to_vec())?, TreeId([3; 32]));
        assert!(invalid.action_request().is_err());
        invalid = spec()?;
        invalid
            .mounts
            .insert(BuildPath::new(b"/tmp/nested".to_vec())?, TreeId([3; 32]));
        assert!(invalid.action_request().is_err());
        invalid = spec()?;
        invalid.outputs.insert(
            "other".into(),
            OutputSpec {
                path: BuildPath::new(b"/out/object.o/nested".to_vec())?,
                required: false,
                kind: crate::OutputKind::File,
            },
        );
        assert!(invalid.action_request().is_err());
        invalid = spec()?;
        invalid.command.executable = BuildPath(b"/bin/../tool".to_vec());
        assert!(invalid.action_request().is_err());
        Ok(())
    }
}
