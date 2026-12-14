//! Lower an explicit native Rust frontend action without executing a local
//! dependency-discovery compilation. Source and prerequisite artifacts are
//! declared before admission.

use super::ArgData::{LinkPath, OutDir, OutputFile};
use super::{
    ArgData, ArgLinkPath, Argument, ArtifactDescriptor, CanonicalRustPaths, Context, HashResult,
    IncrementalMode, NativeEligibility, Result, RustCompilation, RustDelivery, RustHasher,
    RustLinkMode, operands,
};
use crate::build_runtime::{CompilerPlanRequest, ContentId};
use std::{
    collections::{BTreeSet, HashMap},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

impl RustHasher {
    #[expect(
        clippy::too_many_arguments,
        reason = "lower the already resolved compiler invocation and graph declaration together"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "lower one complete typed compiler action"
    )]
    pub(super) fn lower_planned(
        &self,
        (plan, native): (
            &CompilerPlanRequest,
            &super::super::native::NativePreparation,
        ),
        cwd: PathBuf,
        env_vars: Vec<(OsString, OsString)>,
        target: String,
        mut arguments: Vec<Argument<ArgData>>,
        mut canonical_paths: Option<CanonicalRustPaths>,
        target_spec: Option<PathBuf>,
        builtin_target: Option<super::super::rust_target::LinkTargetSpec>,
        dlltool: Option<super::super::rust_dlltool::DlltoolPlan>,
        clippy_policy: Option<super::super::clippy_policy::ClippyPolicy>,
        external_linkers: usize,
    ) -> Result<HashResult> {
        // Registry files are supplied by the retained immutable tree. Mutable
        // source roots must be captured before the worker executes anything.
        let mut inputs = plan
            .artifacts
            .iter()
            .map(|p| p.as_path().to_owned())
            .collect::<BTreeSet<_>>();
        inputs.extend(target_spec);
        let mut observed_dirs = Vec::new();
        if let Some(metadata) = &plan.cargo_metadata {
            anyhow::ensure!(
                super::is_clippy_driver(&self.executable),
                "Cargo metadata supplied to non-Clippy action"
            );
            inputs.extend(metadata.files.iter().map(|p| p.as_path().to_owned()));
            observed_dirs.extend(metadata.directories.iter().map(|p| p.as_path().to_owned()));
            observed_dirs.push(metadata.cargo_home.as_path().to_owned());
        }

        for argument in &arguments {
            if matches!(
                argument.get_data(),
                Some(OutDir(_) | OutputFile(_) | LinkPath(_))
            ) {
                continue;
            }
            let mut operand = argument.clone();
            operands::map_paths(&mut operand, |role, path| {
                if role != operands::Role::Prefix {
                    inputs.insert(cwd.join(path));
                }
                Some(path.to_owned())
            })
            .context("invalid planned Rust operand")?;
        }
        let clippy_policy_dirs = clippy_policy.map_or_else(Vec::new, |policy| {
            inputs.extend(policy.files);
            policy.directories
        });
        let mut incremental_auxiliary_inputs = BTreeSet::new();
        let declarations = super::cargo_manifest_input(&env_vars, &cwd)
            .as_deref()
            .map(super::cargo_manifest_declared_inputs)
            .transpose()?
            .unwrap_or_default();
        for path in declarations.files {
            if plan.registry.is_none() || !path.starts_with(plan.source.as_path()) {
                incremental_auxiliary_inputs.insert(path.clone());
                inputs.insert(path);
            }
        }
        if plan.registry.is_some() {
            inputs.retain(|p| !p.starts_with(plan.source.as_path()));
        } else {
            let (source_files, directories) = declared_source_tree(plan, &cwd, &env_vars)?;
            inputs.extend(source_files);
            observed_dirs.extend(directories);
        }
        if let Some(generated) = &plan.generated {
            inputs.remove(generated.as_path());
            for entry in walkdir::WalkDir::new(generated.as_path()).follow_links(true) {
                let entry = entry?;
                if entry.file_type().is_dir() {
                    observed_dirs.push(entry.into_path());
                } else if entry.file_type().is_file() {
                    inputs.insert(entry.into_path());
                }
            }
        }
        let capture = super::planned_source::capture_shared_sources(
            &mut inputs,
            &env_vars,
            native,
            &self.parsed_args.crate_name,
        )?;
        let generated_files = capture.bytes;
        let mut env_dep_names = capture
            .environment
            .literal
            .into_iter()
            .chain(plan.environment_inputs.iter().cloned())
            .map(|name| {
                use std::os::unix::ffi::OsStringExt as _;
                OsString::from_vec(name)
            })
            .collect::<std::collections::HashSet<_>>();
        env_dep_names.extend(declarations.environment);
        if let Some(paths) = canonical_paths.as_mut() {
            paths.allow_literal_inputs();
            let mut relocated = arguments.clone();
            if paths.constrain_observed_environment(&env_vars, &env_dep_names, &cwd)
                && paths.preserve_literal_input_paths(inputs.iter().map(PathBuf::as_path))
                && operands::prepare(&mut relocated, paths, &cwd).is_some()
            {
                arguments = relocated;
            } else {
                canonical_paths = None;
            }
        }
        // The graph defines the crate search namespace, including when
        // its artifact directory also contains this invocation's outputs.
        // Native search paths, however, still have observable membership.
        let native_search = self
            .parsed_args
            .static_link_paths
            .iter()
            .filter_map(|path| cwd.join(path).canonicalize().ok())
            .collect::<BTreeSet<_>>();
        // A declared native search directory is distinct from a graph-owned
        // Rust dependency directory. Capture its candidate libraries now,
        // including names that a source-level #[link] attribute can select.
        for directory in &native_search {
            observed_dirs.push(directory.clone());
            for entry in std::fs::read_dir(directory)? {
                let entry = entry?;
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if path.is_file()
                    && (name.ends_with(".a")
                        || name.ends_with(".lib")
                        || name.ends_with(".so")
                        || name.contains(".so.")
                        || name.ends_with(".dylib")
                        || name.ends_with(".dll"))
                {
                    incremental_auxiliary_inputs.insert(path.clone());
                    inputs.insert(path);
                }
            }
        }
        let graph_directories = plan
            .artifact_directories
            .iter()
            .map(|path| {
                path.as_path().canonicalize().with_context(|| {
                    format!("resolve graph-owned compiler search directory {path:?}")
                })
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let projected_dependency_dirs = arguments
            .iter()
            .filter_map(|argument| match argument.get_data() {
                Some(LinkPath(ArgLinkPath { kind, path }))
                    if matches!(kind.as_str(), "dependency" | "crate") =>
                {
                    cwd.join(path).canonicalize().ok()
                }
                _ => None,
            })
            .filter(|path| graph_directories.contains(path) && !native_search.contains(path))
            .collect();

        let mut outputs = HashMap::new();
        for path in plan.outputs.iter().chain(plan.dep_info.iter()) {
            let path = path.as_path();
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .context("invalid planned artifact name")?;
            anyhow::ensure!(
                outputs
                    .insert(
                        name.to_owned(),
                        ArtifactDescriptor {
                            path: path.to_owned(),
                            optional: false,
                        }
                    )
                    .is_none(),
                "duplicate planned artifact name"
            );
        }
        if let Some(gcno) = &self.parsed_args.gcno {
            let path = cwd.join(&self.parsed_args.output_dir).join(gcno);
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .context("invalid coverage artifact name")?;
            outputs
                .entry(name.to_owned())
                .or_insert(ArtifactDescriptor {
                    path,
                    optional: true,
                });
        }
        // Keep real dep-info emission. Its records describe this execution,
        // not an approximation produced by a no-codegen origin-side probe.
        let native_link = (self.parsed_args.link_mode != RustLinkMode::None).then(|| {
            super::super::rust_link::NativeLinkLayout {
                dep_info: plan.dep_info.as_ref().map(|path| path.as_path().to_owned()),
                environment: env_vars.clone(),
                codegen_only: BTreeSet::new(),
                link_metadata: BTreeSet::new(),
                link_archives: BTreeSet::new(),
                external_linkers,
                split_codegen: self.parsed_args.link_mode == RustLinkMode::Split,
                builtin_target,
            }
        });
        Ok(HashResult {
            // The native preparation binds the actual declared input contents.
            key: ContentId::of(b"native-planned-rust-v2"),
            compilation: Box::new(RustCompilation {
                planned: true,
                planned_environment_paths: capture.environment.coordinates,
                managed_implementation: self
                    .managed_identity
                    .as_ref()
                    .map(|identity| identity.selected(&target)),
                incremental: self.parsed_args.incremental == IncrementalMode::WorkerPrivate,
                incremental_auxiliary_inputs,
                result_policy: super::super::packaging::RustResultPolicy::Exact,
                standalone_source_projection: false,
                private_output_directory: None,
                projected_dependency_dirs,
                stdin: self.stdin.clone(),
                exact_outputs: self.parsed_args.exact_outputs,
                executable: self.executable.clone(),
                host: self.host.clone(),
                target,
                sysroot: self.sysroot.clone(),
                arguments,
                inputs: inputs.into_iter().collect(),
                generated_files,
                delivery: RustDelivery::default(),
                outputs,
                crate_link_paths: self.parsed_args.crate_link_paths.clone(),
                clippy_policy_dirs,
                observed_dirs,
                crate_name: self.parsed_args.crate_name.clone(),
                cwd,
                env_vars,
                env_dep_names,
                eligibility: NativeEligibility::Ready,
                dlltool_search_dirs: dlltool
                    .as_ref()
                    .map_or_else(Vec::new, |plan| plan.search_dirs.clone()),
                dlltool_files: dlltool.map_or_else(Vec::new, |plan| plan.files),
                canonical_paths,
                native_link,
            }),
        })
    }
}

/// Capture the graph-owned source namespace, including files referenced by
/// `include!`, `include_bytes!`, proc macros and relative paths. Build outputs
/// are independent graph edges, never an ambient recursive source input.
fn declared_source_tree(
    plan: &CompilerPlanRequest,
    cwd: &Path,
    environment: &[(OsString, OsString)],
) -> Result<(BTreeSet<PathBuf>, Vec<PathBuf>)> {
    let source = plan.source.as_path();
    let mut excluded = plan
        .source_exclusions
        .iter()
        .map(|path| path.as_path().to_owned())
        .collect::<BTreeSet<_>>();
    for (name, value) in environment {
        if matches!(
            name.to_str(),
            Some("CARGO_TARGET_DIR" | "CARGO_BUILD_BUILD_DIR" | "SCCACHE_CANONICAL_TARGET_ROOT")
        ) {
            let directory = cwd.join(value);
            if directory != source && directory.starts_with(source) {
                excluded.insert(directory);
            }
        }
    }
    for directory in &plan.artifact_directories {
        let directory = directory.as_path();
        if directory != source && directory.starts_with(source) {
            excluded.insert(directory.to_owned());
        }
    }
    let mut files = BTreeSet::new();
    let mut directories = Vec::new();
    for entry in walkdir::WalkDir::new(source)
        .follow_links(true)
        .into_iter()
        .filter_entry(|entry| {
            !excluded.contains(entry.path()) && (entry.depth() == 0 || entry.file_name() != ".git")
        })
    {
        let entry =
            entry.with_context(|| format!("capture declared Rust source {}", source.display()))?;
        let path = entry.into_path();
        if path.is_dir() {
            directories.push(path);
        } else if path.is_file()
            && !plan
                .outputs
                .iter()
                .chain(plan.dep_info.iter())
                .any(|output| output.as_path() == path)
        {
            files.insert(path);
        }
    }
    Ok((files, directories))
}

#[cfg(test)]
mod tests {
    use super::super::{
        CompilerArguments, CompilerHasher, DiscoveryIntent, GenerateHashKeyContext,
        NativeLinkPolicy, bail, dist, parse_arguments, relocate_planned_dep_info,
    };
    use super::*;
    use crate::{
        build_runtime::BuildPath,
        config::{Config, HTTPUrl, NativeClientConfig},
        jobserver::Client,
        mock_command::{CommandCreatorSync, MockCommandCreator},
        session::CompilationSession,
    };
    use std::sync::Arc;

    #[test]
    fn planned_lowering_uses_declared_artifacts_and_source_namespace() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source)?;
        std::fs::create_dir_all(&target)?;
        let path = |p: &Path| BuildPath::new(p.as_os_str().as_encoded_bytes().to_vec());
        let artifact = target.join("libdependency.rlib");
        let output = target.join("libplanned.rlib");
        let dep_info = target.join("planned.d");
        let arguments = vec![
            "--crate-name".into(),
            "planned".into(),
            "--crate-type=rlib".into(),
            "--emit=dep-info,link".into(),
            "--out-dir".into(),
            target.clone().into_os_string(),
            "--extern".into(),
            format!("dependency={}", artifact.display()).into(),
            "lib.rs".into(),
        ];
        let CompilerArguments::Ok(parsed) =
            parse_arguments(&arguments, &source, NativeLinkPolicy::Split)
        else {
            bail!("planned fixture arguments rejected");
        };
        let mut hasher = RustHasher {
            executable: "/toolchain/bin/rustc".into(),
            host: "x86_64-unknown-linux-gnu".into(),
            version: "nightly".into(),
            sysroot: "/toolchain".into(),
            compiler_shlibs_digests: Vec::new(),
            managed_identity: None,
            parsed_args: parsed,
            stdin: None,
            native_profile: None,
        };
        let declaration = CompilerPlanRequest {
            source: path(&source)?,
            registry: None,
            cargo_metadata: None,
            environment_inputs: BTreeSet::new(),
            source_exclusions: BTreeSet::new(),
            artifacts: BTreeSet::from([path(&artifact)?]),
            artifact_directories: BTreeSet::from([path(&target)?]),
            generated: None,
            dep_info: Some(path(&dep_info)?),
            outputs: BTreeSet::from([path(&output)?]),
            early_outputs: BTreeSet::new(),
        };
        // A compiler spawn here is an error: all compiler information needed
        // for this host rlib was already supplied by the frontend and hasher.
        let endpoint = HTTPUrl::from_url(url::Url::parse("http://127.0.0.1:1/")?);
        let mut config = Config::default();
        config.dist.scheduler_url = Some(endpoint.clone());
        let client = super::super::super::native::NativeCompilerClient::new(
            NativeClientConfig {
                endpoint,
                platform_contract: "planned-fixture".into(),
                request_timeout_secs: 1,
                build_timeout_secs: 60,
                renewal_interval_secs: 1,
                scheduler_recovery_state: None,
                max_metadata_bytes: 64 * 1024 * 1024,
                max_result_bytes: 64 * 1024 * 1024,
            },
            config.dist.scheduler_url.clone(),
            &[],
            config.compiler_aliases,
        );
        let preparation = super::super::super::native::NativePreparation::new(Arc::new(client))
            .with_plan(Some(declaration));
        let creator = <Arc<std::sync::Mutex<MockCommandCreator>> as CommandCreatorSync>::new(
            &Client::new_num(1),
        );
        let runtime = tokio::runtime::Runtime::new()?;
        let hash = runtime.block_on(hasher.generate_hash_key(GenerateHashKeyContext {
            intent: DiscoveryIntent::Native(preparation),
            creator: &creator,
            cwd: source,
            env_vars: vec![("USER_VALUE".into(), "literal".into())],
            pool: runtime.handle(),
            session: CompilationSession::for_test(),
        }))?;
        let actual = hash
            .compilation
            .outputs()
            .map(|output| output.path)
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, BTreeSet::from([output, dep_info]));
        let command = hash
            .compilation
            .generate_native_command(&mut dist::PathTransformer::new())?;
        assert!(command.arguments.iter().any(|arg| arg.contains("dep-info")));
        assert!(
            command
                .env_vars
                .contains(&("USER_VALUE".into(), "literal".into()))
        );
        Ok(())
    }

    #[test]
    fn declared_source_tree_contains_auxiliary_inputs_not_build_outputs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().canonicalize()?;
        let target = source.join("target");
        std::fs::create_dir_all(&target)?;
        std::fs::create_dir_all(source.join("assets/empty"))?;
        let sibling = source.join("nested-package");
        std::fs::create_dir_all(&sibling)?;
        std::fs::write(sibling.join("lib.rs"), b"unrelated package")?;
        std::fs::write(
            source.join("lib.rs"),
            b"const DATA: &[u8] = include_bytes!(\"assets/data\");",
        )?;
        std::fs::write(source.join("assets/data"), b"payload")?;
        std::fs::write(target.join("old.rlib"), b"old output")?;
        let path = |p: &Path| BuildPath::new(p.as_os_str().as_encoded_bytes().to_vec());
        let declaration = CompilerPlanRequest {
            source: path(&source)?,
            registry: None,
            cargo_metadata: None,
            environment_inputs: BTreeSet::new(),
            source_exclusions: BTreeSet::from([path(&sibling)?]),
            artifacts: BTreeSet::new(),
            artifact_directories: BTreeSet::from([path(&target)?]),
            generated: None,
            dep_info: None,
            outputs: BTreeSet::from([path(&target.join("lib.rlib"))?]),
            early_outputs: BTreeSet::new(),
        };
        let (files, directories) = declared_source_tree(&declaration, &source, &[])?;
        assert_eq!(
            files,
            BTreeSet::from([source.join("lib.rs"), source.join("assets/data")])
        );
        assert!(directories.contains(&source.join("assets/empty")));
        assert!(!directories.contains(&target));
        assert!(!directories.contains(&sibling));
        Ok(())
    }

    #[test]
    fn worker_dep_info_relocates_paths_without_rewriting_observed_data() -> Result<()> {
        let path = |p: &[u8]| BuildPath::new(p.to_vec());
        let declaration = CompilerPlanRequest {
            source: path(b"/origin/source")?,
            registry: None,
            cargo_metadata: None,
            environment_inputs: BTreeSet::new(),
            source_exclusions: BTreeSet::new(),
            artifacts: BTreeSet::new(),
            artifact_directories: BTreeSet::new(),
            generated: None,
            dep_info: Some(path(b"/origin/target/probe.d")?),
            outputs: BTreeSet::from([path(b"/origin/target/probe")?]),
            early_outputs: BTreeSet::new(),
        };
        let mut transformer = dist::PathTransformer::new();
        transformer.add_root_mapping("/origin/source".into(), "/build");
        let input = "/target/probe.rlink: /build/a\\ b.rs relative.rs\n\n/build/a\\ b.rs:\nrelative.rs:\n\n# env-dep:VALUE=/build/literal\n";
        let result = relocate_planned_dep_info(input, &declaration, &transformer, false)?;
        assert_eq!(
            result,
            "/origin/target/probe.d: /origin/source/a\\ b.rs relative.rs\n\n/origin/target/probe: /origin/source/a\\ b.rs relative.rs\n\n/origin/source/a\\ b.rs:\nrelative.rs:\n# env-dep:VALUE=/build/literal\n"
        );
        assert!(
            !relocate_planned_dep_info(input, &declaration, &transformer, true)?
                .contains("probe.d:")
        );
        Ok(())
    }
}
