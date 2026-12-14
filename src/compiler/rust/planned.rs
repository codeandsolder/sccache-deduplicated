//! Lower an explicit native Rust frontend action without executing a local
//! dependency-discovery compilation. The worker's observed execution is the
//! authority for additional filesystem dependencies.

use super::ArgData::{LinkPath, OutDir, OutputFile};
use super::{
    ArgData, ArgLinkPath, Argument, ArtifactDescriptor, CanonicalRustPaths, Context, HashResult,
    IncrementalMode, NativeEligibility, Result, RustCompilation, RustDelivery, RustHasher,
    RustLinkMode, operands,
};
use crate::build_runtime::{CompilerPlanRequest, ContentId};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ffi::{OsStr, OsString},
    path::PathBuf,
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
        plan: &CompilerPlanRequest,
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
        // Registry files are supplied by the retained tree, not opened on
        // the origin. Mutable roots start with explicit operands; actual
        // worker lookups extend the input closure.
        let mut inputs = plan
            .artifacts
            .iter()
            .map(|p| p.as_path().to_owned())
            .collect::<BTreeSet<_>>();
        inputs.extend(plan.generated.iter().map(|p| p.as_path().to_owned()));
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
        if plan.registry.is_some() {
            inputs.retain(|p| !p.starts_with(plan.source.as_path()));
        }
        if let Some(paths) = canonical_paths.as_mut() {
            paths.allow_literal_inputs();
            let mut relocated = arguments.clone();
            if operands::prepare(&mut relocated, paths, &cwd).is_some() {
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
            // The exact observed result fingerprint is owned by the native
            // execution specification, not a second heuristic Rust key.
            key: ContentId::of(b"native-planned-rust-v1"),
            compilation: Box::new(RustCompilation {
                planned: true,
                managed_implementation: self
                    .managed_identity
                    .as_ref()
                    .map(|identity| identity.selected(&target)),
                incremental: self.parsed_args.incremental == IncrementalMode::WorkerPrivate,
                result_policy: super::super::packaging::RustResultPolicy::Observed {
                    semantic: false,
                },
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
                generated_files: BTreeMap::new(),
                delivery: RustDelivery::default(),
                outputs,
                crate_link_paths: self.parsed_args.crate_link_paths.clone(),
                clippy_policy_dirs,
                observed_dirs,
                crate_name: self.parsed_args.crate_name.clone(),
                cwd,
                env_vars,
                env_dep_names: HashSet::new(),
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
    use std::{path::Path, sync::Arc};

    #[test]
    fn planned_lowering_uses_declared_artifacts_and_worker_dependencies() -> Result<()> {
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
        assert_eq!(hash.compilation.native_caller_outputs(), [] as [PathBuf; 0]);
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
    fn worker_dep_info_relocates_paths_without_rewriting_observed_data() -> Result<()> {
        let path = |p: &[u8]| BuildPath::new(p.to_vec());
        let declaration = CompilerPlanRequest {
            source: path(b"/origin/source")?,
            registry: None,
            cargo_metadata: None,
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
