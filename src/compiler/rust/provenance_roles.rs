//! Classify the actual rustc command with the existing typed argument grammar.
//! Only known ordinary Rust library outputs and explicit extern operands
//! are eligible for source-aware producer substitution.

use std::{
    ffi::OsString,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::Path,
};

use super::{ARGS, ArgData, ArgsIter, Argument};
use crate::build_runtime::{
    BuildPath, ExecutionSpec, OutputKind,
    provenance::{ArtifactRole, FrontendEvidence},
};

pub(in crate::compiler) fn provenance_roles(spec: &ExecutionSpec) -> FrontendEvidence {
    let mut evidence = FrontendEvidence::default();
    let mut library = false;
    let mut opaque_crate = false;
    let mut opaque_emit = false;
    let cwd = Path::new(std::ffi::OsStr::from_bytes(spec.command.cwd.as_bytes()));
    let arguments = spec
        .command
        .arguments
        .iter()
        .cloned()
        .map(OsString::from_vec);
    for argument in ArgsIter::new(arguments, ARGS).with_double_dashes() {
        let Ok(argument) = argument else {
            // Unknown argument syntax cannot establish a trusted role.
            return FrontendEvidence::default();
        };
        opaque_crate |= matches!(&argument, Argument::UnknownFlag(flag) if flag == "--test");
        match argument.get_data() {
            Some(ArgData::CrateType(types)) => {
                library |= types.rlib;
                opaque_crate |= types.staticlib || types.cdylib || !types.others.is_empty();
            }
            Some(ArgData::Emit(value)) => {
                opaque_emit |= value
                    .split(',')
                    .any(|kind| !matches!(kind, "link" | "metadata" | "dep-info"));
            }
            Some(ArgData::Extern(extern_arg)) => {
                if let Some(path) = &extern_arg.value
                    && let Ok(path) = BuildPath::new(cwd.join(path).as_os_str().as_bytes().to_vec())
                {
                    evidence.externs.insert(path);
                }
            }
            _ => {}
        }
    }
    // Output keys come from the compiler frontend's actual output inventory.
    // The crate declaration is the authority; the known rustc output suffix
    // distinguishes library/metadata from dep-info and coverage sidecars.
    if library && !opaque_crate && !opaque_emit {
        for (name, output) in &spec.outputs {
            if output.kind == OutputKind::File
                && Path::new(name)
                    .extension()
                    .is_some_and(|ext| matches!(ext.to_str(), Some("rlib" | "rmeta")))
            {
                evidence
                    .outputs
                    .insert(name.clone(), ArtifactRole::OrdinaryRustLibrary);
            }
        }
    }
    evidence
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{
        CommandSpec, ContentId, ExecutionRoot, OutputSpec, TreeId, TreeMetadata, TreeRecipe,
    };
    use anyhow::Result;
    use std::collections::{BTreeMap, BTreeSet};

    fn spec(args: &[&str]) -> Result<ExecutionSpec> {
        let root = TreeId(ContentId::of(b"fixture").0);
        Ok(ExecutionSpec {
            unkeyed_environment: std::collections::BTreeSet::new(),
            late_link: None,
            runtime_dependencies: crate::build_runtime::wire::RuntimeDependencies::Static,
            incremental_auxiliary: None,
            rust_argument_offset: None,
            incremental_toolchain: None,
            early_outputs: std::collections::BTreeSet::new(),
            compiler_result: None,
            working_inputs: BTreeSet::new(),
            working_producer: None,
            scratch: BTreeSet::new(),
            platform: ContentId::of(b"platform"),
            root: ExecutionRoot {
                id: root,
                recipe: TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [root]),
            },
            mounts: BTreeMap::new(),
            command: CommandSpec {
                address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
                argv0: None,
                executable: BuildPath::new(b"/rust/bin/rustc".to_vec())?,
                cwd: BuildPath::new(b"/build".to_vec())?,
                umask: 0o022,
                stdin: None,
                arguments: args.iter().map(|arg| arg.as_bytes().to_vec()).collect(),
                environment: BTreeMap::new(),
            },
            outputs: ["libfixture.rlib", "libfixture.rmeta", "fixture.d"]
                .into_iter()
                .map(|name| {
                    Ok((
                        name.into(),
                        OutputSpec {
                            path: BuildPath::new(format!("/target/{name}").into_bytes())?,
                            required: true,
                            kind: OutputKind::File,
                        },
                    ))
                })
                .collect::<Result<_>>()?,
        })
    }

    #[test]
    fn typed_crate_and_extern_roles_are_not_filename_guesses() -> Result<()> {
        let mut declaration = spec(&[
            "--crate-type=rlib",
            "--emit=link,metadata",
            "--extern",
            "dep=/target/dep.rlib",
            "--extern=relative=deps/relative.rmeta",
            "--extern",
            "pathless",
            "src/lib.rs",
        ])?;
        declaration.outputs.insert(
            "not-a-library.rlib".into(),
            OutputSpec {
                path: BuildPath::new(b"/target/generated".to_vec())?,
                required: true,
                kind: OutputKind::GeneratedFiles,
            },
        );
        let ordinary = provenance_roles(&declaration);
        assert_eq!(
            ordinary.outputs,
            BTreeMap::from([
                ("libfixture.rlib".into(), ArtifactRole::OrdinaryRustLibrary),
                ("libfixture.rmeta".into(), ArtifactRole::OrdinaryRustLibrary),
            ])
        );
        assert_eq!(
            ordinary.externs,
            BTreeSet::from([
                BuildPath::new(b"/target/dep.rlib".to_vec())?,
                BuildPath::new(b"/build/deps/relative.rmeta".to_vec())?,
            ])
        );
        for args in [
            &["--crate-type=proc-macro", "src/lib.rs"][..],
            &["--crate-type=rlib,proc-macro", "src/lib.rs"][..],
            &["--crate-type=rlib", "--test", "src/lib.rs"][..],
            &["--crate-type=rlib", "--emit=link=some.rlib", "src/lib.rs"][..],
            &["--crate-type=bin", "build.rs"][..],
            &["src/lib.rs"][..],
        ] {
            assert!(
                provenance_roles(&spec(args)?).outputs.is_empty(),
                "{args:?}"
            );
        }
        Ok(())
    }
}
