#![cfg(all(
    feature = "dist-client",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Some registry build scripts ask rustc about an API by compiling a nested
//! metadata-only crate. The original source and toolchain must still execute
//! on a miss. Admit only complete, audited input closures to the normal planner.
use super::{
    ArgData, ArgTarget, Argument, DiscoveryIntent, GenerateHashKeyContext, ParsedArguments,
    RustHasher, RustLinkMode, absolute_env_path, option_is, planned_source,
};
use crate::{
    build_runtime::{BuildPath, CompilerPlanRequest, ContentId, PinnedInput, intermediate_fs},
    compiler::native::NativePreparation,
    errors::{Context, Result},
    mock_command::CommandCreatorSync,
};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    path::{Component, Path, PathBuf},
};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

fn plain(group: &proc_macro2::Group) -> bool {
    group.stream().into_iter().all(|token| match token {
        TokenTree::Group(group) => plain(&group),
        TokenTree::Punct(p) => matches!(p.as_char(), ',' | '='),
        TokenTree::Ident(_) | TokenTree::Literal(_) => true,
    })
}

fn attr(tokens: &[TokenTree]) -> bool {
    match tokens {
        [TokenTree::Ident(name)] => name == "no_std",
        [TokenTree::Ident(name), TokenTree::Group(args)]
            if args.delimiter() == Delimiter::Parenthesis =>
        {
            match name.to_string().as_str() {
                "cfg" | "feature" => plain(args),
                "cfg_attr" => {
                    let args = args.stream().into_iter().collect::<Vec<_>>();
                    let mut parts = args
                        .split(|token| matches!(token, TokenTree::Punct(p) if p.as_char() == ','));
                    parts.next().is_some_and(|predicate| {
                        !predicate.is_empty()
                            && predicate.iter().all(|token| match token {
                                TokenTree::Punct(p) => p.as_char() == '=',
                                TokenTree::Group(group) => plain(group),
                                _ => true,
                            })
                    }) && parts.all(attr)
                }
                _ => false,
            }
        }
        [
            TokenTree::Ident(name),
            TokenTree::Punct(eq),
            TokenTree::Literal(_),
        ] => name == "doc" && eq.as_char() == '=',
        _ => false,
    }
}

// Do not admit a glob-imported or explicitly imported macro that could
// shadow one of the recognized compiler/prelude builtins.
fn ordinary_import(token: &TokenTree) -> bool {
    match token {
        TokenTree::Group(group) => group
            .stream()
            .into_iter()
            .all(|token| ordinary_import(&token)),
        TokenTree::Punct(p) => matches!(p.as_char(), ':' | ','),
        TokenTree::Ident(name) => {
            let name = name.to_string();
            !matches!(
                name.trim_start_matches("r#"),
                "as" | "env" | "option_env" | "unimplemented" | "unreachable" | "todo"
            )
        }
        TokenTree::Literal(_) => false,
    }
}

fn walk(stream: TokenStream, names: &mut BTreeSet<Vec<u8>>) -> Option<()> {
    let tokens = stream.into_iter().collect::<Vec<_>>();
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i] {
            TokenTree::Group(group) => walk(group.stream(), names)?,
            TokenTree::Punct(mark) if mark.as_char() == '#' => {
                i += 1;
                if matches!(tokens.get(i), Some(TokenTree::Punct(p)) if p.as_char() == '!') {
                    i += 1;
                }
                let Some(TokenTree::Group(group)) = tokens.get(i) else {
                    return None;
                };
                if group.delimiter() != Delimiter::Bracket
                    || !attr(&group.stream().into_iter().collect::<Vec<_>>())
                {
                    return None;
                }
            }
            TokenTree::Punct(p) if matches!(p.as_char(), '$' | '!') => return None,
            TokenTree::Ident(name) => {
                let spelling = name.to_string();
                let name = spelling.strip_prefix("r#").unwrap_or(&spelling);
                if matches!(name, "mod" | "macro_rules" | "macro" | "as") {
                    return None;
                }
                if spelling == "use" {
                    let imports = &tokens[i + 1..];
                    let end = imports.iter().position(
                        |token| matches!(token, TokenTree::Punct(p) if p.as_char() == ';'),
                    )?;
                    if !imports[..end].iter().all(ordinary_import) {
                        return None;
                    }
                    i += end + 2;
                    continue;
                }
                if name == "extern"
                    && !matches!(&tokens[i+1..], [TokenTree::Ident(k), TokenTree::Ident(library), ..]
                    if k == "crate" && matches!(library.to_string().as_str(), "core" | "std" | "alloc" | "proc_macro"))
                {
                    return None;
                }
                if let [TokenTree::Punct(bang), TokenTree::Group(group), ..] = &tokens[i + 1..]
                    && bang.as_char() == '!'
                {
                    if i > 0 && matches!(&tokens[i-1], TokenTree::Punct(p) if p.as_char() == ':') {
                        return None;
                    }
                    let args = group.stream().into_iter().collect::<Vec<_>>();
                    match (name, args.as_slice()) {
                        ("unimplemented" | "unreachable" | "todo", []) => {}
                        ("option_env" | "env", [TokenTree::Literal(lit)]) => {
                            let key = syn::parse_str::<syn::LitStr>(&lit.to_string())
                                .ok()?
                                .value();
                            if key.is_empty() || key.bytes().any(|b| matches!(b, b'=' | 0)) {
                                return None;
                            }
                            names.insert(key.into_bytes());
                        }
                        _ => return None,
                    }
                    i += 2;
                }
            }
            _ => {}
        }
        i += 1;
    }
    Some(())
}

/// Prove a deliberately small source profile, not the result of compilation.
/// Unknown macros, attributes, module loading and macro rebinding are not
/// closed. Rustc still handles all syntax, name resolution and diagnostics.
fn leaf_environment(bytes: &[u8]) -> Option<BTreeSet<Vec<u8>>> {
    if bytes.len() > 8192
        || bytes
            .iter()
            .filter(|b| matches!(**b, b'[' | b'(' | b'{'))
            .count()
            > 256
    {
        return None;
    }
    let stream = std::str::from_utf8(bytes).ok()?.parse().ok()?;
    let mut names = BTreeSet::from([b"RUSTC_BOOTSTRAP".to_vec()]);
    walk(stream, &mut names)?;
    Some(names)
}

struct Candidate {
    root: PathBuf,
    input: PathBuf,
    metadata: BuildPath,
    dep_info: BuildPath,
}

fn path(value: &Path) -> Option<BuildPath> {
    BuildPath::new(value.as_os_str().as_encoded_bytes().to_vec()).ok()
}

impl Candidate {
    fn new(
        parsed: &ParsedArguments,
        host: &str,
        cwd: &Path,
        env: &[(OsString, OsString)],
    ) -> Option<Self> {
        if parsed.exact_outputs
            || !parsed.crate_types.rlib
            || parsed.crate_types.cdylib
            || parsed.crate_types.staticlib
            || parsed.link_mode != RustLinkMode::None
            || absolute_env_path(env, "CARGO_MANIFEST_DIR", cwd).as_deref() != Some(cwd)
            || env.iter().any(|(name, value)| {
                matches!(
                    name.to_str(),
                    Some("LD_PRELOAD" | "LD_AUDIT" | "RUST_TARGET_PATH")
                ) && !value.is_empty()
            })
        {
            return None;
        }
        let output = cwd.join(&parsed.output_dir);
        let script_out = absolute_env_path(env, "OUT_DIR", cwd)?;
        let metadata = path(&output.join(parsed.metadata_only_output.as_ref()?))?;
        let dep_info = path(&output.join(parsed.dep_info.as_ref()?))?;
        if !output.starts_with(&script_out)
            || output.starts_with(cwd)
            || metadata.as_path().parent() != Some(output.as_path())
            || dep_info.as_path().parent() != Some(output.as_path())
        {
            return None;
        }
        let mut source = None;
        for arg in &parsed.arguments {
            match arg {
                Argument::Raw(value) => {
                    let relative = Path::new(value);
                    if !relative
                        .components()
                        .all(|part| matches!(part, Component::Normal(_)))
                        || relative.extension() != Some(OsStr::new("rs"))
                        || source.replace(cwd.join(relative)).is_some()
                    {
                        return None;
                    }
                }
                Argument::WithValue(
                    _,
                    ArgData::CrateName(_) | ArgData::Emit(_) | ArgData::OutDir(_),
                    _,
                )
                | Argument::WithValue(
                    "--cfg" | "--check-cfg" | "--edition" | "--cap-lints",
                    ArgData::PassThrough(_),
                    _,
                ) => {}
                Argument::WithValue(_, ArgData::CrateType(kind), _)
                    if kind.rlib && !kind.cdylib && !kind.staticlib && kind.others.is_empty() => {}
                Argument::WithValue(_, ArgData::Target(ArgTarget::Name(target)), _)
                    if target == host => {}
                Argument::WithValue(_, ArgData::CodeGen(assignment), _)
                    if [
                        "opt-level",
                        "debuginfo",
                        "debug-assertions",
                        "target-cpu",
                        "target-feature",
                        "panic",
                    ]
                    .iter()
                    .any(|name| option_is(&assignment.key, name)) => {}
                _ => return None,
            }
        }
        Some(Self {
            root: cwd.to_owned(),
            input: source?,
            metadata,
            dep_info,
        })
    }

    fn authenticate(self, native: NativePreparation) -> Result<Option<NativePreparation>> {
        let Some(reference) = intermediate_fs::registry_source(&self.root)? else {
            debug!("registry leaf: package root has no immutable reference");
            return Ok(None);
        };
        let input = PinnedInput::open(&self.input, false)?;
        let Some(file) = intermediate_fs::intermediate_reference(&input)? else {
            debug!("registry leaf: source has no immutable reference");
            return Ok(None);
        };
        if file.session != reference.session {
            return Ok(None);
        }
        // An arbitrary userspace filesystem could advertise an xattr.
        // Compare the opened bytes as well as the lease owner's exact archive
        // entry. Probe inputs are bounded; no package walk is required.
        if file.blob.size > 8192 || input.size()? != file.blob.size {
            return Ok(None);
        }
        let bytes = sccache_bounded_io::read_file(input.open_data()?, 8192)?;
        if ContentId::of(&bytes) != file.blob.id {
            return Ok(None);
        }
        input.verify()?;
        let Some(environment_inputs) = leaf_environment(&bytes) else {
            debug!("registry leaf: unsupported source semantics");
            return Ok(None);
        };
        let root = path(&self.root).context("invalid package root")?;
        let plan = CompilerPlanRequest {
            source: root.clone(),
            registry: Some(reference),
            cargo_metadata: None,
            environment_inputs,
            artifacts: BTreeSet::new(),
            artifact_directories: BTreeSet::new(),
            generated: None,
            dep_info: Some(self.dep_info),
            outputs: BTreeSet::from([self.metadata]),
            early_outputs: BTreeSet::new(),
        };
        plan.validate(&root)?;
        let native = native.with_plan(Some(plan));
        let tree = native
            .retained_registry_tree()?
            .context("missing authenticated probe package")?;
        if planned_source::registry_file_id(&tree, &self.root, &self.input)? != Some(file.blob.id) {
            debug!("registry leaf: file differs from authenticated tree");
            return Ok(None);
        }
        Ok(Some(native))
    }
}

pub(super) async fn qualify<T: CommandCreatorSync>(
    hasher: &RustHasher,
    context: &mut GenerateHashKeyContext<'_, T>,
) -> Result<()> {
    #[cfg(not(test))]
    let DiscoveryIntent::Native(native) = &context.intent;
    #[cfg(test)]
    let DiscoveryIntent::Native(native) = &context.intent else {
        return Ok(());
    };
    if native.planned().is_some() || super::is_clippy_driver(&hasher.executable) {
        return Ok(());
    }
    let Some(candidate) = Candidate::new(
        &hasher.parsed_args,
        &hasher.host,
        &context.cwd,
        &context.env_vars,
    ) else {
        if hasher.parsed_args.metadata_only_output.is_some() {
            debug!(
                "registry leaf: {} did not match action (rlib={}, exact={}, dep_info={}, manifest_is_cwd={}, has_out_dir={})",
                hasher.parsed_args.crate_name,
                hasher.parsed_args.crate_types.rlib,
                hasher.parsed_args.exact_outputs,
                hasher.parsed_args.dep_info.is_some(),
                absolute_env_path(&context.env_vars, "CARGO_MANIFEST_DIR", &context.cwd).as_deref()
                    == Some(&context.cwd),
                absolute_env_path(&context.env_vars, "OUT_DIR", &context.cwd).is_some()
            );
        }
        return Ok(());
    };
    let native = native.clone();
    let leased = hasher.managed_identity.is_some();
    let executable = hasher.executable.clone();
    let sysroot = hasher.sysroot.clone();
    let environment = super::compiler_execution_environment(
        &context.env_vars,
        &std::collections::HashSet::new(),
        &hasher.parsed_args.crate_name,
        false,
    );
    match super::super::preparation::blocking(context.pool, move || {
        if !leased && native.managed_compiler_identity(&executable)?.is_none() {
            if !native.peer_attests_file(&executable)? {
                debug!("registry leaf: compiler is not a qualified installation");
                return Ok(None);
            }
            // The executable alone is not the selected implementation: upstream
            // rustc delegates compilation to its dynamically loaded driver.
            let files = super::native_rust_compiler_files(
                &executable,
                &sysroot,
                &candidate.root,
                &environment,
            )?;
            for file in files.iter().filter(|path| path.as_path() != executable) {
                if !native.peer_attests_file(file)? {
                    debug!("registry leaf: a compiler implementation file is not attested");
                    return Ok(None);
                }
            }
        }
        candidate.authenticate(native)
    })
    .await?
    {
        Ok(Some(native)) => {
            debug!("registry leaf: authenticated nested compiler request");
            context.intent = DiscoveryIntent::Native(native);
        }
        Ok(None) => {}
        Err(error) => debug!("registry leaf: nested Rust source not qualified: {error:#}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{CompilerArguments, NativeLinkPolicy, parse_arguments};
    use super::*;

    #[test]
    fn leaf_proof_collects_only_literal_environment_and_rejects_open_inputs() {
        let source = br#"
            #![cfg_attr(probe, feature(proc_macro_span))]
            extern crate proc_macro;
            use core::fmt::{self, Debug};
            #[cfg(probe)] const A: Option<&str> = option_env!("MY_MODE");
            pub fn fail() { unimplemented!() }
        "#;
        assert_eq!(
            leaf_environment(source),
            Some(BTreeSet::from([
                b"MY_MODE".to_vec(),
                b"RUSTC_BOOTSTRAP".to_vec()
            ]))
        );
        for open in [
            "mod another;",
            "include!(\"external.rs\");",
            "#[doc = core::include_str!(\"../README.md\")] pub struct S;",
            "#[cfg_attr(a, cfg_attr(b, path=\"other.rs\"))] mod r#x;",
            "const VALUE: &str = env!(concat!(\"A\",\"B\"));",
            "use std::include_str as env; const I: &str=env!(\"ambient.txt\");",
            "use std::{*};",
            "#[derive(Custom)] pub struct S;",
            "macro_rules! env { () => {} }",
            "pub macro x() {}",
            "extern crate procedural_dependency;",
            "fn f() { other::option_env!(\"INPUT\"); }",
        ] {
            assert!(leaf_environment(open.as_bytes()).is_none(), "{open}");
        }
    }

    #[test]
    fn probe_actions_preserve_output_and_toolchain_boundaries() {
        let cwd = Path::new("/registry/leased-crate");
        let host = "x86_64-unknown-linux-gnu";
        let env = vec![
            ("CARGO_MANIFEST_DIR".into(), cwd.as_os_str().to_owned()),
            ("OUT_DIR".into(), "/build/script".into()),
        ];
        let candidate = |out: &str, source: &str, flags: &[&str]| {
            let args = [
                "--crate-name=abc",
                "--crate-type=lib",
                "--emit=dep-info,metadata",
                "--edition=2021",
                "--cap-lints=allow",
                "--out-dir",
                out,
                source,
            ]
            .into_iter()
            .chain(flags.iter().copied())
            .map(OsString::from)
            .collect::<Vec<_>>();
            let CompilerArguments::Ok(parsed) =
                parse_arguments(&args, cwd, NativeLinkPolicy::Unsupported)
            else {
                return None;
            };
            Candidate::new(&parsed, host, cwd, &env)
        };
        let approved = candidate("/build/script/probe", "build/feature.rs", &["--cfg=other"])
            .expect("bounded metadata-only probe");
        assert_eq!(
            approved.metadata.as_path(),
            Path::new("/build/script/probe/libabc.rmeta")
        );
        assert_eq!(
            approved.dep_info.as_path(),
            Path::new("/build/script/probe/abc.d")
        );
        for options in [
            &["--extern", "dep=/outside/libdep.rlib"][..],
            &["-L", "dependency=/outside"],
            &["--target=custom.json"],
            &["-Zcodegen-backend=./driver"],
            &["-Cprofile-use=/etc/profile"],
            &["-Cextra-filename=../../outside"],
        ] {
            assert!(
                candidate("/build/script", "input.rs", options).is_none(),
                "{options:?}"
            );
        }
        assert!(candidate("/unrelated", "input.rs", &[]).is_none());
        assert!(candidate("/build/script", "../input.rs", &[]).is_none());
    }
}
