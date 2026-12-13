//! Resolve implicit crate types using the compiler's root parser. This
//! includes injected crate attributes, unlike the file-names print request.
use super::{
    ArgAssignment, ArgData, Argument, CommandCreatorSync, CompilerQuery, Context, CrateTypes,
    OsString, Result, Reuse,
};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::collections::BTreeSet;
use syn::{LitStr, ext::IdentExt};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct EffectiveCrateTypes(BTreeSet<String>);

impl EffectiveCrateTypes {
    fn new(kinds: impl IntoIterator<Item = String>) -> Self {
        Self(
            kinds
                .into_iter()
                .map(|kind| if kind == "lib" { "rlib".into() } else { kind })
                .collect(),
        )
    }

    pub(super) fn archives(&self) -> CrateTypes {
        CrateTypes {
            rlib: self.0.contains("rlib"),
            staticlib: self.0.contains("staticlib"),
            cdylib: self.0.contains("cdylib"),
        }
    }

    pub(super) fn external_linkers(&self) -> usize {
        self.0
            .iter()
            .filter(|kind| !matches!(kind.as_str(), "rlib" | "staticlib"))
            .count()
    }

    pub(super) fn requires_split_link(&self) -> bool {
        self.external_linkers() != 0 || self.0.contains("staticlib")
    }
}

fn root_crate_types(output: &[u8]) -> Result<EffectiveCrateTypes> {
    let source = std::str::from_utf8(output).context("rustc root source is not UTF-8")?;
    let tokens = source
        .parse::<TokenStream>()
        .map_err(|error| anyhow::anyhow!("lex rustc root attributes: {error}"))?
        .into_iter()
        .collect::<Vec<_>>();
    let mut types = Vec::new();
    let mut index = 0;
    while let [
        TokenTree::Punct(hash),
        TokenTree::Punct(bang),
        TokenTree::Group(group),
        ..,
    ] = &tokens[index..]
    {
        if hash.as_char() != '#' || bang.as_char() != '!' || group.delimiter() != Delimiter::Bracket
        {
            break;
        }
        index += 3;
        let attribute = group.stream().into_iter().collect::<Vec<_>>();
        let [
            TokenTree::Ident(name),
            TokenTree::Punct(eq),
            TokenTree::Literal(value),
        ] = attribute.as_slice()
        else {
            continue;
        };
        if name.unraw() != "crate_type" || eq.as_char() != '=' {
            continue;
        }
        if let Ok(value) = syn::parse_str::<LitStr>(&value.to_string()) {
            let kind = value.value();
            // The compiler ignores unrecognized source crate-type values;
            // the actual invocation retains its attributes and diagnostics.
            if matches!(
                kind.as_str(),
                "bin" | "lib" | "rlib" | "staticlib" | "cdylib" | "dylib" | "proc-macro"
            ) {
                types.push(kind);
            }
        }
    }
    if types.is_empty() {
        types.push("bin".into());
    }
    Ok(EffectiveCrateTypes::new(types))
}

pub(super) async fn discover<T: CommandCreatorSync>(
    arguments: &[Argument<ArgData>],
    stdin: Option<&[u8]>,
    creator: &T,
    compiler: &CompilerQuery<'_>,
) -> Result<EffectiveCrateTypes> {
    if arguments
        .iter()
        .any(|arg| matches!(arg, Argument::UnknownFlag(flag) if flag == "--test"))
    {
        return Ok(EffectiveCrateTypes::new(["bin".into()]));
    }
    let explicit = arguments
        .iter()
        .filter_map(|arg| match arg.get_data() {
            Some(ArgData::CrateType(types)) => Some(types.clone().into_canonical_arg()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut types = if explicit.is_empty() {
        // Parse-only, no module expansion, output creation or codegen. The
        // original invocation is unmodified, including its source attributes.
        let mut query = vec![
            OsString::from("-Zunpretty=normal"),
            OsString::from("-Zparse-crate-root-only"),
        ];
        query.extend(arguments.iter().filter(|arg| {
            !matches!(arg.get_data(), Some(ArgData::Emit(_) | ArgData::OutDir(_) | ArgData::OutputFile(_)))
                && !matches!(arg.get_data(), Some(ArgData::Unstable(ArgAssignment { key: opt, .. })) if matches!(opt.as_str(), "unpretty" | "parse-crate-root-only"))
        }).flat_map(Argument::iter_os_strings));
        let output = compiler
            .run_rust(creator, &query, stdin, Reuse::CaptureOnly)
            .await?;
        root_crate_types(&output.stdout)?
    } else {
        EffectiveCrateTypes::new(
            explicit
                .iter()
                .flat_map(|types| types.split(',').map(str::to_owned)),
        )
    };
    if !explicit.is_empty()
        && !arguments
            .iter()
            .any(|arg| matches!(arg.get_data(), Some(ArgData::Target(_))))
    {
        return Ok(types);
    }
    // The target may drop unsupported source crate types (e.g. dylib on
    // wasm). Ask rustc, not the host platform or filename convention.
    let mut query = vec![
        OsString::from("-Zunstable-options"),
        OsString::from("--print=supported-crate-types"),
    ];
    query.extend(
        arguments
            .iter()
            .filter(|arg| {
                matches!(
                    arg.get_data(),
                    Some(
                        ArgData::Target(_)
                            | ArgData::CodeGen(_)
                            | ArgData::Sysroot(_)
                            | ArgData::CrateName(_)
                    )
                )
            })
            .flat_map(Argument::iter_os_strings),
    );
    let output = compiler
        .run_rust(creator, &query, None, Reuse::Verified)
        .await?;
    let supported = std::str::from_utf8(&output.stdout)?
        .lines()
        .collect::<BTreeSet<_>>();
    types.0.retain(|kind| supported.contains(kind.as_str()));
    anyhow::ensure!(
        !types.0.is_empty(),
        "rustc target supports none of the selected crate types"
    );
    Ok(types)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn implicit_crate_types_are_filtered_by_actual_target_support() -> Result<()> {
        use crate::mock_command::{MockChild, exit_status};
        use crate::test::utils::{new_creator, next_command_calls, single_threaded_runtime};
        use std::path::Path;
        let runtime = single_threaded_runtime();
        let creator = new_creator();
        next_command_calls(&creator, |args| {
            assert_eq!(args, ["-Zunpretty=normal", "-Zparse-crate-root-only"]);
            Ok(MockChild::new(
                exit_status(0),
                "#![crate_type = \"staticlib\"]\n#![crate_type = \"dylib\"]",
                "",
            ))
        });
        next_command_calls(&creator, |args| {
            assert_eq!(
                args,
                ["-Zunstable-options", "--print=supported-crate-types"]
            );
            Ok(MockChild::new(exit_status(0), "bin\nrlib\nstaticlib\n", ""))
        });
        let compiler = CompilerQuery {
            executable: Path::new("rustc"),
            cwd: Path::new("."),
            environment: &[],
            pool: runtime.handle(),
        };
        let types = runtime.block_on(discover(&[], None, &creator, &compiler))?;
        assert!(types.archives().staticlib);
        assert!(types.requires_split_link());
        assert_eq!(types.external_linkers(), 0);
        Ok(())
    }

    #[test]
    fn only_root_crate_attributes_define_implicit_link_types() -> Result<()> {
        assert_eq!(root_crate_types(b"fn main() {}")?.external_linkers(), 1);
        let types = root_crate_types(
            br#"
            #![crate_type = "lib"]
            #![crate_type = "staticlib"]
            #![crate_type = "cdylib"]
            #![crate_type = "dylib"]
            #![crate_type = "cdylib"]
            mod nested { #![crate_type = "bin"] }
        "#,
        )?;
        assert_eq!(types.external_linkers(), 2);
        assert!(types.archives().rlib && types.archives().staticlib);
        assert!(types.requires_split_link());
        let types = root_crate_types(b"#![crate_type = \"rlib\"]\npub fn f() {}")?;
        assert_eq!(types.external_linkers(), 0);
        assert!(!types.requires_split_link());
        Ok(())
    }
}
