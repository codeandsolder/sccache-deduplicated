use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[path = "../../build_support/release_contract.rs"]
mod release_contract;

fn identity_field<'a>(source: &'a str, name: &str) -> io::Result<&'a str> {
    let value = release_contract::field(source, name)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(io::Error::other(format!(
            "invalid identity declaration {name}"
        )));
    }
    Ok(value)
}

fn main() -> io::Result<()> {
    let protocol = Path::new("../../contrib/codeandsolder/release-protocol.env");
    println!("cargo:rerun-if-changed={}", protocol.display());
    let source = fs::read_to_string(protocol)?;
    let epoch = release_contract::epoch(&source, "result_epoch")?;
    let execution = identity_field(&source, "result_identity_execution_schema")?;
    let compiler = identity_field(&source, "result_identity_compiler_schema")?;
    let domain = identity_field(&source, "result_identity_key_domain")?;
    let generated = format!(
        "/// Durable action/result namespace generation, independent of CAS representation.\n\
         pub const RESULT_EPOCH: u64 = {epoch}u64;\n\
         pub(super) const EXECUTION_SCHEMA: &str = \"{execution}\";\n\
         pub(super) const COMPILER_SCHEMA: &str = \"{compiler}\";\n\
         pub(super) const KEY_DOMAIN: &[u8] = b\"{domain}\\0\";\n"
    );
    let out = PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| io::Error::other("missing Cargo output directory"))?,
    );
    fs::write(out.join("result-identity.rs"), generated)
}
