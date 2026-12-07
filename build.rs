//! Embed the source revision without depending on deployment environment.
//! Git archives carry the commit through export-subst; live checkouts resolve
//! HEAD and track its ref even when only the commit metadata changes.

#[path = "build_support/product_revision.rs"]
mod product_revision;

use product_revision::{revision, watch};
use std::{fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    let root = std::env::current_dir()?.canonicalize()?;
    for path in product_revision::INPUTS {
        watch(&root.join(path));
    }
    let output = PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| io::Error::other("missing Cargo output directory"))?,
    );
    let protocol = root.join("contrib/codeandsolder/release-protocol.env");
    watch(&protocol);
    let config = fs::read_to_string(protocol)?;
    let epoch = config
        .lines()
        .find_map(|line| line.strip_prefix("cache_epoch="))
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|epoch| *epoch != 0)
        .ok_or_else(|| io::Error::other("invalid persistent cache epoch"))?;
    fs::write(output.join("cache-epoch.rs"), format!("{epoch}u64"))?;
    let revision = revision(&root)?;
    fs::write(output.join("source-revision"), &revision)?;
    fs::write(
        output.join("build-version"),
        format!("{} ({revision})", env!("CARGO_PKG_VERSION")),
    )
}
