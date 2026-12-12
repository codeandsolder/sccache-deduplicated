use std::{fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    let protocol = PathBuf::from("../../contrib/codeandsolder/release-protocol.env");
    println!("cargo:rerun-if-changed={}", protocol.display());
    let source = fs::read_to_string(protocol)?;
    let mut epochs = source
        .lines()
        .filter_map(|line| line.strip_prefix("result_epoch="));
    let epoch = epochs
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|epoch| *epoch != 0 && epochs.next().is_none())
        .ok_or_else(|| io::Error::other("invalid result identity epoch"))?;
    let out = PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| io::Error::other("missing Cargo output directory"))?,
    );
    fs::write(out.join("result-epoch.rs"), format!("{epoch}u64"))
}
