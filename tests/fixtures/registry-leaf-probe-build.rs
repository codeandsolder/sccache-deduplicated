use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("probe");
    fs::create_dir(&output).unwrap();
    let status = Command::new(env::var_os("RUSTC_WRAPPER").unwrap())
        .arg(env::var_os("RUSTC").unwrap())
        .args([
            "--crate-name=nested_leaf",
            "--crate-type=lib",
            "--edition=2021",
            "--emit=dep-info,metadata",
            "--out-dir",
        ])
        .arg(&output)
        .arg("build/probe.rs")
        .env("LEAF_VALUE", "from-script")
        .status()
        .unwrap();
    assert!(status.success());
    assert!(
        fs::metadata(output.join("libnested_leaf.rmeta"))
            .unwrap()
            .len()
            > 0
    );
    let dep_info = fs::read_to_string(output.join("nested_leaf.d")).unwrap();
    assert!(dep_info.contains("probe.rs"));
    assert!(dep_info.contains("LEAF_VALUE=from-script"));
}
