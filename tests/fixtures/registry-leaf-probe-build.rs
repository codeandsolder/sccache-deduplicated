use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("probe");
    fs::create_dir(&output).unwrap();
    let mut previous = None;
    for value in ["first-setting", "second-setting"] {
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
            .env("LEAF_VALUE", value)
            .status()
            .unwrap();
        assert!(status.success());
        let metadata = fs::read(output.join("libnested_leaf.rmeta")).unwrap();
        assert!(!metadata.is_empty());
        assert_ne!(previous.replace(metadata.clone()).as_ref(), Some(&metadata));
        let dep_info = fs::read_to_string(output.join("nested_leaf.d")).unwrap();
        assert!(dep_info.contains("probe.rs"));
        assert!(dep_info.contains(&format!("LEAF_VALUE={value}")));
    }
    // Like real build scripts, remove temporary probes before packaging generated sources.
    fs::remove_dir_all(&output).unwrap();
}
