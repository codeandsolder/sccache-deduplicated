//! Shared actual-Cargo workspace fixtures for read-only graph discovery.
use super::*;

fn write(root: &Path, path: &str, body: &str) -> Result<()> {
    let path = root.join(path);
    fs::create_dir_all(path.parent().context("missing fixture parent")?)?;
    fs::write(path, body)?;
    Ok(())
}

pub(super) fn fixture(root: &Path) -> Result<()> {
    write(
        root,
        "Cargo.toml",
        r#"
[workspace]
members = ["app", "single", "ambiguous"]
default-members = ["app"]
exclude = ["optional", "dev"]
resolver = "3"
"#,
    )?;
    write(
        root,
        "app/Cargo.toml",
        r#"
[package]
name = "app"
version = "0.1.0"
edition = "2024"
default-run = "second"
[features]
extra = ["dep:optional"]
[dependencies]
optional = { path = "../optional", optional = true }
[dev-dependencies]
dev = { path = "../dev" }
[[bin]]
name = "second"
path = "src/bin/second.rs"
required-features = ["extra"]
[[example]]
name = "library"
path = "examples/library.rs"
crate-type = ["lib"]
"#,
    )?;
    for path in [
        "app/src/main.rs",
        "app/src/bin/second.rs",
        "app/examples/demo.rs",
        "single/src/main.rs",
        "ambiguous/src/main.rs",
        "ambiguous/src/bin/other.rs",
    ] {
        write(
            root,
            path,
            "fn main() { panic!(\"graph discovery must not execute a binary\"); }",
        )?;
    }
    write(root, "app/examples/library.rs", "")?;
    for name in ["single", "ambiguous", "optional", "dev"] {
        write(
            root,
            &format!("{name}/Cargo.toml"),
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )?;
    }
    for name in ["optional", "dev"] {
        write(root, &format!("{name}/src/lib.rs"), "")?;
        write(
            root,
            &format!("{name}/.sccache-runtime-packages"),
            &format!("lib{name}-dev\n"),
        )?;
    }
    // A selected build script is in the graph but must never execute.
    write(
        root,
        "app/build.rs",
        "fn main() { panic!(\"graph discovery must not build\"); }",
    )?;
    Ok(())
}

pub(super) fn repository_toolchain() -> Result<OsString> {
    let pin: toml::Value = toml::from_str(include_str!("../../../rust-toolchain.toml"))?;
    let channel = pin
        .get("toolchain")
        .and_then(|toolchain| toolchain.get("channel"))
        .and_then(toml::Value::as_str)
        .context("missing repository toolchain channel")?;
    Ok(format!("+{channel}").into())
}

pub(super) fn request(root: &Path, command: &str, extra: &[&str]) -> Result<Vec<OsString>> {
    let mut args = vec![repository_toolchain()?];
    args.extend(["--color", "never", command, "--offline", "--manifest-path"].map(OsString::from));
    args.push(root.join("Cargo.toml").into_os_string());
    args.extend(extra.iter().map(OsString::from));
    Ok(args)
}
