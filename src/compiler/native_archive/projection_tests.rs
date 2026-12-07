//! Explicit compiler-stage oracle, not a local execution fallback.
use anyhow::{Context, Result, ensure};
use fs_err as fs;
use sccache_build::{BlobRef, ContentId, archive::ArchiveProjection};
use std::{io::Cursor, path::Path, process::Command};

fn run(rustc: &Path, root: &Path, args: &[&str]) -> Result<()> {
    let output = Command::new(rustc).current_dir(root).args(args).output()?;
    ensure!(
        output.status.success(),
        "compiler stage oracle: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn reference(data: &[u8]) -> Result<BlobRef> {
    Ok(BlobRef {
        id: ContentId::of(data),
        size: u64::try_from(data.len())?,
    })
}

fn build_dependency(
    rustc: &Path,
    root: &Path,
    docs: &str,
    embed: bool,
    value: u32,
) -> Result<(Vec<u8>, Vec<u8>, ArchiveProjection)> {
    fs::write(
        root.join("dependency.rs"),
        format!("/// {docs}\n#[inline(never)]\npub fn value() -> u32 {{ {value} }}\n"),
    )?;
    run(
        rustc,
        root,
        &[
            "--edition=2024",
            "--crate-name=projection_dependency",
            "--crate-type=rlib",
            "--emit=metadata,link",
            "--out-dir=deps",
            "-Copt-level=2",
            "-Cembed-bitcode=yes",
            "-Zmetadata-crate-hash=no",
            if embed {
                "-Zembed-metadata=yes"
            } else {
                "-Zembed-metadata=no"
            },
            "dependency.rs",
        ],
    )?;
    let bytes = fs::read(root.join("deps/libprojection_dependency.rlib"))?;
    let metadata = fs::read(root.join("deps/libprojection_dependency.rmeta"))?;
    let recipe = ArchiveProjection::derive(reference(&bytes)?, &bytes)?
        .context("pinned rustc metadata wrapper was not projected")?;
    Ok((bytes, metadata, recipe))
}

fn verify_link(
    rustc: &Path,
    root: &Path,
    archive: &[u8],
    recipe: &ArchiveProjection,
    lto: &str,
) -> Result<()> {
    let args = [
        "--edition=2024",
        "--crate-name=projection_consumer",
        "--crate-type=bin",
        "--emit=link",
        "--out-dir=out",
        "-Copt-level=2",
        lto,
        "--extern=projection_dependency=deps/libprojection_dependency.rlib",
        "--extern=projection_dependency=deps/libprojection_dependency.rmeta",
        "-Ldependency=deps",
    ];
    let mut codegen = args.to_vec();
    codegen.extend(["-Zno-link", "consumer.rs"]);
    run(rustc, root, &codegen)?;
    let mut link = args.to_vec();
    link.extend([
        "-Csave-temps",
        "-Zlink-only",
        "out/projection_consumer.rlink",
    ]);
    run(rustc, root, &link)?;
    let expected = fs::read(root.join("out/projection_consumer"))?;
    let mut projected = Vec::new();
    recipe.materialize(
        reference(archive)?,
        &mut Cursor::new(archive),
        &mut projected,
    )?;
    fs::write(root.join("deps/libprojection_dependency.rlib"), &projected)?;
    fs::remove_file(root.join("deps/libprojection_dependency.rmeta"))?;
    run(rustc, root, &link)?;
    assert_eq!(expected, fs::read(root.join("out/projection_consumer"))?);
    let output = Command::new(root.join("out/projection_consumer")).output()?;
    assert!(output.status.success());
    assert_eq!(output.stdout, b"42\n");
    Ok(())
}

fn oracle_rustc() -> Result<std::path::PathBuf> {
    std::env::var_os("RUSTC")
        .or_else(|| option_env!("RUSTC").map(Into::into))
        .map(std::path::PathBuf::from)
        .or_else(|| which::which("rustc").ok())
        .context("rustc not found")
}

#[cfg(feature = "dist-server")]
pub(crate) fn projection_archive_fixture() -> Result<Vec<u8>> {
    let rustc = oracle_rustc()?;
    let temp = tempfile::tempdir()?;
    std::fs::create_dir(temp.path().join("deps"))?;
    let (bytes, _, _) = build_dependency(&rustc, temp.path(), "HTTP projection fixture", true, 42)?;
    Ok(bytes)
}

#[test]
fn native_rust_archive_projection_preserves_real_link_outputs() -> Result<()> {
    let rustc = oracle_rustc()?;
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fs::create_dir(root.join("deps"))?;
    fs::create_dir(root.join("out"))?;
    fs::write(
        root.join("consumer.rs"),
        b"fn main() { println!(\"{}\", projection_dependency::value()); }",
    )?;
    for embed in [false, true] {
        let (first, metadata, a) =
            build_dependency(&rustc, root, "first documentation", embed, 42)?;
        let (second, _, b) = build_dependency(
            &rustc,
            root,
            "much longer second documentation with different metadata",
            embed,
            42,
        )?;
        assert_ne!(a.original(), b.original());
        assert_eq!(a.projected(), b.projected());
        let (_, _, changed) = build_dependency(&rustc, root, "first documentation", embed, 43)?;
        assert_ne!(changed.projected(), a.projected());
        for lto in ["-Clto=off", "-Clto=thin", "-Clto=fat"] {
            fs::write(root.join("deps/libprojection_dependency.rlib"), &first)?;
            fs::write(root.join("deps/libprojection_dependency.rmeta"), &metadata)?;
            verify_link(&rustc, root, &first, &a, lto)?;
        }
        assert_ne!(first, second);
    }
    Ok(())
}
