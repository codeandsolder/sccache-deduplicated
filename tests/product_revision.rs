//! Independent Git fixtures exercise the actual root build-script revision function.
#[path = "../build_support/product_revision.rs"]
mod product_revision;

use anyhow::{Context, Result, ensure};
use std::{fs, path::Path, process::Command};

fn git(root: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git").current_dir(root).args(args).output()?;
    ensure!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

#[test]
fn dirty_product_revision_covers_every_production_crate_and_new_sources() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    // Build an independent list from the real repository's production crate
    // directory, not from the source-identity manifest being tested.
    let project = Path::new(".");
    let mut source_files = Vec::new();
    for entry in fs::read_dir(project.join("crates"))? {
        let entry = entry?;
        let relative = entry.path().strip_prefix(project)?.to_owned();
        if entry.path().join("Cargo.toml").is_file() {
            for file in [relative.join("Cargo.toml"), relative.join("src/lib.rs")] {
                assert!(
                    product_revision::INPUTS
                        .iter()
                        .any(|input| file.starts_with(input)),
                    "untracked product source {}",
                    file.display()
                );
                source_files.push(file);
            }
        }
    }
    for input in product_revision::INPUTS {
        let path = root.join(input);
        let source = project.join(input);
        let file = if source.is_dir() {
            path.join("fixture.rs")
        } else {
            path
        };
        fs::create_dir_all(file.parent().context("missing fixture parent")?)?;
        fs::write(file, "original")?;
    }
    for file in &source_files {
        let path = root.join(file);
        fs::create_dir_all(path.parent().context("missing crate fixture parent")?)?;
        fs::write(path, "original")?;
    }
    fs::write(root.join("source-revision"), "$Format:%H$")?;
    git(&root, &["init", "-q"])?;
    git(&root, &["add", "."])?;
    git(
        &root,
        &[
            "-c",
            "user.name=Revision Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        ],
    )?;
    let clean = git(&root, &["rev-parse", "HEAD"])?;
    assert_eq!(product_revision::revision(&root)?, clean);
    let mut digests = std::collections::BTreeSet::new();
    for file in source_files {
        let path = root.join(file);
        fs::write(&path, "modified")?;
        let dirty = product_revision::revision(&root)?;
        assert!(dirty.starts_with(&format!("{clean}-dirty-")));
        assert!(digests.insert(dirty));
        fs::write(&path, "original")?;
    }
    let added = root.join("crates/rust-build/src/new_module.rs");
    fs::write(&added, "new")?;
    assert!(product_revision::revision(&root)?.starts_with(&format!("{clean}-dirty-")));
    fs::remove_file(added)?;
    let new_crate = root.join("crates/new-production-crate");
    fs::create_dir(&new_crate)?;
    fs::write(
        new_crate.join("Cargo.toml"),
        "[package]\nname = \"new-crate\"\n",
    )?;
    assert!(product_revision::revision(&root)?.starts_with(&format!("{clean}-dirty-")));
    fs::remove_dir_all(new_crate)?;
    assert_eq!(product_revision::revision(&root)?, clean);
    Ok(())
}

#[test]
fn exported_archive_revision_and_unknown_marker() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let marker = root.join("source-revision");
    let sha = "0123456789abcdef0123456789abcdef01234567";
    fs::write(&marker, sha)?;
    assert_eq!(product_revision::revision(&root)?, sha);
    fs::write(&marker, "$Format:%H$")?;
    assert_eq!(product_revision::revision(&root)?, "unknown");
    Ok(())
}
