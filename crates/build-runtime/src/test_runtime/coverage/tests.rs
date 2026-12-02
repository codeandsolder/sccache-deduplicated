use super::*;
use serde_json::json;

fn path(name: &str) -> Result<TreePath> {
    TreePath::new(name.as_bytes().to_vec())
}

fn image(id: &[u8], file: &str, structural: &str) -> Result<ImageCoverage> {
    let source = json!({
        "type": "llvm.coverage.json.export",
        "version": "2.0.1",
        "data": [{"functions": [
            {"name": "shared", "filenames": [file], "regions": [[1, 1, 4, 1, 0, 0, 0, 0], [8, 1, 10, 1, 0, 0, 0, 0]]},
            {"name": "external", "filenames": ["/rust/library/core.rs"], "regions": [[1, 1, 2, 1, 0, 0, 0, 0]]}
        ]}]
    });
    ImageCoverage::parse(
        ContentId::of(id),
        &serde_json::to_vec(&source)?,
        BTreeSet::from([path(structural)?]),
        |name| {
            if name.starts_with("/rust/") {
                Ok(None)
            } else {
                path(name).map(Some)
            }
        },
    )
}

#[test]
fn shared_symbols_cannot_prove_which_image_executed() -> Result<()> {
    let harness = image(b"harness", "harness.rs", "lib.rs")?;
    let child = image(b"child", "child.rs", "main.rs")?;
    let index = CoverageIndex::new([&harness, &child])?;
    let profile = "shared\n123\n2\n0\n1\nexternal\n456\n1\n1\n";
    let exact = index.attribute(&[Profile::parse(
        ProfileImage::Exact(ContentId::of(b"harness")),
        profile,
    )?])?;
    assert_eq!(
        exact.ranges,
        BTreeSet::from([SourceRange {
            path: path("harness.rs")?,
            first_line: 1,
            last_line: 10,
        }])
    );
    assert_eq!(exact.structural, BTreeSet::from([path("lib.rs")?]));
    let both = index.attribute(&[Profile::parse(ProfileImage::Ambiguous, profile)?])?;
    assert_eq!(both.ranges.len(), 2);
    assert_eq!(
        both.structural,
        BTreeSet::from([path("lib.rs")?, path("main.rs")?])
    );
    Ok(())
}

#[test]
fn incomplete_evidence_is_rejected() -> Result<()> {
    let harness = image(b"harness", "harness.rs", "lib.rs")?;
    let index = CoverageIndex::new([&harness])?;
    assert!(index.attribute(&[]).is_err());
    let wrong = Profile::parse(
        ProfileImage::Exact(ContentId::of(b"wrong")),
        "shared\n1\n1\n1\n",
    )?;
    assert!(index.attribute(&[wrong]).is_err());
    let unknown = Profile::parse(ProfileImage::Ambiguous, "unknown\n1\n1\n1\n")?;
    assert!(index.attribute(&[unknown]).is_err());
    assert!(CoverageIndex::new([&harness, &harness]).is_err());
    for text in [
        "shared\n1\n2\n1",
        "shared\n1\n1\n0",
        "shared\n1\n1\n1\n$bitmap\n",
        "shared\n1\n0\n",
    ] {
        assert!(Profile::parse(ProfileImage::Ambiguous, text).is_err());
    }
    Ok(())
}

#[test]
fn invalid_region_or_unknown_source_cannot_drop_coverage() -> Result<()> {
    let export = |region: serde_json::Value| {
        json!({
            "type": "llvm.coverage.json.export",
            "version": "2.0.1",
            "data": [{"functions": [{"name": "shared", "filenames": ["source.rs"], "regions": [region]}]}]
        })
    };
    for region in [
        json!([1, 1, 2]),
        json!([1, 1, 2, 1, 0, 9]),
        json!([4, 1, 2, 1, 0, 0]),
    ] {
        assert!(
            ImageCoverage::parse(
                ContentId::of(b"image"),
                &serde_json::to_vec(&export(region))?,
                BTreeSet::new(),
                |name| path(name).map(Some)
            )
            .is_err()
        );
    }
    assert!(
        ImageCoverage::parse(
            ContentId::of(b"image"),
            &serde_json::to_vec(&export(json!([1, 1, 2, 1, 0, 0])))?,
            BTreeSet::new(),
            |_| anyhow::bail!("unknown source")
        )
        .is_err()
    );
    Ok(())
}
