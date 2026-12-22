#[test]
fn published_binary_is_runnable() {
    let binary = std::env::var("CARGO_BIN_EXE_native-plan-fixture")
        .expect("Cargo supplies the binary to the running integration test");
    assert_eq!(binary, env!("CARGO_BIN_EXE_native-plan-fixture"));
    let output = std::process::Command::new(&binary)
        .output()
        .unwrap_or_else(|error| panic!("cannot launch {binary}: {error}"));
    assert!(output.status.success());
    assert_eq!(output.stdout, b"native-plan-ok\n");
}

#[test]
fn published_test_scratch_is_accessible() {
    let directory = env!("CARGO_TARGET_TMPDIR");
    assert_eq!(
        std::env::var("CARGO_TARGET_TMPDIR").unwrap(),
        directory,
        "the compiled test and its caller must agree on the runtime directory"
    );
    let path = std::path::Path::new(directory).join("runtime-witness");
    std::fs::write(&path, b"caller scratch").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"caller scratch");
    std::fs::remove_file(path).unwrap();
}
