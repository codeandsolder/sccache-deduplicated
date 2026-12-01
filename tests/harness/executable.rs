//! Resolve test subjects on the execution host, not the archive producer.
//!
//! Nextest supplies the remapped executable path to integration tests. A
//! direct Cargo test has no Nextest runner and uses Cargo's compile-time path.
macro_rules! test_binary {
    ($name:literal) => {{
        static PATH: std::sync::LazyLock<String> =
            std::sync::LazyLock::new(|| match std::env::var(concat!("NEXTEST_BIN_EXE_", $name)) {
                Ok(path) => path,
                Err(error) => {
                    assert!(
                        std::env::var_os("NEXTEST").is_none(),
                        "Nextest did not provide the relocated {} executable: {error}",
                        $name
                    );
                    env!(concat!("CARGO_BIN_EXE_", $name)).to_owned()
                }
            });
        PATH.as_str()
    }};
}

pub(crate) use test_binary;
