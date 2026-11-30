#![cfg(all(
    target_os = "linux",
    feature = "dist-client",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

pub mod harness;

use anyhow::Result;
use std::net::TcpListener;

#[test]
fn test_server_port_in_use() -> Result<()> {
    // Bind an arbitrary free port and keep the listener alive throughout the
    // startup attempt. No production config or CI cache settings may leak in.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let root = tempfile::tempdir()?;
    let config = root.path().join("config.toml");
    std::fs::write(
        &config,
        r#"
[dist]
scheduler_url = "http://127.0.0.1:1"

[dist.native]
endpoint = "http://127.0.0.1:1"
platform_contract = "test-platform"
request_timeout_secs = 120
build_timeout_secs = 600
renewal_interval_secs = 15
max_metadata_bytes = 67108864
max_result_bytes = 1073741824
"#,
    )?;
    let output = harness::sccache_command()
        .arg("--start-server")
        .env("SCCACHE_CONF", config)
        .env("SCCACHE_CACHED_CONF", root.path().join("cached-config"))
        .env(
            "SCCACHE_SERVER_PORT",
            listener.local_addr()?.port().to_string(),
        )
        .env_remove("SCCACHE_SERVER_UDS")
        .output()?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Server startup failed: Address in use"),
        "startup did not reach the expected bind failure: {stderr}"
    );
    Ok(())
}
