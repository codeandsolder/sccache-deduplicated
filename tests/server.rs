#![cfg(all(
    target_os = "linux",
    feature = "dist-client",
    feature = "dist-server",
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
    let mut system = harness::DistSystem::new_cold(&harness::sccache_path(), root.path());
    system.add_scheduler();
    let mut client = harness::sccache_client_cfg();
    system.configure_client(&mut client);
    let socket = root.path().join("occupied-node.sock");
    let (node, _storage) =
        harness::prepare_origin_node(client, socket.clone(), listener.local_addr()?)?;
    let config = root.path().join("node.json");
    std::fs::write(&config, serde_json::to_vec(&node)?)?;
    let output = harness::sccache_command()
        .args(["--peer", "node", "--config"])
        .arg(&config)
        .output()?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("bind distributed HTTPS listener")
            && stderr.contains("Address already in use"),
        "startup did not reach the expected bind failure: {stderr}"
    );
    assert!(!socket.exists());
    Ok(())
}
