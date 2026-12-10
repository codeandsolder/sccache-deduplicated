use super::*;
use crate::{
    NetworkPath,
    mesh::{Link, Policy, RemotePeer, wire::Frame},
};
use std::net::{IpAddr, Ipv4Addr};

#[tokio::test(start_paused = true)]
async fn full_hedge_window_cannot_hide_a_later_reachable_path() -> Result<()> {
    let local = PeerId::from_digest([1; 32]);
    let remote = PeerId::from_digest([2; 32]);
    let mesh = Arc::new(Mesh::new(local, Role::Node, Policy::default()));
    let mut stalled = Vec::new();
    for index in 0..=MAX_HEDGES {
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(index + 1)?));
        let local_address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let path = NetworkPath::new(local_address, address);
        let peer = RemotePeer {
            id: remote,
            role: Role::Scheduler,
            local_path: path,
            remote_path: NetworkPath::new(path.remote, path.local),
        };
        let (link, queues) = Link::new(local, peer, local, [u8::try_from(index)?; 16]);
        let healthy = index == MAX_HEDGES;
        link.record_rtt(Duration::from_millis(if healthy { 2 } else { 1 }));
        mesh.install(Arc::clone(&link))?;
        if healthy {
            let (_data, mut lifecycle, _priority) = queues;
            tokio::spawn(async move {
                if let Some(frame) = lifecycle.recv().await
                    && let Frame::Call {
                        id,
                        method: OPEN,
                        body,
                    } = frame.frame
                {
                    link.reply(id, Ok(body));
                }
            });
        } else {
            // The path remains established and apparently fast, but none
            // of its queued calls can receive a physical reply.
            stalled.push((link, queues));
        }
    }
    let reply = tokio::time::timeout(
        Duration::from_secs(2),
        mesh.exchange((remote, Role::Scheduler), OPEN, b"healthy interface"),
    )
    .await??;
    assert_eq!(reply, b"healthy interface");
    assert!(stalled.iter().all(|(link, _)| !link.has_pending(1)));
    Ok(())
}
