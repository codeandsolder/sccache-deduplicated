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
        mesh.install(Arc::clone(&link), mesh.topology_epoch())?;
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
    drop(mesh);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reliable_exchange_survives_concurrent_route_measurements() -> Result<()> {
    let local = PeerId::from_digest([3; 32]);
    let remote = PeerId::from_digest([4; 32]);
    let mesh = Arc::new(Mesh::new(local, Role::Node, Policy::default()));
    let mut links = Vec::new();
    let mut responders = Vec::new();
    for index in 1_u8..=64 {
        let path = NetworkPath::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, index)),
        );
        let peer = RemotePeer {
            id: remote,
            role: Role::Scheduler,
            local_path: path,
            remote_path: NetworkPath::new(path.remote, path.local),
        };
        let (link, queues) = Link::new(local, peer, local, [index; 16]);
        mesh.install(Arc::clone(&link), mesh.topology_epoch())?;
        links.push(Arc::clone(&link));
        let (_data, mut lifecycle, _priority) = queues;
        responders.push(tokio_util::task::AbortOnDropHandle::new(tokio::spawn(
            async move {
                while let Some(frame) = lifecycle.recv().await {
                    if let Frame::Call {
                        id,
                        method: OPEN,
                        body,
                    } = frame.frame
                    {
                        link.reply(id, Ok(body));
                    }
                }
            },
        )));
    }
    let measuring = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let mut sample = 0_u64;
        loop {
            for link in &links {
                sample = sample
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                link.record_rtt(Duration::from_micros(1 + sample % 10000));
            }
            tokio::task::yield_now().await;
        }
    }));
    tokio::time::timeout(Duration::from_secs(10), async {
        for sequence in 0_u32..256 {
            let payload = sequence.to_le_bytes();
            assert_eq!(
                mesh.exchange((remote, Role::Scheduler), OPEN, &payload)
                    .await?,
                payload
            );
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    drop(measuring);
    drop(responders);
    Ok(())
}

#[test]
fn lost_cancellation_cannot_be_implicitly_acknowledged_by_window_advancement() -> Result<()> {
    let session = SenderSession::new()?;
    let receiver = Session {
        lane: Lane::Control,
        client: session.client,
        receiver: [7; 16],
    };
    for number in 0..WINDOW {
        assert_eq!(session.allocate()?, Some(number));
        session.release(number, number != 0, None);
    }
    assert_eq!(session.allocate()?, None);
    let batch = session
        .retirement_batch(receiver)
        .context("missing dispositions")?;
    assert_eq!(batch.cancelled, [1, 0, 0, 0]);
    assert_eq!(
        batch.numbers().filter(|(_, accepted)| *accepted).count(),
        usize::try_from(WINDOW - 1)?
    );
    let replay = session
        .retirement_batch(receiver)
        .context("lost disposition retry")?;
    assert_eq!(encode(&replay)?, encode(&batch)?);
    session.acknowledged(&batch);
    assert_eq!(session.allocate()?, Some(WINDOW));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn idle_retirement_cannot_race_a_call_waiting_for_session_open() -> Result<()> {
    let client = Client::default();
    let peer = (PeerId::from_digest([9; 32]), Role::Scheduler);
    let first = client.session(peer, Lane::Control)?;
    // The logical operation is alive before its OPEN reply and sequence.
    tokio::time::advance(idle_lifetime()).await;
    assert!(first.0.alive());
    let second = client.session(peer, Lane::Control)?;
    assert!(Arc::ptr_eq(&first.0, &second.0));
    let original = Arc::clone(&first.0);
    drop(first);
    drop(second);
    tokio::time::advance(idle_lifetime()).await;
    assert!(!original.alive());
    assert!(original.acquire().is_err());
    let replacement = client.session(peer, Lane::Control)?;
    assert!(!Arc::ptr_eq(&original, &replacement.0));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unacknowledged_dispositions_keep_connectivity_until_session_expiry() -> Result<()> {
    let session = SenderSession::new()?;
    let owner = Arc::new(());
    let observer = Arc::downgrade(&owner);
    let number = session.allocate()?.context("sequence")?;
    session.release(number, false, Some(owner));
    assert!(observer.upgrade().is_some());
    tokio::time::advance(idle_lifetime()).await;
    assert!(!session.alive());
    assert!(observer.upgrade().is_none());
    Ok(())
}
