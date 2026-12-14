use super::*;
use crate::{
    NetworkPath,
    mesh::{Policy, ReliablePolicy, decode},
};
use anyhow::Context as _;
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

fn peer(byte: u8) -> Result<RemotePeer> {
    let path = NetworkPath::new("127.0.0.1".parse()?, "127.0.0.2".parse()?);
    Ok(RemotePeer {
        id: PeerId::from_digest([byte; 32]),
        role: Role::Node,
        local_path: path,
        remote_path: NetworkPath::new(path.remote, path.local),
    })
}

fn mesh() -> Arc<Mesh> {
    Arc::new(Mesh::new(
        PeerId::from_digest([1; 32]),
        Role::Scheduler,
        Policy::default(),
        [1; 16],
    ))
}

const POLICY: ReliablePolicy = ReliablePolicy {
    lane: Lane::Control,
    timeout: Duration::from_secs(10),
    max_request: 32,
    max_reply: 32,
};

fn request(session: Session, number: u64, body: Vec<u8>) -> Invoke {
    Invoke {
        sequence: Sequence { session, number },
        method: 19,
        body,
    }
}

async fn invoke(mesh: &Arc<Mesh>, peer: RemotePeer, request: Invoke) -> Result<ExchangeReply> {
    decode(
        &mesh
            .reliable
            .server
            .invoke(mesh, peer, request, Lane::Control)
            .await?,
    )
}

#[tokio::test]
async fn registered_methods_cannot_cross_transport_execution_modes() -> Result<()> {
    let mesh = mesh();
    let owner = peer(2)?;
    let count = Arc::new(AtomicUsize::new(0));
    let ordinary = mesh.register_control(18, {
        let count = Arc::clone(&count);
        move |_, body| {
            count.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(body))
        }
    })?;
    let reliable = mesh.register_reliable(19, POLICY, {
        let count = Arc::clone(&count);
        move |_, body: Vec<u8>| {
            count.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(body))
        }
    })?;
    assert!(mesh.handler(19, false).is_none());
    assert!(mesh.handler(18, true).is_none());
    let transport = u16::MAX - 2;
    assert!(mesh.handler(transport, false).is_some());
    assert!(mesh.handler(transport, true).is_none());
    assert!(
        mesh.register(transport, |_, body| std::future::ready(Ok(body)))
            .is_err()
    );
    let session = mesh
        .reliable
        .server
        .open(&mesh, owner, [4; 16], Lane::Control)?;
    let mut invalid = request(session, 0, vec![7]);
    invalid.method = 18;
    assert!(matches!(
        invoke(&mesh, owner, invalid).await?,
        ExchangeReply::Rejected(_)
    ));
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert!(
        matches!(invoke(&mesh, owner, request(session, 1, vec![7])).await?, ExchangeReply::Complete(bytes) if bytes == [7])
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
    drop(ordinary);
    drop(reliable);
    assert!(mesh.handler(18, false).is_none());
    assert!(mesh.handler(19, true).is_none());
    Ok(())
}

#[tokio::test]
async fn duplicates_join_one_execution_and_do_not_cross_principals() -> Result<()> {
    let mesh = mesh();
    let owner = peer(2)?;
    let stranger = peer(3)?;
    let count = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let _operation = mesh.register_reliable(19, POLICY, {
        let (count, entered, release) = (
            Arc::clone(&count),
            Arc::clone(&entered),
            Arc::clone(&release),
        );
        move |_, body| {
            let (count, entered, release) = (
                Arc::clone(&count),
                Arc::clone(&entered),
                Arc::clone(&release),
            );
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                entered.notify_one();
                release.notified().await;
                Ok(body)
            }
        }
    })?;
    let session = mesh
        .reliable
        .server
        .open(&mesh, owner, [4; 16], Lane::Control)?;
    let first = tokio::spawn({
        let mesh = Arc::clone(&mesh);
        async move { invoke(&mesh, owner, request(session, 0, vec![7])).await }
    });
    entered.notified().await;
    assert!(matches!(
        invoke(&mesh, stranger, request(session, 0, vec![7])).await?,
        ExchangeReply::SessionLost
    ));
    assert!(matches!(
        invoke(&mesh, owner, request(session, 0, vec![8])).await?,
        ExchangeReply::Rejected(_)
    ));
    let duplicate = tokio::spawn({
        let mesh = Arc::clone(&mesh);
        async move { invoke(&mesh, owner, request(session, 0, vec![7])).await }
    });
    // Loss of the original connection waiter is not logical cancellation.
    first.abort();
    assert!(first.await.is_err_and(|error| error.is_cancelled()));
    release.notify_one();
    assert!(matches!(duplicate.await??, ExchangeReply::Complete(bytes) if bytes == [7]));
    assert!(
        matches!(invoke(&mesh, owner, request(session, 0, vec![7])).await?, ExchangeReply::Complete(bytes) if bytes == [7])
    );
    mesh.reliable.server.retire(
        owner,
        &Retirement {
            session,
            floor: 0,
            accepted: [1, 0, 0, 0],
            cancelled: [0; 4],
        },
    );
    assert!(matches!(
        invoke(&mesh, owner, request(session, 0, vec![7])).await?,
        ExchangeReply::Retired
    ));
    assert_eq!(count.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn sparse_retirement_and_expiry_cannot_resurrect_a_delayed_request() -> Result<()> {
    let mesh = mesh();
    let owner = peer(2)?;
    let count = Arc::new(AtomicUsize::new(0));
    let _operation = mesh.register_reliable(19, POLICY, {
        let count = Arc::clone(&count);
        move |_, body| {
            count.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(body))
        }
    })?;
    let session = mesh
        .reliable
        .server
        .open(&mesh, owner, [4; 16], Lane::Control)?;
    // A canceled exchange's retirement can arrive before its first packet.
    mesh.reliable.server.retire(
        owner,
        &Retirement {
            session,
            floor: 0,
            accepted: [0; 4],
            cancelled: [1 << 3, 0, 0, 0],
        },
    );
    assert!(matches!(
        invoke(&mesh, owner, request(session, 3, vec![3])).await?,
        ExchangeReply::Retired
    ));
    assert!(
        matches!(invoke(&mesh, owner, request(session, 2, vec![2])).await?, ExchangeReply::Complete(bytes) if bytes == [2])
    );
    mesh.reliable.server.retire(
        owner,
        &Retirement {
            session,
            floor: 0,
            accepted: [1 << 2, 0, 0, 0],
            cancelled: [3, 0, 0, 0],
        },
    );
    // Stale acknowledgment cannot move the retirement floor backwards.
    mesh.reliable.server.retire(
        owner,
        &Retirement {
            session,
            floor: 0,
            accepted: [0; 4],
            cancelled: [0; 4],
        },
    );
    assert!(matches!(
        invoke(&mesh, owner, request(session, 2, vec![2])).await?,
        ExchangeReply::Retired
    ));
    tokio::time::advance(idle_lifetime() + Duration::from_secs(1)).await;
    let replacement = mesh
        .reliable
        .server
        .open(&mesh, owner, session.client, Lane::Control)?;
    assert_ne!(replacement.receiver, session.receiver);
    assert!(matches!(
        invoke(&mesh, owner, request(session, 4, vec![4])).await?,
        ExchangeReply::SessionLost
    ));
    assert!(
        matches!(invoke(&mesh, owner, request(replacement, 0, vec![5])).await?, ExchangeReply::Complete(bytes) if bytes == [5])
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn acknowledgement_releases_capacity_without_permitting_reexecution() -> Result<()> {
    let mesh = mesh();
    let owner = peer(2)?;
    let _operation = mesh.register_reliable(19, POLICY, |_, body| std::future::ready(Ok(body)))?;
    let session = mesh
        .reliable
        .server
        .open(&mesh, owner, [4; 16], Lane::Control)?;
    // Leave room for just one retained exchange. Busy is a definite
    // transport-level refusal; a retry of the same identity can progress.
    let _pressure = mesh
        .reliable
        .server
        .control
        .reserve(MAX_EXCHANGES - 1, 0)
        .context("reserve test pressure")?;
    assert!(matches!(
        invoke(&mesh, owner, request(session, 0, vec![1])).await?,
        ExchangeReply::Complete(_)
    ));
    assert!(matches!(
        invoke(&mesh, owner, request(session, 1, vec![2])).await?,
        ExchangeReply::Capacity
    ));
    // Keep an unrelated earlier sequence outstanding and retire a sparse one.
    mesh.reliable.server.retire(
        owner,
        &Retirement {
            session,
            floor: 0,
            accepted: [1, 0, 0, 0],
            cancelled: [0; 4],
        },
    );
    assert!(
        matches!(invoke(&mesh, owner, request(session, 1, vec![2])).await?, ExchangeReply::Complete(bytes) if bytes == [2])
    );
    assert!(matches!(
        invoke(&mesh, owner, request(session, 0, vec![1])).await?,
        ExchangeReply::Retired
    ));
    Ok(())
}

#[tokio::test]
async fn ordinary_sessions_cannot_exhaust_lifecycle_admission() -> Result<()> {
    let mesh = mesh();
    let owner = peer(2)?;
    for index in 0..MAX_SESSIONS {
        let nonce = u128::try_from(index)?.to_le_bytes();
        mesh.reliable
            .server
            .open(&mesh, owner, nonce, Lane::Ordinary)?;
    }
    assert!(
        mesh.reliable
            .server
            .open(&mesh, owner, [255; 16], Lane::Ordinary)
            .is_err()
    );
    let session = mesh
        .reliable
        .server
        .open(&mesh, owner, [255; 16], Lane::Control)?;
    let _operation = mesh.register_reliable(19, POLICY, |_, body| std::future::ready(Ok(body)))?;
    assert!(
        matches!(invoke(&mesh, owner, request(session, 0, vec![7])).await?, ExchangeReply::Complete(bytes) if bytes == [7])
    );
    let wrong = decode::<ExchangeReply>(
        &mesh
            .reliable
            .server
            .invoke(&mesh, owner, request(session, 1, vec![]), Lane::Ordinary)
            .await?,
    )?;
    assert!(matches!(wrong, ExchangeReply::Rejected(_)));
    Ok(())
}

#[tokio::test]
async fn abandoned_owned_reply_is_rolled_back_but_accepted_reply_is_not() -> Result<()> {
    let mesh = mesh();
    let owner = peer(2)?;
    let (cleaned, mut cleanup) = tokio::sync::mpsc::unbounded_channel();
    let _operation = mesh.register_reliable(19, POLICY, move |_, body: Vec<u8>| {
        let cleaned = cleaned.clone();
        let value = body[0];
        std::future::ready(PreparedReply::owned(Ok(body), move || {
            let _ = cleaned.send(value);
        }))
    })?;
    let session = mesh
        .reliable
        .server
        .open(&mesh, owner, [4; 16], Lane::Control)?;
    for number in 0..2 {
        assert!(matches!(
            invoke(
                &mesh,
                owner,
                request(session, number, vec![u8::try_from(number)?])
            )
            .await?,
            ExchangeReply::Complete(_)
        ));
    }
    for _ in 0..2 {
        assert!(matches!(
            mesh.reliable.server.retire(
                owner,
                &Retirement {
                    session,
                    floor: 0,
                    accepted: [2, 0, 0, 0],
                    cancelled: [1, 0, 0, 0],
                }
            ),
            ExchangeReply::Complete(_)
        ));
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), cleanup.recv()).await?,
        Some(0)
    );
    for number in 0..2 {
        assert!(matches!(
            invoke(&mesh, owner, request(session, number, vec![])).await?,
            ExchangeReply::Retired
        ));
    }
    assert!(matches!(
        invoke(&mesh, owner, request(session, 2, vec![2])).await?,
        ExchangeReply::Complete(_)
    ));
    // Receiver expiry must also release an unacknowledged, unclaimed resource.
    let receiver = mesh
        .reliable
        .server
        .lookup(owner, session)
        .context("receiver session disappeared")?;
    let expires = Instant::now() + idle_lifetime();
    assert!(receiver.expire_if_idle(expires));
    // A competing lookup cannot refresh an expired receiver, even with an
    // earlier timestamp obtained before the expiry lock was acquired.
    assert!(!receiver.touch(Instant::now()));
    assert!(receiver.expire_if_idle(Instant::now()));
    drop(receiver);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), cleanup.recv()).await?,
        Some(2)
    );
    assert!(cleanup.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn cancellation_during_blocking_creation_releases_late_resource() -> Result<()> {
    let mesh = mesh();
    let owner = peer(2)?;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(std::sync::Barrier::new(2));
    let (cleaned, mut cleanup) = tokio::sync::mpsc::unbounded_channel();
    let _operation = mesh.register_reliable(19, POLICY, {
        let entered = Arc::clone(&entered);
        let release = Arc::clone(&release);
        move |_, body| {
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            let cleaned = cleaned.clone();
            async move {
                tokio::task::spawn_blocking(move || {
                    entered.notify_one();
                    release.wait();
                    PreparedReply::owned(Ok(body), move || {
                        let _ = cleaned.send(());
                    })
                })
                .await?
            }
        }
    })?;
    let session = mesh
        .reliable
        .server
        .open(&mesh, owner, [4; 16], Lane::Control)?;
    let call = tokio::spawn({
        let mesh = Arc::clone(&mesh);
        async move { invoke(&mesh, owner, request(session, 0, vec![7])).await }
    });
    entered.notified().await;
    assert!(matches!(
        mesh.reliable.server.retire(
            owner,
            &Retirement {
                session,
                floor: 0,
                accepted: [0; 4],
                cancelled: [1, 0, 0, 0],
            }
        ),
        ExchangeReply::Complete(_)
    ));
    tokio::task::spawn_blocking(move || {
        release.wait();
    })
    .await?;
    assert!(matches!(call.await??, ExchangeReply::Retired));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), cleanup.recv()).await?,
        Some(())
    );
    assert!(matches!(
        invoke(&mesh, owner, request(session, 0, vec![7])).await?,
        ExchangeReply::Retired
    ));
    Ok(())
}

#[test]
fn quota_refusals_do_not_consume_either_resource() -> Result<()> {
    let quota = Arc::new(Quota::new(2, 100));
    let first = quota.reserve(1, 80).context("first reservation")?;
    assert!(quota.reserve(1, 21).is_none());
    let second = quota.reserve(1, 20).context("remaining capacity")?;
    assert!(quota.reserve(1, 0).is_none());
    drop(first);
    assert!(quota.reserve(2, 0).is_none());
    let replacement = quota.reserve(1, 80).context("released capacity")?;
    drop(second);
    drop(replacement);
    assert!(quota.reserve(2, 100).is_some());
    Ok(())
}
