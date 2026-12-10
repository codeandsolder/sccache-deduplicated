use super::*;
use crate::{
    NetworkPath,
    mesh::{Policy, ReliablePolicy, decode},
};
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
    ))
}

const POLICY: ReliablePolicy = ReliablePolicy {
    lane: Lane::Control,
    timeout: Duration::from_secs(10),
    max_request: 32,
    max_reply: 32,
};

fn request(session: Session, number: u64, floor: u64, body: Vec<u8>) -> Invoke {
    Invoke {
        sequence: Sequence {
            session,
            number,
            acknowledge_before: floor,
        },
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
        async move { invoke(&mesh, owner, request(session, 0, 0, vec![7])).await }
    });
    entered.notified().await;
    assert!(matches!(
        invoke(&mesh, stranger, request(session, 0, 0, vec![7])).await?,
        ExchangeReply::SessionLost
    ));
    assert!(matches!(
        invoke(&mesh, owner, request(session, 0, 0, vec![8])).await?,
        ExchangeReply::Rejected(_)
    ));
    let duplicate = tokio::spawn({
        let mesh = Arc::clone(&mesh);
        async move { invoke(&mesh, owner, request(session, 0, 0, vec![7])).await }
    });
    // Loss of the original connection waiter is not logical cancellation.
    first.abort();
    assert!(first.await.is_err_and(|error| error.is_cancelled()));
    release.notify_one();
    assert!(matches!(duplicate.await??, ExchangeReply::Complete(bytes) if bytes == [7]));
    assert!(
        matches!(invoke(&mesh, owner, request(session, 0, 0, vec![7])).await?, ExchangeReply::Complete(bytes) if bytes == [7])
    );
    mesh.reliable.server.retire(
        owner,
        Retirement {
            session,
            floor: 1,
            retired: [0; 4],
        },
    );
    assert!(matches!(
        invoke(&mesh, owner, request(session, 0, 0, vec![7])).await?,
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
        Retirement {
            session,
            floor: 0,
            retired: [1 << 3, 0, 0, 0],
        },
    );
    assert!(matches!(
        invoke(&mesh, owner, request(session, 3, 0, vec![3])).await?,
        ExchangeReply::Retired
    ));
    assert!(
        matches!(invoke(&mesh, owner, request(session, 2, 0, vec![2])).await?, ExchangeReply::Complete(bytes) if bytes == [2])
    );
    mesh.reliable.server.retire(
        owner,
        Retirement {
            session,
            floor: 4,
            retired: [0; 4],
        },
    );
    // Stale acknowledgment cannot move the retirement floor backwards.
    mesh.reliable.server.retire(
        owner,
        Retirement {
            session,
            floor: 0,
            retired: [0; 4],
        },
    );
    assert!(matches!(
        invoke(&mesh, owner, request(session, 2, 0, vec![2])).await?,
        ExchangeReply::Retired
    ));
    tokio::time::advance(idle_lifetime() + Duration::from_secs(1)).await;
    let replacement = mesh
        .reliable
        .server
        .open(&mesh, owner, session.client, Lane::Control)?;
    assert_ne!(replacement.receiver, session.receiver);
    assert!(matches!(
        invoke(&mesh, owner, request(session, 4, 4, vec![4])).await?,
        ExchangeReply::SessionLost
    ));
    assert!(
        matches!(invoke(&mesh, owner, request(replacement, 0, 0, vec![5])).await?, ExchangeReply::Complete(bytes) if bytes == [5])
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
    let slots = Arc::clone(&mesh.reliable.server.control_slots);
    let _pressure = slots.try_acquire_many_owned(u32::try_from(MAX_EXCHANGES - 1)?)?;
    assert!(matches!(
        invoke(&mesh, owner, request(session, 0, 0, vec![1])).await?,
        ExchangeReply::Complete(_)
    ));
    assert!(matches!(
        invoke(&mesh, owner, request(session, 1, 0, vec![2])).await?,
        ExchangeReply::Capacity
    ));
    // Keep an unrelated earlier sequence outstanding and retire a sparse one.
    mesh.reliable.server.retire(
        owner,
        Retirement {
            session,
            floor: 0,
            retired: [1, 0, 0, 0],
        },
    );
    assert!(
        matches!(invoke(&mesh, owner, request(session, 1, 0, vec![2])).await?, ExchangeReply::Complete(bytes) if bytes == [2])
    );
    assert!(matches!(
        invoke(&mesh, owner, request(session, 0, 0, vec![1])).await?,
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
        matches!(invoke(&mesh, owner, request(session, 0, 0, vec![7])).await?, ExchangeReply::Complete(bytes) if bytes == [7])
    );
    let wrong = decode::<ExchangeReply>(
        &mesh
            .reliable
            .server
            .invoke(&mesh, owner, request(session, 1, 0, vec![]), Lane::Ordinary)
            .await?,
    )?;
    assert!(matches!(wrong, ExchangeReply::Rejected(_)));
    Ok(())
}
