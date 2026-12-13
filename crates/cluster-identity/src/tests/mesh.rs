use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::{net::TcpListener, sync::oneshot, task::JoinSet};

struct Endpoint {
    address: SocketAddr,
    listener: tokio::task::JoinHandle<()>,
    permitted: Arc<AtomicBool>,
}

impl Endpoint {
    async fn start(credentials: &TlsCredentials) -> Result<Self> {
        Self::start_at(credentials, "127.0.0.1:0").await
    }

    async fn start_at(credentials: &TlsCredentials, address: &str) -> Result<Self> {
        let tls = Arc::new(ClusterListener::new(credentials)?);
        let permitted = Arc::new(AtomicBool::new(true));
        let authorize = Arc::clone(&permitted);
        let router = tls.worker_router(
            move |_| authorize.load(Ordering::Acquire),
            axum::Router::new(),
        )?;
        let listener = TcpListener::bind(address).await?;
        let address = listener.local_addr()?;
        let listener = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((socket, _)) = accepted else { break; };
                        let tls = Arc::clone(&tls);
                        let router = router.clone();
                        tasks.spawn(async move { let _ = tls.serve(socket, router).await; });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        });
        Ok(Self {
            address,
            listener,
            permitted,
        })
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

#[tokio::test]
async fn authenticated_duplex_links_are_shared_per_actual_interface_pair() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
    let a = credentials(&ca, identity(&directory, "a")?, Role::Node)?;
    let b = credentials(&ca, identity(&directory, "b")?, Role::Node)?;
    let endpoint = Endpoint::start(&b).await?;
    let a_mesh = a.mesh()?;
    let b_mesh = b.mesh()?;
    let _a_echo = a_mesh.register(7, |_, body| async move { Ok(body) })?;
    let _b_echo = b_mesh.register(7, |_, body| async move { Ok(body) })?;
    let client = ClusterHttpClient::new(&a, b.id()?, Role::Node, endpoint.address)?;
    let link = client.mesh_link().await?;
    let another = ClusterHttpClient::new(&a, b.id()?, Role::Node, endpoint.address)?;
    assert!(Arc::ptr_eq(&link, &another.mesh_link().await?));
    let remote = await_link(&b_mesh, a.id()?).await?;
    let (a_reply, b_reply) =
        tokio::try_join!(link.call(7, vec![1, 2, 3]), remote.call(7, vec![4, 5, 6]))?;
    assert_eq!(a_reply, [1, 2, 3]);
    assert_eq!(b_reply, [4, 5, 6]);
    assert_eq!(a_mesh.links().len(), 1);
    assert_eq!(b_mesh.links().len(), 1);
    #[cfg(target_os = "linux")]
    {
        let alternate = ClusterHttpClient::new_bound(
            &a,
            b.id()?,
            Role::Node,
            endpoint.address,
            ("127.0.0.2".parse()?, None),
        )?;
        let second = alternate.mesh_link().await?;
        assert_ne!(
            second.info().remote.local_path.local,
            link.info().remote.local_path.local
        );
        assert_eq!(a_mesh.links().len(), 2);
        assert_eq!(second.call(7, vec![8]).await?, [8]);
        assert_eq!(b_mesh.links().len(), 2);
    }
    // Established channels are not a way to bypass revocation.
    endpoint.permitted.store(false, Ordering::Release);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), link.call(7, vec![]))
            .await?
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn outbound_established_link_obeys_local_revocation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
    let a = credentials(&ca, identity(&directory, "a")?, Role::Node)?;
    let b = credentials(&ca, identity(&directory, "b")?, Role::Node)?;
    let endpoint = Endpoint::start(&b).await?;
    let mesh = a.mesh()?;
    let permitted = Arc::new(AtomicBool::new(true));
    let policy = Arc::clone(&permitted);
    mesh.install_authorizer(move |_, _| policy.load(Ordering::Acquire))?;
    let _echo = mesh.register(7, |_, body| async move { Ok(body) })?;
    let client = ClusterHttpClient::new(&a, b.id()?, Role::Node, endpoint.address)?;
    let link = client.mesh_link().await?;
    let b_mesh = b.mesh()?;
    let remote = await_link(&b_mesh, a.id()?).await?;
    assert_eq!(remote.call(7, vec![4]).await?, [4]);
    permitted.store(false, Ordering::Release);
    mesh.recheck_authorization();
    assert!(link.closed());
    assert!(mesh.best_link(b.id()?, Role::Node).is_none());
    assert!(mesh.links_to(b.id()?, Role::Node).is_empty());
    assert!(!mesh.peer_visible(b.id()?, Role::Node));
    assert!(
        mesh.find(b.id()?, Role::Node, endpoint.address.ip(), None)
            .is_none()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(5), remote.call(7, vec![5]))
            .await?
            .is_err()
    );
    assert!(client.mesh_link().await.is_err());
    Ok(())
}

async fn await_link(mesh: &crate::mesh::Mesh, peer: PeerId) -> Result<Arc<crate::mesh::Link>> {
    let mut revision = mesh.subscribe();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(link) = mesh.best_link(peer, Role::Node) {
                return Ok(link);
            }
            revision.changed().await?;
        }
    })
    .await?
}

#[tokio::test]
async fn crossed_connections_converge_to_one_bidirectional_link() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
    let a = credentials(&ca, identity(&directory, "a")?, Role::Node)?;
    let b = credentials(&ca, identity(&directory, "b")?, Role::Node)?;
    let a_endpoint = Endpoint::start(&a).await?;
    let b_endpoint = Endpoint::start(&b).await?;
    let a_mesh = a.mesh()?;
    let b_mesh = b.mesh()?;
    let _a_echo = a_mesh.register(7, |_, body| async move { Ok(body) })?;
    let _b_echo = b_mesh.register(7, |_, body| async move { Ok(body) })?;
    let to_b = ClusterHttpClient::new(&a, b.id()?, Role::Node, b_endpoint.address)?;
    let to_a = ClusterHttpClient::new(&b, a.id()?, Role::Node, a_endpoint.address)?;
    let _ = tokio::try_join!(to_b.mesh_link(), to_a.mesh_link())?;
    let from_a = await_link(&a_mesh, b.id()?).await?;
    let from_b = await_link(&b_mesh, a.id()?).await?;
    assert_eq!(a_mesh.links().len(), 1);
    assert_eq!(b_mesh.links().len(), 1);
    assert_eq!(from_a.info().initiated_by, from_b.info().initiated_by);
    let (a_reply, b_reply) = tokio::try_join!(from_a.call(7, vec![3]), from_b.call(7, vec![4]))?;
    assert_eq!(a_reply, [3]);
    assert_eq!(b_reply, [4]);
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_route_selection(
    mesh: &crate::mesh::Mesh,
    peer: PeerId,
    surviving: &crate::mesh::Link,
) -> Result<()> {
    let remote = surviving.info().remote;
    let target = remote.local_path.remote;
    let source = remote.local_path.local;
    let exact = mesh
        .find(peer, Role::Node, target, Some(source))
        .context("missing exact surviving path")?;
    assert_eq!(exact.info().connection, surviving.info().connection);
    assert!(
        mesh.find(peer, Role::Node, target, Some("192.0.2.1".parse()?))
            .is_none()
    );
    assert!(mesh.find(peer, Role::Scheduler, target, None).is_none());
    assert!(mesh.links_to(peer, Role::Scheduler).is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn three_node_mesh_preserves_surviving_paths_during_interface_loss() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
    let a = credentials(&ca, identity(&directory, "a")?, Role::Node)?;
    let b = credentials(&ca, identity(&directory, "b")?, Role::Node)?;
    let c = credentials(&ca, identity(&directory, "c")?, Role::Node)?;
    let a_endpoint = Endpoint::start(&a).await?;
    let primary = Endpoint::start(&b).await?;
    let secondary = Endpoint::start_at(&b, "127.0.0.2:0").await?;
    let a_mesh = a.mesh()?;
    let b_mesh = b.mesh()?;
    let c_mesh = c.mesh()?;
    let _a_echo = a_mesh.register(7, |_, body| async move { Ok(body) })?;
    let _b_echo = b_mesh.register(7, |_, body| async move { Ok(body) })?;
    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&entered);
    let _wait = b_mesh.register(8, move |_, _| {
        let signal = Arc::clone(&signal);
        async move {
            signal.notify_one();
            std::future::pending().await
        }
    })?;
    let failed = ClusterHttpClient::new(&a, b.id()?, Role::Node, primary.address)?
        .mesh_link()
        .await?;
    let surviving = ClusterHttpClient::new(&a, b.id()?, Role::Node, secondary.address)?
        .mesh_link()
        .await?;
    let from_c = ClusterHttpClient::new(&c, a.id()?, Role::Node, a_endpoint.address)?
        .mesh_link()
        .await?;
    let c_to_b = ClusterHttpClient::new(&c, b.id()?, Role::Node, secondary.address)?
        .mesh_link()
        .await?;
    assert_eq!(a_mesh.links_to(b.id()?, Role::Node).len(), 2);
    assert_eq!(c_mesh.links().len(), 2);
    verify_route_selection(&a_mesh, b.id()?, &surviving)?;
    let pending = tokio::spawn({
        let failed = Arc::clone(&failed);
        async move { failed.call(8, vec![]).await }
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified()).await?;
    drop(primary);
    tokio::time::timeout(Duration::from_secs(5), failed.disconnected()).await?;
    assert!(pending.await?.is_err());
    let paths = a_mesh.links_to(b.id()?, Role::Node);
    assert_eq!(paths.len(), 1);
    assert!(Arc::ptr_eq(&paths[0], &surviving));
    assert!(
        a_mesh
            .find(b.id()?, Role::Node, "127.0.0.1".parse()?, None)
            .is_none()
    );
    assert_eq!(
        a_mesh
            .best_link(b.id()?, Role::Node)
            .context("missing remaining path")?
            .info()
            .connection,
        surviving.info().connection
    );
    let (a_reply, c_reply, other_reply) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            surviving.call(7, vec![1]),
            from_c.call(7, vec![2]),
            c_to_b.call(7, vec![3])
        )
    })
    .await??;
    assert_eq!((a_reply, c_reply, other_reply), (vec![1], vec![2], vec![3]));
    let replacement = Endpoint::start(&b).await?;
    let reconnected = ClusterHttpClient::new(&a, b.id()?, Role::Node, replacement.address)?
        .mesh_link()
        .await?;
    assert_ne!(reconnected.info().connection, failed.info().connection);
    assert_eq!(reconnected.call(7, vec![4]).await?, [4]);
    assert_eq!(a_mesh.links_to(b.id()?, Role::Node).len(), 2);
    assert_eq!(c_mesh.links().len(), 2);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn local_binding_changes_retire_only_affected_authenticated_link() -> Result<()> {
    use crate::mesh::MeshInterfaceAddress;
    let directory = tempfile::tempdir()?;
    let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
    let a = credentials(&ca, identity(&directory, "a")?, Role::Node)?;
    let b = credentials(&ca, identity(&directory, "b")?, Role::Node)?;
    let ipv4 = Endpoint::start(&b).await?;
    let ipv6 = Endpoint::start_at(&b, "[::1]:0").await?;
    let a_mesh = a.mesh()?;
    let b_mesh = b.mesh()?;
    let _echo = b_mesh.register(7, |_, body| async move { Ok(body) })?;
    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&entered);
    let _wait = b_mesh.register(8, move |_, _| {
        let signal = Arc::clone(&signal);
        async move {
            signal.notify_one();
            std::future::pending().await
        }
    })?;
    let mut available = [
        MeshInterfaceAddress {
            address: ipv4.address.ip(),
            index: 1,
            name: "wired".into(),
        },
        MeshInterfaceAddress {
            address: ipv6.address.ip(),
            index: 2,
            name: "wireless".into(),
        },
    ];
    a_mesh.reconcile_local_interfaces(|| Ok(available.to_vec()))?;
    let healthy = ClusterHttpClient::new(&a, b.id()?, Role::Node, ipv4.address)?
        .mesh_link()
        .await?;
    let v6_client = ClusterHttpClient::new(&a, b.id()?, Role::Node, ipv6.address)?;
    let removed = v6_client.mesh_link().await?;
    let pending = tokio::spawn({
        let removed = Arc::clone(&removed);
        async move { removed.call(8, vec![]).await }
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified()).await?;
    // The TCP socket itself is still alive: this exercises immediate
    // invalidation by the local topology snapshot, before a heartbeat fails.
    available[1].index = 3;
    a_mesh.reconcile_local_interfaces(|| Ok(available.to_vec()))?;
    tokio::time::timeout(Duration::from_secs(1), removed.disconnected()).await?;
    assert!(pending.await?.is_err());
    let paths = a_mesh.links_to(b.id()?, Role::Node);
    assert_eq!(paths.len(), 1);
    assert!(Arc::ptr_eq(&paths[0], &healthy));
    assert_eq!(healthy.call(7, vec![1]).await?, [1]);
    // The address is unchanged, but now belongs to another device. A
    // fresh authenticated connection can use that binding.
    let moved = v6_client.mesh_link().await?;
    assert_ne!(moved.info().connection, removed.info().connection);
    assert_eq!(moved.call(7, vec![2]).await?, [2]);
    a_mesh.reconcile_local_interfaces(|| Ok(available[..1].to_vec()))?;
    tokio::time::timeout(Duration::from_secs(1), moved.disconnected()).await?;
    // Even a successful socket handshake cannot resurrect a removed path.
    assert!(v6_client.mesh_link().await.is_err());
    a_mesh.reconcile_local_interfaces(|| Ok(available.to_vec()))?;
    let restored = v6_client.mesh_link().await?;
    assert_ne!(restored.info().connection, removed.info().connection);
    assert_eq!(restored.call(7, vec![2]).await?, [2]);
    assert_eq!(healthy.call(7, vec![3]).await?, [3]);
    assert_eq!(a_mesh.links_to(b.id()?, Role::Node).len(), 2);
    Ok(())
}

#[tokio::test]
async fn large_rpc_does_not_prevent_independent_small_rpc() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
    let a = credentials(&ca, identity(&directory, "a")?, Role::Node)?;
    let b = credentials(&ca, identity(&directory, "b")?, Role::Node)?;
    let endpoint = Endpoint::start(&b).await?;
    let mesh = b.mesh()?;
    let _echo = mesh.register(7, |_, body| async move { Ok(body) })?;
    let client = ClusterHttpClient::new(&a, b.id()?, Role::Node, endpoint.address)?;
    let link = client.mesh_link().await?;
    let payload = vec![0xa5; 2 * 1024 * 1024 + 19];
    let (large, small) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(link.call(7, payload.clone()), link.call(7, vec![42]))
    })
    .await??;
    assert_eq!(large, payload);
    assert_eq!(small, [42]);
    Ok(())
}

struct Exit(Option<oneshot::Sender<()>>);
impl Drop for Exit {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

#[tokio::test]
async fn cancelled_wait_does_not_block_independent_rpc() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
    let a = credentials(&ca, identity(&directory, "a")?, Role::Node)?;
    let b = credentials(&ca, identity(&directory, "b")?, Role::Node)?;
    let endpoint = Endpoint::start(&b).await?;
    let mesh = b.mesh()?;
    let (entered, waiting) = oneshot::channel();
    let (exited, done) = oneshot::channel();
    let state = std::sync::Mutex::new(Some((entered, exited)));
    let _wait = mesh.register(8, move |_, _| {
        let channels = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        async move {
            let (entered, exited) = channels.context("wait called twice")?;
            let _guard = Exit(Some(exited));
            let _ = entered.send(());
            std::future::pending::<Result<Vec<u8>>>().await
        }
    })?;
    let _echo = mesh.register(7, |_, body| async move { Ok(body) })?;
    let client = ClusterHttpClient::new(&a, b.id()?, Role::Node, endpoint.address)?;
    let link = client.mesh_link().await?;
    let call = tokio::spawn({
        let link = Arc::clone(&link);
        async move { link.call(8, vec![]).await }
    });
    tokio::time::timeout(Duration::from_secs(5), waiting).await??;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), link.call(7, vec![42])).await??,
        [42]
    );
    call.abort();
    tokio::time::timeout(Duration::from_secs(5), done).await??;
    assert!(!link.closed());
    Ok(())
}

struct CountExit(Arc<tokio::sync::Semaphore>);
impl Drop for CountExit {
    fn drop(&mut self) {
        self.0.add_permits(1);
    }
}

#[tokio::test]
async fn lifecycle_rpc_survives_saturated_subscription_capacity() -> Result<()> {
    use tokio::sync::Semaphore;

    let directory = tempfile::tempdir()?;
    let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
    let a = credentials(&ca, identity(&directory, "a")?, Role::Node)?;
    let b = credentials(&ca, identity(&directory, "b")?, Role::Node)?;
    let endpoint = Endpoint::start(&b).await?;
    let mesh = b.mesh()?;
    let entered = Arc::new(Semaphore::new(0));
    let exited = Arc::new(Semaphore::new(0));
    let _watch = mesh.register(8, {
        let entered = Arc::clone(&entered);
        let exited = Arc::clone(&exited);
        move |_, _| {
            let entered = Arc::clone(&entered);
            let exited = Arc::clone(&exited);
            async move {
                let _guard = CountExit(exited);
                entered.add_permits(1);
                std::future::pending::<Result<Vec<u8>>>().await
            }
        }
    })?;
    let _lifecycle = mesh.register_control(7, |_, body| async move { Ok(body) })?;
    let client = ClusterHttpClient::new(&a, b.id()?, Role::Node, endpoint.address)?;
    let link = client.mesh_link().await?;
    let mut watches = JoinSet::new();
    for _ in 0..1024 {
        let link = Arc::clone(&link);
        watches.spawn(async move { link.call(8, vec![]).await });
    }
    tokio::time::timeout(Duration::from_secs(10), entered.acquire_many(1024))
        .await??
        .forget();
    // Even the server's ordinary capacity is exhausted. A caller cannot
    // relabel another subscription as lifecycle work to bypass that limit.
    let refusal = tokio::time::timeout(Duration::from_secs(5), link.call_control(8, vec![]))
        .await?
        .expect_err("ordinary subscription bypassed its capacity");
    assert_eq!(
        refusal
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::WouldBlock)
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), link.call_control(7, vec![42])).await??,
        [42]
    );
    // Cancel a full connection's worth of watches at once. All remote
    // ownership must be released without breaking the lifecycle path.
    watches.abort_all();
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(result) = watches.join_next().await {
            assert!(result.is_err_and(|error| error.is_cancelled()));
        }
    })
    .await?;
    tokio::time::timeout(Duration::from_secs(10), exited.acquire_many(1024))
        .await??
        .forget();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), link.call_control(7, vec![43])).await??,
        [43]
    );
    assert!(!link.closed());
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn logical_mutation_survives_loss_of_original_authenticated_path() -> Result<()> {
    use crate::mesh::{Lane, ReliablePolicy};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let directory = tempfile::tempdir()?;
    let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
    let a = credentials(&ca, identity(&directory, "a")?, Role::Node)?;
    let b = credentials(&ca, identity(&directory, "b")?, Role::Node)?;
    let primary = Endpoint::start(&b).await?;
    let secondary = Endpoint::start_at(&b, "127.0.0.2:0").await?;
    let a_mesh = a.mesh()?;
    let b_mesh = b.mesh()?;
    let count = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let (entered, mut paths) = tokio::sync::mpsc::unbounded_channel();
    let _operation = b_mesh.register_reliable(
        19,
        ReliablePolicy {
            lane: Lane::Ordinary,
            timeout: Duration::from_secs(10),
            max_request: 16,
            max_reply: 16,
        },
        {
            let count = Arc::clone(&count);
            let release = Arc::clone(&release);
            move |peer, body| {
                let count = Arc::clone(&count);
                let release = Arc::clone(&release);
                let entered = entered.clone();
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    entered.send(peer.local_path.local)?;
                    release.notified().await;
                    Ok(body)
                }
            }
        },
    )?;
    let first = ClusterHttpClient::new(&a, b.id()?, Role::Node, primary.address)?
        .mesh_link()
        .await?;
    let second = ClusterHttpClient::new(&a, b.id()?, Role::Node, secondary.address)?
        .mesh_link()
        .await?;
    let peer = b.id()?;
    let call = tokio::spawn({
        let mesh = Arc::clone(&a_mesh);
        async move {
            mesh.call_reliable(
                (peer, Role::Node),
                Lane::Ordinary,
                19,
                vec![42],
                Duration::from_secs(10),
                None,
            )
            .await
        }
    });
    let accepted = tokio::time::timeout(Duration::from_secs(5), paths.recv())
        .await?
        .context("mutation was not accepted")?;
    let (failed, surviving, _endpoint) = if accepted == primary.address.ip() {
        drop(primary);
        (first, second, secondary)
    } else {
        assert_eq!(accepted, secondary.address.ip());
        drop(secondary);
        (second, first, primary)
    };
    tokio::time::timeout(Duration::from_secs(5), failed.disconnected()).await?;
    assert!(!surviving.closed());
    release.notify_one();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), call).await???,
        [42]
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cancelled_logical_call_reconnects_to_retire_without_a_foreground_owner() -> Result<()> {
    use crate::mesh::{Lane, ReliablePolicy};
    use tokio::sync::Notify;

    struct SignalOnDrop(Arc<Notify>);
    impl Drop for SignalOnDrop {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    struct MaintainPath {
        task: tokio::task::JoinHandle<()>,
        _released: SignalOnDrop,
    }
    impl Drop for MaintainPath {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    let directory = tempfile::tempdir()?;
    let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
    let a = credentials(&ca, identity(&directory, "a")?, Role::Node)?;
    let b = credentials(&ca, identity(&directory, "b")?, Role::Node)?;
    let primary = Endpoint::start(&b).await?;
    let secondary = Endpoint::start_at(&b, "127.0.0.2:0").await?;
    let a_mesh = a.mesh()?;
    let b_mesh = b.mesh()?;
    let peer = b.id()?;
    let entered = Arc::new(Notify::new());
    let cancelled = Arc::new(Notify::new());
    let _operation = b_mesh.register_reliable(
        19,
        ReliablePolicy {
            lane: Lane::Control,
            timeout: Duration::from_secs(30),
            max_request: 16,
            max_reply: 16,
        },
        {
            let entered = Arc::clone(&entered);
            let cancelled = Arc::clone(&cancelled);
            move |_, _| {
                let entered = Arc::clone(&entered);
                let cancelled = Arc::clone(&cancelled);
                async move {
                    let _pending = SignalOnDrop(cancelled);
                    entered.notify_one();
                    std::future::pending::<Result<Vec<u8>>>().await
                }
            }
        },
    )?;
    let first = ClusterHttpClient::new(&a, peer, Role::Node, primary.address)?
        .mesh_link()
        .await?;
    let permit_dial = Arc::new(Notify::new());
    let retired = Arc::new(Notify::new());
    let alternate = ClusterHttpClient::new(&a, peer, Role::Node, secondary.address)?;
    let (connected, connection) = oneshot::channel();
    let paths = Arc::new(MaintainPath {
        task: tokio::spawn({
            let permit_dial = Arc::clone(&permit_dial);
            async move {
                permit_dial.notified().await;
                let _ = connected.send(alternate.mesh_link().await);
            }
        }),
        _released: SignalOnDrop(Arc::clone(&retired)),
    });
    let call = tokio::spawn({
        let mesh = Arc::clone(&a_mesh);
        async move {
            mesh.call_reliable(
                (peer, Role::Node),
                Lane::Control,
                19,
                Vec::new(),
                Duration::from_secs(30),
                Some(paths),
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified()).await?;
    drop(primary);
    tokio::time::timeout(Duration::from_secs(5), first.disconnected()).await?;
    call.abort();
    assert!(call.await.is_err_and(|error| error.is_cancelled()));
    // There is no foreground request left to own connectivity. The exact
    // pending cancellation must own the later connection until confirmed.
    permit_dial.notify_one();
    let surviving = tokio::time::timeout(Duration::from_secs(5), connection).await???;
    tokio::time::timeout(Duration::from_secs(5), cancelled.notified()).await?;
    tokio::time::timeout(Duration::from_secs(5), retired.notified()).await?;
    assert!(!surviving.closed());
    Ok(())
}
