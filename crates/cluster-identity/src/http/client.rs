//! Enrollment client that authenticates the scheduler before sending a token.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::SystemTime,
};

use anyhow::{Context, Result, ensure};
use btls::x509::X509;
use futures::TryStreamExt as _;
use http::{
    HeaderMap, StatusCode, Uri, Version, header,
    uri::{Authority, PathAndQuery, Scheme},
};
use wreq::tls::{
    TlsVersion,
    trust::{CertStore, Identity as HttpIdentity},
};

use super::{CODEC_PREFIX, CONTROL_LIMIT, ENROLL_NODE, RENEW, codec};
use crate::{
    EnrollmentRequest, EnrollmentResponse, Identity, NetworkPath, PeerId, Role, TlsCredentials,
    mesh::{Link, Mesh, PATH, PROTOCOL, RemotePeer},
};

// A single result batch can have eight independent HTTP/1.1 responses.
// Retain that batch's connections for subsequent transfers rather than
// repeatedly negotiating TLS on six of the eight streams. Pools remain
// route/credential scoped, with bounded idle time and route count.
const IDLE_CONNECTIONS_PER_ROUTE: usize = 8;

// Bound actual outbound handshakes, while preserving capacity for
// operations with a caller waiting for the result.
static MESH_DIALS: DialBudget = DialBudget::new(16, 12);

/// Whether a mesh connection serves a waiting operation or proactive discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MeshDialPurpose {
    Active,
    Background,
}

struct DialBudget {
    total: tokio::sync::Semaphore,
    background: tokio::sync::Semaphore,
}

struct DialPermit<'a> {
    _total: tokio::sync::SemaphorePermit<'a>,
    _background: Option<tokio::sync::SemaphorePermit<'a>>,
}

impl DialBudget {
    const fn new(total: usize, background: usize) -> Self {
        Self {
            total: tokio::sync::Semaphore::const_new(total),
            background: tokio::sync::Semaphore::const_new(background),
        }
    }

    async fn acquire(&self, demand: &tokio::sync::watch::Sender<usize>) -> Result<DialPermit<'_>> {
        let mut active = demand.subscribe();
        // An active waiter can promote the existing single-flight owner
        // rather than queueing behind its speculative admission request.
        let background = tokio::select! {
            biased;
            result = active.wait_for(|count| *count != 0) => {
                drop(result?);
                None
            }
            permit = self.background.acquire() => Some(permit?),
        };
        Ok(DialPermit {
            _total: self.total.acquire().await?,
            _background: background,
        })
    }
}

struct ActiveDial<'a>(&'a tokio::sync::watch::Sender<usize>);

impl<'a> ActiveDial<'a> {
    fn new(demand: &'a tokio::sync::watch::Sender<usize>) -> Self {
        demand.send_modify(|count| *count += 1);
        Self(demand)
    }
}

impl Drop for ActiveDial<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

/// A pooled HTTPS connection path to one specific cluster service.
pub struct ClusterHttpClient {
    client: wreq::Client,
    authority: Authority,
    mesh: Option<MeshConnector>,
}

struct MeshConnector {
    mesh: Arc<Mesh>,
    peer: PeerId,
    role: Role,
    address: SocketAddr,
    source: Option<IpAddr>,
    expires: SystemTime,
    dial: tokio::sync::Mutex<()>,
    active_dials: tokio::sync::watch::Sender<usize>,
}

#[derive(Clone, Copy)]
enum Trust<'a> {
    Bootstrap(&'a X509),
    Member(&'a TlsCredentials),
}

impl<'a> Trust<'a> {
    const fn ca(self) -> &'a X509 {
        match self {
            Self::Bootstrap(ca) => ca,
            Self::Member(credentials) => &credentials.ca,
        }
    }
}

impl ClusterHttpClient {
    /// Build a mutually authenticated client for one candidate endpoint.
    ///
    /// # Errors
    /// Returns an error for invalid credentials, role or transport configuration.
    pub fn new(
        credentials: &TlsCredentials,
        expected: PeerId,
        role: Role,
        address: SocketAddr,
    ) -> Result<Self> {
        Self::with_trust(Trust::Member(credentials), expected, role, address, None)
    }

    /// Pin a pooled transport to a local source and, on Linux, its device.
    ///
    /// # Errors
    /// Returns an error for invalid trust or transport configuration.
    pub fn new_bound(
        credentials: &TlsCredentials,
        expected: PeerId,
        role: Role,
        address: SocketAddr,
        source: (IpAddr, Option<&str>),
    ) -> Result<Self> {
        Self::with_trust(
            Trust::Member(credentials),
            expected,
            role,
            address,
            Some(source),
        )
    }

    fn with_trust(
        trust: Trust<'_>,
        expected: PeerId,
        role: Role,
        address: SocketAddr,
        source: Option<(IpAddr, Option<&str>)>,
    ) -> Result<Self> {
        let name = role.tls_name(expected);
        let authority = format!("{name}:{}", address.port()).parse()?;
        let roots = CertStore::builder()
            .add_cert(trust.ca().clone())
            .verify_host(&name)
            .build()?;
        let mut builder = wreq::Client::builder()
            .tls_cert_store(roots)
            .tls_min_version(TlsVersion::TLS_1_3)
            .tls_max_version(TlsVersion::TLS_1_3)
            .http1_only()
            .tls_info(true)
            .resolve(name, address)
            .no_proxy()
            .pool_max_idle_per_host(IDLE_CONNECTIONS_PER_ROUTE)
            // Retire idle pooled connections before the server's header timer.
            .pool_idle_timeout(sccache_timing::timeouts().cluster_pool_idle())
            .redirect(wreq::redirect::Policy::none())
            .connect_timeout(sccache_timing::timeouts().cluster_connect())
            .read_timeout(sccache_timing::timeouts().cluster_body_idle());
        if let Trust::Member(credentials) = trust {
            builder = builder.tls_identity(HttpIdentity::from_parts(
                credentials.identity.private_key().to_owned(),
                credentials.certificate.clone(),
                Vec::new(),
            )?);
        }
        if let Some((ip, device)) = source {
            builder = builder.local_address(ip);
            #[cfg(target_os = "linux")]
            if let Some(device) = device {
                builder = builder.interface(device.to_owned());
            }
            #[cfg(not(target_os = "linux"))]
            let _ = device;
        }
        let client = builder.build()?;
        let mesh = match trust {
            Trust::Bootstrap(_) => None,
            Trust::Member(credentials) => Some(MeshConnector {
                mesh: credentials.mesh()?,
                peer: expected,
                role,
                address,
                source: source.map(|(ip, _)| ip),
                expires: credentials.expires,
                dial: tokio::sync::Mutex::new(()),
                active_dials: tokio::sync::watch::channel(0).0,
            }),
        };
        Ok(Self {
            client,
            authority,
            mesh,
        })
    }

    /// Reuse or establish the authenticated duplex link for this interface pair.
    /// # Errors
    /// Returns an error if the route is unreachable or authentication fails.
    pub async fn mesh_link(&self) -> Result<Arc<Link>> {
        self.mesh_link_for(MeshDialPurpose::Active).await
    }

    /// Reuse or establish a mesh link under the specified admission policy.
    ///
    /// # Errors
    /// The route is unreachable or authentication fails.
    pub async fn mesh_link_for(&self, purpose: MeshDialPurpose) -> Result<Arc<Link>> {
        self.mesh_link_with_budget(&MESH_DIALS, purpose).await
    }

    async fn mesh_link_with_budget(
        &self,
        budget: &DialBudget,
        purpose: MeshDialPurpose,
    ) -> Result<Arc<Link>> {
        let connector = self
            .mesh
            .as_ref()
            .context("enrollment transport cannot open mesh links")?;
        let find = || {
            connector.mesh.find(
                connector.peer,
                connector.role,
                connector.address.ip(),
                connector.source,
            )
        };
        if let Some(link) = find() {
            return Ok(link);
        }
        let _active =
            (purpose == MeshDialPurpose::Active).then(|| ActiveDial::new(&connector.active_dials));
        let _dial = connector.dial.lock().await;
        if let Some(link) = find() {
            return Ok(link);
        }
        let permit = budget.acquire(&connector.active_dials).await?;
        // Another interface, including an inbound connection, may have
        // installed this exact link while admission was queued.
        if let Some(link) = find() {
            return Ok(link);
        }
        let result = tokio::time::timeout(
            connector.mesh.policy.handshake,
            self.connect_mesh(connector),
        )
        .await;
        drop(permit);
        result?
    }

    async fn connect_mesh(&self, connector: &MeshConnector) -> Result<Arc<Link>> {
        let epoch = connector.mesh.topology_epoch();
        let nonce = tokio_tungstenite::tungstenite::handshake::client::generate_key();
        let reply = self
            .request(http::Method::GET, PATH)?
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, nonce.as_str())
            .header(header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL)
            .send()
            .await?;
        validate_mesh_upgrade(reply.status(), reply.version(), reply.headers(), &nonce)?;
        let local = reply
            .local_addr()
            .context("missing local mesh socket address")?;
        let remote = reply
            .remote_addr()
            .context("missing remote mesh socket address")?;
        let peer_path = reply
            .headers()
            .get(super::PATH_HEADER)
            .context("missing authenticated mesh path")?
            .to_str()?
            .parse()?;
        let leaf = reply
            .extensions()
            .get::<wreq::tls::TlsInfo>()
            .and_then(wreq::tls::TlsInfo::peer_certificate)
            .context("missing mesh peer certificate")?;
        let leaf = X509::from_der(leaf)?;
        ensure!(
            crate::authenticated_peer_role(&leaf)? == (connector.peer, connector.role),
            "mesh TLS peer mismatch"
        );
        let remote_expiry = crate::tls::certificate_expiry(leaf.not_after())?;
        let local_expiry = connector.expires;
        connector
            .mesh
            .initiate(
                tokio_tungstenite::WebSocketStream::from_raw_socket(
                    reply.upgrade().await?,
                    tokio_tungstenite::tungstenite::protocol::Role::Client,
                    Some(super::mesh_upgrade::socket_config()),
                )
                .await,
                RemotePeer {
                    id: connector.peer,
                    role: connector.role,
                    local_path: NetworkPath::new(local.ip(), remote.ip()),
                    remote_path: peer_path,
                },
                Arc::new(move || {
                    let now = SystemTime::now();
                    now < local_expiry && now < remote_expiry
                }),
                epoch,
            )
            .await
    }

    /// Build an HTTPS request from an origin-form RPC path and the pinned authority.
    ///
    /// # Errors
    /// Returns an error for an invalid path, absolute URI or alternate authority.
    pub fn request(&self, method: http::Method, path: &str) -> Result<wreq::RequestBuilder> {
        ensure!(
            path.starts_with('/') && !path.starts_with("//") && !path.contains(['\\', '#']),
            "cluster RPC requires an origin-form path"
        );
        let uri = Uri::builder()
            .scheme(Scheme::HTTPS)
            .authority(self.authority.clone())
            .path_and_query(PathAndQuery::try_from(format!("{CODEC_PREFIX}{path}"))?)
            .build()?;
        Ok(self.client.request(method, uri))
    }
}

// Wreq owns the authenticated HTTP connection; Tungstenite owns framing
// after the checked upgrade. No second socket or TLS handshake is opened.
fn validate_mesh_upgrade(
    status: StatusCode,
    version: Version,
    headers: &HeaderMap,
    nonce: &str,
) -> Result<()> {
    ensure!(
        status == StatusCode::SWITCHING_PROTOCOLS && version == Version::HTTP_11,
        "invalid mesh upgrade status or HTTP version"
    );
    ensure!(
        headers.get_all(header::CONNECTION).iter().any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            })
        }),
        "mesh upgrade missing connection token"
    );
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(nonce.as_bytes());
    for (name, expected, ignore_case) in [
        (header::UPGRADE, "websocket", true),
        (header::SEC_WEBSOCKET_ACCEPT, accept.as_str(), false),
        (header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL, false),
    ] {
        let values = headers.get_all(name);
        let mut values = values.iter();
        ensure!(
            values.next().is_some_and(|value| if ignore_case {
                value.as_bytes().eq_ignore_ascii_case(expected.as_bytes())
            } else {
                value.as_bytes() == expected.as_bytes()
            }) && values.next().is_none(),
            "invalid mesh upgrade header"
        );
    }
    ensure!(
        !headers.contains_key(header::SEC_WEBSOCKET_EXTENSIONS),
        "unexpected mesh WebSocket extension"
    );
    Ok(())
}

/// A client pinned to the cluster CA and expected scheduler public key.
/// The route may change without changing TLS authority.
pub struct EnrollmentClient {
    transport: ClusterHttpClient,
    ca: X509,
}

impl EnrollmentClient {
    /// Connect using a provisioned CA, logical scheduler identity and candidate address.
    ///
    /// # Errors
    /// Returns an error if trust or client configuration is invalid.
    pub fn new(
        ca: &X509,
        scheduler: PeerId,
        address: SocketAddr,
        credentials: Option<&TlsCredentials>,
    ) -> Result<Self> {
        let trust = match credentials {
            Some(credentials) => {
                ensure!(
                    credentials.ca.to_der()? == ca.to_der()?,
                    "credential belongs to another cluster"
                );
                Trust::Member(credentials)
            }
            None => Trust::Bootstrap(ca),
        };
        let transport =
            ClusterHttpClient::with_trust(trust, scheduler, Role::Scheduler, address, None)?;
        Ok(Self {
            transport,
            ca: ca.clone(),
        })
    }

    /// First enrollment with an authorized worker or client token.
    ///
    /// # Errors
    /// Returns an error for transport, authorization or certificate validation failure.
    pub async fn enroll(
        &self,
        identity: Identity,
        role: Role,
        token: &str,
    ) -> Result<TlsCredentials> {
        let path = match role {
            Role::Node => ENROLL_NODE,
            Role::Scheduler => anyhow::bail!("scheduler identity cannot be remotely enrolled"),
        };
        let request = self
            .transport
            .request(http::Method::POST, path)?
            .bearer_auth(token);
        self.issue(request, identity, role).await
    }

    /// Renew on a connection configured with the currently enrolled credential.
    ///
    /// # Errors
    /// Returns an error if the issuer refuses renewal or the new leaf is invalid.
    pub async fn renew(&self, identity: Identity, role: Role) -> Result<TlsCredentials> {
        self.issue(
            self.transport.request(http::Method::POST, RENEW)?,
            identity,
            role,
        )
        .await
    }

    async fn issue(
        &self,
        request: wreq::RequestBuilder,
        identity: Identity,
        role: Role,
    ) -> Result<TlsCredentials> {
        let reply = request
            .timeout(sccache_timing::timeouts().cluster_control())
            .header(http::header::CONTENT_TYPE, "application/octet-stream")
            .body(codec().encode(&EnrollmentRequest::new(&identity)?)?)
            .send()
            .await?
            .error_for_status()?;
        let bytes = sccache_bounded_io::collect(
            reply.bytes_stream().map_err(anyhow::Error::from),
            CONTROL_LIMIT,
            || anyhow::anyhow!("certificate response exceeds limit"),
        )
        .await?;
        let issued: EnrollmentResponse =
            sccache_binary_codec::decode(&bytes, CONTROL_LIMIT as u64)?;
        let (leaf, assigned_role) = issued.into_certificate()?;
        ensure!(assigned_role == role, "unexpected issued role");
        TlsCredentials::new(identity, leaf, self.ca.clone(), role)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClusterCa, ClusterListener, EnrollmentAuthority, Registry, SchedulerEnrollment};
    use hyper::StatusCode;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::{net::TcpListener, task::JoinHandle};

    const BATCH_WIDTH: usize = 8;

    #[test]
    fn mesh_upgrade_rejects_invalid_negotiation() -> Result<()> {
        let nonce = "dGhlIHNhbXBsZSBub25jZQ==";
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, "keep-alive, Upgrade".parse()?);
        headers.insert(header::UPGRADE, "WebSocket".parse()?);
        headers.insert(
            header::SEC_WEBSOCKET_ACCEPT,
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".parse()?,
        );
        headers.insert(header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL.parse()?);
        let status = StatusCode::SWITCHING_PROTOCOLS;
        let version = Version::HTTP_11;
        validate_mesh_upgrade(status, version, &headers, nonce)?;
        for (name, value) in [
            (header::CONNECTION, "keep-alive"),
            (header::UPGRADE, "h2c"),
            (header::SEC_WEBSOCKET_ACCEPT, "incorrect"),
            (header::SEC_WEBSOCKET_PROTOCOL, "other"),
            (header::SEC_WEBSOCKET_EXTENSIONS, "permessage-deflate"),
        ] {
            let mut invalid = headers.clone();
            invalid.insert(name, value.parse()?);
            assert!(validate_mesh_upgrade(status, version, &invalid, nonce).is_err());
        }
        let mut invalid = headers.clone();
        invalid.append(header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL.parse()?);
        assert!(validate_mesh_upgrade(status, version, &invalid, nonce).is_err());
        assert!(validate_mesh_upgrade(StatusCode::OK, version, &headers, nonce).is_err());
        assert!(validate_mesh_upgrade(status, Version::HTTP_10, &headers, nonce).is_err());
        Ok(())
    }

    #[test]
    fn pinned_request_rejects_foreign_authorities_and_userinfo() -> Result<()> {
        let transport = ClusterHttpClient {
            client: wreq::Client::builder().no_proxy().build()?,
            authority: "cluster.invalid:4226".parse()?,
            mesh: None,
        };
        for path in [
            "//foreign.invalid/",
            "/\\foreign.invalid/",
            "/probe#fragment",
            "/probe\n",
            "probe",
            "https://cluster.invalid:4226/probe",
            "http://cluster.invalid:4226/",
            "https://cluster.invalid:4227/",
            "https://member@cluster.invalid:4226/",
        ] {
            assert!(
                transport.request(http::Method::GET, path).is_err(),
                "accepted {path}"
            );
        }
        let request = transport
            .request(http::Method::GET, "/api/v1/cluster/probe?test=%2F")?
            .build()?;
        assert_eq!(
            request.uri(),
            "https://cluster.invalid:4226/codec/postcard-v1/api/v1/cluster/probe?test=%2F"
        );
        Ok(())
    }

    struct Server {
        address: SocketAddr,
        id: PeerId,
        ca: X509,
        enrollment: Arc<SchedulerEnrollment>,
        tls: Arc<ClusterListener>,
        task: JoinHandle<Result<()>>,
        accepted: Arc<AtomicUsize>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn server(directory: &std::path::Path, data_only: bool) -> Result<Server> {
        let authority = EnrollmentAuthority::new(
            ClusterCa::open(&directory.join("ca.pem"))?,
            Registry::initialize(&directory.join("registry.bin"))?,
            7,
        )?;
        let scheduler = Identity::open(&directory.join("scheduler.pem"))?;
        let id = scheduler.id()?;
        let ca = authority.certificate().clone();
        let leaf = authority.scheduler_certificate(&scheduler)?;
        let credentials = TlsCredentials::new(scheduler, leaf, ca.clone(), Role::Scheduler)?;
        let tls = Arc::new(if data_only {
            ClusterListener::new_data(&credentials)?
        } else {
            ClusterListener::new(&credentials)?
        });
        let enrollment = Arc::new(SchedulerEnrollment::new(authority, |role, _, _, token| {
            matches!((role, token), (Role::Node, "worker-token"))
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let batch = Arc::new(tokio::sync::Barrier::new(BATCH_WIDTH));
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_connections = Arc::clone(&accepted);
        let router = tls.scheduler_router(
            Arc::clone(&enrollment),
            axum::Router::new()
                .route(
                    "/batch",
                    axum::routing::get(move || {
                        let batch = Arc::clone(&batch);
                        async move {
                            batch.wait().await;
                            "batch"
                        }
                    }),
                )
                .fallback(
                    |axum::extract::Extension(peer): axum::extract::Extension<
                        super::super::AuthenticatedPeer,
                    >| {
                        std::future::ready(format!("{}:{:?}", peer.id(), peer.role()))
                    },
                ),
        )?;
        let listener_tls = Arc::clone(&tls);
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (socket, _) = accepted?;
                        accepted_connections.fetch_add(1, Ordering::Relaxed);
                        let tls = Arc::clone(&listener_tls);
                        let router = router.clone();
                        connections.spawn(async move { tls.serve(socket, router).await });
                    },
                    Some(_) = connections.join_next(), if !connections.is_empty() => {},
                }
            }
        });
        Ok(Server {
            address,
            id,
            ca,
            enrollment,
            tls,
            task,
            accepted,
        })
    }

    #[tokio::test]
    async fn previous_wire_paths_are_not_dispatched() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let server = server(directory.path(), false).await?;
        let bootstrap = EnrollmentClient::new(&server.ca, server.id, server.address, None)?;
        let identity = Identity::open(&directory.path().join("old-client.pem"))?;
        let old_uri = Uri::builder()
            .scheme(Scheme::HTTPS)
            .authority(bootstrap.transport.authority.clone())
            .path_and_query(ENROLL_NODE)
            .build()?;
        let legacy = bootstrap
            .transport
            .client
            .request(http::Method::POST, old_uri)
            .bearer_auth("worker-token")
            .body(codec().encode(&EnrollmentRequest::new(&identity)?)?)
            .send()
            .await?;
        assert_eq!(legacy.status(), StatusCode::NOT_FOUND);
        assert!(
            !server
                .enrollment
                .authority()
                .registry()
                .is_active(identity.id()?, Role::Node)?
        );
        let credential = bootstrap
            .enroll(identity, Role::Node, "worker-token")
            .await?;
        assert!(
            server
                .enrollment
                .authority()
                .registry()
                .is_active(credential.id()?, Role::Node)?
        );
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_authenticated_batches_reuse_all_connections() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let server = server(directory.path(), true).await?;
        let identity = Identity::open(&directory.path().join("batch-client.pem"))?;
        let (leaf, role) = server
            .enrollment
            .authority()
            .enroll(&EnrollmentRequest::new(&identity)?, |_| Some(Role::Node))?
            .into_certificate()?;
        let credentials = TlsCredentials::new(identity, leaf, server.ca.clone(), role)?;
        let client =
            ClusterHttpClient::new(&credentials, server.id, Role::Scheduler, server.address)?;
        for _ in 0..3 {
            let requests = (0..BATCH_WIDTH).map(|_| async {
                let response = client
                    .request(http::Method::GET, "/batch")?
                    .send()
                    .await?
                    .error_for_status()?;
                assert_eq!(response.bytes().await?.as_ref(), b"batch");
                Ok::<_, anyhow::Error>(())
            });
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                futures::future::try_join_all(requests),
            )
            .await??;
            // Allow the connection drivers to return fully consumed bodies
            // to their idle pool before the next synchronized batch.
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            assert_eq!(server.accepted.load(Ordering::Relaxed), BATCH_WIDTH);
        }
        Ok(())
    }

    fn dial_test_credentials(
        directory: &std::path::Path,
        server: &Server,
    ) -> Result<TlsCredentials> {
        let identity = Identity::open(&directory.join("dial-client.pem"))?;
        let (leaf, role) = server
            .enrollment
            .authority()
            .enroll(&EnrollmentRequest::new(&identity)?, |_| Some(Role::Node))?
            .into_certificate()?;
        TlsCredentials::new(identity, leaf, server.ca.clone(), role)
    }

    #[tokio::test]
    async fn duplicate_waiters_cannot_starve_an_independent_handshake() -> Result<()> {
        use std::time::Duration;
        let directory = tempfile::tempdir()?;
        let server = server(directory.path(), false).await?;
        let credentials = dial_test_credentials(directory.path(), &server)?;
        let budget = Arc::new(DialBudget::new(2, 1));
        // A real socket accepts the TCP connection but never answers TLS.
        let blackhole = TcpListener::bind("127.0.0.1:0").await?;
        let stalled = Arc::new(ClusterHttpClient::new(
            &credentials,
            server.id,
            Role::Scheduler,
            blackhole.local_addr()?,
        )?);
        let first = tokio::spawn({
            let stalled = Arc::clone(&stalled);
            let budget = Arc::clone(&budget);
            async move {
                stalled
                    .mesh_link_with_budget(&budget, MeshDialPurpose::Active)
                    .await
            }
        });
        let (socket, _) =
            tokio::time::timeout(Duration::from_secs(2), blackhole.accept()).await??;
        let duplicate = stalled.mesh_link_with_budget(&budget, MeshDialPurpose::Active);
        tokio::pin!(duplicate);
        assert!(futures::poll!(&mut duplicate).is_pending());

        // The second caller waits for the first route's mutex, rather
        // than consuming the last physical handshake slot.
        let healthy =
            ClusterHttpClient::new(&credentials, server.id, Role::Scheduler, server.address)?;
        let link = tokio::time::timeout(
            Duration::from_secs(2),
            healthy.mesh_link_with_budget(&budget, MeshDialPurpose::Active),
        )
        .await??;
        assert!(!link.closed());
        first.abort();
        assert!(first.await.is_err_and(|error| error.is_cancelled()));
        drop(socket);
        drop(healthy);
        drop(server);
        Ok(())
    }

    #[tokio::test]
    async fn active_request_promotes_queued_background_dial() -> Result<()> {
        use std::time::Duration;
        let directory = tempfile::tempdir()?;
        let server = server(directory.path(), false).await?;
        let credentials = dial_test_credentials(directory.path(), &server)?;
        let budget = Arc::new(DialBudget::new(2, 1));
        let blackhole = TcpListener::bind("127.0.0.1:0").await?;
        let stalled = ClusterHttpClient::new(
            &credentials,
            server.id,
            Role::Scheduler,
            blackhole.local_addr()?,
        )?;
        let first = tokio::spawn({
            let budget = Arc::clone(&budget);
            async move {
                stalled
                    .mesh_link_with_budget(&budget, MeshDialPurpose::Background)
                    .await
            }
        });
        let (socket, _) =
            tokio::time::timeout(Duration::from_secs(2), blackhole.accept()).await??;
        let healthy =
            ClusterHttpClient::new(&credentials, server.id, Role::Scheduler, server.address)?;
        // Background capacity is exhausted. This route owns its dial mutex,
        // waiting for speculative admission. An active caller must promote
        // that very attempt into reserved capacity, not wait behind it.
        let background = healthy.mesh_link_with_budget(&budget, MeshDialPurpose::Background);
        tokio::pin!(background);
        assert!(futures::poll!(&mut background).is_pending());
        let (first_link, active_link) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(
                &mut background,
                healthy.mesh_link_with_budget(&budget, MeshDialPurpose::Active),
            )
        })
        .await??;
        assert!(Arc::ptr_eq(&first_link, &active_link));
        assert!(!active_link.closed());
        first.abort();
        assert!(first.await.is_err_and(|error| error.is_cancelled()));
        drop(socket);
        drop(server);
        Ok(())
    }

    fn expired_leaf(ca: &ClusterCa, identity: Identity) -> Result<TlsCredentials> {
        use btls::{asn1::Asn1Time, hash::MessageDigest, sign::Signer};
        let mut builder = ca.leaf_builder(&identity.request()?, Role::Node, 7)?;
        builder.set_not_before(Asn1Time::from_unix(1)?.as_ref())?;
        builder.set_not_after(Asn1Time::from_unix(2)?.as_ref())?;
        let certificate = builder.sign(Signer::new_oneshot(MessageDigest::sha256(), &ca.key)?)?;
        Ok(TlsCredentials {
            identity,
            expires: crate::tls::certificate_expiry(certificate.not_after())?,
            certificate,
            ca: ca.certificate().clone(),
            role: Role::Node,
        })
    }

    #[tokio::test]
    async fn expired_running_peer_reenrolls_once_and_revocation_still_wins() -> Result<()> {
        use crate::{PeerConfig, PeerCredentials, open_identity, publish_trust_anchor};
        let directory = tempfile::tempdir()?;
        let server = server(directory.path(), false).await?;
        let anchor = directory.path().join("anchor.pem");
        publish_trust_anchor(&server.ca, &anchor)?;
        let config = PeerConfig {
            directory: directory.path().join("member"),
            ca_certificate: anchor,
            scheduler_id: server.id,
        };
        let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
        let calls = Arc::new(AtomicUsize::new(0));
        let token_calls = Arc::clone(&calls);
        let peer = PeerCredentials::open(config.clone(), server.address, Role::Node, move || {
            token_calls.fetch_add(1, Ordering::Relaxed);
            Ok("worker-token".into())
        })
        .await?;
        let member_id = peer.current()?.id()?;
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        peer.install_test_credential(expired_leaf(&ca, open_identity(&config)?)?)?;
        let (first, second) = tokio::join!(peer.refresh(), peer.refresh());
        let (first, second) = (first?, second?);
        assert_eq!(first.id()?, member_id);
        assert_eq!(second.id()?, member_id);
        assert_eq!(first.certificate.to_der()?, second.certificate.to_der()?);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        let reloaded = TlsCredentials::load(
            open_identity(&config)?,
            &config.directory.join("leaf.der"),
            server.ca.clone(),
            Role::Node,
        )?;
        assert_eq!(first.certificate.to_der()?, reloaded.certificate.to_der()?);
        peer.install_test_credential(expired_leaf(&ca, open_identity(&config)?)?)?;
        server.enrollment.authority().registry().revoke(member_id)?;
        assert!(peer.refresh().await.is_err());
        assert!(peer.refresh().await.is_err()); // retry delay, not another enrollment
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        assert!(peer.current()?.renewal_due(std::time::Duration::ZERO));
        Ok(())
    }

    #[tokio::test]
    async fn handshake_saturation_queues_accepted_socket() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let server = server(directory.path(), true).await?;
        let identity = Identity::open(&directory.path().join("queued-worker.pem"))?;
        let (leaf, role) = server
            .enrollment
            .authority()
            .enroll(&EnrollmentRequest::new(&identity)?, |_| Some(Role::Node))?
            .into_certificate()?;
        let credentials = TlsCredentials::new(identity, leaf, server.ca.clone(), role)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let transport = ClusterHttpClient::new(
            &credentials,
            server.id,
            Role::Scheduler,
            listener.local_addr()?,
        )?;
        let router = server
            .tls
            .scheduler_router(Arc::clone(&server.enrollment), axum::Router::new())?;
        let permits = u32::try_from(server.tls.handshakes.available_permits())?;
        let held = server.tls.handshakes.acquire_many(permits).await?;
        let request = transport
            .request(http::Method::GET, "/api/v1/cluster/probe")?
            .send();
        tokio::pin!(request);
        let (socket, _) = tokio::select! {
            result = &mut request => anyhow::bail!("request finished before accept: {result:?}"),
            accepted = listener.accept() => accepted?,
        };
        let socket = socket.into_std()?;
        socket.set_nodelay(false)?;
        let observed = socket.try_clone()?;
        let serve = server
            .tls
            .serve(tokio::net::TcpStream::from_std(socket)?, router);
        tokio::pin!(serve);
        // The accepted socket must remain pending when all handshake slots
        // are occupied, rather than immediately returning a capacity error.
        assert!(futures::poll!(&mut serve).is_pending());
        assert!(observed.nodelay()?);
        drop(held);
        let reply = tokio::select! {
            result = &mut request => result?,
            result = &mut serve => anyhow::bail!("connection ended before probe: {result:?}"),
        };
        assert_eq!(reply.status(), StatusCode::NO_CONTENT);
        Ok(())
    }

    #[tokio::test]
    async fn data_listener_requires_mutual_tls() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let server = server(directory.path(), true).await?;
        let key_path = directory.path().join("worker.pem");
        let identity = Identity::open(&key_path)?;
        let request = EnrollmentRequest::new(&identity)?;
        let (leaf, role) = server
            .enrollment
            .authority()
            .enroll(&request, |_| Some(Role::Node))?
            .into_certificate()?;
        let credentials = TlsCredentials::new(identity, leaf, server.ca.clone(), role)?;
        let data =
            ClusterHttpClient::new(&credentials, server.id, Role::Scheduler, server.address)?;
        let probe = data
            .request(http::Method::GET, "/api/v1/cluster/probe")?
            .send()
            .await?;
        assert_eq!(probe.status(), StatusCode::NO_CONTENT);
        let ip = server.address.ip();
        assert_eq!(
            probe
                .headers()
                .get(crate::PATH_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(crate::NetworkPath::new(ip, ip).to_string().as_str())
        );
        let enrolled =
            EnrollmentClient::new(&server.ca, server.id, server.address, Some(&credentials))?;
        assert!(
            enrolled
                .renew(Identity::open(&key_path)?, Role::Node)
                .await
                .is_err()
        );
        let without_certificate =
            EnrollmentClient::new(&server.ca, server.id, server.address, None)?;
        let probe = without_certificate
            .transport
            .request(http::Method::GET, "/api/v1/cluster/probe")?
            .send()
            .await;
        assert!(probe.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn enrollment_rejects_foreign_ca_for_existing_identity() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let server = server(directory.path(), false).await?;
        let bootstrap = EnrollmentClient::new(&server.ca, server.id, server.address, None)?;
        let worker = Identity::open(&directory.path().join("worker.pem"))?;
        let credential = bootstrap.enroll(worker, Role::Node, "worker-token").await?;
        let foreign = ClusterCa::open(&directory.path().join("foreign-ca.pem"))?;
        assert!(
            EnrollmentClient::new(
                foreign.certificate(),
                server.id,
                server.address,
                Some(&credential),
            )
            .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_renewal_and_revocation_on_real_https() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let server = server(directory.path(), false).await?;
        let key_path = directory.path().join("worker.pem");
        let leaf_path = directory.path().join("worker.der");
        let bootstrap = EnrollmentClient::new(&server.ca, server.id, server.address, None)?;
        let worker = Identity::open(&key_path)?;
        let worker_id = worker.id()?;
        // Supplying an identity in HTTP headers cannot authenticate an application request.
        let denied = bootstrap
            .transport
            .request(http::Method::GET, "/probe")?
            .header("X-Sccache-Peer", worker_id.to_string())
            .bearer_auth("worker-token")
            .send()
            .await?;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert!(
            bootstrap
                .enroll(Identity::open(&key_path)?, Role::Node, "client-token")
                .await
                .is_err()
        );
        let wrong_scheduler = EnrollmentClient::new(&server.ca, worker_id, server.address, None)?;
        assert!(
            wrong_scheduler
                .enroll(Identity::open(&key_path)?, Role::Node, "worker-token")
                .await
                .is_err()
        );
        let credential = bootstrap.enroll(worker, Role::Node, "worker-token").await?;
        assert_eq!(credential.id()?, worker_id);

        credential.persist(&leaf_path)?;
        let credential = TlsCredentials::load(
            Identity::open(&key_path)?,
            &leaf_path,
            server.ca.clone(),
            Role::Node,
        )?;
        assert!(!credential.renewal_due(std::time::Duration::from_secs(3600)));
        let enrolled =
            EnrollmentClient::new(&server.ca, server.id, server.address, Some(&credential))?;
        let probe = enrolled
            .transport
            .request(http::Method::GET, "/probe")?
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        assert_eq!(probe, format!("{worker_id}:Node"));
        let renewed = enrolled
            .renew(Identity::open(&key_path)?, Role::Node)
            .await?;
        assert_eq!(renewed.id()?, worker_id);
        assert_ne!(
            credential.certificate.to_der()?,
            renewed.certificate.to_der()?
        );
        renewed.persist(&leaf_path)?;
        assert!(
            enrolled
                .renew(
                    Identity::open(&directory.path().join("other.pem"))?,
                    Role::Node
                )
                .await
                .is_err()
        );
        assert!(
            bootstrap
                .enroll(Identity::open(&key_path)?, Role::Node, "client-token")
                .await
                .is_err()
        );
        server.enrollment.authority().registry().revoke(worker_id)?;
        // This request uses the already established authenticated connection.
        let revoked = enrolled
            .transport
            .request(http::Method::GET, "/probe")?
            .send()
            .await?;
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
        assert!(
            enrolled
                .renew(Identity::open(&key_path)?, Role::Node)
                .await
                .is_err()
        );
        assert!(
            bootstrap
                .enroll(Identity::open(&key_path)?, Role::Node, "worker-token")
                .await
                .is_err()
        );
        Ok(())
    }
}

#[cfg(test)]
mod worker_tests {
    use super::*;
    use crate::{ClusterCa, ClusterListener, EnrollmentAuthority, Registry};
    use hyper::StatusCode;
    use std::sync::Arc;
    use tokio::{net::TcpListener, task::JoinHandle};

    fn listen(
        listener: TcpListener,
        tls: Arc<ClusterListener>,
        authorized: PeerId,
    ) -> JoinHandle<Result<()>> {
        tokio::spawn(async move {
            let router = tls.worker_router(
                move |peer| peer.id() == authorized && peer.role() == Role::Scheduler,
                axum::Router::new().fallback(
                    |axum::extract::Extension(peer): axum::extract::Extension<
                        super::super::AuthenticatedPeer,
                    >| { std::future::ready(peer.id().to_string()) },
                ),
            )?;
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (socket, _) = accepted?;
                        let tls = Arc::clone(&tls);
                        let router = router.clone();
                        connections.spawn(async move { tls.serve(socket, router).await });
                    },
                    Some(_) = connections.join_next(), if !connections.is_empty() => {},
                }
            }
        })
    }

    #[cfg(target_os = "linux")]
    async fn verify_bound_route(
        scheduler: &TlsCredentials,
        worker_id: PeerId,
        scheduler_id: PeerId,
        first_addr: SocketAddr,
    ) -> Result<()> {
        // A second source address to the very same remote service is a
        // separate pooled path, without changing TLS principal identity.
        let source = "127.0.0.2".parse()?;
        let bound = ClusterHttpClient::new_bound(
            scheduler,
            worker_id,
            Role::Node,
            first_addr,
            (source, Some("lo")),
        )?;
        let response = bound
            .request(http::Method::GET, "/probe")?
            .send()
            .await?
            .error_for_status()?;
        let path: crate::NetworkPath = response
            .headers()
            .get(super::super::PATH_HEADER)
            .ok_or_else(|| anyhow::anyhow!("missing authenticated path"))?
            .to_str()?
            .parse()?;
        assert_eq!(path.remote, source);
        assert_eq!(path.local, first_addr.ip());
        assert_eq!(response.text().await?, scheduler_id.to_string());
        Ok(())
    }

    #[tokio::test]
    async fn one_worker_identity_authenticates_on_two_routes_and_across_renewal() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let authority = EnrollmentAuthority::new(
            ClusterCa::open(&directory.path().join("ca.pem"))?,
            Registry::initialize(&directory.path().join("registry.bin"))?,
            7,
        )?;
        let ca = authority.certificate().clone();
        let worker_path = directory.path().join("worker.pem");
        let worker = Identity::open(&worker_path)?;
        let worker_id = worker.id()?;
        let worker_request = EnrollmentRequest::new(&worker)?;
        let (leaf, role) = authority
            .enroll(&worker_request, |_| Some(Role::Node))?
            .into_certificate()?;
        let worker = TlsCredentials::new(worker, leaf, ca.clone(), role)?;
        let scheduler = Identity::open(&directory.path().join("scheduler.pem"))?;
        let scheduler_id = scheduler.id()?;
        let scheduler_leaf = authority.scheduler_certificate(&scheduler)?;
        let scheduler =
            TlsCredentials::new(scheduler, scheduler_leaf, ca.clone(), Role::Scheduler)?;
        let tls = Arc::new(ClusterListener::new(&worker)?);
        let first = TcpListener::bind("127.0.0.1:0").await?;
        let second = TcpListener::bind("127.0.0.1:0").await?;
        let first_addr = first.local_addr()?;
        let second_addr = second.local_addr()?;
        let first_task = listen(first, Arc::clone(&tls), scheduler_id);
        let second_task = listen(second, Arc::clone(&tls), scheduler_id);
        let first_path = ClusterHttpClient::new(&scheduler, worker_id, Role::Node, first_addr)?;
        assert_eq!(
            first_path
                .request(http::Method::GET, "/probe")?
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?,
            scheduler_id.to_string()
        );
        #[cfg(target_os = "linux")]
        verify_bound_route(&scheduler, worker_id, scheduler_id, first_addr).await?;
        let (renewed, role) = authority
            .renew(&worker_request, worker_id, Role::Node)?
            .into_certificate()?;
        let renewed =
            TlsCredentials::new(Identity::open(&worker_path)?, renewed, ca.clone(), role)?;
        tls.reload(&renewed)?;
        assert!(tls.reload(&scheduler).is_err());
        let second_path = ClusterHttpClient::new(&scheduler, worker_id, Role::Node, second_addr)?;
        assert_eq!(
            second_path
                .request(http::Method::GET, "/probe")?
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?,
            scheduler_id.to_string()
        );
        assert!(
            second_path
                .request(http::Method::GET, "//foreign.invalid/")
                .is_err()
        );
        let wrong_peer = ClusterHttpClient::new(&scheduler, scheduler_id, Role::Node, second_addr)?;
        assert!(
            wrong_peer
                .request(http::Method::GET, "/probe")?
                .send()
                .await
                .is_err()
        );
        let anonymous = ClusterHttpClient::with_trust(
            Trust::Bootstrap(&ca),
            worker_id,
            Role::Node,
            first_addr,
            None,
        )?;
        assert!(
            anonymous
                .request(http::Method::GET, "/probe")?
                .send()
                .await
                .is_err()
        );
        let wrong_role = ClusterHttpClient::new(&renewed, worker_id, Role::Node, first_addr)?;
        assert_eq!(
            wrong_role
                .request(http::Method::GET, "/probe")?
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        first_task.abort();
        second_task.abort();
        Ok(())
    }
}
