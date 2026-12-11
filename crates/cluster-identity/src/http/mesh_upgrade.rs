//! Keep upgrades inside the accepting connection task, including its admission
//! permit. A successful upgrade is not an untracked spawned application task.
use super::{
    AuthenticatedPeer, ClusterRouter, ConnectionInfo, PATH_HEADER, PeerAuthorization, response,
};
use crate::mesh::{MAX_FRAME, Mesh, PATH, PROTOCOL};
use anyhow::Result;
use axum::{body::Body, response::Response};
use hyper::{
    Request,
    body::Incoming,
    header,
    service::{Service, service_fn},
    upgrade::OnUpgrade,
};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
    time::SystemTime,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        handshake::server::create_response_with_body,
        protocol::{Role, WebSocketConfig},
    },
};
use tower::ServiceExt as _;

type Upgrade = Arc<Mutex<Option<OnUpgrade>>>;

pub(super) fn service(
    router: ClusterRouter,
    peer: Option<AuthenticatedPeer>,
    address: SocketAddr,
    path: header::HeaderValue,
    upgrade: Upgrade,
) -> impl Service<Request<Incoming>, Response = Response, Error = Infallible, Future: Send>
+ Send
+ 'static {
    service_fn(move |mut request: Request<Incoming>| {
        let router = router.clone();
        let path = path.clone();
        let upgrade = Arc::clone(&upgrade);
        async move {
            let mut reply = if request.uri().path().strip_prefix(super::CODEC_PREFIX) == Some(PATH)
            {
                if peer.is_some_and(|peer| peer.valid() && (router.authorize)(peer)) {
                    upgrade_response(&mut request, &upgrade)
                } else {
                    response(
                        hyper::StatusCode::UNAUTHORIZED,
                        "cluster authentication required",
                    )
                }
            } else {
                let mut request = request.map(Body::new);
                request
                    .extensions_mut()
                    .insert(ConnectionInfo { peer, address });
                match router.router.oneshot(request).await {
                    Ok(response) => response,
                    Err(never) => match never {},
                }
            };
            if peer.is_some() {
                reply.headers_mut().insert(PATH_HEADER, path);
            }
            Ok(reply)
        }
    })
}

fn upgrade_response(request: &mut Request<Incoming>, upgrade: &Upgrade) -> Response {
    let offered = request
        .headers()
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(',').any(|protocol| protocol.trim() == PROTOCOL));
    if !offered || request.uri().query().is_some() {
        return response(hyper::StatusCode::BAD_REQUEST, "mesh protocol required");
    }
    let Ok(mut reply) = create_response_with_body(request, Body::empty) else {
        return response(hyper::StatusCode::BAD_REQUEST, "invalid mesh upgrade");
    };
    reply.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        header::HeaderValue::from_static(PROTOCOL),
    );
    *upgrade.lock().unwrap_or_else(PoisonError::into_inner) = Some(hyper::upgrade::on(request));
    reply
}

pub(super) async fn serve(
    mesh: &Arc<Mesh>,
    upgrade: OnUpgrade,
    peer: AuthenticatedPeer,
    local_expiry: SystemTime,
    authorize: PeerAuthorization,
    epoch: u64,
) -> Result<()> {
    let socket = WebSocketStream::from_raw_socket(
        TokioIo::new(upgrade.await?),
        Role::Server,
        Some(socket_config()),
    )
    .await;
    mesh.accept(
        socket,
        peer.id(),
        peer.role(),
        peer.path(),
        Arc::new(move || SystemTime::now() < local_expiry && peer.valid() && authorize(peer)),
        epoch,
    )
    .await
}

// Identical bounded framing and backpressure policy for both link endpoints.
pub(super) fn socket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME))
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_FRAME * 2)
}
