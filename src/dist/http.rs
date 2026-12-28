// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#[cfg(feature = "dist-server")]
pub use self::server::{ClientAuthCheck, ClientVisibleMsg, Scheduler, ServerAuthCheck};
#[cfg(feature = "dist-server")]
pub use self::server::{PackageService, Server, WorkerService};

#[cfg(feature = "dist-server")]
pub mod activation;

pub(crate) mod transport;
pub use transport::CONTROL_RESPONSE_LIMIT;

#[cfg(feature = "dist-server")]
mod common {
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct WorkerRouteHttpResponse {
        pub routes: sccache_peer_identity::RouteSet,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct WorkerNameHttpResponse {
        pub worker_name: Option<String>,
    }
}

/// Cluster RPC paths, resolved only by the authenticated transport.
pub mod paths {
    use crate::dist::JobId;

    pub const MESH_WATCH_INCARNATION: u16 = 16;
    pub const MESH_OBSERVE_INCARNATION: u16 = 17;
    pub const SCHEDULER_STATUS: &str = "/api/v1/scheduler/status";
    pub const SCHEDULER_MAINTENANCE_STATUS: &str = "/api/v1/scheduler/maintenance_status";
    pub const WORKER_BLOB: &str = "/api/v3/distserver/native_blob";
    pub const WORKER_ARCHIVE: &str = "/api/v1/distserver/native_archive";
    pub const WORKER_OWNER_LEASE: &str = "/api/v1/distserver/owner_lease";
    pub const WORKER_ARCHIVE_PROJECTION: &str = "/api/v1/distserver/archive_projection";

    #[must_use = "the path identifies the cluster RPC"]
    pub fn worker_assignment(job_id: JobId) -> String {
        format!("/api/v5/distserver/assign_native_job/{job_id}")
    }

    #[must_use = "the path identifies the cluster RPC"]
    pub fn worker_execution(job_id: JobId) -> String {
        format!("/api/v6/distserver/run_native_job/{job_id}")
    }
}

#[cfg(feature = "dist-server")]
mod server {
    use self::cluster_http::{
        AdmissionClass, Listener, ListenerKind, ListenerRole, Request, async_route, binary,
        path_route, route, routes,
    };
    use crate::dist::cluster::ClusterRoutes;
    use crate::util::num_cpus;
    use axum::{
        Json, Router,
        body::Body,
        response::{IntoResponse, Response},
        routing::MethodFilter,
    };
    use http::{StatusCode, header};
    use sccache_cluster_identity::{
        ClusterCa, ClusterListener, EnrollmentAuthority, Identity, PeerCredentials, Role,
        SchedulerEnrollment, TlsCredentials,
    };
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;
    use std::convert::Infallible;
    use std::net::{SocketAddr, TcpListener};
    use std::path::PathBuf;
    use std::result::Result as StdResult;
    use std::sync::atomic;
    use std::sync::{Arc, LazyLock, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::common::{WorkerNameHttpResponse, WorkerRouteHttpResponse};
    use super::paths;
    use super::transport::{self, send_control};
    use crate::build_runtime::{
        BlobRef,
        wire::{ScheduleReply, WorkerAllocation},
    };
    use crate::dist::{
        self, AllocJobResult, AssignJobResult, JobAuthorizer, JobId, JobState, NativeAssignment,
        SchedulerStatusResult, ServerId, ServerNonce, UpdateJobStateResult,
    };
    use crate::errors::{Context, Result, anyhow};

    mod cluster_http;
    #[cfg(feature = "scheduler-dashboard")]
    mod dashboard;
    mod native;
    mod revocations;
    mod worker_report;
    pub use native::PackageService;

    struct LoadAwareCapacity {
        previous_cpu_times: Option<(u64, u64)>,
        idle_fraction: f64,
    }

    impl LoadAwareCapacity {
        fn new() -> Self {
            Self {
                previous_cpu_times: read_cpu_times(),
                idle_fraction: 1.0,
            }
        }

        fn advertised_cpus(&mut self, running_jobs: usize) -> f64 {
            if let Some(current) = read_cpu_times()
                && let Some(previous) = self.previous_cpu_times.replace(current)
                && let Some(idle_fraction) = idle_fraction(previous, current)
            {
                self.idle_fraction = idle_fraction;
            }
            effective_cpu_capacity(num_cpus(), self.idle_fraction, running_jobs)
        }
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "the ratio is an advisory CPU load estimate over the delta between consecutive samples"
    )]
    fn idle_fraction(previous: (u64, u64), current: (u64, u64)) -> Option<f64> {
        let total = current.0.checked_sub(previous.0)?;
        let idle = current.1.checked_sub(previous.1)?;
        (total != 0 && idle <= total).then_some(idle as f64 / total as f64)
    }

    fn effective_cpu_capacity(cpus: usize, idle_fraction: f64, running_jobs: usize) -> f64 {
        // The measured idle CPUs exclude our own executing jobs. Restore those
        // before the scheduler subtracts all of its outstanding reservations.
        let cpus = f64::from(u32::try_from(cpus).unwrap_or(u32::MAX));
        let running = f64::from(u32::try_from(running_jobs).unwrap_or(u32::MAX));
        cpus.mul_add(idle_fraction, running).min(cpus)
    }

    #[cfg(target_os = "linux")]
    fn read_cpu_times() -> Option<(u64, u64)> {
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        let mut fields = stat.lines().next()?.split_whitespace();
        (fields.next()? == "cpu").then_some(())?;
        let values = fields
            .take(8)
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()
            .ok()?;
        (values.len() == 8).then_some(())?;
        Some((values.iter().sum(), values[3].saturating_add(values[4])))
    }

    #[cfg(target_os = "freebsd")]
    fn read_cpu_times() -> Option<(u64, u64)> {
        let output = std::process::Command::new("/sbin/sysctl")
            .args(["-n", "kern.cp_time"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let values = std::str::from_utf8(&output.stdout)
            .ok()?
            .split_whitespace()
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()
            .ok()?;
        (values.len() == 5).then_some(())?;
        Some((values.iter().sum(), values[4]))
    }

    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    fn read_cpu_times() -> Option<(u64, u64)> {
        None
    }

    #[cfg(test)]
    mod capacity_tests {
        use super::*;

        #[test]
        fn capacity_tracks_idle_and_running_jobs() {
            assert_eq!(idle_fraction((100, 20), (200, 45)), Some(0.25));
            assert_eq!(idle_fraction((100, 20), (100, 20)), None);
            assert_eq!(idle_fraction((100, 20), (90, 21)), None);
            assert_eq!(effective_cpu_capacity(8, 0.25, 0), 2.0);
            assert_eq!(effective_cpu_capacity(8, 0.25, 3), 5.0);
            assert_eq!(effective_cpu_capacity(8, 0.0, 0), 0.0);
            assert_eq!(effective_cpu_capacity(8, 0.0, 20), 8.0);
            assert_eq!(effective_cpu_capacity(8, 0.0625, 0), 0.5);
        }
    }

    struct SafeRequest<'a>(&'a Request);

    impl std::fmt::Debug for SafeRequest<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Request")
                .field("method", &self.0.method())
                .field("url", &self.0.url())
                .field("remote_addr", &self.0.remote_addr())
                .finish()
        }
    }

    // Messages that are non-sensitive and can be sent to the client
    #[derive(Debug)]
    pub struct ClientVisibleMsg(String);
    impl ClientVisibleMsg {
        #[must_use = "the message is intended for a client-visible response"]
        pub const fn from_nonsensitive(s: String) -> Self {
            Self(s)
        }
    }

    pub trait ClientAuthCheck: Send + Sync {
        /// # Errors
        /// Rejects invalid or unauthorized client bootstrap credentials.
        fn check(&self, token: &str) -> StdResult<(), ClientVisibleMsg>;
    }
    type ServerAuthenticator = dyn Fn(&str) -> Option<ServerId> + Send + Sync;
    pub type ServerAuthCheck = Box<ServerAuthenticator>;

    const JWT_KEY_LENGTH: usize = 256 / 8;
    static JWT_HEADER: LazyLock<jwt::Header> =
        LazyLock::new(|| jwt::Header::new(jwt::Algorithm::HS256));
    static JWT_VALIDATION: LazyLock<jwt::Validation> = LazyLock::new(|| {
        let mut validation = jwt::Validation::new(jwt::Algorithm::HS256);
        validation.leeway = 0;
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation
    });

    #[derive(Serialize)]
    pub struct ErrJson {
        description: String,
        cause: Option<Box<Self>>,
    }

    impl ErrJson {
        fn from_err<E: ?Sized + std::error::Error>(err: &E) -> Self {
            let cause = err.source().map(Self::from_err).map(Box::new);
            Self {
                description: err.to_string(),
                cause,
            }
        }

        fn into_data(self) -> String {
            match serde_json::to_string(&self) {
                Ok(data) => data,
                Err(error) => format!("failed to serialize authentication error: {error}"),
            }
        }
    }
    macro_rules! try_or_err_and_log {
        ($reqid:expr, $code:expr, $result:expr) => {
            match $result {
                Ok(r) => r,
                Err(err) => {
                    // TODO: would ideally just use error_chain
                    let err: Box<dyn std::error::Error + 'static> = err.into();
                    let mut err_msg = err.to_string();
                    let mut maybe_cause = std::error::Error::source(&*err);
                    while let Some(cause) = maybe_cause {
                        err_msg.push_str(", caused by: ");
                        err_msg.push_str(&cause.to_string());
                        maybe_cause = std::error::Error::source(cause);
                    }

                    warn!("Res {} error: {}", $reqid, err_msg);
                    let json = ErrJson::from_err(&*err);
                    return ($code, Json(json)).into_response();
                }
            }
        };
    }
    macro_rules! try_or_400_log {
        ($reqid:expr, $result:expr) => {
            try_or_err_and_log!($reqid, StatusCode::BAD_REQUEST, $result)
        };
    }
    macro_rules! try_or_500_log {
        ($reqid:expr, $result:expr) => {
            try_or_err_and_log!($reqid, StatusCode::INTERNAL_SERVER_ERROR, $result)
        };
    }
    fn make_401_with_body(short_err: &str, body: ClientVisibleMsg) -> Response {
        (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                format!("Bearer error=\"{short_err}\""),
            )],
            Body::from(body.0),
        )
            .into_response()
    }
    fn make_401(short_err: &str) -> Response {
        make_401_with_body(short_err, ClientVisibleMsg(String::new()))
    }
    fn role_error(request: &Request, role: Role) -> Option<Response> {
        (request.role() != role).then(|| {
            make_401(match role {
                Role::Node => "node_role_required",
                Role::Scheduler => "scheduler_role_required",
            })
        })
    }

    fn bearer_http_auth(request: &Request) -> Option<&str> {
        let header = request.header("Authorization")?;

        let mut split = header.splitn(2, ' ');

        let authtype = split.next()?;
        if authtype != "Bearer" {
            return None;
        }

        split.next()
    }

    /// Return `content` as a native-metadata-encoded `Response`.
    pub fn metadata_response<T>(content: &T) -> Response
    where
        T: serde::Serialize,
    {
        let data = sccache_binary_codec::encoding()
            .encode(content)
            .context("Failed to serialize response body");
        let data = try_or_500_log!("metadata body serialization", data);

        binary(data)
    }

    // Negotiate the two control-plane representations, preferring binary on
    // ties. An explicit media range takes precedence over a wildcard.
    fn accept_quality(accept: &str, subtype: &str) -> u16 {
        accept
            .split(',')
            .filter_map(|range| {
                let media = range.trim().parse::<mime::Mime>().ok()?;
                if media.suffix().is_some() {
                    return None;
                }
                let specificity = if media.type_() == mime::STAR && media.subtype() == mime::STAR {
                    0
                } else if media.type_() == mime::APPLICATION && media.subtype() == mime::STAR {
                    1
                } else if media.type_() == mime::APPLICATION && media.subtype().as_str() == subtype
                {
                    2
                } else {
                    return None;
                };
                let quality = match media.get_param("q") {
                    Some(q) => {
                        let (whole, fraction) =
                            q.as_str().split_once('.').unwrap_or((q.as_str(), ""));
                        if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit())
                        {
                            return None;
                        }
                        let fraction = if fraction.is_empty() {
                            0
                        } else {
                            fraction.parse::<u16>().ok()?
                                * 10_u16.pow(3 - u32::try_from(fraction.len()).ok()?)
                        };
                        match whole {
                            "0" => fraction,
                            "1" if fraction == 0 => 1000,
                            _ => return None,
                        }
                    }
                    None => 1000,
                };
                Some((specificity, quality))
            })
            .max()
            .map_or(0, |(_, quality)| quality)
    }

    /// Return binary or JSON based on the request's Accept media ranges.
    fn prepare_response<T: serde::Serialize>(request: &Request, content: &T) -> Response {
        let accept = request.header("Accept").unwrap_or("*/*");
        if accept_quality(accept, "json") > accept_quality(accept, "octet-stream") {
            Json(content).into_response()
        } else {
            metadata_response(content)
        }
    }

    // Verification of job auth in a request
    macro_rules! job_auth_or_401 {
        ($request:ident, $job_authorizer:expr, $job_id:expr) => {{
            let verify_result = match bearer_http_auth($request) {
                Some(token) => $job_authorizer.verify_token($job_id, token),
                None => Err(anyhow!("no Authorization header")),
            };
            match verify_result {
                Ok(()) => (),
                Err(err) => {
                    if crate::dist::native::lease_revoked(&err) {
                        return StatusCode::GONE.into_response();
                    }
                    let err: Box<dyn std::error::Error> = err.into();
                    let json = ErrJson::from_err(&*err);
                    return make_401_with_body("invalid_jwt", ClientVisibleMsg(json.into_data()));
                }
            }
        }};
    }

    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct JobJwt {
        pub exp: u64,
        pub job_id: dist::JobId,
    }

    // Separate claim schema: a job token cannot authorize a peer blob
    // lookup, and a blob token authorizes only the exact digest and length.
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BlobJwt {
        exp: u64,
        blob: BlobRef,
        recipient: crate::build_runtime::wire::BlobRecipient,
    }

    static BLOB_JWT_VALIDATION: LazyLock<jwt::Validation> = LazyLock::new(|| {
        let mut validation = jwt::Validation::new(jwt::Algorithm::HS256);
        validation.leeway = 0;
        validation
    });

    // Generation and verification of worker capabilities
    struct JWTJobAuthorizer {
        encoding_key: jwt::EncodingKey,
        decoding_key: jwt::DecodingKey,
        incarnation: String,
    }
    impl JWTJobAuthorizer {
        fn boxed(server_key: &[u8], nonce: &dist::ServerNonce) -> Result<Box<Self>> {
            jsonwebtoken_btls::install()?;
            anyhow::ensure!(
                server_key.len() == JWT_KEY_LENGTH,
                "Invalid job JWT key length"
            );
            Ok(Box::new(Self {
                incarnation: format!("{:016x}", nonce.0),
                encoding_key: jwt::EncodingKey::from_secret(server_key)
                    .context("Invalid job JWT signing key")?,
                decoding_key: jwt::DecodingKey::from_secret(server_key)
                    .context("Invalid job JWT verification key")?,
            }))
        }
    }
    impl dist::JobAuthorizer for JWTJobAuthorizer {
        fn generate_token(&self, job_id: JobId) -> Result<String> {
            let claims = JobJwt { exp: 0, job_id };
            let mut header = JWT_HEADER.clone();
            header.kid = Some(self.incarnation.clone());
            jwt::encode(&header, &claims, &self.encoding_key)
                .map_err(|e| anyhow!("Failed to create JWT for job: {e}"))
        }
        fn verify_token(&self, job_id: JobId, token: &str) -> Result<()> {
            // The authenticated worker can report that an allocation targets a
            // different process before attempting verification with the new key.
            // A matching incarnation still requires full signature verification.
            let header = jwt::decode_header(token).context("invalid job JWT header")?;
            let incarnation = header.kid.context("missing job JWT incarnation")?;
            anyhow::ensure!(
                incarnation.len() == 16 && incarnation.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid job JWT incarnation"
            );
            anyhow::ensure!(
                incarnation == self.incarnation,
                crate::build_runtime::NativeLeaseRejected::Expired
            );
            let valid_claims = JobJwt { exp: 0, job_id };
            jwt::decode(token, &self.decoding_key, &JWT_VALIDATION)
                .map_err(|e| anyhow!("JWT decode failed: {e}"))
                .and_then(|res| {
                    const fn identical_t<T>(_: &T, _: &T) {}
                    identical_t(&res.claims, &valid_claims);
                    if res.claims == valid_claims {
                        Ok(())
                    } else {
                        Err(anyhow!("mismatched claims"))
                    }
                })
        }

        fn generate_blob_token(
            &self,
            blob: BlobRef,
            recipient: crate::build_runtime::wire::BlobRecipient,
        ) -> Result<String> {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let exp = now
                .checked_add(60)
                .context("peer capability deadline overflow")?;
            Ok(jwt::encode(
                &JWT_HEADER,
                &BlobJwt {
                    exp,
                    blob,
                    recipient,
                },
                &self.encoding_key,
            )?)
        }

        fn verify_blob_token(
            &self,
            blob: BlobRef,
            recipient: crate::build_runtime::wire::BlobRecipient,
            token: &str,
        ) -> Result<()> {
            let claims =
                jwt::decode::<BlobJwt>(token, &self.decoding_key, &BLOB_JWT_VALIDATION)?.claims;
            anyhow::ensure!(
                claims.blob == blob && claims.recipient == recipient,
                "mismatched peer blob capability"
            );
            Ok(())
        }
    }

    #[test]
    fn peer_blob_token_is_exact_and_distinct_from_job_token() -> Result<()> {
        use crate::build_runtime::{ContentId, wire::BlobRecipient};
        let authorizer = JWTJobAuthorizer::boxed(&[3; JWT_KEY_LENGTH], &dist::ServerNonce(1))?;
        let blob = BlobRef {
            id: ContentId::of(b"data"),
            size: 4,
        };
        let recipient = BlobRecipient::Node(ServerId::from_digest([4; 32]));
        let token = authorizer.generate_blob_token(blob, recipient)?;
        authorizer.verify_blob_token(blob, recipient, &token)?;
        assert!(
            authorizer
                .verify_blob_token(BlobRef { size: 5, ..blob }, recipient, &token)
                .is_err()
        );
        assert!(
            authorizer
                .verify_blob_token(
                    BlobRef {
                        id: ContentId::of(b"else"),
                        ..blob
                    },
                    recipient,
                    &token
                )
                .is_err()
        );
        assert!(
            authorizer
                .verify_blob_token(blob, BlobRecipient::Scheduler, &token)
                .is_err()
        );
        assert!(
            authorizer
                .verify_blob_token(
                    blob,
                    BlobRecipient::Node(ServerId::from_digest([5; 32])),
                    &token
                )
                .is_err()
        );
        let job = JobId(17);
        assert!(authorizer.verify_token(job, &token).is_err());
        assert!(
            authorizer
                .verify_blob_token(blob, recipient, &authorizer.generate_token(job)?)
                .is_err()
        );
        let expired = jwt::encode(
            &JWT_HEADER,
            &BlobJwt {
                exp: 1,
                blob,
                recipient,
            },
            &authorizer.encoding_key,
        )?;
        assert!(
            authorizer
                .verify_blob_token(blob, recipient, &expired)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn test_job_token_verification() -> Result<()> {
        let ja = JWTJobAuthorizer::boxed(&[2; JWT_KEY_LENGTH], &dist::ServerNonce(1))?;

        let job_id = JobId(55);
        let token = ja.generate_token(job_id)?;

        let job_id2 = JobId(56);
        let token2 = ja.generate_token(job_id2)?;

        let ja2 = JWTJobAuthorizer::boxed(&[3; JWT_KEY_LENGTH], &dist::ServerNonce(1))?;

        assert!(JWTJobAuthorizer::boxed(&[], &dist::ServerNonce(1)).is_err());
        assert!(JWTJobAuthorizer::boxed(&[1; JWT_KEY_LENGTH - 1], &dist::ServerNonce(1)).is_err());
        // Check tokens are deterministic
        assert_eq!(token, ja.generate_token(job_id)?);
        // Check token verification works
        assert!(ja.verify_token(job_id, &token).is_ok());
        assert!(ja.verify_token(job_id, &token2).is_err());
        assert!(ja.verify_token(job_id2, &token).is_err());
        assert!(ja.verify_token(job_id2, &token2).is_ok());
        // Check token verification with a different key fails
        assert!(ja2.verify_token(job_id, &token).is_err());
        assert!(ja2.verify_token(job_id2, &token2).is_err());
        let bad_signature = ja2.verify_token(job_id, &token).unwrap_err();
        assert!(!crate::dist::native::lease_revoked(&bad_signature));

        let replacement = JWTJobAuthorizer::boxed(&[3; JWT_KEY_LENGTH], &dist::ServerNonce(2))?;
        let obsolete = replacement.verify_token(job_id, &token).unwrap_err();
        assert!(crate::dist::native::lease_revoked(&obsolete));
        let current = replacement.generate_token(job_id)?;
        assert!(replacement.verify_token(job_id, &current).is_ok());
        assert!(!crate::dist::native::lease_revoked(
            &replacement.verify_token(job_id2, &current).unwrap_err()
        ));
        Ok(())
    }

    struct SchedulerHttp<S> {
        handler: Arc<S>,
        requester: Arc<SchedulerRequester>,
        native_endpoint: (
            SocketAddr,
            SocketAddr,
            Option<sccache_peer_identity::RouteSet>,
        ),
        maintenance: Arc<native::MaintenanceGate>,
        request_count: atomic::AtomicUsize,
    }

    struct WorkerHttp<S> {
        network: Option<crate::build_runtime::NetworkMeter>,
        handler: Arc<S>,
        requester: Arc<ServerRequester>,
        job_authorizer: Arc<JWTJobAuthorizer>,
        request_count: atomic::AtomicUsize,
    }

    fn logged(
        count: &atomic::AtomicUsize,
        request: &Request,
        operation: impl FnOnce(usize) -> Response,
    ) -> Response {
        let req_id = count.fetch_add(1, atomic::Ordering::Relaxed);
        trace!(target: "sccache_http", "Req {req_id}: {:?}", SafeRequest(request));
        let response = operation(req_id);
        trace!(target: "sccache_http", "Res {req_id}: {}", response.status());
        response
    }

    fn scheduler_client_routes<S: dist::SchedulerIncoming + 'static>()
    -> Router<Arc<SchedulerHttp<S>>> {
        Router::new()
            .route(
                "/api/v1/scheduler/native_routes",
                route(
                    MethodFilter::GET,
                    AdmissionClass::Metadata,
                    |_| None,
                    |state: &SchedulerHttp<S>, request| {
                        logged(&state.request_count, request, |_req_id| {
                            let (primary, bind, explicit) = &state.native_endpoint;
                            let routes = crate::dist::cluster_routes::advertise(
                                *primary,
                                *bind,
                                explicit.as_ref(),
                            );
                            prepare_response(request, &WorkerRouteHttpResponse { routes })
                        })
                    },
                ),
            )
            .route(
                "/api/v1/scheduler/worker_route/{server_id}",
                path_route(
                    MethodFilter::GET,
                    |_| AdmissionClass::Metadata,
                    |_, _| None,
                    |state: &SchedulerHttp<S>, request, server_id: ServerId| {
                        let requester = &state.requester;
                        logged(&state.request_count, request, |req_id| {
                            if let Some(response) = role_error(request, Role::Node) {
                                return response;
                            }
                            let routes = try_or_500_log!(req_id, requester.addresses(server_id));
                            prepare_response(request, &WorkerRouteHttpResponse { routes })
                        })
                    },
                ),
            )
            .route(
                "/api/v1/scheduler/worker_name/{server_id}",
                path_route(
                    MethodFilter::GET,
                    |_| AdmissionClass::Metadata,
                    |_, _| None,
                    |state: &SchedulerHttp<S>, request, server_id: ServerId| {
                        let handler = &state.handler;
                        logged(&state.request_count, request, |req_id| {
                            if let Some(response) = role_error(request, Role::Node) {
                                return response;
                            }
                            let worker_name =
                                try_or_500_log!(req_id, handler.handle_get_worker_name(server_id));
                            prepare_response(request, &WorkerNameHttpResponse { worker_name })
                        })
                    },
                ),
            )
    }

    const MESH_JOB_STATE: u16 = 6;

    fn register_job_state<S: dist::SchedulerIncoming + 'static>(
        mesh: &Arc<sccache_cluster_identity::mesh::Mesh>,
        handler: &Arc<S>,
    ) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
        let handler = Arc::downgrade(handler);
        mesh.register_reliable(
            MESH_JOB_STATE,
            sccache_cluster_identity::mesh::ReliablePolicy::control(),
            move |peer, body| {
                let handler = handler.clone();
                async move {
                    anyhow::ensure!(
                        peer.role == Role::Node,
                        "job transition requires worker identity"
                    );
                    let (job, state): (JobId, JobState) =
                        sccache_cluster_identity::mesh::decode(&body)?;
                    let handler = handler.upgrade().context("scheduler is shutting down")?;
                    let result = tokio::task::spawn_blocking(move || {
                        handler.handle_update_job_state(job, peer.id, state)
                    })
                    .await??;
                    sccache_cluster_identity::mesh::encode(&result)
                }
            },
        )
    }

    fn register_incarnation<S: dist::SchedulerIncoming + 'static>(
        mesh: &Arc<sccache_cluster_identity::mesh::Mesh>,
        handler: &Arc<S>,
    ) -> Result<[sccache_cluster_identity::mesh::ServiceRegistration; 2]> {
        let watcher = Arc::downgrade(handler);
        let watch = mesh.register(paths::MESH_WATCH_INCARNATION, move |peer, body| {
            let watcher = watcher.clone();
            async move {
                anyhow::ensure!(
                    peer.role == Role::Node,
                    "incarnation watch requires node identity"
                );
                let known = sccache_cluster_identity::mesh::decode(&body)?;
                let handler = watcher.upgrade().context("scheduler is shutting down")?;
                let state = handler.watch_incarnation(known).await?;
                sccache_cluster_identity::mesh::encode(&state)
            }
        })?;
        let observer = Arc::downgrade(handler);
        let observe = mesh.register_reliable(
            paths::MESH_OBSERVE_INCARNATION,
            sccache_cluster_identity::mesh::ReliablePolicy::control(),
            move |peer, body| {
                let observer = observer.clone();
                async move {
                    anyhow::ensure!(
                        peer.role == Role::Node,
                        "incarnation observation requires node identity"
                    );
                    sccache_cluster_identity::mesh::decode::<()>(&body)?;
                    let handler = observer.upgrade().context("scheduler is shutting down")?;
                    let state = handler.incarnation_state()?;
                    sccache_cluster_identity::mesh::encode(&state)
                }
            },
        )?;
        Ok([watch, observe])
    }

    fn scheduler_worker_routes<S: dist::SchedulerIncoming + 'static>()
    -> Router<Arc<SchedulerHttp<S>>> {
        Router::new()
            .route(
                paths::SCHEDULER_STATUS,
                route(
                    MethodFilter::GET,
                    AdmissionClass::Metadata,
                    |_| None,
                    |state: &SchedulerHttp<S>, request| {
                        let handler = &state.handler;
                        logged(&state.request_count, request, |req_id| {
                            try_or_500_log!(req_id, state.maintenance.refresh());
                            let res: SchedulerStatusResult =
                                try_or_500_log!(req_id, handler.handle_status());
                            prepare_response(request, &res)
                        })
                    },
                ),
            )
            .route(
                "/api/v1/scheduler/drain_status",
                route(
                    MethodFilter::GET,
                    AdmissionClass::Control,
                    |_| None,
                    |state: &SchedulerHttp<S>, request| {
                        logged(&state.request_count, request, |req_id| {
                            let status = try_or_500_log!(req_id, state.maintenance.status());
                            let draining = u8::from(status.ready);
                            format!("{draining}\n").into_response()
                        })
                    },
                ),
            )
            .route(
                paths::SCHEDULER_MAINTENANCE_STATUS,
                route(
                    MethodFilter::GET,
                    AdmissionClass::Control,
                    |_| None,
                    |state: &SchedulerHttp<S>, request| {
                        logged(&state.request_count, request, |req_id| {
                            let status = try_or_500_log!(req_id, state.maintenance.status());
                            prepare_response(request, &status)
                        })
                    },
                ),
            )
    }

    fn scheduler_routes<S: dist::SchedulerIncoming + 'static>(state: SchedulerHttp<S>) -> Router {
        routes(
            scheduler_client_routes().merge(scheduler_worker_routes()),
            state,
        )
    }

    fn worker_assignment_routes<S: dist::ServerIncoming + 'static>() -> Router<Arc<WorkerHttp<S>>> {
        Router::new().route(
            "/api/v5/distserver/assign_native_job/{job_id}",
            path_route(
                MethodFilter::POST,
                |_| AdmissionClass::Dispatch,
                |state: &WorkerHttp<S>, _| Some(state.handler.native_metadata_limit()),
                |state: &WorkerHttp<S>, request, job_id: JobId| {
                    let handler = &state.handler;
                    let requester = &state.requester;
                    let job_authorizer = &state.job_authorizer;
                    logged(&state.request_count, request, |req_id| {
                        if let Some(response) = role_error(request, Role::Scheduler) {
                            return response;
                        }
                        job_auth_or_401!(request, job_authorizer, job_id);
                        let limit = handler.native_metadata_limit();
                        let assignment: NativeAssignment =
                            try_or_400_log!(req_id, native::metadata(request, limit));
                        let result = handler.handle_assign_native_job(
                            Arc::<ServerRequester>::clone(requester),
                            job_id,
                            assignment,
                        );
                        if result.as_ref().is_err_and(|error| {
                            error.is::<crate::build_runtime::NativeServiceBusy>()
                        }) {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                        let res = try_or_500_log!(req_id, result);
                        prepare_response(request, &res)
                    })
                },
            ),
        )
    }

    fn worker_package_routes<S: dist::ServerIncoming + 'static>() -> Router<Arc<WorkerHttp<S>>> {
        let mut router = Router::new().route(
            "/api/v1/distserver/package_catalog",
            async_route(
                MethodFilter::POST,
                AdmissionClass::Metadata,
                |state: Arc<WorkerHttp<S>>, request| async move {
                    let limit = state.handler.native_metadata_limit();
                    native::package_catalog_response(request, Arc::clone(&state.handler), limit)
                        .await
                },
            ),
        );
        for (path, operation, class) in [
            (
                "/api/v1/distserver/package_tree_lookup",
                "package_tree_lookup",
                AdmissionClass::Metadata,
            ),
            (
                "/api/v1/distserver/package_tree_acquire",
                "package_tree_acquire",
                AdmissionClass::Bulk,
            ),
            (
                "/api/v1/distserver/package_lookup",
                "package_lookup",
                AdmissionClass::Metadata,
            ),
            (
                "/api/v1/distserver/rust_release_manifest",
                "rust_release_manifest",
                AdmissionClass::Metadata,
            ),
            (
                "/api/v1/distserver/rust_package_lookup",
                "rust_package_lookup",
                AdmissionClass::Metadata,
            ),
            (
                "/api/v1/distserver/package_acquire",
                "package_acquire",
                AdmissionClass::Bulk,
            ),
            (
                "/api/v1/distserver/rust_package_acquire",
                "rust_package_acquire",
                AdmissionClass::Bulk,
            ),
            (
                "/api/v1/distserver/package_import",
                "package_import",
                AdmissionClass::Bulk,
            ),
            (
                "/api/v1/distserver/rust_package_import",
                "rust_package_import",
                AdmissionClass::Bulk,
            ),
        ] {
            router = router.route(
                path,
                async_route(
                    MethodFilter::POST,
                    class,
                    move |state: Arc<WorkerHttp<S>>, request| async move {
                        let limit = state.handler.native_metadata_limit();
                        let Some(service) = state.handler.package_service() else {
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        native::package_response(request, operation, service, limit).await
                    },
                ),
            );
        }
        router
    }

    fn worker_content_routes<S: dist::ServerIncoming + 'static>() -> Router<Arc<WorkerHttp<S>>> {
        Router::new()
            .route(
                paths::WORKER_BLOB,
                route(
                    MethodFilter::POST,
                    AdmissionClass::Bulk,
                    |_| Some(BlobRef::MAX_ENCODED_BYTES),
                    |state: &WorkerHttp<S>, request| {
                        let handler = &state.handler;
                        let job_authorizer = &state.job_authorizer;
                        logged(&state.request_count, request, |req_id| {
                            try_or_500_log!(
                                req_id,
                                native::serve_peer_blob(
                                    request,
                                    job_authorizer.as_ref(),
                                    state.network.as_ref(),
                                    |blob| { handler.handle_native_blob(blob) }
                                )
                            )
                        })
                    },
                ),
            )
            .route(
                paths::WORKER_ARCHIVE,
                route(
                    MethodFilter::POST,
                    AdmissionClass::Bulk,
                    |_| Some(BlobRef::MAX_ENCODED_BYTES),
                    |state: &WorkerHttp<S>, request| {
                        logged(&state.request_count, request, |req_id| {
                            try_or_500_log!(
                                req_id,
                                native::serve_peer_archive(
                                    request,
                                    state.job_authorizer.as_ref(),
                                    |blob| state.handler.handle_native_blob(blob)
                                )
                            )
                        })
                    },
                ),
            )
            .route(
                paths::WORKER_OWNER_LEASE,
                route(
                    MethodFilter::POST,
                    AdmissionClass::Metadata,
                    |state: &WorkerHttp<S>| Some(state.handler.native_metadata_limit()),
                    |state: &WorkerHttp<S>, request| {
                        logged(&state.request_count, request, |req_id| {
                            if let Some(response) = role_error(request, Role::Scheduler) {
                                return response;
                            }
                            let limit = state.handler.native_metadata_limit();
                            let operation: crate::build_runtime::wire::OwnerLeaseRequest =
                                try_or_400_log!(req_id, native::metadata(request, limit));
                            if !matches!(
                                operation,
                                crate::build_runtime::wire::OwnerLeaseRequest::Acquire { .. }
                            ) {
                                return StatusCode::BAD_REQUEST.into_response();
                            }
                            let reply = try_or_500_log!(
                                req_id,
                                state.handler.handle_owner_lease(operation)
                            );
                            prepare_response(request, &reply)
                        })
                    },
                ),
            )
            .route(
                paths::WORKER_ARCHIVE_PROJECTION,
                route(
                    MethodFilter::POST,
                    AdmissionClass::Bulk,
                    |state: &WorkerHttp<S>| {
                        Some(
                            state.handler.native_metadata_limit().min(
                                crate::build_runtime::wire::MAX_ARCHIVE_PROJECTION_REQUEST_BYTES,
                            ),
                        )
                    },
                    |state: &WorkerHttp<S>, request| {
                        logged(&state.request_count, request, |_| {
                            native::owner_projection_response(
                                request,
                                state.handler.native_metadata_limit(),
                                |operation| state.handler.handle_owner_lease(operation),
                            )
                        })
                    },
                ),
            )
    }

    fn worker_tree_routes<S: dist::ServerIncoming + 'static>() -> Router<Arc<WorkerHttp<S>>> {
        Router::new()
            .route(
                "/api/v1/distserver/tree_ingress",
                async_route(
                    MethodFilter::POST,
                    AdmissionClass::Metadata,
                    |state: Arc<WorkerHttp<S>>, request| async move {
                        if let Some(response) = role_error(&request, Role::Scheduler) {
                            return response;
                        }
                        let limit = state.handler.native_metadata_limit();
                        native::worker_ingress_control(request, state.handler.tree_ingress(), limit)
                            .await
                    },
                ),
            )
            .route(
                "/api/v1/distserver/tree_upload",
                async_route(
                    MethodFilter::POST,
                    AdmissionClass::Bulk,
                    |state: Arc<WorkerHttp<S>>, request| async move {
                        native::worker_ingress_upload(
                            request,
                            state.handler.tree_ingress(),
                            state.network.as_ref(),
                        )
                        .await
                    },
                ),
            )
    }

    fn register_job_watch<S: dist::ServerIncoming + 'static>(
        credentials: &sccache_cluster_identity::TlsCredentials,
        handler: &Arc<S>,
        authorizer: &Arc<JWTJobAuthorizer>,
    ) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
        use crate::build_runtime::wire::{JobWatch, MESH_WATCH_JOB};
        let handler = Arc::downgrade(handler);
        let authorizer = Arc::clone(authorizer);
        credentials
            .mesh()?
            .register(MESH_WATCH_JOB, move |peer, body| {
                let handler = handler.clone();
                let authorizer = Arc::clone(&authorizer);
                async move {
                    anyhow::ensure!(
                        peer.role == Role::Node,
                        "job observation requires client identity"
                    );
                    let request: JobWatch = crate::dist::native::codec()
                        .with_limit(8192)
                        .decode(&body)?;
                    let id = JobId(request.job);
                    if let Err(error) = authorizer.verify_token(id, &request.auth) {
                        if crate::dist::native::lease_revoked(&error) {
                            return sccache_cluster_identity::mesh::encode(
                                &Option::<crate::build_runtime::wire::NativeJobPhase>::None,
                            );
                        }
                        return Err(error);
                    }
                    let handler = handler.upgrade().context("worker is shutting down")?;
                    let phase = handler.watch_native_job(id, request.after).await;
                    sccache_cluster_identity::mesh::encode(&phase)
                }
            })
    }

    fn worker_execution_routes<S: dist::ServerIncoming + 'static>() -> Router<Arc<WorkerHttp<S>>> {
        Router::new().route(
            "/api/v6/distserver/run_native_job/{job_id}",
            path_route(
                MethodFilter::POST,
                |_| AdmissionClass::Metadata,
                |_, _| Some(16),
                |state: &WorkerHttp<S>, request, job_id: JobId| {
                    let handler = &state.handler;
                    let job_authorizer = &state.job_authorizer;
                    logged(&state.request_count, request, |req_id| {
                        if let Some(response) = role_error(request, Role::Node) {
                            return response;
                        }
                        job_auth_or_401!(request, job_authorizer, job_id);
                        let operation: crate::build_runtime::wire::NativeRunRequest =
                            try_or_400_log!(req_id, native::metadata(request, 16));
                        let res = try_or_500_log!(
                            req_id,
                            handler.handle_run_native_job(job_id, operation)
                        );
                        let data =
                            try_or_500_log!(req_id, crate::dist::native::codec().encode(&res));
                        binary(data)
                    })
                },
            ),
        )
    }

    #[cfg(target_os = "linux")]
    fn worker_replica_routes<S: dist::ServerIncoming + 'static>() -> Router<Arc<WorkerHttp<S>>> {
        Router::new().route(
            "/api/v1/distserver/replica_pull",
            async_route(
                MethodFilter::POST,
                AdmissionClass::Bulk,
                |state: Arc<WorkerHttp<S>>, mut request| async move {
                    if let Some(response) = role_error(&request, Role::Scheduler) {
                        return response;
                    }
                    let Some(receiver) = state.handler.replica_receiver() else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    native::replica_response(
                        &mut request,
                        receiver,
                        state.handler.native_metadata_limit(),
                    )
                    .await
                },
            ),
        )
    }

    fn worker_native_routes<S: dist::ServerIncoming + 'static>() -> Router<Arc<WorkerHttp<S>>> {
        let router = worker_package_routes()
            .merge(worker_content_routes())
            .merge(worker_tree_routes())
            .merge(worker_execution_routes());
        #[cfg(target_os = "linux")]
        let router = router.merge(worker_replica_routes());
        router
    }

    fn worker_routes<S: dist::ServerIncoming + 'static>(state: WorkerHttp<S>) -> Router {
        routes(
            worker_assignment_routes().merge(worker_native_routes()),
            state,
        )
    }

    pub struct Scheduler<S> {
        cluster_directory: PathBuf,
        public_addr: SocketAddr,
        handler: S,
        // Is this client permitted to use the scheduler?
        check_client_auth: Option<Box<dyn ClientAuthCheck>>,
        // Do we believe the server is who they appear to be?
        check_server_auth: ServerAuthCheck,
        native_cache: crate::config::scheduler::NativeCacheConfig,
        dashboard: Option<crate::config::scheduler::DashboardConfig>,
    }

    impl<S: dist::SchedulerIncoming + 'static> Scheduler<S> {
        pub fn new(
            cluster_directory: PathBuf,
            public_addr: SocketAddr,
            handler: S,
            check_client_auth: Option<Box<dyn ClientAuthCheck>>,
            check_server_auth: ServerAuthCheck,
            native_cache: crate::config::scheduler::NativeCacheConfig,
            dashboard: Option<crate::config::scheduler::DashboardConfig>,
        ) -> Self {
            Self {
                cluster_directory,
                public_addr,
                handler,
                check_client_auth,
                check_server_auth,
                native_cache,
                dashboard,
            }
        }

        /// Start the authenticated scheduler and its required native metadata service.
        ///
        /// # Errors
        /// Returns an error when persistent identity, listener or service initialization fails.
        #[expect(
            clippy::too_many_lines,
            reason = "scheduler startup ties the enrollment, native publication, dashboard and control RPC listeners to a single handler lifetime"
        )]
        pub fn start(
            self,
            mut activation: super::activation::ListenerActivation,
        ) -> Result<Infallible> {
            let Self {
                cluster_directory,
                public_addr,
                handler,
                check_client_auth,
                check_server_auth,
                native_cache,
                dashboard,
            } = self;
            let control_socket = activation.take(public_addr);
            let cache_socket =
                activation.take_data(native_cache.public_addr, native_cache.bind_address);
            activation.finish()?;
            anyhow::ensure!(
                cluster_directory.is_absolute(),
                "scheduler cluster directory must be absolute"
            );
            std::fs::create_dir_all(&cluster_directory)?;
            let registry = sccache_cluster_identity::scheduler_registry(&cluster_directory)?;
            let authority = EnrollmentAuthority::new(
                ClusterCa::open(&cluster_directory.join("ca-key.pem"))?,
                registry,
                7,
            )?;
            let scheduler_key = cluster_directory.join("key.pem");
            let identity = Identity::open(&scheduler_key)?;
            let scheduler_id = identity.id()?;
            let leaf = authority.scheduler_certificate(&identity)?;
            sccache_cluster_identity::publish_trust_anchor(
                authority.certificate(),
                &cluster_directory.join("ca.pem"),
            )?;
            info!(
                "Cluster scheduler identity {scheduler_id}, trust anchor {}",
                cluster_directory.join("ca.pem").display()
            );
            let credential = Arc::new(TlsCredentials::new(
                identity,
                leaf,
                authority.certificate().clone(),
                Role::Scheduler,
            )?);
            let tls = Arc::new(ClusterListener::new(&credential)?);
            let native_tls = Arc::new(ClusterListener::new_data(&credential)?);
            let current = Arc::new(Mutex::new(credential));
            let outbound = Arc::clone(&current);
            let requester = Arc::new(SchedulerRequester {
                routes: Arc::new(ClusterRoutes::new(move || {
                    outbound
                        .lock()
                        .map(|leaf| Arc::clone(&leaf))
                        .map_err(|_| anyhow!("scheduler credentials poisoned"))
                })),
                addresses: Mutex::default(),
                topology: crate::dist::cluster::mesh::Topology::new(
                    scheduler_id,
                    Arc::clone(tls.mesh()),
                ),
            });
            let handler = Arc::new(handler);
            handler.install_worker_visibility(Arc::clone(tls.mesh()))?;
            let enrollment = Arc::new(SchedulerEnrollment::new(
                authority,
                move |role, id, _, token| match role {
                    Role::Node => {
                        check_server_auth(token) == Some(id)
                            || check_client_auth
                                .as_ref()
                                .is_some_and(|check| check.check(token).is_ok())
                    }
                    Role::Scheduler => false,
                },
            ));
            let authorization = Arc::clone(&enrollment);
            tls.mesh().install_authorizer(move |id, role| {
                authorization
                    .authority()
                    .registry()
                    .is_active(id, role)
                    .unwrap_or(false)
            })?;
            let renewal_enrollment = Arc::clone(&enrollment);
            let renewal_tls = Arc::clone(&tls);
            let renewal_native_tls = Arc::clone(&native_tls);
            thread::Builder::new()
                .name("scheduler-certificate-renewal".into())
                .spawn(move || {
                    loop {
                        thread::sleep(Duration::from_hours(1));
                        let renew = || -> Result<()> {
                            let mut active = current
                                .lock()
                                .map_err(|_| anyhow!("scheduler credentials poisoned"))?;
                            if active.renewal_due(Duration::from_hours(24)) {
                                let identity = Identity::open(&scheduler_key)?;
                                let authority = renewal_enrollment.authority();
                                let leaf = authority.scheduler_certificate(&identity)?;
                                let next = Arc::new(TlsCredentials::new(
                                    identity,
                                    leaf,
                                    authority.certificate().clone(),
                                    Role::Scheduler,
                                )?);
                                renewal_tls.reload(&next)?;
                                renewal_native_tls.reload(&next)?;
                                *active = next;
                            }
                            drop(active);
                            Ok(())
                        };
                        if let Err(error) = renew() {
                            warn!("Scheduler certificate renewal failed: {error:#}");
                        }
                    }
                })?;
            let (native_endpoint, sessions, network, maintenance) = {
                let config = native_cache;
                let result_transport: Arc<dyn crate::build_runtime::OwnerLeaseTransport> =
                    requester.clone();
                let results = crate::build_runtime::OwnerResults::new(
                    crate::build_runtime::ResultCatalog::open(
                        &config.index_directory,
                        crate::CACHE_EPOCH,
                        config.result_catalog_bytes,
                    )?,
                    result_transport,
                    config.session_limits()?.peer_discovery_timeout,
                    crate::build_runtime::wire::MAX_BLOB_SOURCES,
                )?
                .with_duplicate_observer(super::trace_duplicate_publication);
                let handler = Arc::clone(&handler);
                let requester = Arc::clone(&requester);
                let allocation_routes = Arc::clone(&requester);
                let maintenance_handler = Arc::clone(&handler);
                let result_handler = Arc::clone(&handler);
                let quote_handler = Arc::clone(&handler);
                let source_handler = Arc::clone(&handler);
                let source_routes = Arc::clone(&requester);
                let replicate = replica_planner(
                    Arc::clone(&handler),
                    Arc::clone(&requester),
                    config.replica_receivers.clone(),
                    config.max_metadata_bytes,
                );
                let network = Arc::new(crate::build_runtime::NetworkMeter::default());
                let (bound, sessions, maintenance) = native::spawn(
                    (&config, results, &cluster_directory, cache_socket),
                    Arc::clone(&source_routes)
                        as Arc<dyn crate::build_runtime::TreeIngressTransport>,
                    move |assignment, snapshot, packages| {
                        let handler = Arc::clone(&handler);
                        let requester = Arc::clone(&requester);
                        let allocation_routes = Arc::clone(&allocation_routes);
                        async move {
                            match Arc::clone(&handler)
                                .handle_alloc_native_job(
                                    &*requester,
                                    assignment,
                                    snapshot,
                                    packages,
                                )
                                .await?
                            {
                                AllocJobResult::Success { job_alloc } => {
                                    Ok(ScheduleReply::Assigned(WorkerAllocation {
                                        peer: job_alloc.server_id,
                                        worker_name: handler
                                            .handle_get_worker_name(job_alloc.server_id)
                                            .ok()
                                            .flatten(),
                                        routes: allocation_routes.addresses(job_alloc.server_id)?,
                                        job: job_alloc.job_id.0,
                                        auth: job_alloc.auth,
                                    }))
                                }
                                AllocJobResult::Fail { msg } => {
                                    Ok(ScheduleReply::Unavailable { message: msg })
                                }
                            }
                        }
                    },
                    native::PublicationCallbacks {
                        scheduler: maintenance_handler,
                        replicate,
                        quote: move |assignment: &crate::dist::NativeAssignment,
                                     snapshot,
                                     packages: Arc<crate::build_runtime::PackageCatalog>,
                                     witness,
                                     fraction| {
                            quote_handler.quote_native_job(
                                assignment, &snapshot, &packages, witness, fraction,
                            )
                        },
                        source_plan: move |blobs: &[(BlobRef, Option<ServerId>)], recipient| {
                            let requester = match recipient {
                                crate::build_runtime::wire::BlobRecipient::Node(peer) => Some(peer),
                                crate::build_runtime::wire::BlobRecipient::Scheduler => None,
                            };
                            let sources = source_handler
                                .native_blob_source_batch(blobs, requester, recipient, None)?;
                            let mut routes = std::collections::HashMap::new();
                            Ok(sources
                                .into_iter()
                                .zip(blobs)
                                .map(|(sources, (blob, _))| {
                                    let sources = sources
                                        .into_iter()
                                        .filter_map(|source| {
                                            let addresses = routes
                                                .entry(source.server)
                                                .or_insert_with(|| {
                                                    source_routes.addresses(source.server).ok()
                                                })
                                                .as_ref()?;
                                            Some(crate::build_runtime::wire::BlobSource {
                                                peer: source.server,
                                                routes: addresses.clone(),
                                                token: source.token,
                                            })
                                        })
                                        .collect();
                                    crate::build_runtime::wire::BlobSourcePlan {
                                        blob: *blob,
                                        sources,
                                    }
                                })
                                .collect())
                        },
                        observe_result:
                            move |server, job, event: crate::dist::NativeLifecycleEvent<'_>| {
                                result_handler.observe_native_lifecycle(server, job, event);
                            },
                    },
                    native_tls,
                    Arc::clone(&enrollment),
                    &network,
                )?;
                let explicit = crate::config::explicit_routes(
                    config.public_addr,
                    config.advertised_routes.as_deref(),
                )?;
                (
                    (config.public_addr, bound, explicit),
                    sessions,
                    network,
                    maintenance,
                )
            };
            #[cfg(not(feature = "scheduler-dashboard"))]
            drop(network);
            #[cfg(feature = "scheduler-dashboard")]
            if let Some(config) = dashboard {
                let handler = Arc::clone(&handler);
                let topology_enrollment = Arc::clone(&enrollment);
                let topology_requester = Arc::clone(&requester);
                let topology_network = Arc::clone(&network);
                let dashboard_sessions = Arc::clone(&sessions);
                let (sender, receiver) = std::sync::mpsc::sync_channel(1);
                handler.install_dashboard_waker(sender)?;
                sccache_dashboard::server::spawn(
                    config.bind_address,
                    sccache_dashboard::server::DashboardAssets::from_executable()?,
                    sccache_dashboard::server::TelemetrySources {
                        metrics_url: config.metrics_url.as_deref(),
                        metrics_ingress_host: config.metrics_ingress_host.as_deref(),
                        traces_url: config.traces_url.as_deref(),
                        metrics_clock: sccache_dashboard::server::MetricsClock::Realtime,
                    },
                    move || {
                        let mut snapshot = handler.handle_dashboard_snapshot()?;
                        dashboard::enrich(
                            &mut snapshot,
                            scheduler_id,
                            public_addr,
                            &topology_enrollment,
                            &topology_requester,
                            &topology_network,
                        )?;
                        Ok(snapshot)
                    },
                    move || Some(dashboard::snapshot(&dashboard_sessions, &network)),
                    receiver,
                )?;
            }
            #[cfg(not(feature = "scheduler-dashboard"))]
            anyhow::ensure!(
                dashboard.is_none(),
                "scheduler-dashboard feature is disabled"
            );

            let roster = crate::dist::cluster::mesh::Roster::new(
                scheduler_id,
                crate::dist::cluster_routes::advertise(
                    native_endpoint.0,
                    native_endpoint.1,
                    native_endpoint.2.as_ref(),
                ),
            );
            let _roster_registration = roster.register(tls.mesh())?;
            let topology_handler = Arc::downgrade(&handler);
            let _topology = requester.topology.start(move || {
                if let Some(handler) = topology_handler.upgrade() {
                    handler.handle_topology_changed();
                }
            })?;
            let _job_state_registration = register_job_state(tls.mesh(), &handler)?;
            let _incarnation = register_incarnation(tls.mesh(), &handler)?;
            let _worker_reports =
                worker_report::register(tls.mesh(), &handler, &requester, &sessions)?;
            let _revocations = revocations::register(tls.mesh(), Arc::clone(&enrollment))?;
            let advertised_native = native_endpoint.clone();
            let _mesh_membership = crate::dist::cluster::mesh::Membership::scheduler(
                Arc::clone(&requester.routes),
                roster,
                move || {
                    crate::dist::cluster_routes::advertise(
                        advertised_native.0,
                        advertised_native.1,
                        advertised_native.2.as_ref(),
                    )
                },
            )?;
            let server = Listener::from_socket(
                match control_socket {
                    Some(socket) => socket,
                    None => cluster_http::bind_socket(public_addr)?,
                },
                tls,
                ListenerRole::Scheduler(enrollment),
                num_cpus() * 8,
                scheduler_routes(SchedulerHttp {
                    handler,
                    requester,
                    native_endpoint,
                    maintenance,
                    request_count: atomic::AtomicUsize::new(0),
                }),
            )?;
            info!(
                "Scheduler listening for clients on {}",
                server.local_addr()?
            );
            server.run(ListenerKind::SchedulerControl)?;
            Err(anyhow!("scheduler HTTPS listener terminated"))
        }
    }

    pub(super) struct SchedulerRequester {
        routes: Arc<ClusterRoutes>,
        addresses: Mutex<HashMap<ServerId, (sccache_peer_identity::RouteSet, Instant)>>,
        topology: Arc<crate::dist::cluster::mesh::Topology>,
    }

    impl SchedulerRequester {
        fn register(&self, id: ServerId, routes: &sccache_peer_identity::RouteSet) -> Result<()> {
            anyhow::ensure!(routes.valid(), "invalid worker endpoints");
            let mut addresses = self
                .addresses
                .lock()
                .map_err(|_| anyhow!("worker routes poisoned"))?;
            addresses.retain(|_, (_, updated)| {
                updated.elapsed() < sccache_timing::timeouts().cluster_peer_expiry()
            });
            addresses.insert(id, (routes.clone(), Instant::now()));
            drop(addresses);
            self.routes.prime(id, Role::Node, routes);
            Ok(())
        }

        fn addresses(&self, id: ServerId) -> Result<sccache_peer_identity::RouteSet> {
            self.addresses
                .lock()
                .map_err(|_| anyhow!("worker routes poisoned"))?
                .get(&id)
                .filter(|(_, updated)| {
                    updated.elapsed() < sccache_timing::timeouts().cluster_peer_expiry()
                })
                .map(|(routes, _)| routes.clone())
                .context("worker route unavailable")
        }

        fn endpoints(&self, id: ServerId) -> Result<Vec<crate::dist::cluster_routes::Route>> {
            Ok(self.routes.ordered(id, Role::Node, &self.addresses(id)?))
        }

        fn endpoint(
            &self,
            id: ServerId,
            address: crate::dist::cluster_routes::Route,
        ) -> Result<Arc<sccache_cluster_identity::ClusterHttpClient>> {
            self.routes.endpoint(id, Role::Node, address)
        }

        fn failed(&self, id: ServerId, address: crate::dist::cluster_routes::Route) {
            self.routes.failed(id, Role::Node, address);
        }
    }

    impl SchedulerRequester {
        async fn worker_lease<R: serde::de::DeserializeOwned>(
            &self,
            worker: ServerId,
            method: u16,
            request: crate::build_runtime::wire::WorkerLeaseControl,
        ) -> Result<R> {
            use crate::build_runtime::{NativeLeaseRejected, wire::LeaseRenewalFailure};
            use sccache_cluster_identity::mesh::{decode, encode};
            let hints = self.addresses(worker).ok();
            let timeout = sccache_timing::timeouts().cluster_assignment();
            let result: Result<R> = async {
                let bytes = self
                    .routes
                    .reliable_control(
                        worker,
                        Role::Node,
                        hints.as_ref(),
                        method,
                        encode(&request)?,
                        timeout,
                    )
                    .await?;
                decode::<std::result::Result<R, LeaseRenewalFailure>>(&bytes)?.map_err(Into::into)
            }
            .await;
            result.map_err(|error| match error.downcast_ref::<LeaseRenewalFailure>() {
                Some(LeaseRenewalFailure::Expired) => error.context(NativeLeaseRejected::Expired),
                Some(LeaseRenewalFailure::Unauthorized) => {
                    error.context(NativeLeaseRejected::Unauthorized)
                }
                _ => error,
            })
        }
    }

    impl SchedulerRequester {
        async fn worker_control<T: Serialize + Sync, R: serde::de::DeserializeOwned>(
            &self,
            worker: ServerId,
            path: &str,
            request: &T,
        ) -> Result<R> {
            self.worker_control_until(
                worker,
                path,
                request,
                Instant::now() + sccache_timing::timeouts().cluster_assignment(),
            )
            .await
        }

        async fn worker_control_until<T: Serialize + Sync, R: serde::de::DeserializeOwned>(
            &self,
            worker: ServerId,
            path: &str,
            request: &T,
            deadline: Instant,
        ) -> Result<R> {
            let data = bytes::Bytes::from(crate::dist::native::codec().encode(request)?);
            self.worker_control_encoded(worker, path, data, deadline)
                .await
        }

        async fn worker_control_encoded<R: serde::de::DeserializeOwned>(
            &self,
            worker: ServerId,
            path: &str,
            data: bytes::Bytes,
            deadline: Instant,
        ) -> Result<R> {
            let mut last_error = None;
            for address in self.endpoints(worker)? {
                let remaining = deadline.saturating_duration_since(Instant::now());
                anyhow::ensure!(!remaining.is_zero(), "worker control deadline exceeded");
                let client = self.endpoint(worker, address)?;
                let req = client
                    .request(http::Method::POST, path)?
                    .timeout(remaining)
                    .header("Content-Type", "application/octet-stream")
                    .body(data.clone());
                let reply = async {
                    let response = req.send().await?.error_for_status()?;
                    crate::dist::native::decode_response_async(
                        response,
                        transport::CONTROL_RESPONSE_LIMIT as u64,
                    )
                    .await
                }
                .await;
                match reply {
                    Err(error)
                        if error
                            .downcast_ref::<wreq::Error>()
                            .is_some_and(wreq::Error::is_connect) =>
                    {
                        self.failed(worker, address);
                        last_error = Some(error);
                    }
                    result => return result,
                }
            }
            Err(last_error.unwrap_or_else(|| anyhow!("worker has no route")))
        }
    }

    /// No replica queue grows on the commit path. Each configured trusted
    /// receiver contributes one asynchronous opportunity; the destination
    /// also enforces its own single low-priority lane and managed CAS budget.
    fn replica_planner<S: dist::SchedulerIncoming + 'static>(
        handler: Arc<S>,
        requester: Arc<SchedulerRequester>,
        trusted: std::collections::BTreeSet<ServerId>,
        metadata_limit: usize,
    ) -> Option<Arc<native::ReplicaPlanner>> {
        if trusted.is_empty() {
            return None;
        }
        let lanes = Arc::new(tokio::sync::Semaphore::new(trusted.len()));
        let trusted = Arc::new(trusted);
        Some(Arc::new(move |source, observation, source_plan| {
            let Ok(permit) = Arc::clone(&lanes).try_acquire_owned() else {
                return;
            };
            let handler = Arc::clone(&handler);
            let requester = Arc::clone(&requester);
            let trusted = Arc::clone(&trusted);
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(error) = replicate_result(
                    handler,
                    requester,
                    trusted,
                    source,
                    observation,
                    source_plan,
                    metadata_limit,
                )
                .await
                {
                    debug!("opportunistic replica skipped: {error:#}");
                }
            });
        }))
    }

    async fn replicate_result<S: dist::SchedulerIncoming + 'static>(
        handler: Arc<S>,
        requester: Arc<SchedulerRequester>,
        trusted: Arc<std::collections::BTreeSet<ServerId>>,
        source: Arc<crate::build_runtime::RemoteResult>,
        observation: crate::build_runtime::wire::ActionObservation,
        source_plan: Arc<native::SourcePlanner<'static>>,
        metadata_limit: usize,
    ) -> Result<()> {
        use crate::build_runtime::wire::{
            BlobRecipient, BlobSourcePlan, ReplicaPull, ReplicaReply,
        };
        // One later execution saved is the initial explicit benefit. Do not
        // assume an arbitrary number of future hits or force WAN replication.
        let deadline = Instant::now() + Duration::from_nanos(observation.execution_nanoseconds);
        if source.blobs().is_empty() || !source.valid() {
            return Ok(());
        }
        let leased = Arc::clone(&source);
        let prepared = tokio::task::spawn_blocking(
            move || -> Result<Option<(ServerId, Vec<BlobSourcePlan>)>> {
                let producer = leased.worker();
                let Some(target) = handler.replica_target(producer, leased.blobs(), &trusted)?
                else {
                    return Ok(None);
                };
                let blobs = leased
                    .blobs()
                    .iter()
                    .map(|(&id, &size)| (BlobRef { id, size }, Some(producer)))
                    .collect::<Vec<_>>();
                let plans = source_plan(&blobs, BlobRecipient::Node(target))?;
                if Instant::now() >= deadline || !leased.valid() {
                    return Ok(None);
                }
                Ok(Some((target, plans)))
            },
        )
        .await??;
        let Some((target, plans)) = prepared else {
            return Ok(());
        };
        let offer = ReplicaPull {
            plans,
            max_cost: deadline.saturating_duration_since(Instant::now()),
        };
        if offer.max_cost.is_zero()
            || !source.valid()
            || crate::dist::native::codec().encoded_size(&offer)? > u64::try_from(metadata_limit)?
        {
            return Ok(());
        }
        let reply: ReplicaReply = requester
            .worker_control_until(target, "/api/v1/distserver/replica_pull", &offer, deadline)
            .await?;
        debug!(
            "opportunistic replica {:?} from {} to {target}: {reply:?}",
            source.id(),
            source.worker()
        );
        // Keep the exact source lease alive until the direct transfer finishes.
        drop(source);
        Ok(())
    }

    impl crate::build_runtime::TreeIngressTransport for SchedulerRequester {
        fn workers(
            &self,
        ) -> Result<std::collections::BTreeMap<ServerId, sccache_peer_identity::RouteSet>> {
            let addresses = self
                .addresses
                .lock()
                .map_err(|_| anyhow!("worker routes poisoned"))?;
            Ok(addresses
                .iter()
                .filter(|(_, (_, updated))| {
                    updated.elapsed() < sccache_timing::timeouts().cluster_peer_expiry()
                })
                .map(|(&id, (routes, _))| (id, routes.clone()))
                .collect())
        }

        fn package_catalog(
            &self,
            worker: ServerId,
            query: Arc<crate::build_runtime::PackageCatalogQuery>,
        ) -> crate::build_runtime::PackageCatalogFuture<'_> {
            Box::pin(async move {
                self.worker_control_encoded(
                    worker,
                    "/api/v1/distserver/package_catalog",
                    query.encoded()?,
                    Instant::now() + sccache_timing::timeouts().cluster_assignment(),
                )
                .await
            })
        }

        fn offer<'a>(
            &'a self,
            worker: ServerId,
            request: &'a crate::build_runtime::TreeOfferRequest,
        ) -> crate::build_runtime::TreeIngressFuture<'a> {
            Box::pin(async move {
                self.worker_control_encoded(
                    worker,
                    "/api/v1/distserver/tree_ingress",
                    request.encoded()?,
                    Instant::now() + sccache_timing::timeouts().cluster_assignment(),
                )
                .await
                .map_err(crate::dist::native::classify_worker_ingress_error)
            })
        }

        fn ingress(
            &self,
            worker: ServerId,
            request: crate::build_runtime::wire::TreeIngressRequest,
        ) -> crate::build_runtime::TreeIngressFuture<'_> {
            Box::pin(async move {
                use crate::build_runtime::wire::MESH_WORKER_TREE_LEASE;
                if let Some(lease) = request.lease_control() {
                    return self
                        .worker_lease(worker, MESH_WORKER_TREE_LEASE, lease)
                        .await;
                }
                self.worker_control(worker, "/api/v1/distserver/tree_ingress", &request)
                    .await
                    .map_err(crate::dist::native::classify_worker_ingress_error)
            })
        }
    }

    impl crate::build_runtime::OwnerLeaseTransport for SchedulerRequester {
        fn live_workers(&self) -> Result<Vec<ServerId>> {
            Ok(crate::build_runtime::TreeIngressTransport::workers(self)?
                .into_keys()
                .collect())
        }

        fn request(
            &self,
            server_id: ServerId,
            request: crate::build_runtime::wire::OwnerLeaseRequest,
        ) -> crate::build_runtime::OwnerLeaseFuture<'_> {
            Box::pin(async move {
                use crate::build_runtime::wire::{
                    MESH_WORKER_OWNER_LEASE, OwnerLeaseRequest, WorkerLeaseControl,
                };
                match request {
                    OwnerLeaseRequest::Renew { group } => {
                        return self
                            .worker_lease(
                                server_id,
                                MESH_WORKER_OWNER_LEASE,
                                WorkerLeaseControl::Renew(group),
                            )
                            .await;
                    }
                    OwnerLeaseRequest::Release { group } => {
                        return self
                            .worker_lease(
                                server_id,
                                MESH_WORKER_OWNER_LEASE,
                                WorkerLeaseControl::Release(group),
                            )
                            .await;
                    }
                    _ => {}
                }
                // Acquisition and projection can carry large immutable metadata.
                // Replay is tied to the exact group and immutable object.
                // A lost response must not create another group or change
                // the worker whose content the caller is retaining.
                let path = if matches!(
                    request,
                    crate::build_runtime::wire::OwnerLeaseRequest::ProjectArchives { .. }
                ) {
                    paths::WORKER_ARCHIVE_PROJECTION
                } else {
                    paths::WORKER_OWNER_LEASE
                };
                let data = bytes::Bytes::from(crate::dist::native::codec().encode(&request)?);
                drop(request);
                let addresses = self.endpoints(server_id)?;
                anyhow::ensure!(!addresses.is_empty(), "worker has no route");
                let mut next = 0;
                transport::replay_control(
                    sccache_timing::timeouts().cluster_assignment(),
                    |timeout| {
                        let address = addresses[next];
                        next = (next + 1) % addresses.len();
                        let data = data.clone();
                        async move {
                            let client = self.endpoint(server_id, address)?;
                            let result = async {
                                let response = client
                                    .request(http::Method::POST, path)?
                                    .timeout(timeout)
                                    .header("Content-Type", "application/octet-stream")
                                    .body(data)
                                    .send()
                                    .await?
                                    .error_for_status()?;
                                crate::dist::native::decode_response_async(
                                    response,
                                    transport::CONTROL_RESPONSE_LIMIT as u64,
                                )
                                .await
                            }
                            .await;
                            if result
                                .as_ref()
                                .is_err_and(transport::control_transport_failed)
                            {
                                self.failed(server_id, address);
                            }
                            result
                        }
                    },
                )
                .await
                .context("worker owner lease request failed")
            })
        }
    }

    #[async_trait::async_trait]
    impl dist::SchedulerOutgoing for SchedulerRequester {
        async fn do_assign_job(
            &self,
            server_id: ServerId,
            job_id: JobId,
            assignment: NativeAssignment,
            auth: String,
        ) -> Result<AssignJobResult> {
            let body = bytes::Bytes::from(crate::dist::native::codec().encode(&assignment)?);
            drop(assignment);
            let addresses = self.endpoints(server_id)?;
            anyhow::ensure!(!addresses.is_empty(), "worker has no route");
            let mut next = 0;
            let result = transport::replay_control(
                sccache_timing::timeouts().cluster_assignment(),
                |timeout| {
                    let address = addresses[next];
                    next = (next + 1) % addresses.len();
                    let body = body.clone();
                    let auth = &auth;
                    async move {
                        let client = self.endpoint(server_id, address)?;
                        let result = send_control(
                            client
                                .request(http::Method::POST, &paths::worker_assignment(job_id))?
                                .bearer_auth(auth)
                                .timeout(timeout)
                                .header("Content-Type", "application/octet-stream")
                                .body(body),
                        )
                        .await;
                        if result
                            .as_ref()
                            .is_err_and(transport::control_transport_failed)
                        {
                            self.failed(server_id, address);
                        }
                        result
                    }
                },
            )
            .await;
            if result
                .as_ref()
                .is_err_and(anyhow::Error::is::<crate::build_runtime::NativeServiceBusy>)
            {
                warn!(
                    "Native assignment {job_id} to worker {server_id} unconfirmed; releasing reservation for a fresh allocation"
                );
            }
            result
                .map_err(|error| {
                    // A stale worker generation cannot accept this reservation.
                    // Retry placement, not the old capability.
                    if crate::dist::native::lease_revoked(&error) {
                        error.context(crate::build_runtime::NativeServiceBusy)
                    } else {
                        error
                    }
                })
                .context("POST to worker assignment failed")
        }
    }

    fn worker_http_threads() -> usize {
        num_cpus().saturating_mul(8)
    }

    /// An initialized worker whose listener and heartbeat run on the node runtime.
    /// Keep this owner outside the runtime until all its blocking handlers have drained.
    pub struct WorkerService<S> {
        #[cfg_attr(
            not(all(target_os = "linux", feature = "dist-server", feature = "dist-client")),
            expect(dead_code, reason = "owns worker until blocking handlers drain")
        )]
        handler: Arc<S>,
        #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
        peer: Arc<PeerCredentials>,
        runner: Option<futures::future::BoxFuture<'static, Result<()>>>,
        registration: tokio::sync::watch::Receiver<bool>,
        #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
        local_content: crate::dist::native::LocalContent,
    }

    impl<S: dist::ServerIncoming + 'static> WorkerService<S> {
        /// The submission and execution services share this one enrolled identity.
        #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
        #[must_use = "both node services must use the same enrolled credential"]
        pub fn peer(&self) -> Arc<PeerCredentials> {
            Arc::clone(&self.peer)
        }

        #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
        /// An authorized in-process endpoint for the co-resident submission service.
        #[must_use = "the returned capability authorizes local content delivery"]
        pub fn local_content(&self) -> crate::dist::native::LocalContent {
            self.local_content.clone()
        }

        /// Share the worker's existing managed content store with submission.
        #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
        #[must_use = "the submission service must share the worker store"]
        pub fn observation_store(&self) -> crate::build_runtime::NativeStore {
            self.handler.tree_ingress().store()
        }

        /// Close in-process content admission and wait for any active open
        /// operation to release its reference to the worker before teardown.
        #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
        pub fn close_local_content(&self) {
            self.local_content.close();
        }

        /// Observe the first accepted heartbeat of this worker generation.
        #[must_use = "readiness requires an accepted worker heartbeat"]
        pub fn registration(&self) -> tokio::sync::watch::Receiver<bool> {
            self.registration.clone()
        }

        /// Drive the prepared worker until its shutdown token is cancelled or the listener fails.
        /// # Errors
        /// Returns a listener failure or an attempt to run an already consumed service.
        pub async fn run(&mut self) -> Result<()> {
            self.runner
                .take()
                .context("worker service already run")?
                .await
        }
    }

    pub struct Server<S> {
        public_addr: SocketAddr,
        bind_address: Option<SocketAddr>,
        advertised_routes: Option<sccache_peer_identity::RouteSet>,
        transport: crate::dist::cluster::PeerTransport,
        jwt_key: Vec<u8>,
        nonce: ServerNonce,
        worker_name: Option<String>,
        handler: S,
    }

    impl<S: dist::ServerIncoming + 'static> Server<S> {
        /// Construct a worker with its persistent cluster identity.
        ///
        /// # Errors
        /// Returns an error if the worker name cannot be represented in an HTTP header.
        pub fn new(
            public_addr: SocketAddr,
            bind_address: Option<SocketAddr>,
            advertised_routes: Option<&[SocketAddr]>,
            transport: crate::dist::cluster::PeerTransport,
            worker_name: Option<String>,
            handler: S,
        ) -> Result<Self> {
            if let Some(name) = &worker_name {
                http::header::HeaderValue::from_str(name).context("invalid worker name")?;
            }
            let mut jwt_key = vec![0; JWT_KEY_LENGTH];
            rand::fill(&mut jwt_key);
            let server_nonce = ServerNonce::new();

            Ok(Self {
                public_addr,
                bind_address,
                advertised_routes: crate::config::explicit_routes(public_addr, advertised_routes)?,
                transport,
                jwt_key,
                nonce: server_nonce,
                worker_name,
                handler,
            })
        }

        /// Blocking capacity reserved for the worker's bounded HTTP lanes.
        #[must_use = "the node runtime must reserve this blocking capacity"]
        pub fn required_blocking_threads() -> usize {
            Listener::required_blocking_threads(worker_http_threads())
        }

        /// Prepare worker reports and the authenticated listener without starting another runtime.
        /// # Errors
        /// Returns an error for invalid credentials or listener setup.
        pub fn prepare(
            self,
            socket: Option<TcpListener>,
            stop: tokio_util::sync::CancellationToken,
        ) -> Result<WorkerService<S>> {
            let Self {
                public_addr,
                bind_address,
                advertised_routes,
                transport,
                jwt_key,
                nonce: server_nonce,
                worker_name,
                handler,
            } = self;
            let (peer, routes) = transport.into_parts();
            let socket = match socket {
                Some(socket) => socket,
                None => cluster_http::bind_data_socket(public_addr, bind_address)?,
            };
            let bind_address = socket.local_addr()?;
            let handler = Arc::new(handler);
            let job_authorizer: Arc<JWTJobAuthorizer> =
                JWTJobAuthorizer::boxed(&jwt_key, &server_nonce)?.into();
            let credentials = peer.current()?;
            let tls = Arc::new(ClusterListener::new(&credentials)?);
            let job_watch = register_job_watch(&credentials, &handler, &job_authorizer)?;
            let worker_leases = register_worker_leases(tls.mesh(), &handler)?;
            let scheduler_id = peer.scheduler_id();
            let (requester, receipt_ack) =
                ServerRequester::register(tls.mesh(), Arc::clone(&peer), routes)?;
            let mesh_routes = Arc::clone(&requester.routes);
            let mesh_peer = Arc::clone(&peer);
            let mesh_advertised = advertised_routes.clone();
            let membership =
                crate::dist::cluster::mesh::worker(mesh_routes, mesh_peer, move || {
                    crate::dist::cluster_routes::advertise(
                        public_addr,
                        bind_address,
                        mesh_advertised.as_ref(),
                    )
                });
            let (revocations, revocation_subscriber) =
                revocations::Subscriber::new(&peer, tls.mesh())?;
            #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
            let local_content = local_content(
                &handler,
                &job_authorizer,
                &revocations,
                &peer,
                credentials.id()?,
            );
            let (registered, registration) = tokio::sync::watch::channel(false);
            let reporter = worker_report::Publisher {
                handler: Arc::clone(&handler),
                requester: Arc::clone(&requester),
                peer: Arc::clone(&peer),
                tls: Arc::clone(&tls),
                registered,
                public_addr,
                bind_address,
                advertised: advertised_routes,
                jwt_key,
                nonce: server_nonce,
                worker_name,
            };

            info!("Server listening for clients on {bind_address}");
            let server = Listener::from_socket(
                socket,
                tls,
                ListenerRole::Worker {
                    scheduler: scheduler_id,
                    revocations,
                },
                worker_http_threads(),
                worker_routes(WorkerHttp {
                    network: log::log_enabled!(target: "native_body_transfer", log::Level::Trace)
                        .then(crate::build_runtime::NetworkMeter::default),
                    handler: Arc::clone(&handler),
                    requester,
                    job_authorizer,
                    request_count: atomic::AtomicUsize::new(0),
                }),
            )?;
            let runner = Box::pin(async move {
                let _mesh_services = (job_watch, worker_leases, receipt_ack);
                tokio::select! {
                    result = server.run_async(stop.cancelled_owned(), Some(ListenerKind::Worker)) => result,
                    () = reporter.run() => Err(anyhow!("worker report publisher terminated")),
                    result = membership => result,
                    () = revocation_subscriber.run() => Err(anyhow!("revocation subscriber terminated")),
                }
            });
            Ok(WorkerService {
                handler,
                #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
                peer,
                runner: Some(runner),
                registration,
                #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
                local_content,
            })
        }
    }

    fn register_worker_leases<S: dist::ServerIncoming + 'static>(
        mesh: &Arc<sccache_cluster_identity::mesh::Mesh>,
        handler: &Arc<S>,
    ) -> Result<[sccache_cluster_identity::mesh::ServiceRegistration; 2]> {
        let owner = Arc::downgrade(handler);
        native::lease_control::register_worker(mesh, handler.tree_ingress(), move |request| {
            owner
                .upgrade()
                .context("worker is shutting down")?
                .handle_owner_lease(request)
        })
    }

    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    fn local_content<S: dist::ServerIncoming + 'static>(
        handler: &Arc<S>,
        authorizer: &Arc<JWTJobAuthorizer>,
        revocations: &Arc<cluster_http::Revocations>,
        peer: &Arc<PeerCredentials>,
        id: ServerId,
    ) -> crate::dist::native::LocalContent {
        let worker = Arc::downgrade(handler);
        let authorizer = Arc::clone(authorizer);
        let run_authorizer = Arc::clone(&authorizer);
        let watch_authorizer = Arc::clone(&authorizer);
        let revocations = Arc::clone(revocations);
        let worker_identity = Arc::clone(peer);
        let admit = Arc::new(move |sender| {
            // Keep the original short-circuit order. Non-observation callers
            // still see an absent local service; run/watch preserve the reason
            // on the same typed, terminal authorization rejection.
            let admission = if sender != id {
                Err("local worker requester identity mismatch")
            } else if worker_identity.current()?.renewal_due(Duration::ZERO) {
                Err("local worker credential expired")
            } else if let Some(reason) = revocations.denial(sender) {
                Err(reason)
            } else {
                worker.upgrade().ok_or("local worker service retired")
            };
            Ok::<_, anyhow::Error>(admission)
        });
        let ingress = Arc::clone(&admit);
        let package = Arc::clone(&admit);
        let run = Arc::clone(&admit);
        let watch = Arc::clone(&admit);
        crate::dist::native::LocalContent::new(
            id,
            move |blob, recipient, token| {
                use crate::build_runtime::wire::BlobRecipient;
                if recipient != BlobRecipient::Node(id)
                    || authorizer
                        .verify_blob_token(blob, recipient, token)
                        .is_err()
                {
                    return Ok(None);
                }
                admit(id)?
                    .ok()
                    .map_or(Ok(None), |worker| worker.handle_native_blob(blob))
            },
            Some(Box::new(move |sender| {
                Ok(ingress(sender)?.ok().map(|worker| worker.tree_ingress()))
            })),
            Some(Box::new(move |sender| {
                Ok(package(sender)?
                    .ok()
                    .and_then(|worker| worker.package_service()))
            })),
            Some(Box::new(move |sender, allocation, operation| {
                let worker = run(sender)?.map_err(crate::dist::native::local_worker_denied)?;
                let job = JobId(allocation.job);
                if let Err(error) = run_authorizer.verify_token(job, &allocation.auth) {
                    if crate::dist::native::lease_revoked(&error) {
                        return Ok(crate::build_runtime::wire::NativeRunResult::JobNotFound);
                    }
                    return Err(error);
                }
                worker.handle_run_native_job(job, operation)
            })),
            Some(Box::new(move |sender, allocation, after| {
                let worker = watch(sender)?.map_err(crate::dist::native::local_worker_denied)?;
                let job = JobId(allocation.job);
                if let Err(error) = watch_authorizer.verify_token(job, &allocation.auth) {
                    if crate::dist::native::lease_revoked(&error) {
                        return Ok(Box::pin(async { None }));
                    }
                    return Err(error);
                }
                Ok(Box::pin(async move {
                    worker.watch_native_job(job, after).await
                }))
            })),
        )
    }

    type RegistrationWaiters = Mutex<
        HashMap<crate::build_runtime::wire::Ticket, ([u8; 16], tokio::sync::oneshot::Sender<()>)>,
    >;

    struct ReceiptRegistration {
        pending: Arc<RegistrationWaiters>,
        id: crate::build_runtime::wire::Ticket,
    }

    impl Drop for ReceiptRegistration {
        fn drop(&mut self) {
            self.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.id);
        }
    }

    fn register_receipt_ack(
        mesh: &Arc<sccache_cluster_identity::mesh::Mesh>,
        scheduler: ServerId,
        pending: Arc<RegistrationWaiters>,
    ) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
        use crate::build_runtime::wire::{MESH_RECEIPT_REGISTERED, Ticket};
        use sccache_cluster_identity::mesh::Lane;
        mesh.register_connected(
            MESH_RECEIPT_REGISTERED,
            Lane::Control,
            move |peer, link, body| {
                let pending = Arc::clone(&pending);
                async move {
                    anyhow::ensure!(
                        peer.role == Role::Scheduler && peer.id == scheduler,
                        "receipt registration requires the configured scheduler"
                    );
                    let id: Ticket = sccache_cluster_identity::mesh::decode(&body)?;
                    let mut waiters = pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    anyhow::ensure!(
                        waiters
                            .get(&id)
                            .is_some_and(|(connection, _)| *connection == link.info().connection),
                        "unknown receipt registration on this connection"
                    );
                    let (_, waiter) = waiters
                        .remove(&id)
                        .context("receipt registration cancelled")?;
                    drop(waiters);
                    waiter
                        .send(())
                        .map_err(|()| anyhow!("receipt registration cancelled"))?;
                    Ok(Vec::new())
                }
            },
        )
    }

    struct ServerRequester {
        registrations: Arc<RegistrationWaiters>,
        routes: Arc<ClusterRoutes>,
        peer: Arc<PeerCredentials>,
    }

    impl ServerRequester {
        fn register(
            mesh: &Arc<sccache_cluster_identity::mesh::Mesh>,
            peer: Arc<PeerCredentials>,
            routes: Arc<ClusterRoutes>,
        ) -> Result<(
            Arc<Self>,
            sccache_cluster_identity::mesh::ServiceRegistration,
        )> {
            let registrations = Arc::new(RegistrationWaiters::default());
            let ack = register_receipt_ack(mesh, peer.scheduler_id(), Arc::clone(&registrations))?;
            routes.enable_roster_routes();
            Ok((
                Arc::new(Self {
                    registrations,
                    routes,
                    peer,
                }),
                ack,
            ))
        }
    }

    struct MeshReceiptSubscription {
        link: Arc<sccache_cluster_identity::mesh::Link>,
        id: crate::build_runtime::wire::Ticket,
        closed: tokio_util::sync::CancellationToken,
        _open: tokio_util::task::AbortOnDropHandle<()>,
    }

    impl MeshReceiptSubscription {
        async fn call(&self, method: u16, body: Vec<u8>) -> Result<Vec<u8>> {
            tokio::select! {
                () = self.closed.cancelled() => anyhow::bail!("receipt subscription closed"),
                reply = self.link.call(method, body) => reply,
            }
        }
    }

    #[async_trait::async_trait]
    impl dist::ReceiptSubscription for MeshReceiptSubscription {
        async fn update(&self, delta: crate::build_runtime::wire::ReceiptWatchDelta) -> Result<()> {
            use crate::build_runtime::wire::{MESH_UPDATE_RECEIPTS, ReceiptWatchUpdate};
            let request = ReceiptWatchUpdate {
                subscription: self.id,
                delta,
            };
            self.call(
                MESH_UPDATE_RECEIPTS,
                sccache_cluster_identity::mesh::encode(&request)?,
            )
            .await?;
            Ok(())
        }

        async fn released(&self) -> Result<Vec<crate::build_runtime::wire::ReceiptClaim>> {
            use crate::build_runtime::wire::MESH_RECEIPT_EVENTS;
            let response = self
                .call(
                    MESH_RECEIPT_EVENTS,
                    sccache_cluster_identity::mesh::encode(&self.id)?,
                )
                .await?;
            sccache_cluster_identity::mesh::decode(&response)
        }
    }

    #[async_trait::async_trait]
    impl dist::ServerOutgoing for ServerRequester {
        async fn open_receipt_subscription(
            &self,
            claims: Vec<crate::build_runtime::wire::ReceiptClaim>,
        ) -> Result<Box<dyn dist::ReceiptSubscription>> {
            use crate::build_runtime::wire::{MESH_WATCH_RECEIPTS, ReceiptWatchOpen, Ticket};
            let scheduler = self.peer.scheduler_id();
            let routes = sccache_peer_identity::RouteSet::new(self.peer.scheduler_address(), []);
            let link = self
                .routes
                .mesh_link(scheduler, Role::Scheduler, &routes)
                .await?;
            let id = Ticket(rand::random());
            let request = sccache_cluster_identity::mesh::encode(&ReceiptWatchOpen {
                subscription: id,
                claims,
            })?;
            let (registered, acknowledged) = tokio::sync::oneshot::channel();
            {
                let mut pending = self
                    .registrations
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let std::collections::hash_map::Entry::Vacant(entry) = pending.entry(id) else {
                    anyhow::bail!("duplicate receipt registration")
                };
                entry.insert((link.info().connection, registered));
                drop(pending);
            }
            let registration = ReceiptRegistration {
                pending: Arc::clone(&self.registrations),
                id,
            };
            let closed = tokio_util::sync::CancellationToken::new();
            let lifetime = closed.clone().drop_guard();
            let open_link = Arc::clone(&link);
            let open = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let _lifetime = lifetime;
                if let Err(error) = open_link.call(MESH_WATCH_RECEIPTS, request).await {
                    debug!("receipt subscription interrupted: {error:#}");
                }
            }));
            tokio::select! {
                () = closed.cancelled() => anyhow::bail!("receipt subscription closed before registration"),
                result = tokio::time::timeout(sccache_timing::timeouts().cluster_control(), acknowledged) => result??,
            }
            drop(registration);
            Ok(Box::new(MeshReceiptSubscription {
                link,
                id,
                closed,
                _open: open,
            }))
        }

        async fn do_update_job_state(
            &self,
            job_id: JobId,
            state: JobState,
        ) -> Result<UpdateJobStateResult> {
            let scheduler = self.peer.scheduler_id();
            let routes = sccache_peer_identity::RouteSet::new(self.peer.scheduler_address(), []);
            let reply = self
                .routes
                .reliable_control(
                    scheduler,
                    Role::Scheduler,
                    Some(&routes),
                    MESH_JOB_STATE,
                    sccache_cluster_identity::mesh::encode(&(job_id, state))?,
                    sccache_timing::timeouts().cluster_state_update(),
                )
                .await?;
            sccache_cluster_identity::mesh::decode(&reply)
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::{Ipv4Addr, SocketAddrV4};

        fn request_from(ip: Ipv4Addr, headers: Vec<(String, String)>) -> Request {
            Request::fake_http_from(
                SocketAddr::V4(SocketAddrV4::new(ip, 12345)),
                "POST",
                "/api/test?access_token=query-secret",
                headers,
                Vec::new(),
            )
        }

        #[test]
        fn accept_negotiation_respects_specificity_and_quality() {
            assert_eq!(accept_quality("*/*", "json"), 1000);
            assert_eq!(
                accept_quality("application/*;q=0.5,application/json;q=0", "json"),
                0
            );
            assert_eq!(
                accept_quality("application/*;q=0.5,application/json;q=0", "octet-stream"),
                500
            );
            assert_eq!(accept_quality("application/json;q=0.123", "json"), 123);
            assert_eq!(accept_quality("application/json+other", "json"), 0);
            assert_eq!(accept_quality("application/json;q=1.001", "json"), 0);
        }

        #[test]
        #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
        fn local_revocation_denial_remains_a_terminal_authorization_error() -> Result<()> {
            use crate::build_runtime::NativeLeaseRejected;
            let state = cluster_http::Revocations::default();
            let peer = ServerId::from_digest([3; 32]);
            let reason = state.denial(peer).context("missing revocation denial")?;
            let error = crate::dist::native::local_worker_denied(reason);
            assert_eq!(error.to_string(), reason);
            assert_eq!(
                error.downcast_ref::<NativeLeaseRejected>(),
                Some(&NativeLeaseRejected::Unauthorized)
            );
            assert!(!crate::dist::native::retryable_transport_error(&error));
            Ok(())
        }

        #[test]
        fn safe_request_debug_excludes_headers_and_query() {
            let request = request_from(
                Ipv4Addr::LOCALHOST,
                vec![(
                    "Authorization".to_owned(),
                    "Bearer header-secret".to_owned(),
                )],
            );
            let debug = format!("{:?}", SafeRequest(&request));
            assert!(debug.contains("/api/test"));
            assert!(!debug.contains("header-secret"));
            assert!(!debug.contains("query-secret"));
        }
    }
}

#[cfg(feature = "dist-server")]
fn trace_duplicate_publication(
    parent: crate::latency_trace::TraceContext,
    admission: Option<u64>,
    publication: &crate::build_runtime::analytics::DuplicatePublication,
) {
    use crate::build_runtime::analytics::DuplicateOutputClass;
    if !crate::latency_trace::enabled() {
        return;
    }
    let mut span = crate::latency_trace::SpanGuard::new(
        parent,
        "sccache-scheduler",
        "native_duplicate_publication",
    );
    let hex = |digest| blake3::Hash::from_bytes(digest).to_hex().to_string();
    span.attribute("sccache.action_key", hex(publication.action.0));
    span.attribute("sccache.result_id", hex(publication.result.0));
    span.attribute("sccache.producer", publication.producer.to_string());
    span.attribute(
        "sccache.duplicate_class",
        match publication.class {
            DuplicateOutputClass::Payload => "payload",
            DuplicateOutputClass::ZeroByte => "zero_byte",
            DuplicateOutputClass::NoArtifacts => "no_artifacts",
        }
        .into(),
    );
    for (matched, fields) in [
        (
            publication.output_match,
            [
                "sccache.duplicate_output_action",
                "sccache.duplicate_output_producer",
                "sccache.duplicate_output_before_admission",
            ],
        ),
        (
            publication.result_match,
            [
                "sccache.duplicate_result_action",
                "sccache.duplicate_result_producer",
                "sccache.duplicate_result_before_admission",
            ],
        ),
    ] {
        if let Some(matched) = matched {
            span.attribute(fields[0], hex(matched.action.0));
            span.attribute(fields[1], matched.producer.to_string());
            if let Some(admission) = admission {
                span.attribute(fields[2], (matched.generation < admission).to_string());
            }
        }
    }
    span.succeed();
}
