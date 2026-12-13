use axum::{
    Router,
    body::Body,
    extract::State,
    response::Response,
    routing::{get, post},
};
use bytes::Bytes;
use futures::channel::oneshot;
use http::HeaderValue;
use http::StatusCode;
use http::Uri;
use http::header::CONTENT_TYPE;
use serde::Serialize;
use std::collections::HashMap;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

use crate::errors::{Context, Result, anyhow, bail};
use crate::util::new_client_runtime;

// These (arbitrary) ports need to be registered as valid redirect urls in the oauth provider you're using
pub const VALID_PORTS: &[u16] = &[12731, 32492, 56909];
// If token is valid for under this amount of time, print a warning
const MIN_TOKEN_VALIDITY: Duration = Duration::from_hours(48);
const MIN_TOKEN_VALIDITY_WARNING: &str = "two days";

fn bearer_expiry(token_type: &str, expires_in: u64) -> Result<Instant> {
    if !token_type.eq_ignore_ascii_case("bearer") {
        bail!("Token type in response is not bearer");
    }
    Instant::now()
        .checked_add(Duration::from_secs(expires_in))
        .context("Token expiry is too far in the future")
}

fn query_pairs(url: &str) -> Result<HashMap<String, String>> {
    // Url::parse operates on absolute URLs, so ensure there's a prefix
    let url = Url::parse("http://unused_base")
        .context("Failed to parse internal query-parameter base URL")?
        .join(url)
        .context("Failed to parse url while extracting query params")?;
    Ok(url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect())
}

fn response(status: StatusCode, content_type: &'static str, body: impl Into<Bytes>) -> Response {
    let mut response = Response::new(Body::from(body.into()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

fn html_response(body: &'static str) -> Response {
    response(StatusCode::OK, "text/html; charset=utf-8", body)
}

fn json_response<T: Serialize + ?Sized>(data: &T) -> Result<Response> {
    let body = serde_json::to_vec(data).context("Failed to serialize to JSON")?;
    Ok(response(StatusCode::OK, "application/json", body))
}

const REDIRECT_WITH_AUTH_JSON: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"></head>
<body>
    <script>
    function writemsg(m) {
        document.body.appendChild(document.createTextNode(m.toString()));
        document.body.appendChild(document.createElement('br'));
    }
    function go() {
        writemsg('Retrieving details of authenticator...');
        fetch('/auth_detail.json').then(function (response) {
            if (!response.ok) {
                throw 'Error during retrieval - ' + response.status + ': ' + response.statusText;
            }
            writemsg('Using details to redirect to authentication page...');
            return response.json()
        }).then(function (auth_url) {
            window.location.href = auth_url;
        }).catch(writemsg);
    }
    go();
    </script>
</body>
</html>
"#;

mod code_grant_pkce {
    use super::{bearer_expiry, warn_if_short_lived};
    use crate::http_client::{self, new_http_client_builder};
    use crate::util::BASE64_URL_SAFE_ENGINE;
    use base64::Engine;
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::time::Instant;

    use crate::errors::{Context, Result, bail};

    // Code response - https://tools.ietf.org/html/rfc6749#section-4.1.2
    const CODE_RESULT_PARAM: &str = "code";
    const STATE_RESULT_PARAM: &str = "state";

    // Token request - https://tools.ietf.org/html/rfc7636#section-4.5
    #[derive(Serialize)]
    struct TokenRequest<'a> {
        client_id: &'a str,
        code_verifier: &'a str,
        code: &'a str,
        grant_type: &'a str,
        redirect_uri: &'a str,
    }
    const GRANT_TYPE_PARAM_VALUE: &str = "authorization_code";
    // Token response - https://tools.ietf.org/html/rfc6749#section-5.1
    #[derive(Deserialize)]
    struct TokenResponse {
        access_token: String,
        token_type: String,
        expires_in: u64, // Technically not required by the spec
    }

    const NUM_CODE_VERIFIER_BYTES: usize = 256 / 8;

    #[must_use = "the verifier and matching challenge must be retained for the OAuth exchange"]
    pub fn generate_verifier_and_challenge() -> (String, String) {
        let mut code_verifier_bytes = vec![0; NUM_CODE_VERIFIER_BYTES];
        rand::fill(&mut code_verifier_bytes);
        let code_verifier = BASE64_URL_SAFE_ENGINE.encode(&code_verifier_bytes);
        let mut hasher = Sha256::new();
        hasher.update(&code_verifier);
        let code_challenge = BASE64_URL_SAFE_ENGINE.encode(hasher.finalize());
        (code_verifier, code_challenge)
    }

    pub(super) fn handle_code_response(
        params: &HashMap<String, String>,
    ) -> Result<(String, String)> {
        let code = params
            .get(CODE_RESULT_PARAM)
            .context("No code found in response")?;
        let state = params
            .get(STATE_RESULT_PARAM)
            .context("No state found in response")?;
        Ok((code.to_owned(), state.to_owned()))
    }

    fn handle_token_response(res: TokenResponse) -> Result<(String, Instant)> {
        let expires_at = bearer_expiry(&res.token_type, res.expires_in)?;
        Ok((res.access_token, expires_at))
    }

    pub(super) const SUCCESS_AFTER_REDIRECT: &str = r#"<!doctype html>
    <html lang="en">
    <head><meta charset="utf-8"></head>
    <body>In-browser step of authentication complete, you can now close this page!</body>
    </html>
    "#;

    pub fn code_to_token(
        token_url: &str,
        client_id: &str,
        code_verifier: &str,
        code: &str,
        redirect_uri: &str,
    ) -> Result<String> {
        let token_request = TokenRequest {
            client_id,
            code_verifier,
            code,
            grant_type: GRANT_TYPE_PARAM_VALUE,
            redirect_uri,
        };
        let client = new_http_client_builder().build()?;
        let res = http_client::io_runtime()?.block_on(
            client
                .post(token_url)
                .timeout(sccache_timing::timeouts().auth_request())
                .json(&token_request)
                .send(),
        )?;
        if !res.status().is_success() {
            bail!(
                "Sending code to {token_url} failed, HTTP error: {}",
                res.status()
            )
        }

        let (token, expires_at) = handle_token_response(
            http_client::io_runtime()?
                .block_on(http_client::read_bounded_json_async(
                    res,
                    http_client::TOKEN_JSON_LIMIT,
                ))
                .context("Failed to parse token response as JSON")?,
        )?;
        warn_if_short_lived(expires_at);
        Ok(token)
    }
}

mod implicit {
    use super::bearer_expiry;
    use std::collections::HashMap;
    use std::time::Instant;

    use crate::errors::{Context, Result, anyhow};

    // Response - https://tools.ietf.org/html/rfc6749#section-4.2.2
    const TOKEN_RESULT_PARAM: &str = "access_token";
    const TOKEN_TYPE_RESULT_PARAM: &str = "token_type";
    const EXPIRES_IN_RESULT_PARAM: &str = "expires_in"; // Technically not required by the spec
    const STATE_RESULT_PARAM: &str = "state";

    pub(super) fn handle_response(
        params: &HashMap<String, String>,
    ) -> Result<(String, Instant, String)> {
        let token = params
            .get(TOKEN_RESULT_PARAM)
            .context("No token found in response")?;
        let bearer = params
            .get(TOKEN_TYPE_RESULT_PARAM)
            .context("No token type found in response")?;
        let expires_in = params
            .get(EXPIRES_IN_RESULT_PARAM)
            .context("No expiry found in response")?;
        // Calculate ASAP the actual time at which the token will expire.
        let expires_in = expires_in
            .parse()
            .map_err(|_| anyhow!("Failed to parse expiry as integer"))?;
        let expires_at = bearer_expiry(bearer, expires_in)?;
        let state = params
            .get(STATE_RESULT_PARAM)
            .context("No state found in response")?;
        Ok((token.to_owned(), expires_at, state.to_owned()))
    }

    pub(super) const SAVE_AUTH_AFTER_REDIRECT: &str = r#"<!doctype html>
    <html lang="en">
    <head><meta charset="utf-8"></head>
    <body>
        <script>
        function writemsg(m) {
            document.body.appendChild(document.createTextNode(m.toString()));
            document.body.appendChild(document.createElement('br'));
        }
        function go() {
            writemsg('Saving authentication details...');
            var qs = window.location.hash.slice(1);
            if (qs.length === 0) {
                writemsg("ERROR: No URL hash returned from authorizer");
                return
            }
            fetch('/save_auth?' + qs, { method: 'POST' }).then(function (response) {
                if (!response.ok) {
                    throw 'Error during saving authentication - ' + response.status + ': ' + response.statusText;
                }
                writemsg('Authentication complete, you can now close this page!');
            }).catch(writemsg);
        }
        go();
        </script>
    </body>
    </html>
    "#;
}

use tokio::net::TcpListener;

fn warn_if_short_lived(expires_at: Instant) {
    if expires_at.saturating_duration_since(Instant::now()) < MIN_TOKEN_VALIDITY {
        warn!("Token retrieved expires in under {MIN_TOKEN_VALIDITY_WARNING}");
        eprintln!("sccache: Token retrieved expires in under {MIN_TOKEN_VALIDITY_WARNING}");
    }
}

#[derive(Clone, Copy)]
enum CallbackFlow {
    Code,
    Implicit,
}

struct CallbackSession {
    flow: CallbackFlow,
    auth_url: Url,
    expected_state: String,
    result: Mutex<Option<oneshot::Sender<String>>>,
}

impl CallbackSession {
    fn complete(&self, state: &str, value: String) -> Result<()> {
        if state != self.expected_state {
            bail!("Mismatched auth states after redirect");
        }
        let sender = self
            .result
            .lock()
            .map_err(|_| anyhow!("OAuth callback lock is poisoned"))?
            .take()
            .context("OAuth callback already completed")?;
        // A dropped receiver must not expose the authorization code or token.
        sender
            .send(value)
            .map_err(|_| anyhow!("OAuth callback receiver was dropped"))
    }
}

fn auth_details(State(session): State<Arc<CallbackSession>>) -> impl Future<Output = Response> {
    std::future::ready(
        json_response(session.auth_url.as_str()).unwrap_or_else(|error| {
            error_code_response(&Uri::from_static("/auth_detail.json"), error)
        }),
    )
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Axum extracts the owned request URI for its synchronous handler adapter"
)]
fn redirect(
    State(session): State<Arc<CallbackSession>>,
    uri: Uri,
) -> impl Future<Output = Response> {
    let outcome = (|| -> Result<Response> {
        match session.flow {
            CallbackFlow::Code => {
                let params = query_pairs(&uri.to_string())?;
                let (code, state) = code_grant_pkce::handle_code_response(&params)
                    .context("Failed to handle response from redirect")?;
                session.complete(&state, code)?;
                Ok(html_response(code_grant_pkce::SUCCESS_AFTER_REDIRECT))
            }
            CallbackFlow::Implicit => Ok(html_response(implicit::SAVE_AUTH_AFTER_REDIRECT)),
        }
    })();
    std::future::ready(outcome.unwrap_or_else(|error| error_code_response(&uri, error)))
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Axum extracts the owned request URI for its synchronous handler adapter"
)]
fn save_auth(
    State(session): State<Arc<CallbackSession>>,
    uri: Uri,
) -> impl Future<Output = Response> {
    let outcome = (|| -> Result<Response> {
        let params = query_pairs(&uri.to_string())?;
        let (token, expires_at, state) =
            implicit::handle_response(&params).context("Failed to save auth after redirect")?;
        session.complete(&state, token)?;
        warn_if_short_lived(expires_at);
        json_response(&"")
    })();
    std::future::ready(outcome.unwrap_or_else(|error| error_code_response(&uri, error)))
}

fn callback_router(session: Arc<CallbackSession>) -> Router {
    // Axum normally maps HEAD to GET. The OAuth redirect consumes a one-use
    // credential, so HEAD must never run that handler.
    let not_found = || std::future::ready(StatusCode::NOT_FOUND);
    let mut router = Router::new()
        .route(
            "/",
            get(|| std::future::ready(html_response(REDIRECT_WITH_AUTH_JSON))).head(not_found),
        )
        .route("/auth_detail.json", get(auth_details).head(not_found))
        .route("/redirect", get(redirect).head(not_found));
    if matches!(session.flow, CallbackFlow::Implicit) {
        router = router.route("/save_auth", post(save_auth));
    }
    router
        .method_not_allowed_fallback(not_found)
        .with_state(session)
}

async fn serve_callback(
    listener: TcpListener,
    session: Arc<CallbackSession>,
    result: oneshot::Receiver<String>,
) -> Result<String> {
    let shutdown = CancellationToken::new();
    let server = axum::serve(listener, callback_router(session))
        .with_graceful_shutdown(shutdown.clone().cancelled_owned())
        .into_future();
    tokio::pin!(server);
    let value = tokio::select! {
        biased;
        value = result => value.context("OAuth callback result was dropped"),
        outcome = &mut server => {
            outcome.context("OAuth client auth web server failed")?;
            bail!("OAuth callback listener stopped before authentication completed");
        }
    };
    // Flush the callback response before dropping the current-thread runtime.
    // A peer that never finishes reading must not block authentication indefinitely.
    shutdown.cancel();
    if let Ok(Err(error)) =
        tokio::time::timeout(sccache_timing::timeouts().oauth_shutdown(), &mut server).await
    {
        warn!("OAuth client auth web server failed during shutdown: {error}");
    }
    value
}

fn safe_request_path(uri: &Uri) -> &str {
    uri.path()
}

fn error_code_response<E>(uri: &Uri, e: E) -> Response
where
    E: std::fmt::Debug,
{
    let body = format!("{e:?}");
    let path = safe_request_path(uri);
    eprintln!("sccache: Error during a request to {path} on the client auth web server\n{body}");
    response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "text/plain; charset=utf-8",
        body,
    )
}

/// Try to bind a TCP stream to any of the available port out of [`VALID_PORTS`].
async fn try_bind() -> Result<TcpListener> {
    // Try all the valid ports
    for &port in VALID_PORTS {
        let mut addrs = ("localhost", port)
            .to_socket_addrs()
            .with_context(|| format!("Failed to resolve localhost:{port}"))?;
        let addr = addrs
            .next()
            .with_context(|| format!("localhost:{port} resolved to no addresses"))?;

        // Avoid taking a port already occupied by a listening callback server.
        match TcpStream::connect(addr) {
            // Already open
            Ok(_) => continue,
            // Doesn't seem to be open
            Err(ref e) if e.kind() == io::ErrorKind::ConnectionRefused => (),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Failed to check {addr} is available for binding"));
            }
        }

        match TcpListener::bind(addr).await {
            Ok(s) => return Ok(s),
            Err(ref error) if error.kind() == io::ErrorKind::AddrInUse => {}
            Err(e) => return Err(e).with_context(|| format!("Failed to bind to {addr}")),
        }
    }
    bail!("Could not bind to any valid port: ({VALID_PORTS:?})")
}

// The local callback identity and request parameters are chosen together.
// Provider-specific query fields survive, but stale copies of the fields
// controlled by this transaction must not create ambiguous authorization.
fn configure_authorization(
    url: &mut Url,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    challenge: Option<&str>,
) -> CallbackFlow {
    let retained = url
        .query_pairs()
        .filter(|(key, _)| {
            !matches!(
                key.as_ref(),
                "client_id"
                    | "redirect_uri"
                    | "state"
                    | "response_type"
                    | "code_challenge"
                    | "code_challenge_method"
            )
        })
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect::<Vec<_>>();
    let mut query = url.query_pairs_mut();
    query
        .clear()
        .extend_pairs(retained)
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("state", state);
    if let Some(challenge) = challenge {
        query
            .append_pair("response_type", "code")
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256");
        CallbackFlow::Code
    } else {
        query.append_pair("response_type", "token");
        CallbackFlow::Implicit
    }
}

fn run_callback(
    client_id: &str,
    mut auth_url: Url,
    challenge: Option<&str>,
) -> Result<(String, String)> {
    let runtime = new_client_runtime()?;
    let server = runtime.block_on(try_bind())?;
    let port = server.local_addr()?.port();
    let redirect_uri = format!("http://localhost:{port}/redirect");
    let expected_state = Uuid::new_v4().as_simple().to_string();
    let flow = configure_authorization(
        &mut auth_url,
        client_id,
        &redirect_uri,
        &expected_state,
        challenge,
    );

    let (sender, receiver) = oneshot::channel();
    let session = Arc::new(CallbackSession {
        flow,
        auth_url,
        expected_state,
        result: Mutex::new(Some(sender)),
    });
    info!("Listening on http://localhost:{port} with 1 thread.");
    println!("sccache: Please visit http://localhost:{port} in your browser");
    let value = runtime.block_on(serve_callback(server, session, receiver))?;
    Ok((value, redirect_uri))
}

/// Complete an `OAuth2` authorization-code + PKCE flow using a temporary local callback server.
///
/// # Errors
///
/// Returns an error if the local callback server cannot be started, OAuth state cannot be
/// maintained, the authorization callback fails, or the token exchange fails.
///
/// <https://auth0.com/docs/api-auth/tutorials/authorization-code-grant-pkce>
pub fn get_token_oauth2_code_grant_pkce(
    client_id: &str,
    auth_url: Url,
    token_url: &str,
) -> Result<String> {
    let (verifier, challenge) = code_grant_pkce::generate_verifier_and_challenge();
    let (code, redirect_uri) = run_callback(client_id, auth_url, Some(&challenge))?;
    info!("Server finished, using code to request token");
    code_grant_pkce::code_to_token(token_url, client_id, &verifier, &code, &redirect_uri)
        .context("Failed to convert oauth2 code into a token")
}

/// Complete an `OAuth2` implicit flow using a temporary local callback server.
///
/// # Errors
///
/// Returns an error if the local callback server cannot be started, OAuth state cannot be
/// maintained, or the authorization callback does not yield a valid token.
///
/// <https://auth0.com/docs/api-auth/tutorials/implicit-grant>
pub fn get_token_oauth2_implicit(client_id: &str, auth_url: Url) -> Result<String> {
    let (token, _) = run_callback(client_id, auth_url, None)?;
    info!("Server finished, returning token");
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use http::{Method, Request};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tower::ServiceExt as _;

    fn session(
        flow: CallbackFlow,
        expected_state: &str,
    ) -> Result<(Arc<CallbackSession>, oneshot::Receiver<String>)> {
        let (sender, receiver) = oneshot::channel();
        Ok((
            Arc::new(CallbackSession {
                flow,
                auth_url: Url::parse("https://example.invalid/authorize")?,
                expected_state: expected_state.to_owned(),
                result: Mutex::new(Some(sender)),
            }),
            receiver,
        ))
    }

    async fn request(
        session: &Arc<CallbackSession>,
        method: Method,
        uri: &str,
    ) -> Result<Response> {
        Ok(callback_router(Arc::clone(session))
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())?,
            )
            .await?)
    }

    #[test]
    fn authorization_parameters_match_callback_flow_and_replace_stale_coordinates() -> Result<()> {
        let provider = Url::parse(
            "https://example.invalid/authorize?scope=openid+profile&audience=one&audience=two&client_id=old&state=old&state=older&redirect_uri=old&response_type=old&code_challenge=old&code_challenge_method=plain",
        )?;
        let redirect = "http://localhost:12731/redirect";
        let client = "client+&value";
        let state = "generated&state=1";
        for challenge in [Some("challenge"), None] {
            let mut url = provider.clone();
            let flow = configure_authorization(&mut url, client, redirect, state, challenge);
            let mut expected = vec![
                ("scope", "openid profile"),
                ("audience", "one"),
                ("audience", "two"),
                ("client_id", client),
                ("redirect_uri", redirect),
                ("state", state),
            ];
            if let Some(challenge) = challenge {
                assert!(matches!(flow, CallbackFlow::Code));
                expected.extend([
                    ("response_type", "code"),
                    ("code_challenge", challenge),
                    ("code_challenge_method", "S256"),
                ]);
            } else {
                assert!(matches!(flow, CallbackFlow::Implicit));
                expected.push(("response_type", "token"));
            }
            assert_eq!(
                url.query_pairs().into_owned().collect::<Vec<_>>(),
                expected
                    .into_iter()
                    .map(|(key, value)| (key.to_owned(), value.to_owned()))
                    .collect::<Vec<_>>()
            );
        }
        Ok(())
    }

    #[test]
    fn bearer_expiry_is_case_insensitive_and_bounded() -> Result<()> {
        let before = Instant::now();
        for token_type in ["bearer", "Bearer", "BEARER"] {
            let expiry = bearer_expiry(token_type, 60)?;
            assert!(expiry >= before + Duration::from_secs(60));
            assert!(expiry <= Instant::now() + Duration::from_secs(60));
        }
        assert!(bearer_expiry("other", 60).is_err());
        assert!(bearer_expiry("bearer", u64::MAX).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn callbacks_are_isolated_and_single_use() -> Result<()> {
        let (first, mut first_result) = session(CallbackFlow::Code, "first")?;
        let (second, mut second_result) = session(CallbackFlow::Code, "second")?;
        let wrong = "/redirect?code=wrong&state=second";
        assert_eq!(
            request(&first, Method::GET, wrong).await?.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(first_result.try_recv()?, None);

        let valid = "/redirect?code=one&state=first";
        for method in [Method::HEAD, Method::POST] {
            assert_eq!(
                request(&first, method, valid).await?.status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(first_result.try_recv()?, None);
        }
        assert_eq!(
            request(&first, Method::GET, valid).await?.status(),
            StatusCode::OK
        );
        assert_eq!(first_result.try_recv()?.as_deref(), Some("one"));
        assert_eq!(
            request(&first, Method::GET, valid).await?.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(second_result.try_recv()?, None);

        let valid = "/redirect?code=two&state=second";
        assert_eq!(
            request(&second, Method::GET, valid).await?.status(),
            StatusCode::OK
        );
        assert_eq!(second_result.try_recv()?.as_deref(), Some("two"));
        Ok(())
    }

    #[tokio::test]
    async fn implicit_callback_validates_token_and_state() -> Result<()> {
        let (session, mut result) = session(CallbackFlow::Implicit, "expected")?;
        let redirect = "/redirect";
        assert_eq!(
            request(&session, Method::GET, redirect).await?.status(),
            StatusCode::OK
        );
        assert_eq!(result.try_recv()?, None);

        for callback in [
            "/save_auth?access_token=token&token_type=other&expires_in=999999&state=expected",
            "/save_auth?access_token=token&token_type=bearer&expires_in=invalid&state=expected",
            "/save_auth?access_token=token&token_type=bearer&expires_in=999999&state=wrong",
        ] {
            assert_eq!(
                request(&session, Method::POST, callback).await?.status(),
                StatusCode::INTERNAL_SERVER_ERROR
            );
            assert_eq!(result.try_recv()?, None);
        }
        let valid =
            "/save_auth?access_token=token&token_type=Bearer&expires_in=999999&state=expected";
        assert_eq!(
            request(&session, Method::GET, valid).await?.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            request(&session, Method::POST, valid).await?.status(),
            StatusCode::OK
        );
        assert_eq!(result.try_recv()?.as_deref(), Some("token"));
        assert_eq!(
            request(&session, Method::POST, valid).await?.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        Ok(())
    }

    #[tokio::test]
    async fn callback_server_delivers_response_before_shutdown() -> Result<()> {
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let address = server.local_addr()?;
        let (session, result) = session(CallbackFlow::Code, "expected")?;

        let request = async {
            let mut stream = tokio::net::TcpStream::connect(address).await?;
            stream
                .write_all(
                    b"GET /redirect?code=abc&state=expected HTTP/1.1\r\nHost: localhost\r\n\r\n",
                )
                .await?;
            let mut received = String::new();
            stream.read_to_string(&mut received).await?;
            assert!(received.starts_with("HTTP/1.1 200 OK"), "{received}");
            assert!(received.contains("In-browser step of authentication complete"));
            Ok::<_, anyhow::Error>(())
        };
        let (code, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(serve_callback(server, session, result), request)
        })
        .await??;
        assert_eq!(code, "abc");
        Ok(())
    }

    #[tokio::test]
    async fn auth_details_belong_to_the_session() -> Result<()> {
        let (session, _) = session(CallbackFlow::Code, "expected")?;
        let response = request(&session, Method::GET, "/auth_detail.json").await?;
        let body = to_bytes(response.into_body(), 4096).await?;
        assert_eq!(
            serde_json::from_slice::<String>(&body)?,
            "https://example.invalid/authorize"
        );
        Ok(())
    }

    #[test]
    fn closed_receiver_does_not_disclose_code() -> Result<()> {
        let (session, result) = session(CallbackFlow::Code, "expected")?;
        drop(result);
        let error = session
            .complete("expected", "private-code".to_owned())
            .unwrap_err();
        assert!(!format!("{error:?}").contains("private-code"));
        Ok(())
    }

    #[test]
    fn oauth_log_path_excludes_query_secrets() -> anyhow::Result<()> {
        let uri: Uri = "/save_auth?access_token=super-secret&state=also-secret".parse()?;
        assert_eq!(safe_request_path(&uri), "/save_auth");
        Ok(())
    }
}
