#![deny(rust_2018_idioms)]
#![cfg(feature = "dist-client")]

#[path = "harness/executable.rs"]
mod executable;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::State,
    response::Redirect,
    routing::{get, post},
};
use base64::Engine as _;
use http::{StatusCode, Uri, header::LOCATION};
use sccache::{
    config::{CachedFileConfig, DistAuth, DistConfig, FileConfig},
    util::BASE64_URL_SAFE_ENGINE,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader},
    net::TcpListener,
    process::Command,
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;
use url::Url;

const CLIENT_ID: &str = "local-oauth-client";
const CODE: &str = "one-use-authorization-code";
const CODE_TOKEN: &str = "pkce-access-token";
const IMPLICIT_TOKEN: &str = "implicit-access-token";

struct Grant {
    challenge: String,
    redirect: String,
}

type Provider = Arc<Mutex<Option<Grant>>>;

fn query(uri: &Uri) -> Result<BTreeMap<String, String>, StatusCode> {
    let mut params = BTreeMap::new();
    for (name, value) in url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()) {
        if params
            .insert(name.into_owned(), value.into_owned())
            .is_some()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    Ok(params)
}

async fn authorize(State(provider): State<Provider>, uri: Uri) -> Result<Redirect, StatusCode> {
    let params = query(&uri)?;
    let bad = StatusCode::BAD_REQUEST;
    if params.get("client_id").map(String::as_str) != Some(CLIENT_ID)
        || params.get("audience").map(String::as_str) != Some("fixture")
    {
        return Err(bad);
    }
    let state = params
        .get("state")
        .filter(|value| !value.is_empty())
        .ok_or(bad)?;
    let mut redirect = Url::parse(params.get("redirect_uri").ok_or(bad)?).map_err(|_| bad)?;
    if redirect.scheme() != "http"
        || redirect.host_str() != Some("localhost")
        || !redirect
            .port()
            .is_some_and(|port| sccache::dist::client_auth::VALID_PORTS.contains(&port))
        || redirect.path() != "/redirect"
        || redirect.query().is_some()
        || redirect.fragment().is_some()
    {
        return Err(bad);
    }
    match params.get("response_type").map(String::as_str) {
        Some("code") => {
            let challenge = params.get("code_challenge").ok_or(bad)?;
            if params.get("code_challenge_method").map(String::as_str) != Some("S256")
                || BASE64_URL_SAFE_ENGINE
                    .decode(challenge)
                    .map_or(true, |bytes| bytes.len() != 32)
            {
                return Err(bad);
            }
            let mut grant = provider.lock().await;
            if grant.is_some() {
                return Err(StatusCode::CONFLICT);
            }
            *grant = Some(Grant {
                challenge: challenge.clone(),
                redirect: redirect.to_string(),
            });
            drop(grant);
            redirect
                .query_pairs_mut()
                .append_pair("code", CODE)
                .append_pair("state", state);
        }
        Some("token") => {
            let fragment = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("access_token", IMPLICIT_TOKEN)
                .append_pair("token_type", "Bearer")
                .append_pair("expires_in", "999999")
                .append_pair("state", state)
                .finish();
            redirect.set_fragment(Some(&fragment));
        }
        _ => return Err(bad),
    }
    Ok(Redirect::temporary(redirect.as_str()))
}

#[derive(Deserialize)]
struct TokenRequest {
    client_id: String,
    code: String,
    code_verifier: String,
    grant_type: String,
    redirect_uri: String,
}

async fn exchange(
    State(provider): State<Provider>,
    Json(request): Json<TokenRequest>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let mut grant = provider.lock().await;
    let expected = grant.as_ref().ok_or(StatusCode::BAD_REQUEST)?;
    let challenge = BASE64_URL_SAFE_ENGINE.encode(Sha256::digest(request.code_verifier.as_bytes()));
    if request.client_id != CLIENT_ID
        || request.code != CODE
        || request.grant_type != "authorization_code"
        || request.redirect_uri != expected.redirect
        || challenge != expected.challenge
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    *grant = None;
    drop(grant);
    Ok(Json(serde_json::json!({
        "access_token": CODE_TOKEN,
        "token_type": "Bearer",
        "expires_in": 999_999
    })))
}

fn config_with_dist_auth(auth: DistAuth) -> FileConfig {
    FileConfig {
        timeouts: None,
        dist: DistConfig {
            auth,
            cluster: None,
            scheduler_url: None,
            native: None,
            native_installation_catalogs: Vec::new(),
            native_installation_mounts: Vec::new(),
            native_clippy_catalog: None,
            native_provenance_directory: None,
            cas_codec: None,
        },
        server_startup_timeout_ms: None,
        basedirs: vec![],
        client_side_mode: false,
        shared_daemon: None,
        compiler_aliases: sccache::config::CompilerAliases::default(),
        compile_limits: sccache::server::activity::CompileLimits::default(),
        connection_limits: sccache::server::ConnectionLimits::default(),
        traces: None,
    }
}

fn sccache_command() -> Command {
    use sccache::util::OsStrExt as _;
    let mut command = Command::new(executable::sccache());
    for (name, _) in std::env::vars_os() {
        if name.starts_with("SCCACHE_") {
            command.env_remove(name);
        }
    }
    command.kill_on_drop(true);
    command
}

/// Follow the browser's HTTP protocol, including the fragment-to-POST step
/// for implicit auth. The provider is independent of the client's PKCE logic.
async fn browser_exchange(client: &wreq::Client, base: &Url, implicit: bool) -> Result<()> {
    let page = client
        .get(base.as_str())
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    ensure!(
        page.contains("/auth_detail.json"),
        "missing browser authorization redirect"
    );
    let authorization: String = client
        .get(base.join("auth_detail.json")?.as_str())
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let response = client.get(authorization).send().await?;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let mut redirect = Url::parse(
        response
            .headers()
            .get(LOCATION)
            .context("provider omitted redirect")?
            .to_str()?,
    )?;
    assert_eq!(redirect.origin(), base.origin());
    assert_eq!(redirect.path(), "/redirect");
    if implicit {
        let fragment = redirect
            .fragment()
            .context("missing implicit token fragment")?
            .to_owned();
        redirect.set_fragment(None);
        let page = client
            .get(redirect.as_str())
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        ensure!(
            page.contains("window.location.hash") && page.contains("/save_auth?"),
            "missing fragment callback script"
        );
        let mut save = base.join("save_auth")?;
        save.set_query(Some(&fragment));
        client
            .post(save.as_str())
            .send()
            .await?
            .error_for_status()?;
    } else {
        let page = client
            .get(redirect.as_str())
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        ensure!(
            page.contains("In-browser step of authentication complete"),
            "missing successful authorization response"
        );
    }
    Ok(())
}

async fn test_auth_with_config(
    client: &wreq::Client,
    auth: DistAuth,
    auth_url: &str,
    expected_token: &str,
    implicit: bool,
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let config = temp.path().join("config.json");
    let cached = temp.path().join("cached-config");
    fs_err::write(&config, serde_json::to_vec(&config_with_dist_auth(auth))?)?;
    let mut child = sccache_command()
        .arg("--dist-auth")
        .env("SCCACHE_CONF", config)
        .env("SCCACHE_CACHED_CONF", &cached)
        .env("NO_PROXY", "localhost,127.0.0.1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    let mut stdout = BufReader::new(child.stdout.take().context("missing CLI stdout")?);
    let base = loop {
        let mut line = String::new();
        ensure!(
            stdout.read_line(&mut line).await? != 0,
            "CLI exited before opening callback"
        );
        if let Some(url) = line
            .strip_prefix("sccache: Please visit ")
            .and_then(|line| line.trim_end().strip_suffix(" in your browser"))
        {
            break Url::parse(url)?;
        }
    };
    browser_exchange(client, &base, implicit).await?;
    let mut output = String::new();
    stdout.read_to_string(&mut output).await?;
    ensure!(
        child.wait().await?.success(),
        "authentication command failed"
    );
    ensure!(
        output.contains("Saved token"),
        "CLI did not report saved token"
    );
    let cached: CachedFileConfig = toml::from_str(&fs_err::read_to_string(cached)?)?;
    assert_eq!(cached.dist.auth_tokens.len(), 1);
    assert_eq!(
        cached.dist.auth_tokens.get(auth_url).map(String::as_str),
        Some(expected_token)
    );
    Ok(())
}

#[tokio::test]
async fn test_auth() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = Url::parse(&format!("http://{}/", listener.local_addr()?))?;
    let provider = Provider::default();
    let router = Router::new()
        .route("/authorize", get(authorize))
        .route("/token", post(exchange))
        .with_state(Arc::clone(&provider));
    let shutdown = CancellationToken::new();
    let server = tokio::spawn(
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown.clone().cancelled_owned())
            .into_future(),
    );
    let outcome = tokio::time::timeout(Duration::from_secs(30), async {
        let client = wreq::Client::builder()
            .no_proxy()
            .redirect(wreq::redirect::Policy::none())
            .build()?;
        let auth_url = base.join("authorize?audience=fixture")?.to_string();
        let token_url = base.join("token")?.to_string();
        test_auth_with_config(
            &client,
            DistAuth::Oauth2CodeGrantPKCE {
                client_id: CLIENT_ID.into(),
                auth_url: auth_url.clone(),
                token_url,
            },
            &auth_url,
            CODE_TOKEN,
            false,
        )
        .await?;
        assert!(
            provider.lock().await.is_none(),
            "PKCE grant was not exchanged"
        );
        test_auth_with_config(
            &client,
            DistAuth::Oauth2Implicit {
                client_id: CLIENT_ID.into(),
                auth_url: auth_url.clone(),
            },
            &auth_url,
            IMPLICIT_TOKEN,
            true,
        )
        .await?;
        Ok::<(), anyhow::Error>(())
    })
    .await;
    shutdown.cancel();
    server.await??;
    outcome??;
    Ok(())
}
