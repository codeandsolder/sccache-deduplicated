//! A preparation admission outlives every blocking operation started under
//! it, including when its async caller is dropped. A per-operation token
//! makes dropping the waiter observable to synchronous discovery.
use crate::jobserver::remote::RemotePermit;
use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{runtime::Handle, task::JoinError};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

#[derive(Clone)]
pub(super) struct Admission {
    _permit: Option<Arc<RemotePermit>>,
    timeout: Duration,
    output_limit: u64,
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    probes: Option<Arc<super::probe_memo::ProbeMemo>>,
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    client: Option<Arc<super::NativeCompilerClient>>,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            _permit: None,
            timeout: sccache_timing::timeouts().compiler_discovery(),
            output_limit: 1 << 30,
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            probes: None,
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            client: None,
        }
    }
}

impl Admission {
    pub(super) fn new(
        permit: Option<RemotePermit>,
        policy: &crate::protocol::NativeNamespacePolicy,
    ) -> Self {
        Self {
            _permit: permit.map(Arc::new),
            timeout: Duration::from_secs(policy.build_timeout_secs)
                .min(sccache_timing::timeouts().compiler_discovery()),
            output_limit: policy.max_result_bytes,
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            probes: None,
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            client: None,
        }
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[cfg(test)]
    pub(super) fn with_probes(mut self, probes: Arc<super::probe_memo::ProbeMemo>) -> Self {
        self.probes = Some(probes);
        self
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn with_client(mut self, client: &Arc<super::NativeCompilerClient>) -> Self {
        self.probes = Some(client.compiler_probes());
        self.client = Some(Arc::clone(client));
        self
    }

    pub(super) async fn scope<F: Future>(&self, future: F) -> F::Output {
        ADMISSION.scope(self.clone(), future).await
    }
}

// Compiler detection precedes admission of a native compile. Its probes
// still use the configured deadline and output budget. Do not retain a
// preparation permit across a potentially reentrant compiler wrapper.
pub async fn limit_detection<F: Future>(
    client: &Arc<super::NativeCompilerClient>,
    future: F,
) -> F::Output {
    let admission = Admission::new(None, client.namespace_policy());
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let admission = admission.with_client(client);
    admission.scope(future).await
}

tokio::task_local! {
    static ADMISSION: Admission;
    static CANCELLATION: CancellationToken;
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) fn probe_memo() -> Option<Arc<super::probe_memo::ProbeMemo>> {
    ADMISSION
        .try_with(|admission| admission.probes.clone())
        .ok()
        .flatten()
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) fn authorize_probe_references(
    witness: &crate::build_runtime::discovery::ProbeWitness,
    control: &crate::build_runtime::QueryControl<'_>,
) -> anyhow::Result<bool> {
    let references = witness.retained_references().collect::<Vec<_>>();
    if references.is_empty() {
        return Ok(true);
    }
    let authorized = ADMISSION
        .try_with(|admission| {
            admission.client.as_ref().is_some_and(|client| {
                client
                    .authorize_references_with_connection(references, true)
                    .is_ok()
            })
        })
        .unwrap_or(false);
    // Authorization can wait on another broker; recheck attachment identities
    // afterwards instead of extending the observation across that wait.
    Ok(authorized && witness.validate(control)?)
}

pub(super) fn is_active() -> bool {
    ADMISSION.try_with(|_| ()).is_ok()
}

pub(super) fn with_discovery_control<T>(
    run: impl FnOnce(&crate::build_runtime::QueryControl<'_>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    use anyhow::Context as _;
    let (timeout, output_limit) = ADMISSION
        .try_with(|admission| (admission.timeout, admission.output_limit))
        .unwrap_or_else(|_| {
            let default = Admission::default();
            (default.timeout, default.output_limit)
        });
    let cancellation = cancellation_token();
    run(&crate::build_runtime::QueryControl {
        deadline: Instant::now()
            .checked_add(timeout)
            .context("invalid native probe timeout")?,
        output_limit,
        cancelled: &|| cancellation.is_cancelled(),
    })
}

pub(super) fn cancellation_token() -> CancellationToken {
    CANCELLATION.try_with(Clone::clone).unwrap_or_default()
}

/// Check the cancellation of the current blocking preparation, if any.
pub fn checkpoint() -> anyhow::Result<()> {
    anyhow::ensure!(
        !CANCELLATION
            .try_with(CancellationToken::is_cancelled)
            .unwrap_or(false),
        "native preparation cancelled"
    );
    Ok(())
}

/// Hold admission until the blocking closure and its owned resources have
/// been dropped, not until the `JoinHandle` stops being awaited.
pub async fn blocking<F, R>(pool: &Handle, work: F) -> Result<R, JoinError>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let admission = ADMISSION.try_with(Clone::clone).unwrap_or_default();
    let cancellation = CancellationToken::new();
    let guard = cancellation.clone().drop_guard();
    let work = crate::server::activity::inherit_blocking(work);
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let work = super::wrapper::inherit_blocking(work);
    let result = AbortOnDropHandle::new(pool.spawn_blocking(move || {
        ADMISSION.sync_scope(admission, || CANCELLATION.sync_scope(cancellation, work))
    }))
    .await;
    drop(guard);
    result
}

#[cfg(test)]
#[tokio::test]
async fn cancelled_waiter_keeps_scratch_and_admission_until_blocking_cleanup() -> anyhow::Result<()>
{
    use crate::jobserver::remote::{RemoteClient, serve_preparation};
    use std::{os::unix::net::UnixStream, time::Instant};
    use tokio::sync::{Semaphore, oneshot};

    let permits = Arc::new(Semaphore::new(1));
    let (socket, peer) = UnixStream::pair()?;
    let broker = tokio::spawn(serve_preparation(peer, Arc::clone(&permits)));
    let client = RemoteClient::new(socket)?;
    let admission = Admission {
        _permit: Some(Arc::new(client.acquire().await?)),
        ..Admission::default()
    };
    let scratch = tempfile::tempdir()?;
    let path = scratch.path().to_owned();
    let (started, running) = oneshot::channel();
    let (observed, cancelled) = oneshot::channel();
    let (release, cleanup) = std::sync::mpsc::channel();
    let waiter = tokio::spawn(async move {
        let pool = Handle::current();
        admission
            .scope(blocking(&pool, move || -> anyhow::Result<()> {
                let _scratch = scratch;
                started
                    .send(())
                    .map_err(|()| anyhow::anyhow!("waiter startup"))?;
                let token = cancellation_token();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !token.is_cancelled() {
                    anyhow::ensure!(
                        Instant::now() < deadline,
                        "blocking cancellation not observed"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                observed
                    .send(())
                    .map_err(|()| anyhow::anyhow!("waiter cancellation"))?;
                cleanup.recv_timeout(Duration::from_secs(5))?;
                Ok(())
            }))
            .await?
    });
    tokio::time::timeout(Duration::from_secs(5), running).await??;
    waiter.abort();
    assert!(waiter.await.is_err());
    tokio::time::timeout(Duration::from_secs(5), cancelled).await??;
    assert!(path.is_dir(), "scratch removed before blocking cleanup");
    assert_eq!(permits.available_permits(), 0);
    release.send(())?;
    // The same remote broker cannot issue its next grant until cleanup.
    let next = tokio::time::timeout(Duration::from_secs(5), client.acquire()).await??;
    assert!(!path.exists());
    drop(next);
    drop(client);
    tokio::time::timeout(Duration::from_secs(5), broker).await???;
    assert_eq!(permits.available_permits(), 1);
    Ok(())
}
