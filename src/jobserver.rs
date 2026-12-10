use std::{
    collections::BTreeMap,
    io,
    process::Command,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use futures::channel::oneshot;

use crate::errors::{Context, Result, anyhow};

// The execution model of sccache is that on the first run it spawns a server
// in the background and detaches it.
// When normally executing the rust compiler from either cargo or make, it
// will use cargo/make's jobserver and limit its resource usage accordingly.
// When executing the rust compiler through the sccache server, that jobserver
// is not available, and spawning as many rustc as there are CPUs can lead to
// a quadratic use of the CPU resources (each rustc spawning as many threads
// as there are CPUs).
// One way around this issue is to inherit the jobserver from cargo or make
// when the sccache server is spawned, but that means that in some cases, the
// cargo or make process can't terminate until the sccache server terminates
// after its idle timeout (which also never happens if SCCACHE_IDLE_TIMEOUT=0).
// Also, if the sccache server ends up shared between multiple runs of
// cargo/make, then which jobserver is used doesn't make sense anymore.
// Ideally, the sccache client would give a handle to the jobserver it has
// access to, so that the rust compiler would "just" use the jobserver it
// would have used if it had run without sccache, but that adds some extra
// complexity, and requires to use Unix domain sockets.
// What we do instead is to arbitrary use our own jobserver.
// Unfortunately, that doesn't absolve us from having to deal with the original
// jobserver, because make may give us file descriptors to its pipes, and the
// simple fact of keeping them open can block it. That is handled by closing
// every inherited descriptor when the server detaches; see
// `util::close_inherited_fds`.

type TokenResult = io::Result<jobserver::Acquired>;
type TokenReceiver = oneshot::Receiver<TokenResult>;

#[derive(Default)]
struct PendingState {
    closed: bool,
    next_id: u64,
    outstanding: usize,
    waiters: BTreeMap<u64, oneshot::Sender<TokenResult>>,
}

#[derive(Default)]
struct Pending(Mutex<PendingState>);

impl Pending {
    fn lock(&self) -> MutexGuard<'_, PendingState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn register(
        &self,
        helper: &jobserver::HelperThread,
    ) -> Result<(Registration<'_>, TokenReceiver)> {
        let (sender, receiver) = oneshot::channel();
        let (id, request) = {
            let mut state = self.lock();
            anyhow::ensure!(!state.closed, "jobserver helper has exited");
            let id = state.next_id;
            state.next_id = id
                .checked_add(1)
                .context("jobserver request identity exhausted")?;
            state.waiters.insert(id, sender);
            // The upstream helper cannot retract a blocking token request.
            // Reuse already outstanding work whenever a waiter cancelled,
            // rather than adding one request for every abandoned future.
            let request = state.outstanding < state.waiters.len();
            if request {
                state.outstanding += 1;
            }
            drop(state);
            (id, request)
        };
        if request {
            helper.request_token();
        }
        Ok((Registration { pending: self, id }, receiver))
    }

    fn deliver(&self, mut token: TokenResult) {
        let mut next = {
            let mut state = self.lock();
            let Some(outstanding) = state.outstanding.checked_sub(1) else {
                log::error!("jobserver delivered an unrequested token");
                return;
            };
            state.outstanding = outstanding;
            state.waiters.pop_first()
        };
        while let Some((_, waiter)) = next {
            // Do not invoke a caller's waker while holding the queue lock.
            // If cancellation wins the delivery race, give the SAME token
            // to the next live waiter instead of releasing and reacquiring.
            token = match waiter.send(token) {
                Ok(()) => return,
                Err(token) => token,
            };
            next = self.lock().waiters.pop_first();
        }
        // No live request owns this grant. Its RAII guard returns it.
    }

    fn close(&self) {
        let abandoned = {
            let mut state = self.lock();
            state.closed = true;
            std::mem::take(&mut state.waiters)
        };
        // Closing the helper wakes every pending receiver outside the lock.
        drop(abandoned);
    }
}

// The library owns this callback for exactly the helper's lifetime.
// If the thread exits, including unwinding from a callback, close the
// receiver side instead of leaving registrations waiting forever.
struct Delivery(Arc<Pending>);

impl Delivery {
    fn token(&self, token: TokenResult) {
        self.0.deliver(token);
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        self.0.close();
    }
}

struct Registration<'a> {
    pending: &'a Pending,
    id: u64,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let removed = self.pending.lock().waiters.remove(&self.id);
        drop(removed);
    }
}

#[derive(Clone)]
enum ClientState {
    Ready {
        helper: Arc<jobserver::HelperThread>,
        pending: Arc<Pending>,
        inner: jobserver::Client,
    },
    Failed(Arc<str>),
}

#[derive(Clone)]
pub struct Client {
    state: ClientState,
    capacity: usize,
    #[cfg(target_os = "linux")]
    remote: Option<remote::RemoteClient>,
}

pub struct Acquired {
    #[cfg(target_os = "linux")]
    _remote: Option<remote::RemotePermit>,
    _token: Option<jobserver::Acquired>,
}

const DEFAULT_MIN_JOBS: u32 = 12;

fn effective_jobs(cpus: usize, minimum: Option<&str>) -> Result<usize> {
    let minimum = minimum
        .map(str::parse::<u32>)
        .transpose()
        .context("SCCACHE_MIN_JOBS must be a non-negative integer")?
        .unwrap_or(DEFAULT_MIN_JOBS);
    Ok(cpus.max(minimum as usize))
}

impl Client {
    pub fn new() -> Self {
        let jobs = match std::env::var("SCCACHE_MIN_JOBS") {
            Ok(value) => effective_jobs(crate::util::num_cpus(), Some(&value)),
            Err(std::env::VarError::NotPresent) => effective_jobs(crate::util::num_cpus(), None),
            Err(error) => Err(error).context("invalid SCCACHE_MIN_JOBS"),
        };
        match jobs {
            Ok(jobs) => Self::new_num(jobs),
            Err(error) => Self {
                state: ClientState::Failed(Arc::from(format!("{error:#}"))),
                capacity: 1,
                #[cfg(target_os = "linux")]
                remote: None,
            },
        }
    }

    pub fn new_num(num: usize) -> Self {
        let inner = match jobserver::Client::new(num) {
            Ok(inner) => inner,
            Err(error) => {
                return Self {
                    state: ClientState::Failed(Arc::from(format!(
                        "failed to create jobserver: {error}"
                    ))),
                    capacity: num,
                    #[cfg(target_os = "linux")]
                    remote: None,
                };
            }
        };

        let pending = Arc::new(Pending::default());
        let delivery = Delivery(Arc::clone(&pending));
        let helper = inner
            .clone()
            .into_helper_thread(move |token| delivery.token(token));

        let state = match helper {
            Ok(helper) => ClientState::Ready {
                helper: Arc::new(helper),
                pending,
                inner,
            },
            Err(error) => ClientState::Failed(Arc::from(format!(
                "failed to spawn jobserver helper thread: {error}"
            ))),
        };

        Self {
            state,
            capacity: num,
            #[cfg(target_os = "linux")]
            remote: None,
        }
    }

    pub(crate) const fn capacity(&self) -> usize {
        self.capacity
    }

    /// The private executor owns a one-slot local jobserver for compiler
    /// subprocesses, but obtains physical execution permits from its daemon.
    #[cfg(target_os = "linux")]
    pub(crate) fn with_remote(stream: std::os::unix::net::UnixStream) -> Result<Self> {
        let mut client = Self::new_num(1);
        client.remote = Some(remote::RemoteClient::new(stream)?);
        Ok(client)
    }

    /// Configures this jobserver to be inherited by the specified command.
    pub fn configure(&self, cmd: &mut Command) {
        if let ClientState::Ready { inner, .. } = &self.state {
            inner.configure(cmd);
        }
    }

    /// Returns a future that represents an acquired jobserver token.
    ///
    /// This should be invoked before any "work" is spawned (for whatever the
    /// definition of "work" is) to ensure that the system is properly
    /// rate-limiting itself.
    ///
    /// # Errors
    ///
    /// Returns an error if the jobserver failed to initialize, the helper
    /// has exited, or token acquisition fails.
    pub async fn acquire(&self) -> Result<Acquired> {
        let (helper, pending) = match &self.state {
            ClientState::Ready {
                helper, pending, ..
            } => (helper, pending),
            ClientState::Failed(error) => return Err(anyhow!("{error}")),
        };

        let (registration, receiver) = pending.register(helper)?;
        let acquired = receiver
            .await
            .context("jobserver helper panicked")?
            .context("failed to acquire jobserver token")?;
        drop(registration);

        #[cfg(target_os = "linux")]
        let remote = match &self.remote {
            Some(client) => Some(client.acquire().await?),
            None => None,
        };
        Ok(Acquired {
            #[cfg(target_os = "linux")]
            _remote: remote,
            _token: Some(acquired),
        })
    }
}

#[cfg(target_os = "linux")]
pub mod remote;

#[cfg(test)]
mod tests {
    use super::effective_jobs;

    #[tokio::test]
    async fn repeated_cancelled_acquisitions_do_not_delay_a_live_waiter()
    -> crate::errors::Result<()> {
        let client = super::Client::new_num(1);
        let held = client.acquire().await?;
        for _ in 0..1024 {
            let mut cancelled = Box::pin(client.acquire());
            assert!(futures::poll!(&mut cancelled).is_pending());
        }
        let mut live = Box::pin(client.acquire());
        assert!(futures::poll!(&mut live).is_pending());
        drop(held);
        let grant = tokio::time::timeout(std::time::Duration::from_secs(5), live).await??;
        drop(grant);
        drop(tokio::time::timeout(std::time::Duration::from_secs(5), client.acquire()).await??);
        Ok(())
    }

    #[test]
    fn minimum_job_capacity() -> crate::errors::Result<()> {
        assert_eq!(effective_jobs(4, None)?, 12);
        assert_eq!(effective_jobs(24, None)?, 24);
        assert_eq!(effective_jobs(8, Some("16"))?, 16);
        assert_eq!(effective_jobs(8, Some("0"))?, 8);
        assert!(effective_jobs(8, Some("-1")).is_err());
        assert!(effective_jobs(8, Some("bad")).is_err());
        Ok(())
    }
}
