//! Reliable unary RPCs are peer-scoped, not connection-scoped. The receiver
//! grants a replay session; a bounded sequence window makes late duplicates
//! harmless even after their cached results have been acknowledged.
mod client;
mod server;

use super::{Lane, MAX_MESSAGE, Mesh, RemotePeer, Service, decode, encode};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};

const INVOKE_CONTROL: u16 = u16::MAX - 3;
const OPEN: u16 = u16::MAX - 2;
const INVOKE: u16 = u16::MAX - 1;
const RETIRE: u16 = u16::MAX;
const WINDOW: u64 = 256;
const MAX_SESSIONS: usize = 512;
const MAX_PAYLOAD: usize = MAX_MESSAGE - 4096;
pub(super) const MAX_CONTROL_PAYLOAD: usize = super::link::MAX_CONTROL_BODY - 128;

type Nonce = [u8; 16];

pub(super) fn nonce() -> Result<Nonce> {
    let mut value = [0; 16];
    btls::rand::rand_bytes(&mut value)?;
    Ok(value)
}

fn idle_lifetime() -> Duration {
    sccache_timing::timeouts().cluster_peer_expiry()
}

/// Limits for a logical unary RPC. A result is retained until acknowledged
/// or the receiver-issued session expires. Connection-local watches must
/// continue using ordinary mesh registration.
#[derive(Clone, Copy, Debug)]
pub struct ReliablePolicy {
    pub lane: Lane,
    pub timeout: Duration,
    pub max_request: usize,
    pub max_reply: usize,
}

impl ReliablePolicy {
    /// Default bounded lifecycle policy, isolated from ordinary RPCs.
    #[must_use = "the policy defines reliable control capacity"]
    pub fn control() -> Self {
        Self {
            lane: Lane::Control,
            timeout: sccache_timing::timeouts().cluster_control(),
            max_request: MAX_CONTROL_PAYLOAD,
            max_reply: MAX_CONTROL_PAYLOAD,
        }
    }

    pub(super) fn validate(self) -> Result<()> {
        let limit = if self.lane == Lane::Control {
            MAX_CONTROL_PAYLOAD
        } else {
            MAX_PAYLOAD
        };
        ensure!(
            !self.timeout.is_zero()
                && self.timeout <= idle_lifetime()
                && self.max_request <= limit
                && self.max_reply <= limit,
            "invalid reliable RPC policy"
        );
        Ok(())
    }
}

/// The receiver no longer knows this session. Repeating an unresolved
/// mutation with a new session would not be safe.
#[derive(Debug)]
pub struct ReliableSessionLost;

impl std::fmt::Display for ReliableSessionLost {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("reliable RPC receiver session was lost")
    }
}

impl std::error::Error for ReliableSessionLost {}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Session {
    lane: Lane,
    client: Nonce,
    receiver: Nonce,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Sequence {
    session: Session,
    number: u64,
}

/// Explicit final dispositions, covering a bounded window. The sender
/// advances its window only after the receiver confirms these dispositions;
/// a lost cancellation packet cannot be silently converted into acceptance.
#[derive(Serialize, Deserialize)]
struct Retirement {
    session: Session,
    floor: u64,
    accepted: [u64; 4],
    cancelled: [u64; 4],
}

impl Retirement {
    fn valid(&self) -> bool {
        self.accepted
            .iter()
            .zip(self.cancelled)
            .all(|(&accepted, cancelled)| accepted & cancelled == 0)
    }

    fn numbers(&self) -> impl Iterator<Item = (u64, bool)> + '_ {
        [(true, &self.accepted), (false, &self.cancelled)]
            .into_iter()
            .flat_map(move |(accepted, bitmap)| {
                bitmap.iter().enumerate().flat_map(move |(word, &bits)| {
                    (0..64).filter_map(move |bit| {
                        (bits & (1 << bit) != 0)
                            .then(|| {
                                self.floor
                                    .checked_add((word * 64 + bit) as u64)
                                    .map(|number| (number, accepted))
                            })
                            .flatten()
                    })
                })
            })
    }
}

/// A reliable result can own a newly created resource until the caller
/// acknowledges delivery. The cleanup must only revoke unclaimed resources.
pub struct PreparedReply {
    pub(super) body: Vec<u8>,
    pub(super) rollback: Option<Rollback>,
}

pub(super) struct Rollback {
    runtime: tokio::runtime::Handle,
    cleanup: Option<Box<dyn FnOnce() + Send>>,
}

impl Rollback {
    pub(super) fn accept(mut self) {
        self.cleanup.take();
    }
}

impl Drop for Rollback {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            // Dropping an exchange can happen under the replay-window lock
            // or off the runtime. Never run application cleanup there.
            self.runtime.spawn_blocking(cleanup);
        }
    }
}

impl From<Vec<u8>> for PreparedReply {
    fn from(body: Vec<u8>) -> Self {
        Self {
            body,
            rollback: None,
        }
    }
}

impl PreparedReply {
    /// Retain the rollback until acknowledged, including if encoding fails
    /// or the handler is cancelled after creating a resource on a blocking worker.
    /// # Errors
    /// Returns the original body encoding error after scheduling rollback.
    pub fn owned(body: Result<Vec<u8>>, cleanup: impl FnOnce() + Send + 'static) -> Result<Self> {
        let rollback = Rollback {
            runtime: tokio::runtime::Handle::current(),
            cleanup: Some(Box::new(cleanup)),
        };
        Ok(Self {
            body: body?,
            rollback: Some(rollback),
        })
    }

    pub(super) fn accept(self) -> Vec<u8> {
        if let Some(rollback) = self.rollback {
            rollback.accept();
        }
        self.body
    }
}

#[derive(Serialize, Deserialize)]
struct Invoke {
    sequence: Sequence,
    method: u16,
    body: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
enum ExchangeReply {
    Complete(Vec<u8>),
    ApplicationBusy,
    Rejected(String),
    Capacity,
    SessionLost,
    Retired,
    Indeterminate,
}

#[derive(Default)]
pub(super) struct Reliable {
    client: client::Client,
    server: server::Server,
}

pub(super) const fn reserved(method: u16) -> bool {
    method >= INVOKE_CONTROL
}

pub(super) fn service(mesh: &Arc<Mesh>, method: u16) -> Service {
    let owner = Arc::downgrade(mesh);
    Service {
        handler: Arc::new(move |peer: RemotePeer, _, body| {
            let owner = owner.clone();
            Box::pin(async move {
                let mesh = owner.upgrade().ok_or(ReliableSessionLost)?;
                match method {
                    OPEN => {
                        let (client, lane): (Nonce, Lane) = decode(&body)?;
                        encode(&mesh.reliable.server.open(&mesh, peer, client, lane)?)
                    }
                    INVOKE | INVOKE_CONTROL => {
                        mesh.reliable
                            .server
                            .invoke(
                                &mesh,
                                peer,
                                decode(&body)?,
                                if method == INVOKE_CONTROL {
                                    Lane::Control
                                } else {
                                    Lane::Ordinary
                                },
                            )
                            .await
                    }
                    RETIRE => encode(&mesh.reliable.server.retire(peer, &decode(&body)?)),
                    _ => anyhow::bail!("unknown reliable RPC transport method"),
                }
                .map(Into::into)
            })
        }),
        lane: if method == INVOKE {
            Lane::Ordinary
        } else {
            Lane::Control
        },
        reliable: None,
    }
}
