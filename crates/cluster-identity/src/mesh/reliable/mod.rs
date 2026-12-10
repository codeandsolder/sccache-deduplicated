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

fn nonce() -> Result<Nonce> {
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
    acknowledge_before: u64,
}

/// A contiguous acknowledgement and a bounded sparse retirement set.
/// Both are irrevocable, including when a retirement precedes an invoke.
#[derive(Serialize, Deserialize)]
struct Retirement {
    session: Session,
    floor: u64,
    retired: [u64; 4],
}

impl Retirement {
    fn numbers(&self) -> impl Iterator<Item = u64> + '_ {
        self.retired
            .iter()
            .enumerate()
            .flat_map(move |(word, &bits)| {
                (0..64).filter_map(move |bit| {
                    (bits & (1 << bit) != 0)
                        .then(|| self.floor.checked_add((word * 64 + bit) as u64))
                        .flatten()
                })
            })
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
        handler: Arc::new(move |peer: RemotePeer, body| {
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
                    RETIRE => {
                        mesh.reliable.server.retire(peer, decode(&body)?);
                        encode(&())
                    }
                    _ => anyhow::bail!("unknown reliable RPC transport method"),
                }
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
