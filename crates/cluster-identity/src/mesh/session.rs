use super::{
    Lane, Link, Mesh, Policy, RemotePeer,
    fragments::{Body, Fragments},
    link::{MAX_CALLS, MAX_CONTROL_BODY, MAX_CONTROL_CALLS, Queues},
    wire::{self, Fault, FragmentKind, Frame, Hello, MAX_BODY, MAX_MESSAGE, WireMessage},
};
use crate::{NetworkPath, PeerId, Role};
use anyhow::{Result, ensure};
use futures::{Sink, Stream, StreamExt as _};
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{task::JoinSet, time::Instant};
use tokio_util::sync::CancellationToken;

pub type Authorization = Arc<dyn Fn() -> bool + Send + Sync>;

impl Mesh {
    pub(crate) async fn accept<S, M, E>(
        self: &Arc<Self>,
        mut socket: S,
        peer: PeerId,
        role: Role,
        path: NetworkPath,
        authorized: Authorization,
        epoch: u64,
    ) -> Result<()>
    where
        S: Stream<Item = std::result::Result<M, E>> + Sink<M, Error = E> + Unpin + Send + 'static,
        M: WireMessage + Send + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        let hello = tokio::time::timeout(
            self.policy.handshake,
            wire::read::<Hello, _, _, _>(&mut socket),
        )
        .await??;
        ensure!(
            hello.peer == peer
                && hello.role == role
                && hello.peer_path == path
                && hello.path.valid(),
            "mesh hello does not match authenticated peer/path"
        );
        ensure!(
            peer != self.local && authorized() && self.authorized(peer, role),
            "mesh peer is not authorized"
        );
        let local = Hello {
            peer: self.local,
            role: self.role,
            path,
            peer_path: hello.path,
            nonce: hello.nonce,
            incarnation: self.incarnation,
        };
        tokio::time::timeout(self.policy.handshake, wire::write(&mut socket, &local)).await??;
        let remote = RemotePeer {
            id: peer,
            role,
            local_path: path,
            remote_path: hello.path,
        };
        let (candidate, queues) =
            Link::new(self.local, remote, peer, hello.nonce, hello.incarnation);
        let active = self.install(Arc::clone(&candidate), epoch)?;
        if Arc::ptr_eq(&active, &candidate) {
            run(
                Arc::downgrade(self),
                candidate,
                socket,
                queues,
                self.policy,
                authorized,
            )
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn initiate<S, M, E>(
        self: &Arc<Self>,
        mut socket: S,
        remote: RemotePeer,
        authorized: Authorization,
        epoch: u64,
    ) -> Result<Arc<Link>>
    where
        S: Stream<Item = std::result::Result<M, E>> + Sink<M, Error = E> + Unpin + Send + 'static,
        M: WireMessage + Send + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        ensure!(
            remote.id != self.local
                && remote.local_path.valid()
                && remote.remote_path.valid()
                && authorized()
                && self.authorized(remote.id, remote.role),
            "invalid mesh path or credentials"
        );
        let mut nonce = [0; 16];
        btls::rand::rand_bytes(&mut nonce)?;
        let hello = Hello {
            peer: self.local,
            role: self.role,
            path: remote.local_path,
            peer_path: remote.remote_path,
            nonce,
            incarnation: self.incarnation,
        };
        let answer = tokio::time::timeout(self.policy.handshake, async {
            wire::write(&mut socket, &hello).await?;
            wire::read::<Hello, _, _, _>(&mut socket).await
        })
        .await??;
        ensure!(
            (
                answer.peer,
                answer.role,
                answer.path,
                answer.peer_path,
                answer.nonce
            ) == (
                remote.id,
                remote.role,
                remote.remote_path,
                remote.local_path,
                nonce
            ),
            "mesh hello response does not match TLS path"
        );
        let (candidate, queues) =
            Link::new(self.local, remote, self.local, nonce, answer.incarnation);
        let active = self.install(Arc::clone(&candidate), epoch)?;
        if Arc::ptr_eq(&active, &candidate) {
            let mesh = Arc::downgrade(self);
            let policy = self.policy;
            let registration = Registration {
                mesh: mesh.clone(),
                link: Arc::clone(&candidate),
            };
            tokio::spawn(async move {
                let _registration = registration;
                let _ = run(mesh, candidate, socket, queues, policy, authorized).await;
            });
        }
        Ok(active)
    }
}

struct Registration {
    mesh: Weak<Mesh>,
    link: Arc<Link>,
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.link.close();
        if let Some(mesh) = self.mesh.upgrade() {
            mesh.remove(&self.link);
        }
    }
}

async fn run<S, M, E>(
    mesh: Weak<Mesh>,
    link: Arc<Link>,
    socket: S,
    queues: Queues,
    policy: Policy,
    authorized: Authorization,
) -> Result<()>
where
    S: Stream<Item = std::result::Result<M, E>> + Sink<M, Error = E> + Unpin + Send + 'static,
    M: WireMessage + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    let _registration = Registration {
        mesh: mesh.clone(),
        link: Arc::clone(&link),
    };
    let (writer, reader) = socket.split();
    tokio::select! {
        () = link.stop.cancelled() => Ok(()),
        result = write_loop(writer, queues) => result,
        result = read_loop(mesh, &link, reader, policy, authorized) => result,
    }
}

async fn write_loop<S, M, E>(
    mut writer: S,
    (mut data, mut urgent, mut priority): Queues,
) -> Result<()>
where
    S: Sink<M, Error = E> + Unpin,
    M: WireMessage,
    E: std::error::Error + Send + Sync + 'static,
{
    loop {
        let frame = tokio::select! {
            biased;
            frame = priority.recv() => frame.map(super::queue::QueuedFrame::from),
            frame = async { tokio::select! { frame = urgent.recv() => frame, frame = data.recv() => frame } } => frame,
        };
        let Some(frame) = frame else {
            return Ok(());
        };
        wire::write(&mut writer, &frame.frame).await?;
    }
}

struct Heartbeat {
    next: u64,
    pending: Option<(u64, Instant)>,
    smoothed: Option<Duration>,
    deviation: Duration,
}
impl Heartbeat {
    const fn new() -> Self {
        Self {
            next: 1,
            pending: None,
            smoothed: None,
            deviation: Duration::ZERO,
        }
    }
    fn tick(&mut self, link: &Link, policy: Policy) -> Result<()> {
        if let Some((_, sent)) = self.pending {
            let limit = self
                .smoothed
                .map_or(policy.handshake, |rtt| {
                    rtt.saturating_add(self.deviation.saturating_mul(4))
                })
                .clamp(policy.heartbeat.saturating_mul(2), policy.response_ceiling);
            ensure!(sent.elapsed() < limit, "mesh round-trip watchdog expired");
        } else {
            let id = self.next;
            self.next = self.next.wrapping_add(1);
            link.control
                .try_send(Frame::Ping(id))
                .map_err(|_| anyhow::anyhow!("mesh heartbeat queue unavailable"))?;
            self.pending = Some((id, Instant::now()));
        }
        Ok(())
    }
    fn pong(&mut self, link: &Link, id: u64) -> Result<bool> {
        let Some((pending, sent)) = self.pending.take() else {
            anyhow::bail!("unsolicited mesh pong");
        };
        ensure!(
            pending == id,
            "mesh pong does not match outstanding challenge"
        );
        let sample = sent.elapsed();
        if let Some(prior) = self.smoothed {
            self.deviation = (self.deviation.saturating_mul(3) + prior.abs_diff(sample)) / 4;
            self.smoothed = Some((prior.saturating_mul(7) + sample) / 8);
        } else {
            self.smoothed = Some(sample);
            self.deviation = sample / 2;
        }
        Ok(link.record_rtt(sample))
    }
}

struct Incoming {
    calls: HashMap<u64, (CancellationToken, Lane)>,
    control_calls: usize,
    tasks: JoinSet<u64>,
    fragments: Fragments,
}
impl Incoming {
    fn new() -> Self {
        Self {
            calls: HashMap::new(),
            control_calls: 0,
            tasks: JoinSet::new(),
            fragments: Fragments::default(),
        }
    }
    fn start(
        &mut self,
        mesh: &Weak<Mesh>,
        link: &Arc<Link>,
        id: u64,
        method: u16,
        body: Body,
    ) -> Result<()> {
        ensure!(
            !self.calls.contains_key(&id) && body.bytes.len() <= MAX_MESSAGE,
            "invalid mesh RPC request"
        );
        let handler = mesh.upgrade().and_then(|mesh| mesh.handler(method, false));
        // Only local service registration can classify a method as lifecycle
        // traffic; a remote caller cannot reserve server capacity for watches.
        let lane = handler
            .as_ref()
            .map_or(Lane::Ordinary, |service| service.lane);
        let full = match lane {
            Lane::Ordinary => self.calls.len() - self.control_calls >= MAX_CALLS,
            Lane::Control => self.control_calls >= MAX_CONTROL_CALLS,
        };
        if lane == Lane::Control {
            ensure!(
                body.bytes.len() <= MAX_CONTROL_BODY,
                "oversized mesh lifecycle request"
            );
        }
        if full {
            link.queue(lane)
                .try_send(Frame::Reply {
                    id,
                    reply: Err(Fault::Busy),
                })
                .map_err(|_| anyhow::anyhow!("mesh reply queue unavailable"))?;
            return Ok(());
        }
        let cancel = CancellationToken::new();
        self.calls.insert(id, (cancel.clone(), lane));
        self.control_calls += usize::from(lane == Lane::Control);
        let link = Arc::clone(link);
        self.tasks.spawn(async move {
            let operation = async {
                let Body { bytes, budget } = body;
                let reply = match handler {
                    Some(service) => {
                        match (service.handler)(link.remote, Some(Arc::clone(&link)), bytes).await {
                            Ok(reply) if reply.body.len() <= MAX_MESSAGE => Ok(reply.accept()),
                            Ok(_) => {
                                Err(Fault::Rejected("mesh RPC reply exceeds limit".to_owned()))
                            }
                            Err(error)
                                if error.downcast_ref::<std::io::Error>().is_some_and(
                                    |error| error.kind() == std::io::ErrorKind::WouldBlock,
                                ) =>
                            {
                                Err(Fault::Busy)
                            }
                            Err(error) => {
                                let mut message = format!("{error:#}");
                                message.truncate(message.floor_char_boundary(2048));
                                Err(Fault::Rejected(message))
                            }
                        }
                    }
                    None => Err(Fault::Rejected("unknown mesh RPC method".to_owned())),
                };
                drop(budget);
                if link.send_reply(id, reply, lane).await.is_err() {
                    // A completed mutation with a lost reply is ambiguous, not
                    // a refusal. Close the transport so its caller reconciles.
                    link.close();
                }
            };
            tokio::select! { () = cancel.cancelled() => {}, () = operation => {} }
            id
        });
        Ok(())
    }
    fn dispatch(&mut self, mesh: &Weak<Mesh>, link: &Arc<Link>, frame: Frame) -> Result<()> {
        match frame {
            Frame::Call { id, method, body } => {
                ensure!(
                    body.len() <= MAX_BODY && !self.fragments.contains(id, false),
                    "invalid single-frame mesh call"
                );
                self.start(mesh, link, id, method, body.into())?;
            }
            Frame::Reply { id, reply } => {
                ensure!(!self.fragments.contains(id, true), "conflicting mesh reply");
                link.reply(id, reply);
            }
            Frame::Start { id, kind, length } => {
                ensure!(
                    kind.reply() || !self.calls.contains_key(&id),
                    "duplicate mesh call"
                );
                self.fragments.start(link, id, kind, length)?;
            }
            Frame::Part { id, reply, bytes } => {
                let completed = self.fragments.part(link, id, reply, &bytes)?;
                if let Some((kind, body)) = completed {
                    match kind {
                        FragmentKind::Call(method) => self.start(mesh, link, id, method, body)?,
                        FragmentKind::Reply => link.reply(id, Ok(body.bytes)),
                    }
                }
            }
            Frame::Cancel(id) => {
                self.fragments.cancel(id);
                if let Some((cancel, _)) = self.calls.get(&id) {
                    cancel.cancel();
                }
            }
            Frame::Ping(_) | Frame::Pong(_) => {
                anyhow::bail!("heartbeat dispatched as application message")
            }
        }
        Ok(())
    }
}

// Incoming owns all in-flight handlers and assembly reservations for the
// entire read loop. Dropping it earlier (inside a select branch) cancels
// unrelated RPCs and abandons partially received messages.
#[expect(
    clippy::significant_drop_tightening,
    reason = "connection-scoped incoming calls must outlive every receive iteration"
)]
async fn read_loop<S, M, E>(
    mesh: Weak<Mesh>,
    link: &Arc<Link>,
    mut reader: S,
    policy: Policy,
    authorized: Authorization,
) -> Result<()>
where
    S: Stream<Item = std::result::Result<M, E>> + Unpin,
    M: WireMessage,
    E: std::error::Error + Send + Sync + 'static,
{
    let mut heartbeat = Heartbeat::new();
    let mut ticker = tokio::time::interval(policy.heartbeat);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut incoming = Incoming::new();
    let permitted = || {
        authorized()
            && mesh
                .upgrade()
                .is_some_and(|mesh| mesh.authorized(link.remote.id, link.remote.role))
    };
    loop {
        ensure!(permitted(), "mesh authorization expired or revoked");
        tokio::select! {
            _ = ticker.tick() => heartbeat.tick(link, policy)?,
            () = link.pending_changed.notified() => incoming.fragments.prune_replies(link),
            done = incoming.tasks.join_next(), if !incoming.tasks.is_empty() => {
                if let Some(done) = done
                    && let Some((_, lane)) = incoming.calls.remove(&done?) {
                    incoming.control_calls -= usize::from(lane == Lane::Control);
                }
            }
            frame = wire::read::<Frame, _, _, _>(&mut reader) => {
                ensure!(permitted(), "mesh authorization expired or revoked");
                match frame? {
                    Frame::Ping(id) => link.control.try_send(Frame::Pong(id)).map_err(|_| anyhow::anyhow!("mesh heartbeat queue unavailable"))?,
                    Frame::Pong(id) => {
                        if heartbeat.pong(link, id)? && let Some(mesh) = mesh.upgrade() {
                            mesh.changed();
                        }
                    },
                    frame => incoming.dispatch(&mesh, link, frame)?,
                }
            }
        }
    }
}
