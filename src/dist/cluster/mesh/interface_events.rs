//! Topology invalidation, not another source of route identity. Resnapshot
//! addresses after a kernel notification (including a dropped notification).
use std::time::Duration;

const FALLBACK_REFRESH: Duration = Duration::from_secs(5);

#[cfg(target_os = "linux")]
mod linux {
    use super::FALLBACK_REFRESH;
    use nix::{
        errno::Errno,
        libc,
        sys::socket::{
            AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recv,
            socket,
        },
    };
    use std::{
        io,
        os::fd::{AsRawFd, OwnedFd},
    };
    use tokio::io::unix::AsyncFd;

    fn subscribe() -> anyhow::Result<AsyncFd<OwnedFd>> {
        let socket = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            SockProtocol::NetlinkRoute,
        )?;
        let groups = u32::try_from(
            libc::RTMGRP_LINK
                | libc::RTMGRP_IPV4_IFADDR
                | libc::RTMGRP_IPV6_IFADDR
                | libc::RTMGRP_IPV4_ROUTE
                | libc::RTMGRP_IPV6_ROUTE,
        )?;
        bind(socket.as_raw_fd(), &NetlinkAddr::new(0, groups))?;
        // SAFETY: OwnedFd exclusively owns the unchanged descriptor until AsyncFd drops it.
        Ok(unsafe { AsyncFd::register(socket) }?)
    }

    async fn receive(socket: &AsyncFd<OwnedFd>) -> io::Result<()> {
        loop {
            let mut ready = socket.readable().await?;
            // Drain a bounded burst. Only the fact of a change matters;
            // getifaddrs is authoritative, also after socket overflow.
            let mut changed = false;
            for _ in 0..64 {
                match ready.try_io(|socket| {
                    let mut byte = [0];
                    match recv(socket.get_ref().as_raw_fd(), &mut byte, MsgFlags::MSG_TRUNC) {
                        Ok(_) | Err(Errno::ENOBUFS) => Ok(()),
                        Err(error) => Err(io::Error::from(error)),
                    }
                }) {
                    Ok(result) => {
                        result?;
                        changed = true;
                    }
                    Err(_) => break,
                }
            }
            if changed {
                return Ok(());
            }
        }
    }

    pub(in crate::dist::cluster::mesh) struct InterfaceEvents {
        socket: Option<AsyncFd<OwnedFd>>,
    }

    impl InterfaceEvents {
        pub(in crate::dist::cluster::mesh) fn new() -> Self {
            let socket = match subscribe() {
                Ok(socket) => Some(socket),
                Err(error) => {
                    warn!(
                        "mesh route notifications unavailable, using temporary rescans: {error:#}"
                    );
                    None
                }
            };
            Self { socket }
        }

        pub(in crate::dist::cluster::mesh) async fn changed(&mut self) {
            if let Some(socket) = &self.socket {
                if let Err(error) = receive(socket).await {
                    warn!("mesh route notifications interrupted: {error:#}");
                    self.socket = None;
                }
            } else {
                tokio::time::sleep(FALLBACK_REFRESH).await;
                self.socket = subscribe().ok();
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{os::unix::net::UnixDatagram, time::Duration};

        #[tokio::test]
        async fn notification_wait_is_cancel_safe_and_coalesces_bursts() -> anyhow::Result<()> {
            let (sender, receiver) = UnixDatagram::pair()?;
            receiver.set_nonblocking(true)?;
            // SAFETY: the moved OwnedFd remains valid for the entire registration.
            let fd = unsafe { AsyncFd::register(OwnedFd::from(receiver)) }?;
            // No synthetic topology changes while the socket is idle.
            assert!(
                tokio::time::timeout(Duration::from_millis(10), receive(&fd))
                    .await
                    .is_err()
            );
            for _ in 0..8 {
                sender.send(b"changed")?;
            }
            tokio::time::timeout(Duration::from_secs(1), receive(&fd)).await??;
            assert!(
                tokio::time::timeout(Duration::from_millis(10), receive(&fd))
                    .await
                    .is_err()
            );
            sender.send(b"changed again")?;
            tokio::time::timeout(Duration::from_secs(1), receive(&fd)).await??;
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::InterfaceEvents;

// Other platforms retain the bounded rescan until their native route
// notification APIs are wired in.
#[cfg(not(target_os = "linux"))]
pub(super) struct InterfaceEvents;

#[cfg(not(target_os = "linux"))]
impl InterfaceEvents {
    pub(super) const fn new() -> Self {
        Self
    }

    pub(in crate::dist::cluster::mesh) async fn changed(&mut self) {
        tokio::time::sleep(FALLBACK_REFRESH).await;
    }
}
