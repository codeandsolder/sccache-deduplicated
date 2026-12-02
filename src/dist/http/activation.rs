//! Explicit ownership transfer for pre-bound peer TCP listeners.
use crate::errors::{Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{SocketAddr, TcpListener},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

#[derive(Default)]
pub struct ListenerActivation(BTreeMap<SocketAddr, TcpListener>);

impl ListenerActivation {
    /// Adopt sockets inherited from the launcher, never bind a second socket.
    ///
    /// # Safety
    /// Each descriptor must be an unowned inherited descriptor at process startup.
    /// No other Rust object may own or close it.
    ///
    /// # Errors
    /// Invalid, duplicate, non-listening or non-TCP descriptors are rejected.
    pub unsafe fn from_inherited_fds(fds: &[RawFd]) -> Result<Self> {
        let mut seen = BTreeSet::new();
        for &fd in fds {
            anyhow::ensure!(
                fd >= 3 && seen.insert(fd),
                "invalid or duplicate inherited listener descriptor {fd}"
            );
            // SAFETY: F_GETFD only inspects the descriptor table.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            anyhow::ensure!(
                flags >= 0 && flags & libc::FD_CLOEXEC == 0,
                "listener descriptor {fd} was not inherited"
            );
        }
        let mut sockets = BTreeMap::new();
        for &fd in fds {
            // SAFETY: the caller transfers exclusive ownership and the descriptor was checked above.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            rustix::io::fcntl_setfd(&owned, rustix::io::FdFlags::CLOEXEC)?;
            anyhow::ensure!(
                rustix::net::sockopt::socket_type(&owned)? == rustix::net::SocketType::STREAM
                    && rustix::net::sockopt::socket_acceptconn(&owned)?
                    && rustix::net::sockopt::socket_protocol(&owned)?
                        == Some(rustix::net::ipproto::TCP),
                "descriptor {fd} is not a listening stream socket"
            );
            let listener = TcpListener::from(owned);
            let address = listener
                .local_addr()
                .context("inherited listener must be TCP/IP")?;
            listener.set_nonblocking(true)?;
            anyhow::ensure!(
                sockets.insert(address, listener).is_none(),
                "duplicate inherited listener address {address}"
            );
        }
        Ok(Self(sockets))
    }

    /// Descriptors which must survive scheduler daemonization.
    #[must_use = "the daemon must preserve the inherited listener descriptors"]
    pub fn raw_fds(&self) -> Vec<RawFd> {
        self.0.values().map(AsRawFd::as_raw_fd).collect()
    }

    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.0.keys().copied()
    }

    pub fn take(&mut self, address: SocketAddr) -> Option<TcpListener> {
        self.0.remove(&address)
    }

    pub fn take_data(
        &mut self,
        primary: SocketAddr,
        explicit: Option<SocketAddr>,
    ) -> Option<TcpListener> {
        self.take(explicit.unwrap_or_else(|| crate::dist::cluster::wildcard(primary)))
    }

    /// Refuse mismatched or unused activation descriptors before starting services.
    ///
    /// # Errors
    /// Any listener that does not match an endpoint in the configuration is an error.
    pub fn finish(self) -> Result<()> {
        anyhow::ensure!(
            self.0.is_empty(),
            "unused inherited listeners: {:?}",
            self.0.keys().collect::<Vec<_>>()
        );
        Ok(())
    }
}
