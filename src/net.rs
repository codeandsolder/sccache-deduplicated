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

//! The module is used to provide abstraction over TCP socket and UDS.

use std::fmt;

use futures::{Future, TryFutureExt};
use tokio::io::{AsyncRead, AsyncWrite};

// A unify version of `std::net::SocketAddr` and Unix domain socket.
#[derive(Debug)]
pub enum SocketAddr {
    Net(std::net::SocketAddr),
    // This could work on Windows in the future. See also rust-lang/rust#56533.
    #[cfg(unix)]
    Unix(std::path::PathBuf),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    UnixAbstract(Vec<u8>),
}

impl fmt::Display for SocketAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Net(addr) => write!(f, "{addr}"),
            #[cfg(unix)]
            Self::Unix(p) => write!(f, "{}", p.display()),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::UnixAbstract(p) => write!(f, "\\x00{}", p.escape_ascii()),
        }
    }
}

impl SocketAddr {
    /// Get a Net address that with IP part set to "127.0.0.1".
    #[inline]
    #[must_use = "returns the constructed address"]
    pub fn with_port(port: u16) -> Self {
        Self::Net(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
    }

    #[inline]
    #[must_use = "returns the network address, if present"]
    pub const fn as_net(&self) -> Option<&std::net::SocketAddr> {
        match self {
            Self::Net(addr) => Some(addr),
            #[cfg(unix)]
            _ => None,
        }
    }

    /// Parse a string as a unix domain socket.
    ///
    /// The string should follow the format of `self.to_string()`.
    ///
    /// # Errors
    /// Returns an error for invalid escaped abstract socket names.
    #[cfg(unix)]
    pub fn parse_uds(s: &str) -> std::io::Result<Self> {
        // Parse abstract socket address first as it can contain any chars.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if s.starts_with("\\x00") {
                // Rust abstract path expects no prepend '\x00'.
                let data = crate::util::ascii_unescape_default(&s.as_bytes()[4..])?;
                return Ok(Self::UnixAbstract(data));
            }
        }
        let path = std::path::PathBuf::from(s);
        Ok(Self::Unix(path))
    }

    #[cfg(unix)]
    #[must_use = "indicates whether the address is a Unix socket path"]
    pub const fn is_unix_path(&self) -> bool {
        matches!(self, Self::Unix(_))
    }

    #[cfg(not(unix))]
    #[must_use = "indicates whether the address is a Unix socket path"]
    pub fn is_unix_path(&self) -> bool {
        false
    }
}

// A helper trait to unify the behavior of TCP and UDS listener.
pub trait Acceptor {
    type Socket: AsyncRead + AsyncWrite + Unpin + Send;

    fn accept(&self) -> impl Future<Output = tokio::io::Result<Self::Socket>> + Send;
    fn local_addr(&self) -> tokio::io::Result<Option<SocketAddr>>;

    #[cfg(target_os = "linux")]
    fn unix_stream(_socket: &Self::Socket) -> Option<&tokio::net::UnixStream> {
        None
    }
}

impl Acceptor for tokio::net::TcpListener {
    type Socket = tokio::net::TcpStream;

    #[inline]
    fn accept(&self) -> impl Future<Output = tokio::io::Result<Self::Socket>> + Send {
        Self::accept(self).and_then(|(s, _)| {
            // Failing here would end the accept loop: a connection the peer
            // already reset can refuse it.
            set_nodelay(&s, s.set_nodelay(true));
            futures::future::ok(s)
        })
    }

    #[inline]
    fn local_addr(&self) -> tokio::io::Result<Option<SocketAddr>> {
        Self::local_addr(self).map(|a| Some(SocketAddr::Net(a)))
    }
}

// A helper trait to unify the behavior of TCP and UDS stream.
pub trait Connection: std::io::Read + std::io::Write + Send {
    fn try_clone(&self) -> std::io::Result<Box<dyn Connection>>;
    fn set_io_timeout(&self, timeout: std::time::Duration) -> std::io::Result<()>;
    fn shutdown(&self) -> std::io::Result<()>;
}

macro_rules! impl_connection {
    ($stream:ty) => {
        impl Connection for $stream {
            #[inline]
            fn try_clone(&self) -> std::io::Result<Box<dyn Connection>> {
                let stream = Self::try_clone(self)?;
                Ok(Box::new(stream))
            }
            fn set_io_timeout(&self, timeout: std::time::Duration) -> std::io::Result<()> {
                self.set_read_timeout(Some(timeout))?;
                self.set_write_timeout(Some(timeout))
            }
            fn shutdown(&self) -> std::io::Result<()> {
                Self::shutdown(self, std::net::Shutdown::Both)
            }
        }
    };
}
impl_connection!(std::net::TcpStream);

/// Report a failure to disable Nagle's algorithm on `stream`, which is not worth
/// failing the connection over. Without it, the last segment of a message
/// spanning several waits on the peer's delayed ACK.
fn set_nodelay(stream: &impl std::fmt::Debug, result: std::io::Result<()>) {
    if let Err(e) = result {
        warn!("failed to set TCP_NODELAY on {stream:?}: {e}");
    }
}

/// Connect within the caller's budget, including a saturated local listen queue.
///
/// # Errors
/// Returns an error when the endpoint cannot be connected before the deadline.
pub fn connect(
    addr: &SocketAddr,
    timeout: std::time::Duration,
) -> std::io::Result<Box<dyn Connection>> {
    if timeout.is_zero() {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    match addr {
        SocketAddr::Net(addr) => {
            let stream = std::net::TcpStream::connect_timeout(addr, timeout)?;
            set_nodelay(&stream, stream.set_nodelay(true));
            Ok(Box::new(stream))
        }
        #[cfg(unix)]
        local => Ok(Box::new(connect_unix(
            &local_unix_address(local)?.ok_or(std::io::ErrorKind::InvalidInput)?,
            timeout,
        )?)),
    }
}

#[cfg(unix)]
fn local_unix_address(addr: &SocketAddr) -> std::io::Result<Option<socket2::SockAddr>> {
    use std::os::unix::ffi::OsStrExt as _;
    match addr {
        SocketAddr::Unix(path) => {
            if path.as_os_str().as_bytes().contains(&0) {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
            socket2::SockAddr::unix(path).map(Some)
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        SocketAddr::UnixAbstract(name) => {
            use std::os::unix::ffi::OsStringExt as _;
            socket2::SockAddr::unix(std::ffi::OsString::from_vec(
                [&[0], name.as_slice()].concat(),
            ))
            .map(Some)
        }
        SocketAddr::Net(_) => Ok(None),
    }
}

/// Connect a dedicated local descriptor channel through the same bounded
/// Unix connection path as ordinary RPCs. TCP cannot carry descriptors.
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) fn connect_local_unix(
    addr: &SocketAddr,
    timeout: std::time::Duration,
) -> std::io::Result<Option<std::os::unix::net::UnixStream>> {
    local_unix_address(addr)?
        .map(|address| connect_unix(&address, timeout))
        .transpose()
}

#[cfg(unix)]
fn connect_unix(
    address: &socket2::SockAddr,
    timeout: std::time::Duration,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::{
        io,
        time::{Duration, Instant},
    };
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(io::ErrorKind::InvalidInput)?;
    loop {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket.set_nonblocking(true)?;
        match socket.connect(address) {
            Ok(()) => {}
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::Interrupted =>
            {
                // A full AF_UNIX backlog returns EAGAIN, not EINPROGRESS.
                // No connect is pending in the kernel; retry with a fresh FD.
                drop(socket);
                std::thread::sleep(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(10)),
                );
                continue;
            }
            Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => {
                wait_unix_connect(&socket, deadline)?;
            }
            Err(error) => return Err(error),
        }
        socket.set_nonblocking(false)?;
        return Ok(std::os::unix::net::UnixStream::from(socket));
    }
}

#[cfg(unix)]
fn wait_unix_connect(
    socket: &socket2::Socket,
    deadline: std::time::Instant,
) -> std::io::Result<()> {
    use std::{io, os::fd::AsRawFd, time::Instant};
    let mut descriptor = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let millis = i32::try_from(remaining.as_millis().max(1)).unwrap_or(i32::MAX);
        // SAFETY: descriptor points to one initialized pollfd; socket remains
        // live for the complete poll and the timeout is a positive integer.
        let result = unsafe { libc::poll(&raw mut descriptor, 1, millis) };
        if result == 0 {
            continue;
        }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if let Some(error) = socket.take_error()? {
            return Err(error);
        }
        // A writable/hung-up descriptor alone does not establish a connection.
        socket.peer_addr()?;
        return Ok(());
    }
}

#[cfg(unix)]
mod unix_imp {
    use futures::TryFutureExt;

    use super::{Acceptor, Connection, Future, SocketAddr};

    impl Acceptor for tokio::net::UnixListener {
        type Socket = tokio::net::UnixStream;

        #[inline]
        fn accept(&self) -> impl Future<Output = tokio::io::Result<Self::Socket>> + Send {
            Self::accept(self).and_then(|(s, _)| futures::future::ok(s))
        }

        #[cfg(target_os = "linux")]
        fn unix_stream(socket: &Self::Socket) -> Option<&tokio::net::UnixStream> {
            Some(socket)
        }

        #[inline]
        fn local_addr(&self) -> tokio::io::Result<Option<SocketAddr>> {
            let addr = Self::local_addr(self)?;
            if let Some(p) = addr.as_pathname() {
                return Ok(Some(SocketAddr::Unix(p.to_path_buf())));
            }
            // TODO: support get addr from abstract socket.
            // tokio::net::SocketAddr needs to support `as_abstract_name`.
            // #[cfg(any(target_os = "linux", target_os = "android"))]
            // if let Some(p) = addr.0.as_abstract_name() {
            //     return Ok(SocketAddr::UnixAbstract(p.to_vec()));
            // }
            Ok(None)
        }
    }

    impl_connection!(std::os::unix::net::UnixStream);
}

#[cfg(all(test, target_os = "linux"))]
mod connect_tests {
    use super::*;
    use std::{io, os::unix::ffi::OsStringExt, sync::mpsc, time::Duration};

    #[test]
    fn full_unix_backlog_times_out_then_recovers() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("socket");
        let name = uuid::Uuid::new_v4().as_simple().to_string().into_bytes();
        let abstract_path = std::ffi::OsString::from_vec([&[0], name.as_slice()].concat());
        for (addr, endpoint) in [
            (
                SocketAddr::Unix(path.clone()),
                socket2::SockAddr::unix(path)?,
            ),
            (
                SocketAddr::UnixAbstract(name),
                socket2::SockAddr::unix(abstract_path)?,
            ),
        ] {
            let listener =
                socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
            listener.bind(&endpoint)?;
            listener.listen(0)?;
            let first = connect(&addr, Duration::from_secs(1))?;
            let (send, receive) = mpsc::channel();
            let addr = std::sync::Arc::new(addr);
            let caller = std::sync::Arc::clone(&addr);
            let thread = std::thread::spawn(move || {
                let _ = send.send(connect(&caller, Duration::from_millis(50)).map(drop));
            });
            let outcome = receive.recv_timeout(Duration::from_secs(2));
            // Always release the backlog, including if a regression blocked
            // the caller in connect(2), so the test cannot strand a thread.
            let (accepted, _) = listener.accept()?;
            thread
                .join()
                .map_err(|_| anyhow::anyhow!("connect thread panicked"))?;
            assert_eq!(outcome?.unwrap_err().kind(), io::ErrorKind::TimedOut);
            let next = connect(&addr, Duration::from_secs(1))?;
            let (next_accepted, _) = listener.accept()?;
            drop((first, accepted, next, next_accepted));
        }
        Ok(())
    }
}
