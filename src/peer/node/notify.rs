//! systemd's standard readiness protocol; no second process or service socket.
use anyhow::{Result, ensure};
use std::{
    ffi::OsStr,
    os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    },
    path::Path,
};

fn send(socket: &OsStr) -> Result<()> {
    let address = if let Some(name) = socket.as_bytes().strip_prefix(b"@") {
        SocketAddr::from_abstract_name(name)?
    } else {
        SocketAddr::from_pathname(Path::new(socket))?
    };
    let message = b"READY=1\nSTATUS=Node capabilities ready";
    ensure!(
        UnixDatagram::unbound()?.send_to_addr(message, &address)? == message.len(),
        "incomplete systemd readiness notification"
    );
    Ok(())
}

pub(super) fn ready() -> Result<()> {
    if let Some(socket) = std::env::var_os("NOTIFY_SOCKET") {
        send(&socket)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn readiness_notification_arrives_at_service_manager() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("notify");
        let listener = UnixDatagram::bind(&path)?;
        listener.set_read_timeout(Some(Duration::from_secs(2)))?;
        send(path.as_os_str())?;
        let mut bytes = [0; 128];
        let count = listener.recv(&mut bytes)?;
        assert!(
            std::str::from_utf8(&bytes[..count])?
                .lines()
                .any(|line| line == "READY=1")
        );
        Ok(())
    }
}
