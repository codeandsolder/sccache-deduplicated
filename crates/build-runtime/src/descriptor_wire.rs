//! Bounded ancillary descriptor transport for authenticated private executors.
use anyhow::{Result, ensure};
use rustix::io::Errno;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use std::{
    fs::File,
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::AsFd,
};

/// Maximum descriptors in one authenticated ancillary message.
pub const MAX_DESCRIPTOR_BATCH: usize = 64;

/// Whether a private transport waits for an ancillary message.
#[derive(Clone, Copy)]
pub enum Mode {
    Blocking,
    Nonblocking,
}

/// Send open descriptors and their nonempty correlation marker.
/// # Errors
/// Returns an error if the batch is invalid or the kernel rejects the message.
pub fn send(socket: impl AsFd, marker: &[u8], files: &[impl AsFd], mode: Mode) -> Result<()> {
    let flags = match mode {
        Mode::Blocking => SendFlags::empty(),
        Mode::Nonblocking => SendFlags::DONTWAIT,
    };
    ensure!(
        !marker.is_empty() && !files.is_empty() && files.len() <= MAX_DESCRIPTOR_BATCH,
        "invalid descriptor batch size"
    );
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_DESCRIPTOR_BATCH))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let descriptors = files.iter().map(|file| file.as_fd()).collect::<Vec<_>>();
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&descriptors)),
        "descriptor control buffer full"
    );
    let sent = loop {
        match sendmsg(
            &socket,
            &[IoSlice::new(marker)],
            &mut control,
            flags | SendFlags::NOSIGNAL,
        ) {
            Err(Errno::INTR) => {}
            result => break result?,
        }
    };
    ensure!(sent == marker.len(), "incomplete descriptor message");
    Ok(())
}

/// Receive a bounded message, atomically marking received descriptors CLOEXEC.
/// # Errors
/// Returns an error for truncated or unexpected ancillary data, or socket errors.
pub fn receive(socket: impl AsFd, marker: &mut [u8], mode: Mode) -> Result<(usize, Vec<File>)> {
    let flags = match mode {
        Mode::Blocking => RecvFlags::empty(),
        Mode::Nonblocking => RecvFlags::DONTWAIT,
    };
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_DESCRIPTOR_BATCH))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = loop {
        match recvmsg(
            &socket,
            &mut [IoSliceMut::new(marker)],
            &mut control,
            flags | RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(Errno::INTR) => {}
            result => break result?,
        }
    };
    let mut files = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(descriptors) = message {
            files.extend(descriptors.map(File::from));
        } else {
            anyhow::bail!("unexpected descriptor control message");
        }
    }
    ensure!(
        !msg.flags
            .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC),
        "truncated descriptor message"
    );
    Ok((msg.bytes, files))
}
