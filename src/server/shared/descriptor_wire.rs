//! Bounded ancillary descriptor transport for authenticated private executors.
use crate::build_runtime::MAX_DESCRIPTOR_DIGEST_BATCH;
use anyhow::{Result, ensure};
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

pub fn send(socket: impl AsFd, marker: &[u8], files: &[&File], flags: SendFlags) -> Result<()> {
    ensure!(
        !marker.is_empty() && !files.is_empty() && files.len() <= MAX_DESCRIPTOR_DIGEST_BATCH,
        "invalid descriptor batch size"
    );
    let mut space =
        [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_DESCRIPTOR_DIGEST_BATCH))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let descriptors = files.iter().map(|file| file.as_fd()).collect::<Vec<_>>();
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&descriptors)),
        "descriptor control buffer full"
    );
    ensure!(
        sendmsg(
            socket,
            &[IoSlice::new(marker)],
            &mut control,
            flags | SendFlags::NOSIGNAL
        )? == marker.len(),
        "incomplete descriptor message"
    );
    Ok(())
}

pub fn receive(
    socket: impl AsFd,
    marker: &mut [u8],
    flags: RecvFlags,
) -> Result<(usize, Vec<File>)> {
    let mut space =
        [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_DESCRIPTOR_DIGEST_BATCH))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = recvmsg(
        socket,
        &mut [IoSliceMut::new(marker)],
        &mut control,
        flags | RecvFlags::CMSG_CLOEXEC,
    )?;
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
