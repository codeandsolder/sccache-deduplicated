//! Package a previously qualified native Clippy bundle as a Rust installer
//! component.
//!
//! The archive is bound to the exact official compiler archive,
//! not to a mutable channel or the installed Rustup inventory.
use super::{Channel, read_metadata};
use crate::{
    build_runtime::{PackageCompression, PackageIdentity, sha256_hex},
    dist::native::PackageLocator,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, Write},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
};

fn open(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "bundle member must be a regular file"
    );
    Ok(file)
}

fn sha256(reader: impl Read) -> Result<[u8; 32]> {
    let mut reader = BufReader::new(reader);
    let mut digest = Sha256::new();
    loop {
        let bytes = reader.fill_buf()?;
        if bytes.is_empty() {
            break;
        }
        digest.update(bytes);
        let len = bytes.len();
        reader.consume(len);
    }
    Ok(digest.finalize().into())
}

fn receipt_field<'a>(receipt: &'a str, prefix: &str) -> Result<&'a str> {
    let mut fields = receipt.lines().filter_map(|line| line.strip_prefix(prefix));
    let value = fields
        .next()
        .with_context(|| format!("missing bundle receipt field {prefix}"))?;
    ensure!(
        !value.is_empty() && fields.next().is_none(),
        "ambiguous bundle receipt field {prefix}"
    );
    Ok(value)
}

fn verified_receipt(bundle: &Path) -> Result<(String, [u8; 32])> {
    let sums = sccache_bounded_io::read_file(open(&bundle.join("SHA256SUMS"))?, 4096)?;
    let mut lines = std::str::from_utf8(&sums)?.lines();
    let mut expected = BTreeMap::new();
    for name in ["clippy-driver", "elf.txt", "build.txt"] {
        let line = lines.next().context("missing bundle checksum")?;
        let (hash, file) = line
            .split_once("  ")
            .context("invalid bundle checksum line")?;
        ensure!(file == name, "unexpected bundle checksum member");
        let digest = PackageIdentity::from_sha256_hex(hash, PackageCompression::Tar)?.sha256;
        expected.insert(name, digest);
    }
    ensure!(lines.next().is_none(), "unexpected bundle checksum");
    let elf = sccache_bounded_io::read_file(open(&bundle.join("elf.txt"))?, 1024 * 1024)?;
    ensure!(
        sha256(elf.as_slice())? == expected["elf.txt"],
        "bundle ELF receipt checksum mismatch"
    );
    let receipt = sccache_bounded_io::read_file(open(&bundle.join("build.txt"))?, 1024 * 1024)?;
    ensure!(
        sha256(receipt.as_slice())? == expected["build.txt"],
        "bundle build receipt checksum mismatch"
    );
    Ok((String::from_utf8(receipt)?, expected["clippy-driver"]))
}

fn compiler_archive(channel: &Channel, receipt: &str) -> Result<PackageIdentity> {
    ensure!(
        channel.version == "2",
        "unsupported Rust release metadata version"
    );
    let rustc = channel
        .pkg
        .get("rustc")
        .context("release has no compiler package")?;
    let host = receipt_field(receipt, "host: ")?;
    let revision = receipt_field(receipt, "rust_revision=")?;
    let commit = receipt_field(receipt, "commit-hash: ")?;
    let short = rustc
        .version
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.strip_prefix('('))
        .context("release compiler commit missing")?;
    ensure!(
        revision.len() == 40
            && revision.bytes().all(|byte| byte.is_ascii_hexdigit())
            && revision == commit
            && commit.starts_with(short)
            && receipt_field(receipt, "rustc ")? == rustc.version,
        "bundle compiler revision or version differs from release manifest"
    );
    Ok(rustc
        .target
        .get(host)
        .context("bundle host absent from Rust release")?
        .locator()?
        .identity)
}

fn append(
    archive: &mut tar::Builder<impl Write>,
    path: &str,
    mode: u32,
    length: u64,
    reader: impl Read,
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_mode(mode);
    header.set_size(length);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    archive.append_data(&mut header, path, reader)?;
    Ok(())
}

struct HashReader<R> {
    input: R,
    digest: Sha256,
}

impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let read = self.input.read(bytes)?;
        self.digest.update(&bytes[..read]);
        Ok(read)
    }
}

fn write_archive(output: &mut File, driver: File, expected: [u8; 32]) -> Result<()> {
    let encoder = zstd::stream::write::Encoder::new(output, 3)?;
    let mut archive = tar::Builder::new(encoder);
    for (path, data) in [
        ("native-clippy/rust-installer-version", "3\n"),
        ("native-clippy/components", "sccache-clippy-driver\n"),
        (
            "native-clippy/sccache-clippy-driver/manifest.in",
            "file:bin/sccache-clippy-driver\n",
        ),
    ] {
        append(
            &mut archive,
            path,
            0o644,
            data.len() as u64,
            data.as_bytes(),
        )?;
    }
    let size = driver.metadata()?.len();
    ensure!(size > 0, "empty native Clippy binary");
    let mut reader = HashReader {
        input: driver,
        digest: Sha256::new(),
    };
    append(
        &mut archive,
        "native-clippy/sccache-clippy-driver/bin/sccache-clippy-driver",
        0o755,
        size,
        &mut reader,
    )?;
    let actual: [u8; 32] = reader.digest.finalize().into();
    ensure!(actual == expected, "native Clippy binary checksum mismatch");
    archive.into_inner()?.finish()?;
    Ok(())
}

/// Package a qualified companion and print its exact catalog registration.
/// No compiler or installer executable participates in packaging.
///
/// # Errors
/// Invalid bundle, compiler release mismatch, archive I/O or catalog serialization.
pub fn package(
    bundle: &Path,
    manifest: &Path,
    output: &Path,
    upstream: &str,
    path: &str,
) -> Result<()> {
    let (receipt, expected) = verified_receipt(bundle)?;
    let channel: Channel = toml::from_str(&read_metadata(manifest)?)?;
    let rustc = compiler_archive(&channel, &receipt)?;
    crate::build_runtime::PackageOrigin::validate_parts(upstream, path)?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut archive = tempfile::NamedTempFile::new_in(parent)?;
    write_archive(
        archive.as_file_mut(),
        open(&bundle.join("clippy-driver"))?,
        expected,
    )?;
    archive.as_file_mut().rewind()?;
    let identity = PackageIdentity {
        sha256: sha256(archive.as_file_mut())?,
        compression: PackageCompression::Zstd,
    };
    let locator = PackageLocator {
        identity,
        expected_size: Some(archive.as_file().metadata()?.len()),
        upstream: upstream.into(),
        path: path.into(),
    };
    locator.validate()?;
    let catalog = BTreeMap::from([(
        rustc.checksum_hex(),
        BTreeMap::from([
            ("sha256", sha256_hex(&locator.identity.sha256)),
            ("compression", "zstd".to_owned()),
            ("upstream", locator.upstream),
            ("path", locator.path),
        ]),
    )]);
    let registration = toml::to_string(&catalog)?;
    archive.persist_noclobber(output)?;
    print!("{registration}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_preserves_driver_and_rejects_mismatched_hash() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("driver");
        let binary = b"qualified driver fixture";
        std::fs::write(&path, binary)?;
        let hash = sha256(binary.as_slice())?;
        let mut output = tempfile::tempfile()?;
        write_archive(&mut output, File::open(&path)?, hash)?;
        output.rewind()?;
        let mut archive = tar::Archive::new(zstd::stream::read::Decoder::new(output)?);
        let mut files = BTreeMap::new();
        for entry in archive.entries()? {
            let mut entry = entry?;
            let name = entry.path()?.into_owned();
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            files.insert(name, bytes);
        }
        assert_eq!(files.len(), 4);
        assert_eq!(
            files
                .get(Path::new(
                    "native-clippy/sccache-clippy-driver/bin/sccache-clippy-driver"
                ))
                .map(Vec::as_slice),
            Some(binary.as_slice())
        );
        assert!(write_archive(&mut tempfile::tempfile()?, File::open(&path)?, [0; 32]).is_err());
        Ok(())
    }
}
