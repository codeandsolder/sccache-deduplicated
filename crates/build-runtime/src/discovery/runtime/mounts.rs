//! Resolve worker mount IDs into admitted namespace coordinates. Raw IDs
//! are routing indices only, scoped to a pinned mount namespace.
use crate::BuildPath;
use anyhow::{Context, Result, ensure};
use nix::unistd::Pid;
use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::PathBuf,
};

#[derive(Default)]
pub(super) struct MountNumbers {
    namespaces: BTreeMap<(u64, u64), Namespace>,
}

struct Namespace {
    // Pin the mount namespace, so a recycled kernel ID never selects an
    // earlier continuation's mount table.
    _pin: File,
    ordinary: BTreeMap<u64, BuildPath>,
    unique: Option<BTreeMap<u64, BuildPath>>,
}

impl MountNumbers {
    pub(super) fn resolve(&mut self, pid: Pid, raw: u64, unique: bool) -> Result<&BuildPath> {
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let pin_path = proc.join("ns/mnt");
        let metadata = fs::metadata(&pin_path)?;
        let key = (metadata.dev(), metadata.ino());
        let namespace = match self.namespaces.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let pin = File::open(pin_path)?;
                let pinned = pin.metadata()?;
                ensure!(
                    (pinned.dev(), pinned.ino()) == key,
                    "mount namespace changed while stopped"
                );
                let ordinary = parse_mountinfo(&fs::read(proc.join("mountinfo"))?)?;
                entry.insert(Namespace {
                    _pin: pin,
                    ordinary,
                    unique: None,
                })
            }
        };
        if unique && namespace.unique.is_none() {
            namespace.unique = Some(unique_mounts(&proc, &namespace.ordinary)?);
        }
        let table = if unique {
            namespace
                .unique
                .as_ref()
                .context("missing unique mount table")?
        } else {
            &namespace.ordinary
        };
        table
            .get(&raw)
            .with_context(|| format!("unrecognized mount ID in admitted namespace: {raw}"))
    }
}

fn parse_mountinfo(bytes: &[u8]) -> Result<BTreeMap<u64, BuildPath>> {
    bytes
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let mut fields = line.split(|&byte| byte == b' ');
            let id =
                std::str::from_utf8(fields.next().context("missing mount ID")?)?.parse::<u64>()?;
            let path = fields.nth(3).context("missing mountpoint")?;
            Ok((id, BuildPath::new(unescape_mountpoint(path)?)?))
        })
        .collect()
}

fn unescape_mountpoint(path: &[u8]) -> Result<Vec<u8>> {
    let mut result = Vec::with_capacity(path.len());
    let mut bytes = path.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            result.push(byte);
            continue;
        }
        let digits = [
            bytes.next().context("truncated mount escape")?,
            bytes.next().context("truncated mount escape")?,
            bytes.next().context("truncated mount escape")?,
        ];
        result.push(match &digits {
            b"040" => b' ',
            b"011" => b'\t',
            b"012" => b'\n',
            b"134" => b'\\',
            _ => anyhow::bail!("invalid mount escape"),
        });
    }
    Ok(result)
}

fn unique_mounts(
    proc: &std::path::Path,
    ordinary: &BTreeMap<u64, BuildPath>,
) -> Result<BTreeMap<u64, BuildPath>> {
    let mut unique = BTreeMap::new();
    let root = proc.join("root");
    for point in ordinary.values() {
        let physical = root.join(std::ffi::OsStr::from_bytes(&point.as_bytes()[1..]));
        // A hidden or inaccessible covered mount cannot be the backing
        // mount of a newly opened admitted inode. Query the visible mount.
        let Ok(attr) = statx(
            CWD,
            &physical,
            AtFlags::empty(),
            StatxFlags::from_bits_retain(libc::STATX_MNT_ID_UNIQUE),
        ) else {
            continue;
        };
        if attr.stx_mask & libc::STATX_MNT_ID_UNIQUE != 0 {
            if let Some(previous) = unique.insert(attr.stx_mnt_id, point.clone()) {
                ensure!(
                    previous == *point,
                    "different mountpoints share a unique mount ID"
                );
            }
        }
    }
    Ok(unique)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mountinfo_preserves_byte_coordinates() -> Result<()> {
        let parsed = parse_mountinfo(b"32 28 0:27 / / rw - fuse root rw\n44 32 0:27 /sub /with\\040space\\134slash ro - fuse root rw\n")?;
        assert_eq!(parsed[&32].as_bytes(), b"/");
        assert_eq!(parsed[&44].as_bytes(), b"/with space\\slash");
        Ok(())
    }
}
