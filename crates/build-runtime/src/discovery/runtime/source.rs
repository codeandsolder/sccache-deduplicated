//! Attribute exact loader operands to an explicitly admitted compiler image.
use crate::{
    BuildPath,
    runtime_receipt::{
        LookupKind, ObservedPath, RuntimeObservation,
        source_protocol::{
            ANALYSIS_COMPLETE, ANALYZED_SOURCE, COMPILATION_COMPLETE, END_SOURCE_ACCESS,
            STARTUP_BEGIN, STARTUP_END, SourceAccess,
        },
    },
};
use anyhow::{Context, Result, ensure};
use nix::unistd::Pid;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Default)]
pub(super) struct SourceScopes {
    driver: Option<BuildPath>,
    primary: Option<Pid>,
    active: BTreeMap<Pid, (PathBuf, SourceAccess)>,
    startup: Option<Pid>,
    startup_seen: bool,
}

impl SourceScopes {
    pub(super) fn authorize(&mut self, driver: BuildPath) -> Result<()> {
        ensure!(
            self.driver.is_none(),
            "source provenance already authorized"
        );
        self.driver = Some(driver);
        Ok(())
    }

    pub(super) const fn authorized(&self) -> bool {
        self.driver.is_some()
    }

    pub(super) const fn bind_primary(&mut self, pid: Pid) {
        if self.driver.is_some() && self.primary.is_none() {
            self.primary = Some(pid);
        }
    }

    pub(super) fn qualified(&self, pid: Pid, ip: u64) -> Result<bool> {
        let Some(driver) = &self.driver else {
            return Ok(false);
        };
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let status = fs::read_to_string(proc.join("status"))?;
        let tgid = status
            .lines()
            .find_map(|line| line.strip_prefix("Tgid:"))
            .context("missing task thread group")?
            .trim()
            .parse::<i32>()?;
        if self.primary != Some(Pid::from_raw(tgid)) {
            return Ok(false);
        }
        let admitted = proc
            .join("root")
            .join(std::ffi::OsStr::from_bytes(&driver.as_bytes()[1..]));
        let expected = fs::metadata(admitted)?;
        let actual = fs::metadata(proc.join("exe"))?;
        if expected.dev() != actual.dev() || expected.ino() != actual.ino() {
            return Ok(false);
        }
        // The marker is an inline syscall in the driver executable.
        // Match the instruction mapping to its kernel identity, not its
        // display pathname. No marker in a proc-macro DSO is accepted.
        let maps = fs::read(proc.join("maps"))?;
        Ok(maps
            .split(|&byte| byte == b'\n')
            .any(|line| mapping_contains(line, ip, &actual)))
    }

    pub(super) fn marker(
        &mut self,
        pid: Pid,
        operation: u64,
        path: &[u8],
    ) -> Result<Option<RuntimeObservation>> {
        if operation == STARTUP_BEGIN {
            ensure!(
                !self.startup_seen && self.active.is_empty(),
                "duplicate or nested compiler startup"
            );
            self.startup_seen = true;
            self.startup = Some(pid);
            return Ok(Some(RuntimeObservation::SourceStartupBegin {
                cwd: ObservedPath::new(path.to_vec())?,
            }));
        }
        if operation == STARTUP_END {
            ensure!(
                self.startup.take() == Some(pid),
                "unpaired compiler startup end"
            );
            return Ok(Some(RuntimeObservation::SourceStartupEnd {
                virtual_sysroot: (!path.is_empty())
                    .then(|| ObservedPath::new(path.to_vec()))
                    .transpose()?,
            }));
        }
        if matches!(
            operation,
            ANALYZED_SOURCE | ANALYSIS_COMPLETE | COMPILATION_COMPLETE
        ) {
            ensure!(
                !self.active.contains_key(&pid),
                "analysis marker inside source scope"
            );
            return Ok(Some(match operation {
                ANALYZED_SOURCE => RuntimeObservation::AnalyzedSource {
                    path: ObservedPath::new(path.to_vec())?,
                },
                ANALYSIS_COMPLETE | COMPILATION_COMPLETE => {
                    ensure!(path.is_empty(), "unexpected completion marker operand");
                    if operation == ANALYSIS_COMPLETE {
                        RuntimeObservation::AnalysisComplete
                    } else {
                        RuntimeObservation::CompilationComplete
                    }
                }
                _ => unreachable!(),
            }));
        }
        if operation == END_SOURCE_ACCESS {
            ensure!(
                path.is_empty() && self.active.remove(&pid).is_some(),
                "unpaired source scope end"
            );
            return Ok(None);
        }
        let access = SourceAccess::decode(operation).context("unknown compiler source access")?;
        ensure!(
            access != SourceAccess::Startup && self.startup.is_none(),
            "invalid compiler loader scope during startup"
        );
        ensure!(
            !path.is_empty() && !path.contains(&0),
            "invalid source operand"
        );
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(path));
        let path = if path.is_absolute() {
            path
        } else {
            fs::read_link(format!("/proc/{pid}/cwd"))?.join(path)
        };
        ensure!(
            !self.active.contains_key(&pid),
            "nested compiler source scope"
        );
        self.active.insert(pid, (path, access));
        Ok(None)
    }

    pub(super) fn access(&self, pid: Pid, path: &Path, kind: &LookupKind) -> Option<SourceAccess> {
        if self.startup == Some(pid) {
            return matches!(
                kind,
                LookupKind::Metadata { .. } | LookupKind::Readlink { .. }
            )
            .then_some(SourceAccess::Startup);
        }
        let (operand, access) = self.active.get(&pid)?;
        if path.as_os_str().as_bytes() != operand.as_os_str().as_bytes() {
            return None;
        }
        match kind {
            LookupKind::Metadata { .. } | LookupKind::Access { .. } => Some(*access),
            LookupKind::Open { flags, .. }
                if *access != SourceAccess::Exists && !super::super::writable_open(*flags) =>
            {
                Some(*access)
            }
            _ => None,
        }
    }

    pub(super) fn task_ended(&mut self, pid: Pid) -> Result<()> {
        if self.startup == Some(pid) {
            self.startup = None;
        }
        ensure!(
            self.active.remove(&pid).is_none(),
            "compiler source scope interrupted"
        );
        Ok(())
    }
}

fn mapping_contains(line: &[u8], ip: u64, image: &fs::Metadata) -> bool {
    let parse = || -> Option<bool> {
        let mut fields = line
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        let range = std::str::from_utf8(fields.next()?).ok()?;
        let (start, end) = range.split_once('-')?;
        let (start, end) = (
            u64::from_str_radix(start, 16).ok()?,
            u64::from_str_radix(end, 16).ok()?,
        );
        let permissions = fields.next()?;
        let _offset = fields.next()?;
        let device = std::str::from_utf8(fields.next()?).ok()?;
        let (major, minor) = device.split_once(':')?;
        let inode: u64 = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
        Some(
            start <= ip
                && ip < end
                && permissions.get(2) == Some(&b'x')
                && inode == image.ino()
                && u32::from_str_radix(major, 16).ok()? == libc::major(image.dev())
                && u32::from_str_radix(minor, 16).ok()? == libc::minor(image.dev()),
        )
    };
    parse().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn startup_scope_does_not_attribute_other_threads_or_later_accesses() -> Result<()> {
        let mut scopes = SourceScopes::default();
        let pid = Pid::from_raw(1);
        let other = Pid::from_raw(2);
        let path = Path::new("/rust/lib/rustlib/rustc-src/rust/compiler/rustc/src/main.rs");
        let stat = LookupKind::Metadata { flags: 0, mask: 0 };
        scopes.marker(pid, STARTUP_BEGIN, b"/src")?;
        assert_eq!(scopes.access(pid, path, &stat), Some(SourceAccess::Startup));
        assert_eq!(scopes.access(other, path, &stat), None);
        assert_eq!(
            scopes.access(
                pid,
                path,
                &LookupKind::Open {
                    flags: libc::O_RDONLY as u64,
                    resolve: 0,
                    boundary: None,
                    absolute_operand: true,
                }
            ),
            None
        );
        scopes.marker(pid, STARTUP_END, b"/rust")?;
        assert_eq!(scopes.access(pid, path, &stat), None);
        Ok(())
    }

    #[test]
    fn only_exact_thread_and_operand_get_source_role() -> Result<()> {
        let mut scopes = SourceScopes::default();
        let pid = Pid::from_raw(1);
        let other = Pid::from_raw(2);
        let path = Path::new("/src/lib.rs");
        let lookup = LookupKind::Metadata { flags: 0, mask: 0 };
        scopes.marker(pid, SourceAccess::Text as u64, b"/src/lib.rs")?;
        assert_eq!(scopes.access(pid, path, &lookup), Some(SourceAccess::Text));
        assert_eq!(scopes.access(other, path, &lookup), None);
        assert_eq!(
            scopes.access(pid, Path::new("/src/other.rs"), &lookup),
            None
        );
        assert_eq!(
            scopes.access(
                pid,
                path,
                &LookupKind::Open {
                    flags: libc::O_WRONLY as u64,
                    resolve: 0,
                    boundary: None,
                    absolute_operand: true
                }
            ),
            None
        );
        assert!(
            scopes
                .marker(pid, SourceAccess::Binary as u64, b"/src/other.rs")
                .is_err()
        );
        scopes.marker(pid, END_SOURCE_ACCESS, b"")?;
        assert_eq!(scopes.access(pid, path, &lookup), None);
        assert!(scopes.marker(pid, END_SOURCE_ACCESS, b"").is_err());
        Ok(())
    }
}
