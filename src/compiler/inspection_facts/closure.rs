//! Identity for the exact closed, source-free invocation. A release mount's
//! device/inode changes after its last Cargo lease closes; its authenticated
//! content tree and logical path do not. Mutable host libraries are different:
//! resolve the current loader selection; do not identify them by release alone.
use super::{ambient_override, rust, verbose};
use crate::{
    build_runtime::{ContentId, FileVersion},
    compiler::dynamic_dependencies::ElfLoader,
    protocol::Compile,
    server::shared::installations::VerifiedRoot,
};
use anyhow::Result;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
};

fn stable_locale(environment: &[(OsString, OsString)]) -> bool {
    let get = |key: &str| {
        environment
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_os_str())
            .filter(|v| !v.is_empty())
    };
    let plain = |value: &OsStr| matches!(value.to_str(), Some("C" | "POSIX"));
    get("LC_ALL").map_or_else(
        || {
            environment.iter().all(|(k, v)| {
                !(k == "LANG" || k.as_encoded_bytes().starts_with(b"LC_"))
                    || v.is_empty()
                    || plain(v)
            })
        },
        plain,
    )
}

type LocaleFiles = BTreeMap<PathBuf, Option<FileVersion>>;

fn locale_files(environment: &[(OsString, OsString)]) -> Option<LocaleFiles> {
    let get = |key: &str| {
        environment
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_os_str())
            .filter(|v| !v.is_empty())
    };
    let mut files = LocaleFiles::new();
    if stable_locale(environment) {
        return Some(files);
    }
    // The managed launcher uses C.UTF-8. Do not equate it with C or discard
    // locale data: on glibc the portable UTF-8 locale can be installed
    // individually or in the system locale archive.
    let supported = |v: &OsStr| matches!(v.to_str(), Some("C" | "POSIX" | "C.UTF-8" | "C.utf8"));
    if [
        "LOCPATH",
        "LOCALE_ARCHIVE",
        "GCONV_PATH",
        "LANGUAGE",
        "NLSPATH",
    ]
    .iter()
    .any(|k| get(k).is_some())
        || get("LC_ALL").map_or_else(
            || {
                environment.iter().any(|(k, v)| {
                    !v.is_empty()
                        && (k == "LANG" || k.as_encoded_bytes().starts_with(b"LC_"))
                        && !supported(v)
                })
            },
            |v| !supported(v),
        )
    {
        return None;
    }
    let mut paths = vec![
        PathBuf::from("/usr/lib/locale/locale-archive"),
        PathBuf::from("/usr/share/locale/locale.alias"),
    ];
    for dir in ["C.UTF-8", "C.utf8", "C"] {
        let root = Path::new("/usr/lib/locale").join(dir);
        match root.metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                files.insert(root, None);
                continue;
            }
            Ok(stat) if stat.is_dir() => {}
            _ => return None,
        }
        for name in [
            "LC_ADDRESS",
            "LC_COLLATE",
            "LC_CTYPE",
            "LC_IDENTIFICATION",
            "LC_MEASUREMENT",
            "LC_MESSAGES/SYS_LC_MESSAGES",
            "LC_MONETARY",
            "LC_NAME",
            "LC_NUMERIC",
            "LC_PAPER",
            "LC_TELEPHONE",
            "LC_TIME",
        ] {
            paths.push(root.join(name));
        }
    }
    for path in paths {
        let ver = match path.metadata() {
            Ok(_) => Some(outside_version(&path)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        files.insert(path, ver);
    }
    Some(files)
}

/// Do not coalesce commands that can discover custom target files or external
/// compiler extensions. Successful standard queries never execute a linker.
fn identifiable(request: &Compile, root: &VerifiedRoot) -> bool {
    (verbose(request)
        || rust::closed_query(
            &request.args,
            |name| root.proof.index.targets.contains(name),
            Some(false),
        ))
        && request.env_vars.iter().all(|(k, v)| {
            !ambient_override(k, v)
                && (v.is_empty()
                    || (!k.as_encoded_bytes().starts_with(b"RUSTC_")
                        || matches!(
                            k.to_str(),
                            Some("RUSTC_BOOTSTRAP" | "RUSTC_WRAPPER" | "RUSTC_WORKSPACE_WRAPPER")
                        )))
        })
}

fn outside_version(path: &Path) -> Option<FileVersion> {
    let stat = path.metadata().ok()?;
    let version = FileVersion::from(&stat);
    (stat.is_file() && stat.uid() == 0 && stat.mode() & 0o022 == 0 && version.is_mature())
        .then_some(version)
}

pub(super) struct Identity<'a> {
    pub(super) id: ContentId,
    root: &'a VerifiedRoot,
    host: HostLoader<'a>,
}

impl<'a> Identity<'a> {
    pub(super) fn select(request: &'a Compile, root: &'a VerifiedRoot) -> Option<Self> {
        if !identifiable(request, root) {
            return None;
        }
        let host = HostLoader { request, root };
        let id = match host.identity() {
            Ok(id) => id,
            Err(error) => {
                debug!("pinned Cargo compiler fact loader not proved: {error:#}");
                None
            }
        };
        id.map(|id| Self { id, root, host })
    }

    pub(super) fn current(&self) -> bool {
        self.root.validate().is_ok() && self.host.identity().ok().flatten() == Some(self.id)
    }
}

struct HostLoader<'a> {
    request: &'a Compile,
    root: &'a VerifiedRoot,
}

impl HostLoader<'_> {
    fn identity(&self) -> Result<Option<ContentId>> {
        // Preloaded constructors can change an otherwise closed invocation.
        // On ordinary hosts do not retain a query in that environment.
        if !std::fs::symlink_metadata("/etc/ld.so.preload")
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(None);
        }
        let Some(locale) = locale_files(&self.request.env_vars) else {
            return Ok(None);
        };
        let cwd = Path::new(&self.request.cwd);
        let loader = ElfLoader::open(self.request.exe.clone().into(), cwd)?;
        if let Some(interpreter) = &loader.interpreter
            && !interpreter.canonicalize().is_ok_and(|p| {
                ["/usr/lib", "/usr/lib64", "/lib", "/lib64"]
                    .iter()
                    .any(|d| p.starts_with(d))
                    && outside_version(&p).is_some()
            })
        {
            return Ok(None);
        }
        let env = self
            .request
            .env_vars
            .iter()
            .cloned()
            .collect::<BTreeMap<_, _>>();
        // Executes the selected interpreter's --list, never rustc. Check
        // actual selection again for every host read and before publication;
        // no assumptions about /etc/ld.so.cache or negative search lookups.
        let mut files = BTreeMap::<Vec<u8>, (PathBuf, Option<FileVersion>)>::new();
        for (name, path) in loader.resolve(&env, cwd, true)? {
            let path = path.canonicalize()?;
            let version = if path.starts_with(self.root.path()) {
                None // complete, unobscured and pinned by this request's lease
            } else {
                if !["/usr/lib", "/usr/lib64", "/lib", "/lib64"]
                    .iter()
                    .any(|dir| path.starts_with(dir))
                {
                    return Ok(None);
                }
                let Some(version) = outside_version(&path) else {
                    return Ok(None);
                };
                Some(version)
            };
            files.insert(name, (path, version));
        }
        let id = sccache_binary_codec::encoding().digest(
            b"sccache-pinned-cargo-inspection-loader-v1",
            &(self.root.proof.index.tree, files, locale),
        )?;
        Ok(Some(ContentId(id)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inspection_fact_host_locale_requires_stable_effective_selection() {
        let vars = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v)))
                .collect::<Vec<_>>()
        };
        assert!(stable_locale(&vars(&[("LANG", "custom"), ("LC_ALL", "C")])));
        assert!(!stable_locale(&vars(&[("LC_MESSAGES", "custom")])));
        assert!(stable_locale(&vars(&[("LANG", "POSIX")])));
        assert!(locale_files(&vars(&[("LC_ALL", "de_DE.UTF-8")])).is_none());
        assert!(locale_files(&vars(&[("LANG", "C.UTF-8"), ("LOCPATH", "/tmp/user")])).is_none());
    }

    #[test]
    fn inspection_fact_mutable_external_file_is_not_a_stable_loader() -> Result<()> {
        let temp = tempfile::NamedTempFile::new()?;
        assert!(outside_version(temp.path()).is_none());
        Ok(())
    }
}
