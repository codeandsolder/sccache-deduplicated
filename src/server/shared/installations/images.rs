//! Automatically acquire the immutable filesystem of an admitted runtime image.
use super::{Generation, InstallationSource, Installations, Mounted, identity};
mod compiler_identity;
use crate::build_runtime::{
    CompilerDescriptors, CompilerDriver, NativeStore, TreeEntry, TreeId, TreeLease, TreePath,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

const CATALOG: &str = "/etc/sccache/runtime-environments";
const IMAGE_METADATA: &str = "image";
const TREE_RECORD: &str = "tree";

#[derive(Default)]
pub(super) struct Images {
    generations: Mutex<BTreeMap<Generation, Arc<Mounted>>>,
    provisioning: Mutex<()>,
}

impl Images {
    pub(super) fn get(&self, generation: Generation) -> Result<Option<Arc<Mounted>>> {
        Ok(self
            .generations
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime environment index poisoned"))?
            .get(&generation)
            .cloned())
    }

    pub(super) fn admit(
        &self,
        root: &File,
        generation: Generation,
        store: &NativeStore,
    ) -> Result<Option<Arc<Mounted>>> {
        let Some((directory, image)) = registered_image(root, Path::new(CATALOG))? else {
            return Ok(None);
        };
        // Only cold provisioning serializes. Already admitted environments
        // never wait for an unrelated image import.
        let provisioning = self
            .provisioning
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime environment provisioning lock poisoned"))?;
        if let Some(mounted) = self.get(generation)? {
            return Ok(Some(mounted));
        }
        let (lease, compilers) = acquire(store, &directory, &image)?;
        let compiler_identities = compiler_identity::capture(&image, lease.manifest(), &compilers)?;
        let mounted = Installations::describe(
            InstallationSource::Image {
                _root: root.try_clone()?,
                lease,
            },
            BTreeSet::new(),
            compilers,
            Some(store),
            &compiler_identities,
        )?;
        self.generations
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime environment index poisoned"))?
            .insert(generation, Arc::clone(&mounted));
        drop(provisioning);
        Ok(Some(mounted))
    }
}

fn image_digest(image: &str) -> Result<&str> {
    let digest = image
        .strip_prefix("sha256:")
        .context("expected OCI image digest")?;
    ensure!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid OCI image digest"
    );
    Ok(digest)
}

fn registered_image(root: &File, catalog: &Path) -> Result<Option<(PathBuf, String)>> {
    use rustix::fs::{Mode, OFlags, openat};
    if !super::super::root_owned(&root.metadata()?) {
        return Ok(None);
    }
    let marker = match openat(
        root,
        IMAGE_METADATA,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(marker) => File::from(marker),
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    let metadata = marker.metadata()?;
    if !metadata.is_file() || !super::super::root_owned(&metadata) {
        return Ok(None);
    }
    let bytes = sccache_bounded_io::read_file(marker, 128)?;
    let image = std::str::from_utf8(&bytes)?.trim().to_owned();
    let Ok(digest) = image_digest(&image) else {
        return Ok(None);
    };
    let directory = catalog.join(digest);
    let known = match File::open(&directory) {
        Ok(known) => known,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if identity(root)? != identity(&known)? {
        return Ok(None);
    }
    let (_, marker) = super::super::digests::open_trusted_catalog(&directory.join(IMAGE_METADATA))?;
    ensure!(
        sccache_bounded_io::read_file(marker, 128)? == bytes,
        "registered image changed"
    );
    Ok(Some((directory, image)))
}

fn descriptors(lease: &TreeLease) -> Result<CompilerDescriptors> {
    let Some(TreeEntry::File { blob, .. }) = lease
        .manifest()
        .entries
        .get(crate::build_runtime::COMPILER_METADATA_PATH.as_bytes())
    else {
        anyhow::bail!("runtime environment lacks compiler metadata")
    };
    crate::build_runtime::read_compiler_descriptors(lease.open_decoded(blob.id)?)
}

fn acquire(
    store: &NativeStore,
    directory: &Path,
    image: &str,
) -> Result<(TreeLease, CompilerDescriptors)> {
    let record = directory.join(TREE_RECORD);
    let existing = match fs::read(&record) {
        Ok(bytes) => {
            Some(TreeId(bytes.try_into().map_err(|_| {
                anyhow::anyhow!("invalid runtime tree record")
            })?))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let lease = if let Some(lease) = existing
        .map(|id| store.lookup_tree(id))
        .transpose()?
        .flatten()
    {
        lease
    } else {
        let compilers = compiler_roles(image)?;
        let mut child = image_command(image, SNAPSHOT)
            .stdout(Stdio::piped())
            .spawn()
            .context("start immutable runtime export")?;
        let stdout = child
            .stdout
            .take()
            .context("missing runtime archive stream")?;
        let imported = store.import_runtime_environment(stdout, &compilers, || {
            ensure!(child.wait()?.success(), "runtime filesystem export failed");
            Ok(())
        });
        if imported.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let lease = imported?;
        sccache_atomic_file::replace(&record, sccache_atomic_file::Durability::File, |file| {
            file.write_all(&lease.id().0)?;
            Ok(())
        })?;
        lease
    };
    let compilers = descriptors(&lease)?;
    // The Rust planner can use this release table before compiler admission.
    // The contents also belong to the immutable tree and are not caller data.
    let metadata = directory.join(crate::build_runtime::COMPILER_METADATA_PATH);
    if !metadata.exists() {
        sccache_atomic_file::replace(&metadata, sccache_atomic_file::Durability::File, |file| {
            file.as_file()
                .set_permissions(fs::Permissions::from_mode(0o644))?;
            crate::build_runtime::write_compiler_descriptors(file.as_file_mut(), &compilers)
        })?;
    }
    Ok((lease, compilers))
}

fn image_command(image: &str, script: &str) -> Command {
    let mut command = Command::new("/usr/bin/docker");
    command.args([
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--user=0:0",
        "--entrypoint=/bin/sh",
        image,
        "-ec",
        script,
    ]);
    command
}

// Export static compiler filesystem only, not the caller's account database,
// temporary state, project files or Docker's session-specific mounts.
const SNAPSHOT: &str = r#"
set --
for path in usr bin sbin lib lib64 opt etc; do
    if [ -e "/$path" ] || [ -L "/$path" ]; then set -- "$@" "$path"; fi
done
exec tar -C / --numeric-owner \
    --exclude=etc/passwd --exclude=etc/passwd- \
    --exclude=etc/group --exclude=etc/group- \
    --exclude=etc/shadow --exclude=etc/shadow- \
    --exclude=etc/gshadow --exclude=etc/gshadow- \
    --exclude=etc/hostname --exclude=etc/hosts --exclude=etc/resolv.conf \
    --exclude=etc/ssl/private --exclude=etc/ssh/ssh_host_*_key --exclude=etc/apt/auth.conf --exclude=etc/apt/auth.conf.d \
    -cf - "$@"
"#;

// Obtain version and driver grammar from the installed package metadata.
// Neither image acquisition nor a compilation request runs a compiler probe.
const COMPILERS: &str = r#"
package_version() {
    target=$(readlink -f "$1")
    owner=$(dpkg-query -S "$target" | sed -n '1s/: .*//p')
    [ -n "$owner" ] || return 1
    version=$(dpkg-query -W -f='${Version}' "$owner")
    version=${version##*:}
    version=${version%%-*}
    version=${version%%+*}
    version=${version%%~*}
    [ -n "$version" ] || return 1
    printf '%s' "$version"
}
for path in /usr/bin/* /usr/local/bin/* /bin/*; do
    [ -x "$path" ] && [ -f "$path" ] || continue
    name=${path##*/}
    case "$name" in
        c89-gcc|c99-gcc) continue ;;
        gcc|gcc-[0-9]*|*-gcc|*-gcc-[0-9]*) role=gcc ;;
        g++|g++-[0-9]*|*-g++|*-g++-[0-9]*) role=g++ ;;
        clang|clang-[0-9]*|*-clang|*-clang-[0-9]*) role=clang ;;
        clang++|clang++-[0-9]*|*-clang++|*-clang++-[0-9]*) role=clang++ ;;
        cc|c++)
            target=$(readlink -f "$path")
            case "${target##*/}:$name" in
                clang*:cc) role=clang ;;
                clang*:c++) role=clang++ ;;
                *:cc) role=gcc ;;
                *:c++) role=g++ ;;
            esac ;;
        *) continue ;;
    esac
    version=$(package_version "$path")
    printf '%s\0%s\0%s\0' "$role" "$path" "$version"
done
# CUDA packages are admitted using their release-owned Debian metadata.
# Include the stable /usr/local/cuda alias and versioned installations.
for directory in /usr/local/cuda /usr/local/cuda-* /usr/lib/nvidia-cuda-toolkit; do
    [ -d "$directory" ] || continue
    for path in "$directory"/bin/nvcc "$directory"/bin/cudafe++ "$directory"/bin/ptxas "$directory"/nvvm/bin/cicc; do
        [ -x "$path" ] && [ -f "$path" ] || continue
        name=${path##*/}
        version=$(package_version "$path")
        case "$name" in
            nvcc) role=nvcc; version="$version|$(package_version /usr/bin/gcc)" ;;
            cudafe++) role=cudafe ;;
            cicc) role=cicc ;;
            ptxas) role=ptxas ;;
        esac
        printf '%s\0%s\0%s\0' "$role" "$path" "$version"
    done
done
for compiler in /opt/sccache-rustup/toolchains/*/bin/rustc; do
    [ -x "$compiler" ] || continue
    root=${compiler%/bin/rustc}
    version=$(awk '/^\[pkg\.rustc\]$/ { selected=1; next } selected && /^\[/ { exit } selected && /^version = / { sub(/^version = "/, ""); sub(/"$/, ""); print; exit }' "$root/lib/rustlib/multirust-channel-manifest.toml")
    [ -n "$version" ]
    host="$(uname -m)-unknown-linux-gnu"
    release=${version%% *}
    verbose=$(printf 'rustc %s\nbinary: rustc\nhost: %s\nrelease: %s\n' "$version" "$host" "$release")
    printf '%s\0%s\0%s\0' rust "$compiler" "$verbose"
    for name in clippy-driver sccache-clippy-driver; do
        path=${compiler%/*}/$name
        [ -x "$path" ] || continue
        role=rust
        [ "$name" != sccache-clippy-driver ] || role=clippy
        printf '%s\0%s\0%s\0' "$role" "$path" "$verbose"
    done
done
"#;

fn compiler_roles(image: &str) -> Result<CompilerDescriptors> {
    let output = image_command(image, COMPILERS).output()?;
    ensure!(
        output.status.success(),
        "runtime compiler metadata query failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    parse_compilers(&output.stdout)
}

fn parse_compilers(bytes: &[u8]) -> Result<CompilerDescriptors> {
    let mut roles = BTreeMap::new();
    let fields = bytes
        .strip_suffix(b"\0")
        .context("incomplete runtime compiler metadata")?
        .split(|&byte| byte == 0)
        .collect::<Vec<_>>();
    ensure!(fields.len() % 3 == 0, "incomplete runtime compiler role");
    for fields in fields.as_chunks::<3>().0 {
        let role = std::str::from_utf8(fields[0])?;
        let path = TreePath::new(
            fields[1]
                .strip_prefix(b"/")
                .context("invalid compiler path")?
                .to_vec(),
        )?;
        let version = std::str::from_utf8(fields[2])?.to_owned();
        let driver = match role {
            "gcc" | "g++" => CompilerDriver::Gcc {
                version,
                cxx: role == "g++",
            },
            "clang" | "clang++" => CompilerDriver::Clang {
                version,
                cxx: role == "clang++",
                apple: false,
            },
            "nvcc" => {
                let (version, host_version) = version
                    .split_once('|')
                    .context("missing CUDA host compiler release metadata")?;
                ensure!(
                    !version.is_empty() && !host_version.is_empty() && !host_version.contains('|'),
                    "invalid CUDA compiler release metadata"
                );
                CompilerDriver::Nvcc {
                    version: version.to_owned(),
                    host: crate::build_runtime::CudaHost::Gcc,
                    host_version: host_version.to_owned(),
                }
            }
            "cudafe" => CompilerDriver::CudaFrontend { version },
            "cicc" => CompilerDriver::CudaOptimizer { version },
            "ptxas" => CompilerDriver::CudaAssembler { version },
            "rust" | "clippy" => CompilerDriver::Rust {
                verbose_version: version,
                clippy_metadata: (role == "clippy")
                    .then(|| sccache_rust_build::CLIPPY_METADATA_CAPABILITY.to_owned()),
            },
            _ => anyhow::bail!("unknown runtime compiler role"),
        };
        ensure!(
            roles.insert(path, driver).is_none(),
            "duplicate runtime compiler role"
        );
    }
    Ok(roles)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cuda_image_roles_bind_exact_release_and_host() -> Result<()> {
        let roles = parse_compilers(
            b"nvcc\0/usr/local/cuda/bin/nvcc\x0013.5.79|16.2.0\0cudafe\0/usr/local/cuda/bin/cudafe++\x0013.5.79\0cicc\0/usr/local/cuda/nvvm/bin/cicc\x0013.5.79\0ptxas\0/usr/local/cuda/bin/ptxas\x0013.5.79\0",
        )?;
        assert_eq!(
            roles.get(b"usr/local/cuda/bin/nvcc".as_slice()),
            Some(&CompilerDriver::Nvcc {
                version: "13.5.79".into(),
                host: crate::build_runtime::CudaHost::Gcc,
                host_version: "16.2.0".into(),
            })
        );
        assert!(matches!(
            roles.get(b"usr/local/cuda/bin/cudafe++".as_slice()),
            Some(CompilerDriver::CudaFrontend { version }) if version == "13.5.79"
        ));
        assert!(matches!(
            roles.get(b"usr/local/cuda/nvvm/bin/cicc".as_slice()),
            Some(CompilerDriver::CudaOptimizer { .. })
        ));
        assert!(matches!(
            roles.get(b"usr/local/cuda/bin/ptxas".as_slice()),
            Some(CompilerDriver::CudaAssembler { .. })
        ));
        assert!(parse_compilers(b"nvcc\0/usr/local/cuda/bin/nvcc\x0013.5.79\0").is_err());
        Ok(())
    }

    #[test]
    fn exact_image_digest_and_invoked_compiler_roles() -> Result<()> {
        assert!(image_digest("latest").is_err());
        assert!(image_digest(&format!("sha256:{}", "a".repeat(64))).is_ok());
        let roles = parse_compilers(b"gcc\0/usr/bin/cc\x0016.2.1\0g++\0/usr/bin/c++\x0016.2.1\0")?;
        assert!(matches!(
            roles.get(b"usr/bin/cc".as_slice()),
            Some(CompilerDriver::Gcc { cxx: false, .. })
        ));
        assert!(matches!(
            roles.get(b"usr/bin/c++".as_slice()),
            Some(CompilerDriver::Gcc { cxx: true, .. })
        ));
        Ok(())
    }
}
