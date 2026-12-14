//! Resolve the installed Rustup component inventory against its recorded
//! release manifest. This is a provisioning operation, never compiler hot-path
//! network discovery.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    num::NonZeroUsize,
    path::Path,
};

use crate::{
    build_runtime::{
        CompilerDriver, InstallationCatalog, InstallationRecipe, InstalledComponent,
        PackageCompression, PackageIdentity, TreePath,
    },
    dist::native::{NativeCacheClient, PackageLocator, map_bounded},
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;

#[cfg(all(feature = "dist-client", feature = "dist-server"))]
pub mod companion;

const MAX_METADATA_BYTES: u64 = 64 * 1024 * 1024;

#[cfg(feature = "dist-client")]
/// Logical component supplied by the administrator's qualified companion catalog.
pub const NATIVE_CLIPPY_COMPONENT: &str = "sccache-clippy-driver";

#[cfg(feature = "dist-client")]
/// Exact requested compiler release and the components needed for a build.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, Deserialize)]
pub struct ReleaseRequest {
    pub channel: String,
    pub host: String,
    pub targets: BTreeSet<String>,
    pub components: BTreeSet<String>,
}

#[cfg(feature = "dist-client")]
impl ReleaseRequest {
    /// Resolve the official distribution metadata path, never a caller URL.
    pub(crate) fn manifest_path(&self) -> Result<String> {
        validate_name(&self.host)?;
        for name in self.targets.iter().chain(&self.components) {
            validate_name(name)?;
        }
        let channel = self
            .channel
            .strip_suffix(&format!("-{}", self.host))
            .unwrap_or(&self.channel);
        validate_name(channel)?;
        let (kind, date) = channel
            .split_once('-')
            .map_or((channel, None), |(kind, date)| (kind, Some(date)));
        if matches!(kind, "stable" | "beta" | "nightly") {
            if let Some(date) = date {
                let bytes = date.as_bytes();
                ensure!(
                    bytes.len() == 10
                        && bytes.iter().enumerate().all(|(i, b)| {
                            if matches!(i, 4 | 7) {
                                *b == b'-'
                            } else {
                                b.is_ascii_digit()
                            }
                        }),
                    "invalid dated Rust release"
                );
                return Ok(format!("dist/{date}/channel-rust-{kind}.toml"));
            }
            return Ok(format!("dist/channel-rust-{kind}.toml"));
        }
        ensure!(
            date.is_none()
                && (2..=3).contains(&kind.split('.').count())
                && kind
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())),
            "expected a Rust release version or stable/beta/nightly channel"
        );
        Ok(format!("dist/channel-rust-{kind}.toml"))
    }

    #[cfg(feature = "dist-server")]
    pub(crate) fn is_pinned(&self) -> bool {
        self.manifest_path().is_ok_and(|path| {
            path.matches('/').count() == 2
                || path.rsplit('/').next().is_some_and(|name| {
                    name.strip_prefix("channel-rust-").is_some_and(|name| {
                        name.as_bytes().first().is_some_and(u8::is_ascii_digit)
                            && name.matches('.').count() == 3
                    })
                })
        })
    }

    #[cfg(feature = "dist-server")]
    pub(crate) fn resolve(
        &self,
        manifest: &[u8],
        client: &NativeCacheClient,
        jobs: NonZeroUsize,
        offline: bool,
        companions: &BTreeMap<String, PackageLocator>,
    ) -> Result<ResolvedRelease> {
        let channel: Channel = toml::from_str(std::str::from_utf8(manifest)?)?;
        let components = self
            .components
            .iter()
            .filter(|name| name.as_str() != NATIVE_CLIPPY_COMPONENT)
            .cloned()
            .collect::<Vec<_>>();
        let mut inventory = Inventory::from_release(
            &channel,
            &self.host,
            &self.targets.iter().cloned().collect::<Vec<_>>(),
            &components,
        )?;
        if self.components.contains(NATIVE_CLIPPY_COMPONENT) {
            inventory.add_native_clippy(&self.host, companions)?;
        }
        let locators = inventory
            .selected
            .values()
            .map(|component| (component.locator.identity, component.locator.clone()))
            .collect();
        let (recipe, _) = inventory.resolve_mode(client, jobs, offline)?;
        Ok(ResolvedRelease { recipe, locators })
    }
}

#[cfg(all(feature = "dist-client", feature = "dist-server"))]
pub(crate) struct ResolvedRelease {
    pub recipe: InstallationRecipe,
    pub locators: BTreeMap<PackageIdentity, PackageLocator>,
}

#[cfg(all(feature = "dist-client", feature = "dist-server"))]
pub(crate) fn validate_release_manifest(bytes: &[u8]) -> Result<()> {
    let channel: Channel = toml::from_str(std::str::from_utf8(bytes)?)?;
    ensure!(
        channel.version == "2" && !channel.pkg.is_empty(),
        "invalid Rust release manifest"
    );
    Ok(())
}

#[derive(Debug, Deserialize)]
struct RustupConfig {
    config_version: String,
    components: Vec<Component>,
}

#[derive(Debug, Deserialize)]
struct Component {
    pkg: String,
    target: String,
}

impl Component {
    fn installed_name(&self) -> Result<String> {
        validate_name(&self.pkg)?;
        if self.target == "*" {
            Ok(self.pkg.clone())
        } else {
            validate_name(&self.target)?;
            Ok(format!("{}-{}", self.pkg, self.target))
        }
    }
}

#[derive(Deserialize)]
struct Channel {
    #[serde(rename = "manifest-version")]
    version: String,
    date: String,
    pkg: BTreeMap<String, DistributionPackage>,
    #[serde(default)]
    renames: BTreeMap<String, Rename>,
}

#[derive(Deserialize)]
struct Rename {
    to: String,
}

#[derive(Deserialize)]
struct DistributionPackage {
    version: String,
    target: BTreeMap<String, DistributionTarget>,
}

#[derive(Deserialize)]
struct DistributionTarget {
    available: bool,
    url: Option<String>,
    hash: Option<String>,
    xz_url: Option<String>,
    xz_hash: Option<String>,
}

impl DistributionTarget {
    fn locator(&self) -> Result<PackageLocator> {
        ensure!(
            self.available,
            "installed component not available in release metadata"
        );
        let (url, hash, compression) = match (&self.xz_url, &self.xz_hash) {
            (Some(url), Some(hash)) => (url, hash, PackageCompression::Xz),
            (None, None) => (
                self.url.as_ref().context("missing original package URL")?,
                self.hash
                    .as_ref()
                    .context("missing original package checksum")?,
                PackageCompression::Gzip,
            ),
            _ => anyhow::bail!("incomplete XZ package metadata"),
        };
        PackageLocator::from_rust_url(PackageIdentity::from_sha256_hex(hash, compression)?, url)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SelectedComponent {
    locator: PackageLocator,
    names: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct Inventory {
    release: String,
    selected: BTreeMap<String, SelectedComponent>,
    compilers: BTreeMap<TreePath, CompilerDriver>,
    skipped: BTreeSet<String>,
}

fn read_metadata(path: &Path) -> Result<String> {
    let bytes = sccache_bounded_io::read_file(fs::File::open(path)?, MAX_METADATA_BYTES)
        .with_context(|| format!("read Rustup metadata {}", path.display()))?;
    Ok(String::from_utf8(bytes)?)
}

fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            && name != "."
            && name != "..",
        "invalid Rustup component or target name"
    );
    Ok(())
}

/// Mirror the current compiler toolchain discovery's bin/lib closure.
/// Documentation-only, shell-completion-only and other irrelevant
/// components are not downloaded for a build unless full scope is selected.
fn contains_build_payload(manifest: &str) -> Result<bool> {
    let mut relevant = false;
    for line in manifest.lines().filter(|line| !line.is_empty()) {
        let (kind, path) = line
            .split_once(':')
            .context("invalid installed component manifest")?;
        ensure!(
            matches!(kind, "file" | "dir"),
            "unsupported installer manifest directive"
        );
        let path = TreePath::new(path.as_bytes().to_vec())?;
        relevant |= matches!(
            path.as_bytes().split(|&byte| byte == b'/').next(),
            Some(b"bin" | b"lib")
        );
    }
    Ok(relevant)
}

impl Inventory {
    fn read(root: &Path, full: bool) -> Result<Self> {
        let rustlib = root.join("lib/rustlib");
        let config: RustupConfig =
            toml::from_str(&read_metadata(&rustlib.join("multirust-config.toml"))?)?;
        let channel: Channel = toml::from_str(&read_metadata(
            &rustlib.join("multirust-channel-manifest.toml"),
        )?)?;
        ensure!(
            config.config_version == "1" && channel.version == "2",
            "unsupported Rustup metadata version"
        );
        let names = read_metadata(&rustlib.join("components"))?;
        let mut installed = BTreeSet::new();
        for name in names.lines().filter(|line| !line.is_empty()) {
            validate_name(name)?;
            ensure!(
                installed.insert(name.to_owned()),
                "duplicate installed Rustup component"
            );
        }
        let mut inventory = Self {
            release: channel.date.clone(),
            selected: BTreeMap::new(),
            compilers: BTreeMap::new(),
            skipped: BTreeSet::new(),
        };
        for component in config.components {
            let name = component.installed_name()?;
            ensure!(
                installed.remove(&name),
                "Rustup configuration and installed component list differ: {name}"
            );
            let manifest = read_metadata(&rustlib.join(format!("manifest-{name}")))?;
            if !contains_build_payload(&manifest)? && !full {
                inventory.skipped.insert(name);
                continue;
            }
            inventory.select(&channel, component)?;
        }
        ensure!(
            installed.is_empty(),
            "Rustup configuration omits installed components: {installed:?}"
        );
        ensure!(
            !inventory.selected.is_empty(),
            "no installed Rust build components selected"
        );
        inventory.add_clippy()?;
        Ok(inventory)
    }

    fn select(&mut self, channel: &Channel, component: Component) -> Result<()> {
        let name = component.installed_name()?;
        if self.selected.contains_key(&name) {
            return Ok(());
        }
        let package = if channel.pkg.contains_key(&component.pkg) {
            component.pkg.as_str()
        } else {
            channel
                .renames
                .get(&component.pkg)
                .context("requested package missing from channel manifest")?
                .to
                .as_str()
        };
        validate_name(package)?;
        if package == "rustc" {
            self.add_rustc(&channel.pkg[package], &component.target)?;
        }
        let target = channel
            .pkg
            .get(package)
            .and_then(|pkg| pkg.target.get(&component.target))
            .with_context(|| {
                format!("requested component {name} missing release package target")
            })?;
        let qualified = if component.target == "*" {
            package.to_owned()
        } else {
            format!("{package}-{}", component.target)
        };
        let mut names = vec![name.clone(), qualified, package.to_owned(), component.pkg];
        // Preserve priority: exact targeted component before unqualified names.
        let mut seen = BTreeSet::new();
        names.retain(|name| seen.insert(name.clone()));
        self.selected.insert(
            name,
            SelectedComponent {
                locator: target.locator()?,
                names,
            },
        );
        Ok(())
    }

    fn from_release(
        channel: &Channel,
        host: &str,
        targets: &[String],
        components: &[String],
    ) -> Result<Self> {
        ensure!(
            channel.version == "2",
            "unsupported Rust release metadata version"
        );
        validate_name(host)?;
        let mut inventory = Self {
            release: channel.date.clone(),
            selected: BTreeMap::new(),
            compilers: BTreeMap::new(),
            skipped: BTreeSet::new(),
        };
        inventory.select(
            channel,
            Component {
                pkg: "rustc".into(),
                target: host.into(),
            },
        )?;
        for target in std::iter::once(host).chain(targets.iter().map(String::as_str)) {
            validate_name(target)?;
            inventory.select(
                channel,
                Component {
                    pkg: "rust-std".into(),
                    target: target.into(),
                },
            )?;
        }
        for name in components {
            validate_name(name)?;
            let package = channel
                .renames
                .get(name)
                .map_or(name.as_str(), |rename| rename.to.as_str());
            let metadata = channel
                .pkg
                .get(package)
                .with_context(|| format!("unknown Rust component {name}"))?;
            let target = if metadata.target.contains_key("*") {
                "*"
            } else {
                host
            };
            inventory.select(
                channel,
                Component {
                    pkg: package.into(),
                    target: target.into(),
                },
            )?;
        }
        inventory.add_clippy()?;
        Ok(inventory)
    }

    fn add_rustc(&mut self, package: &DistributionPackage, host: &str) -> Result<()> {
        let version = &package.version;
        let release = version
            .split_whitespace()
            .next()
            .context("missing rustc release")?;
        let verbose_version =
            format!("rustc {version}\nbinary: rustc\nhost: {host}\nrelease: {release}\n");
        ensure!(
            self.compilers
                .insert(
                    TreePath::new(b"bin/rustc".to_vec())?,
                    CompilerDriver::Rust {
                        verbose_version,
                        clippy_metadata: None
                    },
                )
                .is_none(),
            "multiple rustc host installations"
        );
        Ok(())
    }

    fn add_clippy(&mut self) -> Result<()> {
        // Clippy is built against the same Rust release and uses rustc's
        // host and release metadata, not its own package version.
        if self.selected.keys().any(|name| name.starts_with("clippy-")) {
            let driver = self
                .compilers
                .get(&TreePath::new(b"bin/rustc".to_vec())?)
                .context("Clippy installation missing rustc")?
                .clone();
            self.compilers
                .insert(TreePath::new(b"bin/clippy-driver".to_vec())?, driver);
        }
        Ok(())
    }

    #[cfg(all(feature = "dist-client", feature = "dist-server"))]
    fn add_native_clippy(
        &mut self,
        host: &str,
        companions: &BTreeMap<String, PackageLocator>,
    ) -> Result<()> {
        let compiler = self
            .selected
            .get(&format!("rustc-{host}"))
            .context("Rust compiler not selected")?;
        let checksum = compiler.locator.identity.checksum_hex();
        let locator = companions
            .get(&checksum)
            .with_context(|| {
                format!("no qualified native Clippy package for rustc archive {checksum}")
            })?
            .clone();
        let Some(CompilerDriver::Rust {
            verbose_version, ..
        }) = self.compilers.get(b"bin/rustc".as_slice())
        else {
            anyhow::bail!("native Clippy requires a Rust compiler descriptor");
        };
        self.compilers.insert(
            TreePath::new(b"bin/sccache-clippy-driver".to_vec())?,
            CompilerDriver::Rust {
                verbose_version: verbose_version.clone(),
                clippy_metadata: Some(sccache_rust_build::CLIPPY_METADATA_CAPABILITY.into()),
            },
        );
        self.selected.insert(
            NATIVE_CLIPPY_COMPONENT.into(),
            SelectedComponent {
                locator,
                names: vec![NATIVE_CLIPPY_COMPONENT.into()],
            },
        );
        Ok(())
    }

    fn resolve(
        &self,
        client: &NativeCacheClient,
        jobs: NonZeroUsize,
    ) -> Result<(InstallationRecipe, ProvisioningReport)> {
        self.resolve_mode(client, jobs, false)
    }

    fn resolve_mode(
        &self,
        client: &NativeCacheClient,
        jobs: NonZeroUsize,
        offline: bool,
    ) -> Result<(InstallationRecipe, ProvisioningReport)> {
        let unique = self
            .selected
            .values()
            .map(|component| (component.locator.identity, &component.locator))
            .collect::<BTreeMap<_, _>>();
        let acquired = crate::http_client::io_runtime()?.block_on(map_bounded(
            unique.into_values(),
            jobs,
            |locator| async move {
                let package = if offline {
                    crate::dist::native::PackageAcquisition {
                        package: client
                            .lookup_rust_package(locator.identity)
                            .await?
                            .with_context(|| {
                                format!("offline Rust archive unavailable: {}", locator.path)
                            })?,
                        reused: true,
                    }
                } else {
                    client
                        .acquire_rust_package(locator)
                        .await
                        .with_context(|| format!("provision Rust archive {}", locator.path))?
                };
                info!(
                    "Resolved Rust archive {}, reused: {}",
                    locator.path, package.reused
                );
                Ok(package)
            },
        ))?;
        let mut recipe = InstallationRecipe {
            release: self.release.clone(),
            packages: BTreeMap::new(),
            components: BTreeMap::new(),
            compilers: self.compilers.clone(),
        };
        let mut report = ProvisioningReport::default();
        for package in acquired {
            if package.reused {
                report.reused_packages += 1;
            } else {
                report.acquired_packages += 1;
                report.downloaded_archive_bytes = report
                    .downloaded_archive_bytes
                    .checked_add(package.package.source.size)
                    .context("original Rust download byte count overflow")?;
            }
            let identity = package.package.source.identity;
            ensure!(
                recipe.packages.insert(identity, package.package).is_none(),
                "duplicate acquired package"
            );
        }
        for (name, selected) in &self.selected {
            let identity = selected.locator.identity;
            let manifest = recipe
                .packages
                .get(&identity)
                .context("missing acquired package")?;
            let component = selected
                .names
                .iter()
                .find(|candidate| manifest.components.contains_key(*candidate))
                .with_context(|| {
                    format!("original package does not contain installed component {name}")
                })?;
            #[cfg(feature = "dist-client")]
            if name == NATIVE_CLIPPY_COMPONENT {
                validate_native_clippy_tree(&manifest.components[component])?;
            }
            recipe.components.insert(
                name.clone(),
                InstalledComponent {
                    package: identity,
                    component: component.clone(),
                },
            );
        }
        Ok((recipe, report))
    }
}

#[cfg(feature = "dist-client")]
fn validate_native_clippy_tree(tree: &crate::build_runtime::TreeManifest) -> Result<()> {
    use crate::build_runtime::{TreeEntry, TreeMetadata};
    ensure!(
        tree.root == TreeMetadata::COMPILER_DIRECTORY
            && tree.entries.len() == 2
            && matches!(tree.entries.get(b"bin".as_slice()), Some(TreeEntry::Directory(metadata)) if *metadata == TreeMetadata::COMPILER_DIRECTORY)
            && matches!(tree.entries.get(b"bin/sccache-clippy-driver".as_slice()), Some(TreeEntry::File { metadata, .. }) if *metadata == TreeMetadata::compiler_file(0o755)),
        "native Clippy package must contain exactly the normalized companion executable"
    );
    Ok(())
}

#[derive(Default, serde::Serialize)]
struct ProvisioningReport {
    acquired_packages: u64,
    reused_packages: u64,
    downloaded_archive_bytes: u64,
}

/// Resolve exact release components without an installed Rustup toolchain.
/// # Errors
/// Invalid release metadata, unavailable package content or output failure.
pub fn resolve_release(
    manifest: &Path,
    host: &str,
    targets: &[String],
    components: &[String],
    client: &NativeCacheClient,
    recipe_path: &Path,
    jobs: NonZeroUsize,
) -> Result<()> {
    let channel: Channel = toml::from_str(&read_metadata(manifest)?)?;
    let inventory = Inventory::from_release(&channel, host, targets, components)?;
    let (recipe, packages) = inventory.resolve(client, jobs)?;
    let tree = recipe.tree_recipe()?;
    sccache_atomic_file::replace(recipe_path, sccache_atomic_file::Durability::File, |file| {
        recipe.write(file.as_file_mut())
    })?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "release": recipe.release,
            "components": recipe.components.keys().collect::<Vec<_>>(),
            "packages": packages,
            "recipe_fingerprint": tree.fingerprint()?,
            "recipe_layers": tree.layers.len(),
        }))?
    );
    Ok(())
}

/// Attest an existing installation against the original package release.
/// # Errors
/// Invalid inventory, unavailable packages or attestation/output failure.
pub fn sync(
    root: &Path,
    client: &NativeCacheClient,
    catalog_path: &Path,
    recipe_path: &Path,
    full: bool,
    jobs: NonZeroUsize,
) -> Result<()> {
    ensure!(
        catalog_path != recipe_path,
        "installation catalog and recipe outputs must differ"
    );
    let root = root.canonicalize()?;
    let inventory = Inventory::read(&root, full)?;
    let (recipe, packages) = inventory.resolve(client, jobs)?;
    let tree_recipe = recipe.tree_recipe()?;
    let selected = recipe.selected_manifests()?;
    let (catalog, attestation) = InstallationCatalog::attest(&root, &selected, Some(catalog_path))?;
    ensure!(
        Inventory::read(&root, full)? == inventory,
        "Rustup installation changed during provisioning"
    );
    sccache_atomic_file::replace(recipe_path, sccache_atomic_file::Durability::File, |file| {
        recipe.write(file.as_file_mut())
    })?;
    sccache_atomic_file::replace(
        catalog_path,
        sccache_atomic_file::Durability::File,
        |file| catalog.write(file.as_file_mut()),
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "release": recipe.release,
            "components": recipe.components.keys().collect::<Vec<_>>(),
            "skipped_components": inventory.skipped,
            "packages": packages,
            "recipe_fingerprint": tree_recipe.fingerprint()?,
            "recipe_layers": tree_recipe.layers.len(),
            "attestation": attestation,
        }))?
    );
    Ok(())
}

#[cfg(test)]
mod tests;
