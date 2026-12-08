use crate::{Manifest, Settings};
use anyhow::{Context, Result, bail, ensure};
use cargo_util_schemas::{
    core::{PackageIdSpec, SourceKind},
    lockfile::TomlLockfileSourceId,
    manifest::{ProfilePackageSpec, TomlProfile},
};
use std::collections::BTreeMap;
use toml::{Table, Value};
use url::Url;

#[derive(Debug, Clone)]
pub struct Profile {
    pub name: String,
    pub options: BTreeMap<String, String>,
    pub(crate) release: bool,
}

fn table<'a>(value: Option<&'a Value>, name: &str) -> Result<Option<&'a Table>> {
    value
        .map(|v| {
            v.as_table()
                .with_context(|| format!("invalid {name} table"))
        })
        .transpose()
}

fn scalar(value: &Value) -> Result<String> {
    match value {
        Value::String(v) => Ok(v.clone()),
        Value::Integer(v) => Ok(v.to_string()),
        Value::Boolean(v) => Ok(v.to_string()),
        _ => bail!("invalid profile scalar {value}"),
    }
}

/// The manifest and effective configuration are merged once for the selected
/// profile. Each unit then applies its package and host overrides to that
/// same resolved profile.
pub struct ProfileResolver {
    name: String,
    release: bool,
    incremental_override: Option<bool>,
    base: Options,
    build_override: Options,
    wildcard: Options,
    packages: BTreeMap<PackageIdSpec, Options>,
}

type Options = BTreeMap<String, String>;

fn profile_table(document: &Table) -> Result<BTreeMap<String, TomlProfile>> {
    let Some(profiles) = table(document.get("profile"), "profile")? else {
        return Ok(BTreeMap::new());
    };
    profiles
        .iter()
        .map(|(name, value)| {
            ProfileScope::Root.options(value.as_table().context("invalid profile table")?)?;
            let profile: TomlProfile = value.clone().try_into()?;
            Ok((name.clone(), profile))
        })
        .collect()
}

// Cargo's schema describes the serialized shape, not the semantic scope of
// an override. Check the same contract for manifest, config and environment.
#[derive(Clone, Copy)]
enum ProfileScope {
    Root,
    Package,
    BuildOverride,
}

impl ProfileScope {
    const fn name(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Package => "package",
            Self::BuildOverride => "build-override",
        }
    }

    fn options(self, definition: &Table) -> Result<Options> {
        let mut options = Options::new();
        for (key, value) in definition {
            match key.as_str() {
                "inherits" => {}
                "incremental" => {
                    let enabled = value.as_bool().context("incremental must be a boolean")?;
                    options.insert(key.clone(), enabled.to_string());
                }
                "package" | "build-override" => {
                    ensure!(
                        matches!(self, Self::Root),
                        "nested {key} in {} profile",
                        self.name()
                    );
                    if key == "package" {
                        for value in value
                            .as_table()
                            .context("invalid package overrides")?
                            .values()
                        {
                            Self::Package
                                .options(value.as_table().context("invalid package override")?)?;
                        }
                    } else {
                        Self::BuildOverride
                            .options(value.as_table().context("invalid build override")?)?;
                    }
                }
                "panic" | "lto" | "rpath" => {
                    ensure!(
                        matches!(self, Self::Root),
                        "{key} may not be specified in a {} profile",
                        self.name()
                    );
                    options.insert(key.clone(), scalar(value)?);
                }
                "opt-level" | "debug" | "debug-assertions" | "overflow-checks"
                | "codegen-units" | "strip" | "split-debuginfo" => {
                    options.insert(key.clone(), scalar(value)?);
                }
                _ => bail!("unsupported profile setting {key}"),
            }
        }
        Ok(options)
    }
}

fn matches_package(
    spec: &PackageIdSpec,
    manifest: &Manifest,
    source: &TomlLockfileSourceId,
) -> bool {
    let mut url = source.url().clone();
    if matches!(source.kind(), SourceKind::Git(_)) {
        url.set_query(None);
        url.set_fragment(None);
    }
    spec.name() == manifest.package.name
        && spec
            .partial_version()
            .is_none_or(|v| v.matches(&manifest.package.version))
        && spec.url().is_none_or(|u| u == &url)
        && spec.kind().is_none_or(|k| k == source.kind())
}

fn profile_options(definition: &TomlProfile, scope: ProfileScope) -> Result<Options> {
    let value = Value::try_from(definition)?;
    scope.options(value.as_table().context("invalid resolved profile")?)
}

// Cargo accepts named profile and build-override environment settings.
// These are configuration inputs, not the [env] table for child processes.
fn environment_definition(
    settings: &Settings,
    prefix: &str,
    scope: ProfileScope,
) -> Result<TomlProfile> {
    let mut definition = Table::new();
    for key in [
        "opt-level",
        "debug",
        "debug-assertions",
        "overflow-checks",
        "lto",
        "codegen-units",
        "panic",
        "strip",
        "rpath",
        "split-debuginfo",
        "incremental",
        "inherits",
    ] {
        let variable = format!("{prefix}_{}", key.replace('-', "_").to_ascii_uppercase());
        if let Some(value) = settings.invocation_variable(&variable) {
            let value = value
                .to_str()
                .with_context(|| format!("{variable} is not UTF-8"))?;
            let value = match key {
                "debug-assertions" | "overflow-checks" | "rpath" | "incremental" => Value::Boolean(
                    value
                        .parse()
                        .with_context(|| format!("invalid {variable}"))?,
                ),
                "codegen-units" => Value::Integer(
                    value
                        .parse()
                        .with_context(|| format!("invalid {variable}"))?,
                ),
                "debug" | "opt-level" => value.parse::<i64>().map_or_else(
                    |_| {
                        value
                            .parse::<bool>()
                            .map_or_else(|_| Value::String(value.into()), Value::Boolean)
                    },
                    Value::Integer,
                ),
                "lto" | "strip" => value
                    .parse::<bool>()
                    .map_or_else(|_| Value::String(value.into()), Value::Boolean),
                _ => Value::String(value.into()),
            };
            definition.insert(key.into(), value);
        }
    }
    scope.options(&definition)?;
    Ok(Value::Table(definition).try_into()?)
}

fn merge_environment(profile: &mut TomlProfile, settings: &Settings, name: &str) -> Result<()> {
    let prefix = format!(
        "CARGO_PROFILE_{}",
        name.replace('-', "_").to_ascii_uppercase()
    );
    profile.merge(&environment_definition(
        settings,
        &prefix,
        ProfileScope::Root,
    )?);
    let build = environment_definition(
        settings,
        &format!("{prefix}_BUILD_OVERRIDE"),
        ProfileScope::BuildOverride,
    )?;
    if build != TomlProfile::default() {
        profile
            .build_override
            .get_or_insert_with(Default::default)
            .merge(&build);
    }
    Ok(())
}

impl ProfileResolver {
    pub(crate) fn new(document: &Table, settings: &Settings, name: &str) -> Result<Self> {
        let mut profiles = profile_table(document)?;
        for (name, config) in profile_table(&settings.document)? {
            profiles.entry(name).or_default().merge(&config);
        }
        let mut chain = Vec::new();
        let mut current = name.to_owned();
        loop {
            ensure!(!chain.contains(&current), "profile inheritance cycle");
            chain.push(current.clone());
            let definition = profiles.entry(current.clone()).or_default();
            merge_environment(definition, settings, &current)?;
            if matches!(current.as_str(), "dev" | "release") {
                ensure!(definition.inherits.is_none(), "root profile cannot inherit");
                break;
            }
            let default = match current.as_str() {
                "test" | "doc" => "dev",
                "bench" => "release",
                _ => "",
            };
            current = definition.inherits.as_deref().unwrap_or(default).to_owned();
            ensure!(!current.is_empty(), "custom profile requires inherits");
        }
        let release = current == "release";
        let mut definition = TomlProfile::default();
        for name in chain.into_iter().rev() {
            if let Some(profile) = profiles.get(&name) {
                definition.merge(profile);
            }
        }
        let mut base = BTreeMap::from([
            ("opt-level".into(), if release { "3" } else { "0" }.into()),
            ("debug".into(), if release { "0" } else { "2" }.into()),
            ("debug-assertions".into(), (!release).to_string()),
            ("overflow-checks".into(), (!release).to_string()),
            (
                "codegen-units".into(),
                if release { "16" } else { "256" }.into(),
            ),
        ]);
        base.extend(profile_options(&definition, ProfileScope::Root)?);
        let build_override = definition
            .build_override
            .as_deref()
            .map(|profile| profile_options(profile, ProfileScope::BuildOverride))
            .transpose()?
            .unwrap_or_default();
        let mut wildcard = Options::new();
        let mut packages = BTreeMap::new();
        for (spec, profile) in definition.package.unwrap_or_default() {
            let options = profile_options(&profile, ProfileScope::Package)?;
            match spec {
                ProfilePackageSpec::All => wildcard = options,
                ProfilePackageSpec::Spec(spec) => {
                    packages.insert(spec, options);
                }
            }
        }
        let incremental_override = incremental_override(settings)?;
        Ok(Self {
            name: name.into(),
            release,
            incremental_override,
            base,
            build_override,
            wildcard,
            packages,
        })
    }

    pub(crate) fn resolve(
        &self,
        manifest: &Manifest,
        source: Option<&str>,
        host: bool,
        external: bool,
    ) -> Result<Profile> {
        let mut options = self.base.clone();
        if host {
            options.insert("opt-level".into(), "0".into());
            options.insert("debug".into(), "0".into());
            options.remove("codegen-units");
            options.remove("lto");
            options.remove("panic");
            options.extend(self.build_override.clone());
        }
        if external {
            options.extend(self.wildcard.clone());
        }
        if !self.packages.is_empty() {
            let source = match source {
                Some(source) => source.to_owned(),
                None => format!(
                    "path+{}",
                    Url::from_file_path(&manifest.root).map_err(|()| anyhow::anyhow!(
                        "invalid package path {}",
                        manifest.root.display()
                    ))?
                ),
            };
            let source = TomlLockfileSourceId::new(source)?;
            let mut matching = self
                .packages
                .iter()
                .filter(|(spec, _)| matches_package(spec, manifest, &source));
            if let Some((spec, definition)) = matching.next() {
                if let Some((other, _)) = matching.next() {
                    bail!(
                        "multiple package overrides {spec} and {other} match {} {}",
                        manifest.package.name,
                        manifest.package.version
                    );
                }
                options.extend(definition.clone());
            }
        }
        let incremental = self.incremental_override.unwrap_or_else(|| {
            options.get("incremental").map_or_else(
                || !self.release && source.is_none(),
                |value| value == "true",
            )
        });
        if incremental {
            options.insert("incremental".into(), "true".into());
        } else {
            options.remove("incremental");
        }
        Ok(Profile {
            name: self.name.clone(),
            options,
            release: self.release,
        })
    }
}

fn incremental_override(settings: &Settings) -> Result<Option<bool>> {
    for name in ["CARGO_INCREMENTAL", "CARGO_BUILD_INCREMENTAL"] {
        if let Some(value) = settings.invocation_variable(name) {
            let value = value
                .to_str()
                .context("incremental override is not UTF-8")?;
            return match value {
                "1" | "true" => Ok(Some(true)),
                "0" | "false" => Ok(Some(false)),
                _ => bail!("invalid {name}: {value}"),
            };
        }
    }
    settings
        .document
        .get("build")
        .and_then(Value::as_table)
        .and_then(|build| build.get("incremental"))
        .map(|value| {
            value
                .as_bool()
                .context("build.incremental must be a boolean")
        })
        .transpose()
}

impl Profile {
    pub(crate) fn incremental(&self) -> bool {
        self.options
            .get("incremental")
            .is_some_and(|value| value == "true")
    }

    /// The build-script PROFILE describes the root profile, not the output
    /// directory or the spelling of a custom profile.
    pub(crate) const fn script_profile(&self) -> &'static str {
        if self.release { "release" } else { "debug" }
    }

    pub(crate) fn script_debug_assertions(&self) -> bool {
        self.options
            .get("debug-assertions")
            .is_some_and(|value| value == "true")
    }

    /// Translate effective code generation options into compiler arguments.
    #[must_use = "use the resolved compiler flags"]
    pub fn arguments(&self, test: bool) -> Vec<String> {
        let mut args = Vec::new();
        for (key, value) in &self.options {
            let (key, value) = match key.as_str() {
                "debug" => (
                    "debuginfo",
                    match value.as_str() {
                        "true" | "full" => "2",
                        "false" | "none" => "0",
                        "limited" => "1",
                        v => v,
                    },
                ),
                // LTO depends on the consuming action graph, not just the
                // profile of this package.
                "lto" | "incremental" => continue,
                "strip" if value == "false" => continue,
                "strip" if value == "true" => ("strip", "symbols"),
                "panic" if test => continue,
                "debug-assertions" | "overflow-checks" | "rpath" => (
                    key.as_str(),
                    if value == "true" {
                        "yes"
                    } else if value == "false" {
                        "no"
                    } else {
                        value
                    },
                ),
                _ => (key.as_str(), value.as_str()),
            };
            args.extend(["-C".into(), format!("{key}={value}")]);
        }
        args
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn settings(document: Table) -> Settings {
        let mut settings = Settings::default();
        settings.document = document;
        settings
    }

    fn package(root: &std::path::Path, version: &str) -> Result<Manifest> {
        let root = root.join(version);
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("src/lib.rs"), "")?;
        fs::write(
            root.join("Cargo.toml"),
            format!("[package]\nname = \"foo\"\nversion = \"{version}\"\nedition = \"2024\"\n"),
        )?;
        Manifest::load(&root, None)
    }

    #[test]
    fn incremental_policy_defaults_to_mutable_development_packages() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let package = package(temp.path(), "1.2.3")?;
        let empty = Settings::default();
        for name in ["dev", "test", "release", "bench"] {
            let resolver = ProfileResolver::new(&Table::new(), &empty, name)?;
            assert_eq!(
                resolver
                    .resolve(&package, None, false, false)?
                    .incremental(),
                matches!(name, "dev" | "test")
            );
            assert!(
                !resolver
                    .resolve(
                        &package,
                        Some("registry+https://github.com/rust-lang/crates.io-index"),
                        false,
                        true
                    )?
                    .incremental()
            );
        }
        let document = toml::from_str("[profile.dev]\nincremental = false")?;
        assert!(
            !ProfileResolver::new(&document, &empty, "dev")?
                .resolve(&package, None, false, false)?
                .incremental()
        );
        let document = toml::from_str("[profile.dev]\nincremental = true")?;
        assert!(
            ProfileResolver::new(&document, &empty, "dev")?
                .resolve(
                    &package,
                    Some("registry+https://github.com/rust-lang/crates.io-index"),
                    false,
                    true
                )?
                .incremental()
        );
        let document = toml::from_str("[profile.release]\nincremental = true")?;
        assert!(
            ProfileResolver::new(&document, &empty, "release")?
                .resolve(&package, None, false, false)?
                .incremental()
        );
        Ok(())
    }

    #[test]
    fn inherited_profile_package_overrides_follow_full_identity() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let first = package(temp.path(), "1.2.3")?;
        let second = package(temp.path(), "2.0.0")?;
        let document: Table = toml::from_str(
            r#"
[profile.release]
lto = "thin"
[profile.release.package."*"]
opt-level = 1
[profile.release.package."foo:1.2.3"]
opt-level = 2
[profile.custom]
inherits = "release"
[profile.custom.package."*"]
opt-level = 3
[profile.custom.package."foo@1.2.3"]
debug = true
"#,
        )?;
        let config: Table = toml::from_str(
            r#"
[profile.custom.package."foo@1.2.3"]
opt-level = 1
"#,
        )?;
        let resolver = ProfileResolver::new(&document, &settings(config), "custom")?;
        let profile = resolver.resolve(&first, None, false, true)?;
        assert_eq!(profile.options["opt-level"], "1");
        assert_eq!(profile.options["debug"], "2");
        assert_eq!(profile.options["lto"], "thin");
        assert_eq!(profile.script_profile(), "release");
        assert_eq!(
            resolver.resolve(&second, None, false, true)?.options["opt-level"],
            "3"
        );
        assert!(
            !profile
                .arguments(false)
                .iter()
                .any(|arg| arg.starts_with("lto="))
        );
        Ok(())
    }

    #[test]
    fn source_specific_overrides_and_ambiguity() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let package = package(temp.path(), "1.2.3")?;
        let document: Table = toml::from_str(
            r#"
[profile.release.package."registry+https://github.com/rust-lang/crates.io-index#foo@1.2.3"]
opt-level = 1
"#,
        )?;
        let source = "registry+https://github.com/rust-lang/crates.io-index";
        let resolver = ProfileResolver::new(&document, &Settings::default(), "release")?;
        assert_eq!(
            resolver
                .resolve(&package, Some(source), false, true)?
                .options["opt-level"],
            "1"
        );
        assert_eq!(
            resolver.resolve(&package, None, false, true)?.options["opt-level"],
            "3"
        );
        let config: Table = toml::from_str(
            "
[profile.release.package.foo]
opt-level = 2
",
        )?;
        let resolver = ProfileResolver::new(&document, &settings(config), "release")?;
        assert!(
            resolver
                .resolve(&package, Some(source), false, true)
                .is_err()
        );
        assert_eq!(
            resolver.resolve(&package, None, false, true)?.options["opt-level"],
            "2"
        );
        Ok(())
    }

    #[test]
    fn profile_scope_restrictions_apply_to_manifest_config_and_invocation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let app = temp.path().canonicalize()?;
        let home = app.join("cargo-home");
        fs::create_dir(app.join("src"))?;
        fs::create_dir(&home)?;
        fs::create_dir(app.join(".cargo"))?;
        fs::write(app.join("src/lib.rs"), "")?;
        let base = r#"
[package]
name = "scope-fixture"
version = "1.0.0"
edition = "2024"
[profile.custom]
inherits = "dev"
"#;
        let manifest_path = app.join("Cargo.toml");
        let config_path = app.join(".cargo/config.toml");
        for (key, value, env_value) in [
            ("panic", "\"abort\"", "abort"),
            ("lto", "\"thin\"", "thin"),
            ("rpath", "true", "true"),
        ] {
            let root = format!("{base}\n{key} = {value}\n");
            fs::write(&manifest_path, &root)?;
            let document = toml::from_str(&root)?;
            let profile = ProfileResolver::new(&document, &Settings::default(), "custom")?
                .resolve(&Manifest::load(&app, None)?, None, false, false)?;
            assert_eq!(profile.options[key], env_value);
            for (scope, suffix) in [
                ("package", ".package.\"*\""),
                ("build-override", ".build-override"),
            ] {
                let expected = format!("{key} may not be specified in a {scope} profile");
                let invalid = format!("[profile.custom{suffix}]\n{key} = {value}\n");
                let text = format!("{base}\n{invalid}");
                fs::write(&manifest_path, &text)?;
                let document = toml::from_str(&text)?;
                let native = ProfileResolver::new(&document, &Settings::default(), "custom")
                    .err()
                    .context("native accepted invalid manifest")?;
                assert!(native.to_string().contains(&expected), "{native:#}");
                fs::write(&manifest_path, base)?;
                fs::write(&config_path, &invalid)?;
                let snapshot =
                    crate::WorkspaceSnapshot::discover(None, &app, Some(&home), BTreeMap::new())?;
                let native = ProfileResolver::new(
                    &snapshot.workspace.document,
                    &snapshot.settings,
                    "custom",
                )
                .err()
                .context("native accepted invalid configuration")?;
                assert!(native.to_string().contains(&expected), "{native:#}");
                fs::remove_file(&config_path)?;
            }
            let env = BTreeMap::from([(
                format!(
                    "CARGO_PROFILE_CUSTOM_BUILD_OVERRIDE_{}",
                    key.to_ascii_uppercase()
                )
                .into(),
                env_value.into(),
            )]);
            let snapshot = crate::WorkspaceSnapshot::discover(None, &app, Some(&home), env)?;
            let expected = format!("{key} may not be specified in a build-override profile");
            let native =
                ProfileResolver::new(&snapshot.workspace.document, &snapshot.settings, "custom")
                    .err()
                    .context("native accepted invalid environment override")?;
            assert!(native.to_string().contains(&expected), "{native:#}");
        }
        Ok(())
    }

    #[test]
    fn invocation_profile_merges_with_config_and_version_specific_overrides() -> Result<()> {
        use std::ffi::OsString;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let first = package(&root, "1.2.3")?;
        let second = package(&root, "2.0.0")?;
        let app = root.join("app");
        let home = root.join("cargo-home");
        fs::create_dir_all(app.join("src"))?;
        fs::create_dir_all(app.join(".cargo"))?;
        fs::create_dir(&home)?;
        fs::write(app.join("src/lib.rs"), "")?;
        let document = r#"
[package]
name = "app"
version = "1.0.0"
edition = "2024"
[dependencies]
first = { package="foo", path="../1.2.3" }
second = { package="foo", path="../2.0.0" }
[profile.release.package."*"]
opt-level=1
[profile.release.package."foo:1.2.3"]
opt-level=2
[profile.custom]
inherits="release"
opt-level=2
[profile.custom.package."*"]
opt-level=3
[profile.custom.package."foo@1.2.3"]
debug=true
"#;
        fs::write(app.join("Cargo.toml"), document)?;
        fs::write(
            app.join(".cargo/config.toml"),
            r#"
[profile.custom.package."foo@1.2.3"]
opt-level=1
"#,
        )?;
        let env = BTreeMap::from([(
            OsString::from("CARGO_PROFILE_CUSTOM_DEBUG"),
            OsString::from("1"),
        )]);
        let snapshot = crate::WorkspaceSnapshot::discover(None, &app, Some(&home), env)?;
        let resolver =
            ProfileResolver::new(&snapshot.workspace.document, &snapshot.settings, "custom")?;

        let app_manifest = Manifest::load(&app, None)?;
        // The configuration overrides the first version's optimization;
        // its manifest-specific debug setting takes precedence over the
        // invocation-wide default. The other dependency receives the
        // wildcard, and the workspace root does not.
        for (manifest, external, optimization, debug) in [
            (&first, true, "1", "2"),
            (&second, true, "3", "1"),
            (&app_manifest, false, "2", "1"),
        ] {
            let profile = resolver.resolve(manifest, None, false, external)?;
            assert_eq!(profile.options["opt-level"], optimization);
            assert_eq!(profile.options["debug"], debug);
            assert_eq!(profile.script_profile(), "release");
        }
        Ok(())
    }
}
