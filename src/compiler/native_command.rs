//! Frontend-owned command declaration, not a wire message.
#[cfg(feature = "dist-client")]
use crate::errors::Result;
use std::fmt;

/// The compiler frontend has selected its worker executable, arguments and
/// environment. Output delivery permissions belong to the invocation, not to
/// this command or its execution identity.
#[derive(Clone)]
pub struct NativeCommand {
    pub address_space: crate::build_runtime::AddressSpaceLayout,
    pub executable: String,
    pub argv0: Option<std::ffi::OsString>,
    pub arguments: Vec<String>,
    pub env_vars: Vec<(String, String)>,
    pub cwd: String,
}

impl fmt::Debug for NativeCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_var_names: Vec<_> = self.env_vars.iter().map(|(name, _)| name).collect();
        f.debug_struct("NativeCommand")
            .field("address_space", &self.address_space)
            .field("executable", &self.executable)
            .field("argv0", &self.argv0)
            .field("argument_count", &self.arguments.len())
            .field("env_var_names", &env_var_names)
            .field("cwd", &self.cwd)
            .finish()
    }
}

impl NativeCommand {
    /// Observed environment dependencies must survive command translation.
    #[cfg(feature = "dist-client")]
    pub(super) fn validate_observed_environment(
        &self,
        dependencies: &[(std::ffi::OsString, Option<std::ffi::OsString>)],
    ) -> Result<()> {
        use std::ffi::OsStr;
        for (name, expected) in dependencies {
            let actual = self
                .env_vars
                .iter()
                .rev()
                .find(|(key, _)| OsStr::new(key) == name.as_os_str())
                .map(|(_, value)| OsStr::new(value));
            if actual != expected.as_deref() {
                crate::errors::bail!(
                    "distributed toolchain cannot preserve observed environment variable {}",
                    name.to_string_lossy()
                );
            }
        }
        Ok(())
    }

    /// Native compiler artifacts use a fixed permission contract; callers'
    /// umasks are applied only during artifact delivery. Generic actions
    /// retain their explicitly declared umask.
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    pub(super) fn into_spec(self) -> Result<crate::build_runtime::CommandSpec> {
        use crate::build_runtime::{BuildPath, CommandSpec};
        use anyhow::Context as _;
        use std::os::unix::ffi::OsStringExt as _;
        Ok(CommandSpec {
            address_space: self.address_space,
            argv0: self.argv0.map(std::ffi::OsString::into_vec),
            umask: 0o022,
            stdin: None,
            executable: BuildPath::new(self.executable.into_bytes())
                .context("native command executable")?,
            arguments: self.arguments.into_iter().map(String::into_bytes).collect(),
            cwd: BuildPath::new(self.cwd.into_bytes())
                .context("native command working directory")?,
            environment: self
                .env_vars
                .into_iter()
                .map(|(name, value)| (name.into_bytes(), value.into_bytes()))
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compile_command_debug_redacts_arguments_and_environment_values() {
        let command = NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: "rustc".to_owned(),
            arguments: vec!["--cfg=api_key=argument-secret".to_owned()],
            env_vars: vec![("PRIVATE_TOKEN".to_owned(), "environment-secret".to_owned())],
            cwd: "/build".to_owned(),
        };

        let debug = format!("{command:?}");

        assert!(debug.contains("rustc"));
        assert!(debug.contains("PRIVATE_TOKEN"));
        assert!(debug.contains("argument_count: 1"));
        assert!(!debug.contains("argument-secret"));
        assert!(!debug.contains("environment-secret"));
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn observed_environment_must_survive_native_planning() -> Result<()> {
        let mut command = NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: "/automatic/rustc".into(),
            arguments: vec![],
            env_vars: vec![
                ("CARGO".into(), "/automatic/cargo".into()),
                ("EMPTY".into(), String::new()),
            ],
            cwd: "/build".into(),
        };
        let dependencies = [
            ("CARGO".into(), Some("/automatic/cargo".into())),
            ("EMPTY".into(), Some("".into())),
            ("MISSING".into(), None),
        ];
        command.validate_observed_environment(&dependencies)?;
        command.env_vars[0].1 = "/different/cargo".into();
        assert!(
            command
                .validate_observed_environment(&dependencies)
                .is_err()
        );
        command.env_vars[0].1 = "/automatic/cargo".into();
        command.env_vars.retain(|(key, _)| key != "EMPTY");
        assert!(
            command
                .validate_observed_environment(&dependencies)
                .is_err()
        );
        command.env_vars.push(("EMPTY".into(), String::new()));
        command.env_vars.push(("MISSING".into(), String::new()));
        assert!(
            command
                .validate_observed_environment(&dependencies)
                .is_err()
        );
        Ok(())
    }
    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn native_command_has_a_single_worker_permission_and_environment_contract() -> Result<()> {
        let spec = NativeCommand {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: "/tool/rustc".into(),
            arguments: vec!["input.rs".into()],
            env_vars: vec![
                ("KEY".into(), "first".into()),
                ("KEY".into(), "last".into()),
            ],
            cwd: "/build".into(),
        }
        .into_spec()?;
        assert_eq!(spec.umask, 0o022);
        assert!(spec.stdin.is_none());
        assert_eq!(
            spec.environment.get(b"KEY".as_slice()).map(Vec::as_slice),
            Some(b"last".as_slice())
        );
        Ok(())
    }
}
