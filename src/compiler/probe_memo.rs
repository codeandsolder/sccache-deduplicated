//! Cache observations of explicit compiler queries, never constructed
//! compiler/proxy objects. Every reuse verifies the actual filesystem inputs
//! (including absent lookups and selected executable/interpreter images).
use crate::build_runtime::{DiscoveryMode, discovery::ProbeWitness};
use anyhow::{Context, Result, ensure};
use lru::LruCache;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{Arc, Mutex},
};
use tokio::sync::Mutex as AsyncMutex;

const ENTRY_LIMIT: NonZeroUsize = NonZeroUsize::MIN.saturating_add(127);
const OUTPUT_LIMIT: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ProbeKey(blake3::Hash);

/// Only the actual probe operands participate in identity. The private
/// source has a fixed basename and content; its random scratch root is not
/// an operand of the compiler-identification contract.
pub(super) struct Invocation {
    executable: PathBuf,
    cwd: PathBuf,
    environment: BTreeMap<OsString, OsString>,
    arguments: Vec<OsString>,
    source: Option<Vec<u8>>,
}

impl Invocation {
    pub(super) fn new(
        executable: &Path,
        cwd: &Path,
        environment: &[(OsString, OsString)],
        arguments: Vec<OsString>,
        source: Option<Vec<u8>>,
    ) -> Self {
        Self {
            executable: executable.to_owned(),
            cwd: cwd.to_owned(),
            environment: environment.iter().cloned().collect(),
            arguments,
            source,
        }
    }

    fn key(&self) -> ProbeKey {
        fn field(hash: &mut blake3::Hasher, bytes: &[u8]) {
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        let mut hash = blake3::Hasher::new_derive_key("sccache physical compiler probe v1");
        field(&mut hash, self.executable.as_os_str().as_encoded_bytes());
        field(&mut hash, self.cwd.as_os_str().as_encoded_bytes());
        hash.update(&(self.arguments.len() as u64).to_le_bytes());
        for argument in &self.arguments {
            field(&mut hash, argument.as_encoded_bytes());
        }
        hash.update(&(self.environment.len() as u64).to_le_bytes());
        // The entire *effective probe* environment is part of the command
        // contract. A wrapper or host compiler may read arbitrary variables.
        // Store only its digest in the retained index, not its values.
        for (name, value) in &self.environment {
            field(&mut hash, name.as_encoded_bytes());
            field(&mut hash, value.as_encoded_bytes());
        }
        if let Some(source) = &self.source {
            hash.update(&[1]);
            field(&mut hash, source);
        } else {
            hash.update(&[0]);
        }
        ProbeKey(hash.finalize())
    }

    fn execute(self) -> Result<(Output, Option<ProbeWitness>)> {
        let private = tempfile::Builder::new()
            .prefix("sccache-probe-")
            .tempdir()?;
        let mut command = Command::new(&self.executable);
        command
            .current_dir(&self.cwd)
            .env_clear()
            .envs(self.environment)
            .args(self.arguments);
        if let Some(source) = self.source {
            let path = private.path().join("testfile.c");
            fs_err::write(&path, source)?;
            command.arg(path);
        }
        // A PATH search for the initial process happens before ptrace owns
        // it. An opaque script is likewise not a declared deterministic
        // compiler probe. Execute either with bounded capture, without memo.
        let witness = self.executable.is_absolute()
            && crate::build_runtime::executable::script_interpreter(&self.executable)
                .is_ok_and(|script| script.is_none());
        let mode = if witness {
            DiscoveryMode::Witness
        } else {
            DiscoveryMode::CaptureOnly
        };
        let (output, observed) =
            super::probe::run(command, private.path(), &BTreeSet::new(), None, mode)?;
        Ok((output, observed.probe_witness))
    }
}

struct Entry {
    output: Output,
    witness: ProbeWitness,
}

type Slot = Arc<AsyncMutex<Option<Entry>>>;

/// The retained index has fixed entry, evidence, and output bounds. A
/// per-query slot coalesces simultaneous misses without serializing unrelated
/// compiler queries. Cancelled or failed work never publishes a result.
pub(crate) struct ProbeMemo {
    slots: Mutex<LruCache<ProbeKey, Slot>>,
}

impl Default for ProbeMemo {
    fn default() -> Self {
        Self {
            slots: Mutex::new(LruCache::new(ENTRY_LIMIT)),
        }
    }
}

impl ProbeMemo {
    fn slot(&self, key: ProbeKey) -> Slot {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get(&key) {
            return Arc::clone(slot);
        }
        let slot = Arc::new(AsyncMutex::new(None));
        slots.put(key, Arc::clone(&slot));
        slot
    }

    fn discard(&self, key: &ProbeKey, slot: &Slot) {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slots
            .peek(key)
            .is_some_and(|existing| Arc::ptr_eq(existing, slot))
        {
            slots.pop(key);
        }
    }

    pub(super) async fn run(
        self: &Arc<Self>,
        invocation: Invocation,
        pool: &tokio::runtime::Handle,
    ) -> Result<Output> {
        let key = invocation.key();
        let slot = self.slot(key);
        let mut guard = Arc::clone(&slot).lock_owned().await;
        let memo = Arc::clone(self);
        // Keep ownership of the slot while blocking work actually runs.
        // Aborting a waiter cannot publish a stale result or let another
        // query race the still-running probe.
        super::preparation::blocking(pool, move || {
            let result = Self::query_locked(invocation, &mut guard);
            if !matches!(&result, Ok((_, true))) {
                memo.discard(&key, &slot);
            }
            result.map(|(output, _)| output)
        })
        .await?
    }

    fn query_locked(invocation: Invocation, entry: &mut Option<Entry>) -> Result<(Output, bool)> {
        let (_, _, cancellation) = super::preparation::discovery_limits();
        ensure!(!cancellation.is_cancelled(), "compiler probe cancelled");
        if let Some(previous) = entry.as_ref()
            && previous.witness.is_current()
        {
            ensure!(!cancellation.is_cancelled(), "compiler probe cancelled");
            trace!("verified compiler probe memo hit");
            return Ok((previous.output.clone(), true));
        }
        *entry = None;
        let (output, witness) = invocation.execute()?;
        ensure!(!cancellation.is_cancelled(), "compiler probe cancelled");
        let retained = output.status.success()
            && output.stdout.len().saturating_add(output.stderr.len()) <= OUTPUT_LIMIT
            && witness.as_ref().is_some_and(ProbeWitness::is_current);
        ensure!(!cancellation.is_cancelled(), "compiler probe cancelled");
        if retained {
            *entry = Some(Entry {
                output: output.clone(),
                witness: witness.context("missing reusable probe witness")?,
            });
        }
        Ok((output, retained))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[tokio::test]
    #[ignore = "requires Linux ptrace and GCC"]
    async fn concurrent_probe_reuse_and_negative_lookup_invalidation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let include = root.join("include");
        fs_err::create_dir(&include)?;
        // Installed-file reuse explicitly excludes the timestamp race window.
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        let environment = [
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
        ];
        let query = || {
            Invocation::new(
            Path::new("/usr/bin/gcc"), root, &environment,
            vec!["-E".into(), "-I".into(), include.clone().into_os_string()],
            Some(b"#if __has_include(\"optional.h\")\n#include \"optional.h\"\n#else\nMISSING_HEADER\n#endif\n".to_vec()),
        )
        };
        let memo = Arc::new(ProbeMemo::default());
        let pool = tokio::runtime::Handle::current();
        let (first, second) = tokio::join!(memo.run(query(), &pool), memo.run(query(), &pool));
        let first = first?;
        let second = second?;
        assert!(first.status.success());
        assert!(String::from_utf8_lossy(&first.stdout).contains("MISSING_HEADER"));
        // GCC emits the randomly allocated source path. Equality proves
        // that both callers obtained the same physical probe result.
        assert_eq!(first.stdout, second.stdout);
        fs_err::write(include.join("optional.h"), b"FOUND_HEADER\n")?;
        let changed = memo.run(query(), &pool).await?;
        assert!(changed.status.success());
        let output = String::from_utf8_lossy(&changed.stdout);
        assert!(output.contains("FOUND_HEADER"));
        assert!(!output.contains("MISSING_HEADER"));
        Ok(())
    }

    #[test]
    fn exact_effective_context_and_private_source_identity() -> Result<()> {
        let executable = Path::new("/usr/bin/gcc");
        let cwd = Path::new("/project");
        let env = [
            ("PATH".into(), "/usr/bin".into()),
            ("CC".into(), "gcc".into()),
        ];
        let query = |cwd: &Path, env: &[(OsString, OsString)], args: &[&str], source: &[u8]| {
            Invocation::new(
                executable,
                cwd,
                env,
                args.iter().map(OsString::from).collect(),
                Some(source.to_vec()),
            )
            .key()
        };
        let key = query(cwd, &env, &["-ccbin=/host/a", "-E"], b"source");
        assert!(
            key == query(
                cwd,
                &[env[1].clone(), env[0].clone()],
                &["-ccbin=/host/a", "-E"],
                b"source"
            )
        );
        assert!(key != query(cwd, &env, &["-ccbin=/host/b", "-E"], b"source"));
        assert!(
            key != query(
                Path::new("/another"),
                &env,
                &["-ccbin=/host/a", "-E"],
                b"source"
            )
        );
        assert!(key != query(cwd, &env, &["-ccbin=/host/a", "-E"], b"changed"));
        let memo = ProbeMemo::default();
        for index in 0..=ENTRY_LIMIT.get() {
            let _slot = memo.slot(ProbeKey(blake3::hash(&index.to_le_bytes())));
        }
        assert_eq!(
            memo.slots
                .lock()
                .map_err(|_| anyhow::anyhow!("memo poisoned"))?
                .len(),
            ENTRY_LIMIT.get()
        );
        Ok(())
    }
}
