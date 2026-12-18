//! Immutable direct-driver invocation prepared at the origin.
use std::{collections::BTreeMap, ffi::OsString, path::PathBuf};

#[derive(Clone)]
pub(super) struct CapturedInvocation {
    pub arguments: Vec<OsString>,
    pub cwd: PathBuf,
    pub environment: BTreeMap<OsString, OsString>,
}
