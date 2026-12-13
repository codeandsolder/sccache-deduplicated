//! Shared actual-store fixture for worker owner-lease tests.

use std::collections::BTreeMap;

use anyhow::Result;

use crate::{ActionFingerprint, ActionMode, Artifact, NativeStore, ResultManifest};

pub fn publish(
    store: &NativeStore,
    marker: &str,
    data: &[u8],
) -> Result<(ActionFingerprint, ResultManifest)> {
    let fingerprint = ActionFingerprint {
        schema: marker.into(),
        components: BTreeMap::new(),
    };
    let stage = store.stage(data)?;
    let manifest = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "obj".into(),
            Artifact::File {
                blob: stage.reference(),
                mode: None,
            },
        )]),
        stdout: None,
        stderr: None,
    };
    store.publish(&fingerprint, &manifest, vec![stage], ActionMode::Refresh)?;
    Ok((fingerprint, manifest))
}

/// Valid distinct discovery receipts without an actual compiler process.
pub fn discovery(marker: &[u8]) -> Result<crate::wire::DependencyDiscovery> {
    use crate::{
        BuildPath,
        wire::{DependencyDiscovery, LinkRequest},
    };
    Ok(DependencyDiscovery::Link(vec![LinkRequest {
        arguments: vec![marker.to_vec()],
        cwd: BuildPath::new(b"/work".to_vec())?,
        environment: BTreeMap::new(),
        responses: BTreeMap::new(),
        snapshots: BTreeMap::new(),
        existing_paths: BTreeMap::new(),
    }]))
}
