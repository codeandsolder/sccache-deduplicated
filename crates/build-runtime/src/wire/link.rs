//! Portable declarations for late-bound native linker input discovery.
use super::{
    BTreeMap, BlobRef, ContentId, Deserialize, ExecutionRoot, Result, ResultManifest, Serialize,
    TreeId, TreeManifest, ensure,
};
use crate::{Artifact, BuildPath, CommandSpec, TreeLayer};
use bincode::Options as _;

/// Worker execution uses the relay arguments; the ordinary command is the
/// equivalent direct-link invocation used for the fully resolved action key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkContinuation {
    pub control: BuildPath,
    pub relay_arguments: Vec<Vec<u8>>,
    pub max_requests: u32,
}

impl LinkContinuation {
    pub(crate) fn validate(&self) -> Result<()> {
        self.control.validate()?;
        ensure!(
            self.control.as_bytes() != b"/",
            "invalid linker control path"
        );
        ensure!(self.max_requests > 0, "zero linker request limit");
        ensure!(
            !self.relay_arguments.is_empty()
                && self.relay_arguments.iter().all(|arg| !arg.contains(&0)),
            "invalid linker relay arguments"
        );
        Ok(())
    }
}

/// Byte-preserving observation of the compiler's actual linker invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRequest {
    pub arguments: Vec<Vec<u8>>,
    pub cwd: BuildPath,
    pub environment: BTreeMap<Vec<u8>, Vec<u8>>,
    pub responses: BTreeMap<usize, Vec<u8>>,
    pub existing_paths: BTreeMap<Vec<u8>, BuildPath>,
}

impl LinkRequest {
    /// Validate metadata received from an authenticated worker.
    /// # Errors
    /// Malformed path, argument, environment or response-file index.
    pub fn validate(&self) -> Result<()> {
        self.cwd.validate()?;
        ensure!(
            self.arguments.iter().all(|arg| !arg.contains(&0)),
            "invalid linker argument"
        );
        for (name, value) in &self.environment {
            ensure!(
                !name.is_empty()
                    && !name.contains(&0)
                    && !name.contains(&b'=')
                    && !value.contains(&0),
                "invalid linker environment"
            );
        }
        ensure!(
            self.responses.keys().all(|&index| self
                .arguments
                .get(index)
                .is_some_and(|arg| arg.starts_with(b"@"))),
            "invalid linker response-file index"
        );
        for (path, resolved) in &self.existing_paths {
            ensure!(
                !path.is_empty() && !path.contains(&0),
                "invalid observed linker path"
            );
            resolved.validate()?;
        }
        Ok(())
    }
}

/// Sequence numbers make worker requests and origin responses replayable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkDemand {
    pub sequence: u32,
    pub request: LinkRequest,
}

/// Append-only root recipe with the real executable and exact command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkResolution {
    pub root: ExecutionRoot,
    pub command: CommandSpec,
}

impl LinkResolution {
    /// Verify that discovery only appends immutable inputs; neither the
    /// existing codegen snapshot nor the observed argv may be replaced.
    /// # Errors
    /// Changed previous recipe, unsupported placement, or invalid command.
    pub fn validate(&self, demand: &LinkDemand, previous: &ExecutionRoot) -> Result<()> {
        self.command.validate()?;
        self.root.recipe.validate()?;
        ensure!(
            self.command.stdin.is_none()
                && self.command.arguments == demand.request.arguments
                && self.command.cwd == demand.request.cwd,
            "resolved linker differs from observed invocation"
        );
        ensure!(
            self.root.recipe.directories == previous.recipe.directories
                && self.root.recipe.layers.starts_with(&previous.recipe.layers),
            "late link root replaces an admitted input layer"
        );
        for TreeLayer {
            source,
            destination,
            ..
        } in &self.root.recipe.layers[previous.recipe.layers.len()..]
        {
            ensure!(
                source.is_none() && destination.is_none(),
                "late linker input is not a root extension"
            );
        }
        Ok(())
    }
}

/// A discovery receipt contains only the observed invocations, never final
/// executable bytes. Re-resolve against the current origin before looking
/// up the complete action identity.
pub const LINK_DISCOVERY_OUTPUT: &str = "link-discovery";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkDiscovery {
    pub requests: Vec<LinkRequest>,
}

impl LinkDiscovery {
    /// # Errors
    /// Invalid or empty discovery.
    pub fn encode(&self) -> Result<Vec<u8>> {
        ensure!(!self.requests.is_empty(), "empty linker discovery");
        for request in &self.requests {
            request.validate()?;
        }
        Ok(bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(self)?)
    }

    /// # Errors
    /// Malformed, empty or oversized discovery.
    pub fn decode(bytes: &[u8], max_requests: u32) -> Result<Self> {
        let discovery: Self = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .with_limit(u64::try_from(bytes.len())?)
            .deserialize(bytes)?;
        ensure!(
            u32::try_from(discovery.requests.len())? <= max_requests,
            "too many linker requests"
        );
        ensure!(!discovery.requests.is_empty(), "empty linker discovery");
        for request in &discovery.requests {
            request.validate()?;
        }
        Ok(discovery)
    }

    /// # Errors
    /// Invalid or unencodable discovery metadata.
    pub fn manifest(&self) -> Result<ResultManifest> {
        let bytes = self.encode()?;
        Ok(ResultManifest {
            outputs: BTreeMap::from([(
                LINK_DISCOVERY_OUTPUT.into(),
                Artifact::File {
                    blob: BlobRef {
                        id: ContentId::of(&bytes),
                        size: u64::try_from(bytes.len())?,
                    },
                    mode: None,
                },
            )]),
            stdout: None,
            stderr: None,
        })
    }

    /// # Errors
    /// A receipt other than the one independent discovery artifact.
    pub fn reference(manifest: &ResultManifest) -> Result<BlobRef> {
        ensure!(
            manifest.stdout.is_none() && manifest.stderr.is_none() && manifest.outputs.len() == 1,
            "invalid linker discovery receipt"
        );
        let Some(Artifact::File { blob, mode: None }) = manifest.outputs.get(LINK_DISCOVERY_OUTPUT)
        else {
            anyhow::bail!("missing linker discovery artifact");
        };
        ensure!(blob.size > 0, "empty linker discovery artifact");
        Ok(*blob)
    }
}

/// Authenticated origin response with manifests for the new inputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkSupply {
    pub sequence: u32,
    pub resolution: LinkResolution,
    pub manifests: BTreeMap<TreeId, TreeManifest>,
}
