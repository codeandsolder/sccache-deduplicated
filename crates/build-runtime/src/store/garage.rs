//! Garage is the durable content store. A worker owns S3 objects, not data
//! blocks: Garage manages physical compression, deduplication and reclamation.
//! Local materializations are disposable, bounded, and never an admission proof.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, BufReader, Read, Seek},
    num::NonZeroUsize,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, ensure};
use aws_credential_types::Credentials;
use aws_sigv4::{
    http_request::{PayloadChecksumKind, SignableBody, SignableRequest, SigningSettings, sign},
    sign::v4,
};
use lru::LruCache;
use serde::{Deserialize, Serialize};
use tempfile::{NamedTempFile, TempPath};
use ureq::{Agent, http::Request};

use crate::{BlobEncoding, BlobReader, BlobRef, ContentId, PeerId, StagedBlob};

#[derive(Deserialize)]
struct Configuration {
    endpoint: String,
    bucket: String,
    region: String,
    prefix: String,
    access_key: String,
    secret_key: String,
    #[serde(default = "default_materialization_bytes")]
    materialization_bytes: u64,
}

const fn default_materialization_bytes() -> u64 {
    2 << 30
}

/// Explicit connection file and stable object namespace for a worker.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct GarageStoreConfig {
    pub connection: PathBuf,
    pub owner: PeerId,
}

/// Shared S3 access for the trusted cache cluster. Credentials belong to its
/// dedicated bucket, never to the scheduler's control protocol.
pub struct GarageConnection {
    configuration: Configuration,
    credentials: Credentials,
    agent: Agent,
}

/// Identity of the exact object version whose bytes were verified into a stage.
pub(super) struct ObjectIdentity {
    key: String,
    etag: String,
    transient: bool,
}

struct ListedObject {
    size: u64,
    identity: ObjectIdentity,
}

struct Object {
    reader: ureq::BodyReader<'static>,
    identity: ObjectIdentity,
}

impl GarageConnection {
    /// Open the explicitly configured cluster object store.
    ///
    /// # Errors
    /// Invalid configuration or credentials file.
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        ensure!(
            path.is_absolute(),
            "Garage connection path must be absolute"
        );
        let configuration: Configuration = serde_json::from_slice(&fs::read(path)?)
            .context("invalid Garage connection configuration")?;
        let endpoint: ureq::http::Uri = configuration.endpoint.parse()?;
        ensure!(
            endpoint.scheme_str() == Some("http")
                && endpoint.authority().is_some()
                && endpoint.path() == "/"
                && endpoint.query().is_none(),
            "Garage endpoint must be a private HTTP origin (use a private network)"
        );
        ensure!(
            !configuration.bucket.is_empty()
                && !configuration.prefix.is_empty()
                && configuration
                    .bucket
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && configuration
                    .prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && configuration.materialization_bytes > 0,
            "invalid Garage CAS namespace or materialization budget"
        );
        let credentials = Credentials::new(
            &configuration.access_key,
            &configuration.secret_key,
            None,
            None,
            "garage-cas",
        );
        let agent = Agent::new_with_config(
            Agent::config_builder()
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(120)))
                .max_idle_connections(64)
                .max_idle_connections_per_host(64)
                .build(),
        );
        Ok(Arc::new(Self {
            configuration,
            credentials,
            agent,
        }))
    }

    fn bucket_url(&self) -> String {
        format!(
            "{}/{}",
            self.configuration.endpoint.trim_end_matches('/'),
            self.configuration.bucket
        )
    }

    fn owner_prefix(&self, owner: PeerId) -> String {
        format!("{}/owners/{owner}/", self.configuration.prefix)
    }

    fn key(&self, owner: PeerId, id: ContentId) -> String {
        format!(
            "{}{}",
            self.owner_prefix(owner),
            blake3::Hash::from_bytes(id.0).to_hex()
        )
    }

    fn url(&self, key: &str) -> String {
        format!("{}/{key}", self.bucket_url())
    }

    fn request<T>(&self, method: &str, url: &str, body: T) -> Result<Request<T>> {
        self.request_headers(method, url, body, &[])
    }

    fn request_headers<T>(
        &self,
        method: &str,
        url: &str,
        body: T,
        headers: &[(&str, &str)],
    ) -> Result<Request<T>> {
        let identity = self.credentials.clone().into();
        let mut settings = SigningSettings::default();
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.configuration.region)
            .name("s3")
            .time(SystemTime::now())
            .settings(settings)
            .build()?
            .into();
        let signable = SignableRequest::new(
            method,
            url,
            headers.iter().copied(),
            SignableBody::UnsignedPayload,
        )?;
        let mut builder = Request::builder().method(method).uri(url);
        for &(name, value) in headers {
            builder = builder.header(name, value);
        }
        let mut request = builder.body(body)?;
        let (instructions, _) = sign(signable, &params)?.into_parts();
        instructions.apply_to_request_http1x(&mut request);
        Ok(request)
    }

    fn put(&self, key: &str, file: File) -> Result<()> {
        let mut response = self.agent.run(self.request("PUT", &self.url(key), file)?)?;
        ensure!(
            response.status().is_success(),
            "Garage CAS PUT returned {}",
            response.status()
        );
        io::copy(&mut response.body_mut().as_reader(), &mut io::sink())?;
        Ok(())
    }

    fn get(&self, key: &str, transient: bool) -> Result<Option<Object>> {
        let mut response = self.agent.run(self.request("GET", &self.url(key), ())?)?;
        if response.status().as_u16() == 404 {
            io::copy(&mut response.body_mut().as_reader(), &mut io::sink())?;
            return Ok(None);
        }
        ensure!(
            response.status().is_success(),
            "Garage CAS GET returned {}",
            response.status()
        );
        let etag = response
            .headers()
            .get("etag")
            .context("Garage object has no ETag")?
            .to_str()?
            .to_owned();
        Ok(Some(Object {
            reader: response.into_body().into_reader(),
            identity: ObjectIdentity {
                key: key.to_owned(),
                etag,
                transient,
            },
        }))
    }

    /// Read an already authorized peer object; verify its BLAKE3 identity before use.
    /// # Errors
    /// Transport failure.
    pub fn get_owned(
        &self,
        owner: PeerId,
        blob: BlobRef,
    ) -> Result<Option<impl Read + 'static + use<>>> {
        Ok(self
            .get(&self.key(owner, blob.id), false)?
            .map(|object| object.reader))
    }

    /// Acquire a verified remote object, retaining its exact version for server-side copy.
    /// # Errors
    /// Invalid content, storage pressure or S3 failure.
    pub fn stage_owned(
        &self,
        store: &crate::NativeStore,
        owner: PeerId,
        blob: BlobRef,
    ) -> Result<Option<StagedBlob>> {
        let Some(object) = self.get(&self.key(owner, blob.id), false)? else {
            return Ok(None);
        };
        let mut staged = store.seal_expected_physical(blob, BlobEncoding::Raw, object.reader)?;
        staged.garage_source = Some(object.identity);
        Ok(Some(staged))
    }

    pub(crate) fn stage_transfer(
        &self,
        ticket: crate::wire::Ticket,
        blob: BlobRef,
        mut stage: crate::PhysicalStager,
    ) -> Result<StagedBlob> {
        let object = self
            .get(&self.transfer_key(ticket, blob), true)?
            .context("missing Garage transfer object")?;
        stage.read_from(object.reader)?;
        let mut staged = stage.finish()?;
        staged.garage_source = Some(object.identity);
        Ok(staged)
    }

    fn copy(&self, source: &ObjectIdentity, key: &str) -> Result<bool> {
        if source.key == key {
            return Ok(false);
        }
        let origin = format!("/{}/{}", self.configuration.bucket, source.key);
        let headers = [
            ("x-amz-copy-source", origin.as_str()),
            ("x-amz-copy-source-if-match", source.etag.as_str()),
        ];
        let mut response =
            self.agent
                .run(self.request_headers("PUT", &self.url(key), (), &headers)?)?;
        if matches!(response.status().as_u16(), 404 | 412) {
            io::copy(&mut response.body_mut().as_reader(), &mut io::sink())?;
            return Ok(false);
        }
        ensure!(
            response.status().is_success(),
            "Garage CAS COPY returned {}",
            response.status()
        );
        #[derive(Deserialize)]
        struct CopyResult {
            #[serde(rename = "ETag")]
            etag: String,
        }
        let copied: CopyResult =
            quick_xml::de::from_reader(BufReader::new(response.into_body().into_reader()))?;
        ensure!(
            !copied.etag.is_empty(),
            "Garage COPY did not publish an object"
        );
        Ok(true)
    }

    fn delete_key(&self, key: &str) -> Result<()> {
        let mut response = self
            .agent
            .run(self.request("DELETE", &self.url(key), ())?)?;
        ensure!(
            response.status().is_success(),
            "Garage CAS DELETE returned {}",
            response.status()
        );
        io::copy(&mut response.body_mut().as_reader(), &mut io::sink())?;
        Ok(())
    }

    fn list_owned(&self, owner: PeerId) -> Result<BTreeMap<ContentId, ListedObject>> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Object {
            key: String,
            size: u64,
            #[serde(rename = "ETag")]
            etag: String,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Page {
            #[serde(default)]
            contents: Vec<Object>,
            is_truncated: bool,
        }
        let prefix = self.owner_prefix(owner);
        let mut after = String::new();
        let mut found = BTreeMap::new();
        loop {
            let url = format!(
                "{}?list-type=2&prefix={prefix}&start-after={after}",
                self.bucket_url()
            );
            let response = self.agent.run(self.request("GET", &url, ())?)?;
            ensure!(
                response.status().is_success(),
                "Garage CAS LIST returned {}",
                response.status()
            );
            let page: Page =
                quick_xml::de::from_reader(BufReader::new(response.into_body().into_reader()))?;
            let old = after.clone();
            for object in page.contents {
                let hex = object
                    .key
                    .strip_prefix(&prefix)
                    .context("Garage returned an unrelated object")?;
                let id = ContentId(*blake3::Hash::from_hex(hex)?.as_bytes());
                after = object.key.clone();
                let listed = ListedObject {
                    size: object.size,
                    identity: ObjectIdentity {
                        key: object.key,
                        etag: object.etag,
                        transient: false,
                    },
                };
                ensure!(
                    found.insert(id, listed).is_none(),
                    "duplicate Garage listing member"
                );
            }
            if !page.is_truncated {
                return Ok(found);
            }
            ensure!(after > old, "Garage listing did not advance");
        }
    }

    /// Store a verified origin upload under its exact ticket and content ID.
    /// Temporary objects are independently reclaimable via bucket lifecycle.
    ///
    /// # Errors
    /// A digest mismatch or S3 failure.
    pub fn put_transfer_encoded(
        &self,
        ticket: crate::wire::Ticket,
        blob: BlobRef,
        encoding: BlobEncoding,
        reader: impl Read,
    ) -> Result<()> {
        let mut file = tempfile::tempfile()?;
        crate::transfer_native_blob(reader, io::sink(), &file, blob, encoding)?;
        file.rewind()?;
        self.put(&self.transfer_key(ticket, blob), file)
    }

    fn transfer_key(&self, ticket: crate::wire::Ticket, blob: BlobRef) -> String {
        format!(
            "transfers/{}/{}/{}",
            self.configuration.prefix,
            blake3::Hash::from_bytes(ticket.0).to_hex(),
            blake3::Hash::from_bytes(blob.id.0).to_hex()
        )
    }
}

struct Cached {
    path: TempPath,
    size: u64,
    version: crate::FileVersion,
}

struct Materializations {
    files: LruCache<ContentId, Cached>,
    bytes: u64,
}

pub(super) struct Garage {
    pub(super) connection: Arc<GarageConnection>,
    owner: PeerId,
    cache: Mutex<Materializations>,
    // Independent digest lanes prevent repeated hydration of one cold inode.
    lanes: [Mutex<()>; 64],
    directory: PathBuf,
    missing: Mutex<BTreeSet<ContentId>>,
}

impl Garage {
    pub(super) fn new(config: &GarageStoreConfig, root: &Path) -> Result<Self> {
        let connection = GarageConnection::open(&config.connection)?;
        let directory = root.join("materialized");
        if directory.try_exists()? {
            super::remove_transient_tree(&directory)?;
        }
        fs::create_dir(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        Ok(Self {
            connection,
            owner: config.owner,
            directory,
            cache: Mutex::new(Materializations {
                files: LruCache::new(
                    NonZeroUsize::new(65536).expect("nonzero materialization limit"),
                ),
                bytes: 0,
            }),
            lanes: std::array::from_fn(|_| Mutex::new(())),
            missing: Mutex::default(),
        })
    }

    pub(super) fn available(&self, id: ContentId) -> Result<bool> {
        Ok(!self
            .missing
            .lock()
            .map_err(|_| anyhow::anyhow!("Garage missing set poisoned"))?
            .contains(&id))
    }

    fn cached(&self, id: ContentId) -> Result<Option<File>> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("Garage materialization cache poisoned"))?;
        if let Some(entry) = cache.files.get(&id) {
            if let Ok(file) = File::open(&entry.path)
                && crate::FileVersion::from(&file.metadata()?) == entry.version
            {
                return Ok(Some(file));
            }
        }
        if let Some(entry) = cache.files.pop(&id) {
            cache.bytes -= entry.size;
        }
        Ok(None)
    }

    fn remember(&self, id: ContentId, path: TempPath, file: &File) -> Result<()> {
        let metadata = file.metadata()?;
        let size = metadata.len();
        let limit = self.connection.configuration.materialization_bytes;
        if size > limit {
            return Ok(());
        }
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("Garage materialization cache poisoned"))?;
        if let Some(entry) = cache.files.pop(&id) {
            cache.bytes -= entry.size;
        }
        while cache.bytes > limit - size || cache.files.len() == cache.files.cap().get() {
            let (_, entry) = cache
                .files
                .pop_lru()
                .context("Garage materialization accounting")?;
            cache.bytes -= entry.size;
        }
        cache.files.put(
            id,
            Cached {
                path,
                size,
                version: crate::FileVersion::from(&metadata),
            },
        );
        cache.bytes += size;
        Ok(())
    }

    pub(super) fn open(&self, blob: BlobRef) -> Result<Option<BlobReader>> {
        if let Some(file) = self.cached(blob.id)? {
            return Ok(Some(BlobReader::open(file, BlobEncoding::Raw)?));
        }
        let _lane = self.lanes[usize::from(blob.id.0[0]) % self.lanes.len()]
            .lock()
            .map_err(|_| anyhow::anyhow!("Garage hydration lane poisoned"))?;
        if let Some(file) = self.cached(blob.id)? {
            return Ok(Some(BlobReader::open(file, BlobEncoding::Raw)?));
        }
        let Some(reader) = self.connection.get_owned(self.owner, blob)? else {
            self.missing
                .lock()
                .map_err(|_| anyhow::anyhow!("Garage missing set poisoned"))?
                .insert(blob.id);
            return Ok(None);
        };
        let mut temporary = NamedTempFile::new_in(&self.directory)?;
        if let Err(error) = crate::copy_verified(reader, blob, temporary.as_file_mut()) {
            self.missing
                .lock()
                .map_err(|_| anyhow::anyhow!("Garage missing set poisoned"))?
                .insert(blob.id);
            return Err(error);
        }
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o400))?;
        let file = File::open(temporary.path())?;
        self.remember(blob.id, temporary.into_temp_path(), &file)?;
        self.missing
            .lock()
            .map_err(|_| anyhow::anyhow!("Garage missing set poisoned"))?
            .remove(&blob.id);
        Ok(Some(BlobReader::open(file, BlobEncoding::Raw)?))
    }

    // Only the durable mutation owner can publish or delete an object.
    pub(super) fn put_all(&self, blobs: &[&StagedBlob]) -> Result<()> {
        if blobs.len() <= 1 {
            for blob in blobs {
                self.put(blob)?;
            }
            return Ok(());
        }
        std::thread::scope(|scope| {
            let jobs = blobs
                .chunks(blobs.len().div_ceil(8))
                .map(|chunk| {
                    scope.spawn(move || {
                        for blob in chunk {
                            self.put(blob)?;
                        }
                        Ok::<_, anyhow::Error>(())
                    })
                })
                .collect::<Vec<_>>();
            for job in jobs {
                job.join()
                    .map_err(|_| anyhow::anyhow!("Garage uploader panicked"))??;
            }
            Ok(())
        })
    }

    pub(super) fn put(&self, blob: &StagedBlob) -> Result<()> {
        ensure!(
            blob.encoding == BlobEncoding::Raw,
            "Garage requires raw logical content"
        );
        let key = self.connection.key(self.owner, blob.reference.id);
        let copied = match &blob.garage_source {
            Some(source) => self.connection.copy(source, &key)?,
            None => false,
        };
        if !copied {
            self.connection.put(&key, blob.open_file()?)?;
        }
        if let Some(source) = &blob.garage_source
            && source.transient
            && let Err(error) = self.connection.delete_key(&source.key)
        {
            // The object is already durable. Lifecycle expiration also removes
            // abandoned staging objects; cleanup failure cannot undo publication.
            log::warn!("Garage transfer cleanup failed: {error:#}");
        }
        self.missing
            .lock()
            .map_err(|_| anyhow::anyhow!("Garage missing set poisoned"))?
            .remove(&blob.reference.id);
        Ok(())
    }

    pub(super) fn install(&self, blob: StagedBlob) -> Result<super::space::StagingReservation> {
        let file = blob.open_file()?;
        let StagedBlob {
            path,
            reference,
            reservation,
            ..
        } = blob;
        self.remember(reference.id, path, &file)?;
        Ok(reservation)
    }

    pub(super) fn delete(&self, id: ContentId) -> Result<()> {
        self.connection
            .delete_key(&self.connection.key(self.owner, id))?;
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("Garage materialization cache poisoned"))?;
        if let Some(entry) = cache.files.pop(&id) {
            cache.bytes -= entry.size;
        }
        drop(cache);
        self.missing
            .lock()
            .map_err(|_| anyhow::anyhow!("Garage missing set poisoned"))?
            .remove(&id);
        Ok(())
    }

    pub(super) fn can_copy_from(&self, source: &Self) -> bool {
        self.connection.bucket_url() == source.connection.bucket_url() && self.owner != source.owner
    }

    pub(super) fn seed_from(&self, source: &Self, blobs: &BTreeMap<ContentId, u64>) -> Result<()> {
        ensure!(
            self.can_copy_from(source),
            "Garage seed requires independent owners in one bucket"
        );
        let listed = source.connection.list_owned(source.owner)?;
        let objects = blobs
            .iter()
            .map(|(id, size)| {
                let object = listed.get(id).context("Garage seed object missing")?;
                ensure!(object.size == *size, "Garage seed object size changed");
                Ok((id, &object.identity))
            })
            .collect::<Result<Vec<_>>>()?;
        let chunk = objects.len().div_ceil(16).max(1);
        std::thread::scope(|scope| {
            let jobs = objects
                .chunks(chunk)
                .map(|objects| {
                    scope.spawn(move || {
                        for (id, object) in objects {
                            ensure!(
                                self.connection
                                    .copy(object, &self.connection.key(self.owner, **id))?,
                                "Garage seed source disappeared or changed"
                            );
                        }
                        Ok::<_, anyhow::Error>(())
                    })
                })
                .collect::<Vec<_>>();
            for job in jobs {
                job.join()
                    .map_err(|_| anyhow::anyhow!("Garage seed copy panicked"))??;
            }
            Ok::<_, anyhow::Error>(())
        })?;
        let mut missing = self
            .missing
            .lock()
            .map_err(|_| anyhow::anyhow!("Garage missing set poisoned"))?;
        for id in blobs.keys() {
            missing.remove(id);
        }
        Ok(())
    }

    pub(super) fn recover(&self, live: &BTreeSet<ContentId>) -> Result<()> {
        let owned = self
            .connection
            .list_owned(self.owner)?
            .into_keys()
            .collect::<BTreeSet<_>>();
        for &id in owned.difference(live) {
            self.delete(id)?;
        }
        self.missing
            .lock()
            .map_err(|_| anyhow::anyhow!("Garage missing set poisoned"))?
            .extend(live.difference(&owned).copied());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NativeStore, SpacePolicy};

    #[test]
    #[ignore = "requires the isolated Garage S3 fixture"]
    fn garage_owns_payloads_across_reopen_copy_and_eviction() -> Result<()> {
        let connection = std::env::temp_dir().join(".sccache-garage.json");
        ensure!(connection.is_file(), "Garage fixture not configured");
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        let owner_a = PeerId::from_digest([0xa1; 32]);
        let owner_b = PeerId::from_digest([0xb2; 32]);
        let policy = SpacePolicy {
            min_available_bytes: 1 << 20,
            target_available_bytes: 2 << 20,
            max_resident_bytes: Some(64 << 20),
            target_resident_bytes: Some(64 << 20),
            max_evictions_per_pass: 8,
            gc_batch: 16,
        };
        let open = |root: &Path, owner| {
            NativeStore::open_managed_garage(
                18,
                root,
                root,
                policy,
                GarageStoreConfig {
                    connection: connection.clone(),
                    owner,
                },
            )
        };
        let store_a = open(a.path(), owner_a)?;
        let store_b = open(b.path(), owner_b)?;
        let garage = store_a
            .garage_connection()
            .context("missing Garage backend")?;
        let mut bytes = vec![0x5a; 2 << 20];
        bytes[700_001] = 3;
        let stage = store_a.stage(bytes.as_slice())?;
        let blob = stage.reference();
        let tree = NativeStore::blob_retention_manifest(blob)?;
        let id = store_a.publish_tree(&tree, vec![stage])?;
        ensure!(
            fs::read_dir(a.path().join("blobs"))?.next().is_none(),
            "durable local CAS copy"
        );
        let mut copied = garage
            .stage_owned(&store_b, owner_a, blob)?
            .context("missing Garage source")?;
        copied.admit_standalone(&store_b)?;
        let id_b = store_b.publish_tree(&tree, vec![copied])?;
        assert_eq!(id, id_b);
        drop(store_b);
        let store_b = open(b.path(), owner_b)?;
        let lease = store_b.lookup_tree(id)?.context("reopened Garage tree")?;
        let mut actual = Vec::new();
        lease.open_blob(blob.id)?.read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        drop(lease);
        assert!(matches!(
            store_a.evict_tree(id)?,
            crate::Eviction::Removed { .. }
        ));
        assert_eq!(store_a.collect_garbage(16)?.blobs, 1);
        assert!(garage.get_owned(owner_a, blob)?.is_none());
        let mut actual = Vec::new();
        garage
            .get_owned(owner_b, blob)?
            .context("other owner's blob removed")?
            .read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        // Upload a verified but unindexed object, as after a crash between S3
        // acknowledgement and the semantic catalog transaction.
        let orphan_bytes = b"uncommitted";
        let orphan = store_b.stage(orphan_bytes.as_slice())?;
        let orphan_ref = orphan.reference();
        store_b
            .inner
            .garage
            .as_ref()
            .context("Garage backend")?
            .put(&orphan)?;
        drop(orphan);
        drop(store_b);
        let store_b = open(b.path(), owner_b)?;
        assert!(garage.get_owned(owner_b, orphan_ref)?.is_none());
        assert!(store_b.lookup_tree(id)?.is_some());
        // Ticket data is verified and copied before it is reclaimed.
        let ticket = crate::wire::Ticket([3; 32]);
        let input = BlobRef {
            id: ContentId::of(b"ticket data"),
            size: 11,
        };
        garage.put_transfer_encoded(ticket, input, BlobEncoding::Raw, &b"ticket data"[..])?;
        let stage = store_b.prepare_physical(input, BlobEncoding::Raw)?;
        let mut staged = garage.stage_transfer(ticket, input, stage)?;
        staged.admit_standalone(&store_b)?;
        store_b.publish_tree(&NativeStore::blob_retention_manifest(input)?, vec![staged])?;
        assert!(
            garage
                .get(&garage.transfer_key(ticket, input), true)?
                .is_none()
        );
        assert!(garage.get_owned(owner_b, input)?.is_some());
        Ok(())
    }
}
