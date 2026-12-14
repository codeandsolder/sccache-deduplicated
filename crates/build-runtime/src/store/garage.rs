//! Experimental shared Garage object store. The native store is the local
//! materialization cache; Garage owns shared immutable blob payloads.
use std::{
    fs, io,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, ensure};
use aws_credential_types::Credentials;
use aws_sigv4::{
    http_request::{PayloadChecksumKind, SignableBody, SignableRequest, SigningSettings, sign},
    sign::v4,
};
use serde::Deserialize;
use ureq::{Agent, http::Request};

use crate::{BlobEncoding, BlobRef, ContentId, NativeStore, StagedBlob};

#[derive(Deserialize)]
struct Configuration {
    endpoint: String,
    bucket: String,
    region: String,
    prefix: String,
    access_key: String,
    secret_key: String,
}

pub(super) struct Garage {
    configuration: Configuration,
    credentials: Credentials,
    agent: Agent,
}

impl Garage {
    pub(super) fn configured(root: &Path) -> Result<Option<Arc<Self>>> {
        for parent in root.ancestors().skip(1) {
            let path = parent.join(".sccache-garage.json");
            let contents = match fs::read(&path) {
                Ok(contents) => contents,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let configuration: Configuration =
                serde_json::from_slice(&contents).context("invalid Garage CAS configuration")?;
            ensure!(
                configuration.endpoint.starts_with("http://127.0.0.1:"),
                "experimental Garage CAS requires a loopback endpoint"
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
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "invalid Garage CAS namespace"
            );
            let credentials = Credentials::new(
                &configuration.access_key,
                &configuration.secret_key,
                None,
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
            return Ok(Some(Arc::new(Self {
                configuration,
                credentials,
                agent,
            })));
        }
        Ok(None)
    }

    fn key(&self, id: ContentId, encoding: BlobEncoding) -> String {
        let representation = match encoding {
            BlobEncoding::Raw => "raw",
            BlobEncoding::ZstdChunks => "zstd",
        };
        format!(
            "{}/{}/{}/{representation}/{}",
            self.configuration.endpoint.trim_end_matches('/'),
            self.configuration.bucket,
            self.configuration.prefix,
            blake3::Hash::from_bytes(id.0).to_hex()
        )
    }

    fn request<T>(&self, method: &str, url: &str, body: T) -> Result<Request<T>> {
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
            std::iter::empty(),
            SignableBody::UnsignedPayload,
        )?;
        let mut request = Request::builder().method(method).uri(url).body(body)?;
        let (instructions, _) = sign(signable, &params)?.into_parts();
        instructions.apply_to_request_http1x(&mut request);
        Ok(request)
    }

    pub(super) fn publish_staged(&self, mut staged: Vec<StagedBlob>) -> Result<Vec<StagedBlob>> {
        // Transfer independent payloads before entering the local publication
        // transaction. The bucket is content-addressed, not action-addressed.
        if staged.len() <= 1 {
            for blob in &mut staged {
                if !blob.garage_present {
                    self.put(blob)?;
                    blob.garage_present = true;
                }
            }
            return Ok(staged);
        }
        let chunk = staged.len().div_ceil(8).max(1);
        std::thread::scope(|scope| {
            let jobs = staged
                .chunks_mut(chunk)
                .map(|blobs| {
                    scope.spawn(move || {
                        for blob in blobs {
                            if !blob.garage_present {
                                self.put(blob)?;
                                blob.garage_present = true;
                            }
                        }
                        Ok::<_, anyhow::Error>(())
                    })
                })
                .collect::<Vec<_>>();
            for job in jobs {
                job.join()
                    .map_err(|_| anyhow::anyhow!("Garage uploader panicked"))??;
            }
            Ok::<_, anyhow::Error>(())
        })?;
        Ok(staged)
    }

    fn put(&self, blob: &StagedBlob) -> Result<()> {
        let url = self.key(blob.reference.id, blob.encoding);
        let file = blob.open_file()?;
        let mut response = self.agent.run(self.request("PUT", &url, file)?)?;
        ensure!(
            response.status().is_success(),
            "Garage CAS PUT returned {}",
            response.status()
        );
        io::copy(response.body_mut().as_reader(), &mut io::sink())?;
        Ok(())
    }

    pub(super) fn fetch(&self, store: &NativeStore, blob: BlobRef) -> Result<Option<StagedBlob>> {
        for encoding in [BlobEncoding::ZstdChunks, BlobEncoding::Raw] {
            let url = self.key(blob.id, encoding);
            let mut response = self.agent.run(self.request("GET", &url, ())?)?;
            if response.status().as_u16() == 404 {
                io::copy(response.body_mut().as_reader(), &mut io::sink())?;
                continue;
            }
            ensure!(
                response.status().is_success(),
                "Garage CAS GET returned {}",
                response.status()
            );
            let mut stage =
                store.seal_expected_physical(blob, encoding, response.body_mut().as_reader())?;
            stage.garage_present = stage.encoding == encoding;
            return Ok(Some(stage));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BlobAcquisition;
    use std::{io::Read, time::Instant};

    #[tokio::test]
    async fn garage_shared_cas_recovers_after_owner_is_gone() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let first = temp.path().join("first");
        let store = NativeStore::open(&first)?;
        if store.inner.garage.is_none() {
            return Ok(());
        }
        let bytes = b"immutable Garage CAS round trip";
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let stage = store.stage(&bytes[..])?;
        let lease = store
            .acquire_blob(
                blob,
                Instant::now() + Duration::from_secs(30),
                std::future::pending(),
                || async { Ok(BlobAcquisition::staged(stage)) },
            )
            .await?;
        drop(lease);
        drop(store);
        fs::remove_dir_all(first)?;
        let store = NativeStore::open(&temp.path().join("second"))?;
        let _lease = store
            .acquire_blob(
                blob,
                Instant::now() + Duration::from_secs(30),
                std::future::pending(),
                || async { anyhow::bail!("origin must not be required") },
            )
            .await?;
        let mut actual = Vec::new();
        store
            .open_available_blob(blob)?
            .context("missing materialized blob")?
            .read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        Ok(())
    }
}
