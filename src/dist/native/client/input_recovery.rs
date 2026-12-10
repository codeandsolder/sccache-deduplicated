//! Input retries are either a transient interruption of a live operation
//! or definitive rejection of one exact worker offer. Do not retry generic
//! protocol conflicts or reopen a source against a rejected reservation.
use anyhow::{Context, Result};
use std::time::Duration;

use crate::build_runtime::{
    BlobDestinationError, LocalUploadError, NativeInputRejected, NativeServiceBusy,
    StageSpaceExhausted,
    wire::{InputDemand, RoutedTreeOffer, Ticket},
};

use super::super::{lease_revoked, retryable_transport_error};

pub(super) enum DemandAttempt {
    Advanced,
    Retry(InputFailure),
}

pub(super) enum InputFailure {
    Interrupted(anyhow::Error),
    Expired(anyhow::Error),
}

impl InputFailure {
    pub(super) fn classify(error: anyhow::Error) -> Result<DemandAttempt> {
        if terminal_io(&error) {
            return Err(error);
        }
        let failure = if lease_revoked(&error) {
            Self::Expired(error)
        } else if retryable_transport_error(&error)
            || error.is::<NativeServiceBusy>()
            || error.is::<StageSpaceExhausted>()
        {
            Self::Interrupted(error)
        } else {
            return Err(error);
        };
        Ok(DemandAttempt::Retry(failure))
    }

    fn cause(&self) -> &anyhow::Error {
        match self {
            Self::Interrupted(error) | Self::Expired(error) => error,
        }
    }

    fn error(self) -> anyhow::Error {
        match self {
            Self::Interrupted(error) | Self::Expired(error) => error,
        }
    }

    pub(super) fn exhausted(self) -> anyhow::Error {
        self.error()
            .context("native input recovery deadline exceeded")
    }
}

fn terminal_io(error: &anyhow::Error) -> bool {
    error.is::<LocalUploadError>() || error.is::<BlobDestinationError>()
}

/// A complete rejected payload disqualifies this source, not its lease.
/// Local reader and receiver storage failures remain terminal.
pub(super) fn rejected_source(error: &anyhow::Error) -> bool {
    !terminal_io(error)
        && (error.is::<NativeInputRejected>()
            || error
                .downcast_ref::<wreq::Error>()
                .and_then(wreq::Error::status)
                == Some(http::StatusCode::UNPROCESSABLE_ENTITY))
}

struct Observation {
    demand: InputDemand,
    ticket: Ticket,
    missing: bool,
    failure: InputFailure,
}

pub(super) struct InputRecovery {
    last: Option<Observation>,
    delay: Duration,
}

impl Default for InputRecovery {
    fn default() -> Self {
        Self {
            last: None,
            delay: Duration::from_millis(25),
        }
    }
}

impl InputRecovery {
    /// The receiving worker must observe a different reservation after an
    /// authoritative expiration. An unchanged live offer is only replayable
    /// following a transient interruption. Reduced missing stages are
    /// evidence of actual progress even when the ticket is unchanged.
    pub(super) fn observe(&mut self, demand: InputDemand, offer: &RoutedTreeOffer) -> Result<()> {
        if let Some(last) = self.last.take() {
            if last.demand != demand {
                self.clear();
            } else {
                if last.ticket == offer.ticket && matches!(last.failure, InputFailure::Expired(_)) {
                    return Err(last.failure.error())
                        .context("native scheduler returned an already rejected input offer");
                }
                if last.missing && offer.missing.is_empty() {
                    self.clear();
                }
            }
        }
        Ok(())
    }

    /// Keep a single backoff across replacement offers for the same demand.
    /// A new ticket alone does not mean that content has moved.
    pub(super) fn retry(
        &mut self,
        demand: InputDemand,
        offer: &RoutedTreeOffer,
        failure: InputFailure,
    ) -> Duration {
        debug!(
            "recovering native input {:?} after {:#}; next observation in {:?}",
            demand,
            failure.cause(),
            self.delay
        );
        self.last = Some(Observation {
            demand,
            ticket: offer.ticket,
            missing: !offer.missing.is_empty(),
            failure,
        });
        let delay = self.delay;
        self.delay = (delay * 2).min(Duration::from_millis(250));
        delay
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{BlobRef, ContentId, NativeLeaseRejected, NativeStore, PeerId};
    use anyhow::bail;

    fn offer() -> Result<(InputDemand, RoutedTreeOffer)> {
        let blob = BlobRef {
            id: ContentId::of(b"payload"),
            size: 7,
        };
        let manifest = NativeStore::blob_retention_manifest(blob)?;
        let tree = manifest.id()?;
        Ok((
            InputDemand { tree, blob },
            RoutedTreeOffer {
                ticket: Ticket([1; 32]),
                id: tree,
                missing: vec![blob],
                worker: PeerId::from_digest([2; 32]),
                routes: sccache_peer_identity::RouteSet::new("127.0.0.1:12345".parse()?, []),
            },
        ))
    }

    fn failure(error: anyhow::Error) -> Result<InputFailure> {
        match InputFailure::classify(error)? {
            DemandAttempt::Retry(failure) => Ok(failure),
            DemandAttempt::Advanced => bail!("expected retry"),
        }
    }

    #[test]
    fn expired_offer_cannot_reopen_source_again_without_replacement() -> Result<()> {
        let (demand, mut offer) = offer()?;
        let mut recovery = InputRecovery::default();
        recovery.observe(demand, &offer)?;
        let delay = recovery.retry(
            demand,
            &offer,
            failure(NativeLeaseRejected::Expired.into())?,
        );
        assert!(recovery.observe(demand, &offer).is_err());
        let mut recovery = InputRecovery::default();
        recovery.retry(
            demand,
            &offer,
            failure(NativeLeaseRejected::Expired.into())?,
        );
        offer.ticket = Ticket([3; 32]);
        recovery.observe(demand, &offer)?;
        let repeated = recovery.retry(
            demand,
            &offer,
            failure(NativeLeaseRejected::Expired.into())?,
        );
        assert!(repeated > delay);
        offer.ticket = Ticket([4; 32]);
        offer.missing.clear();
        recovery.observe(demand, &offer)?;
        let progressed = recovery.retry(demand, &offer, failure(NativeServiceBusy.into())?);
        assert_eq!(progressed, delay);
        Ok(())
    }

    #[test]
    fn interrupted_live_offer_can_replay_and_staged_progress_resets_delay() -> Result<()> {
        let (demand, mut offer) = offer()?;
        let mut recovery = InputRecovery::default();
        let transient = || std::io::Error::from(std::io::ErrorKind::ConnectionReset).into();
        let first = recovery.retry(demand, &offer, failure(transient())?);
        recovery.observe(demand, &offer)?;
        let second = recovery.retry(demand, &offer, failure(transient())?);
        assert!(second > first);
        offer.missing.clear();
        recovery.observe(demand, &offer)?;
        assert_eq!(recovery.retry(demand, &offer, failure(transient())?), first);
        Ok(())
    }

    #[test]
    fn provenance_overrides_transport_like_error_kinds() {
        let broken = || std::io::Error::from(std::io::ErrorKind::BrokenPipe);
        let source = anyhow::Error::new(broken()).context(LocalUploadError);
        assert!(InputFailure::classify(source).is_err());
        let destination = anyhow::Error::new(broken()).context(BlobDestinationError);
        assert!(InputFailure::classify(destination).is_err());
        assert!(InputFailure::classify(NativeLeaseRejected::Unauthorized.into()).is_err());
        assert!(rejected_source(&NativeInputRejected.into()));
        assert!(!rejected_source(
            &anyhow::Error::new(NativeInputRejected).context(LocalUploadError)
        ));
    }

    #[tokio::test]
    async fn http_statuses_distinguish_expired_transient_and_terminal_rejections() -> Result<()> {
        use tokio::io::AsyncWriteExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let cases = [
            (http::StatusCode::GONE, "410 Gone"),
            (
                http::StatusCode::SERVICE_UNAVAILABLE,
                "503 Service Unavailable",
            ),
            (http::StatusCode::CONFLICT, "409 Conflict"),
            (http::StatusCode::NOT_IMPLEMENTED, "501 Not Implemented"),
            (
                http::StatusCode::HTTP_VERSION_NOT_SUPPORTED,
                "505 HTTP Version Not Supported",
            ),
            (
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "500 Internal Server Error",
            ),
            (
                http::StatusCode::UNPROCESSABLE_ENTITY,
                "422 Unprocessable Entity",
            ),
        ];
        let server =
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt as _;
                for (_, response) in cases {
                    let (mut stream, _) = listener.accept().await?;
                    let mut header = Vec::new();
                    // Consume only one complete bounded GET request header.
                    while !header.ends_with(b"\r\n\r\n") {
                        anyhow::ensure!(header.len() < 8192, "oversized fixture request");
                        header.push(stream.read_u8().await?);
                    }
                    stream.write_all(format!(
                    "HTTP/1.1 {response}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ).as_bytes()).await?;
                }
                Ok::<_, anyhow::Error>(())
            });
        let client = wreq::Client::builder().no_proxy().build()?;
        for (status, _) in cases {
            let error = client
                .get(format!("http://{address}/"))
                .timeout(Duration::from_secs(3))
                .send()
                .await?
                .error_for_status()
                .err()
                .context("expected HTTP rejection")?;
            assert_eq!(error.status(), Some(status));
            let error = anyhow::Error::new(error);
            assert_eq!(
                rejected_source(&error),
                status == http::StatusCode::UNPROCESSABLE_ENTITY
            );
            let result = InputFailure::classify(error);
            match status {
                http::StatusCode::GONE => assert!(matches!(
                    result,
                    Ok(DemandAttempt::Retry(InputFailure::Expired(_)))
                )),
                http::StatusCode::SERVICE_UNAVAILABLE => assert!(matches!(
                    result,
                    Ok(DemandAttempt::Retry(InputFailure::Interrupted(_)))
                )),
                _ => assert!(result.is_err()),
            }
        }
        server.await??;
        Ok(())
    }
}
