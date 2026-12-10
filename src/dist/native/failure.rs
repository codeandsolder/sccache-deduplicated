//! One interpretation of native failure provenance; replay policy remains
//! specific to the operation, particularly for non-idempotent admission.
use std::{fmt, io};

use crate::build_runtime::{
    BlobDestinationError, LocalUploadError, NativeInputRejected, NativeLeaseRejected,
    NativeServiceBusy, StageSpaceExhausted, wire::LeaseRenewalFailure,
};

/// A complete HTTP rejection whose bounded body was retained for diagnostics.
#[derive(Debug)]
pub(crate) struct ControlHttpFailure {
    pub(crate) status: http::StatusCode,
    pub(crate) message: String,
}

impl fmt::Display for ControlHttpFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ControlHttpFailure {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeFailure {
    LocalIo,
    Expired,
    Rejected,
    SourceRejected,
    Conflict,
    Busy,
    StoragePressure,
    Interrupted,
    Deferred,
    Disconnected,
    Terminal,
}

impl NativeFailure {
    pub(crate) fn classify(error: &anyhow::Error) -> Self {
        // An explicitly attributed source or destination failure is not a
        // network failure, even when its underlying errno looks transient.
        if error.is::<LocalUploadError>() || error.is::<BlobDestinationError>() {
            return Self::LocalIo;
        }
        if let Some(rejection) = error.downcast_ref::<NativeLeaseRejected>() {
            return match rejection {
                NativeLeaseRejected::Expired => Self::Expired,
                NativeLeaseRejected::Unauthorized => Self::Rejected,
            };
        }
        if let Some(failure) = error.downcast_ref::<LeaseRenewalFailure>() {
            return match failure {
                LeaseRenewalFailure::Expired => Self::Expired,
                LeaseRenewalFailure::Unauthorized => Self::Rejected,
                LeaseRenewalFailure::Busy => Self::Busy,
                LeaseRenewalFailure::Unavailable => Self::Interrupted,
            };
        }
        if error.is::<NativeInputRejected>() {
            return Self::SourceRejected;
        }
        if error.is::<StageSpaceExhausted>() {
            return Self::StoragePressure;
        }
        if error.is::<NativeServiceBusy>() {
            return Self::Busy;
        }
        if let Some(error) = error.downcast_ref::<ControlHttpFailure>() {
            return Self::http_status(error.status);
        }
        if let Some(error) = error.downcast_ref::<wreq::Error>() {
            return error.status().map_or_else(
                || {
                    if super::interrupted_http(error) {
                        Self::Interrupted
                    } else {
                        Self::Terminal
                    }
                },
                Self::http_status,
            );
        }
        if let Some(error) = error.downcast_ref::<io::Error>() {
            return match error.kind() {
                io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::TimedOut
                | io::ErrorKind::BrokenPipe => Self::Interrupted,
                io::ErrorKind::WouldBlock => Self::Deferred,
                io::ErrorKind::NotConnected => Self::Disconnected,
                _ => Self::Terminal,
            };
        }
        Self::Terminal
    }

    fn http_status(status: http::StatusCode) -> Self {
        use http::StatusCode as Status;
        match status {
            Status::GONE => Self::Expired,
            Status::FORBIDDEN => Self::Rejected,
            Status::UNPROCESSABLE_ENTITY => Self::SourceRejected,
            Status::CONFLICT => Self::Conflict,
            Status::SERVICE_UNAVAILABLE => Self::Busy,
            Status::REQUEST_TIMEOUT
            | Status::TOO_MANY_REQUESTS
            | Status::BAD_GATEWAY
            | Status::GATEWAY_TIMEOUT => Self::Interrupted,
            _ => Self::Terminal,
        }
    }

    pub(crate) const fn replayable(self) -> bool {
        matches!(self, Self::Busy | Self::Interrupted)
    }

    pub(crate) const fn replayable_control(self) -> bool {
        self.replayable() || matches!(self, Self::Deferred | Self::Disconnected)
    }
}
