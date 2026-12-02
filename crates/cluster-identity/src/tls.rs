//! TLS contexts with an exclusive cluster trust store and role-bound peer names.

use super::{Identity, PeerId, Role, authenticated_peer};
use anyhow::{Context, Result, ensure};
use btls::{
    asn1::{Asn1Time, Asn1TimeRef, TimeDiff},
    stack::Stack,
    x509::{X509, X509Ref, X509StoreContext, store::X509StoreBuilder, verify::X509Purpose},
};
use std::time::{Duration, SystemTime};

fn validate_purpose(ca: &X509Ref, leaf: &X509Ref, purpose: X509Purpose) -> Result<()> {
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(ca)?;
    store.verify_param_mut().set_purpose(purpose)?;
    let store = store.build();
    let chain = Stack::new()?;
    let mut context = X509StoreContext::new()?;
    let (valid, error) = context.init(&store, leaf, &chain, |context| {
        Ok((context.verify_cert()?, context.verify_result()))
    })?;
    ensure!(valid, "invalid cluster leaf: {error:?}");
    Ok(())
}

/// Verify the persisted identity and issuer independently of certificate
/// lifetime. Only renewal recovery uses this without the full TLS checks.
pub fn verify_leaf_identity(
    identity: &Identity,
    certificate: &X509Ref,
    ca: &X509Ref,
    role: Role,
) -> Result<()> {
    ensure!(
        authenticated_peer(certificate, role)? == identity.id()?,
        "issued certificate does not match local key"
    );
    let issuer_key = ca.public_key()?;
    ensure!(
        certificate.verify(&issuer_key)?,
        "invalid cluster leaf signature"
    );
    ensure!(
        certificate
            .issuer_name()
            .context("missing certificate issuer")?
            .try_cmp(ca.subject_name().context("missing CA subject")?)?
            .is_eq(),
        "unexpected certificate issuer"
    );
    Ok(())
}

/// A local TLS leaf and key, restricted to its enrolled role and cluster.
pub struct TlsCredentials {
    pub(crate) identity: Identity,
    pub(crate) certificate: X509,
    pub(crate) ca: X509,
    pub(crate) role: Role,
    pub(crate) expires: SystemTime,
}

impl TlsCredentials {
    /// Assemble local credentials returned by an authenticated issuer.
    ///
    /// # Errors
    /// Rejects a leaf with an unexpected key, identity, role or issuer signature.
    pub fn new(identity: Identity, certificate: X509, ca: X509, role: Role) -> Result<Self> {
        verify_leaf_identity(&identity, &certificate, &ca, role)?;
        validate_purpose(&ca, &certificate, X509Purpose::TlsClient)?;
        if role != Role::Client {
            validate_purpose(&ca, &certificate, X509Purpose::TlsServer)?;
        }
        let expires = certificate_expiry(certificate.not_after())?;
        Ok(Self {
            identity,
            certificate,
            ca,
            role,
            expires,
        })
    }

    /// Load the persisted leaf for an existing identity and provisioned trust.
    ///
    /// # Errors
    /// Returns an error for invalid or expired credentials or storage failure.
    pub fn load(
        identity: Identity,
        certificate_path: &std::path::Path,
        ca: X509,
        role: Role,
    ) -> Result<Self> {
        let bytes = std::fs::read(certificate_path)?;
        Self::new(identity, X509::from_der(&bytes)?, ca, role)
    }

    /// Atomically persist the verified leaf without replacing the private key.
    ///
    /// # Errors
    /// Returns an error if certificate encoding or durable publication fails.
    pub fn persist(&self, path: &std::path::Path) -> Result<()> {
        use std::io::Write;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(&self.certificate.to_der()?)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|error| error.error)?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    }

    /// Return the stable enrolled identity.
    ///
    /// # Errors
    /// Returns an error if the local public key cannot be encoded.
    pub fn id(&self) -> Result<PeerId> {
        self.identity.id()
    }

    /// Whether renewal is due before the supplied horizon.
    #[must_use = "expired credentials must not authenticate new requests"]
    pub fn renewal_due(&self, within: Duration) -> bool {
        renewal_due_at(self.expires, SystemTime::now(), within)
    }
}

pub(crate) fn certificate_expiry(not_after: &Asn1TimeRef) -> Result<SystemTime> {
    expiry_from_epoch_diff(&Asn1Time::from_unix(0)?.diff(not_after)?)
        .context("invalid cluster credential expiry")
}

pub(crate) fn expiry_from_epoch_diff(remaining: &TimeDiff) -> Option<SystemTime> {
    let seconds = i64::from(remaining.days) * 86_400 + i64::from(remaining.secs);
    let offset = Duration::from_secs(seconds.unsigned_abs());
    if seconds < 0 {
        SystemTime::UNIX_EPOCH.checked_sub(offset)
    } else {
        SystemTime::UNIX_EPOCH.checked_add(offset)
    }
}

fn renewal_due_at(expires: SystemTime, now: SystemTime, within: Duration) -> bool {
    expires
        .duration_since(now)
        .map_or(true, |remaining| remaining <= within)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_signed_asn1_timestamps_without_truncating_days() -> Result<()> {
        for seconds in [-86_401_i64, -1, 0, 1, 86_401, 2_524_608_000] {
            let time = Asn1Time::from_unix(seconds)?;
            let offset = Duration::from_secs(seconds.unsigned_abs());
            let expected = if seconds < 0 {
                SystemTime::UNIX_EPOCH - offset
            } else {
                SystemTime::UNIX_EPOCH + offset
            };
            assert_eq!(certificate_expiry(&time)?, expected);
        }
        Ok(())
    }

    #[test]
    fn renewal_uses_exact_wall_clock_deadline_and_horizon() {
        let expiry = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let before = expiry - Duration::from_millis(1);
        assert!(!renewal_due_at(expiry, before, Duration::ZERO));
        assert!(renewal_due_at(expiry, before, Duration::from_millis(1)));
        assert!(renewal_due_at(expiry, expiry, Duration::ZERO));
        assert!(renewal_due_at(
            expiry,
            expiry + Duration::from_secs(1),
            Duration::ZERO
        ));
    }
}
