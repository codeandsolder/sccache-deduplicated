//! TLS contexts with an exclusive cluster trust store and role-bound peer names.

use super::{Identity, PeerId, Role, authenticated_peer};
use anyhow::{Context, Result, ensure};
use btls::{
    asn1::{Asn1Time, Asn1TimeRef, TimeDiff},
    stack::Stack,
    x509::{X509, X509Ref, X509StoreContext, store::X509StoreBuilder, verify::X509Purpose},
};
use std::time::{Duration, SystemTime};

fn validate_purpose(
    ca: &X509Ref,
    leaf: &X509Ref,
    purpose: X509Purpose,
    at: SystemTime,
) -> Result<()> {
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(ca)?;
    let param = store.verify_param_mut();
    param.set_purpose(purpose)?;
    // Use the same wall-clock instant for every validation in this decision.
    let seconds = match at.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(offset) => i64::try_from(offset.as_secs())?,
        Err(error) => {
            let offset = error.duration();
            i64::try_from(-i128::from(offset.as_secs()) - i128::from(offset.subsec_nanos() != 0))?
        }
    };
    param.set_time(seconds);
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
fn verify_leaf_identity(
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

// A persisted expired credential is only a key-bound enrollment hint; it
// must never be returned as an active TLS credential.
pub enum RestoredLeaf {
    Current(TlsCredentials),
    Reenroll(Identity),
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
        let now = SystemTime::now();
        let expires = certificate_expiry(certificate.not_after())?;
        ensure!(now < expires, "expired cluster leaf");
        let credentials = Self::validated_at(identity, certificate, ca, role, expires, now)?;
        ensure!(
            !credentials.renewal_due(Duration::ZERO),
            "expired cluster leaf"
        );
        Ok(credentials)
    }

    fn validated_at(
        identity: Identity,
        certificate: X509,
        ca: X509,
        role: Role,
        expires: SystemTime,
        at: SystemTime,
    ) -> Result<Self> {
        verify_leaf_identity(&identity, &certificate, &ca, role)?;
        validate_purpose(&ca, &certificate, X509Purpose::TlsClient, at)?;
        if role != Role::Client {
            validate_purpose(&ca, &certificate, X509Purpose::TlsServer, at)?;
        }
        Ok(Self {
            identity,
            certificate,
            ca,
            role,
            expires,
        })
    }

    pub(super) fn restore(
        identity: Identity,
        certificate: X509,
        ca: X509,
        role: Role,
    ) -> Result<RestoredLeaf> {
        Self::restore_with_clock(identity, certificate, ca, role, SystemTime::now)
    }

    fn restore_with_clock(
        identity: Identity,
        certificate: X509,
        ca: X509,
        role: Role,
        mut now: impl FnMut() -> SystemTime,
    ) -> Result<RestoredLeaf> {
        let first = now();
        let expires = certificate_expiry(certificate.not_after())?;
        let valid_from = certificate_expiry(certificate.not_before())?;
        ensure!(
            valid_from < expires && valid_from <= first,
            "invalid persisted cluster leaf validity interval"
        );
        ensure!(
            certificate_expiry(ca.not_before())? <= first
                && first < certificate_expiry(ca.not_after())?,
            "cluster trust anchor is not currently valid"
        );
        // If expired, verify at the last whole second of the leaf's validity
        // interval. This still checks the issuer, signature, role and both TLS
        // purposes; disabling time checking globally would hide other errors.
        let at = if first >= expires {
            expires
                .checked_sub(Duration::from_secs(1))
                .context("invalid cluster leaf expiry")?
        } else {
            first
        };
        let credentials = Self::validated_at(identity, certificate, ca, role, expires, at)?;
        // Verification itself can cross the expiry boundary. In that case
        // re-enroll under the same bootstrap policy rather than return it.
        if first >= expires || now() >= expires {
            Ok(RestoredLeaf::Reenroll(credentials.identity))
        } else {
            Ok(RestoredLeaf::Current(credentials))
        }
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

    /// Share the authenticated control plane across transports of this identity.
    /// # Errors
    /// Returns an error if identity or trust anchor encoding fails.
    pub fn mesh(&self) -> Result<std::sync::Arc<crate::mesh::Mesh>> {
        crate::mesh::Mesh::shared(self)
    }

    /// Whether renewal is due before the supplied horizon.
    #[must_use = "expired credentials must not authenticate new requests"]
    pub fn renewal_due(&self, within: Duration) -> bool {
        renewal_due_at(self.expires, SystemTime::now(), within)
    }
}

pub fn certificate_expiry(not_after: &Asn1TimeRef) -> Result<SystemTime> {
    expiry_from_epoch_diff(&Asn1Time::from_unix(0)?.diff(not_after)?)
        .context("invalid cluster credential expiry")
}

pub fn expiry_from_epoch_diff(remaining: &TimeDiff) -> Option<SystemTime> {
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
    fn persisted_leaf_expiry_boundary_and_verification_handoff() -> Result<()> {
        use crate::ClusterCa;
        let directory = tempfile::tempdir()?;
        let ca = ClusterCa::open(&directory.path().join("ca.pem"))?;
        let path = directory.path().join("worker.pem");
        let identity = Identity::open(&path)?;
        let id = identity.id()?;
        let leaf = ca.issue(&identity.request()?, Role::Worker, 7)?;
        let expiry = certificate_expiry(leaf.not_after())?;
        let before = expiry - Duration::from_millis(1);
        let current = TlsCredentials::restore_with_clock(
            Identity::open(&path)?,
            leaf.clone(),
            ca.certificate().clone(),
            Role::Worker,
            || before,
        )?;
        assert!(matches!(current, RestoredLeaf::Current(_)));
        let equal = TlsCredentials::restore_with_clock(
            Identity::open(&path)?,
            leaf.clone(),
            ca.certificate().clone(),
            Role::Worker,
            || expiry,
        )?;
        assert!(matches!(equal, RestoredLeaf::Reenroll(identity) if identity.id()? == id));
        let mut instants = [before, expiry].into_iter();
        let crossed = TlsCredentials::restore_with_clock(
            Identity::open(&path)?,
            leaf.clone(),
            ca.certificate().clone(),
            Role::Worker,
            || instants.next().unwrap_or(expiry),
        )?;
        assert!(matches!(crossed, RestoredLeaf::Reenroll(identity) if identity.id()? == id));
        // Expiry does not turn a foreign key or role into enrollment authority.
        assert!(
            TlsCredentials::restore_with_clock(
                Identity::open(&directory.path().join("wrong.pem"))?,
                leaf.clone(),
                ca.certificate().clone(),
                Role::Worker,
                || expiry
            )
            .is_err()
        );
        assert!(
            TlsCredentials::restore_with_clock(
                Identity::open(&path)?,
                leaf.clone(),
                ca.certificate().clone(),
                Role::Client,
                || expiry
            )
            .is_err()
        );
        let foreign = ClusterCa::open(&directory.path().join("foreign-ca.pem"))?;
        assert!(
            TlsCredentials::restore_with_clock(
                Identity::open(&path)?,
                leaf,
                foreign.certificate().clone(),
                Role::Worker,
                || expiry
            )
            .is_err()
        );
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
