//! Conservative worker-confirmed validity. A positive proof is measured
//! from request transmission, and revocation cannot be undone by late replies.
use anyhow::{Context, Result, ensure};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(crate) struct LeaseWindow {
    pub(crate) expires: Instant,
    pub(crate) renew_at: Instant,
}

impl LeaseWindow {
    pub(crate) fn new(sent: Instant, lifetime: Duration) -> Result<Self> {
        ensure!(!lifetime.is_zero(), "invalid worker lease lifetime");
        let expires = sent
            .checked_add(lifetime)
            .context("worker lease deadline overflow")?;
        Ok(Self {
            expires,
            renew_at: sent + lifetime / 3,
        })
    }

    pub(crate) fn live(self, now: Instant) -> bool {
        self.expires > now
    }

    // None represents a revoked or unconfirmed proof. Only acquisition of a
    // new ticket may initialize it. An old reply can never erase a newer
    // proof, but is harmless if the same ticket still has confirmed validity.
    pub(crate) fn observe(
        current: &mut Option<Self>,
        observed: Self,
        now: Instant,
    ) -> Option<Self> {
        let window = current.as_mut()?;
        if observed.expires > window.expires {
            *window = observed;
        }
        window.live(now).then_some(*window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_proofs_preserve_newer_validity_but_never_restore_revocation() -> Result<()> {
        let sent = Instant::now();
        let older = LeaseWindow::new(sent, Duration::from_secs(2))?;
        let newer = LeaseWindow::new(sent + Duration::from_secs(2), Duration::from_secs(5))?;
        let now = sent + Duration::from_secs(3);
        let mut current = Some(older);
        assert!(LeaseWindow::observe(&mut current, newer, now).is_some());
        assert_eq!(
            LeaseWindow::observe(&mut current, older, now).map(|proof| proof.expires),
            Some(newer.expires)
        );
        current = None;
        assert!(LeaseWindow::observe(&mut current, newer, now).is_none());
        assert!(current.is_none());
        Ok(())
    }
}
