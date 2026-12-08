//! Receiver-local reuse and selection history. This history is advisory and
//! deliberately expires sooner than compiler service times.
use super::{CostBook, history::blend, smooth};
use sccache::{
    build_runtime::{ContentId, DeliveryReceipt},
    dist::ServerId,
};
use std::{collections::BTreeMap, sync::Arc, time::Instant};

pub(super) const SCALE: u64 = 1_000_000;
pub(super) const LIMIT: usize = 4096;

pub(super) type Key = (ServerId, ServerId, ContentId);

/// Fractions of the full logical output that require each service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DeliveryMix {
    pub remote: u64,
    pub local: u64,
}

impl DeliveryMix {
    pub(crate) const fn for_candidate(fraction: u64, local: bool) -> Self {
        if local {
            Self {
                remote: 0,
                local: fraction,
            }
        } else {
            Self {
                remote: fraction,
                local: 0,
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Sample {
    pub selected: u64,
    pub remote: u64,
    pub local: u64,
    pub count: u64,
    pub seen: Instant,
}

impl Sample {
    pub(super) const fn valid(self) -> bool {
        self.remote <= self.selected
            && self.local <= self.selected - self.remote
            && self.selected <= SCALE
            && self.count > 0
    }
}

#[derive(Clone, Default)]
pub(super) struct DeliveryHistory {
    pub(super) samples: BTreeMap<Key, Sample>,
}

fn fraction(bytes: u64, full: u64) -> u64 {
    u64::try_from((u128::from(bytes) * u128::from(SCALE)).div_ceil(u128::from(full)))
        .unwrap_or(SCALE)
}

impl DeliveryHistory {
    fn observe(&mut self, receipt: DeliveryReceipt, now: Instant) -> bool {
        let full = receipt.result_bytes;
        let remote = receipt.observation.direct_bytes;
        let selected = receipt.observation.selected_bytes;
        let Some(fetched) = remote.checked_add(receipt.observation.local_bytes) else {
            return false;
        };
        if full == 0 || fetched > selected || selected > full || full > 1 << 40 {
            return false;
        }
        let key = (receipt.requester, receipt.worker, receipt.profile);
        let measured = Sample {
            selected: fraction(selected, full),
            remote: fraction(remote, full),
            local: fraction(fetched, full) - fraction(remote, full),
            count: 1,
            seen: now,
        };
        if let Some(sample) = self.samples.get_mut(&key) {
            *sample = if now.saturating_duration_since(sample.seen)
                >= sccache_timing::timeouts().scheduler_delivery_sample_lifetime()
            {
                measured
            } else {
                let selected = smooth(sample.selected, measured.selected);
                let remote = smooth(sample.remote, measured.remote).min(selected);
                Sample {
                    selected,
                    remote,
                    local: smooth(sample.local, measured.local).min(selected - remote),
                    count: sample.count.saturating_add(1),
                    seen: now,
                }
            };
            return true;
        }
        if self.samples.len() >= LIMIT
            && let Some(oldest) = self
                .samples
                .iter()
                .min_by_key(|(_, sample)| sample.seen)
                .map(|(&key, _)| key)
        {
            self.samples.remove(&oldest);
        }
        self.samples.insert(key, measured);
        true
    }

    fn predict(&self, key: Key, prior: DeliveryMix, now: Instant) -> DeliveryMix {
        self.samples
            .get(&key)
            .filter(|sample| {
                now.saturating_duration_since(sample.seen)
                    < sccache_timing::timeouts().scheduler_delivery_sample_lifetime()
            })
            .map_or(prior, |sample| DeliveryMix {
                remote: blend(prior.remote, sample.remote, sample.count.min(4)),
                local: blend(prior.local, sample.local, sample.count.min(4)),
            })
    }
}

impl CostBook {
    pub(crate) fn observe_delivery(&mut self, receipt: DeliveryReceipt, now: Instant) {
        if Arc::make_mut(&mut self.receivers).observe(receipt, now) {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub(crate) fn delivery_mix(
        &self,
        requester: ServerId,
        producer: ServerId,
        profile: ContentId,
        prior: DeliveryMix,
        now: Instant,
    ) -> DeliveryMix {
        self.receivers
            .predict((requester, producer, profile), prior, now)
    }

    #[cfg(test)]
    pub(crate) fn delivery_fraction(
        &self,
        requester: ServerId,
        producer: ServerId,
        profile: ContentId,
        now: Instant,
    ) -> u64 {
        let mix = self.delivery_mix(
            requester,
            producer,
            profile,
            DeliveryMix::for_candidate(SCALE, false),
            now,
        );
        mix.remote + mix.local
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sccache::build_runtime::wire::ClientDeliveryObservation;
    use std::time::Duration;

    #[test]
    fn selection_and_reuse_are_receiver_specific_and_expire() {
        let now = Instant::now();
        let requester = ServerId::from_digest([1; 32]);
        let other = ServerId::from_digest([2; 32]);
        let final_only = ContentId::of(b"final");
        let all = ContentId::of(b"all");
        let mut book = CostBook::default();
        let receipt = DeliveryReceipt {
            worker: other,
            requester,
            job: 1,
            profile: final_only,
            result_bytes: 1000,
            elapsed: Duration::from_secs(1),
            observation: ClientDeliveryObservation {
                selected_bytes: 400,
                direct_bytes: 200,
                local_bytes: 0,
                unique_blobs: 2,
                staging_nanoseconds: 0,
            },
        };
        assert_eq!(
            book.delivery_fraction(requester, other, final_only, now),
            SCALE
        );
        book.observe_delivery(receipt, now);
        let first = book.delivery_fraction(requester, other, final_only, now);
        let measured = SCALE / 5;
        assert!((measured + 1..SCALE).contains(&first));
        let mut previous = first;
        for _ in 0..32 {
            book.observe_delivery(receipt, now);
            let estimate = book.delivery_fraction(requester, other, final_only, now);
            assert!((measured..=previous).contains(&estimate));
            previous = estimate;
        }
        assert!(previous.abs_diff(measured) < SCALE / 100);
        // Bad receipts may not replace or refresh good observations.
        for (full, selected, direct) in [
            (0, 0, 0),
            (1000, 200, 201),
            (1000, 1001, 200),
            ((1_u64 << 40) + 1, 400, 200),
        ] {
            let invalid = DeliveryReceipt {
                result_bytes: full,
                observation: ClientDeliveryObservation {
                    selected_bytes: selected,
                    direct_bytes: direct,
                    ..receipt.observation
                },
                ..receipt
            };
            book.observe_delivery(
                invalid,
                (now + sccache_timing::timeouts().scheduler_delivery_sample_lifetime())
                    .checked_sub(Duration::from_secs(1))
                    .unwrap(),
            );
            assert_eq!(
                book.delivery_fraction(
                    requester,
                    other,
                    final_only,
                    (now + sccache_timing::timeouts().scheduler_delivery_sample_lifetime())
                        .checked_sub(Duration::from_secs(1))
                        .unwrap()
                ),
                previous
            );
        }
        assert_eq!(book.delivery_fraction(requester, other, all, now), SCALE);
        assert_eq!(
            book.delivery_fraction(requester, requester, final_only, now),
            SCALE
        );
        assert_eq!(book.delivery_fraction(other, other, final_only, now), SCALE);
        let expired = now + sccache_timing::timeouts().scheduler_delivery_sample_lifetime();
        assert_eq!(
            book.delivery_fraction(requester, other, final_only, expired),
            SCALE
        );
        book.observe_delivery(receipt, expired);
        assert_eq!(
            book.delivery_fraction(requester, other, final_only, expired),
            first
        );
    }
}
