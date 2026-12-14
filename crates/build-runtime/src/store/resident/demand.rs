//! Ordered, bounded foreground demand accounting. Shared immutable trees
//! are traversed once per batch, rather than once per compilation.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap, btree_map},
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
};

use anyhow::{Context, Result, ensure};
use tokio::sync::mpsc::{Receiver, Sender, channel, error::TrySendError};

use super::super::{Inner, NativeStore, Pins, space, trees::TreeLease};
use crate::{ContentId, TreeId};

const BATCH: usize = u64::BITS as usize;
const QUEUE: usize = BATCH * 4;

struct Event {
    trees: Vec<Arc<TreeLease>>,
    observed: u64,
    successful: bool,
}

impl Event {
    fn new(store: &NativeStore, trees: &[Arc<TreeLease>], successful: bool) -> Result<Self> {
        ensure!(
            trees.iter().all(|tree| tree.belongs_to(store)),
            "foreign input demand lease"
        );
        Ok(Self {
            trees: trees.to_vec(),
            observed: space::now_ms(),
            successful,
        })
    }
}

enum Message {
    Observe(Event),
    Flush(mpsc::SyncSender<()>),
}

type Worker = (Sender<Message>, JoinHandle<()>);

#[derive(Default)]
pub(super) struct DemandQueue(Mutex<Option<Worker>>);

impl DemandQueue {
    fn sender(&self, inner: &Arc<Inner>) -> Result<Sender<Message>> {
        let mut worker = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("demand queue poisoned"))?;
        if let Some((sender, _)) = worker.as_ref() {
            return Ok(sender.clone());
        }
        let (sender, receiver) = channel(QUEUE);
        let inner = Arc::clone(inner);
        let thread = thread::Builder::new()
            .name("cas-demand".into())
            .spawn(move || {
                if let Err(error) = run(&inner, receiver) {
                    log::error!("CAS input demand worker failed: {error:#}");
                }
            })?;
        *worker = Some((sender.clone(), thread));
        drop(worker);
        Ok(sender)
    }

    fn flush(&self) -> Result<()> {
        let sender = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("demand queue poisoned"))?
            .as_ref()
            .map(|(sender, _)| sender.clone());
        if let Some(sender) = sender {
            let (ack, done) = mpsc::sync_channel(0);
            send_blocking(&sender, Message::Flush(ack))?;
            done.recv().context("CAS input demand flush interrupted")?;
        }
        Ok(())
    }
}

impl Drop for DemandQueue {
    fn drop(&mut self) {
        let worker = self
            .0
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some((sender, worker)) = worker {
            drop(sender);
            if worker.join().is_err() {
                log::error!("CAS input demand worker panicked");
            }
        }
    }
}

fn send_blocking(sender: &Sender<Message>, message: Message) -> Result<()> {
    match sender.try_send(message) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(message)) => sender
            .blocking_send(message)
            .map_err(|_| anyhow::anyhow!("CAS input demand worker stopped")),
        Err(TrySendError::Closed(_)) => anyhow::bail!("CAS input demand worker stopped"),
    }
}

impl NativeStore {
    /// Queue the distinct input observation without walking the blob closure
    /// on the caller's critical path. Pending observations own their leases.
    /// # Errors
    /// Foreign lease, unavailable worker, or queue initialization failure.
    pub async fn defer_input_demand(&self, trees: &[Arc<TreeLease>]) -> Result<()> {
        let event = Event::new(self, trees, false)?;
        self.resident
            .demand
            .sender(&self.inner)?
            .send(Message::Observe(event))
            .await
            .map_err(|_| anyhow::anyhow!("CAS input demand worker stopped"))
    }

    /// Queue success after the corresponding foreground observation. This
    /// blocking API is used by the execution thread, not the async reactor.
    /// # Errors
    /// Foreign lease or unavailable demand worker.
    pub fn defer_successful_input_demand(&self, trees: &[Arc<TreeLease>]) -> Result<()> {
        let event = Event::new(self, trees, true)?;
        send_blocking(
            &self.resident.demand.sender(&self.inner)?,
            Message::Observe(event),
        )
    }

    pub(in crate::store) fn flush_input_demand(&self) -> Result<()> {
        self.resident.demand.flush()
    }
}

fn run(inner: &Inner, mut receiver: Receiver<Message>) -> Result<()> {
    while let Some(message) = receiver.blocking_recv() {
        let first = match message {
            Message::Flush(ack) => {
                let _ = ack.send(());
                continue;
            }
            Message::Observe(event) => event,
        };
        let mut events = Vec::with_capacity(BATCH);
        events.push(first);
        let mut flush = None;
        while events.len() < BATCH {
            match receiver.try_recv() {
                Ok(Message::Observe(event)) => events.push(event),
                Ok(Message::Flush(ack)) => {
                    flush = Some(ack);
                    break;
                }
                Err(_) => break,
            }
        }
        apply_batch(inner, &events)?;
        // Release all pins before acknowledging a flush. GC and the final
        // store drop can then observe the completed usage records.
        drop(events);
        if let Some(ack) = flush {
            let _ = ack.send(());
        }
    }
    Ok(())
}

// The bitmask identifies the distinct events containing a blob. An SDK
// shared by many compilations is traversed once; overlapping trees within
// one event still contribute only a single bit.
struct BlobMasks<'a> {
    sources: Vec<(btree_map::Keys<'a, ContentId, u64>, u64)>,
    heads: BinaryHeap<Reverse<(&'a ContentId, usize)>>,
}

impl<'a> BlobMasks<'a> {
    fn new(events: &'a [Event]) -> Self {
        let mut trees = BTreeMap::<TreeId, (&TreeLease, u64)>::new();
        for (index, event) in events.iter().enumerate() {
            for tree in &event.trees {
                if event.successful && tree.successful_input_observed() {
                    continue;
                }
                trees
                    .entry(tree.id())
                    .or_insert_with(|| (tree.as_ref(), 0))
                    .1 |= 1_u64 << index;
            }
        }
        let sources = trees
            .into_values()
            .map(|(tree, mask)| (tree.blobs().keys(), mask))
            .collect::<Vec<_>>();
        let mut result = Self {
            heads: BinaryHeap::with_capacity(sources.len()),
            sources,
        };
        for source in 0..result.sources.len() {
            result.advance(source);
        }
        result
    }

    fn advance(&mut self, source: usize) {
        if let Some(id) = self.sources[source].0.next() {
            self.heads.push(Reverse((id, source)));
        }
    }
}

impl Iterator for BlobMasks<'_> {
    type Item = (ContentId, u64);

    fn next(&mut self) -> Option<Self::Item> {
        let Reverse((id, source)) = self.heads.pop()?;
        let mut mask = self.sources[source].1;
        self.advance(source);
        while self.heads.peek().is_some_and(|head| head.0.0 == id) {
            let Reverse((_, source)) = self.heads.pop()?;
            mask |= self.sources[source].1;
            self.advance(source);
        }
        Some((*id, mask))
    }
}

struct Batch<'a> {
    events: &'a [Event],
    foreground: u64,
    // Events in the same contiguous heat bucket can be counted together,
    // even when a particular input is present in only some of them.
    heat_buckets: [u64; BATCH],
}

impl<'a> Batch<'a> {
    fn new(events: &'a [Event]) -> Self {
        let foreground = events
            .iter()
            .enumerate()
            .fold(0_u64, |mask, (index, event)| {
                mask | (u64::from(!event.successful) << index)
            });
        let mut heat_buckets = [0; BATCH];
        let mut start = 0;
        while start < events.len() {
            let bucket = events[start].observed / space::HEAT_BUCKET_MS;
            // Wall-clock timestamps can regress. Group only adjacent
            // observations with the same bucket, preserving queue order.
            let mut end = start + 1;
            while end < events.len()
                && events[end].observed / space::HEAT_BUCKET_MS == bucket
                && events[end].observed >= events[end - 1].observed
            {
                end += 1;
            }
            let mask = (u64::MAX >> (BATCH - (end - start))) << start;
            heat_buckets[start..end].fill(mask);
            start = end;
        }
        Self {
            events,
            foreground,
            heat_buckets,
        }
    }

    const fn first(&self, mask: u64) -> u64 {
        self.events[mask.trailing_zeros() as usize].observed
    }

    fn observe(&self, pins: &mut Pins, id: ContentId, mask: u64, generation: u64) {
        let foreground = mask & self.foreground;
        let successes = mask & !self.foreground;
        let success_first =
            successes != 0 && successes.trailing_zeros() < foreground.trailing_zeros();
        if success_first {
            pins.touch_successful_input(id, self.first(successes), generation);
        }
        let mut remaining = foreground;
        while remaining != 0 {
            let group = remaining & self.heat_buckets[remaining.trailing_zeros() as usize];
            pins.touch_input_count(
                id,
                self.first(group),
                self.events[(u64::BITS - 1 - group.leading_zeros()) as usize].observed,
                group.count_ones(),
                generation,
            );
            remaining &= !group;
        }
        if successes != 0 && !success_first {
            pins.touch_successful_input(id, self.first(successes), generation);
        }
    }
}

fn apply_batch(inner: &Inner, events: &[Event]) -> Result<()> {
    let batch = Batch::new(events);
    let mut blobs = BlobMasks::new(events).peekable();
    while blobs.peek().is_some() {
        let mut pins = inner.lock_pins()?;
        for (id, mask) in blobs.by_ref().take(256) {
            batch.observe(&mut pins, id, mask, inner.demand_generation);
        }
    }
    // A successful batch establishes the idempotent success witness for
    // each pinned tree. Do not mark anything before the accounting succeeds.
    for event in events.iter().filter(|event| event.successful) {
        for tree in &event.trees {
            tree.mark_successful_input();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tree(store: &NativeStore, common: &[u8], name: &str) -> Result<Arc<TreeLease>> {
        let source = tempfile::tempdir()?;
        fs::write(source.path().join("common"), common)?;
        fs::write(source.path().join(name), name.as_bytes())?;
        let tree = store.capture_tree(source.path())?;
        store
            .lookup_shared_tree(tree.id())?
            .context("resident fixture tree")
    }

    #[test]
    fn batched_overlapping_inputs_match_ordered_distinct_observations() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let a = tree(&store, b"common", "first")?;
        let b = tree(&store, b"common", "second")?;
        let c = tree(&store, b"common", "third")?;
        let events = [
            Event {
                trees: vec![Arc::clone(&a), Arc::clone(&b), Arc::clone(&a)],
                observed: 1,
                successful: false,
            },
            Event {
                trees: vec![Arc::clone(&a), Arc::clone(&c)],
                observed: 2,
                successful: true,
            },
            Event {
                trees: vec![Arc::clone(&c)],
                observed: space::HEAT_BUCKET_MS + 3,
                successful: false,
            },
            Event {
                trees: vec![Arc::clone(&a), Arc::clone(&b)],
                observed: space::HEAT_BUCKET_MS + 4,
                successful: false,
            },
            Event {
                trees: vec![Arc::clone(&b)],
                observed: space::HEAT_BUCKET_MS + 5,
                successful: true,
            },
        ];
        let generation = store.inner.demand_generation;
        let mut expected = Pins::default();
        for event in &events {
            let ids = event
                .trees
                .iter()
                .flat_map(|tree| tree.blobs().keys().copied())
                .collect::<std::collections::BTreeSet<_>>();
            for id in ids {
                if event.successful {
                    expected.touch_successful_input(id, event.observed, generation);
                } else {
                    expected.touch_blob(id, space::DemandKind::Input, event.observed, generation);
                }
            }
        }
        apply_batch(&store.inner, &events)?;
        let pins = store.inner.lock_pins()?;
        for id in a
            .blobs()
            .keys()
            .chain(b.blobs().keys())
            .chain(c.blobs().keys())
        {
            assert_eq!(
                pins.demand_observations(*id),
                expected.demand_observations(*id)
            );
        }
        Ok(())
    }

    #[test]
    fn queued_demand_flushes_and_persists_on_shutdown() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = NativeStore::open(directory.path())?;
        let a = tree(&store, b"common", "first")?;
        let b = tree(&store, b"common", "second")?;
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        for _ in 0..3 {
            runtime.block_on(store.defer_input_demand(&[Arc::clone(&a), Arc::clone(&b)]))?;
            store.defer_successful_input_demand(&[Arc::clone(&a), Arc::clone(&b)])?;
        }
        let report = store.cache_distribution()?;
        assert_eq!(report.input_demand.in_epoch.objects, 3);
        assert_eq!(report.input_demand.in_epoch.touches, 9);
        runtime.block_on(store.defer_input_demand(&[Arc::clone(&a)]))?;
        drop(a);
        drop(b);
        drop(store);
        let reopened = NativeStore::open(directory.path())?;
        assert_eq!(
            reopened.cache_distribution()?.input_demand.in_epoch.touches,
            11
        );
        Ok(())
    }
}
