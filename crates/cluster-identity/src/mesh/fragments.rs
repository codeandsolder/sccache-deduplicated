//! Large control messages use independently schedulable chunks. Never execute
//! a request until all announced bytes have arrived, and release the assembly
//! budget on cancellation, failure, or connection loss.
use super::{
    Link,
    link::LARGE_CALLS,
    wire::{CHUNK, FragmentKind, MAX_BODY, MAX_MESSAGE},
};
use anyhow::{Result, ensure};
use std::collections::HashMap;
use tokio::sync::{Semaphore, SemaphorePermit};

const TOTAL_ASSEMBLY_BYTES: usize = 256 * 1024 * 1024;
static BYTES: Semaphore = Semaphore::const_new(TOTAL_ASSEMBLY_BYTES);

pub(super) struct Body {
    pub bytes: Vec<u8>,
    pub budget: Option<SemaphorePermit<'static>>,
}
impl From<Vec<u8>> for Body {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            budget: None,
        }
    }
}

struct Partial {
    kind: FragmentKind,
    length: usize,
    body: Body,
}

#[derive(Default)]
pub(super) struct Fragments {
    messages: HashMap<(u64, bool), Partial>,
}

impl Fragments {
    pub fn contains(&self, id: u64, reply: bool) -> bool {
        self.messages.contains_key(&(id, reply))
    }

    pub fn start(&mut self, link: &Link, id: u64, kind: FragmentKind, length: u32) -> Result<()> {
        self.prune_replies(link);
        let reply = kind.reply();
        if reply && !link.has_pending(id) {
            return Ok(());
        }
        let length = usize::try_from(length)?;
        ensure!(
            (MAX_BODY + 1..=MAX_MESSAGE).contains(&length),
            "invalid mesh message size"
        );
        ensure!(
            self.messages.len() < LARGE_CALLS && !self.contains(id, reply),
            "too many or duplicate multipart messages"
        );
        let budget = BYTES.try_acquire_many(u32::try_from(length)?)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length)?;
        self.messages.insert(
            (id, reply),
            Partial {
                kind,
                length,
                body: Body {
                    bytes,
                    budget: Some(budget),
                },
            },
        );
        Ok(())
    }

    pub fn part(
        &mut self,
        link: &Link,
        id: u64,
        reply: bool,
        bytes: &[u8],
    ) -> Result<Option<(FragmentKind, Body)>> {
        if reply && !link.has_pending(id) {
            self.messages.remove(&(id, true));
            return Ok(None);
        }
        let Some(partial) = self.messages.get_mut(&(id, reply)) else {
            anyhow::bail!("unexpected mesh message part");
        };
        ensure!(
            !bytes.is_empty()
                && bytes.len() <= CHUNK
                && partial.body.bytes.len().saturating_add(bytes.len()) <= partial.length,
            "invalid mesh message part size"
        );
        partial.body.bytes.extend_from_slice(bytes);
        if partial.body.bytes.len() == partial.length {
            Ok(self
                .messages
                .remove(&(id, reply))
                .map(|partial| (partial.kind, partial.body)))
        } else {
            Ok(None)
        }
    }

    pub fn cancel(&mut self, id: u64) {
        self.messages.remove(&(id, false));
    }

    pub fn prune_replies(&mut self, link: &Link) {
        self.messages
            .retain(|&(id, reply), _| !reply || link.has_pending(id));
    }
}
