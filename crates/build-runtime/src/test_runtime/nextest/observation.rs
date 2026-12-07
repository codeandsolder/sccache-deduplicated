//! Observe Nextest's authoritative structured output, without inventing
//! native execution receipts or scheduling a second test execution.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use super::{NextestInventory, TestId};
use crate::{
    ContentId,
    test_runtime::{
        TestInventory,
        impact::{ShadowComparison, ShadowPlan, TestOutcome},
    },
};

#[derive(Deserialize)]
struct Event<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(rename = "event")]
    phase: &'a str,
    name: Option<String>,
    exec_time: Option<f64>,
    nextest: Option<Extra>,
}

#[derive(Deserialize)]
struct Extra {
    stress_index: Option<u64>,
    stress_total: Option<u64>,
}

/// Terminal outcome reported by Nextest, including its retry/flaky policy.
#[derive(Debug, Serialize)]
pub struct ObservedTest {
    pub id: TestId,
    pub outcome: TestOutcome,
    pub attempts: u32,
    pub seconds: f64,
}

/// Observations are not native successful action receipts.
#[derive(Debug, Serialize)]
pub struct NextestObservation {
    pub subject: Option<ContentId>,
    pub authoritative_success: bool,
    pub tests: Vec<ObservedTest>,
    pub missing: BTreeSet<TestId>,
}

impl NextestObservation {
    /// Compare the observed terminal outcomes to the admitted shadow plan.
    ///
    /// The observation must have been bound to this exact native attempt
    /// before execution. This does not authenticate execution evidence.
    ///
    /// # Errors
    /// Mismatched inventories or unexpected outcomes are rejected.
    pub fn compare(
        &self,
        inventory: &TestInventory,
        plan: &ShadowPlan,
    ) -> Result<ShadowComparison> {
        ensure!(
            self.subject == Some(inventory.subject()),
            "observation is not bound to this native attempt"
        );
        let outcomes = self
            .tests
            .iter()
            .map(|test| (test.id.clone(), test.outcome))
            .collect::<BTreeMap<_, _>>();
        ensure!(
            outcomes.len() == self.tests.len(),
            "duplicate observed test"
        );
        ensure!(
            self.missing.iter().all(|id| !outcomes.contains_key(id)),
            "observed test also marked missing"
        );
        let listed = outcomes
            .keys()
            .chain(self.missing.iter())
            .collect::<BTreeSet<_>>();
        ensure!(
            listed == inventory.cases.keys().collect(),
            "observed Nextest inventory differs from native attempt"
        );
        plan.compare(inventory.subject(), &outcomes)
    }
}

/// Decode the pinned Nextest libtest-json-plus 0.1 stream.
///
/// The reporter's names contain package and target names, not unique
/// binary IDs. An ambiguous spelling, including a retry suffix collision,
/// must disable observation instead of attributing a failure to the wrong test.
pub struct NextestObserver<'a> {
    listing: &'a NextestInventory,
    subject: Option<ContentId>,
    names: BTreeMap<String, &'a TestId>,
    started: BTreeSet<&'a TestId>,
    finished: BTreeSet<&'a TestId>,
    outcomes: Vec<ObservedTest>,
}

impl<'a> NextestObserver<'a> {
    /// Index the actual admitted listing before execution.
    ///
    /// # Errors
    /// Reporter name collisions cannot establish test identity.
    pub fn new(listing: &'a NextestInventory) -> Result<Self> {
        let mut names = BTreeMap::new();
        for id in listing.tests.keys() {
            let binary = listing
                .binaries
                .get(&id.binary)
                .context("missing listed binary")?;
            let name = format!(
                "{}::{}${}",
                binary.package_name, binary.binary_name, id.name
            );
            ensure!(
                names.insert(name, id).is_none(),
                "ambiguous Nextest structured test name"
            );
        }
        Ok(Self {
            listing,
            subject: None,
            names,
            started: BTreeSet::new(),
            finished: BTreeSet::new(),
            outcomes: Vec::new(),
        })
    }

    /// Bind the native attempt before the authoritative process starts.
    ///
    /// # Errors
    /// The actual Nextest listing must match the complete admitted native
    /// inventory, and its reporter names must be unambiguous.
    pub fn bound(listing: &'a NextestInventory, inventory: &TestInventory) -> Result<Self> {
        ensure!(
            listing.admitted() == inventory.cases.keys().collect(),
            "Nextest listing differs from native attempt"
        );
        let mut observer = Self::new(listing)?;
        observer.subject = Some(inventory.subject());
        Ok(observer)
    }

    /// Consume one complete JSON event from Nextest's stdout.
    ///
    /// # Errors
    /// Unknown, duplicate, inconsistent or ambiguous events fail observation.
    pub fn ingest(&mut self, line: &[u8]) -> Result<()> {
        let event: Event<'_> =
            serde_json::from_slice(line).context("decode Nextest structured event")?;
        ensure!(
            event
                .nextest
                .as_ref()
                .is_none_or(|extra| extra.stress_index.is_none() && extra.stress_total.is_none()),
            "repeated Nextest stress runs are not one authoritative attempt"
        );
        match event.kind {
            "suite" => ensure!(
                matches!(event.phase, "started" | "ok" | "failed"),
                "unknown Nextest suite event"
            ),
            "test" => self.test_event(&event)?,
            _ => anyhow::bail!("unknown Nextest structured event kind"),
        }
        Ok(())
    }

    fn test_event(&mut self, event: &Event<'_>) -> Result<()> {
        let name = event.name.as_deref().context("missing Nextest test name")?;
        let terminal = matches!(event.phase, "ok" | "failed");
        let (id, attempts) = self.resolve(name, terminal)?;
        let case = self
            .listing
            .tests
            .get(id)
            .context("unknown observed test")?;
        match event.phase {
            "started" => {
                ensure!(
                    case.excluded_reason.is_none() || case.ignored,
                    "excluded test started"
                );
                ensure!(self.started.insert(id), "duplicate Nextest test start");
            }
            "ignored" => {
                ensure!(
                    case.ignored && case.excluded_reason.is_some(),
                    "admitted test was ignored by Nextest"
                );
                self.finish_test(id)?;
            }
            "ok" | "failed" => {
                ensure!(case.excluded_reason.is_none(), "excluded test executed");
                self.finish_test(id)?;
                let seconds = event.exec_time.context("missing Nextest execution time")?;
                ensure!(
                    seconds.is_finite() && seconds >= 0.0,
                    "invalid Nextest execution time"
                );
                self.outcomes.push(ObservedTest {
                    id: id.clone(),
                    outcome: if event.phase == "ok" {
                        TestOutcome::Passed
                    } else {
                        TestOutcome::Failed
                    },
                    attempts,
                    seconds,
                });
            }
            _ => anyhow::bail!("unknown Nextest test event"),
        }
        Ok(())
    }

    fn finish_test(&mut self, id: &'a TestId) -> Result<()> {
        ensure!(
            self.started.contains(id),
            "Nextest terminal event without start"
        );
        ensure!(self.finished.insert(id), "duplicate Nextest terminal event");
        Ok(())
    }

    fn resolve(&self, name: &str, terminal: bool) -> Result<(&'a TestId, u32)> {
        let exact = self.names.get(name).copied();
        let retried = terminal
            .then(|| {
                let (base, count) = name.rsplit_once('#')?;
                let count = count.parse::<u32>().ok()?;
                (count > 1).then_some((self.names.get(base).copied()?, count))
            })
            .flatten();
        match (exact, retried) {
            (Some(id), None) => Ok((id, 1)),
            (None, Some(retried)) => Ok(retried),
            (Some(_), Some(_)) => anyhow::bail!("ambiguous Nextest retry suffix"),
            (None, None) => anyhow::bail!("Nextest test not in admitted listing"),
        }
    }

    /// Seal observation with Nextest's actual process status.
    ///
    /// A failed or cancelled run may have missing terminal outcomes. A
    /// successful process must account for every admitted test.
    ///
    /// # Errors
    /// A successful process with missing or failed tests is inconsistent.
    pub fn finish(mut self, authoritative_success: bool) -> Result<NextestObservation> {
        let completed = self
            .outcomes
            .iter()
            .map(|test| &test.id)
            .collect::<BTreeSet<_>>();
        let missing = self
            .listing
            .admitted()
            .difference(&completed)
            .map(|id| (*id).clone())
            .collect::<BTreeSet<_>>();
        ensure!(
            !authoritative_success
                || (missing.is_empty()
                    && self
                        .outcomes
                        .iter()
                        .all(|test| test.outcome == TestOutcome::Passed)),
            "successful Nextest run did not account for every admitted test"
        );
        self.outcomes.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Ok(NextestObservation {
            subject: self.subject,
            authoritative_success,
            tests: self.outcomes,
            missing,
        })
    }
}

#[cfg(test)]
mod tests;
