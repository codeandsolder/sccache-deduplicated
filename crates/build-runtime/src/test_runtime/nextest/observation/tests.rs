use super::super::tests::listing;
use super::*;
use serde_json::json;

fn fixture() -> Result<NextestInventory> {
    NextestInventory::parse(&serde_json::to_vec(&listing())?)
}

fn ingest(observer: &mut NextestObserver<'_>, event: &str, name: &str) -> Result<()> {
    observer.ingest(&serde_json::to_vec(&json!({
        "type": "test", "event": event, "name": format!("package::integration${name}"),
        "exec_time": 0.125
    }))?)
}

#[test]
fn authoritative_retry_and_flaky_failure_outcomes_are_preserved() -> Result<()> {
    let listing = fixture()?;
    let mut observer = NextestObserver::new(&listing)?;
    observer.ingest(br#"{"type":"suite","event":"started","test_count":2,"nextest":{"crate":"package","test_binary":"integration","kind":"test"}}"#)?;
    ingest(&mut observer, "started", "run")?;
    ingest(&mut observer, "started", "ignored_but_requested")?;
    ingest(&mut observer, "ok", "run#2")?;
    ingest(&mut observer, "failed", "ignored_but_requested#3")?;
    observer.ingest(br#"{"type":"suite","event":"failed","passed":1,"failed":1}"#)?;
    let result = observer.finish(false)?;
    assert!(!result.authoritative_success);
    assert!(result.missing.is_empty());
    assert_eq!(result.tests.len(), 2);
    assert_eq!(result.tests[0].id.name, "ignored_but_requested");
    assert_eq!(result.tests[0].outcome, TestOutcome::Failed);
    assert_eq!(result.tests[0].attempts, 3);
    assert_eq!(result.tests[1].outcome, TestOutcome::Passed);
    assert_eq!(result.tests[1].attempts, 2);
    Ok(())
}

#[test]
fn cancellation_and_incomplete_success_are_distinct() -> Result<()> {
    let listing = fixture()?;
    let partial = || -> Result<_> {
        let mut observer = NextestObserver::new(&listing)?;
        ingest(&mut observer, "started", "run")?;
        ingest(&mut observer, "failed", "run")?;
        Ok(observer)
    };
    assert!(partial()?.finish(true).is_err());
    let report = partial()?.finish(false)?;
    assert_eq!(report.tests.len(), 1);
    assert_eq!(report.missing.len(), 1);
    assert_eq!(
        report.missing.iter().next().context("missing test")?.name,
        "ignored_but_requested"
    );
    Ok(())
}

#[test]
fn ignored_excluded_and_admitted_tests_are_not_interchangeable() -> Result<()> {
    let mut input = listing();
    input["rust-suites"]["package::integration"]["testcases"]["excluded"]["ignored"] = json!(true);
    let listing = NextestInventory::parse(&serde_json::to_vec(&input)?)?;
    let mut observer = NextestObserver::new(&listing)?;
    ingest(&mut observer, "started", "excluded")?;
    ingest(&mut observer, "ignored", "excluded")?;
    ingest(&mut observer, "started", "ignored_but_requested")?;
    assert!(ingest(&mut observer, "ignored", "ignored_but_requested").is_err());
    assert!(ingest(&mut observer, "ok", "excluded").is_err());
    assert!(ingest(&mut observer, "ok", "unknown").is_err());
    assert!(ingest(&mut observer, "ok", "run").is_err());
    Ok(())
}

#[test]
fn ambiguous_reporter_names_and_retry_suffixes_fail() -> Result<()> {
    let mut input = listing();
    let mut second = input["rust-suites"]["package::integration"].clone();
    second["binary-id"] = json!("package::bin/integration");
    second["kind"] = json!("bin");
    input["rust-suites"]["package::bin/integration"] = second;
    input["test-count"] = json!(6);
    let ambiguous = NextestInventory::parse(&serde_json::to_vec(&input)?)?;
    assert!(NextestObserver::new(&ambiguous).is_err());

    let mut input = listing();
    input["rust-suites"]["package::integration"]["testcases"]["run#2"] =
        json!({"kind":"test","ignored":false,"filter-match":{"status":"matches"}});
    input["test-count"] = json!(4);
    let listing = NextestInventory::parse(&serde_json::to_vec(&input)?)?;
    let mut observer = NextestObserver::new(&listing)?;
    ingest(&mut observer, "started", "run")?;
    ingest(&mut observer, "started", "run#2")?;
    assert!(ingest(&mut observer, "ok", "run#2").is_err());
    Ok(())
}

#[test]
fn repeated_stress_runs_and_duplicate_terminals_fail() -> Result<()> {
    let listing = fixture()?;
    let mut observer = NextestObserver::new(&listing)?;
    assert!(
        observer
            .ingest(br#"{"type":"suite","event":"started","nextest":{"stress_index":0}}"#)
            .is_err()
    );
    ingest(&mut observer, "started", "run")?;
    assert!(ingest(&mut observer, "started", "run").is_err());
    ingest(&mut observer, "ok", "run")?;
    assert!(ingest(&mut observer, "ok", "run").is_err());
    Ok(())
}

#[test]
fn shadow_comparison_requires_preexecution_attempt_binding() -> Result<()> {
    use crate::test_runtime::{
        TestAttempt, TestCase, TestReuse,
        tests::{case, scope},
    };
    use crate::{ContentId, TreeId};
    let listing = fixture()?;
    let cases = listing
        .admitted()
        .into_iter()
        .map(|id| {
            let template = case(&id.name, b"inputs", TestReuse::Exact)?;
            Ok(TestCase {
                id: id.clone(),
                ..template
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let attempt = TestAttempt {
        run: ContentId::of(b"run"),
        source: TreeId(ContentId::of(b"source").0),
    };
    let inventory = TestInventory::new(&scope(b"runner"), attempt, cases.clone())?;
    let mut observer = NextestObserver::bound(&listing, &inventory)?;
    ingest(&mut observer, "started", "run")?;
    ingest(&mut observer, "failed", "run")?;
    let report = observer.finish(false)?;
    let comparison = report.compare(&inventory, &ShadowPlan::initial(&inventory))?;
    assert_eq!(
        (
            comparison.executed,
            comparison.failed,
            comparison.missing_outcomes
        ),
        (1, 1, 1)
    );
    let wrong = TestInventory::new(
        &scope(b"runner"),
        TestAttempt {
            run: ContentId::of(b"other"),
            ..attempt
        },
        cases,
    )?;
    assert!(
        report
            .compare(&wrong, &ShadowPlan::initial(&wrong))
            .is_err()
    );
    let unbound = NextestObserver::new(&listing)?.finish(false)?;
    assert!(
        unbound
            .compare(&inventory, &ShadowPlan::initial(&inventory))
            .is_err()
    );
    Ok(())
}

#[test]
fn managed_cargo_leases_preserve_nextest_admission_and_reported_outcomes() -> Result<()> {
    let mut input = listing();
    let suite = &mut input["rust-suites"]["package::integration"];
    suite["binary-path"] = json!("/leases/intermediates/debug/build/package/out/integration");
    suite["testcases"]["excluded"]["ignored"] = json!(true);
    let listing = NextestInventory::parse(&serde_json::to_vec(&input)?)?;
    assert_eq!(
        listing.binaries["package::integration"].executable,
        std::path::Path::new("/leases/intermediates/debug/build/package/out/integration")
    );
    let mut observer = NextestObserver::new(&listing)?;
    observer.ingest(br#"{"type":"suite","event":"started","test_count":3}"#)?;
    // Nextest 0.9.152 can report a start for an ignored case without a
    // separate terminal test event, accounting for it in the suite summary.
    ingest(&mut observer, "started", "excluded")?;
    ingest(&mut observer, "started", "run")?;
    ingest(&mut observer, "started", "ignored_but_requested")?;
    ingest(&mut observer, "ok", "run")?;
    ingest(&mut observer, "failed", "ignored_but_requested#2")?;
    observer.ingest(br#"{"type":"suite","event":"failed","passed":1,"failed":1,"ignored":1}"#)?;
    let report = observer.finish(false)?;
    assert!(report.missing.is_empty());
    assert_eq!(report.tests.len(), 2);
    assert_eq!(report.tests[0].id.name, "ignored_but_requested");
    assert_eq!(report.tests[0].outcome, TestOutcome::Failed);
    assert_eq!(report.tests[0].attempts, 2);
    assert_eq!(report.tests[1].outcome, TestOutcome::Passed);
    Ok(())
}
