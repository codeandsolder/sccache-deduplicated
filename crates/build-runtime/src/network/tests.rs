use super::*;
use std::io::{self, Read as _};

fn worker(port: u16) -> Peer {
    Peer::Node(crate::PeerId::from_digest(std::array::from_fn(|index| {
        port.to_le_bytes()[index % 2]
    })))
}

fn feed(meter: &mut DirectionMeter, now: Instant, rates: &[(Peer, u64)]) {
    for (&peer, record) in &meter.peers {
        let mut activity = record.counters.flow.activity.lock().unwrap();
        let rate = rates
            .iter()
            .find(|(id, _)| *id == peer)
            .map_or(0, |(_, rate)| *rate);
        if rate != 0 {
            activity.active = 1;
            record.counters.flow.bytes(rate);
        } else if activity.active != 0 {
            activity.active = 0;
            activity.idle_epoch += 1;
        }
    }
    meter.sample(now, Duration::from_secs(1), |_| true);
}

#[test]
fn idle_gap_between_samples_invalidates_sustained_rate() {
    let flow = FlowCounters::default();
    let elapsed = Duration::from_secs(1);
    flow.start();
    let previous = flow.sample();
    flow.bytes(1 << 20);
    flow.finish();
    flow.start();
    flow.bytes(1 << 20);
    let interrupted = flow.sample();
    let window = interrupted.window(previous, elapsed);
    assert_eq!(window.bytes, 2 << 20);
    assert!(window.active);
    assert!(!window.sustained);
    // Overlapping registrations keep the active interval continuous.
    flow.start();
    flow.finish();
    flow.bytes(1 << 20);
    assert!(flow.sample().window(interrupted, elapsed).sustained);
    flow.finish();
}

#[test]
fn concurrent_windows_learn_directional_shared_capacity_and_reject_contradictions() {
    let a = worker(1);
    let b = worker(2);
    let start = Instant::now();
    let mut send = DirectionMeter::default();
    send.record(a, start);
    send.record(b, start);
    for second in 1..=3 {
        feed(
            &mut send,
            start + Duration::from_secs(second),
            &[(a, 100_000_000)],
        );
    }
    for second in 4..=6 {
        feed(
            &mut send,
            start + Duration::from_secs(second),
            &[(b, 100_000_000)],
        );
    }
    assert!(send.snapshot().shared.is_empty());
    for second in 7..=9 {
        feed(
            &mut send,
            start + Duration::from_secs(second),
            &[(a, 50_000_000), (b, 50_000_000)],
        );
    }
    // Initial transition is not a full concurrent observation.
    assert!(send.snapshot().shared.is_empty());
    feed(
        &mut send,
        start + Duration::from_secs(10),
        &[(a, 50_000_000), (b, 50_000_000)],
    );
    let learned = send.snapshot();
    assert_eq!(learned.shared.len(), 1);
    assert_eq!(learned.shared[0].bytes_per_second, 100_000_000);
    assert_eq!(learned.peers[&a].observed_bytes_per_second, 100_000_000);
    assert!(DirectionMeter::default().snapshot().shared.is_empty());
    feed(
        &mut send,
        start + Duration::from_secs(11),
        &[(a, 100_000_000), (b, 100_000_000)],
    );
    assert!(send.snapshot().shared.is_empty());
}

#[test]
fn low_demand_or_short_nonoverlapping_transfers_do_not_infer_a_ceiling() {
    let a = worker(1);
    let b = worker(2);
    let start = Instant::now();
    let mut meter = DirectionMeter::default();
    meter.record(a, start);
    meter.record(b, start);
    for second in 1..=12 {
        let active = if second % 2 == 0 { a } else { b };
        feed(
            &mut meter,
            start + Duration::from_secs(second),
            &[(active, 10_000_000)],
        );
    }
    for second in 13..=18 {
        feed(
            &mut meter,
            start + Duration::from_secs(second),
            &[(a, 5_000_000), (b, 5_000_000)],
        );
    }
    assert!(meter.snapshot().shared.is_empty());
}

#[test]
fn fair_sharing_reallocates_capacity_when_a_transfer_finishes() {
    let a = worker(1);
    let b = worker(2);
    let c = worker(3);
    let demand = |bytes| TransferDemand {
        bytes,
        bytes_per_second: 100_000_000,
    };
    let independent = DirectionSnapshot::default();
    let demands = BTreeMap::from([
        (a, demand(20_000_000)),
        (b, demand(200_000_000)),
        (c, demand(100_000_000)),
    ]);
    assert_eq!(independent.finish_times(&demands)[&b], 2.0);
    let shared = DirectionSnapshot {
        peers: BTreeMap::new(),
        independent: Vec::new(),
        shared: vec![SharedCapacity {
            members: BTreeSet::from([a, b]),
            bytes_per_second: 100_000_000,
        }],
    };
    let times = shared.finish_times(&demands);
    assert!((times[&a] - 0.4).abs() < 1e-9);
    assert!((times[&b] - 2.2).abs() < 1e-9);
    assert!((times[&c] - 1.0).abs() < 1e-9);
}

#[test]
fn overlapping_constraints_do_not_serialise_independent_paths() {
    let a = worker(1);
    let b = worker(2);
    let c = worker(3);
    let demands = [a, b, c]
        .into_iter()
        .map(|peer| {
            (
                peer,
                TransferDemand {
                    bytes: 100_000_000,
                    bytes_per_second: 100_000_000,
                },
            )
        })
        .collect();
    let network = DirectionSnapshot {
        peers: BTreeMap::new(),
        independent: Vec::new(),
        shared: vec![
            SharedCapacity {
                members: BTreeSet::from([a, b]),
                bytes_per_second: 60_000_000,
            },
            SharedCapacity {
                members: BTreeSet::from([b, c]),
                bytes_per_second: 100_000_000,
            },
        ],
    };
    let times = network.finish_times(&demands);
    assert!((times[&a] - 100.0 / 30.0).abs() < 1e-9);
    assert!((times[&b] - times[&a]).abs() < 1e-9);
    assert!((times[&c] - 100.0 / 70.0).abs() < 1e-9);
}

#[test]
fn metering_counts_encoded_bytes_and_clears_aborted_remaining() -> io::Result<()> {
    let peer = worker(1);
    let meter = NetworkMeter::default();
    let mut stream = meter.meter(Direction::Send, peer, &b"abc"[..], 10, None);
    let mut buffer = [0; 2];
    stream.read_exact(&mut buffer)?;
    assert_eq!(meter.snapshot().send.peers[&peer].active_remaining_bytes, 8);
    drop(stream);
    assert_eq!(meter.snapshot().send.peers[&peer].active_remaining_bytes, 0);
    let mut stream = meter.meter(Direction::Receive, peer, &b"abc"[..], 3, Some(3));
    stream.read_to_end(&mut Vec::new())?;
    let state = meter.state.lock().unwrap();
    let send = state.send.peers[&peer].counters.sample();
    let receive = state.receive.peers[&peer].counters.sample();
    drop(state);
    assert_eq!(send.flow.bytes, 2);
    assert_eq!(send.completed_logical, 0);
    assert_eq!(receive.completed_wire, 3);
    assert_eq!(receive.completed_logical, 3);
    Ok(())
}
#[test]
fn future_arrivals_only_compete_with_remaining_bytes() {
    let a = worker(1);
    let b = worker(2);
    let demand = |bytes| TransferDemand {
        bytes,
        bytes_per_second: 100_000_000,
    };
    let demands = BTreeMap::from([(a, demand(20_000_000)), (b, demand(200_000_000))]);
    let shared = DirectionSnapshot {
        peers: BTreeMap::new(),
        independent: Vec::new(),
        shared: vec![SharedCapacity {
            members: BTreeSet::from([a, b]),
            bytes_per_second: 100_000_000,
        }],
    };
    let remaining = shared.remaining_after(&demands, 0.4);
    assert!(!remaining.contains_key(&a));
    assert_eq!(remaining[&b].bytes, 180_000_000);
    assert!(shared.remaining_after(&demands, 3.0).is_empty());
}

#[test]
fn concurrent_capacity_requires_independent_baselines_and_covers_subsets() {
    let a = worker(1);
    let b = worker(2);
    let c = worker(3);
    let members = BTreeSet::from([a, b, c]);
    let start = Instant::now();
    let mut meter = DirectionMeter::default();
    for peer in [a, b, c] {
        meter.record(peer, start);
    }
    let full = [(a, 100_000_000), (b, 100_000_000), (c, 100_000_000)];
    // The first concurrent run alone cannot tell us whether it is saturated.
    for second in 1..=5 {
        feed(&mut meter, start + Duration::from_secs(second), &full);
    }
    assert!(!meter.snapshot().overlap_known(&members));
    for (index, peer) in [a, b, c].into_iter().enumerate() {
        for second in 0..3 {
            feed(
                &mut meter,
                start + Duration::from_secs(6 + 3 * index as u64 + second),
                &[(peer, 100_000_000)],
            );
        }
    }
    for second in 15..=18 {
        feed(&mut meter, start + Duration::from_secs(second), &full);
    }
    let measured = meter.snapshot();
    assert!(measured.shared.is_empty());
    assert!(measured.overlap_known(&members));
    assert!(measured.overlap_known(&BTreeSet::from([a, b])));
    assert!(!measured.overlap_known(&BTreeSet::from([a, worker(4)])));
    // Faster isolated rates can make the old experiment uninformative.
    for second in 19..=22 {
        feed(
            &mut meter,
            start + Duration::from_secs(second),
            &[(a, 200_000_000)],
        );
    }
    assert!(!meter.snapshot().overlap_known(&members));
}

#[test]
fn route_specific_windows_and_checkpoint_keep_old_cohorts_separate() -> anyhow::Result<()> {
    let a = worker(1);
    let b = worker(2);
    let a_overlay = a.on_path("100.64.0.1,100.64.0.2".parse()?);
    let b_overlay = b.on_path("100.64.0.1,100.64.0.3".parse()?);
    let b_lan = b.on_path("192.168.76.2,192.168.76.1".parse()?);
    let meter = NetworkMeter::default();
    let start = Instant::now().checked_sub(Duration::from_secs(20)).unwrap();
    {
        let mut state = meter.state.lock().unwrap();
        let send = &mut state.send;
        for peer in [a_overlay, b_overlay, b_lan] {
            send.record(peer, start);
        }
        for (offset, rates) in [
            (1, vec![(a_overlay, 100_000_000)]),
            (4, vec![(b_overlay, 100_000_000)]),
            (7, vec![(b_lan, 500_000_000)]),
            (10, vec![(a_overlay, 50_000_000), (b_overlay, 50_000_000)]),
            (14, vec![(a_overlay, 100_000_000), (b_lan, 500_000_000)]),
        ] {
            let windows = if offset >= 10 { 4 } else { 3 };
            for second in offset..offset + windows {
                feed(send, start + Duration::from_secs(second), &rates);
            }
        }
        drop(state);
    }
    let demands = |peers: [Peer; 2]| {
        peers
            .into_iter()
            .map(|peer| {
                (
                    peer,
                    TransferDemand {
                        bytes: 100_000_000,
                        bytes_per_second: if peer == b_lan {
                            500_000_000
                        } else {
                            100_000_000
                        },
                    },
                )
            })
            .collect::<BTreeMap<_, _>>()
    };
    // Learned overlay contention must affect actual transfer predictions,
    // while a LAN route to the same worker must remain independent.
    let verify = |snapshot: &NetworkSnapshot| {
        let overlay = snapshot.send.finish_times(&demands([a_overlay, b_overlay]));
        assert!((overlay[&a_overlay] - 2.0).abs() < 0.1);
        assert!((overlay[&b_overlay] - 2.0).abs() < 0.1);
        let mixed = snapshot.send.finish_times(&demands([a_overlay, b_lan]));
        assert!((mixed[&a_overlay] - 1.0).abs() < 0.1);
        assert!((mixed[&b_lan] - 0.2).abs() < 0.02);
        assert!(
            snapshot
                .send
                .overlap_known(&BTreeSet::from([a_overlay, b_lan]))
        );
        assert_eq!(
            snapshot.send.peers[&b_lan].observed_bytes_per_second,
            500_000_000
        );
    };
    verify(&meter.snapshot());
    // A real in-flight transfer is not durable evidence or outstanding work
    // to be replayed after a daemon restart.
    let stream = meter.meter(Direction::Send, b_lan, &b"abc"[..], 100, None);
    assert_eq!(
        meter.snapshot().send.peers[&b_lan].active_remaining_bytes,
        100
    );
    let saved = serde_json::to_vec(&meter.checkpoint().unwrap())?;
    let restored = NetworkMeter::default();
    restored.restore(serde_json::from_slice(&saved)?);
    let snapshot = restored.snapshot();
    verify(&snapshot);
    assert_eq!(snapshot.send.peers[&b_lan].active_remaining_bytes, 0);
    drop(stream);
    Ok(())
}

#[test]
fn contaminated_meter_windows_do_not_learn_contention() {
    let a = worker(1);
    let b = worker(2);
    let now = Instant::now();
    let mut meter = DirectionMeter::default();
    meter.record(a, now);
    meter.record(b, now);
    for second in 1..=3 {
        feed(
            &mut meter,
            now + Duration::from_secs(second),
            &[(a, 100_000_000)],
        );
    }
    for second in 4..=6 {
        feed(
            &mut meter,
            now + Duration::from_secs(second),
            &[(b, 100_000_000)],
        );
    }
    for second in 7..=11 {
        for peer in [a, b] {
            let counters = &meter.peers[&peer].counters;
            counters.flow.activity.lock().unwrap().active = 1;
            counters.flow.bytes(50_000_000);
        }
        meter.sample(
            now + Duration::from_secs(second),
            Duration::from_secs(1),
            |_| false,
        );
    }
    assert!(meter.snapshot().shared.is_empty());
    for second in 12..=14 {
        feed(
            &mut meter,
            now + Duration::from_secs(second),
            &[(a, 50_000_000), (b, 50_000_000)],
        );
    }
    assert_eq!(meter.snapshot().shared.len(), 1);
}

#[test]
fn node_transfer_accounting_aggregates_concurrent_operations_on_same_path() {
    let meter = NetworkMeter::default();
    let peer = Peer::Node(crate::PeerId::from_digest([9; 32])).on_path(NetworkPath::new(
        "192.0.2.1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
    ));
    let submission = meter.transfer(Direction::Send, peer, 500, Some(500));
    let execution = meter.transfer(Direction::Send, peer, 700, Some(700));
    let snapshot = meter.snapshot();
    assert_eq!(snapshot.send.peers.len(), 1);
    assert_eq!(snapshot.send.peers[&peer].active_remaining_bytes, 1200);
    drop(submission);
    assert_eq!(
        meter.snapshot().send.peers[&peer].active_remaining_bytes,
        700
    );
    drop(execution);
    assert_eq!(meter.snapshot().send.peers[&peer].active_remaining_bytes, 0);
}
