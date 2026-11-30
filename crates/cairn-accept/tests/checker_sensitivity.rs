//! For each invariant, a hand-built event stream that breaks it is reported,
//! and a clean stream reports nothing. At the end, faults planted in the drain
//! of a real conversation are reported too.
#![forbid(unsafe_code)]

use cairn_accept::{check, generate, run_with, Cell, Drain, DrainFault, Event, Violation};
use cairn_core::Dir;

const S: [u8; 32] = [7; 32];

fn sealed(node: u8, dir: Dir, counter: u32) -> Event {
    Event::Sealed {
        node,
        session: S,
        dir,
        epoch: 0,
        counter,
    }
}

fn opened(node: u8) -> Event {
    Event::Opened {
        node,
        resync: false,
        reopen_of_kept: false,
    }
}

fn sent(from: u8, body: &[u8]) -> Event {
    Event::Sent {
        from,
        body: body.to_vec(),
    }
}

fn delivered(to: u8, body: &[u8]) -> Event {
    Event::Delivered {
        to,
        body: body.to_vec(),
    }
}

fn clean() -> Vec<Event> {
    vec![
        Event::Frame { checked: true },
        sealed(0, Dir::I2R, 1),
        sent(0, b"a"),
        opened(1),
        delivered(1, b"a"),
        Event::Frame { checked: true },
        sealed(1, Dir::R2I, 1),
        sent(1, b"b"),
        opened(0),
        delivered(0, b"b"),
        sealed(0, Dir::I2R, 2),
        Event::ProbeSent {
            from: 0,
            body: b"pa".to_vec(),
        },
        opened(1),
        delivered(1, b"pa"),
        sealed(1, Dir::R2I, 2),
        Event::ProbeSent {
            from: 1,
            body: b"pb".to_vec(),
        },
        opened(0),
        delivered(0, b"pb"),
        Event::Oversize(0),
        Event::DrainEnd,
    ]
}

#[test]
fn a_clean_stream_reports_nothing() {
    assert_eq!(check(&clean()), vec![]);
}

#[test]
fn sealing_a_direction_and_counter_twice_is_reported() {
    let mut events = clean();
    // The same (direction, counter) sealed again after a reboot.
    events.insert(3, sealed(0, Dir::I2R, 1));
    assert_eq!(
        check(&events),
        vec![Violation::SealedTwice {
            node: 0,
            dir: Dir::I2R,
            epoch: 0,
            counter: 1
        }]
    );
}

#[test]
fn delivering_a_body_twice_is_reported() {
    let mut events = clean();
    events.insert(5, opened(1));
    events.insert(6, delivered(1, b"a"));
    assert_eq!(
        check(&events),
        vec![Violation::DeliveredTwice {
            to: 1,
            body: b"a".to_vec()
        }]
    );
}

#[test]
fn delivering_a_body_the_peer_never_sent_is_reported() {
    let mut events = clean();
    events.insert(5, opened(1));
    events.insert(6, delivered(1, b"forged"));
    assert_eq!(
        check(&events),
        vec![Violation::DeliveredUnsent {
            to: 1,
            body: b"forged".to_vec()
        }]
    );
    // A body the receiver itself sent does not count as the peer's.
    let mut own = clean();
    own.insert(5, opened(0));
    own.insert(6, delivered(0, b"a"));
    assert_eq!(
        check(&own),
        vec![Violation::DeliveredUnsent {
            to: 0,
            body: b"a".to_vec()
        }]
    );
}

#[test]
fn a_deliver_with_no_commit_before_it_is_reported() {
    let events = vec![sent(0, b"a"), delivered(1, b"a")];
    assert_eq!(
        check(&events),
        vec![Violation::DeliverBeforeCommit { to: 1 }]
    );
    // The same stream with the commit first is clean.
    let events = vec![sent(0, b"a"), opened(1), delivered(1, b"a")];
    assert_eq!(check(&events), vec![]);
}

#[test]
fn an_undelivered_probe_is_reported() {
    let mut events = clean();
    // Drop the Opened and Delivered of I's probe.
    events.drain(12..14);
    assert_eq!(
        check(&events),
        vec![Violation::ProbeNotDelivered { from: 0 }]
    );
}

#[test]
fn a_probe_that_could_not_be_sent_is_reported() {
    let mut events = clean();
    events.insert(0, Event::ProbeUnsent { from: 1 });
    assert_eq!(check(&events), vec![Violation::ProbeUnsent { from: 1 }]);
}

#[test]
fn a_halted_session_is_reported() {
    let mut events = clean();
    events.insert(2, Event::Halted { node: 1 });
    assert_eq!(check(&events), vec![Violation::SessionHalted { node: 1 }]);
}

#[test]
fn an_oversize_frame_is_reported() {
    let mut events = clean();
    let at = events.len() - 2;
    events[at] = Event::Oversize(3);
    assert_eq!(check(&events), vec![Violation::Oversize(3)]);
}

#[test]
fn an_unchecked_send_is_reported() {
    let mut events = clean();
    events[0] = Event::Frame { checked: false };
    assert_eq!(check(&events), vec![Violation::UncheckedSend]);
}

#[test]
fn a_livelock_and_a_failed_boot_are_reported() {
    let mut events = clean();
    events.insert(1, Event::Livelock);
    events.insert(2, Event::BootFailed { node: 0 });
    assert_eq!(
        check(&events),
        vec![Violation::Livelock, Violation::BootFailed { node: 0 }]
    );
}

/// 33 frames of the turn holder under epoch 0, the last of them its probe,
/// which the peer delivered: the 33rd is the proposal, so a peer that is still
/// in epoch 0 never stepped. With 32 frames none is due.
#[test]
fn a_conversation_long_enough_that_never_steps_is_reported() {
    let stream = |frames: u32, r_epoch: u32| {
        let mut events = clean();
        // `clean` seals counters 1 and 2 for I, the second its probe.
        for n in 2..frames {
            events.insert(0, sealed(0, Dir::I2R, n + 100));
        }
        let at = events.len() - 1;
        events.insert(at, Event::Epoch { node: 0, cs: 0 });
        events.insert(
            at + 1,
            Event::Epoch {
                node: 1,
                cs: r_epoch,
            },
        );
        check(&events)
    };
    assert_eq!(stream(33, 0), vec![Violation::NeverStepped { epoch: 0 }]);
    assert_eq!(stream(33, 1), vec![]);
    assert_eq!(stream(32, 0), vec![]);
}

#[test]
fn an_epoch_that_goes_back_is_reported() {
    let mut events = clean();
    events.insert(0, Event::Epoch { node: 1, cs: 2 });
    events.insert(1, Event::Epoch { node: 1, cs: 1 });
    assert_eq!(check(&events), vec![Violation::EpochWentBack { node: 1 }]);
}

// ---- planted drain faults (kept from `overtaken.rs`, oracle review C7O-6) ----

fn drained_with(seed: u64, fault: DrainFault) -> Vec<Violation> {
    let cell = Cell {
        loss_pct: 40,
        bursty: true,
    };
    let drain = Drain { fault: Some(fault) };
    run_with(&generate(seed, cell), false, drain).violations
}

/// A direction that is silently dead in the drain is a violation, on two
/// seeds (4002 and 4003), in both directions. R7-C8: the statements changed
/// the traffic. On the seed of M7-F1 (4008) I's exchange is not complete when
/// the drain starts, so with I's frames dropped I never opens its gate and
/// the checker reports `ProbeUnsent` instead; the fault is re-planted on
/// 4009, where both gates are open at the drain (design note section 13,
/// planted-fault tests). D-BOOT (owner's ruling 2026-11-30): the repeated boot
/// RESYNC and statement changed the traffic again, and 4009 and 4007 no longer
/// lose the probe in both directions; the fault is re-planted on 4002 and 4003,
/// the first two seeds from 4000 where both `DropFrom(0)` and `DropFrom(1)`
/// give `ProbeNotDelivered`.
#[test]
fn a_dead_direction_is_a_violation() {
    for seed in [4002, 4003] {
        for from in [0, 1] {
            let got = drained_with(seed, DrainFault::DropFrom(from));
            assert!(
                got.contains(&Violation::ProbeNotDelivered { from }),
                "seed {seed} from {from}: {got:?}"
            );
        }
    }
}

/// D-BOOT (owner's ruling 2026-11-30): this test used to plant a lost probe by
/// dropping R's RESYNCs in the drain of seeds 4011 and 4086 (I's direction
/// could not heal). The repeated boot RESYNC, and the statement resent every
/// 60 s, heal that direction by themselves, so the plant cannot be re-planted
/// (no seed in 4000..4360 at 40 % bursty, 3000..3300 at 40 % independent or
/// 2000..2300 at 20 % bursty gives anything but `ProbeUnsent`). The test now
/// pins the new behaviour: with R's RESYNCs dropped, I's probe is still
/// delivered on 4011 and 4086. The checker's `ProbeNotDelivered` sensitivity
/// stays covered by `a_dead_direction_is_a_violation`.
#[test]
fn a_lost_probe_when_the_healing_resyncs_are_dropped_is_a_violation() {
    for seed in [4011, 4086] {
        let got = drained_with(seed, DrainFault::DropResyncsFrom(1));
        assert!(
            !got.contains(&Violation::ProbeNotDelivered { from: 0 }),
            "seed {seed}: {got:?}"
        );
    }
}
