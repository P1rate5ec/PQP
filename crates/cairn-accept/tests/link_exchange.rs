//! R7-C8 rule 10 in the acceptance harness: two devices left connected after
//! pairing finish the capability exchange over the pairing link before the
//! lossy carrier is used; a quarter of the conversations part early and
//! exchange by carrier. See `README.md` of this crate.
#![forbid(unsafe_code)]

use cairn_accept::{
    check, generate, pairing_mode, run, run_faulted, stays_connected, Cell, Drain, Event,
    LinkFault, Mode, Violation,
};

const CELLS: [Cell; 2] = [
    Cell {
        loss_pct: 20,
        bursty: false,
    },
    Cell {
        loss_pct: 40,
        bursty: true,
    },
];

fn seeds(want_connected: bool) -> impl Iterator<Item = u64> {
    (1000..1060).filter(move |&seed| stays_connected(seed) == want_connected)
}

/// The first of the application's sends this conversation judged: accepted
/// (`Some(true)`) or refused with K-09 (`Some(false)`).
fn first_send(events: &[Event]) -> Option<bool> {
    events.iter().find_map(|event| match event {
        Event::Sent { .. } => Some(true),
        Event::SendRefusedK09 { .. } => Some(false),
        _ => None,
    })
}

/// K-09 refusals of a node that had not booted since the conversation began.
/// D-BOOT (owner's ruling 2026-11-30): after a reboot a node's sends are
/// refused until the peer acknowledges its capability statement, so refusals
/// that follow the sender's own `Event::Booted` are expected and not counted.
fn k09_refusals_before_a_reboot(events: &[Event]) -> usize {
    let mut booted = [false; 2];
    let mut n = 0;
    for event in events {
        match event {
            Event::Booted { node } => booted[usize::from(*node & 1)] = true,
            Event::SendRefusedK09 { from } if !booted[usize::from(*from & 1)] => n += 1,
            _ => {}
        }
    }
    n
}

// (a) A conversation that stays connected exchanges over the link.
#[test]
fn a_stay_connected_conversation_has_no_k09_refusal_and_its_first_send_is_accepted() {
    let mut ran = 0;
    for cell in CELLS {
        for seed in seeds(true) {
            let outcome = run(&generate(seed, cell), false);
            ran += 1;
            assert_eq!(outcome.violations, vec![], "seed {seed} {cell:?}");
            assert!(outcome.stats.stayed_connected, "seed {seed}");
            assert!(outcome.stats.exchanged_on_link, "seed {seed}");
            // D-BOOT (owner's ruling 2026-11-30): only refusals after the
            // sender's own reboot are allowed (seed 1000 has two of them).
            assert_eq!(
                k09_refusals_before_a_reboot(&outcome.events),
                0,
                "seed {seed} {cell:?}"
            );
            assert_eq!(first_send(&outcome.events), Some(true), "seed {seed}");
            assert!(
                outcome.events.contains(&Event::StayedConnected),
                "seed {seed}"
            );
            assert!(
                outcome
                    .events
                    .contains(&Event::LinkGates { open: [true, true] }),
                "seed {seed}"
            );
        }
    }
    assert!(ran >= 80, "{ran} conversations");
}

// (b) A conversation that parts early still completes and delivers its probes.
#[test]
fn a_part_early_conversation_still_completes_and_delivers_its_probes() {
    let (mut ran, mut refused) = (0, 0);
    for cell in CELLS {
        for seed in seeds(false) {
            let outcome = run(&generate(seed, cell), false);
            ran += 1;
            assert_eq!(outcome.violations, vec![], "seed {seed} {cell:?}");
            assert!(!outcome.stats.stayed_connected, "seed {seed}");
            assert!(!outcome.stats.exchanged_on_link, "seed {seed}");
            assert!(!outcome.events.contains(&Event::StayedConnected));
            for from in [0u8, 1] {
                let probe = format!("{}-probe", if from == 0 { 'I' } else { 'R' }).into_bytes();
                assert!(
                    outcome
                        .events
                        .iter()
                        .any(|e| matches!(e, Event::Delivered { to, body } if *to == 1 - from && *body == probe)),
                    "seed {seed} {cell:?}: probe from {from} not delivered"
                );
            }
            refused += outcome.stats.k09_refused;
        }
    }
    assert!(ran >= 20, "{ran} conversations");
    // The exchange of these conversations ran by carrier, so early sends were
    // refused: the carrier path is still exercised.
    assert!(refused > 0, "no K-09 refusal on the carrier path");
}

// (c) The split by seed.
#[test]
fn every_run_of_eight_consecutive_seeds_has_both_kinds_in_both_modes() {
    for start in (0u64..256).chain([u64::MAX - 20, 1 << 40]) {
        let window: Vec<u64> = (0..8).map(|n| start.wrapping_add(n)).collect();
        for connected in [true, false] {
            for mode in [Mode::Optical, Mode::Sas] {
                assert!(
                    window
                        .iter()
                        .any(|&s| stays_connected(s) == connected && pairing_mode(s) == mode),
                    "window from {start}: no seed with connected={connected} mode={mode:?}"
                );
            }
        }
    }
}

#[test]
fn three_of_every_four_seeds_stay_connected() {
    let n = (0u64..4000).filter(|&s| stays_connected(s)).count();
    assert_eq!(n, 3000);
}

// (d) Planted fault: the link ticks skipped for a conversation that stays
// connected.
#[test]
fn skipping_the_link_ticks_of_a_stay_connected_conversation_is_reported() {
    let cell = CELLS[1];
    let mut first_refused = false;
    for seed in seeds(true).take(24) {
        let outcome = run_faulted(
            &generate(seed, cell),
            false,
            Drain::default(),
            Some(LinkFault::SkipTicks),
        );
        for node in [0u8, 1] {
            assert!(
                outcome
                    .violations
                    .contains(&Violation::LinkGateShut { node }),
                "seed {seed}: {:?}",
                outcome.violations
            );
        }
        assert!(!outcome.stats.exchanged_on_link, "seed {seed}");
        first_refused |= outcome
            .violations
            .iter()
            .any(|v| matches!(v, Violation::LinkFirstSendRefused { .. }));
    }
    assert!(first_refused, "no seed had its first send refused");
}

// The checker alone, on hand-built streams.
fn connected_stream(open: [bool; 2], first: Event) -> Vec<Event> {
    vec![
        Event::StayedConnected,
        Event::LinkGates { open },
        first,
        Event::Oversize(0),
        Event::DrainEnd,
    ]
}

fn sent_by(from: u8) -> Event {
    Event::Sent {
        from,
        body: b"x".to_vec(),
    }
}

#[test]
fn the_checker_accepts_open_gates_and_an_accepted_first_send() {
    assert_eq!(check(&connected_stream([true, true], sent_by(0))), vec![]);
}

#[test]
fn the_checker_reports_a_shut_gate_after_the_link() {
    let got = check(&connected_stream([true, false], sent_by(0)));
    assert_eq!(got, vec![Violation::LinkGateShut { node: 1 }]);
    let got = check(&connected_stream([false, false], sent_by(0)));
    assert_eq!(
        got,
        vec![
            Violation::LinkGateShut { node: 0 },
            Violation::LinkGateShut { node: 1 }
        ]
    );
}

#[test]
fn the_checker_reports_a_first_send_refused_with_k09() {
    let got = check(&connected_stream(
        [true, true],
        Event::SendRefusedK09 { from: 1 },
    ));
    assert_eq!(got, vec![Violation::LinkFirstSendRefused { from: 1 }]);
}

#[test]
fn a_later_k09_refusal_or_a_part_early_one_is_not_this_violation() {
    let mut events = connected_stream([true, true], sent_by(0));
    events.insert(3, Event::SendRefusedK09 { from: 1 });
    assert_eq!(check(&events), vec![]);
    let parted = vec![
        Event::SendRefusedK09 { from: 0 },
        sent_by(0),
        Event::Oversize(0),
        Event::DrainEnd,
    ];
    assert_eq!(check(&parted), vec![]);
}
