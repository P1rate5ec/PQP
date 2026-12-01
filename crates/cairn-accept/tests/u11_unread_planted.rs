//! Review G-M1 (S0-FIX): since D-BOOT removed the last planted source, no
//! test made the never-read detector fire. `DrainFault::LoseFirstDeliveryFrom`
//! is a test-only planted source: the peer reads the first message from that
//! side, but the harness loses the delivery before the application sees it,
//! so the message arrived and was never read. The detector must report it
//! exactly, and the runner's path (`unread_cases`, the cases the binary
//! collects per conversation, then `unread_outcome`) must exit 1 with an
//! `UNREAD` line. AI-written, no human review.
#![forbid(unsafe_code)]

use cairn_accept::scenario::Step;
use cairn_accept::{
    generate, generate_capped, run, run_with, unread_cases, unread_outcome, Cell, Drain,
    DrainFault, Scenario, UnreadCase, UnreadClass, Violation,
};

/// No channel loss, no duplicates, no power loss, with these steps.
fn lossless(seed: u64, steps: Vec<Step>) -> Scenario {
    let mut scenario = generate_capped(seed);
    scenario.duplicate_ppm = 0;
    scenario.steps = steps;
    scenario
}

fn send(side: u8) -> Step {
    Step::Send { side, len: 16 }
}

fn planted(from: u8) -> Drain {
    Drain {
        fault: Some(DrainFault::LoseFirstDeliveryFrom(from)),
    }
}

#[test]
fn a_planted_lost_delivery_is_reported_exactly() {
    let scenario = lossless(41, vec![send(0), send(1), send(0), send(1)]);
    assert_eq!(
        run(&scenario, false).violations,
        vec![],
        "clean without the plant"
    );
    for from in [0u8, 1] {
        let outcome = run_with(&scenario, false, planted(from));
        assert_eq!(outcome.stats.arrived_unread, 1, "from {from}");
        assert_eq!(
            outcome.violations,
            vec![Violation::ArrivedUnread {
                from,
                class: UnreadClass::DeadDirection,
                count: 1,
            }],
            "from {from}"
        );
    }
}

#[test]
fn the_runner_exits_1_with_an_unread_line_for_the_plant() {
    let scenario = lossless(41, vec![send(0), send(1), send(0), send(1)]);
    for (from, who) in [(0u8, "I"), (1, "R")] {
        let outcome = run_with(&scenario, false, planted(from));
        let (cases, other) = unread_cases(41, &outcome.violations);
        assert!(!other, "from {from}: {:?}", outcome.violations);
        assert_eq!(
            cases,
            vec![UnreadCase {
                seed: 41,
                from,
                class: UnreadClass::DeadDirection,
                count: 1,
            }]
        );
        assert_eq!(
            unread_outcome(&cases, other, "cell=capped"),
            (
                1,
                vec![format!(
                    "UNREAD cell=capped seed=41 from={who} class=dead-direction count=1"
                )]
            )
        );
    }
}

/// In a lossy smoke conversation too, the plant is found and nothing else is.
#[test]
fn a_planted_lost_delivery_is_found_in_a_lossy_cell() {
    let cell = Cell {
        loss_pct: 20,
        bursty: false,
    };
    let scenario = generate(1000, cell);
    assert_eq!(run(&scenario, false).violations, vec![]);
    let outcome = run_with(&scenario, false, planted(0));
    assert_eq!(outcome.stats.arrived_unread, 1, "{:?}", outcome.violations);
    assert!(
        matches!(
            outcome.violations.as_slice(),
            [Violation::ArrivedUnread {
                from: 0,
                count: 1,
                ..
            }]
        ),
        "{:?}",
        outcome.violations
    );
    let (cases, other) = unread_cases(1000, &outcome.violations);
    let label = "loss=20% model=independent";
    let (code, lines) = unread_outcome(&cases, other, label);
    assert_eq!(code, 1);
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("UNREAD loss=20% model=independent seed=1000 from=I "));
}

/// The other side of the stub: a violation that is not never-read is
/// "other", and a clean conversation gives nothing.
#[test]
fn unread_cases_splits_never_read_from_other_violations() {
    let v = vec![
        Violation::SessionHalted { node: 1 },
        Violation::ArrivedUnread {
            from: 1,
            class: UnreadClass::OvertakenResync,
            count: 2,
        },
    ];
    assert_eq!(
        unread_cases(7, &v),
        (
            vec![UnreadCase {
                seed: 7,
                from: 1,
                class: UnreadClass::OvertakenResync,
                count: 2,
            }],
            true
        )
    );
    assert_eq!(unread_cases(7, &[]), (vec![], false));
}
