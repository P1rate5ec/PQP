//! U11: the acceptance harness counts a user message that send accepted, that
//! the channel handed to the peer, and that the peer never delivered. Every
//! run reports it as a violation of its own class, apart from channel loss.
//!
//! Pins `Stats::arrived_unread`, `Violation::ArrivedUnread { from, class,
//! count }`, `run_strict` (the same as `run`) and `generate_lost_boot_resync`.
#![forbid(unsafe_code)]

use cairn_accept::scenario::Step;
use cairn_accept::{
    generate, generate_capped, generate_lost_boot_resync, run, run_strict, Cell, Scenario,
    UnreadClass, Violation,
};

/// Loss and duplicate rate of [`generate_capped`] (no channel loss), with the
/// steps replaced. No power loss is planned.
fn lossless(seed: u64, steps: Vec<Step>) -> Scenario {
    let mut scenario = generate_capped(seed);
    scenario.duplicate_ppm = 0;
    scenario.steps = steps;
    scenario
}

fn sends(pairs: &[(u8, usize)]) -> Vec<Step> {
    pairs
        .iter()
        .map(|&(side, len)| Step::Send { side, len })
        .collect()
}

fn arrived_unread_of(violations: &[Violation]) -> Vec<(u8, usize)> {
    violations
        .iter()
        .filter_map(|violation| match violation {
            Violation::ArrivedUnread { from, count, .. } => Some((*from, *count)),
            _ => None,
        })
        .collect()
}

/// A count of messages the peer never delivered is an upper bound: channel
/// loss and an outage are not arrivals.
fn unread_within_undelivered(sent: u64, delivered: u64, arrived_unread: usize) -> bool {
    sent >= delivered && (arrived_unread as u64) <= sent - delivered
}

/// The four lossy smoke cells, first 40 seeds of each, as
/// `lossy_smoke_cells_reboot_only_on_power_loss`.
fn lossy_smoke_cells() -> [(Cell, u64); 4] {
    [
        (
            Cell {
                loss_pct: 20,
                bursty: false,
            },
            1000,
        ),
        (
            Cell {
                loss_pct: 20,
                bursty: true,
            },
            2000,
        ),
        (
            Cell {
                loss_pct: 40,
                bursty: false,
            },
            3000,
        ),
        (
            Cell {
                loss_pct: 40,
                bursty: true,
            },
            4000,
        ),
    ]
}

/// Pins a conversation with no channel loss and no power loss: nothing
/// arrived unread, every accepted message was delivered, and `run_strict`
/// reports no `ArrivedUnread`.
#[test]
fn a_conversation_without_loss_has_none() {
    let conversations = [
        lossless(21, sends(&[(0, 16), (1, 16), (0, 24), (1, 24)])),
        lossless(22, sends(&[(0, 8), (0, 32), (1, 8), (1, 32)])),
        lossless(
            23,
            sends(&[(1, 16), (0, 16), (1, 40), (0, 40), (0, 16), (1, 16)]),
        ),
    ];
    for scenario in &conversations {
        let outcome = run(scenario, false);
        assert_eq!(
            outcome.stats.arrived_unread, 0,
            "seed {}: arrived unread",
            scenario.seed
        );
        assert_eq!(
            outcome.stats.delivered, outcome.stats.sent,
            "seed {}: sent {} delivered {}",
            scenario.seed, outcome.stats.sent, outcome.stats.delivered
        );
        let strict = run_strict(scenario, false);
        assert!(
            arrived_unread_of(&strict.violations).is_empty(),
            "seed {}: run_strict reported {:?}",
            scenario.seed,
            arrived_unread_of(&strict.violations)
        );
    }
}

/// D-BOOT (owner's ruling 2026-11-30): the planted lost boot RESYNC used to
/// leave at least 20 accepted messages arrived and never read, reported once
/// from side 1. The boot RESYNC is now repeated, and sends are refused until
/// the peer acknowledges the statement, so nothing is lost: the planted run
/// counts no arrived-unread message, reports none, and every message the
/// application sent was delivered.
#[test]
fn a_lost_boot_resync_is_counted() {
    for seed in [1u64, 2, 3] {
        let outcome = run(&generate_lost_boot_resync(seed), false);
        assert_eq!(
            outcome.stats.arrived_unread, 0,
            "seed {seed}: arrived_unread {}",
            outcome.stats.arrived_unread
        );
        assert_eq!(
            outcome.stats.sent, outcome.stats.delivered,
            "seed {seed}: sent {} delivered {}",
            outcome.stats.sent, outcome.stats.delivered
        );
        assert_eq!(
            outcome.violations,
            Vec::<Violation>::new(),
            "seed {seed}: run must report nothing"
        );
    }
}

/// D-BOOT (owner's ruling 2026-11-30): `run_strict` no longer reports the
/// planted loss, since there is none: no `ArrivedUnread` from either side,
/// and every stats field matches `run`.
#[test]
fn run_strict_reports_it_as_its_own_class() {
    for seed in [1u64, 2, 3] {
        let scenario = generate_lost_boot_resync(seed);
        let plain = run(&scenario, false);
        let strict = run_strict(&scenario, false);
        let arrived = arrived_unread_of(&strict.violations);
        assert!(
            arrived.is_empty(),
            "seed {seed}: {:?} in {:?}",
            arrived,
            strict.violations
        );
        assert_eq!(strict.stats.arrived_unread, 0, "seed {seed}");
        assert_eq!(
            strict.stats, plain.stats,
            "seed {seed}: run_strict changed a stats field"
        );
    }
}

/// Pins that the capped cell's outage is not an arrival. Frames lost before
/// the channel do not increment `arrived_unread`. Three seeds, for the time.
#[test]
fn the_capped_cell_has_none() {
    for seed in [1u64, 2, 3] {
        let outcome = run(&generate_capped(seed), false);
        assert_eq!(
            outcome.stats.arrived_unread, 0,
            "seed {seed}: arrived_unread {}",
            outcome.stats.arrived_unread
        );
    }
}

/// Pins the silenced-side send from `u11_capped_cell.rs`: R's send during the
/// outage is accepted and lost before the channel, so it is undelivered and
/// not an arrival.
#[test]
fn an_outage_is_not_an_arrival() {
    let mut scenario = lossless(
        12,
        vec![
            Step::Send { side: 0, len: 16 },
            Step::Send { side: 1, len: 16 },
            Step::Outage { lost_from: 1 },
            Step::Send { side: 0, len: 16 },
            Step::Send { side: 1, len: 16 },
            Step::Send { side: 0, len: 16 },
        ],
    );
    scenario.duplicate_ppm = 0;
    let outcome = run(&scenario, false);
    assert_eq!(outcome.stats.sent, outcome.stats.delivered + 1);
    assert_eq!(outcome.stats.arrived_unread, 0);
}

/// Pins the bound on the four lossy smoke cells (first 40 seeds of each):
/// `arrived_unread` never exceeds the undelivered messages, `run` reports
/// exactly that count as `ArrivedUnread`, and `run_strict` returns the same
/// violations as `run`.
#[test]
fn the_count_never_exceeds_the_undelivered() {
    let mut failures = Vec::new();
    for (cell, base) in lossy_smoke_cells() {
        for seed in base..base + 40 {
            let scenario = generate(seed, cell);
            let plain = run(&scenario, false);
            let strict = run_strict(&scenario, false);
            if !unread_within_undelivered(
                plain.stats.sent,
                plain.stats.delivered,
                plain.stats.arrived_unread,
            ) {
                failures.push(format!(
                    "seed {seed} {cell:?}: run arrived_unread {} sent {} delivered {}",
                    plain.stats.arrived_unread, plain.stats.sent, plain.stats.delivered
                ));
            }
            if !unread_within_undelivered(
                strict.stats.sent,
                strict.stats.delivered,
                strict.stats.arrived_unread,
            ) {
                failures.push(format!(
                    "seed {seed} {cell:?}: run_strict arrived_unread {} sent {} delivered {}",
                    strict.stats.arrived_unread, strict.stats.sent, strict.stats.delivered
                ));
            }
            let reported: usize = arrived_unread_of(&plain.violations)
                .iter()
                .map(|(_, count)| count)
                .sum();
            if reported != plain.stats.arrived_unread {
                failures.push(format!(
                    "seed {seed} {cell:?}: run reported {reported} of {}",
                    plain.stats.arrived_unread
                ));
            }
            let overtaken: usize = plain
                .violations
                .iter()
                .map(|violation| match violation {
                    Violation::ArrivedUnread {
                        class: UnreadClass::OvertakenResync,
                        count,
                        ..
                    } => *count,
                    _ => 0,
                })
                .sum();
            if overtaken != plain.stats.arrived_unread_overtaken {
                failures.push(format!(
                    "seed {seed} {cell:?}: overtaken {overtaken} of {}",
                    plain.stats.arrived_unread_overtaken
                ));
            }
            if strict.violations != plain.violations {
                failures.push(format!("seed {seed} {cell:?}: run_strict differs from run"));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
