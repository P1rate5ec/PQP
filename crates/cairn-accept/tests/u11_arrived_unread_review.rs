//! U11, review of `Stats::arrived_unread`: what `u11_arrived_unread.rs` leaves
//! unpinned. No existing test is edited.
#![forbid(unsafe_code)]

use cairn_accept::scenario::Step;
use cairn_accept::{
    generate, generate_capped, generate_lost_boot_resync, run, run_strict, Cell, Event, Scenario,
    Violation,
};

fn cell(loss_pct: u32, bursty: bool) -> Cell {
    Cell { loss_pct, bursty }
}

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

fn unread_violations(violations: &[Violation]) -> Vec<(u8, usize)> {
    violations
        .iter()
        .filter_map(|violation| match violation {
            Violation::ArrivedUnread { from, count, .. } => Some((*from, *count)),
            _ => None,
        })
        .collect()
}

fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body)
        .trim_end_matches('~')
        .trim_end()
        .to_string()
}

/// The figures on the status page, one conversation at a time: the four
/// conversations at 40% bursty loss (165 never-read messages in all), the two
/// at 20% bursty (25) and the one at 20% independent (1). D-BOOT (owner's
/// ruling 2026-11-30): the repeated boot RESYNC removed every one of those
/// losses, so each of the seven conversations is now clean: no violation, and
/// no message that arrived and was never read.
#[test]
fn the_published_figures_per_seed() {
    let cases = [
        (4011, cell(40, true)),
        (4016, cell(40, true)),
        (4020, cell(40, true)),
        (4021, cell(40, true)),
        (2018, cell(20, true)),
        (2027, cell(20, true)),
        (1045, cell(20, false)),
    ];
    for (seed, cell) in cases {
        let outcome = run(&generate(seed, cell), false);
        assert_eq!(outcome.violations, vec![], "seed {seed}");
        assert_eq!(outcome.stats.arrived_unread, 0, "seed {seed}");
    }
}

/// Seed 1045 used to hold one message, R#0003, that overtook R's second boot
/// RESYNC (block 2): it was handed to I first and not opened, I opened the
/// RESYNC next, and R#0004 was delivered. D-BOOT (owner's ruling 2026-11-30):
/// the boot RESYNC is repeated and R's sends are refused until I acknowledges
/// the statement, so R#0003 is no longer accepted ahead of its RESYNC. Pins
/// that the conversation is clean (no never-read message) and R#0003 is not
/// accepted.
#[test]
fn seed_1045_is_a_message_that_overtook_its_boot_resync() {
    let outcome = run(&generate(1045, cell(20, false)), false);
    let events = &outcome.events;
    assert_eq!(outcome.violations, vec![]);
    assert_eq!(outcome.stats.arrived_unread, 0);
    // R#0003 is no longer accepted ahead of its RESYNC, and R's direction
    // is not dead (a later message of R is delivered).
    let accepted = |name: &str| {
        events
            .iter()
            .any(|e| matches!(e, Event::Sent { from: 1, body } if text(body) == name))
    };
    assert!(!accepted("R#0003"));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Delivered { to: 0, .. })),
        "the direction is not dead"
    );
}

/// A message whose frame meets a power cut in its receipt is lost and is not
/// counted (the exclusion). Without it this conversation would count one.
#[test]
fn a_message_cut_at_its_receipt_is_not_counted() {
    let scenario = lossless(
        31,
        vec![
            send(0),
            send(1),
            Step::PowerLoss {
                side: 1,
                after: 0,
                torn: false,
            },
            send(0),
            send(0),
        ],
    );
    let outcome = run(&scenario, false);
    assert_eq!(outcome.stats.power_losses, 1, "premise: the cut struck");
    assert_eq!(
        outcome.stats.delivered + 1,
        outcome.stats.sent,
        "premise: one accepted message was lost"
    );
    assert_eq!(outcome.stats.arrived_unread, 0);
    assert_eq!(
        unread_violations(&run_strict(&scenario, false).violations),
        vec![]
    );
}

/// Every frame handed over twice: a delivered message's duplicate, which the
/// peer cannot open again, is not counted.
#[test]
fn duplicates_of_delivered_messages_are_not_counted() {
    let mut scenario = lossless(32, (0..40).map(|m| send(m % 2)).collect());
    scenario.duplicate_ppm = 1_000_000;
    let outcome = run(&scenario, false);
    assert_eq!(outcome.stats.delivered, outcome.stats.sent, "premise");
    assert_eq!(outcome.stats.arrived_unread, 0);
}

/// Both directions lose a boot RESYNC. D-BOOT (owner's ruling 2026-11-30):
/// this used to leave never-read messages from both sides, which `run_strict`
/// listed side 0 first, then side 1. The repeated boot RESYNC heals both
/// losses, so the premise of the ordering can no longer be planted here (the
/// order of two `ArrivedUnread` violations is fixed by the one loop in
/// `run_strict`). Pins that both directions now report nothing and count
/// nothing.
#[test]
fn run_strict_orders_side_zero_first() {
    let mut steps = vec![send(0), send(1), send(0), send(1)];
    for side in [1u8, 0] {
        steps.push(Step::Reboot {
            side,
            lose_boot_resync: false,
        });
        steps.push(Step::Reboot {
            side,
            lose_boot_resync: true,
        });
        steps.extend((0..6).map(|_| send(side)));
    }
    let outcome = run_strict(&lossless(33, steps), false);
    assert_eq!(unread_violations(&outcome.violations), vec![]);
    assert_eq!(outcome.stats.arrived_unread, 0);
}

/// `run_strict` returns what `run` returns: the same events, log, stats, held
/// cells and violations.
#[test]
fn run_strict_changes_nothing_else() {
    let seeds = (4000..4020).chain([4021]);
    for seed in seeds {
        let scenario = generate(seed, cell(40, true));
        let plain = run(&scenario, true);
        let strict = run_strict(&scenario, true);
        assert_eq!(plain.events, strict.events, "seed {seed}");
        assert_eq!(plain.log, strict.log, "seed {seed}");
        assert_eq!(plain.stats, strict.stats, "seed {seed}");
        assert_eq!(plain.held, strict.held, "seed {seed}");
        assert_eq!(plain.violations, strict.violations, "seed {seed}");
    }
}

/// The planted loss drops exactly one RESYNC, before the drain, and no
/// conversation of the gate's generator drops one.
#[test]
fn only_the_planted_scenario_loses_a_resync() {
    let lost = |log: &[String]| {
        log.iter()
            .enumerate()
            .filter(|(_, line)| line.contains("boot RESYNC is lost"))
            .map(|(at, _)| at)
            .collect::<Vec<_>>()
    };
    for seed in [1u64, 2, 3] {
        let outcome = run(&generate_lost_boot_resync(seed), true);
        let drain = outcome
            .log
            .iter()
            .position(|line| line.starts_with("-- drain"))
            .expect("a drain");
        let at = lost(&outcome.log);
        assert_eq!(at.len(), 1, "seed {seed}");
        assert!(at[0] < drain, "seed {seed}");
    }
    for seed in 4000..4010u64 {
        let outcome = run(&generate(seed, cell(40, true)), true);
        assert!(lost(&outcome.log).is_empty(), "seed {seed}");
    }
}

/// Ruling on finding 2 of U11-SEE-REVIEW: a `Step::Reboot` is a clean power
/// cycle. It is never counted in `Stats::power_losses`, and it leaves a fault
/// armed by a `Step::PowerLoss` armed.
///
/// First the step alone: one reboot, no power loss. Then with a fault armed
/// far in the future, which has not struck when the step runs: the step adds
/// no power loss, the fault stays armed, and the drain reboots that node and
/// counts it. So two reboots (the step's, then the drain's) and exactly one
/// power loss: the armed fault is counted once, not zero times.
#[test]
fn a_step_reboot_is_not_a_power_loss_while_a_fault_is_armed() {
    let reboot = || Step::Reboot {
        side: 1,
        lose_boot_resync: false,
    };
    let alone = run(
        &lossless(34, vec![send(0), send(1), reboot(), send(0)]),
        false,
    );
    assert_eq!(alone.stats.reboots, 1, "the step alone");
    assert_eq!(alone.stats.power_losses, 0, "the step alone");

    let armed = lossless(
        34,
        vec![
            send(0),
            send(1),
            Step::PowerLoss {
                side: 1,
                after: 10_000,
                torn: false,
            },
            reboot(),
            send(0),
        ],
    );
    let outcome = run(&armed, false);
    assert_eq!(outcome.stats.reboots, 2, "the step's, then the drain's");
    assert_eq!(outcome.stats.power_losses, 1, "the armed fault, once");
    assert_eq!(
        outcome.stats.delivered, outcome.stats.sent,
        "it struck only in the drain: nothing was cut"
    );

    // The boot's own writes pass the planned index: the fault stays armed and
    // strikes at a later write, inside the steps, cutting one receipt. It is
    // not the step itself that is counted. D-BOOT (owner's ruling 2026-11-30):
    // the boot now also writes the repeated RESYNC and the statement, so the
    // planned index moved from 0 to 12, the first at which the strike falls
    // in a receipt (at 0 to 11 it falls in the boot's own writes and cuts
    // nothing).
    let near = lossless(
        34,
        vec![
            send(0),
            send(1),
            Step::PowerLoss {
                side: 1,
                after: 12,
                torn: false,
            },
            reboot(),
            send(0),
            send(0),
            send(0),
        ],
    );
    let outcome = run(&near, false);
    assert_eq!(outcome.stats.reboots, 2, "the step's, then the strike");
    assert_eq!(outcome.stats.power_losses, 1);
    assert_eq!(
        outcome.stats.delivered + 1,
        outcome.stats.sent,
        "the strike cut one receipt inside the steps"
    );
}
