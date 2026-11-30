//! Smoke runs of the driver, and the failing cases `accept` found.
#![forbid(unsafe_code)]

use cairn_accept::{generate, run, Cell, Scenario, Step};
use cairn_sim::LossModel;

fn smoke(cell: Cell, base: u64, n: u64) {
    for seed in base..base + n {
        let outcome = run(&generate(seed, cell), false);
        assert!(
            outcome.violations.is_empty(),
            "seed {seed} {cell:?}: {:?}",
            outcome.violations
        );
        assert!(outcome.stats.sent > 0);
    }
}

#[test]
fn twenty_conversations_without_loss_are_clean() {
    smoke(
        Cell {
            loss_pct: 0,
            bursty: false,
        },
        1,
        20,
    );
}

/// Seeds 1..=20 of this cell; `accept` over seeds 1..=50 was also clean. The
/// seeds that once failed are pinned below.
#[test]
fn twenty_conversations_at_20_percent_loss_are_clean() {
    smoke(
        Cell {
            loss_pct: 20,
            bursty: false,
        },
        1,
        20,
    );
}

/// The checker sees the ratchet move: a conversation of 400 messages at 20%
/// loss with two power losses on each side steps at least three times in each
/// direction (epochs are made by I and R in turn).
#[test]
fn a_long_conversation_steps_three_times_in_each_direction() {
    let mut steps = Vec::new();
    for n in 0..400usize {
        if n % 100 == 50 {
            steps.push(Step::PowerLoss {
                side: (n / 100 % 2) as u8,
                after: 3,
                torn: n > 200,
            });
        }
        steps.push(Step::Send {
            side: (n % 2) as u8,
            len: 8 + n % 90,
        });
    }
    let scenario = Scenario {
        seed: 77,
        loss: LossModel::Independent { loss_ppm: 200_000 },
        duplicate_ppm: 20_000,
        steps,
    };
    let outcome = run(&scenario, false);
    assert_eq!(outcome.violations, vec![]);
    assert!(outcome.stats.long);
    assert!(outcome.stats.steps >= 6, "{} steps", outcome.stats.steps);
}

#[test]
fn a_conversation_is_deterministic_for_its_seed() {
    let cell = Cell {
        loss_pct: 20,
        bursty: true,
    };
    let a = run(&generate(42, cell), true);
    let b = run(&generate(42, cell), true);
    assert_eq!(a.events, b.events);
    assert_eq!(a.log, b.log);
}

fn must_be_clean(seed: u64, loss_pct: u32, bursty: bool) {
    let outcome = run(&generate(seed, Cell { loss_pct, bursty }), false);
    assert!(outcome.violations.is_empty(), "{:?}", outcome.violations);
}

// Seeds of the finding of 2026-11-22: after a power loss the rebooted node's
// boot RESYNC can be lost; its frames in the new block then match no tag at
// the peer until rules (b) and (g) heal the link (ruling G1: `heard` is
// cleared at block entry, `crates/cairn-core/tests/rule_b.rs`). Seeds 5048 and
// 5201 must now be clean; seed 5000 is clean too
// (D-BOOT, see its own comment).
#[test]
fn probe_not_delivered_seed_5048_loss20_independent() {
    must_be_clean(5048, 20, false);
}

// D-BOOT (owner's ruling 2026-11-30): this seed used to hold seven never-read
// messages (R's, the lost boot RESYNC); the repeated boot RESYNC closed it, so
// it must now be clean like the others.
#[test]
fn probe_not_delivered_seed_5000_loss20_bursty() {
    must_be_clean(5000, 20, true);
}

#[test]
fn probe_not_delivered_seed_5201_loss40_independent() {
    must_be_clean(5201, 40, false);
}
