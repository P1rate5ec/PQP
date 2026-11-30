//! U11 drain: the run reports how long the probe phase waited.
//!
//! `Stats.probe_wait_ms` is the node time from the start of the drain's probe
//! phase until both probes were sent, and the 45-minute bound when a probe
//! was never sent.
#![forbid(unsafe_code)]

use cairn_accept::{
    generate, run, run_with, stays_connected, Cell, Drain, DrainFault, Event, Outcome, Scenario,
    Violation,
};
use cairn_sim::LossModel;

/// One minute of node time. Seeds the order fix heals wait no longer than this.
const QUICK_MS: u64 = 60_000;

/// The probe phase's bound: 45 minutes of node time.
const BOUND_MS: u64 = 45 * 60_000;

fn run_seed(seed: u64, cell: Cell) -> Outcome {
    run(&generate(seed, cell), false)
}

fn probe_wait(outcome: &Outcome) -> u64 {
    outcome.stats.probe_wait_ms
}

/// 3110, 4199, 1005047 and 3002023 send both probes within a minute, and so
/// does 1007. D-BOOT (owner's ruling 2026-11-30): 1007, whose boot RESYNC was
/// lost in the lossy part, used to wait past a minute (1,760 s measured) and
/// finish inside the bound. The repeated boot RESYNC and the resent statement
/// close that wait: its probe phase now takes 1,000 ms, and the bound stays
/// pinned as an upper limit for every seed.
#[test]
fn probe_phase_wait_is_inside_its_bound() {
    for (seed, loss_pct, bursty) in [
        (3110u64, 40u32, false),
        (4199, 40, true),
        (1005047, 20, false),
        (3002023, 40, false),
        (1007, 40, true),
    ] {
        let outcome = run_seed(seed, Cell { loss_pct, bursty });
        let wait = probe_wait(&outcome);
        assert!(
            outcome.violations.is_empty(),
            "seed {seed}: {:?}",
            outcome.violations
        );
        assert!(
            wait <= QUICK_MS,
            "seed {seed}: probe_wait_ms {wait} is past {QUICK_MS}"
        );
        assert!(wait <= BOUND_MS, "seed {seed}: past the bound");
    }
    let outcome = run_seed(
        1007,
        Cell {
            loss_pct: 40,
            bursty: true,
        },
    );
    assert_eq!(probe_wait(&outcome), 1_000, "seed 1007");
}

/// A probe that is never sent ends as `ProbeUnsent`, the recorded wait is the
/// bound, and the refusal does not reboot either node.
///
/// Seed 6 parts early (`stays_connected` is false) and the scenario has no
/// steps, so the drain is the whole conversation. `DropFrom(0)` drops I's
/// frames for the whole drain, and neither side's user send is accepted.
/// The K-09 count is every drain send (128 rounds) plus every probe attempt:
/// 60 rounds of 1 s and then 10 s rounds through the bound. `60_000 + 264 *
/// 10_000 = 2_700_000`, and the loop takes a step when `elapsed + step` is
/// not yet past the bound, so the step that lands on the bound is included
/// (`driver.rs` probe loop).
#[test]
fn an_unsent_probe_ends_at_the_bound_with_no_reboot() {
    assert!(!stays_connected(6), "seed 6 parts before the drain");
    let outcome = run_with(
        &Scenario {
            seed: 6,
            loss: LossModel::Independent { loss_ppm: 0 },
            duplicate_ppm: 0,
            steps: Vec::new(),
        },
        false,
        Drain {
            fault: Some(DrainFault::DropFrom(0)),
        },
    );
    let early_rounds = 60u64;
    let late_rounds = (BOUND_MS - early_rounds * 1_000) / 10_000;
    let refused = (128 + early_rounds + late_rounds) * 2;
    let k09 = outcome
        .events
        .iter()
        .filter(|event| matches!(event, Event::SendRefusedK09 { .. }))
        .count();
    assert_eq!(
        outcome.violations,
        vec![
            Violation::ProbeUnsent { from: 0 },
            Violation::ProbeUnsent { from: 1 },
        ]
    );
    assert_eq!(outcome.stats.probe_wait_ms, BOUND_MS);
    assert_eq!(outcome.stats.reboots, 0);
    assert_eq!(outcome.stats.power_losses, 0);
    assert_eq!(k09, usize::try_from(refused).expect("count"));
}
