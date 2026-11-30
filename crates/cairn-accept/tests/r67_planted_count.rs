//! The measured count for the R67 plant `FirstReofferKeptThenDropped`.
//! `r67_planted_kept.rs` only requires that at least one seed is caught.
//! This file pins the count over the same seeds, and that a seed the plant
//! does not catch is one whose held cells match the honest run.
#![forbid(unsafe_code)]

use cairn_accept::mailbox::{HeldCell, HeldClass};
use cairn_accept::{
    generate, run_carrier, run_mailbox_faulted, Carrier, Cell, MailboxFault, Violation,
};

/// The `internet-basic` cell (as `internet_audit.rs` and `r67_planted_kept.rs`).
const CELL: Cell = Cell {
    loss_pct: 0,
    bursty: false,
};

/// Seeds F1 to F5 count over (`s1u1_review_probes.rs`).
const SEEDS: std::ops::Range<u64> = 900_000..900_200;

/// Seeds in `SEEDS` whose faulted run has a `CellNeverAccepted`. Measured by
/// running `run_mailbox_faulted` over that range (2026-11-29); the figure is
/// this run's, checked again by the assertion below. D-BOOT (owner's ruling
/// 2026-11-30): re-pinned from 151 to 152, the repeated boot RESYNC and the
/// refused sends after a reboot having changed the traffic.
const NEVER_ACCEPTED_SEEDS: u32 = 152;

fn plant(seed: u64) -> cairn_accept::Outcome {
    run_mailbox_faulted(
        &generate(seed, CELL),
        false,
        MailboxFault::FirstReofferKeptThenDropped,
    )
}

fn is_never(violation: &Violation) -> bool {
    matches!(violation, Violation::CellNeverAccepted { .. })
}

fn lost_at_commit(held: &[HeldCell]) -> bool {
    held.iter()
        .any(|cell| cell.class == HeldClass::LostAtCommit)
}

/// 152 seeds are `CellNeverAccepted` and nothing else (D-BOOT, owner's ruling
/// 2026-11-30: 151 before). No seed, caught or
/// not, classes a held cell `LostAtCommit`. The other 48 match the honest
/// run cell for cell: the plant never changed one, so no cut frame was
/// re-offered. Those 48 still lose power; the losses are not frame cuts.
#[test]
fn r67_plant_kept_then_dropped_count_is_pinned() {
    let mut never = 0u32;
    let mut other = Vec::new();
    let mut lost = Vec::new();
    let mut quiet = Vec::new();
    for seed in SEEDS {
        let faulted = plant(seed);
        if faulted.violations.iter().any(is_never) {
            never += 1;
        } else {
            quiet.push((seed, faulted.held.clone()));
        }
        if faulted.violations.iter().any(|v| !is_never(v)) {
            other.push(seed);
        }
        if lost_at_commit(&faulted.held) {
            lost.push(seed);
        }
    }
    assert!(
        other.is_empty(),
        "seeds with a violation other than CellNeverAccepted: {other:?}"
    );
    assert!(
        lost.is_empty(),
        "seeds with a held cell classed LostAtCommit: {lost:?}"
    );
    assert_eq!(
        never, NEVER_ACCEPTED_SEEDS,
        "CellNeverAccepted on {never} of 200 seeds"
    );
    assert_eq!(quiet.len() + never as usize, 200);

    for (seed, faulted_held) in quiet {
        let honest = run_carrier(&generate(seed, CELL), false, Carrier::Mailbox);
        assert_eq!(honest.violations, vec![], "seed {seed} honest");
        assert!(
            !lost_at_commit(&honest.held),
            "seed {seed}: honest run lost a cell at a commit"
        );
        assert_eq!(
            faulted_held, honest.held,
            "seed {seed}: the plant changed a held cell, so a cut frame was re-offered"
        );
    }
}
