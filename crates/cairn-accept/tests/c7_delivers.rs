//! Ruling R7-C7 (`stages/00_design/output/revision7_rulings.md`): with w =
//! max(b, r + 1) the `overtaken` class is removed, and every conversation
//! either delivers or is a violation. These tests replace the eight tests of
//! `overtaken.rs`, which the C7 build retires with the class (oracle review
//! C7O-6, `stages/03_verify/output/c7_oracle_review.md`). They read the run's
//! own violations, never a classification, so a fault that acts only when a
//! frame is overtaken is a violation here (M7FR-3).
#![forbid(unsafe_code)]

use cairn_accept::{generate, run, Cell, Violation};

fn violations(seed: u64, loss_pct: u32, bursty: bool) -> Vec<Violation> {
    run(&generate(seed, Cell { loss_pct, bursty }), false).violations
}

/// Seed 4008 at 40 % bursty loss (base seed 4000, the M7 review's M7-F1 and
/// M7R-6): R's RESYNCs of blocks 3 to 6 all arrive after a message of their
/// block. Under R7-C7 the conversation delivers with no violation, and so do
/// the other nine of the `accept --base-seed 4000 --conversations 10` cell,
/// with nothing excused (the strict judgement). Red until the C7 build, which
/// removes the `ignore` (a workspace test runs in `make verify`).
#[test]
fn seed_4008_delivers_under_strict() {
    assert_eq!(violations(4008, 40, true), vec![], "seed 4008, 40 % bursty");
    for seed in 4000..=4009 {
        assert_eq!(
            violations(seed, 40, true),
            vec![],
            "seed {seed}, 40 % bursty"
        );
    }
}

/// The seeds that the planted faults of the M7 fix review
/// (`stages/03_verify/output/m7_fix_review.md`, "Acceptance-run mutations")
/// broke while the class counted them as `overtaken` instead of failing:
/// A03 (rule (g) fires two blocks late) in 2116 and 4050, A16 (look-ahead lost
/// when entry 0 was overtaken) in 1175, 2022, 3038, 3068, 3069, 3094, 4013 and
/// 4084 (4008, which both broke, is the unit above). Each cell is the one of
/// `make accept-smoke` whose base seed the seed belongs to. No class excuses a
/// failure here.
///
/// D-BOOT (owner's ruling 2026-11-30): seed 4050 used to hold two never-read
/// messages (the lost boot RESYNC's silent loss); the repeated boot RESYNC
/// closed that, so now every seed here, 4050 included, holds no violation.
///
/// Measured by the oracle writer on 2026-11-26 (see
/// `stages/02_build/loop/c7/progress.md`): with the C7 window in place, A03
/// and A16 planted give no violation in any of the 800 `accept-smoke`
/// conversations, these seeds included. So this test is not their detector,
/// and it cannot be one at the accept level: under R7-C7 a frame overtaken in
/// the drain is accepted, and neither fault then loses a message here.
#[test]
fn seeds_of_faults_a03_and_a16_deliver_under_strict() {
    let cells = [
        (1000u64, 20u32, false, &[1175u64][..]),
        (2000, 20, true, &[2022, 2116][..]),
        (3000, 40, false, &[3038, 3068, 3069, 3094][..]),
        (4000, 40, true, &[4013, 4050, 4084][..]),
    ];
    for (base, loss, bursty, seeds) in cells {
        for &seed in seeds {
            assert!(
                (base..base + 200).contains(&seed),
                "seed {seed} in cell {base}"
            );
            assert_eq!(
                violations(seed, loss, bursty),
                Vec::<Violation>::new(),
                "seed {seed}, loss {loss} %, bursty {bursty}"
            );
        }
    }
}
