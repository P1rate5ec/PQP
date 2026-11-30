//! U5 slice review (`stages/03_verify/output/c8_build_review.md`, task 7):
//! what the one-in-four "parts early" conversations cost at 40% loss, the
//! cells of `make accept-smoke` (seeds 3000..3200 independent, 4000..4200
//! bursty). For each such conversation it counts the sends refused by the
//! exchange gate (K-09) and whether any refusal still happened once the
//! drain had begun (the exchange not complete by the end of the lossy part).
//! It asserts only the violations each conversation must hold (none; D-BOOT,
//! owner's ruling 2026-11-30, closed the never-read entries); the numbers are
//! printed with `--nocapture` and copied into the review.
//! Written by the reviewer; no protocol or harness code is changed.
#![forbid(unsafe_code)]

use cairn_accept::{generate, run, stays_connected, Cell, Event, Step, Violation};

fn is_drain_body(body: &[u8]) -> bool {
    body.starts_with(b"I-d") || body.starts_with(b"R-d")
}

#[test]
fn part_early_conversations_at_40_percent_loss_complete_and_their_k09_cost() {
    let cells = [
        (
            Cell {
                loss_pct: 40,
                bursty: false,
            },
            3000u64,
        ),
        (
            Cell {
                loss_pct: 40,
                bursty: true,
            },
            4000u64,
        ),
    ];
    for (cell, base) in cells {
        let (mut convs, mut refused_total, mut with_refusal, mut in_drain, mut worst) =
            (0u64, 0u64, 0u64, 0u64, 0u64);
        let mut scenario_sends_total = 0u64;
        let mut refused_share_max = 0f64;
        for seed in base..base + 200 {
            if stays_connected(seed) {
                continue;
            }
            let scenario = generate(seed, cell);
            let outcome = run(&scenario, false);
            // D-BOOT (owner's ruling 2026-11-30): the repeated boot RESYNC
            // closed the silent loss, so no conversation holds the
            // never-read entries listed here before (4079, 4086, 4095,
            // 4127, 4158, 4166 and 4175 at 40 % bursty): every one is clean.
            let want: Vec<Violation> = Vec::new();
            assert_eq!(outcome.violations, want, "seed {seed} {cell:?}");
            convs += 1;
            let k09 = outcome.stats.k09_refused;
            refused_total += k09;
            worst = worst.max(k09);
            with_refusal += u64::from(k09 > 0);
            let sends = scenario
                .steps
                .iter()
                .filter(|s| matches!(s, Step::Send { .. }))
                .count() as u64;
            scenario_sends_total += sends;
            if sends > 0 {
                refused_share_max = refused_share_max.max(k09 as f64 / sends as f64);
            }
            let drain_at = outcome
                .events
                .iter()
                .position(|e| matches!(e, Event::Sent { body, .. } if is_drain_body(body)));
            if let Some(at) = drain_at {
                if outcome.events[at..]
                    .iter()
                    .any(|e| matches!(e, Event::SendRefusedK09 { .. }))
                {
                    in_drain += 1;
                }
            }
        }
        println!(
            "u5-review accept probe: {cell:?} seeds {base}..{}: {convs} part-early conversations, \
             {with_refusal} with a K-09 refusal, {refused_total} refused sends in all \
             (mean {:.1}, max {worst} per conversation; at most {:.0}% of a conversation's \
             {} scenario sends on average), {in_drain} still refused in the drain",
            base + 200,
            refused_total as f64 / convs.max(1) as f64,
            refused_share_max * 100.0,
            scenario_sends_total / convs.max(1),
        );
        assert!(convs >= 40, "{convs} part-early conversations");
    }
}
