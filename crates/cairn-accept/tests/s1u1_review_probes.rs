//! Review probes for plan unit S1-U1 (stages/03_verify/output/s1_build_review.md).
//! Written by the reviewer, not by the builder or the oracle session.
#![forbid(unsafe_code)]

use cairn_accept::{generate, run_carrier, Carrier, Cell, Event};

const CELL: Cell = Cell {
    loss_pct: 0,
    bursty: false,
};

/// Finding S1B-2: an "in doubt" cell is a lost message. On seeds 1 to 40 every
/// conversation with an in-doubt cell delivered fewer messages than it sent,
/// and the shortfall matches the in-doubt count. Kept as a passing regression
/// test of that accounting: if it ever stops holding, the class has changed
/// meaning and the audit must be looked at again.
#[test]
fn review_in_doubt_cells_are_undelivered_messages() {
    let (mut doubt, mut missing) = (0u64, 0u64);
    for seed in 1..=40u64 {
        let outcome = run_carrier(&generate(seed, CELL), false, Carrier::Mailbox);
        let in_doubt = outcome.held.iter().filter(|h| h.in_doubt).count() as u64;
        let sent = outcome
            .events
            .iter()
            .filter(|e| matches!(e, Event::Sent { .. }))
            .count() as u64;
        let delivered = outcome
            .events
            .iter()
            .filter(|e| matches!(e, Event::Delivered { .. }))
            .count() as u64;
        doubt += in_doubt;
        missing += sent.saturating_sub(delivered);
        if in_doubt == 0 {
            assert_eq!(sent, delivered, "seed {seed}: a loss with no in-doubt cell");
        }
    }
    assert!(doubt > 0, "no in-doubt cell on seeds 1 to 40");
    // Within one: a held frame can be a RESYNC rather than a message.
    assert!(
        missing + 1 >= doubt && missing <= doubt,
        "in doubt {doubt}, messages not delivered {missing}"
    );
}

/// Finding S1B-2: the plan's pass rule says a held cell whose frame was never
/// accepted is a violation. With the builder's in-doubt class removed from the
/// count, the honest cell fails. Ignored: it shows the gap between the plan's
/// audit and the built one; it does not pass today.
#[test]
#[ignore = "S1B-2: the honest mailbox cell holds never-accepted cells (lost messages) that the plan's audit counts as violations"]
fn review_plan_audit_no_never_accepted_cell_at_the_end() {
    for seed in 1..=40u64 {
        let outcome = run_carrier(&generate(seed, CELL), false, Carrier::Mailbox);
        for held in &outcome.held {
            assert!(
                held.accepted,
                "seed {seed}: held cell {held:?} was never accepted"
            );
        }
    }
}

/// Delta review (S1B-1 fix), finding S1B-5: on the held-out seeds 900000 to
/// 900199, count the seeds where planted fault F1 or F3 is not caught, and
/// among them the seeds where the fault did harm anyway (fewer messages
/// delivered, or a cell held that the honest run does not hold). Pins the
/// counts; a change in them means the audit changed and this review's numbers
/// must be re-read. Measured on the fix at `24c9cc4`: F1 uncaught on 88 seeds
/// (one of them, 900115, with a cell held that the honest run does not hold),
/// F3 on 19. Re-pinned by the controller on 2026-11-28 after the S1B-5 and
/// S1B-6 fixes (branch `pqp/s1-u1-fixes`, the class decided at the first
/// re-offer after the reboot): F1 uncaught on 49 seeds and F3 on none, with no
/// seed where an uncaught fault delivers fewer messages or holds another cell.
/// D-BOOT (owner's ruling 2026-11-30): re-pinned from 49 to 48 uncaught F1
/// seeds, the traffic having changed; F3 stays on none.
#[test]
fn review_uncaught_f1_and_f3_seeds() {
    use cairn_accept::{run_mailbox_faulted, MailboxFault};
    let held = |o: &cairn_accept::Outcome| {
        let mut v: Vec<(u8, u64)> = o.held.iter().map(|h| (h.queue, h.seq)).collect();
        v.sort_unstable();
        v
    };
    // [fault] = (uncaught, of which fewer delivered, of which extra held cells)
    let mut tally = [(0u32, 0u32, 0u32); 2];
    let mut extra_seeds = Vec::new();
    for seed in 900_000..900_200u64 {
        let scenario = generate(seed, CELL);
        let honest = run_carrier(&scenario, false, Carrier::Mailbox);
        assert!(honest.violations.is_empty(), "seed {seed} honest");
        for (i, fault) in [
            MailboxFault::NeverReofferCut,
            MailboxFault::CoreDropsFirstAfterReboot,
        ]
        .into_iter()
        .enumerate()
        {
            let faulted = run_mailbox_faulted(&scenario, false, fault);
            if !faulted.violations.is_empty() {
                continue;
            }
            tally[i].0 += 1;
            tally[i].1 += u32::from(faulted.stats.delivered < honest.stats.delivered);
            if held(&faulted) != held(&honest) {
                tally[i].2 += 1;
                extra_seeds.push((i, seed));
            }
        }
    }
    eprintln!("uncaught (count, fewer delivered, extra held): F1 {:?}, F3 {:?}; extra-held seeds {extra_seeds:?}", tally[0], tally[1]);
    assert_eq!(tally, [(48, 0, 0), (0, 0, 0)]);
}
