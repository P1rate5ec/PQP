//! accept-scale (AI-written, no human review): every message `send` accepted
//! that the peer never delivered is sorted to one reason of
//! `Stats::not_delivered`, the reasons add up to `sent - delivered`, and none
//! is left unclassified on the seeds below. The sim carrier's never-read
//! reason agrees with `Stats::arrived_unread`. Written before the
//! classification exists, so this fails until it does.
#![forbid(unsafe_code)]

use cairn_accept::{generate, generate_pq, run, run_carrier, Carrier, Cell, Outcome};

fn sorted(outcome: &Outcome, what: &str) {
    let s = &outcome.stats;
    let nd = s.not_delivered;
    assert_eq!(nd.total(), s.sent - s.delivered, "{what}: {nd:?} {s:?}");
    assert_eq!(nd.unclassified, 0, "{what}: {nd:?}");
    assert_eq!(nd.arrived_unread, s.arrived_unread as u64, "{what}");
}

#[test]
fn every_sim_non_delivery_has_a_reason() {
    let mut lost = 0;
    let mut cut = 0;
    for (loss_pct, bursty) in [(0, false), (20, false), (20, true), (40, false), (40, true)] {
        for seed in 0..12u64 {
            let seed = 9_100_000 + u64::from(loss_pct) * 1000 + seed;
            let outcome = run(&generate(seed, Cell { loss_pct, bursty }), false);
            sorted(
                &outcome,
                &format!("seed {seed} loss {loss_pct} bursty {bursty}"),
            );
            lost += outcome.stats.not_delivered.lost_on_carrier;
            cut += outcome.stats.not_delivered.cut_at_receipt;
        }
    }
    // The lossy cells lose frames on the carrier: the reason is reached.
    assert!(
        lost > 0,
        "no message lost on the carrier in 60 lossy conversations"
    );
    let _ = cut;
}

#[test]
fn every_pq_non_delivery_has_a_reason() {
    for seed in 1..3u64 {
        let outcome = run(&generate_pq(seed), false);
        sorted(&outcome, &format!("pq seed {seed}"));
    }
}

#[test]
fn every_mailbox_non_delivery_has_a_reason() {
    let mut cut = 0;
    for seed in 0..40u64 {
        let scenario = generate(
            seed + 1,
            Cell {
                loss_pct: 0,
                bursty: false,
            },
        );
        let outcome = run_carrier(&scenario, false, Carrier::Mailbox);
        sorted(&outcome, &format!("mailbox seed {}", seed + 1));
        assert_eq!(outcome.stats.not_delivered.lost_on_carrier, 0);
        cut += outcome.stats.not_delivered.cut_at_receipt;
    }
    // The mailbox cell's power cuts lose some messages at their receipt.
    assert!(
        cut > 0,
        "no message lost at a receipt commit in 40 mailbox conversations"
    );
}
