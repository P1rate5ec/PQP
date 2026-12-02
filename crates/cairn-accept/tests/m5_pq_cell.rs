//! M5-WIRE: the acceptance cell `pq` (AI-written 2026-11-30, no human
//! review). Its conversations are long enough to complete a C1a rekey epoch
//! (draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §8: DUE after 200 user-body
//! frames, REFILL after 200 more), and a long conversation that completes
//! none fails, as a long conversation that never steps the classical ratchet
//! does.
#![forbid(unsafe_code)]

use cairn_accept::{generate, generate_pq, pq_missed, run, Cell, Stats, PQ_LONG_SENDS};

#[test]
fn a_pq_conversation_completes_an_epoch_over_20pct_loss() {
    let scenario = generate_pq(1);
    let outcome = run(&scenario, false);
    assert!(outcome.violations.is_empty(), "{:?}", outcome.violations);
    assert!(
        outcome.stats.pq_long,
        "the pq generator makes long conversations"
    );
    assert!(
        outcome.stats.pq_epochs >= 1,
        "PQ epochs completed: {}",
        outcome.stats.pq_epochs
    );
    assert!(!pq_missed(&outcome.stats));
}

#[test]
fn a_long_conversation_without_a_pq_epoch_fails() {
    let long = Stats {
        pq_long: true,
        pq_epochs: 0,
        ..Stats::default()
    };
    assert!(pq_missed(&long));
    assert!(!pq_missed(&Stats {
        pq_epochs: 1,
        ..long
    }));
    assert!(!pq_missed(&Stats {
        pq_long: false,
        ..long
    }));
}

#[test]
fn an_ordinary_lossy_conversation_is_not_long_for_pq() {
    let cell = Cell {
        loss_pct: 20,
        bursty: false,
    };
    let outcome = run(&generate(1000, cell), false);
    assert!(!outcome.stats.pq_long);
}

// DUE (200) and one REFILL (200) at least.
const _: () = assert!(PQ_LONG_SENDS >= 400);
