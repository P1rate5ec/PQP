//! PQ-LIVE (AI-written 2026-12-19, no human review): the `pq` liveness rule
//! when a long conversation ends with its first C1a epoch still in flight.
//!
//! Draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md` does not promise an epoch
//! inside 400 user messages a side. §12: one pair of allowances completes
//! with probability 0.9559 at 20% independent loss "with instant lossless
//! ACKs; burst loss and ACK loss need more". §8 T11: a spent allowance is
//! refilled only after 200 more user-body frames of that party. §6: the
//! reassembler is RAM only, empty after every load. §11: no CHUNK is sealed
//! behind the boot gate. So a power loss or a run of lost chunks leaves the
//! epoch waiting for a REFILL that the 1,000 scripted messages may not
//! reach (69 of 25,000 conversations in the accept-scale run of 2026-12-11).
//!
//! The rule is therefore in two parts. (1) Never stuck: such a conversation
//! is continued on the lossless drain for at most [`PQ_TAIL_ROUNDS`] rounds
//! of one message a side, and must complete an epoch there; if it does not,
//! it is a violation as before (`pq_missed`). (2) Not too often: at most
//! [`pq_slow_allowed`] of a cell's long conversations may need the tail.
#![forbid(unsafe_code)]

use cairn_accept::{
    generate_pq, pq_missed, pq_slow_allowed, run, run_with, Drain, DrainFault, PQ_TAIL_ROUNDS,
};

/// Seeds of the accept-scale run of 2026-12-11 that were long enough and
/// completed no epoch: the ek receiver lost power while the EK object was on
/// its way (…7829); two allowances of EK chunks met a power loss and then
/// loss (…8302); the CT object's allowance was spent (…8374); the ek
/// receiver held the EK behind its boot gate at the end (…7846).
const SLOW: [u64; 4] = [
    2_460_276_287_831_277_829,
    2_460_276_287_831_278_302,
    2_460_276_287_831_278_374,
    2_460_276_287_831_287_846,
];

#[test]
fn a_slow_conversation_completes_its_epoch_on_the_lossless_tail() {
    for seed in SLOW {
        let outcome = run(&generate_pq(seed), false);
        let s = outcome.stats;
        assert!(
            outcome.violations.is_empty(),
            "{seed}: {:?}",
            outcome.violations
        );
        assert!(s.pq_long, "{seed}");
        assert!(s.pq_slow, "{seed}: no epoch inside the script");
        assert!(
            (1..=PQ_TAIL_ROUNDS).contains(&s.pq_tail_rounds),
            "{seed}: {} tail rounds",
            s.pq_tail_rounds
        );
        assert!(s.pq_epochs >= 1, "{seed}: the tail completes the epoch");
        assert!(!pq_missed(&s), "{seed}");
    }
}

/// The rule still bites: with the tail taken away, the same conversation is
/// the violation it was on 2026-12-11.
#[test]
fn without_the_tail_a_slow_conversation_is_still_a_miss() {
    let drain = Drain {
        fault: Some(DrainFault::NoPqTail),
    };
    let outcome = run_with(&generate_pq(SLOW[0]), false, drain);
    assert!(outcome.stats.pq_long);
    assert!(outcome.stats.pq_slow);
    assert_eq!(outcome.stats.pq_tail_rounds, 0);
    assert_eq!(outcome.stats.pq_epochs, 0);
    assert!(pq_missed(&outcome.stats));
}

/// A conversation that completes an epoch inside its script has no tail, and
/// the tail's messages do not make a conversation long.
#[test]
fn a_conversation_that_completes_inside_the_script_has_no_tail() {
    let outcome = run(&generate_pq(1), false);
    assert!(outcome.stats.pq_long);
    assert!(!outcome.stats.pq_slow);
    assert_eq!(outcome.stats.pq_tail_rounds, 0);
    assert!(outcome.stats.pq_epochs >= 1);
}

/// Draft §12, Meshtastic row, 20% loss: "10 + 11 = 21, 0.9559". A long
/// conversation with no epoch inside its script had at least its first pair
/// of allowances fail, so no more than 1 − 0.9559 = 4.41% of the long
/// conversations may be slow.
#[test]
fn the_share_of_slow_conversations_is_bounded_by_the_drafts_own_figure() {
    assert_eq!(pq_slow_allowed(0), 0);
    assert_eq!(pq_slow_allowed(20), 0);
    assert_eq!(pq_slow_allowed(22), 0);
    assert_eq!(pq_slow_allowed(23), 1);
    assert_eq!(pq_slow_allowed(100), 4);
    assert_eq!(pq_slow_allowed(10_000), 441);
    assert_eq!(pq_slow_allowed(u64::MAX), u64::MAX / 10_000 * 441 + 71);
}

// One REFILL (draft §8 T11: 200 user-body frames) at the least.
const _: () = assert!(PQ_TAIL_ROUNDS >= 200);
