//! `make demo` as a test: the demo's conversation violates nothing and steps
//! the classical ratchet at least twice (the two conditions `src/bin/demo.rs`
//! exits 1 on). AI-written, no human review.
#![forbid(unsafe_code)]

use cairn_accept::{demo, run};

#[test]
fn the_demo_conversation_is_clean_and_steps_the_ratchet_twice() {
    let outcome = run(&demo(), false);
    assert!(outcome.violations.is_empty(), "{:?}", outcome.violations);
    assert!(
        outcome.stats.steps >= 2,
        "{} ratchet steps; {} sent, {} refused",
        outcome.stats.steps,
        outcome.stats.sent,
        outcome.stats.capped + outcome.stats.send_errors
    );
}
