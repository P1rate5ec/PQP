//! Finding M5-F8 (`stages/03_verify/output/m5_braid_review.md`, important):
//! "Transition 7 runs when the header completes, not at SLOT; without an RNG
//! the receiver is stuck in HeaderReceived for ever." C1a closes it by rule
//! (`docs/spec-drafts/v0.4/pq-rekey-c1a.md` §8 T6: encapsulate at SLOT; a
//! failed draw shows an error and is retried at the next SLOT), but no test
//! held that rule: the map of findings (`conformance/findings.toml`) found
//! none. This file is that test.
//!
//! AI-written 2026-12-11 (unit "A: every finding a test"), no human review.
//! The pre-fix code (the old `braid.rs`) has a different interface, so this
//! test could not be run red against it; it was shown red against two
//! mutants of `rekey/machine.rs` instead (see the pull request).

mod m5c1a_support;

use cairn_core::rekey::{Effect, Event, Phase};
use m5c1a_support::*;

/// I starts epoch 1 and R receives the whole EK(1) object. Returns the sim
/// with R in `EkReceived`.
fn r_holds_the_ek_object() -> Sim {
    let mut sim = Sim::new(MESHTASTIC);
    let p = sim.p;
    assert_eq!(sim.i.phase(), Phase::Idle);
    sim.i.event(&p, Event::Due).unwrap();
    assert_eq!(sim.i.phase(), Phase::EkSending);
    let mut chunks = Vec::new();
    for _ in 0..40 {
        for e in sim.i.event(&p, Event::Slot).unwrap() {
            if let Effect::SendChunk(c) = e {
                chunks.push(c);
            }
        }
    }
    let draws = sim.r.rng.draws.get();
    for c in &chunks {
        if sim.r.phase() == Phase::EkReceived {
            break;
        }
        let effects = sim.r.event(&p, Event::Chunk(c)).unwrap_or_default();
        assert!(
            !effects.iter().any(|e| matches!(e, Effect::SendChunk(_))),
            "no CT chunk is sent on a chunk's arrival, only at SLOT: {effects:?}"
        );
    }
    assert_eq!(sim.r.phase(), Phase::EkReceived);
    assert_eq!(
        sim.r.rng.draws.get(),
        draws,
        "completing the EK object draws nothing: encapsulation waits for SLOT"
    );
    sim
}

#[test]
fn m5f8_a_failed_draw_at_slot_shows_an_error_and_the_next_slot_encapsulates() {
    let mut sim = r_holds_the_ek_object();
    let p = sim.p;
    let before = sim.r.stored.clone();

    // The RNG fails: SLOT shows an error, sends nothing and changes nothing.
    sim.r.rng.fail.set(true);
    for attempt in 0..3 {
        let effects = sim.r.event(&p, Event::Slot).unwrap();
        assert_eq!(
            effects,
            vec![Effect::ShowError],
            "attempt {attempt}: a failed draw at SLOT shows an error and sends nothing"
        );
        assert_eq!(sim.r.phase(), Phase::EkReceived, "attempt {attempt}");
        assert_eq!(sim.r.halted, None, "a failed draw is not a halt");
        assert_eq!(
            sim.r.stored, before,
            "attempt {attempt}: the record is unchanged"
        );
        assert_eq!(sim.r.st.queued(), None, "no key is queued without a draw");
    }

    // The RNG works again: the next SLOT encapsulates and sends CT chunk 0.
    sim.r.rng.fail.set(false);
    let effects = sim.r.event(&p, Event::Slot).unwrap();
    assert!(
        effects.iter().any(|e| matches!(e, Effect::SendChunk(_))),
        "the retry at the next SLOT encapsulates: {effects:?}"
    );
    assert!(!effects.contains(&Effect::ShowError));
    assert_eq!(sim.r.phase(), Phase::CtSending);
    assert_eq!(sim.r.st.queued(), Some((1, false)));
}

#[test]
fn m5f8_the_encapsulation_retry_survives_a_reboot() {
    let mut sim = r_holds_the_ek_object();
    let p = sim.p;
    sim.r.rng.fail.set(true);
    assert_eq!(
        sim.r.event(&p, Event::Slot).unwrap(),
        vec![Effect::ShowError]
    );
    sim.r.reboot();
    assert_eq!(
        sim.r.phase(),
        Phase::EkReceived,
        "the stored ek survives the reboot"
    );
    sim.r.rng.fail.set(false);
    let effects = sim.r.event(&p, Event::Slot).unwrap();
    assert!(effects.iter().any(|e| matches!(e, Effect::SendChunk(_))));
    assert_eq!(sim.r.phase(), Phase::CtSending);
}
