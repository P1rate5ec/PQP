//! PQ-LIVE (AI-written 2026-12-19, no human review): the checker's
//! `NeverStepped` rule in conversations that carry C1a rekey frames.
//!
//! §9.1 cadence (a) lets the turn holder seal 32 frames under an epoch; the
//! 33rd frame it seals with a SEND is the proposal. A CHUNK or ACK of the
//! rekey is sealed by `poll` or by a receipt, never by a SEND, so it cannot
//! carry a proposal. The accept-scale run of 2026-12-11 reported
//! `NeverStepped` for 33 of 25,000 `pq` conversations: in each the probe was
//! the holder's 32nd frame (no proposal due), and a rekey frame sealed after
//! the probe made the count 33. The rule counts the frames up to and
//! including the probe: a probe that was the 33rd frame or later is still
//! reported when the peer did not step.
#![forbid(unsafe_code)]

use cairn_accept::{check, generate_pq, run, Event, Violation};
use cairn_core::Dir;

const S: [u8; 32] = [7; 32];

fn sealed(node: u8, dir: Dir, counter: u32) -> Event {
    Event::Sealed {
        node,
        session: S,
        dir,
        epoch: 0,
        counter,
    }
}

/// I (the turn holder of epoch 0) seals `before` frames, the last its probe,
/// which R delivers; then I seals `after` more (rekey frames). R answers
/// with one frame, its probe. R ends in epoch 0.
fn stream(before: u32, after: u32) -> Vec<Event> {
    let mut events = Vec::new();
    for n in 0..before {
        events.push(sealed(0, Dir::I2R, n));
    }
    events.push(Event::ProbeSent {
        from: 0,
        body: b"pa".to_vec(),
    });
    events.push(Event::Opened {
        node: 1,
        resync: false,
        reopen_of_kept: false,
    });
    events.push(Event::Delivered {
        to: 1,
        body: b"pa".to_vec(),
    });
    events.push(sealed(1, Dir::R2I, 0));
    events.push(Event::ProbeSent {
        from: 1,
        body: b"pb".to_vec(),
    });
    events.push(Event::Opened {
        node: 0,
        resync: false,
        reopen_of_kept: false,
    });
    events.push(Event::Delivered {
        to: 0,
        body: b"pb".to_vec(),
    });
    for n in 0..after {
        events.push(sealed(0, Dir::I2R, before + n));
    }
    events.push(Event::Oversize(0));
    events.push(Event::Epoch { node: 0, cs: 0 });
    events.push(Event::Epoch { node: 1, cs: 0 });
    events.push(Event::DrainEnd);
    events
}

#[test]
fn a_frame_sealed_after_the_probe_does_not_make_a_proposal_due() {
    // The probe is the 32nd frame: no proposal was due when it was sealed.
    assert_eq!(check(&stream(32, 1)), vec![]);
    assert_eq!(check(&stream(32, 8)), vec![]);
    assert_eq!(check(&stream(1, 40)), vec![]);
}

#[test]
fn a_probe_past_the_cadence_that_does_not_step_the_peer_is_still_reported() {
    // The probe is the 33rd frame: it is the proposal.
    let never = vec![Violation::NeverStepped { epoch: 0 }];
    assert_eq!(check(&stream(33, 0)), never);
    assert_eq!(check(&stream(33, 1)), never);
    assert_eq!(check(&stream(40, 5)), never);
    assert_eq!(check(&stream(32, 0)), vec![]);
}

/// Three seeds of the accept-scale run of 2026-12-11
/// (`stages/03_verify/output/2026-12-11-accept-scale/main-25000.txt`) that
/// reported `NeverStepped` in epochs 13, 9 and 6.
#[test]
fn the_never_stepped_seeds_of_2026_12_11_report_nothing() {
    for seed in [
        2_460_276_287_831_278_094_u64,
        2_460_276_287_831_278_504,
        2_460_276_287_831_294_273,
    ] {
        let outcome = run(&generate_pq(seed), false);
        assert!(
            outcome.violations.is_empty(),
            "seed {seed}: {:?}",
            outcome.violations
        );
    }
}
