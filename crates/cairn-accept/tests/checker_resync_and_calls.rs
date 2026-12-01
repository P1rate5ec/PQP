//! Checker sensitivity for the S1 review's N1 and N2: a resync entry that
//! seals two different ciphertexts is reported, a byte-identical
//! retransmission is not; a Deliver with no post-commit `Opened` in the same
//! node call is reported even when an earlier call left an `Opened` over.
#![forbid(unsafe_code)]

use cairn_accept::{check, generate, run, Cell, Event, Violation};
use cairn_core::Dir;

const S: [u8; 32] = [7; 32];

fn resync(node: u8, block: u32, digest: u8) -> Event {
    Event::ResyncSealed {
        node,
        session: S,
        dir: Dir::I2R,
        epoch: 0,
        block,
        frame_digest: [digest; 32],
    }
}

#[test]
fn a_resync_entry_sealing_two_ciphertexts_is_reported() {
    let events = vec![resync(0, 3, 0xA1), resync(0, 4, 0xB2), resync(0, 3, 0xC3)];
    assert_eq!(
        check(&events),
        vec![Violation::ResyncEntryReused {
            node: 0,
            dir: Dir::I2R,
            epoch: 0,
            block: 3
        }]
    );
}

#[test]
fn a_byte_identical_resync_and_other_entries_are_clean() {
    let events = vec![
        resync(0, 3, 0xA1),
        resync(0, 3, 0xA1),
        // Another node, another block: other entries.
        resync(1, 3, 0xD4),
        resync(0, 4, 0xE5),
    ];
    assert_eq!(check(&events), vec![]);
}

fn sent(from: u8, body: &[u8]) -> Event {
    Event::Sent {
        from,
        body: body.to_vec(),
    }
}

fn opened(node: u8) -> Event {
    Event::Opened {
        node,
        resync: false,
        reopen_of_kept: false,
    }
}

fn delivered(to: u8, body: &[u8]) -> Event {
    Event::Delivered {
        to,
        body: body.to_vec(),
    }
}

#[test]
fn a_deliver_whose_call_has_no_commit_is_reported_per_call() {
    // Call 1 accepted a frame and delivered nothing (its body was already
    // delivered, say); call 2 delivers with no commit of its own. The
    // cumulative count would match them; the per-call check does not.
    let events = vec![
        sent(0, b"a"),
        Event::Call { node: 1 },
        opened(1),
        Event::Call { node: 1 },
        delivered(1, b"a"),
    ];
    assert_eq!(
        check(&events),
        vec![Violation::DeliverBeforeCommit { to: 1 }]
    );
    let events = vec![
        sent(0, b"a"),
        Event::Call { node: 1 },
        opened(1),
        delivered(1, b"a"),
    ];
    assert_eq!(check(&events), vec![]);
}

/// The driver records the fresh RESYNC seals of both nodes (boot RESYNCs
/// and RESYNCs sealed by `send`) and marks every node call: over ten seeds
/// each node sealed some RESYNC the checker saw.
#[test]
fn the_driver_records_resync_seals_and_calls() {
    let mut resyncs = [0u64; 2];
    let mut calls = [0u64; 2];
    for seed in 1..=10 {
        let cell = Cell {
            loss_pct: 20,
            bursty: false,
        };
        let outcome = run(&generate(seed, cell), false);
        assert!(outcome.violations.is_empty(), "{:?}", outcome.violations);
        for event in &outcome.events {
            match event {
                Event::ResyncSealed { node, .. } => resyncs[usize::from(*node & 1)] += 1,
                Event::Call { node } => calls[usize::from(*node & 1)] += 1,
                _ => {}
            }
        }
    }
    assert!(resyncs.iter().all(|n| *n > 0), "RESYNC seals {resyncs:?}");
    assert!(calls.iter().all(|n| *n > 0), "calls {calls:?}");
}

/// The seed `make accept-smoke` reported as `ResyncEntryReused { node: 0,
/// block: 4 }` when the ruling G3 lease fix (`Session::commit` raising the
/// lease) was reverted in a scratch run on 2026-11-22: one resync entry
/// sealed a second, different frame. Clean with the fix.
///
/// D-BOOT (owner's ruling 2026-11-30): this seed used to hold one never-read
/// entry (I, 1 message, the lost boot RESYNC); the repeated boot RESYNC closed
/// it, so the conversation is now clean: no reuse, no double delivery and no
/// never-read message.
#[test]
fn seed_2058_bursty_20_reuses_no_resync_entry() {
    let cell = Cell {
        loss_pct: 20,
        bursty: true,
    };
    assert_eq!(
        run(&generate(2058, cell), false).violations,
        Vec::<Violation>::new()
    );
}
