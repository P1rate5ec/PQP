//! M5-WIRE review finding W-1 (`stages/03_verify/output/2026-12-02-m5wire-review.md`):
//! a rekey halt reached by a tick (not by a frame) is shown as
//! "re-pair in person", stored in the hot record and mirrored into the table,
//! as a halt reached by a frame is (§10.3, Q-10).
//!
//! AI-written (Claude, review-fixes round of 2026-12-19), no human review.
//! The stored record is edited between two boots, as `node_refusals` does.
//! Record offsets are those of `tests/m5c1a_support/mod.rs` (rule list §6).
#![forbid(unsafe_code)]

mod node_support;

use cairn_core::node::{Output, Status};
use cairn_core::rekey::{Fail, Phase, Rekey};
use cairn_core::session::SessionState;
use cairn_core::{codec, CoreError};
use cairn_primitives::CheckedEntropy;
use cairn_store::mem::MemMedium;
use cairn_store::{SessionStatus, Store};
use node_support::*;

const OFF_EPOCH: usize = 2;
const OFF_BODY: usize = 154;
const CHUNK: u8 = 0x03;

fn store_of(medium: MemMedium) -> Store<MemMedium> {
    let mut rng = CheckedEntropy::new(SeqEntropy { next: 77_000 });
    Store::boot(medium, &mut rng).unwrap().0
}

fn stored(node: N) -> (Store<MemMedium>, SessionState) {
    let store = store_of(node.into_medium().reboot());
    let (hot, cold) = store.load_session(0).unwrap();
    let state = codec::decode_state(&hot, &cold).unwrap();
    (store, state)
}

fn edited(node: N, start: u128, edit: impl FnOnce(&mut SessionState)) -> (N, Vec<Output>) {
    let (mut store, mut state) = stored(node);
    edit(&mut state);
    let (hot, cold) = codec::encode_state(&state).unwrap();
    store
        .commit_session::<SeqEntropy>(0, &hot, Some(&cold), None)
        .unwrap();
    boot(store.into_medium(), start)
}

fn rekey_bytes(state: &mut SessionState, edit: impl FnOnce(&mut Vec<u8>)) {
    let mut bytes = state.cold.braid.as_ref().expect("rekey").encode();
    edit(&mut bytes);
    state.cold.braid = Some(Rekey::decode(&bytes).expect("a record the decoder accepts"));
}

/// The halt is in the hot record, the rekey record is Halted with `fail`,
/// the table mirrors it, and the session is silent afterwards.
fn assert_halt_stored(node: N, peer: u8, fail: Fail) {
    assert_eq!(rows(&node), vec![(fp(peer), SessionStatus::Halted)]);
    let (store, state) = stored(node);
    assert!(state.hot.counters.halted, "the hot record says so");
    assert_eq!(
        state.cold.braid.as_ref().map(|r| r.phase()),
        Some(Phase::Halted(fail))
    );
    assert_eq!(
        store.table().entries[0],
        Some((fp(peer), SessionStatus::Halted)),
        "mirrored for listing (Q-10)"
    );
    let (mut again, out) = boot(store.into_medium(), 9_000);
    assert_eq!(
        statuses(&out),
        vec![(Some(fp(peer)), Status::RePairInPerson)]
    );
    assert!(frames(&out).is_empty());
    assert!(again.tick(1).is_empty());
    assert_eq!(again.send(&fp(peer), b"no"), Err(CoreError::Halted));
}

/// B-05 at DUE with e = 2^64 - 1 (T1), driven by a tick.
#[test]
fn w1_a_tick_that_halts_b05_at_due_is_shown_stored_and_mirrored() {
    let (i, _r) = pair();
    let (mut i, _) = edited(i, 500, |state| {
        // Odd, so I stays the ek sender in Idle.
        rekey_bytes(state, |b| {
            b[OFF_EPOCH..OFF_EPOCH + 8].copy_from_slice(&u64::MAX.to_be_bytes())
        });
        state.hot.counters.braid.user_frames = 200;
    });
    let mut shown = Vec::new();
    let mut sent = Vec::new();
    for t in 1..=5u64 {
        let out = i.tick(10_000 * t);
        let halted = statuses(&out).contains(&(Some(fp(2)), Status::RePairInPerson));
        if halted {
            assert!(
                frames(&out).is_empty(),
                "the tick that halts releases nothing: {out:?}"
            );
        }
        shown.extend(statuses(&out));
        sent.extend(frames(&out));
        if halted {
            break;
        }
    }
    assert_eq!(
        shown
            .iter()
            .filter(|s| **s == (Some(fp(2)), Status::RePairInPerson))
            .count(),
        1,
        "{shown:?}"
    );
    assert!(sent.iter().all(|f| f[0] != CHUNK), "no EK chunk");
    assert_halt_stored(i, 2, Fail::B05);
}

/// B-03 at T6: the stored encapsulation key of EkReceived fails the
/// FIPS 203 §7.2 check when the tick's SLOT encapsulates to it.
#[test]
fn w1_a_tick_that_halts_b03_at_encapsulation_is_shown_stored_and_mirrored() {
    let (mut i, mut r) = pair();
    for n in 0..200u32 {
        let out = i.send(&fp(2), &n.to_be_bytes()).unwrap();
        feed(&mut r, &frames(&out));
    }
    let phase = |r: &N| view(r, fp(1)).braid.expect("rekey").0;
    let mut now = 10_000u64;
    for _ in 0..200 {
        if phase(&r) == Phase::EkReceived {
            break;
        }
        now += 1_000;
        let out = i.tick(now);
        // R is not ticked: it must not encapsulate before the edit.
        let back = feed(&mut r, &frames(&out));
        feed(&mut i, &frames(&back));
    }
    assert_eq!(phase(&r), Phase::EkReceived);
    let (mut r, boot_out) = edited(r, 600, |state| {
        // First 12-bit coefficient := 4095, outside the modulus range, as in
        // `m5c1a_out_of_range_coefficient_halts_b03`.
        rekey_bytes(state, |b| {
            b[OFF_BODY] = 0xFF;
            b[OFF_BODY + 1] |= 0x0F;
        });
    });
    assert_eq!(phase(&r), Phase::EkReceived);
    let mut shown = statuses(&boot_out);
    let mut queue: Vec<(bool, Vec<u8>)> =
        frames(&boot_out).into_iter().map(|f| (true, f)).collect();
    let mut halted = false;
    for _ in 0..60 {
        while let Some((from_r, frame)) = queue.pop() {
            let out = if from_r {
                i.on_carrier(&frame)
            } else {
                r.on_carrier(&frame)
            };
            if !from_r {
                shown.extend(statuses(&out));
            }
            queue.extend(frames(&out).into_iter().map(|f| (!from_r, f)));
        }
        now += 1_000;
        let out = r.tick(now);
        shown.extend(statuses(&out));
        if statuses(&out).contains(&(Some(fp(1)), Status::RePairInPerson)) {
            assert!(frames(&out).is_empty(), "{out:?}");
            halted = true;
            break;
        }
        queue.extend(frames(&out).into_iter().map(|f| (true, f)));
        if rows(&r) == vec![(fp(1), SessionStatus::Halted)] {
            break;
        }
    }
    assert!(
        halted,
        "the halting tick shows re-pair in person: {shown:?}"
    );
    assert_halt_stored(r, 1, Fail::B03);
}
