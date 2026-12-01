//! D-BOOT: the lost boot RESYNC (owner's ruling of 2026-11-30 afternoon,
//! item 1, in `stages/00_design/output/decisions.md`; the note
//! `stages/00_design/output/lost_boot_resync_note.md` sections 9 to 12; draft
//! `docs/spec-drafts/v0.4/capabilities.md` §7.8.5 "After a boot").
//!
//! - D at a boot only: after a boot that owes a boot RESYNC, a user send is
//!   refused (K-09) until the peer has acknowledged a capability statement
//!   made after that boot. A send reported sent is then always read.
//! - R1D: while that boot is unacknowledged, the last RESYNC is sent again,
//!   byte for byte, 60 s after the boot and then at doubling gaps up to one
//!   hour; the acknowledgement stops it.
//! - S: while that boot is unacknowledged, a timer-driven resend of the
//!   statement keeps the base interval instead of doubling it.
//! - No refusal outside a boot: the heal of a store rollback (K-06) alone
//!   does not shut the gate; during an owed boot it does not open it.
//!
//! AI-written, no human review.
#![forbid(unsafe_code)]

mod node_support;

use std::collections::VecDeque;

use cairn_core::caps::{encode_statement, Capabilities, Statement, APP_CAPS};
use cairn_core::frame::FrameType;
use cairn_core::node::{InstallStatus, Output, Status};
use cairn_core::{CapsFailure, CoreError, Plain, Role, MESHTASTIC};
use cairn_primitives::CheckedEntropy;
use node_support::{boot, delivered, fp, frames, medium, pair, reboot, seed, SeqEntropy, N};

const K09: Result<(), CoreError> = Err(CoreError::Capability(CapsFailure::K09));

fn is_resync(frame: &[u8]) -> bool {
    frame.first() == Some(&FrameType::Resync.code())
}

/// Carry `sent` from one side to the other and every reply back, until no
/// frame is left. Returns the bodies delivered at I and at R.
fn carry(i: &mut N, r: &mut N, from_r: bool, sent: Vec<Vec<u8>>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut at_i, mut at_r) = (Vec::new(), Vec::new());
    let mut queue: VecDeque<(bool, Vec<u8>)> = sent.into_iter().map(|f| (!from_r, f)).collect();
    while let Some((to_r, frame)) = queue.pop_front() {
        let out = if to_r {
            r.on_carrier(&frame)
        } else {
            i.on_carrier(&frame)
        };
        for (_, body) in delivered(&out) {
            if to_r {
                at_r.push(body);
            } else {
                at_i.push(body);
            }
        }
        queue.extend(frames(&out).into_iter().map(|f| (!to_r, f)));
    }
    (at_i, at_r)
}

/// Both nodes tick at `t`, every frame carried.
fn tick_both(i: &mut N, r: &mut N, t: u64) {
    let out = r.tick(t);
    carry(i, r, true, frames(&out));
    let out = i.tick(t);
    carry(i, r, false, frames(&out));
}

/// A user send from `side` (true: R) that is read by the peer.
fn sent_and_read(i: &mut N, r: &mut N, from_r: bool, body: &[u8], what: &str) {
    let (node, peer) = if from_r {
        (&mut *r, fp(1))
    } else {
        (&mut *i, fp(2))
    };
    let out = node
        .send(&peer, body)
        .unwrap_or_else(|e| panic!("{what}: {e:?}"));
    let (at_i, at_r) = carry(i, r, from_r, frames(&out));
    let got = if from_r { at_i } else { at_r };
    assert_eq!(got, vec![body.to_vec()], "{what}: read by the peer");
}

/// The conversation of cairn-accept's `generate_lost_boot_resync`, on two
/// nodes: a two-way prelude, then R reboots twice with no step of its own
/// between. The first boot RESYNC (still inside I's look-ahead) is carried;
/// the second (the one frame that moves I to R's new block) is lost.
/// Returns the nodes and the lost frame.
fn lost_boot_resync() -> (N, N, Vec<u8>) {
    let (mut i, mut r) = pair();
    for m in 0..6u8 {
        let body = [m; 12];
        sent_and_read(&mut i, &mut r, m % 2 == 1, &body, "prelude");
    }
    let (mut r, out) = reboot(r, 2_000);
    let first = frames(&out);
    assert!(
        first.len() == 1 && is_resync(&first[0]),
        "premise: the boot releases its boot RESYNC"
    );
    carry(&mut i, &mut r, true, first);
    let (r, out) = reboot(r, 3_000);
    let mut lost = frames(&out);
    assert!(
        lost.len() == 1 && is_resync(&lost[0]),
        "premise: the second boot releases its boot RESYNC, which is lost"
    );
    (i, r, lost.remove(0))
}

/// The silent loss is gone: every send R makes after the lost boot RESYNC
/// either is refused (K-09) or is read by I; and the gate opens again within
/// ten minutes on a lossless link.
#[test]
fn a_lost_boot_resync_gives_no_send_reported_sent_that_the_peer_never_reads() {
    let (mut i, mut r, _) = lost_boot_resync();
    let (mut accepted, mut refused) = (0, 0);
    for step in 1..=60u64 {
        let t = step * 10_000;
        tick_both(&mut i, &mut r, t);
        let body = format!("r after the boot {step}").into_bytes();
        match r.send(&fp(1), &body) {
            Ok(out) => {
                accepted += 1;
                let (at_i, _) = carry(&mut i, &mut r, true, frames(&out));
                assert_eq!(
                    at_i,
                    vec![body],
                    "step {step}: a send reported sent is read by the peer"
                );
            }
            Err(CoreError::Capability(CapsFailure::K09)) => refused += 1,
            Err(e) => panic!("step {step}: {e:?}"),
        }
    }
    assert!(refused > 0, "sends are refused while the boot is owed");
    assert!(accepted > 0, "the gate opens again: {refused} refused");
}

/// R1D: while the boot is unacknowledged R sends the lost boot RESYNC again,
/// byte for byte (60 s after the boot, then 120 s later); once I has
/// acknowledged R's statement of this boot, the repeat stops: six idle hours
/// carry no RESYNC from R.
#[test]
fn the_repeat_stops_at_the_acknowledgement() {
    let (mut i, mut r, boot_resync) = lost_boot_resync();
    let mut repeats = 0;
    for s in 1..=300u64 {
        for frame in frames(&r.tick(s * 1_000)) {
            if is_resync(&frame) {
                assert_eq!(
                    frame, boot_resync,
                    "a repeat is the boot RESYNC, byte for byte"
                );
                repeats += 1;
            }
        }
    }
    assert_eq!(
        repeats, 2,
        "five minutes, everything lost: at 60 s and 180 s"
    );
    assert_eq!(r.max_user_body(&fp(1)), None, "the gate is shut while owed");

    let mut t = 300_000;
    while r.max_user_body(&fp(1)).is_none() {
        t += 1_000;
        assert!(t < 3_600_000, "the gate opens once the frames are carried");
        tick_both(&mut i, &mut r, t);
    }
    sent_and_read(
        &mut i,
        &mut r,
        true,
        b"after the heal",
        "after the acknowledgement",
    );

    let mut after = 0;
    let end = t + 6 * 3_600_000;
    while t < end {
        t += 60_000;
        let out = r.tick(t);
        after += frames(&out).iter().filter(|f| is_resync(f)).count();
        carry(&mut i, &mut r, true, frames(&out));
        let out = i.tick(t);
        carry(&mut i, &mut r, false, frames(&out));
    }
    assert_eq!(after, 0, "no RESYNC from R once the boot is acknowledged");
}

/// S: while the boot is owed, the statement is resent at the base interval
/// (60 s) every time, never doubled.
#[test]
fn the_statement_is_resent_without_doubling_while_a_boot_is_owed() {
    let (_i, mut r, _) = lost_boot_resync();
    let mut at = Vec::new();
    for s in 1..=600u64 {
        let t = s * 1_000;
        if frames(&r.tick(t)).iter().any(|f| !is_resync(f)) {
            at.push(t);
        }
    }
    assert!(
        at.len() >= 9,
        "a statement a minute for ten minutes: {at:?}"
    );
    for pair in at.windows(2) {
        assert_eq!(
            pair[1] - pair[0],
            60_000,
            "the base interval, not doubled: {at:?}"
        );
    }
}

// ------------------------------------------- the store-rollback heal (K-06)

/// R's statement `generation` with MESHTASTIC's fields, acknowledging `ack`,
/// sealed under R's message entry `n` of block 0 (read from a twin that
/// installed R's seed). The node under test never meets a real R.
fn forged(n: u32, generation: u32, ack: u32) -> Vec<u8> {
    let (mut twin, _) = boot(medium(), 77_000);
    twin.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    let mut rng = CheckedEntropy::new(SeqEntropy { next: 78_000 });
    let store = cairn_store::Store::boot(twin.into_medium().reboot(), &mut rng)
        .unwrap()
        .0;
    let (hot, cold) = store.load_session(0).unwrap();
    let mut state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
    let mut entry = state.hot.send.next_entry().unwrap().0;
    for _ in 0..n {
        entry = state.hot.send.next_entry().unwrap().0;
    }
    let statement = Statement {
        version: 1,
        wants_ack: false,
        generation,
        ack_generation: ack,
        caps: Capabilities::of(&MESHTASTIC),
    };
    let mut body = vec![APP_CAPS];
    body.extend_from_slice(&encode_statement(&statement));
    cairn_core::seal_frame(entry, &Plain::Data { body }).unwrap()
}

fn shows_k06(out: &[Output]) -> bool {
    out.iter().any(|o| {
        matches!(
            o,
            Output::Status {
                status: Status::Capability(CapsFailure::K06),
                ..
            }
        )
    })
}

/// I alone, paired with R (`fp(2)`), its gate opened by R's statement
/// acknowledging generation 1 (R's entry 0), and one user message sent.
fn alone() -> N {
    let (mut i, _) = boot(medium(), 1);
    i.install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    i.tick(1);
    i.on_carrier(&forged(0, 1, 1));
    i.send(&fp(2), b"before")
        .expect("premise: the gate is open");
    i
}

/// No refusal outside a boot: R acknowledges generation 5, above I's own 1
/// (I's store went back); I shows K-06 and restates generation 6, and its
/// sends are not refused meanwhile.
#[test]
fn a_store_rollback_heal_alone_does_not_shut_the_gate() {
    let mut i = alone();
    let out = i.on_carrier(&forged(1, 1, 5));
    assert!(shows_k06(&out), "premise: K-06");
    assert_eq!(i.capabilities(&fp(2)).unwrap().own_generation, 6);
    assert!(i.max_user_body(&fp(2)).is_some(), "the gate stays open");
    i.send(&fp(2), b"after K-06").expect("not refused");
}

/// D during a K-06: after a boot, R's acknowledgement of an older generation
/// above I's own (5, stated before the rollback) is not an acknowledgement
/// of a statement made after the boot: the gate stays shut until R
/// acknowledges the generation I restates (6).
#[test]
fn a_k06_during_an_owed_boot_does_not_open_the_gate() {
    let i = alone();
    let (mut i, _) = reboot(i, 50);
    assert_eq!(i.capabilities(&fp(2)).unwrap().own_generation, 2);
    assert_eq!(
        i.send(&fp(2), b"x").map(drop),
        K09,
        "D: refused after the boot"
    );
    let out = i.on_carrier(&forged(1, 1, 5));
    assert!(shows_k06(&out), "premise: K-06");
    assert_eq!(i.capabilities(&fp(2)).unwrap().own_generation, 6);
    assert_eq!(
        i.send(&fp(2), b"x").map(drop),
        K09,
        "still refused after K-06"
    );
    i.on_carrier(&forged(2, 1, 6));
    i.send(&fp(2), b"after 6")
        .expect("open once 6 is acknowledged");
}

// ------------------------------------------- where D applies (the node's load)

/// D applies at the node's load (`Session::load_served`, reached by
/// `Node::boot`; covered by `a_k06_during_an_owed_boot_does_not_open_the_gate`
/// and `a_lost_boot_resync_gives_no_send_reported_sent_that_the_peer_never_reads`).
/// The bare `Session::load`, for the oracle and the node's internals, applies
/// no boot gate (the lead's ruling of 2026-11-30): the same stored session,
/// loaded there after a power loss, sends at once and states no new
/// generation for the boot.
#[test]
fn the_bare_session_load_applies_no_boot_gate() {
    let i = alone();
    let mut rng = CheckedEntropy::new(SeqEntropy { next: 90_000 });
    let mut store = cairn_store::Store::boot(i.into_medium().reboot(), &mut rng)
        .unwrap()
        .0;
    let mut audit = cairn_core::NoAudit;
    let (mut s, _) = cairn_core::session::Session::load::<_, SeqEntropy>(
        &mut store, 0, MESHTASTIC, false, &mut audit, None,
    )
    .unwrap();
    assert_eq!(
        s.capabilities().unwrap().own_generation,
        1,
        "no restatement"
    );
    s.send_message::<_, SeqEntropy>(&mut store, b"no gate", 0, &mut audit, Some(&mut rng))
        .expect("Session::load applies no boot gate");
}
