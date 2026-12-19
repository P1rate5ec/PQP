//! M5-WIRE review finding W-2 (`stages/03_verify/output/2026-12-02-m5wire-review.md`):
//! the gates on sealing rekey frames are pinned. A CHUNK or ACK is a
//! message-chain frame (rule list §11): none is sealed while this boot's
//! statement is unacknowledged (D-BOOT, owner's ruling D of 2026-11-30) or
//! while the send gate is closed (capped), and emission resumes afterwards.
//! These kill the review's mutants H5, H14 and H15.
//!
//! AI-written (Claude, review-fixes round of 2026-12-19), no human review.
#![forbid(unsafe_code)]

mod node_support;

use cairn_core::chain::SendChain;
use cairn_core::node::Output;
use cairn_core::rekey::Phase;
use cairn_core::session::SessionState;
use cairn_core::{codec, seal_frame, Plain, Role};
use cairn_primitives::{CheckedEntropy, SecretBytes};
use cairn_store::mem::MemMedium;
use cairn_store::Store;
use node_support::*;

const CHUNK: u8 = 0x03;
const ACK: u8 = 0x04;

fn rekey_frames(frames: &[Vec<u8>]) -> usize {
    frames.iter().filter(|f| f[0] == CHUNK || f[0] == ACK).count()
}

fn rekey(node: &N, peer: u8) -> (Phase, u64) {
    view(node, fp(peer)).braid.expect("rekey")
}

/// I sent 200 user frames and one tick: I is in EkSending(1) with chunk 0
/// released (returned, not delivered).
fn ek_sending() -> (N, N, u64) {
    let (mut i, mut r) = pair();
    for n in 0..200u32 {
        let out = i.send(&fp(2), &n.to_be_bytes()).unwrap();
        feed(&mut r, &frames(&out));
    }
    let now = 10_000u64;
    let out = frames(&i.tick(now));
    assert_eq!(rekey(&i, 2), (Phase::EkSending, 1));
    assert_eq!(rekey_frames(&out), 1, "chunk 0 of EK(1)");
    (i, r, now)
}

/// Every frame in `queue` carried to the other node, and the answers back,
/// until nothing moves. Returns the frames each side released meanwhile.
fn carry(i: &mut N, r: &mut N, mut queue: Vec<(usize, Vec<u8>)>) -> [Vec<Vec<u8>>; 2] {
    let mut sent = [Vec::new(), Vec::new()];
    while !queue.is_empty() {
        let (from, frame) = queue.remove(0);
        let out = if from == 0 {
            r.on_carrier(&frame)
        } else {
            i.on_carrier(&frame)
        };
        for f in frames(&out) {
            sent[1 - from].push(f.clone());
            queue.push((1 - from, f));
        }
    }
    sent
}

/// H5, H15: a node rebooted in EkSending seals no CHUNK until the peer has
/// acknowledged its post-boot statement; then emission resumes.
#[test]
fn w2_no_chunk_after_a_reboot_until_the_boot_statement_is_acknowledged() {
    let (i, mut r, mut now) = ek_sending();
    let (mut i, boot_out) = reboot(i, 700);
    assert_eq!(rekey(&i, 2), (Phase::EkSending, 1));
    let mut held = frames(&boot_out);
    for _ in 0..30 {
        now += 1_000;
        held.extend(frames(&i.tick(now)));
    }
    assert_eq!(
        rekey_frames(&held),
        0,
        "no CHUNK while the boot is owed (ruling D)"
    );
    assert!(!held.is_empty(), "the boot's RESYNC and statement went out");
    // The boot's frames reach R, and R's acknowledgement comes back.
    for _ in 0..10 {
        let queue = held.drain(..).map(|f| (0, f)).collect();
        carry(&mut i, &mut r, queue);
        now += 1_000;
        let out = frames(&i.tick(now));
        if rekey_frames(&out) > 0 {
            return;
        }
        held = out;
        let out = frames(&r.tick(now));
        carry(&mut i, &mut r, out.into_iter().map(|f| (1, f)).collect());
    }
    panic!("emission did not resume after the acknowledgement");
}

/// H14: a node that completes T4 while its boot is owed seals no ACK; the
/// stored CONF goes out once the boot is acknowledged (a Late CT chunk asks).
#[test]
fn w2_no_ack_after_a_reboot_until_the_boot_statement_is_acknowledged() {
    let (mut i, mut r, mut now) = ek_sending();
    // Until I holds the first CT chunk (CtReceiving).
    for _ in 0..100 {
        if rekey(&i, 2).0 == Phase::CtReceiving {
            break;
        }
        now += 1_000;
        let mut queue: Vec<(usize, Vec<u8>)> =
            frames(&i.tick(now)).into_iter().map(|f| (0, f)).collect();
        queue.extend(frames(&r.tick(now)).into_iter().map(|f| (1, f)));
        carry(&mut i, &mut r, queue);
    }
    assert_eq!(rekey(&i, 2), (Phase::CtReceiving, 1));
    // I's sending chain has sealed a frame, so that this boot owes a RESYNC
    // and a statement (G8: a chain that sealed nothing owes neither).
    let out = i.send(&fp(2), b"before the reboot").unwrap();
    feed(&mut r, &frames(&out));
    let (mut i, boot_out) = reboot(i, 800);
    assert!(!frames(&boot_out).is_empty(), "the boot is owed");
    // I's frames are held back; R's CT chunks reach I.
    let mut held = frames(&boot_out);
    for _ in 0..100 {
        if rekey(&i, 2) == (Phase::AwaitEk, 2) {
            break;
        }
        now += 1_000;
        held.extend(frames(&i.tick(now)));
        for frame in frames(&r.tick(now)) {
            held.extend(frames(&i.on_carrier(&frame)));
        }
    }
    assert_eq!(rekey(&i, 2), (Phase::AwaitEk, 2), "T4 at I");
    assert_eq!(
        rekey_frames(&held),
        0,
        "no ACK (and no CHUNK) while the boot is owed"
    );
    assert_eq!(rekey(&r, 1), (Phase::CtSending, 1), "R is not confirmed");
    // The boot is acknowledged; R's next CT chunk is Late at I, which
    // re-sends the stored CONF.
    let mut acks = 0;
    for _ in 0..20 {
        let queue = held.drain(..).map(|f| (0, f)).collect();
        let sent = carry(&mut i, &mut r, queue);
        acks += sent[0].iter().filter(|f| f[0] == ACK).count();
        if rekey(&r, 1) == (Phase::Idle, 2) {
            break;
        }
        now += 1_000;
        held = frames(&i.tick(now));
        acks += held.iter().filter(|f| f[0] == ACK).count();
        let out = frames(&r.tick(now));
        let sent = carry(&mut i, &mut r, out.into_iter().map(|f| (1, f)).collect());
        acks += sent[0].iter().filter(|f| f[0] == ACK).count();
    }
    assert!(acks > 0, "the stored CONF went out after the acknowledgement");
    assert_eq!(rekey(&r, 1), (Phase::Idle, 2), "R confirmed epoch 1");
}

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

/// H15: a capped node (send gate closed) takes DUE (T1 seals nothing) and
/// then seals no CHUNK, also once its boot is acknowledged; after the cap is
/// released it does. The capped state and the peer's frames are made as in
/// `node_refusals::a_capped_send_is_refused_and_its_release_is_reported`.
#[test]
fn w2_no_chunk_while_the_send_gate_is_closed() {
    let (i, r) = pair();
    let (mut i, out) = edited(i, 900, |state| {
        state.hot.send = SendChain::restored(
            0,
            240,
            0,
            Vec::new(),
            SecretBytes::new([9; 32]),
            false,
            240,
        );
        state.hot.send_resync.acked = 0;
    });
    assert!(row(&i, fp(2)).capped());
    assert_eq!(rekey_frames(&frames(&out)), 0);
    // The boot is acknowledged by hand (generation 2), so only the cap holds
    // the CHUNK back.
    feed(&mut i, &[forged_statement_after(Role::R, 1, 2, 1, 2)]);
    i.request_healing(&fp(2)).unwrap();
    let mut now = 10_000u64;
    // A capped session is polled once per capped-RESYNC gap: an hour a tick.
    for _ in 0..30 {
        now += 3_600_000;
        let out = frames(&i.tick(now));
        assert_eq!(rekey_frames(&out), 0, "capped: no CHUNK");
    }
    assert_eq!(rekey(&i, 2), (Phase::EkSending, 1), "T1 was taken");
    assert!(row(&i, fp(2)).capped());
    let reply = {
        let (_, state) = stored(r);
        let entry = cairn_core::resync_entry(&state.hot.send_rsk, 1);
        let plain = Plain::Resync(cairn_core::ResyncFields {
            epoch: 0,
            block: 1,
            ack_epoch: 0,
            ack_block: 200,
            capped: false,
        });
        seal_frame(entry, &plain).unwrap()
    };
    feed(&mut i, &[reply]);
    assert!(!row(&i, fp(2)).capped());
    let mut chunks = 0;
    for _ in 0..5 {
        now += 1_000;
        chunks += rekey_frames(&frames(&i.tick(now)));
    }
    assert!(chunks > 0, "emission resumes once the gate is open");
}
