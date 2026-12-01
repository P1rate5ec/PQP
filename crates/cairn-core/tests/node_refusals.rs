//! What `Node` refuses and reports under the ratchet session API (M7;
//! specification §7.6, §9.2, §10.3, §13; R7-12, R7-33, R7-37, Q-1, Q-10):
//! halts, the cap and its release, LIMIT and the epoch limit, records without a ratchet, and CHUNK and ACK frames. States far from a
//! fresh session are made by editing the stored record between two boots.
#![forbid(unsafe_code)]

mod node_support;

use cairn_core::chain::{RecvChain, SendChain, MAX_BLOCK};
use cairn_core::node::{InstallStatus, Output, Status};
use cairn_core::session::{ChainRole, SessionState};
use cairn_core::{
    codec, seal_frame, CoreError, EntryRef, FailureId, Plain, RatchetState, Role, Skipped,
};
use cairn_primitives::{x25519, CheckedEntropy, SecretBytes};
use cairn_store::mem::MemMedium;
use cairn_store::{SessionStatus, Store};
use node_support::*;

const DATA: u8 = 0x01;
const DATA_RK: u8 = 0x02;
const RESYNC: u8 = 0x05;

fn store_of(medium: MemMedium) -> Store<MemMedium> {
    let mut rng = CheckedEntropy::new(SeqEntropy { next: 77_000 });
    Store::boot(medium, &mut rng).unwrap().0
}

/// Power loss; the store, and session 0 as it holds it.
fn stored(node: N) -> (Store<MemMedium>, SessionState) {
    let store = store_of(node.into_medium().reboot());
    let (hot, cold) = store.load_session(0).unwrap();
    let state = codec::decode_state(&hot, &cold).unwrap();
    (store, state)
}

/// Power loss, the stored state of session 0 edited, and a boot.
fn edited(node: N, start: u128, edit: impl FnOnce(&mut SessionState)) -> (N, Vec<Output>) {
    let (mut store, mut state) = stored(node);
    edit(&mut state);
    let (hot, cold) = codec::encode_state(&state).unwrap();
    store
        .commit_session::<SeqEntropy>(0, &hot, Some(&cold), None)
        .unwrap();
    boot(store.into_medium(), start)
}

fn key(n: u8) -> SecretBytes<32> {
    SecretBytes::new([n; 32])
}

/// A sending chain that stands at `(block, 0)`, not entered.
fn send_at(epoch: u32, block: u32) -> SendChain {
    SendChain::restored(epoch, block, 0, Vec::new(), key(9), false, block)
}

/// I and R; I proposed epoch 1 (not delivered), so I holds an ahead chain.
fn proposing() -> (N, N) {
    let (mut i, mut r) = pair();
    for n in 0..33u8 {
        let out = i.send(&fp(2), &[n]).unwrap();
        if frames(&out).last().unwrap()[0] == DATA_RK {
            assert_eq!(view(&i, fp(2)).ratchet, Some(RatchetState::Proposing));
            return (i, r);
        }
        feed(&mut r, &frames(&out));
    }
    panic!("no proposal");
}

/// A frame R could have sealed under epoch 1 that halts I: a proposal of R's
/// at the first frame of its epoch, which §9.2 does not allow there.
/// I is booted once for it: the ahead chain and the proposal stay.
fn halting_frame(i: N) -> (N, Vec<u8>) {
    let (store, mut state) = stored(i);
    let ahead = state
        .hot
        .others
        .iter_mut()
        .find(|other| other.role == ChainRole::Ahead)
        .unwrap();
    let entry = ahead
        .chain
        .take(EntryRef { ahead: 0, index: 3 }, &mut Skipped::new())
        .unwrap();
    let plain = Plain::DataRk {
        ratchet_pk: x25519::public_key(&key(0x21)),
        absorb: true,
        body: b"\x00never".to_vec(), // R7-C8: a user message (0x00)
    };
    let (i, _) = boot(store.into_medium(), 59);
    assert_eq!(view(&i, fp(2)).ratchet, Some(RatchetState::Proposing));
    (i, seal_frame(entry, &plain).unwrap())
}

// ------------------------------------------------------------------ halts

/// R7-26, Q-10, §10.3: a frame that halts the session delivers nothing, is
/// shown, is stored in the session's record and mirrored into the table; the
/// session then delivers and sends nothing, also after a reboot, which shows
/// it again.
#[test]
fn a_halt_is_stored_reported_and_silent_after_a_reboot() {
    let (i, mut r) = proposing();
    let (mut i, frame) = halting_frame(i);
    let out = feed(&mut i, std::slice::from_ref(&frame));
    assert_eq!(
        statuses(&out),
        vec![(Some(fp(2)), Status::RePairInPerson)],
        "{out:?}"
    );
    assert!(delivered(&out).is_empty() && frames(&out).is_empty());
    assert_eq!(rows(&i), vec![(fp(2), SessionStatus::Halted)]);
    let (store, state) = stored(i);
    assert!(state.hot.counters.halted, "the record says so");
    assert_eq!(
        store.table().entries[0],
        Some((fp(2), SessionStatus::Halted)),
        "mirrored for listing"
    );

    let (mut again, out) = boot(store.into_medium(), 60);
    assert_eq!(statuses(&out), vec![(Some(fp(2)), Status::RePairInPerson)]);
    assert!(frames(&out).is_empty(), "a halted session seals nothing");
    let writes = again.medium().mutations();
    let genuine = frames(&r.send(&fp(1), b"to a halted peer").unwrap());
    assert!(feed(&mut again, &genuine).is_empty());
    assert!(feed(&mut again, &[frame]).is_empty());
    assert_eq!(again.send(&fp(2), b"no"), Err(CoreError::Halted));
    for t in [1, 1_000_000] {
        assert!(again.tick(t).is_empty());
    }
    assert_eq!(again.medium().mutations(), writes);
    // DELETE_SESSION and a new pairing in person are the way out.
    again.delete_session(&fp(2)).unwrap();
    assert!(rows(&again).is_empty());
}

/// Power lost at every write of the halting receipt and of its mirror: the
/// body is never delivered, and the frame halts the session then or when it
/// comes again.
#[test]
fn a_halt_cut_by_power_loss_halts_on_the_second_copy() {
    let writes = {
        let (i, _r) = proposing();
        let (mut i, frame) = halting_frame(i);
        let before = i.medium().mutations();
        feed(&mut i, &[frame]);
        i.medium().mutations() - before
    };
    assert!(writes >= 4, "the halt and its mirror: {writes}");
    for k in 0..writes {
        for torn in [false, true] {
            let (i, _r) = proposing();
            let (mut i, frame) = halting_frame(i);
            let at = i.medium().mutations() + k;
            i.medium_mut().fail_at(at, torn);
            let out = feed(&mut i, std::slice::from_ref(&frame));
            assert!(delivered(&out).is_empty() && frames(&out).is_empty());
            assert!(!statuses(&out).is_empty(), "k {k}: shown");
            let (mut i, _) = reboot(i, 61);
            let out = feed(&mut i, std::slice::from_ref(&frame));
            assert!(delivered(&out).is_empty(), "k {k} torn {torn}");
            assert_eq!(
                rows(&i),
                vec![(fp(2), SessionStatus::Halted)],
                "k {k} torn {torn}"
            );
            let (i, _) = reboot(i, 62);
            assert_eq!(rows(&i), vec![(fp(2), SessionStatus::Halted)]);
        }
    }
}

// --------------------------------------------------------------- send cap

/// Q-1, R7-37: at the cap a send is refused with nothing written or held, the
/// level is in `sessions()`, and the boot shows `WaitingForPeer`
/// (`CappedAtLoad`). The peer's reply to the capped announcement releases it:
/// `CapReleased` is shown once, the level is false, the refused body was
/// never sent, and the next send goes out.
#[test]
fn a_capped_send_is_refused_and_its_release_is_reported() {
    let (i, r) = pair();
    let (mut i, out) = edited(i, 70, |state| {
        state.hot.send = send_at(0, 240);
        state.hot.send_resync.acked = 0;
    });
    assert_eq!(
        statuses(&out),
        vec![(Some(fp(2)), Status::WaitingForPeer)],
        "{out:?}"
    );
    assert!(row(&i, fp(2)).capped() && !row(&i, fp(2)).limit());
    let announced = frames(&out);
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0][0], RESYNC);

    let writes = i.medium().mutations();
    assert_eq!(i.send(&fp(2), b"held by nobody"), Err(CoreError::Capped));
    assert_eq!(i.medium().mutations(), writes);

    // The peer's reply: a RESYNC of R that reports block 1 of I's chain. R
    // is a twin whose window reaches the announcement.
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
    let out = feed(&mut i, &[reply]);
    let shown = statuses(&out);
    let released = shown
        .iter()
        .filter(|s| **s == (Some(fp(2)), Status::CapReleased))
        .count();
    assert_eq!(released, 1, "{shown:?}");
    assert!(delivered(&out).is_empty());
    assert!(!row(&i, fp(2)).capped());
    for t in [1, 500_000] {
        // D-BOOT (owner's ruling 2026-11-30): a tick also sends the boot's statement (one
        // DATA frame, resent every 60 s while unacknowledged); a kept body would be a
        // second DATA frame in one tick, and nothing else but RESYNC may go out.
        let out = frames(&i.tick(t));
        let others = out.iter().filter(|frame| frame[0] != RESYNC).count();
        assert!(others <= 1, "the refused body was not kept: {out:?}");
        assert!(out
            .iter()
            .all(|frame| frame[0] == RESYNC || frame[0] == DATA));
    }
    // D-BOOT (owner's ruling 2026-11-30): the peer's acknowledgement of the boot's
    // statement (generation 2) is played by hand, so K-09 does not refuse the send.
    feed(&mut i, &[forged_statement_after(Role::R, 1, 2, 1, 2)]);
    let out = i.send(&fp(2), b"after the release").unwrap();
    assert_eq!(frames(&out).last().unwrap()[0], DATA);
    let again = i.send(&fp(2), b"and again").unwrap();
    assert!(!statuses(&again)
        .iter()
        .any(|(_, s)| *s == Status::CapReleased));
}

// ------------------------------------------------------- LIMIT, epoch limit

/// R7-33: the waiting side at LIMIT refuses every send with M-10, writes
/// nothing and says so in `sessions()`.
#[test]
fn a_send_at_limit_is_refused_and_listed() {
    let (i, r) = pair();
    // D-BOOT (owner's ruling 2026-11-30): the boot's statement (generation 2) is
    // acknowledged by hand, so that K-09 does not precede the refusal under test.
    let ack = forged_ack(i, 2);
    let (mut r, _) = edited(r, 71, |state| {
        state.hot.send = send_at(0, MAX_BLOCK - 1);
        state.hot.send_resync.acked = MAX_BLOCK - 1;
    });
    assert_eq!(view(&r, fp(1)).ratchet, Some(RatchetState::Wait));
    assert!(row(&r, fp(1)).limit() && !row(&r, fp(1)).capped());
    feed(&mut r, &[ack]);
    let writes = r.medium().mutations();
    assert_eq!(r.send(&fp(1), b"x"), Err(CoreError::Reject(FailureId::M10)));
    assert_eq!(r.medium().mutations(), writes);
    assert!(delivered(&r.tick(1)).is_empty());
}

/// R7-12: the turn holder of the last epoch at LIMIT refuses with
/// `EpochLimit` (re-pair in person).
#[test]
fn a_send_at_the_epoch_limit_is_refused() {
    let (_i, r) = pair();
    let (mut r, out) = edited(r, 72, |state| {
        state.hot.send = send_at(u32::MAX, MAX_BLOCK - 1);
        state.hot.send_resync.acked = MAX_BLOCK - 1;
        state.hot.recv = RecvChain::new(u32::MAX, key(8)).unwrap();
        let ratchet = state.cold.ratchet.as_mut().unwrap();
        ratchet.state = RatchetState::Turn;
        ratchet.cs = u32::MAX;
        ratchet.peer_x = Some(x25519::public_key(&key(0x22)));
        ratchet.own = None;
    });
    assert_eq!(rows(&r), vec![(fp(1), SessionStatus::Paired)], "{out:?}");
    // D-BOOT (owner's ruling 2026-11-30): the boot's statement (generation 2) is
    // acknowledged by hand, under the first entry of the receiving chain edited above
    // (the peer's sending chain of that epoch), so that K-09 does not precede it.
    let mut peer_chain = SendChain::restored(u32::MAX, 0, 0, Vec::new(), key(8), false, 0);
    let ack = ack_under(peer_chain.next_entry().unwrap().0, 2);
    feed(&mut r, &[ack]);
    let writes = r.medium().mutations();
    assert_eq!(r.send(&fp(1), b"x"), Err(CoreError::EpochLimit));
    assert_eq!(r.medium().mutations(), writes);
}

// ---------------------------------------------------- records not served

/// A record of the retired epoch-0 path (no ratchet, no Braid) is refused at
/// boot as lost: shown, listed Lost, nothing sealed, written or destroyed, no
/// tag answered, and a send refused. The record is there at the next boot
/// too, and DELETE_SESSION removes it. The other session of the node works.
#[test]
fn a_record_without_a_ratchet_is_not_served_and_not_deleted() {
    for strip in [(true, true), (true, false), (false, true)] {
        let (mut i, mut r) = pair();
        let (mut third, _) = boot(medium(), 2_000);
        let hello = i
            .install_session(seed(Role::I, 1, 3), InstallStatus::Paired)
            .unwrap();
        third
            .install_session(seed(Role::R, 1, 3), InstallStatus::Pending)
            .unwrap();
        feed(&mut third, &frames(&hello));
        // R7-C8: the capability exchange before the first user message.
        complete_exchange(&mut i, &mut third, 0);
        for n in 0..3u8 {
            feed(&mut r, &frames(&i.send(&fp(2), &[n]).unwrap()));
        }
        let (mut i, out) = edited(i, 80, |state| {
            if strip.0 {
                state.cold.ratchet = None;
            }
            if strip.1 {
                state.cold.braid = None;
            }
        });
        assert!(
            statuses(&out).contains(&(Some(fp(2)), Status::SessionLost)),
            "{strip:?}: {out:?}"
        );
        assert!(
            carriers(&out).iter().all(|(peer, _)| *peer == fp(3)),
            "{strip:?}: nothing is sealed for it"
        );
        assert_eq!(
            rows(&i),
            vec![(fp(2), SessionStatus::Lost), (fp(3), SessionStatus::Paired)]
        );
        assert_eq!(row(&i, fp(2)).view, None);
        let writes = i.medium().mutations();
        assert_eq!(i.send(&fp(2), b"x"), Err(CoreError::Halted));
        let genuine = frames(&r.send(&fp(1), b"r").unwrap());
        assert!(feed(&mut i, &genuine).is_empty());
        assert_eq!(i.medium().mutations(), writes, "{strip:?}");
        // D-BOOT (owner's ruling 2026-11-30): the reboot owes the other session's
        // statement; its peer acknowledges it before the send.
        reopen_gates(&mut i, &mut third, fp(3), fp(1), 1_000);
        feed(&mut third, &frames(&i.send(&fp(3), b"works").unwrap()));

        // Still there, still refused, at the next boot.
        let (i, out) = reboot(i, 81);
        assert!(statuses(&out).contains(&(Some(fp(2)), Status::SessionLost)));
        let store = store_of(i.into_medium().reboot());
        assert!(store.load_session(0).is_ok(), "not deleted");
        let (mut i, _) = boot(store.into_medium(), 82);
        i.delete_session(&fp(2)).unwrap();
        assert_eq!(rows(&i), vec![(fp(3), SessionStatus::Paired)]);
    }
}

/// A boot RESYNC still held (Q-3) goes with its session when it is deleted:
/// no frame of a deleted session is released later.
#[test]
fn a_held_boot_resync_goes_with_its_deleted_session() {
    let (mut i, mut r) = pair();
    let (mut third, _) = boot(medium(), 2_000);
    let hello = i
        .install_session(seed(Role::I, 1, 3), InstallStatus::Paired)
        .unwrap();
    third
        .install_session(seed(Role::R, 1, 3), InstallStatus::Pending)
        .unwrap();
    feed(&mut third, &frames(&hello));
    // R7-C8: the capability exchange before the first user message.
    complete_exchange(&mut i, &mut third, 0);
    feed(&mut r, &frames(&i.send(&fp(2), b"a").unwrap()));
    feed(&mut third, &frames(&i.send(&fp(3), b"b").unwrap()));
    for delete in [false, true] {
        let (again, out) = reboot(i, 90 + u128::from(delete));
        i = again;
        assert_eq!(carriers(&out).len(), 1);
        assert_eq!(carriers(&out)[0].0, fp(2), "the first is released at boot");
        if delete {
            i.delete_session(&fp(3)).unwrap();
        }
        let later: Vec<_> = [10 * GAP_MS, 20 * GAP_MS]
            .into_iter()
            .flat_map(|t| carriers(&i.tick(t)))
            .filter(|(peer, _)| *peer == fp(3))
            .collect();
        // D-BOOT (owner's ruling 2026-11-30): the ticks also send the statement; of the
        // held session one RESYNC goes out, and of a deleted one no frame at all.
        let resyncs = later.iter().filter(|(_, frame)| frame[0] == RESYNC).count();
        assert_eq!(resyncs, usize::from(!delete));
        assert!(!delete || later.is_empty());
    }
}

// ----------------------------------------------------------- CHUNK and ACK

/// CHUNK and ACK belong to the Braid (M5, not built). A genuine one, sealed
/// by the peer under an entry the node holds, is dropped: one tag lookup, no
/// trial, no write, nothing delivered, shown or sent; the entry stays, so the
/// sequence of messages goes on unharmed.
#[test]
fn chunk_and_ack_frames_are_dropped() {
    let (i, mut r) = pair();
    let (_, mut state) = stored(i);
    let mut last = None;
    let plains = [
        Plain::Chunk {
            chunk: vec![0x5a; 64],
        },
        Plain::Ack { object_id: 7 },
    ];
    for plain in plains {
        // Two copies of one entry: the second is read from the same record.
        let (hot, cold) = codec::encode_state(&state).unwrap();
        let mut twin = codec::decode_state(&hot, &cold).unwrap();
        let (entry, _) = state.hot.send.next_entry().unwrap();
        last = Some(twin.hot.send.next_entry().unwrap().0);
        let frame = seal_frame(entry, &plain).unwrap();
        let counts = counting(&mut r);
        let writes = r.medium().mutations();
        for _ in 0..3 {
            assert!(r.on_carrier(&frame).is_empty());
        }
        assert_eq!(counts.borrow().lookups, 3);
        assert_eq!(counts.borrow().trials, 0);
        assert_eq!(r.medium().mutations(), writes);
        assert_eq!(rows(&r), vec![(fp(1), SessionStatus::Paired)]);
    }
    let body = b"the same entry".to_vec();
    // R7-C8 (draft §7.8.1): a user message is `0x00 || content`.
    let message = [&[0x00][..], &body].concat();
    let frame = seal_frame(last.unwrap(), &Plain::Data { body: message }).unwrap();
    assert_eq!(
        delivered(&feed(&mut r, &[frame])),
        vec![(fp(1), body)],
        "the dropped frame consumed nothing"
    );
}
