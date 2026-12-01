//! Independent review of the M7 slice "node on the ratcheting session"
//! (`stages/03_verify/output/m7_node_review.md`). Each test names the
//! specification text, the mutation it kills, or the finding (M7R-n) it
//! reproduces. M7R-1 to M7R-3 are fixed; their reproductions run unchanged.
#![forbid(unsafe_code)]

mod node_support;

use std::cell::Cell;
use std::rc::Rc;

use cairn_core::chain::{EntryRef, MAX_BLOCK};
use cairn_core::node::{InstallStatus, Node, Output, Status};
use cairn_core::session::{ChainRole, Session};
use cairn_core::{
    codec, seal_frame, CoreError, Entry, FailureId, NoAudit, Plain, RatchetState, Role, Skipped,
    MESHTASTIC,
};
use cairn_primitives::{x25519, CheckedEntropy, SecretBytes};
use cairn_store::mem::MemMedium;
use cairn_store::{Medium, MediumError, RecordSlot, SessionStatus, SlotAddr, Store, KEY_SLOT_LEN};
use node_support::*;

fn store_of(medium: MemMedium) -> Store<MemMedium> {
    let mut rng = CheckedEntropy::new(SeqEntropy { next: 77_000 });
    Store::boot(medium, &mut rng).unwrap().0
}

/// Power loss, the stored state of session `s` edited, the store returned.
fn edit_stored(
    store: &mut Store<MemMedium>,
    s: u8,
    edit: impl FnOnce(&mut cairn_core::session::SessionState),
) {
    let (hot, cold) = store.load_session(s).unwrap();
    let mut state = codec::decode_state(&hot, &cold).unwrap();
    edit(&mut state);
    let (hot, cold) = codec::encode_state(&state).unwrap();
    store
        .commit_session::<SeqEntropy>(s, &hot, Some(&cold), None)
        .unwrap();
}

/// `MemMedium` that refuses key-slot programs after `skip` of them: a commit
/// then fails with nothing written and the store still running (1.4a).
struct Flaky {
    inner: MemMedium,
    skip: Rc<Cell<Option<u32>>>,
}

impl Flaky {
    fn refused(&self) -> bool {
        match self.skip.get() {
            None => false,
            Some(0) => true,
            Some(n) => {
                self.skip.set(Some(n - 1));
                false
            }
        }
    }
}

impl Medium for Flaky {
    fn key_slots(&self) -> Result<Vec<(SlotAddr, [u8; KEY_SLOT_LEN])>, MediumError> {
        self.inner.key_slots()
    }
    fn write_key_slot(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        if self.refused() {
            return Err(MediumError::NoErasedLocation);
        }
        self.inner.write_key_slot(bytes, not_in)
    }
    fn write_key_slot_avoiding(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in: Option<SlotAddr>,
        prefer_not: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        if self.refused() {
            return Err(MediumError::NoErasedLocation);
        }
        self.inner
            .write_key_slot_avoiding(bytes, not_in, prefer_not)
    }
    fn destroy_key_slot(&mut self, at: SlotAddr) -> Result<(), MediumError> {
        self.inner.destroy_key_slot(at)
    }
    fn record_ids(&self) -> Result<Vec<u16>, MediumError> {
        self.inner.record_ids()
    }
    fn read_record(&self, id: u16, slot: RecordSlot) -> Result<Option<Vec<u8>>, MediumError> {
        self.inner.read_record(id, slot)
    }
    fn write_record(&mut self, id: u16, slot: RecordSlot, b: &[u8]) -> Result<(), MediumError> {
        self.inner.write_record(id, slot, b)
    }
    fn destroy_record(&mut self, id: u16, slot: RecordSlot) -> Result<(), MediumError> {
        self.inner.destroy_record(id, slot)
    }
}

type FN = Node<Flaky, SeqEntropy>;

fn flaky(skip: &Rc<Cell<Option<u32>>>, start: u128) -> FN {
    let medium = Flaky {
        inner: medium(),
        skip: skip.clone(),
    };
    FN::boot(medium, SeqEntropy { next: start }, config())
        .unwrap()
        .0
}

// -------------------------------------------------------- open findings

/// M7R-1 (minor). §6.4 "Session status": "R's node then sends RESULT paired to
/// its phone". When the table commit of a promotion was refused and the next
/// `send` retries it, the commit succeeds; if that send is then refused for
/// its own reason (here an empty body), the outputs of the promotion are
/// dropped with the error. The table says Paired, so nothing sends them again.
#[test]
fn a_promotion_committed_by_a_refused_send_is_still_shown() {
    let skip = Rc::new(Cell::new(None));
    let mut r = flaky(&skip, 1_000);
    let (mut i, _) = boot(medium(), 1);
    i.install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    r.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    // R7-C8: the first frame I sends R is a statement (no user message
    // before the exchange), played by hand so that R may send.
    let first = vec![forged_statement(Role::I, 1, 2)];
    skip.set(Some(1));
    let mut shown = Vec::new();
    for frame in &first {
        shown.extend(statuses(&r.on_carrier(frame)));
    }
    assert!(!shown.contains(&(Some(fp(1)), Status::Paired)));
    skip.set(None);
    assert_eq!(r.send(&fp(1), b""), Err(CoreError::BodyEmpty));
    for t in [10, 100_000, 200_000] {
        shown.extend(statuses(&r.tick(t)));
    }
    shown.extend(statuses(&r.send(&fp(1), b"now").unwrap()));
    assert!(
        shown.contains(&(Some(fp(1)), Status::Paired)),
        "the promotion was never shown: {shown:?}"
    );
}

/// I (index 1: session with `fp(2)`) is Proposing; index 0 is a session with
/// `fp(3)`. Returns the node booted again with the boot RESYNC of index 1 held
/// (Q-3), and a frame that halts index 1.
fn held_and_halting() -> (N, Vec<u8>, Vec<Output>) {
    let (mut i, _) = boot(medium(), 1);
    let (mut r, _) = boot(medium(), 1_000);
    let (mut third, _) = boot(medium(), 2_000);
    for (node, n) in [(&mut third, 3u8), (&mut r, 2u8)] {
        let hello = i
            .install_session(seed(Role::I, 1, n), InstallStatus::Paired)
            .unwrap();
        node.install_session(seed(Role::R, 1, n), InstallStatus::Pending)
            .unwrap();
        feed(node, &frames(&hello));
        // R7-C8: the capability exchange before the first user message.
        complete_exchange(&mut i, node, 0);
    }
    feed(&mut third, &frames(&i.send(&fp(3), b"x").unwrap()));
    for n in 0..33u8 {
        i.send(&fp(2), &[n]).unwrap();
    }
    assert_eq!(view(&i, fp(2)).ratchet, Some(RatchetState::Proposing));
    let mut store = store_of(i.into_medium().reboot());
    let mut frame = None;
    let (hot, cold) = store.load_session(1).unwrap();
    let mut state = codec::decode_state(&hot, &cold).unwrap();
    for other in &mut state.hot.others {
        if other.role == ChainRole::Ahead {
            let at = EntryRef { ahead: 0, index: 3 };
            let entry = other.chain.take(at, &mut Skipped::new()).unwrap();
            let plain = Plain::DataRk {
                ratchet_pk: x25519::public_key(&SecretBytes::new([0x21; 32])),
                absorb: true,
                body: b"\x00never".to_vec(), // R7-C8: a user message (0x00)
            };
            frame = Some(seal_frame(entry, &plain).unwrap());
        }
    }
    drop(state);
    edit_stored(&mut store, 1, |_| {});
    let (i, out) = boot(store.into_medium(), 59);
    (i, frame.unwrap(), out)
}

/// M7R-2 (minor). §9.2 "Halted | any | Reject", line 894 "no frame is sent or
/// accepted": a boot RESYNC still held when the session halts is released
/// later by `tick`.
#[test]
fn a_held_boot_resync_of_a_halted_session_is_not_sent() {
    let (mut i, frame, out) = held_and_halting();
    assert_eq!(carriers(&out).len(), 1, "one released, one held");
    assert_eq!(carriers(&out)[0].0, fp(3));
    let out = i.on_carrier(&frame);
    assert!(statuses(&out).contains(&(Some(fp(2)), Status::RePairInPerson)));
    for t in [10 * GAP_MS, 20 * GAP_MS] {
        for (peer, _) in carriers(&i.tick(t)) {
            assert_ne!(peer, fp(2), "a halted session sent a frame");
        }
    }
}

/// M7R-3 (minor). §13 M-08: "Store commit fails before transmit: do not
/// transmit; show error". A RESYNC whose commit is refused with nothing
/// written (`CoreError::Store`, 1.4a: the store goes on) is not shown by
/// `tick`.
#[test]
fn a_resync_commit_refused_in_tick_is_shown() {
    let skip = Rc::new(Cell::new(None));
    let mut i = flaky(&skip, 1);
    // Creation programs the hot slot and the table's; the hello's is next.
    skip.set(Some(2));
    let out = i
        .install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    assert!(frames(&out).is_empty(), "the hello was refused: {out:?}");
    assert!(statuses(&out).contains(&(Some(fp(2)), Status::StoreError)));
    let out = i.tick(1_000);
    assert!(frames(&out).is_empty());
    assert!(
        statuses(&out).contains(&(Some(fp(2)), Status::StoreError)),
        "M-08 not shown: {out:?}"
    );
}

// ------------------------------------------------- tests of the three fixes

/// I's first message, and R (Pending) that accepted it while its table commit
/// was refused: the session is Paired in RAM, the table still says Pending.
fn promoted_in_ram_only(skip: &Rc<Cell<Option<u32>>>) -> FN {
    let mut r = flaky(skip, 1_000);
    let (mut i, _) = boot(medium(), 1);
    i.install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    r.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    skip.set(Some(1));
    // R7-C8: the first frame I sends R is a statement (no user message
    // before the exchange), played by hand so that R may send.
    let frame = forged_statement(Role::I, 1, 2);
    let shown = statuses(&r.on_carrier(&frame));
    assert!(!shown.contains(&(Some(fp(1)), Status::Paired)));
    r
}

fn count(outputs: &[Output], status: Status) -> usize {
    let shown = statuses(outputs);
    shown
        .iter()
        .filter(|s| **s == (Some(fp(1)), status))
        .count()
}

/// M7R-1: what a promotion shows comes after its commit, once.
#[test]
fn a_late_promotion_is_shown_once_and_after_its_commit() {
    let skip = Rc::new(Cell::new(None));
    let mut r = promoted_in_ram_only(&skip);
    // The commit is still refused: nothing is shown.
    skip.set(Some(0));
    assert!(r.send(&fp(1), b"").is_err());
    assert_eq!(count(&r.tick(1), Status::Paired), 0);
    // Now it succeeds, in a send that is refused for its own reason.
    skip.set(None);
    assert_eq!(r.send(&fp(1), b""), Err(CoreError::BodyEmpty));
    assert_eq!(r.send(&fp(1), b""), Err(CoreError::BodyEmpty));
    let out = r.send(&fp(1), b"now").unwrap();
    assert_eq!(count(&out, Status::Paired), 1);
    assert_eq!(statuses(&out)[0], (Some(fp(1)), Status::Paired));
    for t in [10, 100_000] {
        assert_eq!(count(&r.tick(t), Status::Paired), 0);
    }
    let out = r.send(&fp(1), b"again").unwrap();
    assert_eq!(count(&out, Status::Paired), 0);
}

/// M7R-1: a session deleted before its promotion was shown shows none, nor
/// does the one installed after it.
#[test]
fn a_promotion_of_a_deleted_session_is_not_shown() {
    let skip = Rc::new(Cell::new(None));
    let mut r = promoted_in_ram_only(&skip);
    skip.set(None);
    assert_eq!(r.send(&fp(1), b""), Err(CoreError::BodyEmpty));
    r.delete_session(&fp(1)).unwrap();
    assert_eq!(count(&r.tick(10), Status::Paired), 0);
    r.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    assert_eq!(count(&r.tick(20), Status::Paired), 0);
}

/// M7R-3: a refusal that repeats is shown once, and the frame goes out when its
/// commit succeeds.
#[test]
fn a_repeated_refusal_in_tick_is_shown_once() {
    let skip = Rc::new(Cell::new(None));
    let mut i = flaky(&skip, 1);
    skip.set(Some(2));
    i.install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    let refused = (Some(fp(2)), Status::StoreError);
    assert_eq!(statuses(&i.tick(1_000)), vec![refused]);
    assert_eq!(i.tick(2_000), vec![]);
    skip.set(None);
    let out = i.tick(3_000);
    // R7-C8: the same poll then releases I's first statement (a DATA frame).
    let sent = frames(&out);
    assert_eq!(
        sent.len(),
        2,
        "the hello, once its commit succeeds: {out:?}"
    );
    assert_eq!(sent[0][0], 0x05, "the hello (RESYNC) first");
    assert_eq!(sent[1][0], 0x01, "then I's statement");
    assert!(statuses(&out).is_empty());
}

// --------------------------------------------- tests that hold mutations

/// A skipped row with a key nobody holds, whose tag is `tag`.
fn junk(tag: [u8; 4], n: u8) -> Entry {
    let mut bytes = [0xA0 | n; 48];
    bytes[44..].copy_from_slice(&tag);
    Entry::from_bytes(&bytes, false)
}

/// V-08, §7.4 step 4: the four AEAD trials of one frame are shared by every
/// session that holds its tag, in table order, and the lookup is one. With
/// `first` colliding rows in session 0 and `second` before the genuine entry
/// in session 1, the frame opens exactly when `first + second <= 3`.
#[test]
fn the_four_trials_are_shared_between_sessions() {
    for (first, second) in [
        (0u8, 3u8),
        (1, 2),
        (2, 1),
        (3, 0),
        (4, 0),
        (2, 2),
        (3, 1),
        (0, 4),
    ] {
        let (mut i, _) = boot(medium(), 1);
        let (mut a, _) = boot(medium(), 1_000);
        let (mut b, _) = boot(medium(), 2_000);
        for (node, n) in [(&mut a, 2u8), (&mut b, 3u8)] {
            let hello = i
                .install_session(seed(Role::I, 1, n), InstallStatus::Paired)
                .unwrap();
            node.install_session(seed(Role::R, 1, n), InstallStatus::Pending)
                .unwrap();
            feed(node, &frames(&hello));
            // R7-C8: the capability exchange before the first user message.
            complete_exchange(&mut i, node, 0);
        }
        // b's frames 0..31 are delivered; frame 32 lies in I's next block.
        // R7-C8: b's statement (its answer) is frame 0, so b's message n is
        // frame n + 1 and message 31 is frame 32.
        let mut frame = Vec::new();
        for n in 0..32u8 {
            let out = b.send(&fp(1), &[n]).unwrap();
            frame = frames(&out).last().unwrap().clone();
            if n < 31 {
                feed(&mut i, &frames(&out));
            }
        }
        let tag: [u8; 4] = frame[1..5].try_into().unwrap();
        let mut store = store_of(i.into_medium().reboot());
        for (s, count) in [(0u8, first), (1, second)] {
            edit_stored(&mut store, s, |state| {
                for n in 0..count {
                    let epoch = state.hot.recv.epoch();
                    state.hot.skipped.push(epoch, u32::from(n), junk(tag, n));
                }
            });
        }
        let (mut i, _) = boot(store.into_medium(), 60);
        let writes = i.medium().mutations();
        let counts = counting(&mut i);
        let got = delivered(&i.on_carrier(&frame));
        let (lookups, trials) = (counts.borrow().lookups, counts.borrow().trials);
        let context = format!("{first} and {second}");
        assert_eq!(lookups, 1, "{context}");
        if first + second <= 3 {
            assert_eq!(got, vec![(fp(3), vec![31])], "{context}");
            assert_eq!(trials, u64::from(first + second) + 1, "{context}");
        } else {
            assert!(got.is_empty(), "{context}: a fifth trial ran");
            assert_eq!(trials, 4, "{context}");
            assert_eq!(i.medium().mutations(), writes, "{context}");
        }
    }
}

/// R7-33, R-04: the turn holder at LIMIT with a failed RNG test has nothing it
/// may seal. `send` says so with R-04, writes nothing, and the caller knows
/// the message was not taken (decisions.md 2026-11-25 item 5). It never
/// returns `Ok` with no frame.
#[test]
fn a_send_at_turn_limit_with_a_failed_rng_is_r04() {
    let (i, r) = pair();
    // D-BOOT (owner's ruling 2026-11-30): the failed RNG cannot send a statement at the
    // turn limit, so the peer's acknowledgement of the boot's generation (2) is played
    // by hand, which opens the gate that would otherwise answer K-09 before R-04.
    let ack = forged_ack(r, 2);
    let mut store = store_of(i.into_medium().reboot());
    edit_stored(&mut store, 0, |state| {
        state.hot.send = cairn_core::SendChain::restored(
            0,
            MAX_BLOCK - 1,
            0,
            Vec::new(),
            SecretBytes::new([9; 32]),
            false,
            MAX_BLOCK - 1,
        );
        state.hot.send_resync.acked = MAX_BLOCK - 1;
    });
    let mut failing = config();
    failing.rng_startup_test = |_| false;
    let (mut i, _) = N::boot(store.into_medium(), SeqEntropy { next: 91 }, failing).unwrap();
    assert_eq!(view(&i, fp(2)).ratchet, Some(RatchetState::Turn));
    feed(&mut i, &[ack]);
    assert!(i.max_user_body(&fp(2)).is_some(), "the gate is open");
    let writes = i.medium().mutations();
    for _ in 0..2 {
        assert_eq!(i.send(&fp(2), b"x"), Err(CoreError::Reject(FailureId::R04)));
    }
    assert_eq!(i.medium().mutations(), writes);
}

/// `load_served`: the records must name the peer the table lists (§8 S-02).
/// Two sessions whose records changed places are both refused as lost, nothing
/// is sealed, and nothing is accepted under either name.
#[test]
fn a_record_that_names_another_peer_is_not_served() {
    let (mut i, _) = boot(medium(), 1);
    let (mut a, _) = boot(medium(), 1_000);
    for n in [2u8, 3] {
        i.install_session(seed(Role::I, 1, n), InstallStatus::Paired)
            .unwrap();
    }
    a.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    // R7-C8: the capability exchange (I's statement promotes a) before
    // a's first user message.
    complete_exchange(&mut i, &mut a, 0);
    let genuine = frames(&a.send(&fp(1), b"y").unwrap());
    let mut store = store_of(i.into_medium().reboot());
    // The records of the two sessions change places; each still decodes.
    let (hot0, cold0) = store.load_session(0).unwrap();
    let (hot1, cold1) = store.load_session(1).unwrap();
    for (s, hot, cold) in [(0, &hot1, &cold1), (1, &hot0, &cold0)] {
        store
            .commit_session::<SeqEntropy>(s, hot, Some(cold), None)
            .unwrap();
    }
    let (mut i, out) = boot(store.into_medium(), 92);
    assert!(frames(&out).is_empty(), "{out:?}");
    assert_eq!(
        rows(&i),
        vec![(fp(2), SessionStatus::Lost), (fp(3), SessionStatus::Lost)]
    );
    assert!(feed(&mut i, &genuine).is_empty());
}

/// §7.4: a frame one session opened is not offered to the sessions after it
/// in the table, whatever tags they hold.
#[test]
fn a_frame_one_session_opened_is_not_tried_in_another() {
    let (mut i, _) = boot(medium(), 1);
    let (mut a, _) = boot(medium(), 1_000);
    let (mut b, _) = boot(medium(), 2_000);
    for (node, n) in [(&mut a, 2u8), (&mut b, 3u8)] {
        let hello = i
            .install_session(seed(Role::I, 1, n), InstallStatus::Paired)
            .unwrap();
        node.install_session(seed(Role::R, 1, n), InstallStatus::Pending)
            .unwrap();
        feed(node, &frames(&hello));
        // R7-C8: the capability exchange before the first user message.
        complete_exchange(&mut i, node, 0);
    }
    // a's frames 0..31 are delivered; frame 32 starts with no RESYNC due
    // before it was sent by a that heard i, and carries the colliding tag.
    let mut frame = Vec::new();
    for n in 0..3u8 {
        let out = a.send(&fp(1), &[n]).unwrap();
        frame = frames(&out).last().unwrap().clone();
        if n < 2 {
            feed(&mut i, &frames(&out));
        }
    }
    let tag: [u8; 4] = frame[1..5].try_into().unwrap();
    let mut store = store_of(i.into_medium().reboot());
    edit_stored(&mut store, 1, |state| {
        state.hot.skipped.push(0, 0, junk(tag, 0));
    });
    let (mut i, _) = boot(store.into_medium(), 60);
    let counts = counting(&mut i);
    assert_eq!(delivered(&i.on_carrier(&frame)), vec![(fp(2), vec![2])]);
    assert_eq!(counts.borrow().trials, 1);
}

/// Q-3 pacing with a timer that went back: the interval restarts, it does not
/// block (the node's `gap_passed`).
#[test]
fn a_timer_that_went_back_does_not_block_a_held_boot_resync() {
    let (mut i, _) = boot(medium(), 1);
    for n in [2u8, 3, 4] {
        let hello = i
            .install_session(seed(Role::I, 1, n), InstallStatus::Paired)
            .unwrap();
        assert_eq!(frames(&hello).len(), 1);
        // R7-C8: the peer's statement, played by hand, opens the gate.
        feed(&mut i, &[forged_statement(Role::R, 1, n)]);
        i.send(&fp(n), b"x").unwrap();
    }
    let (mut i, out) = reboot(i, 70);
    // D-BOOT (owner's ruling 2026-11-30): the ticks also send statements; count RESYNCs.
    assert_eq!(resync_carriers(&out).len(), 1);
    assert_eq!(resync_carriers(&i.tick(100 * GAP_MS)).len(), 1);
    assert_eq!(resync_carriers(&i.tick(1)).len(), 1);
}

/// Q-10: a stored halt is mirrored into the table at the boot that finds it.
#[test]
fn a_halt_found_at_boot_is_mirrored_into_the_table() {
    let (i, _r) = pair();
    let mut store = store_of(i.into_medium().reboot());
    edit_stored(&mut store, 0, |state| state.hot.counters.halted = true);
    let (i, out) = boot(store.into_medium(), 93);
    assert!(statuses(&out).contains(&(Some(fp(2)), Status::RePairInPerson)));
    assert!(frames(&out).is_empty());
    assert_eq!(rows(&i), vec![(fp(2), SessionStatus::Halted)]);
    let store = store_of(i.into_medium().reboot());
    let listed: Vec<_> = store.table().entries.iter().flatten().collect();
    assert_eq!(listed, vec![&(fp(2), SessionStatus::Halted)]);
}

/// §10.3, R7-26 (iii): a halt whose commit failed halts in RAM; the node lists
/// the row as Halted although the table cannot say so, and sends nothing.
#[test]
fn a_halt_that_could_not_be_stored_is_listed() {
    let (mut i, frame, _) = held_and_halting();
    let at = i.medium().mutations();
    i.medium_mut().fail_at(at, false);
    let out = i.on_carrier(&frame);
    assert!(delivered(&out).is_empty());
    assert!(
        rows(&i).contains(&(fp(2), SessionStatus::Halted)),
        "{out:?}"
    );
    assert!(i.send(&fp(2), b"x").is_err());
}

/// M-08 at boot (R7-22, §8): a boot RESYNC whose commit failed takes the
/// session out of service for this boot. It is not lost and is not shown so.
#[test]
fn a_failed_boot_resync_commit_is_not_a_lost_session() {
    let mut seen = 0;
    for k in 0..12 {
        let (i, _r) = pair();
        let mut medium = i.into_medium().reboot();
        medium.fail_at(medium.mutations() + k, false);
        let Ok((i, out)) = N::boot(medium, SeqEntropy { next: 95 }, config()) else {
            continue;
        };
        assert!(
            !statuses(&out).contains(&(Some(fp(2)), Status::SessionLost)),
            "k {k}: {out:?}"
        );
        assert_eq!(rows(&i), vec![(fp(2), SessionStatus::Paired)], "k {k}");
        if statuses(&out).contains(&(Some(fp(2)), Status::StoreError)) {
            assert!(frames(&out).is_empty(), "k {k}");
            seen += 1;
        }
    }
    assert!(seen > 0, "no cut met the boot RESYNC's commit");
}

/// Q-3: while its boot RESYNC is held, a session's owed frames wait with it:
/// `tick` sends nothing for it inside the gap.
#[test]
fn a_held_session_is_not_polled() {
    let (mut i, _) = boot(medium(), 1);
    let (mut r, _) = boot(medium(), 1_000);
    // Two sessions before the one with `fp(2)`: the first boot RESYNC leaves
    // at boot, the second at the first tick, the third is held for the gap.
    for n in [3u8, 4, 2] {
        let hello = i
            .install_session(seed(Role::I, 1, n), InstallStatus::Paired)
            .unwrap();
        if n == 2 {
            r.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
                .unwrap();
            feed(&mut r, &frames(&hello));
            // R7-C8: the capability exchange before the first user message.
            complete_exchange(&mut i, &mut r, 0);
        } else {
            // R7-C8: the peer's statement, played by hand, opens the gate.
            feed(&mut i, &[forged_statement(Role::R, 1, n)]);
        }
        i.send(&fp(n), b"x").unwrap();
    }
    // R stands at its send cap: its RESYNC is flagged and jumps I's window,
    // which owes a fresh reply (rules (c) and (f)).
    let mut store = store_of(r.into_medium().reboot());
    edit_stored(&mut store, 0, |state| {
        state.hot.send = cairn_core::SendChain::restored(
            0,
            240,
            0,
            Vec::new(),
            SecretBytes::new([9; 32]),
            false,
            240,
        );
    });
    let (mut r, out) = boot(store.into_medium(), 96);
    let mut flagged = frames(&out);
    flagged.extend(frames(&r.tick(100_000)));
    assert!(!flagged.is_empty());
    let skip = Rc::new(Cell::new(None));
    let medium = Flaky {
        inner: i.into_medium().reboot(),
        skip: skip.clone(),
    };
    let (mut i, out) = FN::boot(medium, SeqEntropy { next: 97 }, config()).unwrap();
    assert_eq!(carriers(&out)[0].0, fp(3));
    assert_eq!(carriers(&i.tick(GAP_MS))[0].0, fp(4));
    // The receipt commits; the reply's commit is refused.
    skip.set(Some(1));
    let out = i.on_carrier(&flagged[0]);
    assert!(carriers(&out).is_empty(), "{out:?}");
    assert!(statuses(&out).contains(&(Some(fp(2)), Status::StoreError)));
    skip.set(None);
    let inside = i.tick(GAP_MS + GAP_MS / 2);
    assert!(carriers(&inside).is_empty(), "inside the gap: {inside:?}");
    // D-BOOT (owner's ruling 2026-11-30): the tick also sends the boot's statements;
    // the RESYNCs are the held one and the reply.
    let after = resync_carriers(&i.tick(10 * GAP_MS));
    assert_eq!(after.len(), 2, "the held one, then the reply: {after:?}");
}

/// M-08: a RESYNC whose commit was refused leaves no trace in RAM. The hello
/// refused at the save is sealed anew, in the same block, by the next tick;
/// R opens it, and a power loss then reuses nothing.
#[test]
fn a_refused_hello_is_sealed_anew_and_opens() {
    let skip = Rc::new(Cell::new(None));
    let mut i = flaky(&skip, 1);
    let (mut r, _) = boot(medium(), 1_000);
    r.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    skip.set(Some(2));
    let out = i
        .install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    assert!(frames(&out).is_empty());
    skip.set(None);
    // R7-C8: the same poll then releases I's first statement (a DATA frame).
    let mut hello = frames(&i.tick(1_000));
    assert_eq!(hello.len(), 2, "the hello and I's statement");
    assert_eq!(hello[1][0], 0x01, "I's statement");
    hello.truncate(1);
    let out = feed(&mut r, &hello);
    assert!(statuses(&out).contains(&(Some(fp(1)), Status::Paired)));
    let medium = i.into_medium().inner.reboot();
    let (_, out) = boot(medium, 98);
    let again = frames(&out);
    assert_eq!(again.len(), 1);
    assert_ne!(again, hello);
    feed(&mut r, &again);
    assert!(
        frames(&out)[0][1..5] != hello[0][1..5],
        "an entry was reused"
    );
}

/// M-08, plan 1.4a: a store that stopped is not tried again. The call that
/// stopped it says M-08; every later one is `Store`, and `tick` repeats no
/// status.
#[test]
fn a_stopped_store_is_refused_and_shown_once() {
    let (mut i, _r) = pair();
    let at = i.medium().mutations();
    i.medium_mut().fail_at(at, false);
    assert_eq!(i.send(&fp(2), b"x"), Err(CoreError::Reject(FailureId::M08)));
    for _ in 0..3 {
        assert!(matches!(i.send(&fp(2), b"x"), Err(CoreError::Store(_))));
        assert!(i.tick(100_000).is_empty());
    }
    assert_eq!(i.medium().mutations(), at + 1);
}

/// §9.1: R waits holding `x_0`; a seed of R without it makes no session, and
/// nothing is written.
#[test]
fn a_seed_of_r_without_its_ratchet_secret_is_refused() {
    let (mut r, _) = boot(medium(), 1_000);
    let writes = r.medium().mutations();
    let mut seed = seed(Role::R, 1, 2);
    seed.x0_secret = None;
    assert!(r.install_session(seed, InstallStatus::Pending).is_err());
    assert_eq!(r.medium().mutations(), writes);
    assert!(rows(&r).is_empty());
}

/// R7-11 at the node: the DATA_RK limit (its 32-byte key and absorb byte, §7.1)
/// holds for every body. One byte over
/// it is refused with nothing written; the limit itself is sent.
#[test]
fn the_body_limit_of_the_node_is_the_proposal_limit() {
    let (mut i, mut r) = pair();
    // R7-C8 (draft §7.8.4): after the exchange the largest user body is
    // `min(max_frame - 54, peer max_body) - 1`: the DATA_RK limit less the
    // application type byte; both sides state the same profile.
    let limit = config().profile.max_frame - cairn_core::frame::FRAME_OVERHEAD - 33 - 1;
    assert_eq!(i.max_user_body(&fp(2)), Some(limit));
    let writes = i.medium().mutations();
    assert_eq!(
        i.send(&fp(2), &vec![7; limit + 1]),
        Err(CoreError::BodyTooLong)
    );
    assert_eq!(i.medium().mutations(), writes);
    let out = i.send(&fp(2), &vec![7; limit]).unwrap();
    assert_eq!(delivered(&feed(&mut r, &frames(&out))).len(), 1);
}

/// G8: the boot RESYNC deferred at a capped boot (nothing new to announce) is
/// sealed by the receipt that releases the cap, at the leased block, not at a
/// later poll.
#[test]
fn a_boot_resync_deferred_by_the_cap_is_sealed_at_the_release() {
    let (i, r) = pair();
    let mut store = store_of(i.into_medium().reboot());
    edit_stored(&mut store, 0, |state| {
        state.hot.send = cairn_core::SendChain::restored(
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
    let (i, out) = boot(store.into_medium(), 70);
    assert_eq!(frames(&out).len(), 1, "the capped announcement");
    let (i, out) = boot(i.into_medium().reboot(), 80);
    assert!(view(&i, fp(2)).capped);
    assert!(frames(&out).is_empty(), "nothing new: nothing sent");
    let store = store_of(i.into_medium().reboot());
    let (hot, cold) = store.load_session(0).unwrap();
    let state = codec::decode_state(&hot, &cold).unwrap();
    assert_eq!(state.hot.send_resync.announced, 240, "nothing sealed");
    let (mut i, out) = boot(store.into_medium(), 90);
    assert!(frames(&out).is_empty());
    let store = store_of(r.into_medium().reboot());
    let (hot, cold) = store.load_session(0).unwrap();
    let state = codec::decode_state(&hot, &cold).unwrap();
    let entry = cairn_core::resync_entry(&state.hot.send_rsk, 1);
    let reply = seal_frame(
        entry,
        &Plain::Resync(cairn_core::ResyncFields {
            epoch: 0,
            block: 1,
            ack_epoch: 0,
            ack_block: 200,
            capped: false,
        }),
    )
    .unwrap();
    let out = feed(&mut i, &[reply]);
    assert!(!view(&i, fp(2)).capped);
    assert_eq!(frames(&out).len(), 1, "the deferred boot RESYNC");
    assert_eq!(frames(&out)[0][0], 0x05);
    let store = store_of(i.into_medium().reboot());
    let (hot, cold) = store.load_session(0).unwrap();
    let state = codec::decode_state(&hot, &cold).unwrap();
    assert_eq!(state.hot.send_resync.announced, 241);
}

fn load_one(store: &mut Store<MemMedium>, index: u8) -> Session {
    Session::load::<_, SeqEntropy>(store, index, MESHTASTIC, false, &mut NoAudit, None)
        .unwrap()
        .0
}

/// `Session` as the API gives it, below the node's own checks: a Pending
/// session does not poll (§6.4), and a halt is Halted in `status()` both when
/// a frame causes it and when it is only stored (§10.3).
#[test]
fn a_session_shows_its_halt_and_does_not_poll_while_pending() {
    let (mut r, _) = boot(medium(), 1_000);
    r.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    let mut store = store_of(r.into_medium().reboot());
    let mut pending = load_one(&mut store, 0);
    assert_eq!(pending.status(), SessionStatus::Pending);
    for t in [0, 10_000_000] {
        let polled = pending.poll::<_, SeqEntropy>(&mut store, t, &mut NoAudit, None);
        assert_eq!(polled.err(), Some(CoreError::Pending), "{t}");
    }

    let (i, frame, _) = held_and_halting();
    let mut store = store_of(i.into_medium().reboot());
    let mut session = load_one(&mut store, 1);
    assert_eq!(session.status(), SessionStatus::Paired);
    let halted = session.on_frame::<_, SeqEntropy>(&mut store, &frame, 0, &mut NoAudit, None);
    assert!(halted.is_err());
    assert_eq!(session.status(), SessionStatus::Halted);
    let mut store = store_of(store.into_medium().reboot());
    assert_eq!(load_one(&mut store, 1).status(), SessionStatus::Halted);
}
