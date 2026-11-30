//! Follow-ups of the M7 slice review (`stages/03_verify/output/m7_slice_review.md`,
//! M7S-3 and M7S-4) on ruling R7-C7 items 2 and 3
//! (`stages/00_design/output/revision7_rulings.md`, amended 2026-11-26): the
//! rule (g) gate of a fresh RESYNC. Each test names the hand mutant of the
//! review it kills.
//!
//! The acknowledgement position A is set through the codec, as the C7 unit
//! `c7-older-report-changes-nothing` sets it (oracle review C7O-7: no frame
//! sequence is known to reach these states). The RESYNC under test is sealed
//! under the `RSK` of the receiver's stored receive chain, so it is a frame
//! the peer could have sealed, at block j = max(b, r) + 1 > b: fresh and not
//! late. R is loaded after the edit, so it stands at its announced block a with
//! its boot RESYNC F; rule (g), when owed there, is served at once by F
//! byte-identical in the receipt's release (G6 item 2), and a receipt that owes
//! nothing releases nothing.
#![forbid(unsafe_code)]

mod caps_support;

use cairn_core::session::SessionState;
use cairn_core::{
    codec, resync_entry, seal_frame, FullSeed, NoAudit, Plain, Released, ResyncFields, Role,
    Session, MESHTASTIC,
};
use cairn_primitives::{x25519, CheckedEntropy, Entropy, PrimError, SecretBytes};
use cairn_store::mem::MemMedium;
use cairn_store::Store;

struct SeqEntropy {
    next: u128,
}

impl Entropy for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        self.next += 1;
        let bytes = self.next.to_le_bytes();
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = bytes[i % 16] ^ (i as u8);
        }
        Ok(())
    }
}

struct Side {
    store: Store<MemMedium>,
    session: Session,
    rng: CheckedEntropy<SeqEntropy>,
}

impl Side {
    fn new(role: Role) -> Self {
        let mut rng = CheckedEntropy::new(SeqEntropy { next: 1 });
        let (x0, x0_public) =
            x25519::keygen(&mut CheckedEntropy::new(SeqEntropy { next: 50 })).unwrap();
        let mut store = Store::format_keeping(MemMedium::new(8, 16), &mut rng).unwrap();
        let seed = FullSeed {
            role,
            s0: SecretBytes::new([0x31; 32]),
            th: [3; 32],
            fp_i: [1; 32],
            fp_r: [2; 32],
            x0_public,
            x0_secret: (role == Role::R).then_some(x0),
            b_init: SecretBytes::new([0x32; 32]),
        };
        let peer = match role {
            Role::I => [2; 32],
            Role::R => [1; 32],
        };
        Session::establish_full(&mut store, 0, peer, seed, MESHTASTIC, false, &mut rng).unwrap();
        // R7-C8 (design note section 13, category 1): the exchange completed
        // before the first user message, as stored state.
        let session =
            caps_support::exchanged::<_, SeqEntropy>(&mut store, 0, MESHTASTIC, &mut NoAudit)
                .unwrap();
        Side {
            store,
            session,
            rng,
        }
    }

    fn send(&mut self, body: &[u8]) -> Vec<Vec<u8>> {
        self.session
            .send_message(&mut self.store, body, 0, &mut NoAudit, Some(&mut self.rng))
            .unwrap()
            .frames
    }

    fn recv(&mut self, frame: &[u8]) -> Released {
        self.session
            .on_frame(&mut self.store, frame, 0, &mut NoAudit, Some(&mut self.rng))
            .unwrap()
    }

    fn take(&mut self, frames: &[Vec<u8>]) {
        for frame in frames {
            self.recv(frame);
        }
    }

    fn stored(&self) -> SessionState {
        let (hot, cold) = self.store.load_session(0).unwrap();
        codec::decode_state(&hot, &cold).unwrap()
    }

    /// The stored state edited by `edit` and committed, then a power loss and
    /// `Session::load` (the node's path). Returns what the load released: the
    /// boot RESYNC F.
    fn edit_and_load(&mut self, edit: impl FnOnce(&mut SessionState)) -> Released {
        let mut state = self.stored();
        edit(&mut state);
        let (hot, cold) = codec::encode_state(&state).unwrap();
        self.store
            .commit_session::<SeqEntropy>(0, &hot, Some(&cold), None)
            .unwrap();
        let blank = Store::format_keeping(MemMedium::new(8, 16), &mut self.rng).unwrap();
        let medium = std::mem::replace(&mut self.store, blank)
            .into_medium()
            .reboot();
        self.store = Store::boot(medium, &mut self.rng).unwrap().0;
        let (session, released) = Session::load(
            &mut self.store,
            0,
            MESHTASTIC,
            false,
            &mut NoAudit,
            Some(&mut self.rng),
        )
        .unwrap();
        self.session = session;
        released
    }

    /// A fresh RESYNC of the peer under the stored receive chain, at block
    /// max(b, r) + 1 (above b: not late), with the report given.
    fn fresh_resync(&self, ack_epoch: u32, ack_block: u32) -> Vec<u8> {
        let state = self.stored();
        let hot = &state.hot;
        let b = hot.recv.current_block();
        let j = b.max(hot.recv_resync.opened) + 1;
        let fields = ResyncFields {
            epoch: hot.recv.epoch(),
            block: j,
            ack_epoch,
            ack_block,
            capped: false,
        };
        seal_frame(resync_entry(&hot.recv_rsk, j), &Plain::Resync(fields)).unwrap()
    }
}

/// `from` sends until its frame is a DATA_RK; everything before it reaches
/// `to`. Returns the frames of the proposing send, not delivered.
fn until_proposal(from: &mut Side, to: &mut Side) -> Vec<Vec<u8>> {
    for n in 0..40u8 {
        let frames = from.send(&[n, 1]);
        if frames.last().unwrap()[0] == 0x02 {
            return frames;
        }
        to.take(&frames);
    }
    panic!("no proposal");
}

/// R after `sends` unheard messages, then A set to `acked` through the codec
/// and a load. `stepped`: I proposed epoch 1 first and R accepted, so R sends
/// under epoch 1 and still receives under epoch 0. Returns R and its boot
/// RESYNC F; R stands at its announced block.
fn r_with_a(stepped: bool, sends: u32, acked: u32) -> (Side, Vec<u8>) {
    let (mut i, mut r) = (Side::new(Role::I), Side::new(Role::R));
    if stepped {
        let proposal = until_proposal(&mut i, &mut r);
        r.take(&proposal);
        assert_eq!(r.session.view().cs, 1, "premise: R sends under epoch 1");
    } else {
        // I's hello and first message, so R is in touch with I's chain.
        let first = i.send(b"hello");
        r.take(&first);
    }
    for n in 0..sends {
        r.send(&n.to_be_bytes());
    }
    let boot = r.edit_and_load(|state| state.hot.send_resync.acked = acked);
    assert_eq!(boot.frames.len(), 1, "premise: R's boot RESYNC F");
    let state = r.stored();
    assert_eq!(state.hot.send_resync.acked, acked, "premise: A set");
    let sending_epoch = state.hot.send.position().0;
    assert_eq!(
        sending_epoch,
        u32::from(stepped),
        "premise: R's sending epoch"
    );
    assert_eq!(
        state.hot.recv.epoch(),
        0,
        "premise: R receives I's chain of epoch 0"
    );
    (r, boot.frames[0].clone())
}

/// R's sending block.
fn sending_block(r: &Side) -> u32 {
    r.stored().hot.send.position().1
}

/// M7S-3, R7-C7 item 3: "A report of an older epoch, while the sender has
/// acknowledged a block above 0 in the current one, counts as block 0 under
/// G11, as before; that can only make rule (g) fire, never suppress it." R
/// sends under epoch 1 with A = 2 in that epoch; I's RESYNC reports block 1 of
/// epoch 0, below A. Under G11 it counts as block 0, R's block is at least 2,
/// so rule (g) acts: F is released. Control: the same report at A = 0. Kills
/// mutant 14 (the gate ignores the epoch, so the report counts as older than A
/// and rule (g) is suppressed).
#[test]
fn an_older_epoch_report_below_a_still_fires_rule_g() {
    for acked in [2u32, 0] {
        let (mut r, f) = r_with_a(true, 160, acked);
        let block = sending_block(&r);
        assert!(block >= 2 + acked, "premise: R's block {block} >= 2 and A");
        let report_block = 1u32;
        assert!(acked == 0 || report_block < acked, "premise: below A");
        let frame = r.fresh_resync(0, report_block);
        let got = r.recv(&frame);
        assert!(got.deliver.is_none());
        assert_eq!(
            got.frames,
            vec![f],
            "A = {acked}: G11, the older-epoch report counts as block 0 and rule (g) is served by F"
        );
        assert_eq!(
            r.stored().hot.send_resync.acked,
            acked,
            "A = {acked}: a report of another epoch moves no A"
        );
    }
}

/// M7S-3 (C7O-8), R7-C7 item 2: "A report equal to one already applied moves
/// no acknowledgement position (it is idempotent), and the reply rules still
/// act on it." R at epoch 0 with A = 2; I's RESYNC reports block 2 of epoch 0,
/// equal to A, and R's block is at least 4, so rule (g) acts: F is released,
/// and A stays 2. Kills mutant 12 (the gate's `<` read as `<=`, so an equal
/// report is ignored by rule (g)).
#[test]
fn an_equal_report_moves_no_a_and_rule_g_still_acts() {
    let acked = 2u32;
    let (mut r, f) = r_with_a(false, 160, acked);
    let block = sending_block(&r);
    assert!(block >= acked + 2, "premise: R's block {block} >= A + 2");
    let frame = r.fresh_resync(0, acked);
    let before = r.stored().hot.send_resync.acked;
    let got = r.recv(&frame);
    assert!(got.deliver.is_none());
    assert_eq!(
        got.frames,
        vec![f],
        "rule (g) acts on an equal report: served by F"
    );
    assert_eq!(
        r.stored().hot.send_resync.acked,
        before,
        "an equal report moves no acknowledgement position"
    );
}

/// M7S-4, R7-C7 item 3 as amended for M7S-4: the gate "holds for every
/// accepted RESYNC, not only the late one at block b; a reply rule never acts
/// on a report strictly older than one already acted on". R at epoch 0 with A
/// = 3; a fresh RESYNC above b (not late) reports block 1 of epoch 0, strictly
/// older than A, while R's block is at least 3, so the report alone would owe
/// rule (g). Nothing is released, A stays 3, and R's next send is its message
/// only. Kills the mutant that limits the gate to a late RESYNC (j = b), the
/// reading of the ruling's text before the amendment.
#[test]
fn a_fresh_resync_above_b_with_an_older_report_does_not_fire_rule_g() {
    let acked = 3u32;
    let report_block = 1u32;
    let (mut r, _) = r_with_a(false, 160, acked);
    let block = sending_block(&r);
    assert!(
        block >= report_block + 2,
        "premise: the report alone owes rule (g) at R's block {block}"
    );
    let state = r.stored();
    let b = state.hot.recv.current_block();
    let frame = r.fresh_resync(0, report_block);
    let got = r.recv(&frame);
    assert!(got.deliver.is_none());
    let after = r.stored();
    assert!(
        after.hot.recv_resync.opened > b,
        "premise: accepted, fresh, above b = {b}"
    );
    assert!(
        got.frames.is_empty(),
        "rule (g) does not act on a strictly older report: {:?}",
        got.frames.len()
    );
    assert_eq!(after.hot.send_resync.acked, acked, "A only rises");
    // D-BOOT (owner's ruling 2026-11-30): after its load R's user sends wait
    // for the acknowledgement of its boot statement, so R's next send is
    // that statement, at the poll; it leaves alone, without F.
    let polled = r
        .session
        .poll(&mut r.store, 0, &mut NoAudit, Some(&mut r.rng))
        .unwrap();
    assert_eq!(
        polled.frames.len(),
        1,
        "R's next send is its statement only"
    );
    assert_ne!(polled.frames[0][0], 0x05, "not a RESYNC");
}
