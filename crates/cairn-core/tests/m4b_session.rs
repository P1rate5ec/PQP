//! M4b session wiring, beyond the oracle: which chains survive an epoch
//! advance (R7-07 item 2), and what a frame dropped or halted under an ahead
//! chain changes (R7-08 (ii), R7-26 (i)). Keys are read from the stored
//! records, so every frame a test seals is one the peer could have sent.
#![forbid(unsafe_code)]

mod caps_support;

use cairn_core::session::{ChainRole, SessionState};
use cairn_core::{
    codec, resync_entry, seal_frame, CapsFailure, CoreError, EntryRef, FailureId, FullSeed,
    HaltCause, NoAudit, Plain, RatchetState, Released, ResyncFields, Role, Session, Skipped,
    MESHTASTIC,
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
        // before the first user message, as stored state; both sides state
        // the same profile, so the peer's fields are this side's own.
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

    /// Power loss, then the legacy `Session::reload`, which seals nothing
    /// (`load` seals a boot RESYNC, whose seal skips a block too).
    #[cfg(feature = "test-hooks")]
    fn power_loss(&mut self) {
        let blank = Store::format_keeping(MemMedium::new(8, 16), &mut self.rng).unwrap();
        let medium = std::mem::replace(&mut self.store, blank)
            .into_medium()
            .reboot();
        self.store = Store::boot(medium, &mut self.rng).unwrap().0;
        self.session = Session::reload(&self.store, 0, MESHTASTIC).unwrap();
    }

    fn recv(&mut self, frame: &[u8]) -> Result<Released, CoreError> {
        self.session
            .on_frame(&mut self.store, frame, 0, &mut NoAudit, Some(&mut self.rng))
    }

    fn take(&mut self, frames: &[Vec<u8>]) {
        for frame in frames {
            self.recv(frame).unwrap();
        }
    }

    fn stored(&self) -> SessionState {
        let (hot, cold) = self.store.load_session(0).unwrap();
        codec::decode_state(&hot, &cold).unwrap()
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

/// I proposes epoch 1 and R accepts; R holds epoch 0 current and 1 ahead.
fn stepped_to_one() -> (Side, Side) {
    let (mut i, mut r) = (Side::new(Role::I), Side::new(Role::R));
    let proposal = until_proposal(&mut i, &mut r);
    r.take(&proposal);
    assert_eq!(r.session.view().cs, 1);
    (i, r)
}

fn roles(state: &SessionState) -> Vec<(ChainRole, u32)> {
    let others = state.hot.others.iter();
    others.map(|o| (o.role, o.chain.epoch())).collect()
}

#[test]
fn a_chain_further_ahead_survives_an_epoch_advance() {
    let (mut i, mut r) = stepped_to_one();
    // R's frames under 1 make I switch; R proposes epoch 2. I's frames under
    // 1 do not reach R yet, so R holds two ahead chains.
    let first = r.send(b"r1");
    i.take(&first);
    let under_one = i.send(b"i under 1");
    let proposal = until_proposal(&mut r, &mut i);
    assert_eq!(
        roles(&r.stored()),
        [(ChainRole::Ahead, 1), (ChainRole::Ahead, 2)]
    );
    // I answers under 2 after accepting; R reads epoch 1 first.
    i.take(&proposal);
    let under_two = i.send(b"i under 2");
    r.take(&under_one);
    assert_eq!(r.stored().hot.recv.epoch(), 1);
    assert_eq!(
        roles(&r.stored()),
        [(ChainRole::Retained, 0), (ChainRole::Ahead, 2)]
    );
    assert_eq!(r.session.view().ratchet, Some(RatchetState::Proposing));
    r.take(&under_two);
    let view = r.session.view();
    assert_eq!((view.ratchet, view.cs), (Some(RatchetState::Wait), 2));
    assert_eq!(roles(&r.stored()), [(ChainRole::Retained, 1)]);
}

#[test]
fn a_resync_dropped_under_an_ahead_chain_raises_r_of_that_chain_only() {
    let (_, mut r) = stepped_to_one();
    let before = r.stored();
    let ahead = before.hot.others.first().unwrap();
    let (_, rsk) = ahead.resync.as_ref().unwrap();
    let fields = ResyncFields {
        epoch: 9, // not the epoch of the key it is sealed under: M-07
        block: 5,
        ack_epoch: 0,
        ack_block: 0,
        capped: false,
    };
    let frame = seal_frame(resync_entry(rsk, 5), &Plain::Resync(fields)).unwrap();
    assert!(matches!(
        r.recv(&frame),
        Err(CoreError::Reject(FailureId::M07))
    ));
    let after = r.stored();
    assert_eq!(after.hot.recv.epoch(), 0);
    assert_eq!(after.hot.recv_resync, before.hot.recv_resync);
    assert_eq!(roles(&after), roles(&before));
    let part = after.hot.others.first().unwrap().resync.as_ref().unwrap().0;
    assert_eq!((part.opened, part.kept), (5, 0));
    assert_eq!(after.hot.counters, before.hot.counters);
    assert!(matches!(
        r.recv(&frame),
        Err(CoreError::Reject(FailureId::M03))
    ));
}

#[test]
fn a_halt_under_an_ahead_chain_consumes_the_entry_and_nothing_else() {
    // I is Proposing; a DATA_RK under 1 with absorb = 1 and an empty queue is
    // Proposing/RX_P(c+1), whose Wait row fails its guard: R-02.
    let (mut i, _r) = stepped_to_one();
    let mut before = i.stored();
    let at = EntryRef { ahead: 0, index: 7 };
    let ahead = before.hot.others.first_mut().unwrap();
    let entry = ahead.chain.take(at, &mut Skipped::new()).unwrap();
    let (_, x) = x25519::keygen(&mut CheckedEntropy::new(SeqEntropy { next: 90 })).unwrap();
    let frame = seal_frame(
        entry,
        &Plain::DataRk {
            ratchet_pk: x,
            absorb: true,
            body: b"\x00never".to_vec(), // R7-C8: a user message (0x00)
        },
    )
    .unwrap();
    assert!(matches!(
        i.recv(&frame),
        Err(CoreError::HaltedBy(HaltCause::Table(FailureId::R02)))
    ));
    // The stored state is the one before, less the entry, plus Halted.
    before.hot.counters.halted = true;
    let want = codec::encode_state(&before).unwrap();
    let got = i.store.load_session(0).unwrap();
    assert_eq!(want.0.as_slice(), got.0.as_slice());
    assert_eq!(want.1.as_slice(), got.1.as_slice());
}

/// Line 589: after a boot the sender resumes at `(send_lease, 0)`, in the
/// epoch-0 chain and in a chain a step made. A tag depends on the entry only,
/// so a twin that did not lose power gives the tag of entry (1, 0).
#[cfg(feature = "test-hooks")]
#[test]
fn reload_resumes_at_the_leased_block_in_every_epoch() {
    for stepped in [false, true] {
        let pair = || match stepped {
            false => Side::new(Role::R),
            true => stepped_to_one().1,
        };
        let (mut side, mut twin) = (pair(), pair());
        let mut tags = Vec::new();
        while tags.len() < 33 {
            tags.push(twin.send(b"body").last().unwrap()[1..5].to_vec());
        }
        for tag in &tags[..3] {
            assert_eq!(side.send(b"body").last().unwrap()[1..5], tag[..]);
        }
        let lease = side.stored().hot.send.send_lease();
        assert_eq!(lease, 1, "stepped {stepped}");
        side.power_loss();
        let after = side
            .session
            .send(&mut side.store, b"after", &mut NoAudit, Some(&mut side.rng))
            .unwrap();
        assert_eq!(after[1..5], tags[32], "stepped {stepped}: entry (1, 0)");
    }
}

/// The same through `Session::load`, the path `Node` uses (M7): the boot
/// RESYNC announces the leased block and the next message is its entry 0.
#[test]
fn load_resumes_at_the_leased_block_in_every_epoch() {
    for stepped in [false, true] {
        let pair = || match stepped {
            false => Side::new(Role::R),
            true => stepped_to_one().1,
        };
        // D-BOOT (owner's ruling 2026-11-30): the rebooted side needs its peer to
        // acknowledge the boot's statement before it may send; so it has a real peer.
        let (mut side, mut peer) = match stepped {
            false => (Side::new(Role::R), Side::new(Role::I)),
            true => {
                let (i, r) = stepped_to_one();
                (r, i)
            }
        };
        let mut twin = pair();
        let mut tags = Vec::new();
        while tags.len() < 33 {
            tags.push(twin.send(b"body").last().unwrap()[1..5].to_vec());
        }
        for tag in &tags[..3] {
            let frames = side.send(b"body");
            assert_eq!(frames.last().unwrap()[1..5], tag[..]);
            peer.take(&frames);
        }
        assert_eq!(side.stored().hot.send.send_lease(), 1, "stepped {stepped}");
        let blank = Store::format_keeping(MemMedium::new(8, 16), &mut side.rng).unwrap();
        let medium = std::mem::replace(&mut side.store, blank)
            .into_medium()
            .reboot();
        side.store = Store::boot(medium, &mut side.rng).unwrap().0;
        let (session, released) = Session::load(
            &mut side.store,
            0,
            MESHTASTIC,
            false,
            &mut NoAudit,
            Some(&mut side.rng),
        )
        .unwrap();
        side.session = session;
        assert_eq!(released.frames.len(), 1, "stepped {stepped}");
        assert_eq!(released.frames[0][0], 0x05, "stepped {stepped}");
        assert_eq!(side.stored().hot.send.send_lease(), 2, "stepped {stepped}");
        // D-BOOT (owner's ruling 2026-11-30): the send is refused (K-09) until the
        // peer acknowledges the boot's statement; the refusal writes nothing.
        let before = side.stored();
        assert!(matches!(
            side.session.send_message(
                &mut side.store,
                b"after",
                0,
                &mut NoAudit,
                Some(&mut side.rng)
            ),
            Err(CoreError::Capability(CapsFailure::K09))
        ));
        assert_eq!(
            side.stored().hot.send.send_lease(),
            before.hot.send.send_lease()
        );
        // The boot RESYNC, the statement and the peer's answer carried both ways.
        peer.take(&released.frames);
        let stated = side
            .session
            .poll(&mut side.store, 0, &mut NoAudit, Some(&mut side.rng))
            .unwrap()
            .frames;
        // D-BOOT (owner's ruling 2026-11-30): the boot's statement now takes entry (1, 0)
        // of the leased block; the message after the gate opens is the next entry.
        assert_eq!(stated[0][1..5], tags[32], "stepped {stepped}: entry (1, 0)");
        peer.take(&stated);
        let answer = peer
            .session
            .poll(&mut peer.store, 0, &mut NoAudit, Some(&mut peer.rng))
            .unwrap()
            .frames;
        side.take(&answer);
        let after = side.send(b"after");
        assert_eq!(after.len(), 1, "stepped {stepped}");
        assert_ne!(after[0][1..5], tags[32], "stepped {stepped}: entry (1, 1)");
        peer.take(&after);
    }
}
