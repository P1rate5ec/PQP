//! Tests that kill the mutants `make mutants GROUP=ratchet` found surviving in
//! the §9 ratchet machine (unit "B", 2026-12-11). AI-written, no human review.
//! Rows: `docs/spec/cairn-wire-v0.3.md` §9.2 (SHA-256
//! `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`) and the
//! rulings the machine cites (ruling 11: an impossible stored state is S-02).

use cairn_core::error::{CoreError, FailureId, HaltCause};
use cairn_core::ratchet::{
    on_event, AbsorbQueue, OwnSecret, RatchetCold, RatchetCtx, RatchetEffect, RatchetEvent,
    RatchetOutcome, RatchetState, RefuseReason,
};
use cairn_core::Role;
use cairn_primitives::{CheckedEntropy, Entropy, PrimError, SecretBytes};

struct NoDraw;
impl Entropy for NoDraw {
    fn fill(&mut self, _out: &mut [u8]) -> Result<(), PrimError> {
        Err(PrimError::Entropy)
    }
}

fn own() -> Option<OwnSecret> {
    Some(OwnSecret {
        x: SecretBytes::new([3; 32]),
        public: [4; 32],
        absorb: false,
    })
}

fn cold(
    state: RatchetState,
    cs: u32,
    own: Option<OwnSecret>,
    peer: Option<[u8; 32]>,
) -> RatchetCold {
    RatchetCold {
        state,
        cs,
        rk: SecretBytes::new([1; 32]),
        peer_x: peer,
        peer_absorb: false,
        own,
    }
}

fn ev(
    st: &RatchetCold,
    role: Role,
    e: RatchetEvent<'_>,
    limit: bool,
) -> Result<RatchetOutcome, CoreError> {
    let ctx = RatchetCtx {
        limit,
        frames_in_epoch: 0,
        rng_ok: true,
    };
    on_event::<NoDraw>(
        st,
        &AbsorbQueue::new(),
        &ctx,
        role,
        &[0xA1; 32],
        &[0xB2; 32],
        &[0xC3; 32],
        e,
        None::<&mut CheckedEntropy<NoDraw>>,
    )
}

const DAMAGED: CoreError = CoreError::Reject(FailureId::S02);

fn rx(epoch: u32) -> RatchetEvent<'static> {
    RatchetEvent::RxData { epoch }
}

fn halted_r01(out: &Result<RatchetOutcome, CoreError>) -> bool {
    matches!(out, Ok(o) if matches!(o.effects.as_slice(), [RatchetEffect::Halt(HaltCause::Table(FailureId::R01))]))
}

// ---- AbsorbQueue (machine.rs:31, 54, 58) ------------------------------------------

#[test]
fn mut_ratchet_absorb_queue_confirm_and_is_empty() {
    let mut q = AbsorbQueue::new();
    assert!(q.is_empty());
    q.push(5, SecretBytes::new([9; 32]), false).unwrap();
    assert!(!q.is_empty());
    q.confirm(6);
    assert!(!q.oldest_confirmed(), "another epoch confirms nothing");
    q.confirm(5);
    assert!(q.oldest_confirmed());
}

// ---- ruling 11: the fields each state reads (machine.rs:176-178) -------------------

#[test]
fn mut_ratchet_state_validity_per_row() {
    let peer = Some([7u8; 32]);
    // cs = 0: I holds the turn (line 701).
    // Wait is the other party's turn.
    assert_eq!(
        ev(
            &cold(RatchetState::Wait, 0, own(), None),
            Role::I,
            rx(0),
            false
        )
        .err(),
        Some(DAMAGED)
    );
    assert!(ev(
        &cold(RatchetState::Wait, 0, own(), None),
        Role::R,
        rx(0),
        false
    )
    .is_ok());
    // Turn is one's own turn.
    assert_eq!(
        ev(
            &cold(RatchetState::Turn, 0, None, peer),
            Role::R,
            rx(0),
            false
        )
        .err(),
        Some(DAMAGED)
    );
    assert!(ev(
        &cold(RatchetState::Turn, 0, None, peer),
        Role::I,
        rx(0),
        false
    )
    .is_ok());
    // Proposing needs the turn, own and peer_x.
    assert_eq!(
        ev(
            &cold(RatchetState::Proposing, 0, own(), peer),
            Role::R,
            rx(0),
            false
        )
        .err(),
        Some(DAMAGED)
    );
    assert_eq!(
        ev(
            &cold(RatchetState::Proposing, 0, None, peer),
            Role::I,
            rx(0),
            false
        )
        .err(),
        Some(DAMAGED)
    );
    assert!(ev(
        &cold(RatchetState::Proposing, 0, own(), peer),
        Role::I,
        rx(0),
        false
    )
    .is_ok());
}

// ---- RxProposal rows (machine.rs:206, 209, 215) ---------------------------------

#[test]
fn mut_ratchet_proposal_rows_that_halt_r01() {
    let x = [7u8; 32];
    let other = [8u8; 32];
    // R waits at cs = 2 (I holds even turns).
    let wait = cold(RatchetState::Wait, 2, own(), None);
    let prev = RatchetEvent::RxProposal {
        epoch: 1,
        x: &x,
        absorb: false,
    };
    assert!(
        halted_r01(&ev(&wait, Role::R, prev, false)),
        "Wait, previous epoch"
    );
    // Turn at cs = 2 (I), a proposal under the same epoch halts.
    let turn = cold(RatchetState::Turn, 2, None, Some(x));
    let same = RatchetEvent::RxProposal {
        epoch: 2,
        x: &x,
        absorb: false,
    };
    assert!(
        halted_r01(&ev(&turn, Role::I, same, false)),
        "Turn, same epoch"
    );
    // The echo of the accepted proposal is delivered only if x and absorb match.
    let echo = RatchetEvent::RxProposal {
        epoch: 1,
        x: &x,
        absorb: false,
    };
    let out = ev(&turn, Role::I, echo, false).unwrap();
    assert!(matches!(out.effects.as_slice(), [RatchetEffect::Deliver]));
    let flipped = RatchetEvent::RxProposal {
        epoch: 1,
        x: &x,
        absorb: true,
    };
    assert!(
        halted_r01(&ev(&turn, Role::I, flipped, false)),
        "absorb differs"
    );
    let changed = RatchetEvent::RxProposal {
        epoch: 1,
        x: &other,
        absorb: false,
    };
    assert!(halted_r01(&ev(&turn, Role::I, changed, false)), "x differs");
}

// ---- SEND in Wait at LIMIT (machine.rs:234) ---------------------------------------

#[test]
fn mut_ratchet_wait_at_limit_refuses() {
    let wait = cold(RatchetState::Wait, 0, own(), None);
    let out = ev(&wait, Role::R, RatchetEvent::Send, true).unwrap();
    assert!(matches!(
        out.effects.as_slice(),
        [RatchetEffect::Refuse(RefuseReason::WaitingForPeer)]
    ));
    let out = ev(&wait, Role::R, RatchetEvent::Send, false).unwrap();
    assert!(matches!(out.effects.as_slice(), [RatchetEffect::SendData]));
}
