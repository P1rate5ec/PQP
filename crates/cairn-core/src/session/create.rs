//! Creating a session (§8 Session creation, §9.1 epoch 0, §10.1; plan
//! 2026-11-21, 1.6.4): the epoch-0 state of `establish_full` and its one
//! creation commit. The commit itself is in `session/commit.rs` (D-1).

use alloc::boxed::Box;
use core::mem;

use cairn_primitives::{hkdf_expand_sha256, CheckedEntropy, Entropy, SecretBytes};
use cairn_store::{Medium, SessionStatus, Store, StoreError};
use zeroize::Zeroize;

use super::commit::{self, CreateHow};
use super::state::{FullSeed, SessionState};
use super::{place, Session};
use crate::caps::CapsState;
use crate::chain::{RecvChain, SendChain};
use crate::codec;
use crate::error::CoreError;
use crate::labels::{
    LABEL_CHAIN_I2R, LABEL_CHAIN_R2I, LABEL_RATCHET_ROOT, LABEL_RESYNC_I2R, LABEL_RESYNC_R2I,
};
use crate::profile::Profile;
use crate::ratchet::{OwnSecret, RatchetCold, RatchetState};
use crate::rekey::Rekey;
use crate::resync::SendResync;
use crate::{Fingerprint, Role};

/// How a new session's records enter the store.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(not(feature = "pairing"), allow(dead_code))]
pub(crate) enum CreateAs {
    /// No row lists the peer (`Store::create_session`).
    Fresh,
    /// R, replacing: a Pending row beside the old one, which stays until
    /// promotion (`Store::create_pending_beside`).
    Beside,
    /// I, replacing at Done: the old row at this index goes in the same
    /// global commit (`Store::create_replacing`).
    Replacing(u8),
}

/// The resync part of a new sending chain (G1: a, F, m = 0, A = 0).
pub(super) fn fresh_send_resync() -> SendResync {
    SendResync {
        announced: 0,
        last: None,
        sealed_since: false,
        acked: 0,
    }
}

/// What a constructor knows of the new session besides its keys.
pub(super) struct Origin {
    pub(super) role: Role,
    pub(super) th: [u8; 32],
    pub(super) fp_i: Fingerprint,
    pub(super) fp_r: Fingerprint,
}

/// The epoch-0 ratchet's X25519 values (§9.1). `x_0` is R's, and is moved out
/// of its place, which is left zero.
pub(super) struct FirstX<'a> {
    pub(super) public: [u8; 32],
    pub(super) secret: Option<&'a mut SecretBytes<32>>,
}

/// The epoch-0 state of a new session, built in its box (`session/place.rs`):
/// both chains at (0, 0), both resync parts empty, nothing else held (§9.1,
/// 1.1). `S_0` and `B_init` are read where they lie and never moved. Without
/// `first` the session has no ratchet, without `b_init` no Braid (1.9).
pub(super) fn establish_state(
    origin: &Origin,
    s0: &SecretBytes<32>,
    first: Option<FirstX<'_>>,
    b_init: Option<&SecretBytes<32>>,
) -> Result<Box<SessionState>, CoreError> {
    let mut state = place::fresh();
    let role = origin.role;
    let (send, recv, send_rsk, recv_rsk) = match role {
        Role::I => (
            LABEL_CHAIN_I2R,
            LABEL_CHAIN_R2I,
            LABEL_RESYNC_I2R,
            LABEL_RESYNC_R2I,
        ),
        Role::R => (
            LABEL_CHAIN_R2I,
            LABEL_CHAIN_I2R,
            LABEL_RESYNC_R2I,
            LABEL_RESYNC_I2R,
        ),
    };
    let hot = &mut state.hot;
    hot.send = SendChain::new(0, expand_label(s0, send)?);
    hot.send_rsk = expand_label(s0, send_rsk)?;
    hot.recv = RecvChain::new(0, expand_label(s0, recv)?)?;
    hot.recv_rsk = expand_label(s0, recv_rsk)?;
    let cold = &mut state.cold;
    cold.role = role;
    cold.th = origin.th;
    cold.fp_i = origin.fp_i;
    cold.fp_r = origin.fp_r;
    match (cold.ratchet.as_mut(), first) {
        (Some(ratchet), Some(first)) => {
            ratchet.rk = expand_label(s0, LABEL_RATCHET_ROOT)?;
            establish_ratchet(ratchet, role, first);
        }
        _ => cold.ratchet = None,
    }
    // M5-WIRE: the C1a rekey at epoch 1 (draft §6 "Initial state"): I in
    // Idle(1), R in AwaitEk(1), each with A(1). `B_init` is read where it
    // lies; the copy `Rekey::init` consumes is wiped when dropped.
    let rekey = match b_init {
        Some(b_init) => Some(
            Rekey::init(role, SecretBytes::new(*b_init.expose()))
                .map_err(|_| CoreError::Reject(crate::error::FailureId::S02))?,
        ),
        None => None,
    };
    place::put(&mut cold.braid, rekey);
    Ok(state)
}

/// The epoch-0 ratchet of §9.1: I holds the turn at c = 0 with the peer's
/// `X_0`; R waits holding its own `x_0`.
fn establish_ratchet(ratchet: &mut RatchetCold, role: Role, first: FirstX<'_>) {
    match role {
        Role::I => {
            ratchet.state = RatchetState::Turn;
            ratchet.peer_x = Some(first.public);
        }
        Role::R => {
            ratchet.state = RatchetState::Wait;
            if let Some(x) = first.secret {
                let own = ratchet.own.insert(OwnSecret {
                    x: place::zero(),
                    public: first.public,
                    absorb: false,
                });
                mem::swap(&mut own.x, x);
            }
        }
    }
}

impl FullSeed {
    /// A seed of zero secrets in its box, every byte of them written.
    pub(crate) fn blank_box(
        role: Role,
        th: [u8; 32],
        fp_i: Fingerprint,
        fp_r: Fingerprint,
    ) -> Box<Self> {
        Box::new(Self {
            role,
            s0: place::zero(),
            th,
            fp_i,
            fp_r,
            x0_public: [0; 32],
            x0_secret: Some(place::zero()),
            b_init: place::zero(),
        })
    }

    /// This seed in a box, its secrets moved out of their places, which are
    /// left zero. From here on only the box moves.
    pub(crate) fn into_box(mut self) -> Box<Self> {
        let mut out = Self::blank_box(self.role, self.th, self.fp_i, self.fp_r);
        out.x0_public = self.x0_public;
        out.take_secrets(&mut self.s0, self.x0_secret.as_mut(), &mut self.b_init);
        out
    }

    /// The three secrets out of their places into a [`FullSeed::blank_box`].
    pub(crate) fn take_secrets(
        &mut self,
        s0: &mut SecretBytes<32>,
        x0: Option<&mut SecretBytes<32>>,
        b_init: &mut SecretBytes<32>,
    ) {
        mem::swap(&mut self.s0, s0);
        mem::swap(&mut self.b_init, b_init);
        match (self.x0_secret.as_mut(), x0) {
            (Some(place), Some(x0)) => mem::swap(place, x0),
            _ => self.x0_secret = None,
        }
    }
}

impl Session {
    /// A session with the epoch-0 ratchet and the Braid at epoch 1 (§9.1,
    /// §10.1), Paired, committed before it returns. `B_init` is consumed by the
    /// authenticator and never stored (line 780).
    #[allow(clippy::too_many_arguments)]
    pub fn establish_full<M: Medium, E: Entropy>(
        store: &mut Store<M>,
        index: u8,
        peer: Fingerprint,
        seed: FullSeed,
        profile: Profile,
        _busy_mesh: bool,
        rng: &mut CheckedEntropy<E>,
    ) -> Result<Session, CoreError> {
        let create = CreateHow {
            index,
            peer,
            status: SessionStatus::Paired,
            how: CreateAs::Fresh,
        };
        Self::establish_full_as(store, create, seed.into_box(), profile, false, rng)
    }

    /// [`Session::establish_full`] saving the session as `create` says (§6.4:
    /// R saves Pending, I saves Paired; "Re-keying in person"). On any error
    /// no session is returned, the secrets of `seed` are wiped where they lie,
    /// and the store keeps what its creation rule leaves (§8, P-15).
    ///
    /// # Errors
    /// `Store(Parse)` for a seed of R without `x_0` and for a status that is
    /// not Pending or Paired, with nothing written; the store's error
    /// otherwise.
    pub(crate) fn establish_full_as<M: Medium, E: Entropy>(
        store: &mut Store<M>,
        create: CreateHow,
        mut seed: Box<FullSeed>,
        profile: Profile,
        mailbox: bool,
        rng: &mut CheckedEntropy<E>,
    ) -> Result<Session, CoreError> {
        // R waits holding x_0 (§9.1); without it the session cannot step.
        if seed.role == Role::R && seed.x0_secret.is_none() {
            return Err(CoreError::Store(StoreError::Parse));
        }
        let origin = Origin {
            role: seed.role,
            th: seed.th,
            fp_i: seed.fp_i,
            fp_r: seed.fp_r,
        };
        let FullSeed {
            s0,
            x0_public,
            x0_secret,
            b_init,
            ..
        } = &mut *seed;
        let first = FirstX {
            public: *x0_public,
            secret: x0_secret.as_mut(),
        };
        let mut state = establish_state(&origin, s0, Some(first), Some(b_init))?;
        // R7-C8 (draft §7.8.5 "Creation"): generation 1 for this profile.
        // Internet-slice draft §1.2: with feature bit 0 for a mailbox node.
        state.hot.counters.caps = CapsState::fresh(&profile);
        state.hot.counters.caps.own = state.hot.counters.caps.own.with_mailbox_control(mailbox);
        // §9.1, line 780: S_0 and B_init are erased where they lie.
        drop(seed);
        let mut session = Self::establish_records(store, create, state, profile, rng)?;
        session.set_mailbox_control(mailbox);
        Ok(session)
    }

    /// Commit the creation of `state` (§8 Session creation) and return the
    /// session around it.
    pub(super) fn establish_records<M: Medium, E: Entropy>(
        store: &mut Store<M>,
        create: CreateHow,
        state: Box<SessionState>,
        profile: Profile,
        rng: &mut CheckedEntropy<E>,
    ) -> Result<Self, CoreError> {
        if !matches!(
            create.status,
            SessionStatus::Pending | SessionStatus::Paired
        ) {
            return Err(CoreError::Store(StoreError::Parse));
        }
        let (hot, cold) = codec::encode_state(&state)?;
        commit::create_records(store, &create, &hot, &cold, rng)?;
        Ok(Self::from_state(
            state,
            profile,
            create.index,
            create.status,
            create.peer,
        ))
    }
}

fn expand_label(secret: &SecretBytes<32>, label: &str) -> Result<SecretBytes<32>, CoreError> {
    let mut out = [0u8; 32];
    hkdf_expand_sha256(secret, label.as_bytes(), &mut out).map_err(CoreError::Prim)?;
    let key = SecretBytes::new(out);
    out.zeroize();
    Ok(key)
}
