//! Remote single-use invitations (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` section 11, AI-drafted
//! 2026-11-30): the token, the inviter's record, the attempt counter that
//! commits before it answers, single use committed before the session, expiry.
//! Unit S1-REST; AI-written, no human review.
//!
//! **Experimental: do not rely on this for safety.** The secret is bound into
//! the pairing root as the optical secret `os` through the existing pairing
//! interface (`PairStart` in optical mode), so the core is not changed; the
//! root does not tell a remote pairing from an in-person one (draft 11.1,
//! "Open gap"). How pairing flights travel between remote devices is not built.
//! With the feature `pairing`, [`InviteGate`] wires single use to the node's
//! pairing commit (the core's `PairingSaveGate`).

use crate::layer::{Draw32, Region, RegionError};
use crate::wire::Reader;
use alloc::vec::Vec;
use cairn_primitives::SecretBytes;
use zeroize::Zeroize;

/// Token and record version (draft 11.2).
const VERSION: u8 = 0x01;
/// The token (draft 11.2: "Total: 53").
pub const TOKEN_LEN: usize = 53;
/// The inviter's record (draft 11.2: "Total: 56").
pub const RECORD_LEN: usize = 56;
/// Default attempt limit (draft 11.1, Decision (v0.4 draft)).
pub const DEFAULT_MAX_ATTEMPTS: u8 = 3;

/// The token handed to the invitee (draft 11.2).
#[derive(Debug)]
pub struct InviteToken {
    pub id: [u8; 16],
    /// The optical secret `os` of the pairing.
    pub secret: SecretBytes<32>,
    pub not_after: u32,
}

impl InviteToken {
    /// The token's bytes. They hold the secret: the caller wipes them.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TOKEN_LEN);
        out.push(VERSION);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(self.secret.expose());
        out.extend_from_slice(&self.not_after.to_be_bytes());
        out
    }

    /// # Errors
    /// `I06` for anything that is not exactly the frame.
    pub fn parse(bytes: &[u8]) -> Result<InviteToken, InviteError> {
        let mut r = Reader::new(bytes);
        let parsed = (|| {
            if r.u8()? != VERSION {
                return Err(crate::wire::Malformed);
            }
            let id = r.array()?;
            let mut raw: [u8; 32] = r.array()?;
            let secret = SecretBytes::new(raw);
            raw.zeroize();
            let not_after = r.u32()?;
            r.finished()?;
            Ok((id, secret, not_after))
        })();
        let (id, secret, not_after) = parsed.map_err(|_| InviteError::I06)?;
        if not_after == 0 {
            return Err(InviteError::I06);
        }
        Ok(InviteToken {
            id,
            secret,
            not_after,
        })
    }
}

/// The invitation's state (draft 11.2 record `state`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InviteState {
    Open = 0x01,
    Used = 0x02,
    Exhausted = 0x03,
    Expired = 0x04,
}

/// The rows of draft 11.4, and the region's own outcomes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InviteError {
    /// Another invitation's id.
    I01,
    /// Used.
    I02,
    /// Past `not_after`.
    I03,
    /// `attempts` reached `max_attempts`.
    I04,
    /// The inviter's commit was refused: nothing given.
    I05,
    /// Not exactly the frame.
    I06,
    /// Power was lost in a commit: stop; boot again from the region.
    PowerLost,
    /// The checked source refused a draw.
    Draw,
    /// `consume` or `fail_attempt` with no attempt in progress in this boot.
    NoAttempt,
}

/// The inviter's invitation (draft 11.1).
#[derive(Debug)]
pub struct Invitation {
    id: [u8; 16],
    state: InviteState,
    attempts: u8,
    max_attempts: u8,
    not_after: u32,
    /// `Some` exactly while `Open`.
    secret: Option<SecretBytes<32>>,
    /// RAM: an attempt was counted and handed its secret in this boot.
    in_attempt: bool,
}

impl Invitation {
    /// Draws the id and the secret, commits the record, and only then returns
    /// the token (draft 11.1, Issue).
    ///
    /// # Errors
    /// `Draw`; `I06` for `max_attempts` 0 or a `not_after` of 0; `I05` or
    /// `PowerLost` from the commit (no token is returned).
    pub fn issue(
        draw: &mut dyn Draw32,
        region: &mut dyn Region,
        now: u32,
        lifetime_s: u32,
        max_attempts: u8,
    ) -> Result<(Invitation, InviteToken), InviteError> {
        let not_after = now.saturating_add(lifetime_s);
        if max_attempts == 0 || not_after == 0 {
            return Err(InviteError::I06);
        }
        let id_draw = draw.draw32().ok_or(InviteError::Draw)?;
        let secret = draw.draw32().ok_or(InviteError::Draw)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(id_draw.expose().get(..16).ok_or(InviteError::Draw)?);
        let inv = Invitation {
            id,
            state: InviteState::Open,
            attempts: 0,
            max_attempts,
            not_after,
            secret: Some(SecretBytes::new(*secret.expose())),
            in_attempt: false,
        };
        commit(region, &inv)?;
        Ok((
            inv,
            InviteToken {
                id,
                secret,
                not_after,
            },
        ))
    }

    /// The invitation from its record after a boot. No attempt is in progress.
    ///
    /// # Errors
    /// `I06` for a record that is not exactly the frame (fail closed: refused,
    /// never reset).
    pub fn boot(record: &[u8]) -> Result<Invitation, InviteError> {
        let mut r = Reader::new(record);
        let parsed = (|| {
            if r.u8()? != VERSION {
                return Err(crate::wire::Malformed);
            }
            let id: [u8; 16] = r.array()?;
            let state = r.u8()?;
            let attempts = r.u8()?;
            let max_attempts = r.u8()?;
            let not_after = r.u32()?;
            let mut raw: [u8; 32] = r.array()?;
            let secret = SecretBytes::new(raw);
            let zero = raw.iter().all(|b| *b == 0);
            raw.zeroize();
            r.finished()?;
            Ok((id, state, attempts, max_attempts, not_after, secret, zero))
        })();
        let (id, state, attempts, max_attempts, not_after, secret, zero) =
            parsed.map_err(|_| InviteError::I06)?;
        let state = match state {
            0x01 => InviteState::Open,
            0x02 => InviteState::Used,
            0x03 => InviteState::Exhausted,
            0x04 => InviteState::Expired,
            _ => return Err(InviteError::I06),
        };
        let open = state == InviteState::Open;
        if max_attempts == 0 || not_after == 0 || (!open && !zero) || attempts > max_attempts {
            return Err(InviteError::I06);
        }
        Ok(Invitation {
            id,
            state,
            attempts,
            max_attempts,
            not_after,
            secret: open.then_some(secret),
            in_attempt: false,
        })
    }

    #[must_use]
    pub fn state(&self) -> InviteState {
        self.state
    }

    #[must_use]
    pub fn attempts(&self) -> u8 {
        self.attempts
    }

    /// One pairing attempt that names `id` (draft 11.1, An attempt): the checks
    /// in their order, then `attempts` + 1 committed, then the secret, to be
    /// given to the pairing as the optical secret `os` (`PairStart` in optical
    /// mode).
    ///
    /// # Errors
    /// `I01` to `I05`, or `PowerLost`; nothing is given with an error.
    pub fn begin_attempt(
        &mut self,
        region: &mut dyn Region,
        id: &[u8; 16],
        now: u32,
    ) -> Result<SecretBytes<32>, InviteError> {
        if SecretBytes::new(self.id) != SecretBytes::new(*id) {
            return Err(InviteError::I01);
        }
        match self.state {
            InviteState::Used => return Err(InviteError::I02),
            InviteState::Expired => return Err(InviteError::I03),
            InviteState::Exhausted => return Err(InviteError::I04),
            InviteState::Open => {}
        }
        if now > self.not_after {
            // Erase and commit; refuse whatever the commit does.
            let _ = self.close(region, InviteState::Expired);
            return Err(InviteError::I03);
        }
        if self.attempts >= self.max_attempts {
            let _ = self.close(region, InviteState::Exhausted);
            return Err(InviteError::I04);
        }
        let secret = self.secret.as_ref().ok_or(InviteError::I04)?;
        let out = SecretBytes::new(*secret.expose());
        let mut next = self.copy();
        next.attempts = self.attempts.saturating_add(1);
        commit(region, &next)?;
        self.attempts = next.attempts;
        self.in_attempt = true;
        Ok(out)
    }

    /// The pairing's key confirmation succeeded: commit `Used` with the secret
    /// erased, before the new session is committed (draft 11.1, Single use).
    ///
    /// # Errors
    /// `NoAttempt`; `I05` or `PowerLost`: then the pairing must not complete.
    pub fn consume(&mut self, region: &mut dyn Region) -> Result<(), InviteError> {
        if !self.in_attempt || self.state != InviteState::Open {
            return Err(InviteError::NoAttempt);
        }
        self.close(region, InviteState::Used)?;
        self.in_attempt = false;
        Ok(())
    }

    /// The attempt failed. It stays counted; at the limit the secret is erased
    /// and the record committed `Exhausted`.
    ///
    /// # Errors
    /// `NoAttempt`; `I05` or `PowerLost` from the commit at the limit.
    pub fn fail_attempt(&mut self, region: &mut dyn Region) -> Result<(), InviteError> {
        if !self.in_attempt {
            return Err(InviteError::NoAttempt);
        }
        self.in_attempt = false;
        if self.attempts >= self.max_attempts && self.state == InviteState::Open {
            self.close(region, InviteState::Exhausted)?;
        }
        Ok(())
    }

    /// Commits a final state with the secret erased, then applies it.
    fn close(&mut self, region: &mut dyn Region, state: InviteState) -> Result<(), InviteError> {
        let mut next = self.copy();
        next.state = state;
        next.secret = None;
        commit(region, &next)?;
        self.state = state;
        self.secret = None;
        Ok(())
    }

    fn copy(&self) -> Invitation {
        Invitation {
            id: self.id,
            state: self.state,
            attempts: self.attempts,
            max_attempts: self.max_attempts,
            not_after: self.not_after,
            secret: self.secret.as_ref().map(|s| SecretBytes::new(*s.expose())),
            in_attempt: self.in_attempt,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_LEN);
        out.push(VERSION);
        out.extend_from_slice(&self.id);
        out.push(self.state as u8);
        out.push(self.attempts);
        out.push(self.max_attempts);
        out.extend_from_slice(&self.not_after.to_be_bytes());
        match &self.secret {
            Some(s) => out.extend_from_slice(s.expose()),
            None => out.extend_from_slice(&[0; 32]),
        }
        out
    }
}

fn commit(region: &mut dyn Region, inv: &Invitation) -> Result<(), InviteError> {
    let mut bytes = inv.encode();
    let result = region.commit(&bytes);
    bytes.zeroize();
    result.map_err(|e| match e {
        RegionError::Refused => InviteError::I05,
        RegionError::PowerLost => InviteError::PowerLost,
    })
}

/// The existing pairing start (v0.3 §6, `PAIR_START`) for a remote pairing
/// through an invitation (draft 11.1): optical mode, with the invitation
/// secret as the optical secret `os`, so the secret is a component of `RK0`.
/// Both sides use it: the inviter with the secret `begin_attempt` gave, the
/// invitee with its token's. No core change; the mode byte stays the optical
/// one (draft 11.1, "Open gap").
#[must_use]
pub fn pair_start(
    os: SecretBytes<32>,
    phone_entropy: SecretBytes<32>,
) -> cairn_core::controller::PairStart {
    cairn_core::controller::PairStart {
        mode: cairn_core::controller::Mode::Optical,
        os,
        phone_entropy,
    }
}

/// The invitation as the node's pairing save gate (draft 11.1 "Single use";
/// arm it with `Node::set_pairing_save_gate` before the pairing that names
/// the invitation, after [`Invitation::begin_attempt`]). Asked before the
/// node commits the new session, it commits the invitation `Used` with its
/// secret erased ([`Invitation::consume`]) and lets the save go on only if
/// that commit returned. Any error (no attempt, already used, I-05, a power
/// loss, a handle already borrowed) refuses the save: the pairing must not
/// complete. AI-written, no human review.
#[cfg(feature = "pairing")]
pub struct InviteGate<R: Region> {
    invitation: alloc::rc::Rc<core::cell::RefCell<Invitation>>,
    region: alloc::rc::Rc<core::cell::RefCell<R>>,
}

#[cfg(feature = "pairing")]
impl<R: Region> InviteGate<R> {
    /// A gate over the platform's shared invitation and its region.
    #[must_use]
    pub fn new(
        invitation: alloc::rc::Rc<core::cell::RefCell<Invitation>>,
        region: alloc::rc::Rc<core::cell::RefCell<R>>,
    ) -> Self {
        InviteGate { invitation, region }
    }
}

#[cfg(feature = "pairing")]
impl<R: Region> cairn_core::node::PairingSaveGate for InviteGate<R> {
    fn before_save(&mut self, _peer: &cairn_core::Fingerprint) -> bool {
        let (Ok(mut invitation), Ok(mut region)) = (
            self.invitation.try_borrow_mut(),
            self.region.try_borrow_mut(),
        ) else {
            return false;
        };
        invitation.consume(&mut *region).is_ok()
    }
}
