//! Version-3 cold record (plan 2026-11-21, 1.1, 1.3; M5-WIRE).
//!
//! Byte order: version, role, `th`, `fp_I`, `fp_R`; the ratchet (state, `cs`,
//! `RK`, peer's X with its absorb flag, own secret); the absorb queue; the
//! post-quantum rekey (present flag, then a u16 big-endian length and the
//! C1a cold record of draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §6).
//!
//! Version 3 since M5-WIRE (2026-11-30): the C1a record replaced the v0.3
//! Braid slots of version 2 (AI council ruling of 2026-11-30, C1a adopted).
//! There is no migration: a version-2 record is refused as S-02 (session
//! lost), never read as version 3.
//!
//! A session made by the legacy constructors has no ratchet (1.9): its state
//! byte is `RATCHET_NONE` and nothing of the ratchet follows (plan decision,
//! recorded in decisions.md). `RatchetState::Halted` has no code: the halt is
//! the hot flag (R7-26), so the encoder refuses it.

use alloc::vec::Vec;
use zeroize::Zeroizing;

use super::hot::Len;
use super::{In, Out, COLD_VERSION};
use crate::error::{CoreError, FailureId};
use crate::ratchet::{AbsorbQueue, OwnSecret, RatchetCold, RatchetState};
use crate::rekey::Rekey;
use crate::session::ColdState;
use crate::Role;

const S02: CoreError = CoreError::Reject(FailureId::S02);

/// The ratchet state byte of a legacy session without a ratchet.
const RATCHET_NONE: u8 = 0;
/// Queue entry: Braid epoch (u64), key, confirmed.
const QUEUED_WIRE: usize = 8 + 32 + 1;

fn ratchet_code(state: RatchetState) -> Result<u8, CoreError> {
    match state {
        RatchetState::Wait => Ok(1),
        RatchetState::Turn => Ok(2),
        RatchetState::Proposing => Ok(3),
        RatchetState::Halted => Err(S02),
    }
}

fn size(st: &ColdState, rekey: Option<&[u8]>) -> usize {
    let mut size = Len(1 + 1 + 32 * 3 + 1);
    if let Some(r) = &st.ratchet {
        size = size.add(4 + 32 + 1 + 1 + 1);
        if r.peer_x.is_some() {
            size = size.add(32);
        }
        if r.own.is_some() {
            size = size.add(32 + 32 + 1);
        }
    }
    size = size.add(1).rows(st.queue.len(), QUEUED_WIRE).add(1);
    if let Some(rekey) = rekey {
        size = size.add(2 + rekey.len());
    }
    size.0
}

/// The cold record of `st`. Wiped when dropped.
pub(crate) fn encode(st: &ColdState) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    // The rekey record holds A, the queued key and the seed: wiped on drop.
    let rekey = st.braid.as_ref().map(|r| Zeroizing::new(r.encode()));
    let mut out = Out::new(size(st, rekey.as_ref().map(|r| r.as_slice())));
    out.u8(COLD_VERSION)?;
    out.u8(match st.role {
        Role::I => 0,
        Role::R => 1,
    })?;
    out.put(&st.th)?;
    out.put(&st.fp_i)?;
    out.put(&st.fp_r)?;
    match &st.ratchet {
        None => out.u8(RATCHET_NONE)?,
        Some(r) => {
            out.u8(ratchet_code(r.state)?)?;
            out.u32(r.cs)?;
            out.put(r.rk.expose())?;
            match &r.peer_x {
                Some(x) => {
                    out.u8(1)?;
                    out.put(x)?;
                }
                None => out.u8(0)?,
            }
            out.u8(u8::from(r.peer_absorb))?;
            match &r.own {
                Some(own) => {
                    out.u8(1)?;
                    out.put(own.x.expose())?;
                    out.put(&own.public)?;
                    out.u8(u8::from(own.absorb))?;
                }
                None => out.u8(0)?,
            }
        }
    }
    out.count(st.queue.len())?;
    for queued in st.queue.slots.iter().flatten() {
        out.put(&queued.epoch.to_be_bytes())?;
        out.put(queued.key.expose())?;
        out.u8(u8::from(queued.confirmed))?;
    }
    match &rekey {
        None => out.u8(0)?,
        Some(record) => {
            out.u8(1)?;
            let len = u16::try_from(record.len()).map_err(|_| S02)?;
            out.put(&len.to_be_bytes())?;
            out.put(record)?;
        }
    }
    out.finish()
}

fn ratchet(input: &mut In<'_>) -> Result<Option<RatchetCold>, CoreError> {
    let state = match input.u8()? {
        RATCHET_NONE => return Ok(None),
        1 => RatchetState::Wait,
        2 => RatchetState::Turn,
        3 => RatchetState::Proposing,
        _ => return Err(S02),
    };
    let cs = input.u32()?;
    let rk = input.secret()?;
    let peer_x = if input.flag()? {
        Some(input.arr::<32>()?)
    } else {
        None
    };
    let peer_absorb = input.flag()?;
    let own = if input.flag()? {
        let x = input.secret()?;
        let public = input.arr::<32>()?;
        let absorb = input.flag()?;
        Some(OwnSecret { x, public, absorb })
    } else {
        None
    };
    Ok(Some(RatchetCold {
        state,
        cs,
        rk,
        peer_x,
        peer_absorb,
        own,
    }))
}

/// The rekey part: absent, or a C1a record that decodes and belongs to this
/// party's role. Anything else is S-02 (draft §6 "inconsistent").
fn rekey(input: &mut In<'_>, role: Role) -> Result<Option<Rekey>, CoreError> {
    if !input.flag()? {
        return Ok(None);
    }
    let len = input.take(2)?;
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    let record = Rekey::decode(input.take(len)?).map_err(|_| S02)?;
    if record.role() != role {
        return Err(S02);
    }
    Ok(Some(record))
}

/// The strict version-3 decoder of the cold record (1.3). Every failure is S-02.
pub(crate) fn decode(bytes: &[u8]) -> Result<ColdState, CoreError> {
    let mut input = In::new(bytes);
    if input.u8()? != COLD_VERSION {
        return Err(S02);
    }
    let role = match input.u8()? {
        0 => Role::I,
        1 => Role::R,
        _ => return Err(S02),
    };
    let th = input.arr()?;
    let fp_i = input.arr()?;
    let fp_r = input.arr()?;
    let ratchet = ratchet(&mut input)?;
    let n = input.count(2)?;
    let mut queue = AbsorbQueue::new();
    for _ in 0..n {
        let epoch = u64::from_be_bytes(input.arr::<8>()?);
        let key = input.secret()?;
        let confirmed = input.flag()?;
        queue.push(epoch, key, confirmed).map_err(|_| S02)?;
    }
    let braid = rekey(&mut input, role)?;
    input.end()?;
    Ok(ColdState {
        role,
        th,
        fp_i,
        fp_r,
        ratchet,
        queue,
        braid,
    })
}
