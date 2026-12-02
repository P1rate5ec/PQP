//! Hot and cold bytes of a session, version 2 (plan 2026-11-21, 1.1 to 1.3).
//! Version byte first, no serde.
//!
//! The hot record holds every field a frame sent or accepted can change; the
//! cold record the fields only a ratchet step, an absorb-queue change, a Braid
//! transition or session creation changes (1.1). Look-ahead entries are
//! derived again on load.
//!
//! Encoding writes into one buffer whose exact size is reserved first and
//! which is wiped when dropped: the buffer never grows, so no partial copy of
//! a key is freed along the way. Decoding is strict (1.3): an unknown version
//! (1 included: there is no migration), a flag that is not 0 or 1, an
//! impossible count, position or combination, or one byte short or past the
//! end is a record that does not parse (§13 S-02).

use alloc::vec::Vec;
use cairn_primitives::SecretBytes;
use zeroize::{Zeroize, Zeroizing};

use crate::chain::ENTRIES_PER_BLOCK;
use crate::error::{CoreError, FailureId};
use crate::frame::{Entry, ENTRY_LEN};
use crate::ratchet::RatchetState;
use crate::session::{ColdState, HotState, SessionState};
use crate::skipped::SKIPPED_CAP;

mod cold;
mod hot;

/// The hot and the cold plaintext of one session, each wiped on drop.
pub type Records = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// The decoded hot record. Its `send`, `recv` and `skipped` fields are the
/// current chains and the skipped rows, the fields M2's `HotParts` had (1.3).
pub type HotParts = HotState;
/// The decoded cold record (1.3).
pub type ColdParts = ColdState;

/// The full version-2 encoder (1.3): the hot and the cold record of `state`.
/// Total over the types except for the combinations that have no encoding
/// (`RatchetState::Halted` in the cold record; an ahead chain without its
/// resync part or a retained chain with one): the strictness is the decoder's.
pub fn encode_state(state: &SessionState) -> Result<Records, CoreError> {
    Ok((hot::encode(&state.hot)?, cold::encode(&state.cold)?))
}

/// The full version-2 decoder with the cross-record checks of 1.3.
pub fn decode_state(hot: &[u8], cold: &[u8]) -> Result<SessionState, CoreError> {
    let state = SessionState {
        hot: hot::decode(hot)?,
        cold: cold::decode(cold)?,
    };
    cross_check(&state)?;
    Ok(state)
}

/// The fullest version-2 hot record's length, computed from the layout of 1.1.
pub fn hot_bound() -> usize {
    hot::bound()
}

/// The hot record of `state` alone (a hot-only commit, §8 commit step 2).
pub(crate) fn encode_hot(state: &HotState) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    hot::encode(state)
}

/// The cold record of `state` alone.
pub(crate) fn encode_cold(state: &ColdState) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    cold::encode(state)
}

/// The strict decoder of a version-2 hot record alone.
pub fn decode_hot(bytes: &[u8]) -> Result<HotParts, CoreError> {
    hot::decode(bytes)
}

/// The strict decoder of a version-2 cold record alone.
pub fn decode_cold(bytes: &[u8]) -> Result<ColdParts, CoreError> {
    cold::decode(bytes)
}

/// The cross-record checks of 1.3: the current sending chain's epoch is
/// `cs`; a proposed chain is present exactly in Proposing; every receive
/// chain's epoch lies in `cs - 1` to `cs + 1` (R7-07). A legacy session
/// without a ratchet (1.9) is at `cs` 0 and holds no proposed chain.
fn cross_check(state: &SessionState) -> Result<(), CoreError> {
    let s02 = Err(CoreError::Reject(FailureId::S02));
    let (cs, proposing) = match &state.cold.ratchet {
        Some(r) => (r.cs, r.state == RatchetState::Proposing),
        None => (0, false),
    };
    let hot = &state.hot;
    if hot.send.position().0 != cs || hot.proposed.is_some() != proposing {
        return s02;
    }
    // R7-C8 (draft §7.8.7, C8O-20 as ruled): a full session always holds a
    // stated own generation; a legacy session holds no capability state.
    let caps = &hot.counters.caps;
    let caps_ok = if state.cold.braid.is_some() {
        caps.own_generation != 0
    } else {
        *caps == crate::caps::CapsState::default()
    };
    if !caps_ok {
        return s02;
    }
    // M4a ruling 11 (Stage C note): the turn of epoch `cs` is fixed (line
    // 701), so a stored ratchet on the wrong parity can only be damage or
    // forgery: S-02 (fail closed). Wait means the peer holds the turn; Turn
    // and Proposing mean this party does.
    if let Some(r) = &state.cold.ratchet {
        let own_turn = state.cold.role == crate::ratchet::turn_holder(r.cs);
        let parity_ok = match r.state {
            RatchetState::Wait => !own_turn,
            RatchetState::Turn | RatchetState::Proposing => own_turn,
            // The cold decoder never yields Halted (it is a hot counter).
            RatchetState::Halted => true,
        };
        if !parity_ok {
            return s02;
        }
    }
    let low = u64::from(cs).saturating_sub(1);
    let high = u64::from(cs) + 1;
    let epochs =
        core::iter::once(hot.recv.epoch()).chain(hot.others.iter().map(|o| o.chain.epoch()));
    for epoch in epochs {
        if !(low..=high).contains(&u64::from(epoch)) {
            return s02;
        }
    }
    Ok(())
}

/// 3 since R7-C8 (the capability state, draft §7.8.7); no migration.
pub const HOT_VERSION: u8 = 3;
/// 3 since M5-WIRE (the C1a rekey record replaced the Braid slots); no
/// migration: a version-2 cold record is S-02.
pub const COLD_VERSION: u8 = 3;
pub const ENTRY_WIRE: usize = ENTRY_LEN;
/// epoch u32, counter u32, entry. The §8 "56-byte" skipped term.
pub const SKIPPED_WIRE: usize = 8 + ENTRY_WIRE;

/// Upper bound of the epoch-0 hot plaintext M2 wrote: two blocks of entries,
/// the skipped window, and the fixed headers (kept for an M2 test, 1.3).
pub fn epoch0_hot_bound() -> usize {
    80 + usize::from(ENTRIES_PER_BLOCK) * ENTRY_WIRE * 2 + SKIPPED_CAP * SKIPPED_WIRE
}

/// A buffer of a fixed size that is wiped when dropped and never reallocates.
struct Out {
    bytes: Zeroizing<Vec<u8>>,
    size: usize,
}

impl Out {
    fn new(size: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(size)),
            size,
        }
    }

    /// The `n` bytes after what is written so far, zeroed, to be filled in place.
    fn space(&mut self, n: usize) -> Result<&mut [u8], CoreError> {
        let at = self.bytes.len();
        let end = at
            .checked_add(n)
            .filter(|end| *end <= self.size)
            .ok_or(CoreError::Reject(FailureId::S02))?;
        // Within the reserved capacity, so the buffer does not move.
        self.bytes.resize(end, 0);
        Ok(&mut self.bytes[at..end])
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), CoreError> {
        self.space(bytes.len())?.copy_from_slice(bytes);
        Ok(())
    }

    fn u8(&mut self, value: u8) -> Result<(), CoreError> {
        self.put(&[value])
    }

    fn u32(&mut self, value: u32) -> Result<(), CoreError> {
        self.put(&value.to_be_bytes())
    }

    fn count(&mut self, n: usize) -> Result<(), CoreError> {
        self.u8(u8::try_from(n).map_err(|_| CoreError::Reject(FailureId::S02))?)
    }

    /// The entry goes from where it lies straight into the buffer.
    fn entry(&mut self, entry: &Entry) -> Result<(), CoreError> {
        if entry.write_wire(self.space(ENTRY_WIRE)?) {
            Ok(())
        } else {
            Err(CoreError::Reject(FailureId::S02))
        }
    }

    fn finish(self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if self.bytes.len() == self.size {
            Ok(self.bytes)
        } else {
            Err(CoreError::Reject(FailureId::S02))
        }
    }
}

struct In<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> In<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        let end = self
            .at
            .checked_add(n)
            .ok_or(CoreError::Reject(FailureId::S02))?;
        let slice = self
            .bytes
            .get(self.at..end)
            .ok_or(CoreError::Reject(FailureId::S02))?;
        self.at = end;
        Ok(slice)
    }

    /// Every byte must have been read: trailing bytes are a parse failure (S-02).
    fn end(&self) -> Result<(), CoreError> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(CoreError::Reject(FailureId::S02))
        }
    }

    /// A boolean is 0 or 1 and nothing else.
    fn flag(&mut self) -> Result<bool, CoreError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CoreError::Reject(FailureId::S02)),
        }
    }

    /// A count that may not exceed `most`.
    fn count(&mut self, most: usize) -> Result<usize, CoreError> {
        let n = usize::from(self.u8()?);
        if n > most {
            return Err(CoreError::Reject(FailureId::S02));
        }
        Ok(n)
    }

    fn u8(&mut self) -> Result<u8, CoreError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, CoreError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn arr<const N: usize>(&mut self) -> Result<[u8; N], CoreError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn secret(&mut self) -> Result<SecretBytes<32>, CoreError> {
        let mut bytes = self.arr::<32>()?;
        let secret = SecretBytes::new(bytes);
        bytes.zeroize();
        Ok(secret)
    }

    fn entry(&mut self) -> Result<Entry, CoreError> {
        let mut wire = self.arr::<ENTRY_WIRE>()?;
        let entry = Entry::from_bytes(&wire, false);
        wire.zeroize();
        Ok(entry)
    }
}
