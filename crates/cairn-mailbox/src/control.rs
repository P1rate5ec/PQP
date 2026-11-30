//! The mailbox control message: DESCRIPTOR and NONE (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` section 2.1), its checks in the
//! order of section 2.2, and the state digest. Unit S1-REST; AI-written, no
//! human review.
//!
//! Experimental: do not rely on this for safety. The SHA-256 domain of the
//! state digest (`cairn/v1/mbx/state`) is the draft's (section 2.1; ruling
//! proposal P1), not yet adopted by a ruling.

use crate::wire::{Malformed, Reader};
use alloc::vec::Vec;
use cairn_primitives::{hash, SecretBytes};
use zeroize::Zeroize;

/// Mailbox control version (draft 2.4: "0x01").
pub const CONTROL_VERSION: u8 = 0x01;
/// Kind DESCRIPTOR (draft 2.4).
pub const KIND_DESCRIPTOR: u8 = 0x01;
/// Kind NONE (draft 2.4).
pub const KIND_NONE: u8 = 0x02;
/// Envelope and link suite 0x01 (draft 2.4).
pub const SUITE: u8 = 0x01;
/// `not_after` when no upper bound is known (draft 2.1).
pub const NO_UPPER_BOUND: u32 = 0xFFFF_FFFF;
/// NONE in all (draft 2.1: "Total: 19").
pub const NONE_LEN: usize = 19;
/// The smallest `cell_len` a DESCRIPTOR may carry (draft 2.2 step 8: `30 + 182`).
pub const MIN_CELL_LEN: u16 = 212;
/// Address kinds (draft 2.1 `addr_kind`).
const ADDR_V4: u8 = 0x01;
const ADDR_V6: u8 = 0x02;
const ADDR_NAME: u8 = 0x03;
/// Name bounds (draft 2.1 and 2.2: n 1 to 253, a label at most 63 bytes).
const NAME_MAX: usize = 253;
const LABEL_MAX: usize = 63;
/// `wants_ack` (draft 2.1 `flags` bit 0).
const FLAG_WANTS_ACK: u8 = 0x01;
/// SHA-256 domain of the state digest (draft 2.1 "State digest"; P1).
const LABEL_STATE: &[u8] = b"cairn/v1/mbx/state";

/// Where the relay is (draft 2.1 `addr_kind`, `addr`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Addr {
    V4([u8; 4], u16),
    V6([u8; 16], u16),
    /// A DNS name, its bytes as sent, and the port.
    Name(Vec<u8>, u16),
}

/// The fields of a DESCRIPTOR from `not_after` through `addr` (draft 2.1).
#[derive(Debug)]
pub struct Descriptor {
    pub not_after: u32,
    pub suite: u8,
    pub cell_len: u16,
    pub relay_key_hash: [u8; 32],
    pub send_id: [u8; 16],
    pub queue_secret: SecretBytes<32>,
    pub addr: Addr,
}

impl Descriptor {
    /// A second copy (the secret too: the caller owns and wipes both).
    #[must_use]
    pub fn duplicate(&self) -> Descriptor {
        Descriptor {
            not_after: self.not_after,
            suite: self.suite,
            cell_len: self.cell_len,
            relay_key_hash: self.relay_key_hash,
            send_id: self.send_id,
            queue_secret: SecretBytes::new(*self.queue_secret.expose()),
            addr: self.addr.clone(),
        }
    }
}

/// A side's mailbox state for one session (draft 2.1).
#[derive(Debug)]
pub enum MailboxState {
    /// "At generation g, I receive no mail for this session."
    None,
    /// "I receive mail for this session at this queue."
    Descriptor(Descriptor),
}

impl MailboxState {
    #[must_use]
    pub fn kind(&self) -> u8 {
        match self {
            MailboxState::None => KIND_NONE,
            MailboxState::Descriptor(_) => KIND_DESCRIPTOR,
        }
    }

    /// A second copy.
    #[must_use]
    pub fn duplicate(&self) -> MailboxState {
        match self {
            MailboxState::None => MailboxState::None,
            MailboxState::Descriptor(d) => MailboxState::Descriptor(d.duplicate()),
        }
    }

    /// Equal kind and equal fields (the secret compared in constant time).
    #[must_use]
    pub fn same_fields(&self, other: &MailboxState) -> bool {
        let mut a = Vec::new();
        let mut b = Vec::new();
        self.write_fields(&mut a);
        other.write_fields(&mut b);
        let same = self.kind() == other.kind()
            && a.len() == b.len()
            && a.iter()
                .zip(b.iter())
                .fold(0u8, |acc, (x, y)| acc | (x ^ y))
                == 0;
        a.zeroize();
        b.zeroize();
        same
    }

    /// The DESCRIPTOR's fields from `not_after` through `addr`; nothing for NONE.
    pub(crate) fn write_fields(&self, out: &mut Vec<u8>) {
        let MailboxState::Descriptor(d) = self else {
            return;
        };
        out.extend_from_slice(&d.not_after.to_be_bytes());
        out.push(d.suite);
        out.extend_from_slice(&d.cell_len.to_be_bytes());
        out.extend_from_slice(&d.relay_key_hash);
        out.extend_from_slice(&d.send_id);
        out.extend_from_slice(d.queue_secret.expose());
        write_addr(&d.addr, out);
    }
}

pub(crate) fn write_addr(addr: &Addr, out: &mut Vec<u8>) {
    match addr {
        Addr::V4(ip, port) => {
            out.push(ADDR_V4);
            out.extend_from_slice(ip);
            out.extend_from_slice(&port.to_be_bytes());
        }
        Addr::V6(ip, port) => {
            out.push(ADDR_V6);
            out.extend_from_slice(ip);
            out.extend_from_slice(&port.to_be_bytes());
        }
        Addr::Name(name, port) => {
            out.push(ADDR_NAME);
            // A name over 255 bytes cannot be stated; it is refused at parse and
            // never built by this crate (n is 1 to 253).
            out.push(u8::try_from(name.len()).unwrap_or(0));
            out.extend_from_slice(name);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
}

/// Reads an `addr_kind` and `addr`. Structure only; the value checks of step 8
/// are in [`check_addr`].
pub(crate) fn read_addr(r: &mut Reader<'_>) -> Result<Addr, Malformed> {
    match r.u8()? {
        ADDR_V4 => Ok(Addr::V4(r.array()?, r.u16()?)),
        ADDR_V6 => Ok(Addr::V6(r.array()?, r.u16()?)),
        ADDR_NAME => {
            let n = usize::from(r.u8()?);
            let name = r.take(n)?.to_vec();
            Ok(Addr::Name(name, r.u16()?))
        }
        _ => Err(Malformed),
    }
}

/// Reads the DESCRIPTOR fields (`not_after` through `addr`).
pub(crate) fn read_descriptor(r: &mut Reader<'_>) -> Result<Descriptor, Malformed> {
    Ok(Descriptor {
        not_after: r.u32()?,
        suite: r.u8()?,
        cell_len: r.u16()?,
        relay_key_hash: r.array()?,
        send_id: r.array()?,
        queue_secret: {
            let mut raw: [u8; 32] = r.array()?;
            let secret = SecretBytes::new(raw);
            raw.zeroize();
            secret
        },
        addr: read_addr(r)?,
    })
}

/// Draft 2.2 step 8, after the suite: port, name.
fn check_addr(addr: &Addr) -> bool {
    match addr {
        Addr::V4(_, port) | Addr::V6(_, port) => *port != 0,
        Addr::Name(name, port) => *port != 0 && name_ok(name),
    }
}

fn name_ok(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > NAME_MAX {
        return false;
    }
    let allowed = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'.';
    if !name.iter().all(allowed) {
        return false;
    }
    name.split(|b| *b == b'.').all(|label| {
        !label.is_empty()
            && label.len() <= LABEL_MAX
            && label.first() != Some(&b'-')
            && label.last() != Some(&b'-')
    })
}

/// One mailbox control message (draft 2.1).
#[derive(Debug)]
pub struct ControlMessage {
    pub wants_ack: bool,
    /// 1 to 2^32 - 1.
    pub generation: u32,
    /// The highest peer generation this side accepted; 0 for none.
    pub ack_generation: u32,
    /// The state digest of that peer state; zero when `ack_generation` is 0.
    pub ack_digest: [u8; 8],
    pub state: MailboxState,
}

/// The mailbox-layer refusals of a control message (draft 8.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ControlError {
    /// Malformed.
    D01,
    /// Version or suite not implemented.
    D02,
}

/// `state_digest(g, state)`: the first 8 bytes of
/// `SHA-256("cairn/v1/mbx/state" || u32(g) || u8(kind) || fields)` (draft 2.1).
#[must_use]
pub fn state_digest(generation: u32, state: &MailboxState) -> [u8; 8] {
    let mut fields = Vec::new();
    state.write_fields(&mut fields);
    let full = hash::sha256(&[
        LABEL_STATE,
        &generation.to_be_bytes(),
        &[state.kind()],
        &fields,
    ]);
    fields.zeroize();
    let mut out = [0u8; 8];
    out.copy_from_slice(full.get(..8).unwrap_or(&[0; 8]));
    out
}

/// Encodes a control message (draft 2.1). The output holds `queue_secret`: the
/// caller wipes it.
#[must_use]
pub fn encode(msg: &ControlMessage) -> Vec<u8> {
    let mut out = Vec::with_capacity(NONE_LEN + 128);
    out.push(CONTROL_VERSION);
    out.push(msg.state.kind());
    out.push(if msg.wants_ack { FLAG_WANTS_ACK } else { 0 });
    out.extend_from_slice(&msg.generation.to_be_bytes());
    out.extend_from_slice(&msg.ack_generation.to_be_bytes());
    out.extend_from_slice(&msg.ack_digest);
    msg.state.write_fields(&mut out);
    out
}

/// Parses a control message with the checks of draft 2.2, in its order; the
/// first that fails decides the row. Nothing is returned with an error.
///
/// # Errors
/// [`ControlError::D01`] or [`ControlError::D02`].
pub fn parse(bytes: &[u8]) -> Result<ControlMessage, ControlError> {
    use ControlError::{D01, D02};
    // 1. Empty. 2. Version, whatever the length. 3. Shorter than 2.
    let version = *bytes.first().ok_or(D01)?;
    if version != CONTROL_VERSION {
        return Err(D02);
    }
    let kind = *bytes.get(1).ok_or(D01)?;
    // 4. Kind. 5. Length (and addr_kind), by parsing the kind's structure.
    let mut r = Reader::new(bytes);
    let header = (|| -> Result<_, Malformed> {
        r.take(2)?;
        Ok((r.u8()?, r.u32()?, r.u32()?, r.array::<8>()?))
    })();
    let state = match kind {
        KIND_NONE => header.map(|h| (h, MailboxState::None)),
        KIND_DESCRIPTOR => {
            header.and_then(|h| read_descriptor(&mut r).map(|d| (h, MailboxState::Descriptor(d))))
        }
        _ => return Err(D01),
    };
    let ((flags, generation, ack_generation, ack_digest), state) = state.map_err(|_| D01)?;
    r.finished().map_err(|_| D01)?;
    // 6. A flag bit 1 to 7.
    if flags & !FLAG_WANTS_ACK != 0 {
        return Err(D01);
    }
    // 7. Generation 0; ack_generation 0 with a non-zero digest.
    if generation == 0 || (ack_generation == 0 && ack_digest != [0; 8]) {
        return Err(D01);
    }
    // 8. DESCRIPTOR: suite (D-02), then not_after, cell_len, port, name (D-01).
    if let MailboxState::Descriptor(d) = &state {
        if d.suite != SUITE {
            return Err(D02);
        }
        if d.not_after == 0 || d.cell_len < MIN_CELL_LEN || !check_addr(&d.addr) {
            return Err(D01);
        }
    }
    Ok(ControlMessage {
        wants_ack: flags & FLAG_WANTS_ACK != 0,
        generation,
        ack_generation,
        ack_digest,
        state,
    })
}
