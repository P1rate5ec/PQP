//! The draft §6 "rekey cold record": encoding, and decoding with every S-02
//! consistency rule of §6. AI-written (M5 build), no human review.

use alloc::boxed::Box;
use alloc::vec::Vec;
use cairn_primitives::SecretBytes;
use zeroize::Zeroize;

use super::{
    ek_sender_of, kdf, Body, Fail, Phase, Queued, Ram, Rekey, RekeyError, COLD_HEADER_LEN,
    CT_OBJECT_LEN, EK_LEN, MAC_LEN, SEED_LEN,
};
use crate::Role;

const VERSION: u8 = 0x01;
const S02: RekeyError = RekeyError::Reject(Fail::S02);

pub(super) fn phase_code(phase: Phase) -> u8 {
    match phase {
        Phase::Idle => 0x00,
        Phase::EkSending => 0x01,
        Phase::CtReceiving => 0x02,
        Phase::AwaitEk => 0x03,
        Phase::EkReceived => 0x04,
        Phase::CtSending => 0x05,
        Phase::Halted(_) => 0x06,
    }
}

/// The §10 code of a halting row; 0x00 for an id that never halts.
pub(super) fn halt_code(id: Fail) -> u8 {
    match id {
        Fail::B02 => 0x02,
        Fail::B03 => 0x03,
        Fail::B04 => 0x04,
        Fail::B05 => 0x05,
        Fail::B06 => 0x06,
        Fail::R02 => 0x12,
        Fail::R05 => 0x15,
        _ => 0x00,
    }
}

fn halt_of(code: u8) -> Option<Fail> {
    Some(match code {
        0x02 => Fail::B02,
        0x03 => Fail::B03,
        0x04 => Fail::B04,
        0x05 => Fail::B05,
        0x06 => Fail::B06,
        0x12 => Fail::R02,
        0x15 => Fail::R05,
        _ => return None,
    })
}

fn body_len(phase: Phase) -> usize {
    match phase {
        Phase::EkSending | Phase::CtReceiving => SEED_LEN,
        Phase::EkReceived => EK_LEN,
        Phase::CtSending => CT_OBJECT_LEN,
        _ => 0,
    }
}

pub(super) fn encode(st: &Rekey) -> Vec<u8> {
    let mut out = Vec::with_capacity(COLD_HEADER_LEN + body_len(st.phase));
    out.push(VERSION);
    out.push(match st.role {
        Role::I => 0x00,
        Role::R => 0x01,
    });
    out.extend_from_slice(&st.epoch.to_be_bytes());
    out.push(phase_code(st.phase));
    out.push(match st.phase {
        Phase::Halted(id) => halt_code(id),
        _ => 0x00,
    });
    out.extend_from_slice(st.auth.root());
    out.extend_from_slice(st.auth.mac_key());
    match &st.queue {
        Some(q) => {
            out.push(0x01);
            out.extend_from_slice(&q.epoch.to_be_bytes());
            out.push(u8::from(q.confirmed));
            out.extend_from_slice(q.key.expose());
        }
        None => out.extend_from_slice(&[0u8; 1 + 8 + 1 + 32]),
    }
    match &st.conf {
        Some(c) => {
            out.push(0x01);
            out.extend_from_slice(c);
        }
        None => out.extend_from_slice(&[0u8; 1 + MAC_LEN]),
    }
    out.extend_from_slice(&st.allowance_used.to_be_bytes());
    out.push(st.emit_index);
    match &st.body {
        Body::Empty => {}
        Body::Seed(s) => out.extend_from_slice(s.expose()),
        Body::Ek(ek) => out.extend_from_slice(&ek[..]),
        Body::CtObject(o) => out.extend_from_slice(&o[..]),
    }
    out
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 8)?.try_into().ok().map(u64::from_be_bytes)
}

fn key32(b: &[u8], at: usize) -> Option<SecretBytes<32>> {
    let mut k: [u8; 32] = b.get(at..at + 32)?.try_into().ok()?;
    let s = SecretBytes::new(k);
    k.zeroize();
    Some(s)
}

pub(super) fn decode(b: &[u8]) -> Result<Rekey, RekeyError> {
    decode_inner(b).ok_or(S02)
}

fn decode_inner(b: &[u8]) -> Option<Rekey> {
    if b.len() < COLD_HEADER_LEN || b[0] != VERSION {
        return None;
    }
    let role = match b[1] {
        0x00 => Role::I,
        0x01 => Role::R,
        _ => return None,
    };
    let epoch = u64_at(b, 2)?;
    if epoch == 0 {
        return None;
    }
    let halt = b[11];
    let phase = match b[10] {
        0x00 => Phase::Idle,
        0x01 => Phase::EkSending,
        0x02 => Phase::CtReceiving,
        0x03 => Phase::AwaitEk,
        0x04 => Phase::EkReceived,
        0x05 => Phase::CtSending,
        0x06 => Phase::Halted(halt_of(halt)?),
        _ => return None,
    };
    if b.len() != COLD_HEADER_LEN + body_len(phase) {
        return None;
    }
    if let Phase::Halted(_) = phase {
        // Halted: nothing after halt_id.
        if b[12..].iter().any(|&x| x != 0) {
            return None;
        }
        return Some(Rekey {
            role,
            epoch,
            phase,
            auth: kdf::Auth::zero(),
            queue: None,
            conf: None,
            allowance_used: 0,
            emit_index: 0,
            body: Body::Empty,
            ram: Ram::default(),
        });
    }
    if halt != 0 {
        return None;
    }
    let sender = ek_sender_of(epoch) == role;
    let sender_phase = matches!(phase, Phase::Idle | Phase::EkSending | Phase::CtReceiving);
    if sender != sender_phase {
        return None;
    }
    let auth = kdf::Auth::from_keys(key32(b, 12)?, key32(b, 44)?);
    let queue = match b[76] {
        0x00 => {
            if b[77..118].iter().any(|&x| x != 0) {
                return None;
            }
            None
        }
        0x01 => Some(Queued {
            epoch: u64_at(b, 77)?,
            confirmed: match b[85] {
                0x00 => false,
                0x01 => true,
                _ => return None,
            },
            key: key32(b, 86)?,
        }),
        _ => return None,
    };
    let queue_ok = match (phase, queue.as_ref().map(|q| (q.epoch, q.confirmed))) {
        (Phase::EkSending | Phase::CtReceiving, q) => q.is_none(),
        (Phase::CtSending, q) => q == Some((epoch, false)),
        (_, None) => true,
        (_, Some((qe, c))) => c && epoch > 1 && qe == epoch - 1,
    };
    if !queue_ok {
        return None;
    }
    let conf = match b[118] {
        0x00 => {
            if b[119..151].iter().any(|&x| x != 0) {
                return None;
            }
            None
        }
        0x01 if phase == Phase::AwaitEk => Some(<[u8; MAC_LEN]>::try_from(&b[119..151]).ok()?),
        _ => return None,
    };
    let allowance_used = u16::from_be_bytes([b[151], b[152]]);
    let emit_index = b[153];
    if emit_index == 255 {
        return None;
    }
    let raw = &b[COLD_HEADER_LEN..];
    let body = match phase {
        Phase::EkSending | Phase::CtReceiving => {
            let mut s: [u8; SEED_LEN] = raw.try_into().ok()?;
            let seed = SecretBytes::new(s);
            s.zeroize();
            Body::Seed(seed)
        }
        Phase::EkReceived => Body::Ek(Box::new(raw.try_into().ok()?)),
        Phase::CtSending => Body::CtObject(Box::new(raw.try_into().ok()?)),
        _ => Body::Empty,
    };
    Some(Rekey {
        role,
        epoch,
        phase,
        auth,
        queue,
        conf,
        allowance_used,
        emit_index,
        body,
        ram: Ram::default(),
    })
}
