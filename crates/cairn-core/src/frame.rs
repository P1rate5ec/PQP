//! §7.1 frames and the 48-byte message entry of §7.2.
//!
//! `seal_frame` consumes the entry. `open_frame` tries at most four candidates
//! and leaves them in place when none opens.
//!
//! An [`Entry`] never hands out its key. Inside the crate an entry is used
//! where it lies and wiped where it lies ([`Entry::wipe`]), so that taking one
//! out of a vector leaves no copy of its key in the vector's memory.

use alloc::vec::Vec;
use cairn_primitives::hash::sha256;
use cairn_primitives::{aead, SecretBytes};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CoreError, FailureId};

/// Overhead of a message frame: type, tag, AEAD tag (§7.1, R1).
pub const FRAME_OVERHEAD: usize = 21;
const TYPE_LEN: usize = 1;
const TAG_LEN: usize = 4;
/// Bytes of an entry: key 32, nonce 12, tag 4 (§7.2 "Frame: message entry").
pub(crate) const ENTRY_LEN: usize = 48;
/// AEAD trials per frame (§7.4 step 4: "at most 4 candidates in table order").
pub const MAX_CANDIDATES: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameType {
    Data,
    DataRk,
    Chunk,
    Ack,
    Resync,
}

impl FrameType {
    pub fn code(self) -> u8 {
        match self {
            FrameType::Data => 0x01,
            FrameType::DataRk => 0x02,
            FrameType::Chunk => 0x03,
            FrameType::Ack => 0x04,
            FrameType::Resync => 0x05,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0x01 => Some(FrameType::Data),
            0x02 => Some(FrameType::DataRk),
            0x03 => Some(FrameType::Chunk),
            0x04 => Some(FrameType::Ack),
            0x05 => Some(FrameType::Resync),
            _ => None,
        }
    }

    fn is_resync_type(self) -> bool {
        matches!(self, FrameType::Resync)
    }
}

/// A message or resync entry. The key and nonce are wiped on drop. The tag is public.
pub struct Entry {
    key: SecretBytes<32>,
    nonce: [u8; 12],
    tag: [u8; 4],
    resync: bool,
}

impl Entry {
    pub fn from_bytes(bytes: &[u8; 48], resync: bool) -> Self {
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[..32]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&bytes[32..44]);
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&bytes[44..48]);
        let entry = Self {
            key: SecretBytes::new(key),
            nonce,
            tag,
            resync,
        };
        key.zeroize();
        entry
    }

    pub fn tag(&self) -> [u8; 4] {
        self.tag
    }

    pub fn is_resync(&self) -> bool {
        self.resync
    }

    /// Write the 48 bytes of the entry into `out`, which must be 48 bytes long
    /// and is wiped by its owner. Returns `false`, writing nothing, otherwise.
    pub(crate) fn write_wire(&self, out: &mut [u8]) -> bool {
        if out.len() != ENTRY_LEN {
            return false;
        }
        out[..32].copy_from_slice(self.key.expose());
        out[32..44].copy_from_slice(&self.nonce);
        out[44..].copy_from_slice(&self.tag);
        true
    }

    /// A second copy of this entry. The caller wipes or drops one of the two.
    pub(crate) fn duplicate(&self) -> Self {
        let mut key = *self.key.expose();
        let copy = Self {
            key: SecretBytes::new(key),
            nonce: self.nonce,
            tag: self.tag,
            resync: self.resync,
        };
        key.zeroize();
        copy
    }

    /// Overwrite key, nonce and tag where they lie.
    pub(crate) fn wipe(&mut self) {
        // The assignment drops the old key in place, which zeroizes it there.
        self.key = SecretBytes::new([0u8; 32]);
        self.nonce.zeroize();
        self.tag.zeroize();
    }

    /// SHA-256 of the 48 entry bytes, for the audit hook. Not a key.
    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut wire = [0u8; ENTRY_LEN];
        self.write_wire(&mut wire);
        let digest = sha256(&[&wire]);
        wire.zeroize();
        digest
    }

    /// The entry, leaving a wiped one behind.
    pub(crate) fn move_out(&mut self) -> Self {
        let copy = self.duplicate();
        self.wipe();
        copy
    }
}

/// Remove element `at`, which the caller has wiped. The tail is rotated, not
/// shifted, so no element is left behind as a second copy in the vector's memory.
pub(crate) fn remove_wiped<T>(items: &mut Vec<T>, at: usize) {
    if at < items.len() {
        items[at..].rotate_left(1);
        items.pop();
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.nonce.zeroize();
        self.tag.zeroize();
    }
}

impl core::fmt::Debug for Entry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Entry(..)")
    }
}

/// RESYNC plaintext fields (§7.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResyncFields {
    pub epoch: u32,
    pub block: u32,
    pub ack_epoch: u32,
    pub ack_block: u32,
    pub capped: bool,
}

/// A frame's plaintext. The bodies are the user's message: they are wiped on
/// drop, `Debug` prints lengths only, and there is no `Clone`.
#[derive(PartialEq, Eq)]
pub enum Plain {
    Data {
        body: Vec<u8>,
    },
    DataRk {
        ratchet_pk: [u8; 32],
        absorb: bool,
        body: Vec<u8>,
    },
    Chunk {
        chunk: Vec<u8>,
    },
    Ack {
        object_id: u16,
    },
    Resync(ResyncFields),
}

impl Drop for Plain {
    fn drop(&mut self) {
        match self {
            Plain::Data { body } => body.zeroize(),
            Plain::DataRk {
                ratchet_pk, body, ..
            } => {
                ratchet_pk.zeroize();
                body.zeroize();
            }
            Plain::Chunk { chunk } => chunk.zeroize(),
            Plain::Ack { .. } | Plain::Resync(_) => {}
        }
    }
}

impl core::fmt::Debug for Plain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Plain::Data { body } => write!(f, "Data({} bytes)", body.len()),
            Plain::DataRk { body, .. } => write!(f, "DataRk({} bytes)", body.len()),
            Plain::Chunk { chunk } => write!(f, "Chunk({} bytes)", chunk.len()),
            Plain::Ack { object_id } => write!(f, "Ack({object_id})"),
            Plain::Resync(fields) => write!(f, "Resync({fields:?})"),
        }
    }
}

impl Plain {
    /// The user's body, taken out of a DATA or DATA_RK plaintext.
    pub(crate) fn take_body(&mut self) -> Option<Vec<u8>> {
        match self {
            Plain::Data { body } | Plain::DataRk { body, .. } => Some(core::mem::take(body)),
            _ => None,
        }
    }

    pub fn frame_type(&self) -> FrameType {
        match self {
            Plain::Data { .. } => FrameType::Data,
            Plain::DataRk { .. } => FrameType::DataRk,
            Plain::Chunk { .. } => FrameType::Chunk,
            Plain::Ack { .. } => FrameType::Ack,
            Plain::Resync(_) => FrameType::Resync,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Plain::Data { body } => body.clone(),
            Plain::DataRk {
                ratchet_pk,
                absorb,
                body,
            } => {
                let mut out = Vec::with_capacity(33 + body.len());
                out.extend_from_slice(ratchet_pk);
                out.push(u8::from(*absorb));
                out.extend_from_slice(body);
                out
            }
            Plain::Chunk { chunk } => chunk.clone(),
            Plain::Ack { object_id } => object_id.to_be_bytes().to_vec(),
            Plain::Resync(fields) => {
                let mut out = Vec::with_capacity(17);
                out.extend_from_slice(&fields.epoch.to_be_bytes());
                out.extend_from_slice(&fields.block.to_be_bytes());
                out.extend_from_slice(&fields.ack_epoch.to_be_bytes());
                out.extend_from_slice(&fields.ack_block.to_be_bytes());
                out.push(u8::from(fields.capped));
                out
            }
        }
    }

    /// Parse a plaintext that has already opened. Length failures are M-06.
    pub fn parse(ty: FrameType, bytes: &[u8]) -> Result<Plain, FailureId> {
        match ty {
            FrameType::Data => {
                if bytes.is_empty() {
                    return Err(FailureId::M06);
                }
                Ok(Plain::Data {
                    body: bytes.to_vec(),
                })
            }
            FrameType::DataRk => {
                if bytes.len() < 33 || (bytes[32] != 0 && bytes[32] != 1) {
                    return Err(FailureId::M06);
                }
                let mut ratchet_pk = [0u8; 32];
                ratchet_pk.copy_from_slice(&bytes[..32]);
                Ok(Plain::DataRk {
                    ratchet_pk,
                    absorb: bytes[32] == 1,
                    body: bytes[33..].to_vec(),
                })
            }
            FrameType::Chunk => {
                if bytes.len() < 38 {
                    return Err(FailureId::M06);
                }
                Ok(Plain::Chunk {
                    chunk: bytes.to_vec(),
                })
            }
            FrameType::Ack => {
                if bytes.len() != 2 {
                    return Err(FailureId::M06);
                }
                Ok(Plain::Ack {
                    object_id: u16::from_be_bytes([bytes[0], bytes[1]]),
                })
            }
            FrameType::Resync => {
                if bytes.len() != 17 || (bytes[16] != 0 && bytes[16] != 1) {
                    return Err(FailureId::M06);
                }
                Ok(Plain::Resync(ResyncFields {
                    epoch: u32::from_be_bytes(bytes[0..4].try_into().unwrap_or([0; 4])),
                    block: u32::from_be_bytes(bytes[4..8].try_into().unwrap_or([0; 4])),
                    ack_epoch: u32::from_be_bytes(bytes[8..12].try_into().unwrap_or([0; 4])),
                    ack_block: u32::from_be_bytes(bytes[12..16].try_into().unwrap_or([0; 4])),
                    capped: bytes[16] == 1,
                }))
            }
        }
    }
}

/// A RESYNC type needs a resync entry; every other type needs a message entry (M-05).
pub fn source_fits(resync_entry: bool, ty: FrameType) -> Result<(), FailureId> {
    if resync_entry == ty.is_resync_type() {
        Ok(())
    } else {
        Err(FailureId::M05)
    }
}

/// Seal `plaintext` as a frame of type `ty` under `entry`, which stays where
/// it lies. The frame is `type || tag || seal`.
pub(crate) fn seal_with(
    entry: &Entry,
    ty: FrameType,
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut aad = [0u8; TYPE_LEN + TAG_LEN];
    aad[0] = ty.code();
    aad[1..].copy_from_slice(&entry.tag);
    let sealed =
        aead::try_seal(&entry.key, &entry.nonce, &aad, plaintext).map_err(CoreError::Prim)?;
    let mut frame = Vec::with_capacity(aad.len() + sealed.len());
    frame.extend_from_slice(&aad);
    frame.extend_from_slice(&sealed);
    Ok(frame)
}

/// Seal `plain` under `entry` and wipe the entry. The frame is `type || tag || seal`.
pub fn seal_frame(entry: Entry, plain: &Plain) -> Result<Vec<u8>, CoreError> {
    let body = Zeroizing::new(plain.encode());
    seal_with(&entry, plain.frame_type(), &body)
}

/// `open_frame`, calling `on_trial` once for each AEAD-Open that is run.
pub(crate) fn open_counted(
    candidates: &[&Entry],
    frame: &[u8],
    on_trial: &mut dyn FnMut(),
) -> Result<(usize, FrameType, Zeroizing<Vec<u8>>), FailureId> {
    if frame.len() < FRAME_OVERHEAD {
        return Err(FailureId::M01);
    }
    let ty = FrameType::from_code(frame[0]).ok_or(FailureId::M02)?;
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&frame[1..5]);
    let aad = &frame[..TYPE_LEN + TAG_LEN];
    let mut tried = 0usize;
    for (index, entry) in candidates.iter().enumerate() {
        // Tags travel in clear (§7.1), so this comparison need not be constant-time.
        if entry.tag != tag {
            continue;
        }
        if tried == MAX_CANDIDATES {
            break;
        }
        tried += 1;
        on_trial();
        if let Ok(plain) = aead::open(&entry.key, &entry.nonce, aad, &frame[TYPE_LEN + TAG_LEN..]) {
            return Ok((index, ty, Zeroizing::new(plain)));
        }
    }
    if tried == 0 {
        Err(FailureId::M03)
    } else {
        Err(FailureId::M04)
    }
}

/// Open `frame` with at most the first four candidates. A failure keeps every entry.
pub fn open_frame(
    candidates: &[&Entry],
    frame: &[u8],
) -> Result<(usize, FrameType, Vec<u8>), FailureId> {
    let (index, ty, mut plain) = open_counted(candidates, frame, &mut || {})?;
    Ok((index, ty, core::mem::take(&mut *plain)))
}

/// Tests of the crate-private entry helpers (unit "B", 2026-12-11: they kill
/// the mutants on `Entry::wipe` and `remove_wiped`). AI-written, no human review.
#[cfg(test)]
mod mutant_tests {
    use super::*;

    #[test]
    fn move_out_leaves_a_wiped_entry_behind() {
        let mut e = Entry::from_bytes(&[7u8; ENTRY_LEN], false);
        let moved = e.move_out();
        let mut left = [0xFFu8; ENTRY_LEN];
        assert!(e.write_wire(&mut left));
        assert_eq!(left, [0u8; ENTRY_LEN]);
        let mut got = [0u8; ENTRY_LEN];
        assert!(moved.write_wire(&mut got));
        assert_eq!(got, [7u8; ENTRY_LEN]);
    }

    #[test]
    fn remove_wiped_out_of_range_removes_nothing() {
        let mut v = alloc::vec![1u8, 2, 3];
        remove_wiped(&mut v, 3);
        assert_eq!(v, [1, 2, 3]);
        remove_wiped(&mut v, 0);
        assert_eq!(v, [2, 3]);
    }
}
