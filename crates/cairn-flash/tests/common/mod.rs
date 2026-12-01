//! Test instruments for `cairn-flash`: a simulated NOR flash, a seeded
//! entropy source and the flash-dump check of R10. Test code only; nothing
//! here is in a firmware image. AI-written, no human review.
#![allow(dead_code)]

use std::collections::HashSet;

use cairn_flash::{FlashMedium, Geometry, Nor, NorError};
use cairn_primitives::{CheckedEntropy, Entropy, PrimError};
use cairn_store::keyring::decode_slot;
use cairn_store::{Medium, Store, KEY_SLOT_LEN};

/// Simulated NOR flash.
///
/// - A program can only move bits from 1 to 0: the new byte is `old & data`.
/// - An erase sets every byte of one block to `0xff`.
/// - `cut_at(n, torn)`: device step `n` (the first is 0) and every later one
///   fail with `PowerLoss`. With `torn`, step `n` is half done first: a
///   program programs the first half of its bytes, an erase erases the first
///   half of the block and moves the rest only partly towards one
///   (`byte | 0xf0`).
/// - Stuck bits: a bit stuck at one is never cleared by a program; a bit
///   stuck at zero is never set by an erase.
/// - `programs()` keeps the intended bytes of every program, torn ones
///   included, so a test knows every key that ever reached the chip.
pub struct SimNor {
    bytes: Vec<u8>,
    erase_size: u32,
    steps: u64,
    cut: Option<(u64, bool)>,
    dead: bool,
    stuck_one: Vec<(usize, u8)>,
    stuck_zero: Vec<(usize, u8)>,
    programs: Vec<(u32, Vec<u8>)>,
    erases: Vec<u32>,
}

impl SimNor {
    pub fn new(blocks: u32, erase_size: u32) -> Self {
        Self {
            bytes: vec![0xff; (blocks * erase_size) as usize],
            erase_size,
            steps: 0,
            cut: None,
            dead: false,
            stuck_one: Vec::new(),
            stuck_zero: Vec::new(),
            programs: Vec::new(),
            erases: Vec::new(),
        }
    }

    pub fn cut_at(&mut self, step: u64, torn: bool) {
        self.cut = Some((step, torn));
    }

    /// Power returns: the fault is cleared, the bytes stay.
    pub fn reboot(&mut self) {
        self.cut = None;
        self.dead = false;
    }

    pub fn steps(&self) -> u64 {
        self.steps
    }

    pub fn dump(&self) -> &[u8] {
        &self.bytes
    }

    pub fn programs(&self) -> &[(u32, Vec<u8>)] {
        &self.programs
    }

    /// Blocks erased, in order, torn erases included.
    pub fn erases(&self) -> &[u32] {
        &self.erases
    }

    pub fn stick_one(&mut self, offset: usize, mask: u8) {
        self.stuck_one.push((offset, mask));
        self.apply_stuck();
    }

    pub fn stick_zero(&mut self, offset: usize, mask: u8) {
        self.stuck_zero.push((offset, mask));
        self.apply_stuck();
    }

    fn apply_stuck(&mut self) {
        for (offset, mask) in &self.stuck_one {
            self.bytes[*offset] |= *mask;
        }
        for (offset, mask) in &self.stuck_zero {
            self.bytes[*offset] &= !*mask;
        }
    }

    /// `Ok(false)` to run the step whole, `Ok(true)` to run it half and then
    /// fail, `Err` to fail before it.
    fn gate(&mut self) -> Result<bool, NorError> {
        if self.dead {
            return Err(NorError::PowerLoss);
        }
        let step = self.steps;
        self.steps += 1;
        match self.cut {
            Some((at, torn)) if at == step => {
                self.dead = true;
                if torn {
                    Ok(true)
                } else {
                    Err(NorError::PowerLoss)
                }
            }
            _ => Ok(false),
        }
    }
}

impl Nor for SimNor {
    fn erase_size(&self) -> u32 {
        self.erase_size
    }

    fn capacity(&self) -> u32 {
        self.bytes.len() as u32
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), NorError> {
        let start = offset as usize;
        let end = start.checked_add(out.len()).ok_or(NorError::Io)?;
        out.copy_from_slice(self.bytes.get(start..end).ok_or(NorError::Io)?);
        Ok(())
    }

    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), NorError> {
        let start = offset as usize;
        if start + data.len() > self.bytes.len() {
            return Err(NorError::Io);
        }
        let torn = self.gate()?;
        self.programs.push((offset, data.to_vec()));
        let done = if torn { data.len() / 2 } else { data.len() };
        for (i, byte) in data.iter().enumerate().take(done) {
            self.bytes[start + i] &= *byte;
        }
        self.apply_stuck();
        if torn {
            Err(NorError::PowerLoss)
        } else {
            Ok(())
        }
    }

    fn erase(&mut self, block: u32) -> Result<(), NorError> {
        let size = self.erase_size as usize;
        let start = (block as usize) * size;
        if start + size > self.bytes.len() {
            return Err(NorError::Io);
        }
        let torn = self.gate()?;
        self.erases.push(block);
        for i in 0..size {
            if !torn || i < size / 2 {
                self.bytes[start + i] = 0xff;
            } else {
                self.bytes[start + i] |= 0xf0;
            }
        }
        self.apply_stuck();
        if torn {
            Err(NorError::PowerLoss)
        } else {
            Ok(())
        }
    }
}

/// Seeded splitmix64 bytes: keys drawn from it look random, so an 8-byte
/// window of a key never matches erased (`0xff`) or destroyed (`0x00`) flash
/// by accident.
pub struct MixEntropy(u64);

impl Entropy for MixEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        for chunk in out.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

pub fn entropy(seed: u64) -> CheckedEntropy<MixEntropy> {
    CheckedEntropy::new(MixEntropy(seed))
}

pub fn fp(n: u8) -> [u8; 32] {
    let mut out = [0x5a; 32];
    out[0] = n;
    out[31] = n.wrapping_mul(7).wrapping_add(3);
    out
}

/// Test geometry: 256-byte erase blocks (5 key slots per ring sector), so a
/// short script runs the ring through sector reclaims; 3 ring sectors;
/// record ids 0 to 6 (the global record and sessions 0 to 2); 12 blocks per
/// record slot (3068 bytes of record), room for the empty global record.
pub fn small_geometry() -> Geometry {
    Geometry {
        erase_size: 256,
        ring_sectors: 3,
        record_ids: 7,
        blocks_per_record_slot: 12,
    }
}

pub fn small_flash() -> FlashMedium<SimNor> {
    let geometry = small_geometry();
    let nor = SimNor::new(geometry.blocks_needed(), geometry.erase_size);
    FlashMedium::new(nor, geometry).expect("geometry fits")
}

/// Every wrapping key that was ever sent to the chip in a key-slot program.
pub fn keys_ever(nor: &SimNor) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    for (_, data) in nor.programs() {
        if data.len() != KEY_SLOT_LEN {
            continue;
        }
        if let Some(slot) = decode_slot(data) {
            let key = *slot.key.expose();
            if !out.contains(&key) {
                out.push(key);
            }
        }
    }
    out
}

/// Every 8-byte window of `secret`.
fn windows(secret: &[u8]) -> Vec<[u8; 8]> {
    secret
        .windows(8)
        .map(|w| {
            let mut a = [0u8; 8];
            a.copy_from_slice(w);
            a
        })
        .collect()
}

/// The R10 dump check. `listed` are the record ids the store still holds
/// (the global record 0 and the hot ids of listed sessions). For each of
/// them the dump holds valid key slots of exactly one key. Every other key
/// that ever reached the chip is gone: no 8-byte window of it is anywhere in
/// the dump. No 8-byte window of any plaintext in `plaintexts` is in the
/// dump. Returns a description of the first violation.
pub fn check_dump(
    medium: &FlashMedium<SimNor>,
    listed: &[u16],
    plaintexts: &[&[u8]],
) -> Result<(), String> {
    let nor = medium.flash();
    let dump = nor.dump();
    let slots = medium
        .key_slots()
        .map_err(|e| format!("key_slots: {e:?}"))?;
    let mut live: Vec<[u8; 32]> = Vec::new();
    for id in listed {
        let mut keys: Vec<[u8; 32]> = Vec::new();
        for (_, bytes) in &slots {
            if let Some(slot) = decode_slot(bytes) {
                if slot.record_id == *id && !keys.contains(slot.key.expose()) {
                    keys.push(*slot.key.expose());
                }
            }
        }
        if keys.len() != 1 {
            return Err(format!("record {id} has {} distinct keys", keys.len()));
        }
        live.extend(keys);
    }
    let mut banned: HashSet<[u8; 8]> = HashSet::new();
    for key in keys_ever(nor) {
        if !live.contains(&key) {
            banned.extend(windows(&key));
        }
    }
    for plain in plaintexts {
        banned.extend(windows(plain));
    }
    for (at, window) in dump.windows(8).enumerate() {
        let mut a = [0u8; 8];
        a.copy_from_slice(window);
        if banned.contains(&a) {
            return Err(format!("deleted secret window at flash offset {at}"));
        }
    }
    Ok(())
}

/// Record ids the store lists: the global record and each listed hot id.
pub fn listed_ids<M: Medium>(store: &Store<M>) -> Vec<u16> {
    let mut ids = vec![0u16];
    for (s, row) in store.table().entries.iter().enumerate() {
        if row.is_some() {
            ids.push(2 * s as u16 + 1);
        }
    }
    ids
}
