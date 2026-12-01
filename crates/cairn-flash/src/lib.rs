#![no_std]
#![forbid(unsafe_code)]
//! The store's [`Medium`] over NOR flash (specification §8, requirement R10).
//!
//! A NOR part programs bits from 1 to 0 only and erases whole blocks to
//! `0xff`. [`Nor`] is that device; [`FlashMedium`] lays the store out on it.
//! A device driver (ESP32-S3 SPI flash, later) implements [`Nor`]. The tests
//! run it on a simulated part. AI-written, no human review.
//!
//! Layout, in erase blocks:
//!
//! ```text
//! [ring sector 0 .. ring sector R-1][id 0 slot A][id 0 slot B][id 1 slot A] ...
//! ```
//!
//! - **Key ring.** Each ring sector is one erase block of
//!   `erase_size / 50` key locations. A location is erased (all `0xff`),
//!   destroyed (all `0x00`) or programmed. A key is destroyed by programming
//!   its location to zero in place (§8 case a): every bit of the key is
//!   cleared before `destroy_key_slot` returns, and it is read back. When a
//!   worn bit will not clear, the sector's other live slots are copied out
//!   and the sector is erased (case b). A sector is reclaimed the same way:
//!   live slots are copied out first, then the block is erased, so no stale
//!   copy of a key is left in a reclaimed sector.
//! - **Record slots.** Each record id has two fixed slots (A, B) of
//!   `blocks_per_record_slot` blocks, holding a 4-byte big-endian length and
//!   the record. There is no log: a write erases the slot's blocks and
//!   programs it, a destroy erases its blocks. Erases run from the last
//!   block to the first. A slot reads as erased only when every byte is
//!   `0xff`, so a torn erase reads as a programmed slot that does not open,
//!   and the store destroys it again.
//! - Every program is read back. A key location that does not read back
//!   is zeroed and another location is used; a record that does not read
//!   back is `Io`, so the store keeps the previous generation (it destroys
//!   the old key only after the new record is written).

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use cairn_store::{Medium, MediumError, RecordSlot, SlotAddr, KEY_SLOT_LEN};
use zeroize::Zeroize;

const LEN_FIELD: u32 = 4;
const SLOT: usize = KEY_SLOT_LEN;
const ERASED: [u8; SLOT] = [0xff; SLOT];
const ZERO: [u8; SLOT] = [0x00; SLOT];

/// A failed device operation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NorError {
    /// Power failed during the operation; it may be partly done.
    PowerLoss,
    /// Out of range, or the device could not finish it.
    Io,
}

impl From<NorError> for MediumError {
    fn from(error: NorError) -> Self {
        match error {
            NorError::PowerLoss => MediumError::PowerLoss,
            NorError::Io => MediumError::Io,
        }
    }
}

/// A NOR flash part. No operation is atomic.
pub trait Nor {
    /// Bytes per erase block.
    fn erase_size(&self) -> u32;
    /// Bytes on the part.
    fn capacity(&self) -> u32;
    /// Read `out.len()` bytes at `offset`.
    ///
    /// # Errors
    /// [`NorError::Io`] when the range is not on the part or the read failed.
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), NorError>;
    /// Program: each bit of `data` that is 0 clears that bit; a 1 changes
    /// nothing.
    ///
    /// # Errors
    /// [`NorError::PowerLoss`] or [`NorError::Io`].
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), NorError>;
    /// Erase block `block` to `0xff`.
    ///
    /// # Errors
    /// [`NorError::PowerLoss`] or [`NorError::Io`].
    fn erase(&mut self, block: u32) -> Result<(), NorError>;
}

/// Where the store lives on the part, in erase blocks from offset 0.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Geometry {
    /// Bytes per erase block; must equal [`Nor::erase_size`].
    pub erase_size: u32,
    /// Erase blocks of the key ring; at least 2 (§8: a new key slot goes into
    /// another sector).
    pub ring_sectors: u16,
    /// Record ids `0..record_ids` have slots. The store uses `0..=2s+2` for
    /// sessions `0..=s`.
    pub record_ids: u16,
    /// Erase blocks per record slot.
    pub blocks_per_record_slot: u16,
}

impl Geometry {
    fn slots_per_sector(&self) -> u32 {
        self.erase_size / SLOT as u32
    }

    fn record_slot_len(&self) -> Option<u32> {
        u32::from(self.blocks_per_record_slot).checked_mul(self.erase_size)
    }

    /// Erase blocks the layout takes, or `u32::MAX` when it overflows.
    #[must_use]
    pub fn blocks_needed(&self) -> u32 {
        u32::from(self.record_ids)
            .checked_mul(2)
            .and_then(|n| n.checked_mul(u32::from(self.blocks_per_record_slot)))
            .and_then(|n| n.checked_add(u32::from(self.ring_sectors)))
            .unwrap_or(u32::MAX)
    }

    /// Byte offset of record slot `slot` (0 = A, 1 = B) of `record_id`.
    #[must_use]
    pub fn record_slot_offset(&self, record_id: u16, slot: u32) -> Option<u32> {
        if record_id >= self.record_ids || slot > 1 {
            return None;
        }
        let index = u32::from(record_id).checked_mul(2)?.checked_add(slot)?;
        let block = index
            .checked_mul(u32::from(self.blocks_per_record_slot))?
            .checked_add(u32::from(self.ring_sectors))?;
        block.checked_mul(self.erase_size)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Erased,
    Destroyed,
    Live,
}

fn state(bytes: &[u8; SLOT]) -> State {
    if *bytes == ERASED {
        State::Erased
    } else if *bytes == ZERO {
        State::Destroyed
    } else {
        State::Live
    }
}

/// One read of the whole key ring. Wiped on drop: it holds every key.
struct Ring {
    cells: Vec<[u8; SLOT]>,
    per: usize,
}

impl Drop for Ring {
    fn drop(&mut self) {
        for cell in &mut self.cells {
            cell.zeroize();
        }
    }
}

fn addr(sector: usize, index: usize) -> SlotAddr {
    SlotAddr {
        sector: u16::try_from(sector).unwrap_or(u16::MAX),
        index: u16::try_from(index).unwrap_or(u16::MAX),
    }
}

impl Ring {
    fn sectors(&self) -> usize {
        self.cells.len() / self.per
    }

    fn sector(&self, sector: usize) -> &[[u8; SLOT]] {
        &self.cells[sector * self.per..(sector + 1) * self.per]
    }

    fn find_erased(&self, forbidden: Option<u16>, avoid: Option<u16>) -> Option<SlotAddr> {
        (0..self.sectors())
            .filter(|s| !matches_sector(*s, forbidden) && !matches_sector(*s, avoid))
            .find_map(|s| {
                self.sector(s)
                    .iter()
                    .position(|c| state(c) == State::Erased)
                    .map(|i| addr(s, i))
            })
    }

    /// A sector outside `forbidden` and `avoid` with nothing live and at least
    /// one destroyed location: erasing it loses nothing.
    fn spent_sector(&self, forbidden: Option<u16>, avoid: Option<u16>) -> Option<u16> {
        (0..self.sectors())
            .filter(|s| !matches_sector(*s, forbidden) && !matches_sector(*s, avoid))
            .find(|s| {
                let cells = self.sector(*s);
                cells.iter().any(|c| state(c) == State::Destroyed)
                    && !cells.iter().any(|c| state(c) == State::Live)
            })
            .and_then(|s| u16::try_from(s).ok())
    }

    fn has_copy_elsewhere(&self, sector: usize, bytes: &[u8; SLOT]) -> bool {
        (0..self.sectors())
            .filter(|s| *s != sector)
            .any(|s| self.sector(s).iter().any(|c| c == bytes))
    }

    /// Live locations of `sector`, other than `except`, whose only copy is there.
    fn slots_to_move(&self, sector: usize, except: Option<usize>) -> Vec<usize> {
        self.sector(sector)
            .iter()
            .enumerate()
            .filter(|(i, c)| {
                Some(*i) != except && state(c) == State::Live && !self.has_copy_elsewhere(sector, c)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn erased_outside(&self, sector: usize) -> usize {
        (0..self.sectors())
            .filter(|s| *s != sector)
            .map(|s| {
                self.sector(s)
                    .iter()
                    .filter(|c| state(c) == State::Erased)
                    .count()
            })
            .sum()
    }

    /// A sector outside `excluded` whose erase frees a location and whose live
    /// slots all fit into erased locations of other sectors (§8 case b).
    fn crowded_sector(&self, excluded: [Option<u16>; 2]) -> Option<u16> {
        (0..self.sectors())
            .filter(|s| !excluded.iter().any(|e| matches_sector(*s, *e)))
            .find(|s| {
                let cells = self.sector(*s);
                let to_move = self.slots_to_move(*s, None).len();
                let live = cells.iter().filter(|c| state(c) == State::Live).count();
                let frees = cells.iter().any(|c| state(c) == State::Destroyed) || to_move < live;
                frees && to_move <= self.erased_outside(*s)
            })
            .and_then(|s| u16::try_from(s).ok())
    }

    fn erased_total(&self) -> usize {
        self.cells
            .iter()
            .filter(|c| state(c) == State::Erased)
            .count()
    }
}

fn matches_sector(sector: usize, which: Option<u16>) -> bool {
    which.is_some_and(|w| usize::from(w) == sector)
}

/// The store's medium over a NOR part.
pub struct FlashMedium<F: Nor> {
    flash: F,
    geometry: Geometry,
    per: u32,
}

impl<F: Nor> FlashMedium<F> {
    /// Lays the store out on `flash`. Reads and writes nothing.
    ///
    /// # Errors
    /// [`MediumError::Io`] when the geometry does not match the part's erase
    /// size, holds no key location per sector, has fewer than two ring
    /// sectors, no room for a record, or does not fit on the part.
    pub fn new(flash: F, geometry: Geometry) -> Result<Self, MediumError> {
        let per = geometry.slots_per_sector();
        let fits = u64::from(geometry.blocks_needed()) * u64::from(geometry.erase_size)
            <= u64::from(flash.capacity());
        let ok = geometry.erase_size == flash.erase_size()
            && per >= 1
            && per <= u32::from(u16::MAX)
            && geometry.ring_sectors >= 2
            && geometry
                .record_slot_len()
                .is_some_and(|len| len > LEN_FIELD)
            && geometry.blocks_needed() != u32::MAX
            && fits;
        if !ok {
            return Err(MediumError::Io);
        }
        Ok(Self {
            flash,
            geometry,
            per,
        })
    }

    pub fn flash(&self) -> &F {
        &self.flash
    }

    pub fn flash_mut(&mut self) -> &mut F {
        &mut self.flash
    }

    pub fn into_flash(self) -> F {
        self.flash
    }

    pub fn geometry(&self) -> Geometry {
        self.geometry
    }

    fn total_locations(&self) -> usize {
        usize::from(self.geometry.ring_sectors) * self.per as usize
    }

    fn slot_offset(&self, at: SlotAddr) -> Result<u32, MediumError> {
        if at.sector >= self.geometry.ring_sectors || u32::from(at.index) >= self.per {
            return Err(MediumError::Io);
        }
        Ok(u32::from(at.sector) * self.geometry.erase_size + u32::from(at.index) * SLOT as u32)
    }

    fn read_ring(&self) -> Result<Ring, MediumError> {
        // One allocation at the final size: a growing Vec leaves copies.
        let mut cells = Vec::with_capacity(self.total_locations());
        for sector in 0..self.geometry.ring_sectors {
            for index in 0..self.per {
                cells.push([0u8; SLOT]);
                let at = SlotAddr {
                    sector,
                    index: u16::try_from(index).map_err(|_| MediumError::Io)?,
                };
                let offset = self.slot_offset(at)?;
                if let Some(cell) = cells.last_mut() {
                    if let Err(error) = self.flash.read(offset, cell) {
                        drop(Ring {
                            cells,
                            per: self.per as usize,
                        });
                        return Err(error.into());
                    }
                }
            }
        }
        Ok(Ring {
            cells,
            per: self.per as usize,
        })
    }

    fn read_slot(&self, at: SlotAddr) -> Result<[u8; SLOT], MediumError> {
        let mut out = [0u8; SLOT];
        self.flash.read(self.slot_offset(at)?, &mut out)?;
        Ok(out)
    }

    /// Program a key location and read it back. `Ok(false)`: it does not
    /// read back as programmed (a worn bit).
    fn program_slot(&mut self, at: SlotAddr, bytes: &[u8; SLOT]) -> Result<bool, MediumError> {
        self.flash.program(self.slot_offset(at)?, bytes)?;
        let mut back = self.read_slot(at)?;
        let same = back == *bytes;
        back.zeroize();
        Ok(same)
    }

    /// Program a key location to zero. `Ok(false)`: a bit stayed at one.
    fn zero_slot(&mut self, at: SlotAddr) -> Result<bool, MediumError> {
        self.program_slot(at, &ZERO)
    }

    fn erase_sector(&mut self, sector: u16) -> Result<(), MediumError> {
        Ok(self.flash.erase(u32::from(sector))?)
    }

    /// §8 case b: copy every live slot of `sector` (except `except`) whose
    /// only copy is there into an erased location of another sector. The
    /// caller erases the sector afterwards, never before.
    fn move_live_slots_out(&mut self, sector: u16, except: Option<u16>) -> Result<(), MediumError> {
        for _ in 0..=self.total_locations() {
            let ring = self.read_ring()?;
            let Some(index) = ring
                .slots_to_move(usize::from(sector), except.map(usize::from))
                .first()
                .copied()
            else {
                return Ok(());
            };
            let Some(target) = ring.find_erased(Some(sector), None) else {
                return Err(MediumError::NoErasedLocation);
            };
            let mut bytes = ring.sector(usize::from(sector))[index];
            drop(ring);
            let written = self.program_slot(target, &bytes);
            bytes.zeroize();
            if !written? {
                self.zero_slot(target)?;
            }
        }
        Err(MediumError::Io)
    }

    /// An erased location for a new slot, reclaiming a sector when the ring
    /// has none. `Ok(None)`: no room, nothing changed.
    fn make_room(
        &mut self,
        forbidden: Option<u16>,
        avoid: Option<u16>,
    ) -> Result<Option<SlotAddr>, MediumError> {
        if avoid.is_some() {
            let ring = self.read_ring()?;
            if let Some(at) = ring.find_erased(forbidden, avoid) {
                return Ok(Some(at));
            }
            if let Some(sector) = ring.spent_sector(forbidden, avoid) {
                drop(ring);
                self.erase_sector(sector)?;
                return Ok(self.read_ring()?.find_erased(forbidden, avoid));
            }
        }
        let ring = self.read_ring()?;
        if let Some(at) = ring.find_erased(forbidden, None) {
            return Ok(Some(at));
        }
        if let Some(sector) = ring.spent_sector(forbidden, None) {
            drop(ring);
            self.erase_sector(sector)?;
            return Ok(self.read_ring()?.find_erased(forbidden, None));
        }
        if let Some(sector) = ring.crowded_sector([forbidden, None]) {
            drop(ring);
            self.move_live_slots_out(sector, None)?;
            self.erase_sector(sector)?;
            return Ok(self.read_ring()?.find_erased(forbidden, None));
        }
        Ok(None)
    }

    /// Reclaim before the ring runs dry: while one sector's worth of erased
    /// locations or fewer is left, reclaim sectors (first those with nothing
    /// live, then those whose live slots fit elsewhere). The `pinned` sectors
    /// hold the slots the caller named and are not emptied. Bounded: a
    /// worn bit can keep a sector from ever looking reclaimed.
    fn keep_reserve(&mut self, pinned: [Option<u16>; 2]) -> Result<(), MediumError> {
        let reserve = self.per as usize;
        for _ in 0..=2 * usize::from(self.geometry.ring_sectors) {
            let ring = self.read_ring()?;
            if ring.erased_total() > reserve {
                return Ok(());
            }
            if let Some(sector) = ring.spent_sector(None, None) {
                drop(ring);
                self.erase_sector(sector)?;
            } else if let Some(sector) = ring.crowded_sector(pinned) {
                drop(ring);
                self.move_live_slots_out(sector, None)?;
                self.erase_sector(sector)?;
            } else {
                return Ok(());
            }
        }
        Ok(())
    }

    fn record_range(&self, record_id: u16, slot: RecordSlot) -> Result<(u32, u32), MediumError> {
        let which = match slot {
            RecordSlot::A => 0,
            RecordSlot::B => 1,
        };
        let offset = self
            .geometry
            .record_slot_offset(record_id, which)
            .ok_or(MediumError::Io)?;
        let len = self.geometry.record_slot_len().ok_or(MediumError::Io)?;
        Ok((offset, len))
    }

    fn region_erased(&self, offset: u32, len: u32) -> Result<bool, MediumError> {
        let mut chunk = [0u8; 64];
        let mut at = 0u32;
        while at < len {
            let n = core::cmp::min(64, len - at) as usize;
            self.flash.read(offset + at, &mut chunk[..n])?;
            if chunk[..n].iter().any(|b| *b != 0xff) {
                return Ok(false);
            }
            at += n as u32;
        }
        Ok(true)
    }

    /// Erase the blocks of a record slot that are not erased, last first.
    fn erase_record_region(&mut self, offset: u32, len: u32) -> Result<(), MediumError> {
        let size = self.geometry.erase_size;
        let first = offset / size;
        for block in (first..first + len / size).rev() {
            if !self.region_erased(block * size, size)? {
                self.flash.erase(block)?;
            }
        }
        Ok(())
    }
}

impl<F: Nor> Medium for FlashMedium<F> {
    fn key_slots(&self) -> Result<Vec<(SlotAddr, [u8; KEY_SLOT_LEN])>, MediumError> {
        let ring = self.read_ring()?;
        let mut out = Vec::with_capacity(self.total_locations());
        for (n, cell) in ring.cells.iter().enumerate() {
            if state(cell) != State::Erased {
                out.push((addr(n / ring.per, n % ring.per), *cell));
            }
        }
        Ok(out)
    }

    fn write_key_slot(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in_sector_of: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        self.write_key_slot_avoiding(bytes, not_in_sector_of, None)
    }

    fn write_key_slot_avoiding(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in_sector_of: Option<SlotAddr>,
        prefer_not_in_sector_of: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        let forbidden = not_in_sector_of.map(|a| a.sector);
        let avoid = prefer_not_in_sector_of.map(|a| a.sector);
        self.keep_reserve([forbidden, avoid])?;
        let mut worn = false;
        for _ in 0..self.total_locations() {
            let Some(at) = self.make_room(forbidden, avoid)? else {
                break;
            };
            if self.program_slot(at, bytes)? {
                return Ok(at);
            }
            // A worn bit: clear what was programmed and try another location.
            // What a zeroed location still holds is the worn bits only.
            worn = true;
            self.zero_slot(at)?;
        }
        Err(if worn {
            MediumError::Io
        } else {
            MediumError::NoErasedLocation
        })
    }

    fn destroy_key_slot(&mut self, at: SlotAddr) -> Result<(), MediumError> {
        self.slot_offset(at)?;
        if self.zero_slot(at)? {
            return Ok(());
        }
        // A bit stuck at one: the key's other bits are cleared already. Move
        // the sector's live slots out and erase it (§8 case b).
        self.move_live_slots_out(at.sector, Some(at.index))?;
        self.erase_sector(at.sector)?;
        let mut back = self.read_slot(at)?;
        let gone = matches!(state(&back), State::Erased | State::Destroyed);
        back.zeroize();
        if gone || self.zero_slot(at)? {
            Ok(())
        } else {
            Err(MediumError::Io)
        }
    }

    fn record_ids(&self) -> Result<Vec<u16>, MediumError> {
        let mut out = Vec::new();
        for id in 0..self.geometry.record_ids {
            for slot in [RecordSlot::A, RecordSlot::B] {
                let (offset, len) = self.record_range(id, slot)?;
                if !self.region_erased(offset, len)? {
                    out.push(id);
                    break;
                }
            }
        }
        Ok(out)
    }

    fn read_record(
        &self,
        record_id: u16,
        slot: RecordSlot,
    ) -> Result<Option<Vec<u8>>, MediumError> {
        // An id outside the layout has no slot and so holds nothing (the
        // store's format reads every hot and cold id of 64 sessions).
        if record_id >= self.geometry.record_ids {
            return Ok(None);
        }
        let (offset, len) = self.record_range(record_id, slot)?;
        if self.region_erased(offset, len)? {
            return Ok(None);
        }
        let mut raw = vec![0u8; len as usize];
        self.flash.read(offset, &mut raw)?;
        let stored = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        if stored <= len - LEN_FIELD {
            let end = (LEN_FIELD + stored) as usize;
            return Ok(Some(raw[LEN_FIELD as usize..end].to_vec()));
        }
        // A torn length: the bytes are not a record, and are not erased.
        Ok(Some(raw))
    }

    fn write_record(
        &mut self,
        record_id: u16,
        slot: RecordSlot,
        bytes: &[u8],
    ) -> Result<(), MediumError> {
        let (offset, len) = self.record_range(record_id, slot)?;
        let stored = u32::try_from(bytes.len()).map_err(|_| MediumError::Io)?;
        if stored > len - LEN_FIELD {
            return Err(MediumError::Io);
        }
        self.erase_record_region(offset, len)?;
        let mut frame = Vec::with_capacity(bytes.len() + LEN_FIELD as usize);
        frame.extend_from_slice(&stored.to_be_bytes());
        frame.extend_from_slice(bytes);
        self.flash.program(offset, &frame)?;
        let mut back = vec![0u8; frame.len()];
        self.flash.read(offset, &mut back)?;
        if back == frame {
            Ok(())
        } else {
            Err(MediumError::Io)
        }
    }

    fn destroy_record(&mut self, record_id: u16, slot: RecordSlot) -> Result<(), MediumError> {
        let (offset, len) = self.record_range(record_id, slot)?;
        self.erase_record_region(offset, len)
    }
}
