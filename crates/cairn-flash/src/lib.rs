#![no_std]
#![forbid(unsafe_code)]
//! Stub (red phase).

extern crate alloc;

use alloc::vec::Vec;
use cairn_store::{Medium, MediumError, RecordSlot, SlotAddr, KEY_SLOT_LEN};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NorError {
    PowerLoss,
    Io,
}

pub trait Nor {
    fn erase_size(&self) -> u32;
    fn capacity(&self) -> u32;
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), NorError>;
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), NorError>;
    fn erase(&mut self, block: u32) -> Result<(), NorError>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Geometry {
    pub erase_size: u32,
    pub ring_sectors: u16,
    pub record_ids: u16,
    pub blocks_per_record_slot: u16,
}

impl Geometry {
    #[must_use]
    pub fn blocks_needed(&self) -> u32 {
        0
    }
    #[must_use]
    pub fn record_slot_offset(&self, _record_id: u16, _slot: u32) -> Option<u32> {
        None
    }
}

pub struct FlashMedium<F: Nor> {
    flash: F,
}

impl<F: Nor> FlashMedium<F> {
    /// # Errors
    /// Stub.
    pub fn new(flash: F, _geometry: Geometry) -> Result<Self, MediumError> {
        Ok(Self { flash })
    }
    pub fn flash(&self) -> &F {
        &self.flash
    }
    pub fn flash_mut(&mut self) -> &mut F {
        &mut self.flash
    }
}

impl<F: Nor> Medium for FlashMedium<F> {
    fn key_slots(&self) -> Result<Vec<(SlotAddr, [u8; KEY_SLOT_LEN])>, MediumError> {
        Err(MediumError::Io)
    }
    fn write_key_slot(
        &mut self,
        _bytes: &[u8; KEY_SLOT_LEN],
        _not_in_sector_of: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        Err(MediumError::Io)
    }
    fn destroy_key_slot(&mut self, _at: SlotAddr) -> Result<(), MediumError> {
        Err(MediumError::Io)
    }
    fn record_ids(&self) -> Result<Vec<u16>, MediumError> {
        Err(MediumError::Io)
    }
    fn read_record(&self, _id: u16, _slot: RecordSlot) -> Result<Option<Vec<u8>>, MediumError> {
        Err(MediumError::Io)
    }
    fn write_record(&mut self, _id: u16, _slot: RecordSlot, _b: &[u8]) -> Result<(), MediumError> {
        Err(MediumError::Io)
    }
    fn destroy_record(&mut self, _id: u16, _slot: RecordSlot) -> Result<(), MediumError> {
        Err(MediumError::Io)
    }
}
