#![no_std]
#![forbid(unsafe_code)]
//! Erasure-coded chunking of a small object into LoRa-sized pieces.
//!
//! A [`Chunker`] splits an object into `k` data chunks and derives parity chunks
//! from them with a systematic Reed-Solomon code over GF(2^8). A [`Reassembler`]
//! rebuilds the object from any `k` distinct chunks. Chunks are not authenticated
//! here; a later layer wraps each one in an encrypted frame.
//!
//! Chunk wire format: `object_id u16 BE | k u8 | index u8 | object_len u16 BE |
//! payload`. Indices `0..k` are data, `k..255` are parity. Every chunk of an
//! object has the same payload length, taken by the receiver from the first chunk.

extern crate alloc;

use alloc::vec::Vec;
use reed_solomon_erasure::galois_8::{mul_slice_xor, ReedSolomon};

/// Bytes before the payload: object_id u16 BE, k u8, index u8, object_len u16 BE.
pub const CHUNK_HEADER_LEN: usize = 6;
/// Most data chunks one object may have.
pub const MAX_K: u8 = 64;
/// Chunks one object can emit: indices 0 to 254.
pub const MAX_CHUNKS: u16 = 255;
/// Largest object in bytes.
pub const MAX_OBJECT_LEN: usize = 16_384;

/// Smallest and largest chunk payload the chunker accepts.
const MIN_PAYLOAD_LEN: usize = 32;
const MAX_PAYLOAD_LEN: usize = 249;
/// Completed object ids remembered so late chunks are not a second delivery.
const COMPLETED_MEMORY: usize = 16;
const TOTAL_SHARDS: usize = MAX_CHUNKS as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkError {
    ObjectEmpty,
    ObjectTooLarge,
    PayloadLenOutOfRange,
    /// A received chunk is malformed on its own.
    BadHeader,
    /// A received chunk disagrees with earlier chunks of the same object.
    InconsistentHeader,
    /// Every slot for an object in progress is taken.
    BufferFull,
    /// The erasure code failed on input that passed every check: a bug or a broken
    /// dependency, never a property of the received chunks.
    Internal,
}

/// Header of one chunk, validated.
#[derive(Debug, Clone, Copy)]
struct Header {
    object_id: u16,
    k: u8,
    index: u8,
    object_len: u16,
    payload_len: usize,
}

fn rs_for(k: u8) -> Result<ReedSolomon, ChunkError> {
    let data = usize::from(k);
    ReedSolomon::new(data, TOTAL_SHARDS - data).map_err(|_| ChunkError::Internal)
}

/// Splits one object into chunks, data first and then parity.
pub struct Chunker {
    object_id: u16,
    object_len: u16,
    k: u8,
    payload_len: usize,
    /// The object, zero-padded to `k * payload_len`.
    data: Vec<u8>,
    /// Next index handed out by `next_chunk`; `chunk_at` does not touch it.
    next_index: u16,
}

impl Chunker {
    /// `chunk_payload_len` must be 32 to 249 bytes.
    pub fn new(
        object_id: u16,
        object: &[u8],
        chunk_payload_len: usize,
    ) -> Result<Self, ChunkError> {
        if !(MIN_PAYLOAD_LEN..=MAX_PAYLOAD_LEN).contains(&chunk_payload_len) {
            return Err(ChunkError::PayloadLenOutOfRange);
        }
        if object.is_empty() {
            return Err(ChunkError::ObjectEmpty);
        }
        if object.len() > MAX_OBJECT_LEN {
            return Err(ChunkError::ObjectTooLarge);
        }
        let k = object.len().div_ceil(chunk_payload_len);
        if k > usize::from(MAX_K) {
            return Err(ChunkError::ObjectTooLarge);
        }
        let object_len = u16::try_from(object.len()).map_err(|_| ChunkError::ObjectTooLarge)?;
        let mut data = Vec::with_capacity(k * chunk_payload_len);
        data.extend_from_slice(object);
        data.resize(k * chunk_payload_len, 0);
        Ok(Self {
            object_id,
            object_len,
            k: u8::try_from(k).map_err(|_| ChunkError::ObjectTooLarge)?,
            payload_len: chunk_payload_len,
            data,
            next_index: 0,
        })
    }

    /// Number of data chunks, which is also the number of chunks needed to rebuild.
    pub fn k(&self) -> u8 {
        self.k
    }

    /// The next chunk, or `None` after index 254 (255 chunks in all).
    pub fn next_chunk(&mut self) -> Option<Vec<u8>> {
        let index = u8::try_from(self.next_index).ok().filter(|&i| i < 255)?;
        let chunk = self.chunk_at(index).ok()?;
        self.next_index += 1;
        Some(chunk)
    }

    /// The chunk with this index, for any index the header allows (0 to 254, data
    /// then parity). Deterministic: the same index always gives the same bytes,
    /// however often `next_chunk` was called, so emission can restart at index 0.
    /// Does not move the `next_chunk` position. Index 255 is `BadHeader`.
    pub fn chunk_at(&mut self, index: u8) -> Result<Vec<u8>, ChunkError> {
        if index == u8::MAX {
            return Err(ChunkError::BadHeader);
        }
        let parity;
        let payload = if index < self.k {
            let start = usize::from(index) * self.payload_len;
            self.data
                .get(start..start + self.payload_len)
                .ok_or(ChunkError::Internal)?
        } else {
            parity = self.parity_shard(usize::from(index - self.k))?;
            parity.as_slice()
        };
        let mut chunk = Vec::with_capacity(CHUNK_HEADER_LEN + payload.len());
        chunk.extend_from_slice(&self.object_id.to_be_bytes());
        chunk.push(self.k);
        chunk.push(index);
        chunk.extend_from_slice(&self.object_len.to_be_bytes());
        chunk.extend_from_slice(payload);
        Ok(chunk)
    }

    /// The parity shard `row` (0 is index `k`), and no other: a sender that emits a
    /// few parity chunks does not pay for all `255 - k` of them. A parity byte is a
    /// sum of the data bytes at its position, each times a coefficient of the row.
    /// Encoding the `k` unit vectors gives those coefficients. A row does not
    /// depend on how many rows follow it, so the encoder is built only up to `row`.
    fn parity_shard(&self, row: usize) -> Result<Vec<u8>, ChunkError> {
        let k = usize::from(self.k);
        let rs = ReedSolomon::new(k, row + 1).map_err(|_| ChunkError::Internal)?;
        let mut units = alloc::vec![0u8; k * k];
        for i in 0..k {
            units[i * k + i] = 1;
        }
        let units: Vec<&[u8]> = units.chunks(k).collect();
        let mut rows = alloc::vec![0u8; (row + 1) * k];
        let mut rows_mut: Vec<&mut [u8]> = rows.chunks_mut(k).collect();
        rs.encode_sep(&units, &mut rows_mut)
            .map_err(|_| ChunkError::Internal)?;
        let coefficients = rows.get(row * k..).ok_or(ChunkError::Internal)?;
        let mut shard = alloc::vec![0u8; self.payload_len];
        for (c, data) in coefficients.iter().zip(self.data.chunks(self.payload_len)) {
            mul_slice_xor(*c, data, &mut shard);
        }
        Ok(shard)
    }
}

/// One object in progress: at most `k` distinct chunk payloads.
struct Pending {
    object_id: u16,
    k: u8,
    object_len: u16,
    payload_len: usize,
    chunks: Vec<(u8, Vec<u8>)>,
}

/// Rebuilds objects from chunks and holds a bounded amount of state.
///
/// An object in progress holds at most `k <= 64` chunk payloads of at most 249
/// bytes, so the reassembler holds at most `max_objects * 64 * 249` payload bytes.
/// It never evicts an object in progress to make room.
pub struct Reassembler {
    max_objects: usize,
    pending: Vec<Pending>,
    completed: [u16; COMPLETED_MEMORY],
    completed_len: usize,
    completed_next: usize,
}

impl Reassembler {
    pub fn new(max_objects: usize) -> Self {
        Self {
            max_objects,
            pending: Vec::new(),
            completed: [0; COMPLETED_MEMORY],
            completed_len: 0,
            completed_next: 0,
        }
    }

    /// Payload bytes currently held for objects in progress.
    pub fn held_payload_bytes(&self) -> usize {
        self.pending
            .iter()
            .flat_map(|p| p.chunks.iter())
            .map(|(_, payload)| payload.len())
            .sum()
    }

    /// Feed one received chunk. Returns the object once `k` distinct chunks of it
    /// have arrived, exactly once; duplicates and late chunks return `Ok(None)`.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Option<(u16, Vec<u8>)>, ChunkError> {
        let header = parse_header(chunk)?;
        if self.is_completed(header.object_id) {
            return Ok(None);
        }
        let payload = &chunk[CHUNK_HEADER_LEN..];
        let slot = match self
            .pending
            .iter()
            .position(|p| p.object_id == header.object_id)
        {
            Some(slot) => {
                let pending = &self.pending[slot];
                if pending.k != header.k
                    || pending.object_len != header.object_len
                    || pending.payload_len != header.payload_len
                {
                    return Err(ChunkError::InconsistentHeader);
                }
                slot
            }
            None => {
                if self.pending.len() >= self.max_objects {
                    return Err(ChunkError::BufferFull);
                }
                self.pending.push(Pending {
                    object_id: header.object_id,
                    k: header.k,
                    object_len: header.object_len,
                    payload_len: header.payload_len,
                    chunks: Vec::new(),
                });
                self.pending.len() - 1
            }
        };
        let pending = &mut self.pending[slot];
        if pending
            .chunks
            .iter()
            .any(|(index, _)| *index == header.index)
        {
            return Ok(None);
        }
        pending.chunks.push((header.index, payload.to_vec()));
        if pending.chunks.len() < usize::from(pending.k) {
            return Ok(None);
        }
        let done = self.pending.swap_remove(slot);
        let object_id = done.object_id;
        // A fresh `ReedSolomon` per rebuild, dropped when it returns. The library
        // keeps every decode matrix it builds in a per-instance cache of up to 254
        // entries (one per distinct erasure pattern); keeping the instance between
        // pushes would let hostile chunk patterns grow memory past the stated bound.
        let rs = rs_for(done.k)?;
        let object = rebuild(done, &rs)?;
        self.remember_completed(object_id);
        Ok(Some((object_id, object)))
    }

    /// Drop the object in progress with this id and free its payloads. Returns
    /// true if one was dropped. The id is not added to the completed set. The
    /// reassembler never drops an object by itself; the caller decides.
    pub fn discard(&mut self, object_id: u16) -> bool {
        match self.pending.iter().position(|p| p.object_id == object_id) {
            Some(slot) => {
                self.pending.swap_remove(slot);
                true
            }
            None => false,
        }
    }

    fn is_completed(&self, object_id: u16) -> bool {
        self.completed[..self.completed_len].contains(&object_id)
    }

    fn remember_completed(&mut self, object_id: u16) {
        self.completed[self.completed_next] = object_id;
        self.completed_next = (self.completed_next + 1) % COMPLETED_MEMORY;
        self.completed_len = (self.completed_len + 1).min(COMPLETED_MEMORY);
    }
}

fn parse_header(chunk: &[u8]) -> Result<Header, ChunkError> {
    let Some([id_hi, id_lo, k, index, len_hi, len_lo]) = chunk.first_chunk::<CHUNK_HEADER_LEN>()
    else {
        return Err(ChunkError::BadHeader);
    };
    let (k, index) = (*k, *index);
    let object_len = u16::from_be_bytes([*len_hi, *len_lo]);
    let payload_len = chunk.len() - CHUNK_HEADER_LEN;
    if k == 0
        || k > MAX_K
        || index == u8::MAX
        || object_len == 0
        || !(MIN_PAYLOAD_LEN..=MAX_PAYLOAD_LEN).contains(&payload_len)
        || usize::from(object_len) > usize::from(k) * payload_len
    {
        return Err(ChunkError::BadHeader);
    }
    Ok(Header {
        object_id: u16::from_be_bytes([*id_hi, *id_lo]),
        k,
        index,
        object_len,
        payload_len,
    })
}

/// Rebuild from exactly `k` distinct chunks, moving their payloads. A failure here
/// cannot come from the received chunks (they are distinct, in range and
/// consistent), so it is `Internal`.
fn rebuild(pending: Pending, rs: &ReedSolomon) -> Result<Vec<u8>, ChunkError> {
    let k = usize::from(pending.k);
    let (payload_len, object_len) = (pending.payload_len, usize::from(pending.object_len));
    let mut shards: Vec<Option<Vec<u8>>> = alloc::vec![None; TOTAL_SHARDS];
    for (index, payload) in pending.chunks {
        shards[usize::from(index)] = Some(payload);
    }
    if shards[..k].iter().any(Option::is_none) {
        rs.reconstruct_data(&mut shards)
            .map_err(|_| ChunkError::Internal)?;
    }
    let mut object = Vec::with_capacity(k * payload_len);
    for shard in &shards[..k] {
        object.extend_from_slice(shard.as_deref().ok_or(ChunkError::Internal)?);
    }
    object.truncate(object_len);
    Ok(object)
}

#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    /// A failure inside the erasure code is `Internal`, not a claim that the
    /// sender's header was inconsistent. Not reachable through `push` (a valid
    /// `Pending` always rebuilds), so a broken `Pending` is built by hand: three
    /// copies of index 0 for `k = 3`, which leaves too few distinct shards.
    #[test]
    fn rebuild_failure_is_internal_not_inconsistent_header() {
        let broken = Pending {
            object_id: 1,
            k: 3,
            object_len: 90,
            payload_len: 32,
            chunks: alloc::vec![
                (0, alloc::vec![1; 32]),
                (0, alloc::vec![1; 32]),
                (0, alloc::vec![1; 32]),
            ],
        };
        let rs = rs_for(3).unwrap();
        assert_eq!(rebuild(broken, &rs), Err(ChunkError::Internal));
    }

    /// A parity chunk is computed alone. Its bytes
    /// are the ones the full encoder of all `255 - k` shards gives.
    #[test]
    fn a_parity_chunk_alone_equals_the_full_encoding() {
        for (k, payload_len) in [(1u8, 32usize), (2, 33), (12, 206), (64, 249)] {
            let len = (usize::from(k) * payload_len - 5).min(MAX_OBJECT_LEN);
            let object: Vec<u8> = (0..len).map(|i| (i * 31 + i / 256) as u8).collect();
            let mut chunker = Chunker::new(9, &object, payload_len).unwrap();
            assert_eq!(chunker.k(), k);
            let data: Vec<&[u8]> = chunker.data.chunks(payload_len).collect();
            let mut full = alloc::vec![alloc::vec![0u8; payload_len]; TOTAL_SHARDS - data.len()];
            rs_for(k).unwrap().encode_sep(&data, &mut full).unwrap();
            for (row, shard) in full.iter().enumerate() {
                if k == 64 && row % 19 != 0 && row != full.len() - 1 {
                    continue;
                }
                let index = u8::try_from(usize::from(k) + row).unwrap();
                let chunk = chunker.chunk_at(index).unwrap();
                assert_eq!(&chunk[CHUNK_HEADER_LEN..], shard.as_slice(), "{k} {row}");
            }
        }
    }
}
