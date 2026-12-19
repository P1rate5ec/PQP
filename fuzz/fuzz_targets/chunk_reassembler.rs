//! Fuzz target: the chunk reassembler on chunks an outsider sends (unit "B",
//! 2026-12-11; AI-written, no human review). Mode 0 feeds raw chunks; mode 1
//! chunks a fuzz object, drops and duplicates chunks from a mask, and checks
//! the rebuild. Properties: no panic; `Internal` never comes from received
//! chunks; a delivered object has the length its header carried; an object id
//! is delivered at most once while it is in the completed memory (16 ids).
#![no_main]

use cairn_chunk::{ChunkError, Chunker, Reassembler, CHUNK_HEADER_LEN};
use libfuzzer_sys::fuzz_target;

const COMPLETED_MEMORY: usize = 16;

fn check_delivery(
    delivered: &mut Vec<u16>,
    out: Result<Option<(u16, Vec<u8>)>, ChunkError>,
    header_len: Option<usize>,
) -> Option<Vec<u8>> {
    assert_ne!(out, Err(ChunkError::Internal), "Internal from received chunks");
    let (id, object) = out.ok()??;
    if let Some(len) = header_len {
        assert_eq!(object.len(), len, "object length differs from the header");
    }
    let recent = delivered.iter().rev().take(COMPLETED_MEMORY);
    assert!(
        !recent.clone().any(|d| *d == id),
        "object {id} delivered twice within the completed memory"
    );
    delivered.push(id);
    Some(object)
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let mut r = Reassembler::new(usize::from(mode >> 4) + 1);
    let mut delivered = Vec::new();
    if mode & 1 == 0 {
        // Raw chunks: u8 length, then the chunk.
        let mut at = rest;
        while let Some((&len, tail)) = at.split_first() {
            let len = usize::from(len).min(tail.len());
            let (chunk, next) = tail.split_at(len);
            let header_len = chunk
                .get(4..CHUNK_HEADER_LEN)
                .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])));
            if len % 7 == 3 {
                let _ = r.discard(u16::from(len as u8));
            }
            let _ = check_delivery(&mut delivered, r.push(chunk), header_len);
            at = next;
        }
    } else {
        // Object round trip: payload length, 32-byte keep mask, object.
        if rest.len() < 34 {
            return;
        }
        let payload = 32 + usize::from(rest[0]) % 218;
        let mask = &rest[1..33];
        let object = &rest[33..];
        let Ok(mut chunker) = Chunker::new(7, object, payload) else { return };
        let k = usize::from(chunker.k());
        let mut kept = 0usize;
        let mut got = None;
        for index in 0..=254u8 {
            let bit = mask[usize::from(index) / 8] >> (index % 8) & 1;
            if bit == 0 {
                continue;
            }
            let chunk = chunker.chunk_at(index).expect("chunk_at in range");
            kept += 1;
            let first = check_delivery(&mut delivered, r.push(&chunk), Some(object.len()));
            // A duplicate of an accepted chunk is never a second delivery.
            let again = check_delivery(&mut delivered, r.push(&chunk), Some(object.len()));
            assert!(again.is_none());
            if let Some(o) = first {
                assert!(got.is_none());
                assert_eq!(kept, k, "delivered before k distinct chunks");
                got = Some(o);
            }
        }
        if kept >= k {
            assert_eq!(got.as_deref(), Some(object), "rebuild differs from the object");
        } else {
            assert!(got.is_none());
        }
    }
});
