//! Bounded model-checking harnesses (`make kani`; compiled only by `cargo kani`).
//! AI-written, no human review, not a security claim: each harness checks its
//! property for every input inside the stated bound and nothing beyond it.

use super::*;

/// Longest chunk the harnesses build: the header and the smallest payload
/// the parser accepts (32) plus two, so lengths on both sides of the
/// payload floor are covered. Lengths above it reach no new branch of
/// `parse_header` except the 249-byte ceiling, which `parse_header_len_only`
/// covers for every length.
const BOUND: usize = CHUNK_HEADER_LEN + MIN_PAYLOAD_LEN + 2;

/// R9: `parse_header` never panics on any chunk of up to `BOUND` bytes, and
/// a header it accepts satisfies every bound the reassembler relies on.
#[kani::proof]
fn parse_header_never_panics() {
    let bytes: [u8; BOUND] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= BOUND);
    let chunk = &bytes[..len];
    if let Ok(h) = parse_header(chunk) {
        kani::cover!(true, "a header is accepted");
        assert!(h.k >= 1 && h.k <= MAX_K);
        assert!(h.index != u8::MAX);
        assert!(h.object_len >= 1);
        assert!((MIN_PAYLOAD_LEN..=MAX_PAYLOAD_LEN).contains(&h.payload_len));
        assert!(usize::from(h.object_len) <= usize::from(h.k) * h.payload_len);
        assert_eq!(h.payload_len + CHUNK_HEADER_LEN, chunk.len());
    }
}

/// R9 for every chunk length up to `MAX_PAYLOAD_LEN + CHUNK_HEADER_LEN + 1`:
/// the header bytes are symbolic and the payload is zero, so the check covers
/// the payload-length bounds (249 accepted, 250 refused) without a symbolic
/// payload.
#[kani::proof]
fn parse_header_len_only() {
    const TOP: usize = CHUNK_HEADER_LEN + MAX_PAYLOAD_LEN + 1;
    let header: [u8; CHUNK_HEADER_LEN] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= TOP);
    let mut bytes = [0u8; TOP];
    bytes[..CHUNK_HEADER_LEN].copy_from_slice(&header);
    match parse_header(&bytes[..len]) {
        Ok(h) => assert!(h.payload_len <= MAX_PAYLOAD_LEN && len <= TOP - 1),
        Err(e) => assert_eq!(e, ChunkError::BadHeader),
    }
}
