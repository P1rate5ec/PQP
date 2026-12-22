//! Bounded model-checking harnesses (`make kani`; compiled only by `cargo kani`).
//! AI-written, no human review, not a security claim: each harness checks its
//! property for every input inside the stated bound and nothing beyond it.
//! The AEAD is out of scope: `open_record` is not reached.

use super::{decode_hot, frame_header, HOT_PREFIX, RECORD_HEADER_LEN};
use crate::StoreError;

/// Stub for `zeroize::optimization_barrier`, an empty inline-assembly
/// statement that Kani cannot model. The barrier only stops the optimiser
/// from removing a wipe; it reads and changes no value, so replacing it with
/// nothing changes nothing these harnesses check. Wiping is not checked here.
fn no_barrier<T: ?Sized>(_val: &T) {}

/// R9 for the state-record frame header (§8), every input of up to 16 bytes
/// (past the 11-byte header): no panic; a header it reads came from at least
/// `RECORD_HEADER_LEN` bytes, and its fields are bytes 1..3 and 3..11 big-endian.
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn record_frame_header_never_panics() {
    const BOUND: usize = 16;
    let bytes: [u8; BOUND] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= BOUND);
    if let Some((record_id, generation)) = frame_header(&bytes[..len]) {
        assert!(len >= RECORD_HEADER_LEN);
        assert_eq!(record_id, u16::from_be_bytes([bytes[1], bytes[2]]));
        let mut g = [0u8; 8];
        g.copy_from_slice(&bytes[3..11]);
        assert_eq!(generation, u64::from_be_bytes(g));
    }
}

/// R9 for the hot-record envelope, every input of up to 49 bytes (the 46-byte
/// prefix and up to 3 hot bytes): no panic, every refusal is `Parse` or
/// `Unavailable`, and an accepted envelope is exactly the prefix and its
/// stated `hot_len` bytes (nothing partial, nothing trailing).
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn hot_envelope_never_panics() {
    const BOUND: usize = HOT_PREFIX + 3;
    let bytes: [u8; BOUND] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= BOUND);
    match decode_hot(&bytes[..len]) {
        Ok(parts) => {
            let stated = u32::from_be_bytes([bytes[42], bytes[43], bytes[44], bytes[45]]);
            assert_eq!(len, HOT_PREFIX + stated as usize);
            kani::cover!(stated == 3, "an envelope with 3 hot bytes opens");
            assert_eq!(parts.hot.as_slice().len(), stated as usize);
            // Not dropped: the wiping drop is a byte loop over a symbolic
            // length, and the wipe is not what this harness checks.
            core::mem::forget(parts);
        }
        Err(e) => assert!(matches!(e, StoreError::Parse | StoreError::Unavailable)),
    }
}
