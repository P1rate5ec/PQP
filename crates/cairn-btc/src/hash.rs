//! Double SHA-256 (Bitcoin's txid, block hash and merkle node hash) over the
//! workspace's `sha2`.

use sha2::{Digest, Sha256};

/// A 32-byte hash in internal byte order (as hashed; Bitcoin displays it
/// reversed).
pub type Hash32 = [u8; 32];

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> Hash32 {
    Sha256::digest(data).into()
}

/// SHA-256 of SHA-256 of `data`.
pub fn sha256d(data: &[u8]) -> Hash32 {
    sha256(&sha256(data))
}

/// SHA-256 of SHA-256 of the concatenation of `parts`.
pub fn sha256d_parts(parts: &[&[u8]]) -> Hash32 {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    let first: Hash32 = h.finalize().into();
    sha256(&first)
}
