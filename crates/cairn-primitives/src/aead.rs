//! AES-256-GCM-SIV (RFC 8452).

use crate::{PrimError, SecretBytes};
use aes_gcm_siv::{
    aead::{Aead, AeadInOut, KeyInit, Payload},
    Aes256GcmSiv, Key, Nonce,
};
use alloc::vec::Vec;
use zeroize::Zeroize;

/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// Authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

fn cipher(key: &SecretBytes<32>) -> Aes256GcmSiv {
    // Borrow the caller's key as an array reference: no second plain copy of it.
    let key_ref: &Key<Aes256GcmSiv> = key.expose().into();
    Aes256GcmSiv::new(key_ref)
}

/// Encrypts `plaintext` and returns `ciphertext || tag`.
///
/// # Errors
/// [`PrimError::InvalidLength`] when the library refuses the input (RFC 8452
/// limits plaintext and AAD to 2^36 bytes, more than a slice can hold on any
/// supported target, so this is not reachable today). A failure never returns
/// an empty or partial ciphertext.
pub fn try_seal(
    key: &SecretBytes<32>,
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, PrimError> {
    seal_result(cipher(key).encrypt(
        &Nonce::from(*nonce),
        Payload {
            msg: plaintext,
            aad,
        },
    ))
}

/// Maps the library's seal result to ours: the error becomes [`PrimError::InvalidLength`]
/// and never an empty or partial ciphertext. Used by [`try_seal`].
fn seal_result(result: Result<Vec<u8>, aes_gcm_siv::aead::Error>) -> Result<Vec<u8>, PrimError> {
    result.map_err(|_| PrimError::InvalidLength)
}

/// Verifies and decrypts `sealed` (`ciphertext || tag`).
///
/// # Errors
/// [`PrimError::InvalidLength`] when `sealed` is shorter than a tag;
/// [`PrimError::AuthenticationFailed`] when the tag, ciphertext, nonce or AAD
/// do not verify. No plaintext is released on failure.
pub fn open(
    key: &SecretBytes<32>,
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, PrimError> {
    if sealed.len() < TAG_LEN {
        return Err(PrimError::InvalidLength);
    }
    cipher(key)
        .decrypt(&Nonce::from(*nonce), Payload { msg: sealed, aad })
        .map_err(|_| PrimError::AuthenticationFailed)
}

/// As [`open`], inside the caller's buffer: `sealed` (`ciphertext || tag`)
/// becomes the plaintext in the same allocation, so opening makes no second
/// copy of the message (fix-round review F-1: [`open`] allocates the
/// plaintext, and that allocation cannot fail gracefully).
///
/// # Errors
/// As [`open`]. On any error `sealed` is wiped and left empty: no plaintext
/// and no part of one is released.
pub fn open_in_place(
    key: &SecretBytes<32>,
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &mut Vec<u8>,
) -> Result<(), PrimError> {
    let result = if sealed.len() < TAG_LEN {
        Err(PrimError::InvalidLength)
    } else {
        cipher(key)
            .decrypt_in_place(&Nonce::from(*nonce), aad, sealed)
            .map_err(|_| PrimError::AuthenticationFailed)
    };
    if result.is_err() {
        sealed.zeroize();
        sealed.clear();
    }
    result
}

#[cfg(test)]
mod seal_result_tests {
    use super::*;

    /// A library seal error must reach the caller as an error: the mutant that turns it into
    /// `Ok(Vec::new())` (an empty ciphertext) fails this test.
    #[test]
    fn library_seal_error_is_an_error_and_never_empty_output() {
        assert_eq!(
            seal_result(Err(aes_gcm_siv::aead::Error)),
            Err(PrimError::InvalidLength)
        );
        assert_eq!(
            seal_result(Ok(alloc::vec![1, 2, 3])),
            Ok(alloc::vec![1, 2, 3])
        );
    }
}
