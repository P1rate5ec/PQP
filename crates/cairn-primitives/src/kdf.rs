use crate::{PrimError, SecretBytes};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Length of a SHA-256 output, and so of an HKDF pseudorandom key and an
/// HMAC-SHA-256 tag.
const HASH_LEN: usize = 32;

/// HKDF (RFC 5869) with SHA-256: extract with `salt` and `ikm`, then expand
/// with `info` into all of `out`.
///
/// # Errors
/// [`PrimError::OutputTooLong`] when `out` is longer than 255 * 32 = 8160
/// bytes; `out` is then wiped, never partly filled.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), PrimError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| {
        out.zeroize();
        PrimError::OutputTooLong
    })
}

/// HKDF-Extract (RFC 5869 section 2.2) with SHA-256: the pseudorandom key
/// `HMAC-SHA-256(salt, ikm)`.
#[must_use]
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> SecretBytes<HASH_LEN> {
    // The PRK `extract` returns lives in this frame: it is wiped here, as is
    // the copy taken from it (fix-round review F-5).
    let (mut prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut bytes = [0u8; HASH_LEN];
    bytes.copy_from_slice(prk.as_slice());
    prk.as_mut_slice().zeroize();
    let secret = SecretBytes::new(bytes);
    bytes.zeroize();
    secret
}

/// HKDF-Expand (RFC 5869 section 2.3) with SHA-256: fills all of `out` from
/// `prk` and `info`.
///
/// # Errors
/// [`PrimError::OutputTooLong`] when `out` is longer than 255 * 32 = 8160
/// bytes; `out` is then wiped, never partly filled.
pub fn hkdf_expand_sha256(
    prk: &SecretBytes<HASH_LEN>,
    info: &[u8],
    out: &mut [u8],
) -> Result<(), PrimError> {
    let hk = Hkdf::<Sha256>::from_prk(prk.expose().as_slice()).map_err(|_| {
        out.zeroize();
        PrimError::InvalidLength
    })?;
    hk.expand(info, out).map_err(|_| {
        out.zeroize();
        PrimError::OutputTooLong
    })
}

/// HMAC-SHA-256 (RFC 2104, FIPS 198-1) of `msg` under `key`. A key of any
/// length is accepted.
///
/// The tag is returned as a plain array: a MAC tag is public once sent. A
/// caller that uses a tag as a key must wrap it in [`SecretBytes`] itself.
///
/// # Errors
/// [`PrimError::InvalidLength`] if the library rejects the key length; HMAC
/// accepts every length, so this is unreachable and exists only so that no
/// path panics.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; HASH_LEN], PrimError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| PrimError::InvalidLength)?;
    mac.update(msg);
    let mut tag = [0u8; HASH_LEN];
    tag.copy_from_slice(mac.finalize().into_bytes().as_slice());
    Ok(tag)
}

/// Checks `tag` against HMAC-SHA-256 of `msg` under `key`, comparing in
/// constant time. Only a full 32-byte tag is accepted; a truncated tag is
/// refused rather than compared on its prefix.
///
/// # Errors
/// [`PrimError::InvalidLength`] if `tag` is not 32 bytes;
/// [`PrimError::AuthenticationFailed`] if it does not match.
pub fn hmac_sha256_verify(key: &[u8], msg: &[u8], tag: &[u8]) -> Result<(), PrimError> {
    if tag.len() != HASH_LEN {
        return Err(PrimError::InvalidLength);
    }
    let mut expected = hmac_sha256(key, msg)?;
    let equal: bool = expected.as_slice().ct_eq(tag).into();
    expected.zeroize();
    if equal {
        Ok(())
    } else {
        Err(PrimError::AuthenticationFailed)
    }
}
