//! X-Wing, the X25519 + ML-KEM-768 hybrid KEM (draft-connolly-cfrg-xwing-kem).

use crate::{Entropy, PrimError, SecretBytes};
use x_wing::{
    Decapsulate, Decapsulator, EncapsulationKey, KeyExport, TryKeyInit, DECAPSULATION_KEY_SIZE,
    ENCAPSULATION_RANDOMNESS_SIZE,
};
use zeroize::Zeroize;

/// Encapsulation (public) key length in bytes, from the x-wing crate.
pub const PK_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// Ciphertext length in bytes, from the x-wing crate.
pub const CT_LEN: usize = x_wing::CIPHERTEXT_SIZE;
/// Shared secret length in bytes.
pub const SS_LEN: usize = 32;

/// A decapsulation (secret) key: the 32-byte X-Wing seed. The underlying key
/// wipes itself on drop.
pub struct DecapsKey(x_wing::DecapsulationKey);

impl core::fmt::Debug for DecapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DecapsKey(..)")
    }
}

/// Seed length for key generation (the decapsulation key), from the x-wing crate.
pub const KEYGEN_SEED_LEN: usize = DECAPSULATION_KEY_SIZE;
/// Randomness length for encapsulation, from the x-wing crate.
pub const ENCAPS_SEED_LEN: usize = ENCAPSULATION_RANDOMNESS_SIZE;

/// Generates an X-Wing key pair from a 32-byte seed, without drawing any randomness.
///
/// # Errors
/// None today; the `Result` keeps the interface the same as the other key generators.
pub fn keygen_derand(
    seed: &SecretBytes<KEYGEN_SEED_LEN>,
) -> Result<(DecapsKey, [u8; PK_LEN]), PrimError> {
    let dk = x_wing::DecapsulationKey::from(*seed.expose());
    let pk: [u8; PK_LEN] = dk.encapsulation_key().to_bytes().into();
    Ok((DecapsKey(dk), pk))
}

/// Generates an X-Wing key pair from a 32-byte seed drawn from `e`.
///
/// # Errors
/// [`PrimError::Entropy`] when `e` fails.
pub fn keygen(e: &mut impl Entropy) -> Result<(DecapsKey, [u8; PK_LEN]), PrimError> {
    let mut raw = [0u8; KEYGEN_SEED_LEN];
    if let Err(err) = e.fill(&mut raw) {
        raw.zeroize();
        return Err(err);
    }
    let seed = SecretBytes::new(raw);
    raw.zeroize();
    keygen_derand(&seed)
}

/// Encapsulates to `pk` with the 64 bytes `seed` and no other randomness.
///
/// # Errors
/// [`PrimError::InvalidPublicKey`] when the ML-KEM part of `pk` fails the
/// FIPS 203 encapsulation key check.
pub fn encaps_derand(
    pk: &[u8; PK_LEN],
    seed: &SecretBytes<ENCAPS_SEED_LEN>,
) -> Result<([u8; CT_LEN], SecretBytes<32>), PrimError> {
    let ek = check_pk(pk)?;
    Ok(encaps_to(&ek, seed))
}

/// The FIPS 203 encapsulation-key check of [`encaps`], alone, for a caller that
/// draws its encapsulation randomness elsewhere and must refuse a bad key before
/// it draws (as [`encaps`] does).
///
/// # Errors
/// [`PrimError::InvalidPublicKey`] when the ML-KEM part of `pk` fails the check.
pub fn check_encaps_key(pk: &[u8; PK_LEN]) -> Result<(), PrimError> {
    check_pk(pk).map(|_| ())
}

/// The encapsulation-key check, done before any entropy is drawn.
fn check_pk(pk: &[u8; PK_LEN]) -> Result<EncapsulationKey, PrimError> {
    <EncapsulationKey as TryKeyInit>::new(&(*pk).into()).map_err(|_| PrimError::InvalidPublicKey)
}

fn encaps_to(
    ek: &EncapsulationKey,
    seed: &SecretBytes<ENCAPS_SEED_LEN>,
) -> ([u8; CT_LEN], SecretBytes<32>) {
    let (ct, mut ss) = ek.encapsulate_deterministic(&(*seed.expose()).into());
    let secret = SecretBytes::new(ss.into());
    ss.zeroize();
    (ct.into(), secret)
}

/// Encapsulates a fresh shared secret to `pk`, drawing 64 bytes from `e`.
///
/// # Errors
/// [`PrimError::InvalidPublicKey`] when the ML-KEM part of `pk` fails the
/// FIPS 203 encapsulation key check; [`PrimError::Entropy`] when `e` fails.
pub fn encaps(
    pk: &[u8; PK_LEN],
    e: &mut impl Entropy,
) -> Result<([u8; CT_LEN], SecretBytes<32>), PrimError> {
    let ek = check_pk(pk)?;
    let mut raw = [0u8; ENCAPS_SEED_LEN];
    if let Err(err) = e.fill(&mut raw) {
        raw.zeroize();
        return Err(err);
    }
    let seed = SecretBytes::new(raw);
    raw.zeroize();
    Ok(encaps_to(&ek, &seed))
}

/// Decapsulates `ct`. X-Wing decapsulation never fails: a modified ciphertext
/// yields a different secret.
#[must_use]
pub fn decaps(sk: &DecapsKey, ct: &[u8; CT_LEN]) -> SecretBytes<32> {
    let mut ss = sk.0.decapsulate(&(*ct).into());
    let secret = SecretBytes::new(ss.into());
    ss.zeroize();
    secret
}
