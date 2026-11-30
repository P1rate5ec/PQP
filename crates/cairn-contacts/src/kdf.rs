//! The key schedule of draft §17, one function per formula, public so that the oracle can
//! pin each against values computed independently in python3.11 (`tests/kat.rs`).
//!
//! `Combine` is v0.3 §4.2 (`cairn_core::combine`), `Expand` is HKDF-Expand-SHA-256, and a
//! SHA-256 domain hashes `label || data` (draft §17.2). Oracle stage: every function returns
//! [`ContactError::Unbuilt`].

use crate::{ContactError, Fingerprint, SecretBytes, XWING_CT_LEN, XWING_EK_LEN};

/// Inputs of the introduction root (§17.7.4).
pub struct IntroSecrets<'a> {
    pub seed: &'a [u8; 32],
    pub ss_r: &'a [u8; 32],
    pub ct_r: &'a [u8; XWING_CT_LEN],
    pub ek_r: &'a [u8; XWING_EK_LEN],
    pub ss_i: &'a [u8; 32],
    pub ct_i: &'a [u8; XWING_CT_LEN],
    pub ek_i: &'a [u8; XWING_EK_LEN],
}

/// Inputs of the cold reply key and root (§17.8.3). `ek_i` is the sender's static key.
pub struct ColdSecrets<'a> {
    pub serial: u32,
    pub ss1: &'a [u8; 32],
    pub ct1: &'a [u8; XWING_CT_LEN],
    pub mtk_ek: &'a [u8; XWING_EK_LEN],
    pub ss2: &'a [u8; 32],
    pub ct2: &'a [u8; XWING_CT_LEN],
    pub ek_i: &'a [u8; XWING_EK_LEN],
}

/// `SHA-256("cairn/v1/revoke" || preimage)` (§17.5 step 2).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn revocation_hash(_preimage: &[u8; 32]) -> Result<[u8; 32], ContactError> {
    Err(ContactError::Unbuilt)
}

/// `early_root` (§17.7.2). `fp_i` is the lower fingerprint.
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn intro_early_root(
    _introducer: &Fingerprint,
    _fp_i: &Fingerprint,
    _fp_r: &Fingerprint,
    _seed: &[u8; 32],
) -> Result<SecretBytes<32>, ContactError> {
    Err(ContactError::Unbuilt)
}

/// `k_h1` (§17.7.4).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn intro_h1_key(
    _introducer: &Fingerprint,
    _fp_i: &Fingerprint,
    _fp_r: &Fingerprint,
    _seed: &[u8; 32],
    _ss_r: &[u8; 32],
    _ct_r: &[u8; XWING_CT_LEN],
    _ek_r: &[u8; XWING_EK_LEN],
) -> Result<SecretBytes<32>, ContactError> {
    Err(ContactError::Unbuilt)
}

/// `th = SHA-256("cairn/v1/intro/transcript" || LP(H1) || LP(h2_head))` (§17.7.4), with
/// `h2_head = 0x25 || ct_I`.
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn intro_transcript(_h1: &[u8], _h2_head: &[u8]) -> Result<[u8; 32], ContactError> {
    Err(ContactError::Unbuilt)
}

/// `root` of an introduction (§17.7.4).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn intro_root(
    _introducer: &Fingerprint,
    _fp_i: &Fingerprint,
    _fp_r: &Fingerprint,
    _th: &[u8; 32],
    _s: &IntroSecrets<'_>,
) -> Result<SecretBytes<32>, ContactError> {
    Err(ContactError::Unbuilt)
}

/// `(k_ci, k_cr)` (§17.7.4).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn intro_confirm_keys(
    _root: &SecretBytes<32>,
) -> Result<(SecretBytes<32>, SecretBytes<32>), ContactError> {
    Err(ContactError::Unbuilt)
}

/// `k1` (§17.8.2).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn cold_first_key(
    _fp_r: &Fingerprint,
    _serial: u32,
    _ss1: &[u8; 32],
    _ct1: &[u8; XWING_CT_LEN],
    _mtk_ek: &[u8; XWING_EK_LEN],
) -> Result<SecretBytes<32>, ContactError> {
    Err(ContactError::Unbuilt)
}

/// `SHA-256("cairn/v1/cold/replay" || ct1)` (§17.8.2 step 2).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn cold_replay_id(_ct1: &[u8; XWING_CT_LEN]) -> Result<[u8; 32], ContactError> {
    Err(ContactError::Unbuilt)
}

/// `th = SHA-256("cairn/v1/cold/transcript" || LP(COLD_FIRST) || LP(0x22 || ct2))` (§17.8.3).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn cold_transcript(_cold_first: &[u8], _reply_head: &[u8]) -> Result<[u8; 32], ContactError> {
    Err(ContactError::Unbuilt)
}

/// `k2` (§17.8.3).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn cold_reply_key(
    _fp_i: &Fingerprint,
    _fp_r: &Fingerprint,
    _th: &[u8; 32],
    _s: &ColdSecrets<'_>,
) -> Result<SecretBytes<32>, ContactError> {
    Err(ContactError::Unbuilt)
}

/// `root` of a cold contact (§17.8.3).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn cold_root(
    _fp_i: &Fingerprint,
    _fp_r: &Fingerprint,
    _th: &[u8; 32],
    _s: &ColdSecrets<'_>,
) -> Result<SecretBytes<32>, ContactError> {
    Err(ContactError::Unbuilt)
}

/// `k3 = Expand(root, "cairn/v1/cold/confirm", 32)` (§17.8.4).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn cold_confirm_key(_root: &SecretBytes<32>) -> Result<SecretBytes<32>, ContactError> {
    Err(ContactError::Unbuilt)
}

/// `(mk_n, nonce_n, tag_n)` from `ck_n` (§17.9.1).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn group_position(
    _ck: &SecretBytes<32>,
) -> Result<(SecretBytes<32>, [u8; 12], [u8; 4]), ContactError> {
    Err(ContactError::Unbuilt)
}

/// `ck_(n + 1)` from `ck_n` (§17.9.1).
///
/// # Errors
/// [`ContactError::Unbuilt`] at the oracle stage.
pub fn group_next(_ck: &SecretBytes<32>) -> Result<SecretBytes<32>, ContactError> {
    Err(ContactError::Unbuilt)
}
