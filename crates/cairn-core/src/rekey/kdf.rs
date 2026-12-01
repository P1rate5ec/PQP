//! The draft §4 key schedule as pure functions (HKDF-SHA-256, RFC 5869, and
//! HMAC-SHA-256 from `cairn-primitives`). Known-answer values:
//! `scripts/m5c1a_kat.py`, pinned in `tests/m5c1a_kdf.rs`.
//!
//! Every secret output is a [`SecretBytes`]; every stack buffer that held one
//! is wiped before return. Checks against a received tag compare in constant
//! time (`hmac_sha256_verify`).

use alloc::vec::Vec;
use cairn_primitives::{
    hash::sha256, hkdf_expand_sha256, hkdf_extract_sha256, hkdf_sha256, hmac_sha256,
    hmac_sha256_verify, SecretBytes,
};
use zeroize::Zeroize;

use super::{RekeyError, PI};

const AUTH_UPDATE: &str = ":auth-update";
const EK: &str = ":ek";
const KEY: &str = ":key";
const AUTH_INPUT: &str = ":auth-input";
const CT: &str = ":ct";
const CONFIRM: &str = ":confirm";

/// An authenticator `(root, mac)`. Not `Clone`.
pub struct Auth {
    root: SecretBytes<32>,
    mac: SecretBytes<32>,
}

impl Auth {
    pub fn from_keys(root: SecretBytes<32>, mac: SecretBytes<32>) -> Self {
        Self { root, mac }
    }

    /// `(0^32, 0^32)`: the input of `A(1)`, and what a halted record stores.
    pub(crate) fn zero() -> Self {
        Self::from_keys(SecretBytes::new([0; 32]), SecretBytes::new([0; 32]))
    }

    /// A second copy, for the pure machine's next state; wiped on drop.
    pub(crate) fn dup(&self) -> Self {
        Self::from_keys(
            SecretBytes::new(*self.root.expose()),
            SecretBytes::new(*self.mac.expose()),
        )
    }

    pub(crate) fn root(&self) -> &[u8; 32] {
        self.root.expose()
    }

    pub(crate) fn mac_key(&self) -> &[u8; 32] {
        self.mac.expose()
    }
}

/// `PI ‖ suffix ‖ u64(e) ‖ parts...`: public bytes (labels, ek, ct, hashes).
fn message(suffix: &str, epoch: u64, parts: &[&[u8]]) -> Vec<u8> {
    let len = PI.len() + suffix.len() + 8 + parts.iter().map(|p| p.len()).sum::<usize>();
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(PI.as_bytes());
    m.extend_from_slice(suffix.as_bytes());
    m.extend_from_slice(&epoch.to_be_bytes());
    for p in parts {
        m.extend_from_slice(p);
    }
    m
}

/// `A(1) = Update((0^32, 0^32), 1, B_init)`.
pub fn init(b_init: &SecretBytes<32>) -> Result<Auth, RekeyError> {
    update(&Auth::zero(), 1, b_init)
}

/// `Update(A, e, k)`.
pub fn update(a: &Auth, epoch: u64, k: &SecretBytes<32>) -> Result<Auth, RekeyError> {
    let info = message(AUTH_UPDATE, epoch, &[]);
    let mut okm = [0u8; 64];
    hkdf_sha256(a.root(), k.expose(), &info, &mut okm).map_err(|_| RekeyError::Internal)?;
    let mut root = [0u8; 32];
    let mut mac = [0u8; 32];
    root.copy_from_slice(&okm[..32]);
    mac.copy_from_slice(&okm[32..]);
    okm.zeroize();
    let out = Auth::from_keys(SecretBytes::new(root), SecretBytes::new(mac));
    root.zeroize();
    mac.zeroize();
    Ok(out)
}

fn tag(a: &Auth, suffix: &str, epoch: u64, body: &[u8]) -> Result<[u8; 32], RekeyError> {
    hmac_sha256(a.mac_key(), &message(suffix, epoch, &[body])).map_err(|_| RekeyError::Internal)
}

fn verify(a: &Auth, suffix: &str, epoch: u64, body: &[u8], t: &[u8]) -> bool {
    hmac_sha256_verify(a.mac_key(), &message(suffix, epoch, &[body]), t).is_ok()
}

/// `MAC_ek(e)` under `a.mac`.
pub fn mac_ek(a: &Auth, epoch: u64, ek: &[u8]) -> Result<[u8; 32], RekeyError> {
    tag(a, EK, epoch, ek)
}

/// `MAC_ct(e)` under `a.mac`; the protocol passes the UPDATED authenticator.
pub fn mac_ct(a: &Auth, epoch: u64, ct: &[u8]) -> Result<[u8; 32], RekeyError> {
    tag(a, CT, epoch, ct)
}

/// `CONF(e)` under `a.mac` (the updated authenticator).
pub fn conf(a: &Auth, epoch: u64, ct: &[u8]) -> Result<[u8; 32], RekeyError> {
    tag(a, CONFIRM, epoch, &sha256(&[ct]))
}

/// Constant-time check of a received `MAC_ek(e)`.
pub(crate) fn verify_ek(a: &Auth, epoch: u64, ek: &[u8], t: &[u8]) -> bool {
    verify(a, EK, epoch, ek, t)
}

/// Constant-time check of a received `MAC_ct(e)`.
pub(crate) fn verify_ct(a: &Auth, epoch: u64, ct: &[u8], t: &[u8]) -> bool {
    verify(a, CT, epoch, ct, t)
}

/// Constant-time check of a received `CONF(e)`.
pub(crate) fn verify_conf(a: &Auth, epoch: u64, ct: &[u8], t: &[u8]) -> bool {
    verify(a, CONFIRM, epoch, &sha256(&[ct]), t)
}

/// `(K_pq(e), K_auth(e))` from `ss`, bound to `H(ek)` and `H(ct)`.
pub fn derive(
    ss: &SecretBytes<32>,
    epoch: u64,
    ek: &[u8],
    ct: &[u8],
) -> Result<(SecretBytes<32>, SecretBytes<32>), RekeyError> {
    let prk = hkdf_extract_sha256(&[0u8; 32], ss.expose());
    let (h_ek, h_ct) = (sha256(&[ek]), sha256(&[ct]));
    let mut k = [0u8; 32];
    hkdf_expand_sha256(&prk, &message(KEY, epoch, &[&h_ek, &h_ct]), &mut k)
        .map_err(|_| RekeyError::Internal)?;
    let k_pq = SecretBytes::new(k);
    hkdf_expand_sha256(&prk, &message(AUTH_INPUT, epoch, &[&h_ek, &h_ct]), &mut k)
        .map_err(|_| RekeyError::Internal)?;
    let k_auth = SecretBytes::new(k);
    k.zeroize();
    Ok((k_pq, k_auth))
}
