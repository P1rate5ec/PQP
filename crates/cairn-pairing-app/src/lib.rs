#![forbid(unsafe_code)]
//! The phone side of Cairn (roadmap Phase 4, unit P4-CORE). Host only, uses `std`.
//!
//! AI-written, no human review, not claimed secure.
//!
//! - [`Vault`]: the identity (Ed25519 plus ML-DSA-65, spec §5) and the revocation
//!   preimage of every node it certified, sealed under a passphrase-derived key. The
//!   identity secret keys exist here and never on a node (spec §5, §6.1).
//! - Provisioning ([`Vault::on_key_report`]): answers a node's KEY_REPORT with a
//!   CERT_INSTALL (spec §5 "Provisioning", §6.1), checked by cairn-core's own install
//!   check before it leaves the app.
//! - [`OpticalSecret`]: the 34-byte "optical secret QR" frame of spec §6.1, and a typed
//!   code for it with a check.
//! - [`phone`]: the phone's other controller messages (PAIR_START, PEER_VERDICT).
//!
//! The controller link's framing is spec §6.1, parsed and built with cairn-core's
//! `controller::ControllerMsg`; the wallet link (cairn-wallet-link) is an application
//! protocol over a Cairn session and does not fit the phone-to-own-node link.

pub mod optical;
pub mod phone;
pub mod vault;

pub use optical::{OpticalError, OpticalSecret};
pub use vault::{NodeRecord, Vault};

use zeroize::Zeroize;

/// Every failure of the app. A failing call changes no state and returns no output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppError {
    /// The random source failed or returned an all-equal draw.
    Rng,
    /// The passphrase is shorter than [`vault::MIN_PASSPHRASE_LEN`] bytes.
    WeakPassphrase,
    /// A sealed vault that is not in this build's format.
    Malformed,
    /// Wrong passphrase, or the sealed vault was altered.
    Unlock,
    /// The controller message is not a KEY_REPORT.
    KeyReport,
    /// `not_after` is not after `now`: the phone refuses to issue (spec §5 "Expiry").
    Expiry,
    /// A signing library refused.
    Sign,
    /// The certificate built here failed cairn-core's own install check.
    SelfCheck,
    /// No node with that fingerprint was certified by this vault.
    UnknownNode,
    /// The vault already holds the most node records it seals.
    Full,
}

/// A source of random bytes. [`OsRandom`] in the product; seeded sources in tests.
pub trait RandomSource {
    /// Fills `out` completely or fails.
    ///
    /// # Errors
    /// [`AppError::Rng`] when the source cannot.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), AppError>;
}

/// The operating system's random source (`getrandom`).
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), AppError> {
        getrandom::fill(out).map_err(|_| AppError::Rng)
    }
}

/// Draws `N` bytes and refuses a draw of 16 bytes or more whose bytes are all equal (a
/// stuck source), wiping it.
pub(crate) fn draw<const N: usize>(
    rng: &mut impl RandomSource,
) -> Result<zeroize::Zeroizing<[u8; N]>, AppError> {
    let mut out = zeroize::Zeroizing::new([0u8; N]);
    if let Err(e) = rng.fill(out.as_mut_slice()) {
        out.zeroize();
        return Err(e);
    }
    if N >= 16 && out.iter().all(|b| *b == out[0]) {
        out.zeroize();
        return Err(AppError::Rng);
    }
    Ok(out)
}

/// Lower-case hex, for the CLI.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    s
}

/// Parses hex (either case); `None` for an odd length or any other character.
#[must_use]
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    s.chunks(2)
        .map(|p| Some(nib(p[0])? << 4 | nib(p[1])?))
        .collect()
}
