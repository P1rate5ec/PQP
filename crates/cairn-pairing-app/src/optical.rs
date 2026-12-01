//! The optical secret (spec §6.1, "Frame: optical secret QR"): R's phone draws 32 random
//! bytes and shows them as a QR code; I's phone scans it. Both send it to their own node
//! in PAIR_START and then drop their copy (spec §6.1, review2 N6): [`crate::phone::pair_start`]
//! consumes the [`OpticalSecret`].
//!
//! Two encodings:
//!
//! - **QR bytes**: exactly the 34-byte frame of the frozen specification
//!   (`docs/spec/cairn-wire-v0.3.md` lines 194 to 204, SHA-256 of the file
//!   `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`): version 0x01,
//!   purpose 0x01, `os` (32). The specification puts no checksum in it (a wrong value
//!   fails the §6.3 confirmation), so none is added; that keeps the frame byte-exact.
//! - **Typed code**: for a user who types the secret from the other screen when a scan
//!   fails. It is this crate's own format, not a wire format: the 34-byte frame followed
//!   by a 3-byte check (`SHA-256("cairn-pairing-app/v1/os-code-check" || frame)[..3]`),
//!   37 bytes written as 60 symbols of Crockford's base32 alphabet
//!   (<https://www.crockford.com/base32.html>), most significant bit first, the last
//!   symbol's low 4 bits zero, in groups of four joined by `-`. Decoding ignores `-`
//!   and spaces and case, reads O as 0 and I and L as 1, and refuses anything else.
//!   The check catches a typo; it is not authentication. The code must be read from the
//!   screen, never aloud: it is the secret.
//!
//! Every decode path returns an error for malformed input and never panics.

use cairn_primitives::hash::sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{draw, AppError, RandomSource};

/// Frame version (spec line 198).
pub const QR_VERSION: u8 = 0x01;
/// Purpose 0x01 = Cairn pairing (spec line 199).
pub const QR_PURPOSE_PAIRING: u8 = 0x01;
/// `os` length (spec line 200).
pub const OS_LEN: usize = 32;
/// Frame total (spec line 202).
pub const QR_LEN: usize = 34;
const _: () = assert!(QR_LEN == 1 + 1 + OS_LEN);

const CHECK_LEN: usize = 3;
const CODE_BYTES: usize = QR_LEN + CHECK_LEN;
/// Base32 symbols in a typed code: 37 bytes are 296 bits, 60 symbols carry 300.
pub const CODE_SYMBOLS: usize = (CODE_BYTES * 8).div_ceil(5);
const PAD_BITS: usize = CODE_SYMBOLS * 5 - CODE_BYTES * 8;
const CHECK_LABEL: &[u8] = b"cairn-pairing-app/v1/os-code-check";
/// Crockford's base32 alphabet.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Why an optical secret was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpticalError {
    /// Not 34 bytes, or not 60 symbols.
    Length,
    Version,
    Purpose,
    /// An all-zero `os`: that is the sas-mode filler of PAIR_START, never a drawn secret.
    ZeroSecret,
    /// A character outside the alphabet.
    Character,
    /// The last symbol's padding bits are not zero.
    Padding,
    /// The check does not match: a typo.
    Checksum,
}

/// The 32-byte optical secret. Wiped on drop; never printed by `Debug`.
pub struct OpticalSecret(Zeroizing<[u8; OS_LEN]>);

impl zeroize::ZeroizeOnDrop for OpticalSecret {}

impl core::fmt::Debug for OpticalSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OpticalSecret(..)")
    }
}

fn check(frame: &[u8]) -> [u8; CHECK_LEN] {
    let h = sha256(&[CHECK_LABEL, frame]);
    [h[0], h[1], h[2]]
}

fn symbol_value(c: char) -> Option<u8> {
    let c = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    };
    if !c.is_ascii() {
        return None;
    }
    ALPHABET
        .iter()
        .position(|&a| char::from(a) == c)
        .and_then(|p| u8::try_from(p).ok())
}

impl OpticalSecret {
    /// R's phone draws a new secret.
    ///
    /// # Errors
    /// [`AppError::Rng`].
    pub fn generate(rng: &mut impl RandomSource) -> Result<Self, AppError> {
        Ok(OpticalSecret(draw::<OS_LEN>(rng)?))
    }

    pub(crate) fn expose(&self) -> &[u8; OS_LEN] {
        &self.0
    }

    /// The 34-byte QR frame.
    #[must_use]
    pub fn to_qr_bytes(&self) -> Zeroizing<[u8; QR_LEN]> {
        let mut out = Zeroizing::new([0u8; QR_LEN]);
        out[0] = QR_VERSION;
        out[1] = QR_PURPOSE_PAIRING;
        out[2..].copy_from_slice(&self.0[..]);
        out
    }

    /// Reads a scanned QR frame.
    ///
    /// # Errors
    /// [`OpticalError::Length`], `Version`, `Purpose`, `ZeroSecret`.
    pub fn from_qr_bytes(bytes: &[u8]) -> Result<Self, OpticalError> {
        let frame: &[u8; QR_LEN] = bytes.try_into().map_err(|_| OpticalError::Length)?;
        if frame[0] != QR_VERSION {
            return Err(OpticalError::Version);
        }
        if frame[1] != QR_PURPOSE_PAIRING {
            return Err(OpticalError::Purpose);
        }
        let mut os = Zeroizing::new([0u8; OS_LEN]);
        os.copy_from_slice(&frame[2..]);
        if os.iter().all(|b| *b == 0) {
            return Err(OpticalError::ZeroSecret);
        }
        Ok(OpticalSecret(os))
    }

    /// The typed code (see the module text).
    #[must_use]
    pub fn to_code(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0u8; CODE_BYTES]);
        bytes[..QR_LEN].copy_from_slice(&self.to_qr_bytes()[..]);
        let c = check(&bytes[..QR_LEN]);
        bytes[QR_LEN..].copy_from_slice(&c);
        let mut out = Zeroizing::new(String::with_capacity(CODE_SYMBOLS + CODE_SYMBOLS / 4));
        let (mut acc, mut nbits, mut written) = (0u32, 0usize, 0usize);
        let mut push = |v: u32, out: &mut String| {
            if written > 0 && written % 4 == 0 {
                out.push('-');
            }
            out.push(char::from(ALPHABET[(v & 0x1F) as usize]));
            written += 1;
        };
        for &b in bytes.iter() {
            acc = (acc << 8) | u32::from(b);
            nbits += 8;
            while nbits >= 5 {
                nbits -= 5;
                push(acc >> nbits, &mut out);
            }
            acc &= (1 << nbits) - 1;
        }
        if nbits > 0 {
            push(acc << (5 - nbits), &mut out);
        }
        acc.zeroize();
        out
    }

    /// Reads a typed code.
    ///
    /// # Errors
    /// [`OpticalError::Character`], `Length`, `Padding`, `Checksum`, then the
    /// [`OpticalSecret::from_qr_bytes`] errors.
    pub fn from_code(code: &str) -> Result<Self, OpticalError> {
        let mut values = Zeroizing::new(Vec::with_capacity(CODE_SYMBOLS));
        for c in code.chars() {
            if c == '-' || c == ' ' {
                continue;
            }
            values.push(symbol_value(c).ok_or(OpticalError::Character)?);
            if values.len() > CODE_SYMBOLS {
                return Err(OpticalError::Length);
            }
        }
        if values.len() != CODE_SYMBOLS {
            return Err(OpticalError::Length);
        }
        let last = values[CODE_SYMBOLS - 1];
        if last & ((1 << PAD_BITS) - 1) != 0 {
            return Err(OpticalError::Padding);
        }
        let mut bytes = Zeroizing::new([0u8; CODE_BYTES]);
        let (mut acc, mut nbits, mut n) = (0u32, 0usize, 0usize);
        for &v in values.iter() {
            acc = (acc << 5) | u32::from(v);
            nbits += 5;
            if nbits >= 8 {
                nbits -= 8;
                if let Some(slot) = bytes.get_mut(n) {
                    *slot = ((acc >> nbits) & 0xFF) as u8;
                }
                n += 1;
                acc &= (1 << nbits) - 1;
            }
        }
        acc.zeroize();
        if n != CODE_BYTES {
            return Err(OpticalError::Length);
        }
        if check(&bytes[..QR_LEN]) != bytes[QR_LEN..] {
            return Err(OpticalError::Checksum);
        }
        Self::from_qr_bytes(&bytes[..QR_LEN])
    }
}
