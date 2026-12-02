//! The link client of draft `docs/spec-drafts/v0.4/internet-slice.md` section 5
//! (plan unit S1-U4): KEY_REQUEST and KEY with the pin check, HELLO and
//! HELLO_R, then records.
//!
//! **SKELETON written by the S1-U4 oracle session, which does not implement.**
//! Every body that needs behaviour returns [`LinkError::NotImplemented`];
//! [`relay_key_hash`] returns zeros. The API target is in
//! `stages/02_build/loop/s1-u4/progress.md`; the units are
//! `conformance/tests/s1-u4.rs`.
//!
//! Experimental: do not rely on this for safety. Construction not reviewed
//! (design note question C1).

use alloc::vec::Vec;
use cairn_primitives::xwing::PK_LEN;

use crate::layer::Draw32;
use crate::transport::{Transport, TransportError};

/// A reliable, ordered byte stream (draft 5.2), one per link, owned by the
/// caller. The link owns no socket.
pub trait ByteStream {
    /// Writes all of `bytes`, or fails.
    ///
    /// # Errors
    /// `StreamError::Closed` when the stream ended or broke.
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), StreamError>;
    /// Fills all of `out`, or fails.
    ///
    /// # Errors
    /// `StreamError::Closed` when the stream ended or broke before `out` was full.
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), StreamError>;
}

/// The stream ended or broke.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StreamError {
    Closed,
}

/// Why the link client stopped. The L- and Q-rows are those of draft section 8.
/// Every error closes the link and acts on nothing received on it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LinkError {
    /// Skeleton only.
    NotImplemented,
    /// KEY's `relay_ek` does not hash to the pin, or `XWing.Encapsulate` refuses it.
    L01,
    /// HELLO_R malformed, or `confirm_r` does not match.
    L02,
    /// A record that fails AEAD, or a stream message of the wrong kind or length.
    L03,
    /// A stream message longer than the draft's limit (closed without reading it).
    L04,
    /// Version or suite not implemented.
    L05,
    /// No configured pin for the relay: nothing was sent.
    Q11,
    /// The node's checked source refused a draw: nothing was sent.
    Draw,
    /// A request whose record would exceed the stream message limit: nothing was sent.
    TooLong,
    /// The send counter would reach the draft's limit: the link closed, nothing was sent.
    CounterLimit,
    /// The stream ended or broke.
    Stream,
    /// The link was already closed.
    Closed,
}

/// `relay_key_hash` of draft 5.1. Skeleton placeholder: zeros.
#[must_use]
pub fn relay_key_hash(_relay_ek: &[u8; PK_LEN]) -> [u8; 32] {
    [0; 32]
}

/// KEY_REQUEST on its own stream, then KEY: returns `relay_ek` only if it hashes
/// to `pin` (L-01). The relay closes the stream after KEY.
///
/// # Errors
/// The L-row that closed the stream, `Stream`, or (skeleton) `NotImplemented`.
pub fn fetch_relay_key(
    _stream: &mut dyn ByteStream,
    _pin: &[u8; 32],
) -> Result<[u8; PK_LEN], LinkError> {
    Err(LinkError::NotImplemented)
}

/// One link: the handshake of draft 5.2 done, records of 5.3 to follow.
pub struct SecureLink<'s> {
    _stream: &'s mut dyn ByteStream,
}

impl<'s> SecureLink<'s> {
    /// HELLO, then HELLO_R and `confirm_r`. `pin` is the relay's configured pin
    /// (a recipient's own configuration, or the DESCRIPTOR for a sender); `None`
    /// sends nothing (Q-11). Draws the seed of `epk_c` (first 32-byte draw) and
    /// the encapsulation randomness of `ct_s` (the next two draws, in order)
    /// from `draw`.
    ///
    /// # Errors
    /// `Q11`, `L01`, `L02`, `L04`, `Draw`, `Stream`, or (skeleton) `NotImplemented`.
    pub fn open(
        _stream: &'s mut dyn ByteStream,
        _pin: Option<&[u8; 32]>,
        _relay_ek: &[u8; PK_LEN],
        _draw: &mut dyn Draw32,
    ) -> Result<SecureLink<'s>, LinkError> {
        Err(LinkError::NotImplemented)
    }

    /// One request record, then its response record.
    ///
    /// # Errors
    /// `L03`, `L04`, `TooLong`, `CounterLimit`, `Stream`, `Closed`, or
    /// (skeleton) `NotImplemented`.
    pub fn request(&mut self, _request: &[u8]) -> Result<Vec<u8>, LinkError> {
        Err(LinkError::NotImplemented)
    }

    /// True once any error closed the link.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        true
    }

    /// Test hook: moves the next send counter and the next receive counter of
    /// this side up to `next`; never moves either down.
    #[cfg(feature = "test-hooks")]
    pub fn test_advance_counters(&mut self, _next: u64) {}
}

impl Transport for SecureLink<'_> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.request(request).map_err(|_| TransportError::Lost)
    }
}
