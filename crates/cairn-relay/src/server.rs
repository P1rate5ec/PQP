//! The link server of draft `docs/spec-drafts/v0.4/internet-slice.md` section 5
//! (plan unit S1-U4), and the in-process byte stream that carries link bytes
//! between a client and it.
//!
//! **SKELETON written by the S1-U4 oracle session, which does not implement.**
//! Every body that needs behaviour returns [`LinkClose::NotImplemented`] or a
//! placeholder (zeros, nothing). The API target is in
//! `stages/02_build/loop/s1-u4/progress.md`; the units are
//! `conformance/tests/s1-u4.rs`.
//!
//! Experimental: do not rely on this for safety. Construction not reviewed
//! (design note question C1).

use std::sync::Arc;

use cairn_mailbox::{ByteStream, StreamError};
use cairn_primitives::xwing::PK_LEN;
use cairn_primitives::{Entropy, SecretBytes};

use crate::link::SharedRelay;
use crate::relay::{Relay, RelayError};
use crate::store::Store;

/// The relay's static X-Wing key pair (draft 5.1): the 32-byte seed and `relay_ek`.
pub struct RelayKey {
    _seed: SecretBytes<32>,
    ek: [u8; PK_LEN],
}

impl RelayKey {
    /// Skeleton placeholder: `ek` is zeros.
    #[must_use]
    pub fn from_seed(seed: SecretBytes<32>) -> RelayKey {
        RelayKey {
            _seed: seed,
            ek: [0; PK_LEN],
        }
    }

    #[must_use]
    pub fn ek(&self) -> &[u8; PK_LEN] {
        &self.ek
    }

    /// `relay_key_hash` of draft 5.1. Skeleton placeholder: zeros.
    #[must_use]
    pub fn key_hash(&self) -> [u8; 32] {
        [0; 32]
    }
}

/// What a server hands each opened request to.
pub trait RequestHandler {
    /// # Errors
    /// `RelayError` when the relay gives no answer.
    fn handle_request(&mut self, request: &[u8]) -> Result<Vec<u8>, RelayError>;
}

impl<S: Store> RequestHandler for Relay<S> {
    fn handle_request(&mut self, request: &[u8]) -> Result<Vec<u8>, RelayError> {
        self.handle(request)
    }
}

/// Why the server closed the link. The L-rows are those of draft section 8.4.
/// Every close acts on nothing received after it, and on nothing in the
/// message that caused it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LinkClose {
    /// Skeleton only.
    NotImplemented,
    /// A record that fails AEAD, or a stream message of the wrong kind or length.
    L03,
    /// A stream message longer than the draft's limit (closed without reading it).
    L04,
    /// Version or suite not implemented, or a pin that is not this relay's key.
    L05,
    /// The relay's own source failed.
    Entropy,
    /// The counter would reach the draft's limit.
    CounterLimit,
    /// The relay gave no answer (crashed).
    Relay,
    /// The link was already closed (also after KEY).
    Closed,
}

/// One link's server side, sans-I/O: it is given the bytes the client sent and
/// returns the bytes to send back.
pub struct LinkServer {
    _key: Arc<RelayKey>,
    _entropy: Box<dyn Entropy + Send>,
}

impl LinkServer {
    /// `entropy` is the relay's own source, for `ct_e`'s encapsulation randomness.
    #[must_use]
    pub fn new(key: Arc<RelayKey>, entropy: Box<dyn Entropy + Send>) -> LinkServer {
        LinkServer {
            _key: key,
            _entropy: entropy,
        }
    }

    /// Takes the next bytes the client sent on this stream, split anywhere;
    /// returns the bytes to send back (possibly none), or why the link closed.
    /// After a close every later call returns an error and hands nothing to
    /// `handler`.
    ///
    /// # Errors
    /// A [`LinkClose`]; (skeleton) `NotImplemented`.
    pub fn on_bytes(
        &mut self,
        _input: &[u8],
        _handler: &mut dyn RequestHandler,
    ) -> Result<Vec<u8>, LinkClose> {
        Err(LinkClose::NotImplemented)
    }

    /// True once the link closed (after KEY, after any error).
    #[must_use]
    pub fn is_closed(&self) -> bool {
        true
    }

    /// The number of `XWing.Decapsulate` calls this server made (a test
    /// observable). Skeleton placeholder: 0.
    #[must_use]
    pub fn decapsulations(&self) -> u64 {
        0
    }

    /// Test hook: moves the next send counter and the next receive counter of
    /// this side up to `next`; never moves either down.
    #[cfg(feature = "test-hooks")]
    pub fn test_advance_counters(&mut self, _next: u64) {}
}

/// The in-process transport of plan unit S1-U4: one client's byte stream to a
/// [`LinkServer`] in the same process, which hands each opened request to the
/// shared relay. Tests and the host harness only; never in a node image.
pub struct InProcessStream {
    _relay: SharedRelay,
    _server: LinkServer,
    sent: Vec<u8>,
    received: Vec<u8>,
}

impl InProcessStream {
    #[must_use]
    pub fn new(
        relay: SharedRelay,
        key: Arc<RelayKey>,
        entropy: Box<dyn Entropy + Send>,
    ) -> InProcessStream {
        InProcessStream {
            _relay: relay,
            _server: LinkServer::new(key, entropy),
            sent: Vec::new(),
            received: Vec::new(),
        }
    }

    /// Every byte the client wrote, in order.
    #[must_use]
    pub fn sent(&self) -> &[u8] {
        &self.sent
    }

    /// Every byte the server produced, in order.
    #[must_use]
    pub fn received(&self) -> &[u8] {
        &self.received
    }
}

impl ByteStream for InProcessStream {
    fn write_all(&mut self, _bytes: &[u8]) -> Result<(), StreamError> {
        Err(StreamError::Closed)
    }

    fn read_exact(&mut self, _out: &mut [u8]) -> Result<(), StreamError> {
        Err(StreamError::Closed)
    }
}
