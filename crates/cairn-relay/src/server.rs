//! The link server of draft `docs/spec-drafts/v0.4/internet-slice.md` section 5
//! (plan unit S1-U4), and the in-process byte stream that carries link bytes
//! between a client and it.
//!
//! The server is sans-I/O: bytes in, bytes out, so the same type can sit behind
//! the in-process stream here or a TCP connection later. It uses the key
//! schedule and record format of `cairn_mailbox::link`, so both ends share one
//! construction.
//!
//! **Experimental: do not rely on this for safety.** Construction not reviewed
//! (AI-written, no human review; design note question C1). The units are
//! `conformance/tests/s1-u4.rs`.

use std::sync::Arc;

use cairn_mailbox::layer::Draw32;
use cairn_mailbox::link::{
    hello_r_message, key_message, open_record, relay_key_hash, seal_record, LinkKeys, LinkRoot,
    Transcript, COUNTER_LIMIT, HELLO_CTS_AT, HELLO_EPK_AT, HELLO_LEN, HELLO_PIN_AT,
    KEY_REQUEST_LEN, LEN_FIELD, MSG_HELLO, MSG_KEY_REQUEST, MSG_RECORD, RECORD_OVERHEAD,
    STREAM_MAX, SUITE, VERSION,
};
use cairn_mailbox::{ByteStream, StreamError, Zeroize};
use cairn_primitives::xwing::{self, CT_LEN, PK_LEN};
use cairn_primitives::{Entropy, SecretBytes};

use crate::link::SharedRelay;
use crate::relay::{Relay, RelayError};
use crate::store::Store;

/// The relay's static X-Wing key pair (draft 5.1): the 32-byte seed and `relay_ek`.
pub struct RelayKey {
    seed: SecretBytes<32>,
    ek: [u8; PK_LEN],
    key_hash: [u8; 32],
    /// False only if key generation failed (not reachable today): such a key
    /// answers no HELLO.
    usable: bool,
}

impl RelayKey {
    /// The key pair of `seed` (`XWing.KeyGen` from the seed).
    #[must_use]
    pub fn from_seed(seed: SecretBytes<32>) -> RelayKey {
        let (ek, usable) = match xwing::keygen_derand(&seed) {
            Ok((_dk, ek)) => (ek, true),
            Err(_) => ([0; PK_LEN], false),
        };
        RelayKey {
            seed,
            key_hash: relay_key_hash(&ek),
            ek,
            usable,
        }
    }

    #[must_use]
    pub fn ek(&self) -> &[u8; PK_LEN] {
        &self.ek
    }

    /// `relay_key_hash` of draft 5.1.
    #[must_use]
    pub fn key_hash(&self) -> [u8; 32] {
        self.key_hash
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
    /// A record that fails AEAD, or a stream message of the wrong kind or length
    /// (also a HELLO whose `epk_c` `XWing.Encapsulate` refuses, questions.md Q2).
    L03,
    /// A stream message longer than the draft's limit (closed without reading
    /// it), or a response whose record would be longer (questions.md Q9).
    L04,
    /// Version or suite not implemented, or a pin that is not this relay's key.
    L05,
    /// The relay's own source failed.
    Entropy,
    /// The counter would reach the draft's limit.
    CounterLimit,
    /// The relay gave no answer (crashed), or its key is unusable.
    Relay,
    /// The link was already closed (also after KEY).
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    /// Before KEY_REQUEST or HELLO.
    Start,
    /// After HELLO_R: records only.
    Open,
    /// After KEY or any close.
    Closed,
}

/// Where a relay draws `ct_e`'s encapsulation randomness from: an
/// [`Entropy`] (the oracle's fixtures), or 32-byte draws (the loopback server,
/// whose host supplies them; two draws make the 64 bytes).
enum Source {
    Entropy(Box<dyn Entropy + Send>),
    Draws(Box<dyn Draw32 + Send>),
}

impl Source {
    fn fill(&mut self, out: &mut [u8; xwing::ENCAPS_SEED_LEN]) -> Result<(), ()> {
        match self {
            Source::Entropy(e) => e.fill(out).map_err(|_| ()),
            Source::Draws(d) => {
                for piece in out.chunks_mut(32) {
                    let draw = d.draw32().ok_or(())?;
                    piece.copy_from_slice(draw.expose().get(..piece.len()).ok_or(())?);
                }
                Ok(())
            }
        }
    }
}

const _: () = assert!(xwing::ENCAPS_SEED_LEN.is_multiple_of(32));

/// One link's server side, sans-I/O: it is given the bytes the client sent and
/// returns the bytes to send back.
pub struct LinkServer {
    key: Arc<RelayKey>,
    entropy: Source,
    phase: Phase,
    /// Bytes received and not yet a whole stream message.
    buf: Vec<u8>,
    /// The record keys, from HELLO_R until the close.
    keys: Option<Box<LinkKeys>>,
    send: u64,
    recv: u64,
    decapsulations: u64,
}

impl LinkServer {
    /// `entropy` is the relay's own source, for `ct_e`'s encapsulation randomness.
    #[must_use]
    pub fn new(key: Arc<RelayKey>, entropy: Box<dyn Entropy + Send>) -> LinkServer {
        LinkServer::from_source(key, Source::Entropy(entropy))
    }

    /// As [`LinkServer::new`], with `ct_e`'s randomness taken as two 32-byte
    /// draws from `draws` (the relay host's source).
    #[must_use]
    pub fn with_draws(key: Arc<RelayKey>, draws: Box<dyn Draw32 + Send>) -> LinkServer {
        LinkServer::from_source(key, Source::Draws(draws))
    }

    fn from_source(key: Arc<RelayKey>, entropy: Source) -> LinkServer {
        LinkServer {
            key,
            entropy,
            phase: Phase::Start,
            buf: Vec::new(),
            keys: None,
            send: 0,
            recv: 0,
            decapsulations: 0,
        }
    }

    /// Takes the next bytes the client sent on this stream, split anywhere;
    /// returns the bytes to send back (possibly none), or why the link closed.
    /// After a close every later call returns an error and hands nothing to
    /// `handler`.
    ///
    /// # Errors
    /// A [`LinkClose`].
    pub fn on_bytes(
        &mut self,
        input: &[u8],
        handler: &mut dyn RequestHandler,
    ) -> Result<Vec<u8>, LinkClose> {
        if self.phase == Phase::Closed {
            return Err(LinkClose::Closed);
        }
        let result = self.consume(input, handler);
        if result.is_err() {
            self.close();
        }
        result
    }

    fn close(&mut self) {
        self.phase = Phase::Closed;
        self.keys = None;
        self.buf.zeroize();
        self.buf = Vec::new();
    }

    /// The length of the stream message whose header `buf` holds, checked on
    /// the header alone: L-04 above the limit, L-03 for an empty body, and,
    /// before the handshake, L-03 for any length other than KEY_REQUEST's or
    /// HELLO's (review N-6: nothing else is buffered first).
    fn header_len(&self) -> Result<usize, LinkClose> {
        let mut header = [0u8; LEN_FIELD];
        header.copy_from_slice(self.buf.get(..LEN_FIELD).ok_or(LinkClose::L03)?);
        let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| LinkClose::L04)?;
        if len > STREAM_MAX {
            return Err(LinkClose::L04);
        }
        if len == 0 {
            return Err(LinkClose::L03);
        }
        if self.phase == Phase::Start && len != KEY_REQUEST_LEN && len != HELLO_LEN {
            return Err(LinkClose::L03);
        }
        Ok(len)
    }

    /// Takes `input` a piece at a time and never buffers more than one stream
    /// message and its header (cross-family review, Kimi item 4). Records are
    /// strictly request then response (draft 5.3): a byte after a whole record
    /// in the same input is a pipelined request, and the link closes with L-03
    /// before that record is handed on.
    fn consume(
        &mut self,
        input: &[u8],
        handler: &mut dyn RequestHandler,
    ) -> Result<Vec<u8>, LinkClose> {
        let mut out = Vec::new();
        let mut rest = input;
        while self.phase != Phase::Closed && !rest.is_empty() {
            if self.buf.len() < LEN_FIELD {
                let take = (LEN_FIELD - self.buf.len()).min(rest.len());
                let (head, tail) = rest.split_at(take);
                self.buf.extend_from_slice(head);
                rest = tail;
                if self.buf.len() < LEN_FIELD {
                    break;
                }
                let len = self.header_len()?;
                self.buf
                    .try_reserve_exact(len)
                    .map_err(|_| LinkClose::Relay)?;
            }
            let whole_len = LEN_FIELD + self.header_len()?;
            let take = whole_len.saturating_sub(self.buf.len()).min(rest.len());
            let (body, tail) = rest.split_at(take);
            self.buf.extend_from_slice(body);
            rest = tail;
            if self.buf.len() < whole_len {
                break;
            }
            if self.phase == Phase::Open && !rest.is_empty() {
                return Err(LinkClose::L03);
            }
            let whole = std::mem::take(&mut self.buf);
            self.on_message(&whole[LEN_FIELD..], handler, &mut out)?;
        }
        if self.phase == Phase::Closed {
            // After KEY: nothing more is read.
            self.close();
        }
        Ok(out)
    }

    fn on_message(
        &mut self,
        body: &[u8],
        handler: &mut dyn RequestHandler,
        out: &mut Vec<u8>,
    ) -> Result<(), LinkClose> {
        match self.phase {
            Phase::Start => match body.first() {
                Some(&MSG_KEY_REQUEST) => {
                    if body.len() != KEY_REQUEST_LEN {
                        return Err(LinkClose::L03);
                    }
                    if body[1] != VERSION {
                        return Err(LinkClose::L05);
                    }
                    out.extend(key_message(&self.key.ek));
                    // Draft 5.2: "A relay closes the stream after KEY".
                    self.phase = Phase::Closed;
                    Ok(())
                }
                Some(&MSG_HELLO) => self.on_hello(body, out),
                // Questions.md Q5: any other first message is L-03.
                _ => Err(LinkClose::L03),
            },
            Phase::Open => self.on_record(body, handler, out),
            Phase::Closed => Err(LinkClose::Closed),
        }
    }

    fn on_hello(&mut self, body: &[u8], out: &mut Vec<u8>) -> Result<(), LinkClose> {
        let hello: &[u8; HELLO_LEN] = body.try_into().map_err(|_| LinkClose::L03)?;
        if hello[1] != VERSION || hello[2] != SUITE {
            return Err(LinkClose::L05);
        }
        // Draft 5.2: the pin is checked before anything is decapsulated.
        if hello[HELLO_PIN_AT..HELLO_EPK_AT] != self.key.key_hash {
            return Err(LinkClose::L05);
        }
        if !self.key.usable {
            return Err(LinkClose::Relay);
        }
        let epk_c: &[u8; PK_LEN] = hello[HELLO_EPK_AT..HELLO_CTS_AT]
            .try_into()
            .map_err(|_| LinkClose::L03)?;
        let ct_s: &[u8; CT_LEN] = hello[HELLO_CTS_AT..]
            .try_into()
            .map_err(|_| LinkClose::L03)?;
        let ct_e_seed = {
            let mut raw = [0u8; xwing::ENCAPS_SEED_LEN];
            if self.entropy.fill(&mut raw).is_err() {
                raw.zeroize();
                return Err(LinkClose::Entropy);
            }
            let seed = SecretBytes::new(raw);
            raw.zeroize();
            seed
        };
        // Questions.md Q2: an `epk_c` that Encapsulate refuses closes the link.
        let (ct_e, ss_e) = xwing::encaps_derand(epk_c, &ct_e_seed).map_err(|_| LinkClose::L03)?;
        drop(ct_e_seed);
        let (dk, _) = xwing::keygen_derand(&self.key.seed).map_err(|_| LinkClose::Relay)?;
        let ss_s = xwing::decaps(&dk, ct_s);
        drop(dk);
        self.decapsulations += 1;
        let root = LinkRoot::derive(
            &Transcript {
                hello,
                relay_ek: &self.key.ek,
                ct_e: &ct_e,
            },
            &ss_s,
            &ss_e,
        )
        .ok_or(LinkClose::Relay)?;
        drop(ss_s);
        drop(ss_e);
        let confirm_r = root.confirm_r().ok_or(LinkClose::Relay)?;
        let keys = root.keys().ok_or(LinkClose::Relay)?;
        drop(root);
        self.keys = Some(keys);
        self.phase = Phase::Open;
        out.extend(hello_r_message(&ct_e, &confirm_r));
        Ok(())
    }

    fn on_record(
        &mut self,
        body: &[u8],
        handler: &mut dyn RequestHandler,
        out: &mut Vec<u8>,
    ) -> Result<(), LinkClose> {
        let keys = self.keys.as_ref().ok_or(LinkClose::Closed)?;
        if body.len() < RECORD_OVERHEAD || body[0] != MSG_RECORD {
            return Err(LinkClose::L03);
        }
        if self.recv >= COUNTER_LIMIT || self.send >= COUNTER_LIMIT {
            return Err(LinkClose::CounterLimit);
        }
        let mut request = open_record(keys.c2r(), self.recv, body).ok_or(LinkClose::L03)?;
        self.recv += 1;
        let answer = handler.handle_request(&request);
        request.zeroize();
        let mut response = answer.map_err(|_| LinkClose::Relay)?;
        let sealed = seal_record(keys.r2c(), self.send, &response);
        response.zeroize();
        // Questions.md Q9: a response that does not fit is never sent.
        let record = sealed.map_err(|_| LinkClose::L04)?;
        self.send += 1;
        out.extend(record);
        Ok(())
    }

    /// True once the link closed (after KEY, after any error).
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.phase == Phase::Closed
    }

    /// Bytes received and not yet a whole stream message: never more than
    /// one largest message and its header (a test observable).
    #[must_use]
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    /// True while the link's record keys are held: from HELLO_R until the
    /// close (draft 5.4, "Neither side keeps anything of a link after it
    /// closes"; a test observable, review N-10 S09).
    #[must_use]
    pub fn holds_keys(&self) -> bool {
        self.keys.is_some()
    }

    /// The number of `XWing.Decapsulate` calls this server made (a test
    /// observable).
    #[must_use]
    pub fn decapsulations(&self) -> u64 {
        self.decapsulations
    }

    /// Test hook: moves the next send counter and the next receive counter of
    /// this side up to `next`; never moves either down.
    #[cfg(feature = "test-hooks")]
    pub fn test_advance_counters(&mut self, next: u64) {
        self.send = self.send.max(next);
        self.recv = self.recv.max(next);
    }
}

/// The in-process transport of plan unit S1-U4: one client's byte stream to a
/// [`LinkServer`] in the same process, which hands each opened request to the
/// shared relay. Tests and the host harness only; never in a node image.
pub struct InProcessStream {
    relay: SharedRelay,
    server: LinkServer,
    sent: Vec<u8>,
    received: Vec<u8>,
    read_at: usize,
}

impl InProcessStream {
    #[must_use]
    pub fn new(
        relay: SharedRelay,
        key: Arc<RelayKey>,
        entropy: Box<dyn Entropy + Send>,
    ) -> InProcessStream {
        InProcessStream {
            relay,
            server: LinkServer::new(key, entropy),
            sent: Vec::new(),
            received: Vec::new(),
            read_at: 0,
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
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        if self.server.is_closed() {
            return Err(StreamError::Closed);
        }
        self.sent.extend_from_slice(bytes);
        let mut relay = self.relay.lock().map_err(|_| StreamError::Closed)?;
        // A close shows to the client as a stream that ends.
        if let Ok(answer) = self.server.on_bytes(bytes, &mut *relay) {
            self.received.extend_from_slice(&answer);
        }
        Ok(())
    }

    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), StreamError> {
        let end = self
            .read_at
            .checked_add(out.len())
            .filter(|end| *end <= self.received.len())
            .ok_or(StreamError::Closed)?;
        out.copy_from_slice(&self.received[self.read_at..end]);
        self.read_at = end;
        Ok(())
    }
}
