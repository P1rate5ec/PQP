//! The link client of draft `docs/spec-drafts/v0.4/internet-slice.md` section 5
//! (plan unit S1-U4): KEY_REQUEST and KEY with the pin check, HELLO and
//! HELLO_R, then records. The key schedule and the record format are public
//! here so that the relay (`cairn-relay`, host only) uses the same code.
//!
//! **Experimental: do not rely on this for safety.** Construction not reviewed
//! (AI-written, no human review; design note question C1). The units are
//! `conformance/tests/s1-u4.rs`; the points the draft leaves open are read as
//! `stages/02_build/loop/s1-u4/questions.md` records.
//!
//! Every message code, version, suite and label below is copied from draft
//! section 5 (frame tables of 5.2 and 5.3, the derivation block of 5.2); every
//! X-Wing and AEAD size is the `cairn-primitives` constant, so none is typed
//! from memory. Every failure closes the link and acts on nothing received.

use alloc::boxed::Box;
use alloc::vec::Vec;
use cairn_core::combine::{combine, Component};
use cairn_primitives::xwing::{self, CT_LEN, PK_LEN};
use cairn_primitives::SecretBytes;
use cairn_primitives::{aead, hash, hkdf_expand_sha256, hmac_sha256, hmac_sha256_verify};
use zeroize::Zeroize;

use crate::control::Addr;
use crate::layer::Draw32;
use crate::transport::{Transport, TransportError};
use crate::wire;

// ------------------------------------------------------------------ wire facts

/// KEY_REQUEST msg (draft 5.2, Frame: KEY_REQUEST).
pub const MSG_KEY_REQUEST: u8 = 0x10;
/// KEY msg (draft 5.2, Frame: KEY).
pub const MSG_KEY: u8 = 0x11;
/// HELLO msg (draft 5.2, Frame: HELLO).
pub const MSG_HELLO: u8 = 0x12;
/// HELLO_R msg (draft 5.2, Frame: HELLO_R).
pub const MSG_HELLO_R: u8 = 0x13;
/// Link record msg (draft 5.3, Frame: link record).
pub const MSG_RECORD: u8 = 0x14;
/// The one version (draft 5.2, KEY_REQUEST and HELLO `version`).
pub const VERSION: u8 = 0x01;
/// The one suite (draft 5.2, KEY and HELLO `suite`).
pub const SUITE: u8 = 0x01;
/// The stream message `length` field: 4 bytes, a u32 (draft 5.3).
pub const LEN_FIELD: usize = 4;
/// The largest stream message body, inclusive: 1048576 = 2^20 (draft 5.3).
pub const STREAM_MAX: usize = 1 << 20;
/// A party closes the link before its counter reaches 2^32 (draft 5.3;
/// questions.md Q8: no record at 2^32 or above).
pub const COUNTER_LIMIT: u64 = 1 << 32;
/// The pin: SHA-256 output (draft 5.1).
pub const PIN_LEN: usize = 32;
/// `confirm_r`: an HMAC-SHA-256 tag (draft 5.2).
pub const CONFIRM_LEN: usize = 32;

/// KEY_REQUEST body: msg, version (draft 5.2, Total: 2).
pub const KEY_REQUEST_LEN: usize = 2;
/// KEY body: msg, suite, relay_ek (draft 5.2, Total: 1218).
pub const KEY_LEN: usize = 2 + PK_LEN;
/// HELLO body offsets (draft 5.2, Frame: HELLO, Total: 2371).
pub const HELLO_PIN_AT: usize = 3;
pub const HELLO_EPK_AT: usize = HELLO_PIN_AT + PIN_LEN;
pub const HELLO_CTS_AT: usize = HELLO_EPK_AT + PK_LEN;
pub const HELLO_LEN: usize = HELLO_CTS_AT + CT_LEN;
/// HELLO_R body: msg, ct_e, confirm_r (draft 5.2, Total: 1153).
pub const HELLO_R_LEN: usize = 1 + CT_LEN + CONFIRM_LEN;
/// A record body is at least its msg byte and the AEAD tag.
pub const RECORD_OVERHEAD: usize = 1 + aead::TAG_LEN;

const LABEL_RELAY_KEY: &str = "cairn/v1/mbx/relay-key";
const LABEL_TRANSCRIPT: &str = "cairn/v1/mbx/link/transcript";
const LABEL_ROOT: &str = "cairn/v1/mbx/link-root";
/// The Combine suite byte and `ctx = u8(0x01)` (draft 5.2, `K_link`).
const ROOT_SUITE: u8 = 0x01;
const ROOT_CTX: [u8; 1] = [0x01];
const NAME_RELAY: &str = "xwing-relay";
const NAME_EPH: &str = "xwing-eph";
const LABEL_C2R: &str = "cairn/v1/mbx/link/c2r";
const LABEL_R2C: &str = "cairn/v1/mbx/link/r2c";
const LABEL_CONFIRM_KEY: &str = "cairn/v1/mbx/link/confirm-key";
const LABEL_CONFIRM_R: &str = "cairn/v1/mbx/link/confirm-r";

/// The narrow draw is 32 bytes (draft 1.3); `epk_c`'s seed is one draw and
/// `ct_s`'s randomness two (questions.md Q3). Checked against the crate.
const DRAW_LEN: usize = 32;
const _: () = assert!(xwing::KEYGEN_SEED_LEN == DRAW_LEN);
const _: () = assert!(xwing::ENCAPS_SEED_LEN == 2 * DRAW_LEN);
const _: () = assert!(aead::KEY_LEN == 32 && aead::NONCE_LEN == 12);
const _: () = assert!(HELLO_LEN <= STREAM_MAX && STREAM_MAX <= u32::MAX as usize);

/// `u32(n)` of a stream message header or an LP prefix; `n` is at most
/// [`STREAM_MAX`] wherever this is called.
fn be32(n: usize) -> [u8; 4] {
    u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes()
}

/// A stream message: `u32(length) || body` (draft 5.3).
fn message(body_parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = body_parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(LEN_FIELD + len);
    out.extend_from_slice(&be32(len));
    for p in body_parts {
        out.extend_from_slice(p);
    }
    out
}

/// A stream message header's length, or L-04 when over the limit (decided on
/// the header alone, without reading the body).
fn parse_len(header: [u8; LEN_FIELD]) -> Option<usize> {
    let len = usize::try_from(u32::from_be_bytes(header)).ok()?;
    (len <= STREAM_MAX).then_some(len)
}

// ------------------------------------------------------------------ key schedule

/// `relay_key_hash = SHA-256("cairn/v1/mbx/relay-key" || LP(relay_ek))` (draft 5.1).
#[must_use]
pub fn relay_key_hash(relay_ek: &[u8; PK_LEN]) -> [u8; 32] {
    hash::sha256(&[LABEL_RELAY_KEY.as_bytes(), &be32(PK_LEN), relay_ek])
}

/// The two record keys of a link, each in the box it was derived into; wiped
/// when dropped.
pub struct LinkKeys {
    c2r: SecretBytes<32>,
    r2c: SecretBytes<32>,
}

impl LinkKeys {
    /// `k_c2r`, the key of client records.
    #[must_use]
    pub fn c2r(&self) -> &SecretBytes<32> {
        &self.c2r
    }
    /// `k_r2c`, the key of relay records.
    #[must_use]
    pub fn r2c(&self) -> &SecretBytes<32> {
        &self.r2c
    }
}

/// `Expand(K, label, 32)`: HKDF-Expand with `K` as the pseudorandom key.
fn expand(k: &SecretBytes<32>, label: &str) -> Option<SecretBytes<32>> {
    let mut out = [0u8; 32];
    if hkdf_expand_sha256(k, label.as_bytes(), &mut out).is_err() {
        out.zeroize();
        return None;
    }
    let secret = SecretBytes::new(out);
    out.zeroize();
    Some(secret)
}

/// What both ends hash and combine: the HELLO body, the relay's key and `ct_e`.
pub struct Transcript<'a> {
    pub hello: &'a [u8; HELLO_LEN],
    pub relay_ek: &'a [u8; PK_LEN],
    pub ct_e: &'a [u8; CT_LEN],
}

/// `K_link` and `th_link` of one handshake. `K_link` is wiped when dropped.
pub struct LinkRoot {
    k_link: SecretBytes<32>,
    th_link: [u8; 32],
}

impl LinkRoot {
    /// `th_link` and `K_link` of draft 5.2 (questions.md Q7: `LP(HELLO)` is the
    /// HELLO body, without the stream message's length field).
    #[must_use]
    pub fn derive(
        t: &Transcript<'_>,
        ss_s: &SecretBytes<32>,
        ss_e: &SecretBytes<32>,
    ) -> Option<LinkRoot> {
        let th_link = hash::sha256(&[
            LABEL_TRANSCRIPT.as_bytes(),
            &be32(HELLO_LEN),
            t.hello,
            &be32(CT_LEN),
            t.ct_e,
        ]);
        let pin: &[u8; PIN_LEN] = t.hello[HELLO_PIN_AT..HELLO_EPK_AT].try_into().ok()?;
        let epk_c = &t.hello[HELLO_EPK_AT..HELLO_CTS_AT];
        let ct_s = &t.hello[HELLO_CTS_AT..];
        let epk_hash = hash::sha256(&[epk_c]);
        let k_link = combine(
            LABEL_ROOT,
            ROOT_SUITE,
            pin,
            &epk_hash,
            &th_link,
            &ROOT_CTX,
            &[
                Component {
                    name: NAME_RELAY,
                    ss: ss_s.expose(),
                    ct: ct_s,
                    pk: t.relay_ek,
                },
                Component {
                    name: NAME_EPH,
                    ss: ss_e.expose(),
                    ct: t.ct_e,
                    pk: epk_c,
                },
            ],
        )
        .ok()?;
        Some(LinkRoot { k_link, th_link })
    }

    /// `"cairn/v1/mbx/link/confirm-r" || th_link`.
    fn confirm_input(&self) -> [u8; LABEL_CONFIRM_R.len() + 32] {
        let mut m = [0u8; LABEL_CONFIRM_R.len() + 32];
        m[..LABEL_CONFIRM_R.len()].copy_from_slice(LABEL_CONFIRM_R.as_bytes());
        m[LABEL_CONFIRM_R.len()..].copy_from_slice(&self.th_link);
        m
    }

    /// `confirm_r = HMAC(k_conf, "cairn/v1/mbx/link/confirm-r" || th_link)`.
    #[must_use]
    pub fn confirm_r(&self) -> Option<[u8; CONFIRM_LEN]> {
        let k_conf = expand(&self.k_link, LABEL_CONFIRM_KEY)?;
        hmac_sha256(k_conf.expose(), &self.confirm_input()).ok()
    }

    /// True when `tag` equals `confirm_r`, compared in constant time.
    #[must_use]
    pub fn confirm_r_matches(&self, tag: &[u8]) -> bool {
        let Some(k_conf) = expand(&self.k_link, LABEL_CONFIRM_KEY) else {
            return false;
        };
        hmac_sha256_verify(k_conf.expose(), &self.confirm_input(), tag).is_ok()
    }

    /// `k_c2r` and `k_r2c`, derived into their box.
    #[must_use]
    pub fn keys(&self) -> Option<Box<LinkKeys>> {
        Some(Box::new(LinkKeys {
            c2r: expand(&self.k_link, LABEL_C2R)?,
            r2c: expand(&self.k_link, LABEL_R2C)?,
        }))
    }
}

// ------------------------------------------------------------------ records

/// Why a record was not sealed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SealRecordError {
    /// The record body would exceed [`STREAM_MAX`] (questions.md Q9).
    TooLong,
    /// The AEAD refused (not reachable today).
    Seal,
}

/// `nonce = u32(0) || u64(counter)` (draft 5.3).
fn nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

/// `AAD = u8(0x14) || u32(length)`, `length` the record body's (questions.md Q6).
fn aad(body_len: usize) -> [u8; 1 + LEN_FIELD] {
    let mut a = [MSG_RECORD; 1 + LEN_FIELD];
    a[1..].copy_from_slice(&be32(body_len));
    a
}

/// One record as a whole stream message: header, msg, `AEAD-Seal(key, nonce, AAD, plaintext)`.
///
/// # Errors
/// `TooLong` when the body would exceed the limit (nothing is sealed), `Seal`.
pub fn seal_record(
    key: &SecretBytes<32>,
    counter: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, SealRecordError> {
    let body_len = plaintext
        .len()
        .checked_add(RECORD_OVERHEAD)
        .filter(|n| *n <= STREAM_MAX)
        .ok_or(SealRecordError::TooLong)?;
    let sealed = aead::try_seal(key, &nonce(counter), &aad(body_len), plaintext)
        .map_err(|_| SealRecordError::Seal)?;
    if sealed.len() + 1 != body_len {
        return Err(SealRecordError::Seal);
    }
    Ok(message(&[&[MSG_RECORD], &sealed]))
}

/// Opens a record body (msg and ciphertext, without the header) at `counter`.
/// `None` for another kind, a body too short or too long, or a failed AEAD.
#[must_use]
pub fn open_record(key: &SecretBytes<32>, counter: u64, body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < RECORD_OVERHEAD || body.len() > STREAM_MAX || body[0] != MSG_RECORD {
        return None;
    }
    aead::open(key, &nonce(counter), &aad(body.len()), &body[1..]).ok()
}

/// As [`open_record`], inside `body`: the plaintext is returned in the
/// allocation the body was read into, so opening a record makes no second
/// copy of it (fix-round review F-1). On `None` the body is wiped.
#[must_use]
pub fn open_record_in_place(
    key: &SecretBytes<32>,
    counter: u64,
    mut body: Vec<u8>,
) -> Option<Vec<u8>> {
    let len = body.len();
    if len < RECORD_OVERHEAD || len > STREAM_MAX || body.first() != Some(&MSG_RECORD) {
        body.zeroize();
        return None;
    }
    // Drop the msg byte in place (a move within the buffer, no allocation):
    // what is left is `ciphertext || tag`.
    body.copy_within(1.., 0);
    body.truncate(len - 1);
    aead::open_in_place(key, &nonce(counter), &aad(len), &mut body).ok()?;
    Some(body)
}

/// The KEY stream message for `relay_ek` (draft 5.2, Frame: KEY).
#[must_use]
pub fn key_message(relay_ek: &[u8; PK_LEN]) -> Vec<u8> {
    message(&[&[MSG_KEY, SUITE], relay_ek])
}

/// The HELLO_R stream message (draft 5.2, Frame: HELLO_R).
#[must_use]
pub fn hello_r_message(ct_e: &[u8; CT_LEN], confirm_r: &[u8; CONFIRM_LEN]) -> Vec<u8> {
    message(&[&[MSG_HELLO_R], ct_e, confirm_r])
}

// ------------------------------------------------------------------ the stream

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
    /// The node could not allocate room for an answer as it arrived: the link
    /// closed, nothing was delivered (R9: never an abort).
    Memory,
}

fn read_header(stream: &mut dyn ByteStream) -> Result<usize, LinkError> {
    let mut header = [0u8; LEN_FIELD];
    stream
        .read_exact(&mut header)
        .map_err(|_| LinkError::Stream)?;
    parse_len(header).ok_or(LinkError::L04)
}

/// KEY_REQUEST on its own stream, then KEY: returns `relay_ek` only if it hashes
/// to `pin` (L-01). The relay closes the stream after KEY. A KEY of the wrong
/// kind or length is L-03, another suite L-05 (questions.md Q4). Whether
/// `XWing.Encapsulate` accepts the key is checked by [`SecureLink::open`],
/// before it sends anything.
///
/// # Errors
/// `L01`, `L03`, `L04`, `L05`, `Stream`.
pub fn fetch_relay_key(
    stream: &mut dyn ByteStream,
    pin: &[u8; 32],
) -> Result<[u8; PK_LEN], LinkError> {
    stream
        .write_all(&message(&[&[MSG_KEY_REQUEST, VERSION]]))
        .map_err(|_| LinkError::Stream)?;
    if read_header(stream)? != KEY_LEN {
        return Err(LinkError::L03);
    }
    let mut body = [0u8; KEY_LEN];
    stream
        .read_exact(&mut body)
        .map_err(|_| LinkError::Stream)?;
    if body[0] != MSG_KEY {
        return Err(LinkError::L03);
    }
    if body[1] != SUITE {
        return Err(LinkError::L05);
    }
    let ek: [u8; PK_LEN] = body[2..].try_into().map_err(|_| LinkError::L03)?;
    if relay_key_hash(&ek) != *pin {
        return Err(LinkError::L01);
    }
    Ok(ek)
}

/// The pieces a record body is read in (review N-2): a header that lies costs
/// at most one piece beyond what actually arrives, and the body grows only as
/// bytes arrive, with a fallible reservation.
const READ_PIECE: usize = 1024;

/// The largest answer plaintext a queue request can get (draft 4.4): a CELLS
/// answer of at most `max_cells` cells of the largest `cell_len` for FETCH,
/// within the record limit; CREATED (49 bytes, the longest other answer) for
/// any other request. The client refuses a longer claimed length on the
/// header alone (review N-2). A caller that knows the queue's `cell_len`
/// gives the smaller bound of its own queue through
/// [`Transport::exchange_within`] (fix-round review F-1).
#[must_use]
pub fn max_answer_len(request: &[u8]) -> usize {
    let most = STREAM_MAX - RECORD_OVERHEAD;
    match request.first() {
        Some(&wire::OP_FETCH) => {
            let max_cells = request
                .get(wire::FETCH_LEN - 1)
                .copied()
                .unwrap_or(wire::MAX_PAGE)
                .min(wire::MAX_PAGE);
            wire::cells_answer_len(max_cells, u16::MAX).min(most)
        }
        _ => wire::CREATED_LEN,
    }
}

/// Reads a record body of `len` bytes a piece at a time.
fn read_body(stream: &mut dyn ByteStream, len: usize) -> Result<Vec<u8>, LinkError> {
    let mut body = Vec::new();
    let mut piece = [0u8; READ_PIECE];
    while body.len() < len {
        let n = (len - body.len()).min(READ_PIECE);
        let buf = piece.get_mut(..n).ok_or(LinkError::L03)?;
        stream.read_exact(buf).map_err(|_| LinkError::Stream)?;
        body.try_reserve(n).map_err(|_| LinkError::Memory)?;
        body.extend_from_slice(buf);
    }
    Ok(body)
}

/// The handshake of draft 5.2 on `stream`: HELLO, then HELLO_R and
/// `confirm_r`. Returns the record keys.
fn handshake(
    stream: &mut dyn ByteStream,
    pin: Option<&[u8; 32]>,
    relay_ek: &[u8; PK_LEN],
    draw: &mut dyn Draw32,
) -> Result<Box<LinkKeys>, LinkError> {
    let pin = pin.ok_or(LinkError::Q11)?;
    if relay_key_hash(relay_ek) != *pin {
        return Err(LinkError::L01);
    }
    let esk_seed = draw.draw32().ok_or(LinkError::Draw)?;
    let ct_s_seed = {
        let first = draw.draw32().ok_or(LinkError::Draw)?;
        let second = draw.draw32().ok_or(LinkError::Draw)?;
        let mut raw = [0u8; xwing::ENCAPS_SEED_LEN];
        raw[..DRAW_LEN].copy_from_slice(first.expose());
        raw[DRAW_LEN..].copy_from_slice(second.expose());
        let seed = SecretBytes::new(raw);
        raw.zeroize();
        seed
    };
    let (esk_c, epk_c) = xwing::keygen_derand(&esk_seed).map_err(|_| LinkError::Draw)?;
    drop(esk_seed);
    let (ct_s, ss_s) = xwing::encaps_derand(relay_ek, &ct_s_seed).map_err(|_| LinkError::L01)?;
    drop(ct_s_seed);

    let mut hello = [0u8; HELLO_LEN];
    hello[..HELLO_PIN_AT].copy_from_slice(&[MSG_HELLO, VERSION, SUITE]);
    hello[HELLO_PIN_AT..HELLO_EPK_AT].copy_from_slice(pin);
    hello[HELLO_EPK_AT..HELLO_CTS_AT].copy_from_slice(&epk_c);
    hello[HELLO_CTS_AT..].copy_from_slice(&ct_s);
    stream
        .write_all(&message(&[&hello]))
        .map_err(|_| LinkError::Stream)?;

    // HELLO_R (questions.md Q1: a malformed one is L-02).
    if read_header(stream)? != HELLO_R_LEN {
        return Err(LinkError::L02);
    }
    let mut hello_r = [0u8; HELLO_R_LEN];
    stream
        .read_exact(&mut hello_r)
        .map_err(|_| LinkError::Stream)?;
    if hello_r[0] != MSG_HELLO_R {
        return Err(LinkError::L02);
    }
    let ct_e: &[u8; CT_LEN] = hello_r[1..=CT_LEN].try_into().map_err(|_| LinkError::L02)?;
    let ss_e = xwing::decaps(&esk_c, ct_e);
    drop(esk_c);
    let root = LinkRoot::derive(
        &Transcript {
            hello: &hello,
            relay_ek,
            ct_e,
        },
        &ss_s,
        &ss_e,
    )
    .ok_or(LinkError::L02)?;
    drop(ss_s);
    drop(ss_e);
    if !root.confirm_r_matches(&hello_r[1 + CT_LEN..]) {
        return Err(LinkError::L02);
    }
    let keys = root.keys().ok_or(LinkError::L02)?;
    drop(root);
    Ok(keys)
}

/// The record state of one link: its keys and its two counters.
struct LinkState {
    /// `None` once the link closed: the keys are wiped at the close.
    keys: Option<Box<LinkKeys>>,
    send: u64,
    recv: u64,
}

impl LinkState {
    fn new(keys: Box<LinkKeys>) -> LinkState {
        LinkState {
            keys: Some(keys),
            send: 0,
            recv: 0,
        }
    }

    /// One request record, then its response record of at most `max_answer`
    /// plaintext bytes. Every error closes the link (questions.md Q12).
    fn request(
        &mut self,
        stream: &mut dyn ByteStream,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, LinkError> {
        let result = self.exchange_record(stream, request, max_answer);
        if result.is_err() {
            self.keys = None;
        }
        result
    }

    fn exchange_record(
        &mut self,
        stream: &mut dyn ByteStream,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, LinkError> {
        let keys = self.keys.as_ref().ok_or(LinkError::Closed)?;
        if self.send >= COUNTER_LIMIT || self.recv >= COUNTER_LIMIT {
            return Err(LinkError::CounterLimit);
        }
        let record = seal_record(keys.c2r(), self.send, request).map_err(|e| match e {
            SealRecordError::TooLong => LinkError::TooLong,
            SealRecordError::Seal => LinkError::L03,
        })?;
        self.send += 1;
        stream.write_all(&record).map_err(|_| LinkError::Stream)?;
        let len = read_header(stream)?;
        // The header is not authenticated: a length the request cannot be
        // answered with is refused before any of the body is read (N-2).
        if len < RECORD_OVERHEAD || len > max_answer.saturating_add(RECORD_OVERHEAD) {
            return Err(LinkError::L03);
        }
        let body = read_body(stream, len)?;
        // Opened where it was read: no second copy of the answer (F-1).
        let plaintext =
            open_record_in_place(keys.r2c(), self.recv, body).ok_or(LinkError::L03)?;
        self.recv += 1;
        Ok(plaintext)
    }

    fn is_closed(&self) -> bool {
        self.keys.is_none()
    }

    #[cfg(feature = "test-hooks")]
    fn advance(&mut self, next: u64) {
        self.send = self.send.max(next);
        self.recv = self.recv.max(next);
    }
}

/// One link: the handshake of draft 5.2 done, records of 5.3 to follow. The
/// caller owns the stream; see [`OwnedLink`] for a link that owns it.
pub struct SecureLink<'s> {
    stream: &'s mut dyn ByteStream,
    state: LinkState,
}

impl<'s> SecureLink<'s> {
    /// HELLO, then HELLO_R and `confirm_r`. `pin` is the relay's configured pin
    /// (a recipient's own configuration, or the DESCRIPTOR for a sender); `None`
    /// sends nothing (Q-11). Draws the seed of `epk_c` (first 32-byte draw) and
    /// the encapsulation randomness of `ct_s` (the next two draws, in order)
    /// from `draw`.
    ///
    /// # Errors
    /// `Q11`, `L01`, `L02`, `L04`, `Draw`, `Stream`.
    pub fn open(
        stream: &'s mut dyn ByteStream,
        pin: Option<&[u8; 32]>,
        relay_ek: &[u8; PK_LEN],
        draw: &mut dyn Draw32,
    ) -> Result<SecureLink<'s>, LinkError> {
        let keys = handshake(stream, pin, relay_ek, draw)?;
        Ok(SecureLink {
            stream,
            state: LinkState::new(keys),
        })
    }

    /// One request record, then its response record (any length up to the
    /// record limit, read a piece at a time).
    ///
    /// # Errors
    /// `L03`, `L04`, `TooLong`, `CounterLimit`, `Stream`, `Closed`, `Memory`.
    /// Every error closes the link (questions.md Q12).
    pub fn request(&mut self, request: &[u8]) -> Result<Vec<u8>, LinkError> {
        self.state
            .request(self.stream, request, STREAM_MAX - RECORD_OVERHEAD)
    }

    /// As [`SecureLink::request`], refusing an answer longer than
    /// `max_answer` plaintext bytes on its header alone (review N-2).
    ///
    /// # Errors
    /// As [`SecureLink::request`].
    pub fn request_expecting(
        &mut self,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, LinkError> {
        self.state.request(self.stream, request, max_answer)
    }

    /// True once any error closed the link.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.is_closed()
    }

    /// Test hook: moves the next send counter and the next receive counter of
    /// this side up to `next`; never moves either down.
    #[cfg(feature = "test-hooks")]
    pub fn test_advance_counters(&mut self, next: u64) {
        self.state.advance(next);
    }
}

/// The queue transport over a link: each request's answer is bounded by
/// [`max_answer_len`].
impl Transport for SecureLink<'_> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.request_expecting(request, max_answer_len(request))
            .map_err(|_| TransportError::Lost)
    }
    fn exchange_within(
        &mut self,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, TransportError> {
        self.request_expecting(request, max_answer.min(max_answer_len(request)))
            .map_err(|_| TransportError::Lost)
    }
}

impl<T: ByteStream + ?Sized> ByteStream for Box<T> {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        (**self).write_all(bytes)
    }
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), StreamError> {
        (**self).read_exact(out)
    }
}

/// A link that owns its stream (draft 5.4: one link per queue operation
/// batch; dropping it closes the stream and wipes the keys).
pub struct OwnedLink<S: ByteStream> {
    stream: S,
    state: LinkState,
}

impl<S: ByteStream> OwnedLink<S> {
    /// As [`SecureLink::open`], on a stream this link then owns.
    ///
    /// # Errors
    /// As [`SecureLink::open`].
    pub fn open(
        mut stream: S,
        pin: Option<&[u8; 32]>,
        relay_ek: &[u8; PK_LEN],
        draw: &mut dyn Draw32,
    ) -> Result<OwnedLink<S>, LinkError> {
        let keys = handshake(&mut stream, pin, relay_ek, draw)?;
        Ok(OwnedLink {
            stream,
            state: LinkState::new(keys),
        })
    }

    /// As [`SecureLink::request`].
    ///
    /// # Errors
    /// As [`SecureLink::request`].
    pub fn request(&mut self, request: &[u8]) -> Result<Vec<u8>, LinkError> {
        self.state
            .request(&mut self.stream, request, STREAM_MAX - RECORD_OVERHEAD)
    }

    /// As [`SecureLink::request_expecting`].
    ///
    /// # Errors
    /// As [`SecureLink::request`].
    pub fn request_expecting(
        &mut self,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, LinkError> {
        self.state.request(&mut self.stream, request, max_answer)
    }

    /// True once any error closed the link.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.is_closed()
    }
}

/// The queue transport over an owned link, bounded as for [`SecureLink`].
impl<S: ByteStream> Transport for OwnedLink<S> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.request_expecting(request, max_answer_len(request))
            .map_err(|_| TransportError::Lost)
    }
    fn exchange_within(
        &mut self,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, TransportError> {
        self.request_expecting(request, max_answer.min(max_answer_len(request)))
            .map_err(|_| TransportError::Lost)
    }
}

/// How the mailbox layer reaches a relay (draft 5.1, 5.4). It owns no socket
/// policy of its own: the host supplies the streams and the configured pins.
pub trait RelayDialer {
    /// The pin this node's own configuration holds for the relay at `addr`
    /// (draft 5.1, S1D-17: entered or scanned out of band); `None` when none
    /// is configured. Never learned by KEY_REQUEST.
    fn configured_pin(&self, addr: &Addr) -> Option<[u8; 32]>;
    /// A fresh reliable, ordered byte stream to the relay at `addr`, or `None`.
    fn dial(&mut self, addr: &Addr) -> Option<Box<dyn ByteStream>>;
    /// A `relay_ek` kept from an earlier KEY that hashed to `pin` (draft 5.1:
    /// the client "may keep it"). Checked against the pin again before use.
    fn cached_key(&self, _pin: &[u8; 32]) -> Option<[u8; PK_LEN]> {
        None
    }
    /// Keeps `relay_ek`, which hashed to `pin`.
    fn keep_key(&mut self, _pin: &[u8; 32], _relay_ek: &[u8; PK_LEN]) {}
}

/// Opens one link to the relay at `addr` with `pin` (draft 5.4: one link per
/// queue operation batch). With no pin nothing is dialed (Q-11). The relay's
/// key comes from the dialer's cache if it still hashes to the pin, or from
/// KEY_REQUEST on its own stream (the relay closes that stream after KEY);
/// the link is then opened on a second stream.
///
/// # Errors
/// `Q11` (nothing dialed), `Stream` (no stream), and the errors of
/// [`fetch_relay_key`] and [`SecureLink::open`].
pub fn open_relay_link(
    dialer: &mut dyn RelayDialer,
    addr: &Addr,
    pin: Option<&[u8; 32]>,
    draw: &mut dyn Draw32,
) -> Result<OwnedLink<Box<dyn ByteStream>>, LinkError> {
    let pin = pin.ok_or(LinkError::Q11)?;
    let relay_ek = match dialer
        .cached_key(pin)
        .filter(|ek| relay_key_hash(ek) == *pin)
    {
        Some(ek) => ek,
        None => {
            let mut key_stream = dialer.dial(addr).ok_or(LinkError::Stream)?;
            let ek = fetch_relay_key(&mut *key_stream, pin)?;
            drop(key_stream);
            dialer.keep_key(pin, &ek);
            ek
        }
    };
    let stream = dialer.dial(addr).ok_or(LinkError::Stream)?;
    OwnedLink::open(stream, Some(pin), &relay_ek, draw)
}
