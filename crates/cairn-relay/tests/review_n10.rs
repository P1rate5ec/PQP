//! Review finding N-10 (`stages/03_verify/output/2026-12-02-s1-net-review.md`):
//! units for the surviving mutants L20 (the send-side limit is inclusive),
//! S09 (a closed, live `LinkServer` holds no keys), T07 (a crashed relay
//! closes the connection with no answer) and T05 (the timeout values are
//! pinned). T08 (`Interrupted`) is not injectable through a `TcpStream` and
//! is left. AI-written (Claude, review-fixes round of 2026-12-19), no human
//! review. Experimental: no claim of safety. Sockets bind 127.0.0.1 only.
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::link::{seal_record, SealRecordError, RECORD_OVERHEAD, STREAM_MAX};
use cairn_mailbox::wire::{self, CreateFields};
use cairn_mailbox::{
    recv_verifier, send_verifier, ByteStream, CellKeys, LinkError, SecureLink, StreamError,
    Transport, TransportError,
};
use cairn_primitives::SecretBytes;
use cairn_relay::net::{serve_loopback_with_tap, ServeLimits, TcpTransport, DEFAULT_TIMEOUT};
use cairn_relay::{CrashPoint, LinkServer, RelayError, RelayKey, RequestHandler, SharedRelay};
use common::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn key() -> Arc<RelayKey> {
    Arc::new(RelayKey::from_seed(SecretBytes::new([0x10; 32])))
}

fn create_request() -> Vec<u8> {
    let keys = CellKeys::derive(&SecretBytes::new([0x31; 32])).unwrap();
    wire::create_request(&CreateFields {
        recv_verifier: recv_verifier(&SecretBytes::new([0x32; 32])),
        send_verifier: send_verifier(keys.send_cap()),
        cell_len: CL,
        quota_cells: 8,
        retention_s: 86_400,
        lifetime_s: 864_000,
        token: Vec::new(),
    })
    .unwrap()
}

/// L20: a record whose stream message body is exactly the limit is sealed;
/// one byte more is refused.
#[test]
fn l20_seal_record_accepts_the_limit_and_refuses_one_byte_more() {
    let k = SecretBytes::new([0x6B; 32]);
    let at = vec![0u8; STREAM_MAX - RECORD_OVERHEAD];
    let sealed = seal_record(&k, 0, &at).expect("exactly the limit");
    assert_eq!(sealed.len(), 4 + STREAM_MAX);
    let over = vec![0u8; STREAM_MAX - RECORD_OVERHEAD + 1];
    assert_eq!(seal_record(&k, 0, &over), Err(SealRecordError::TooLong));
}

struct NoRelay;
impl RequestHandler for NoRelay {
    fn handle_request(&mut self, _request: &[u8]) -> Result<Vec<u8>, RelayError> {
        Err(RelayError::Crashed)
    }
}

/// S09 (draft 5.4: "Neither side keeps anything of a link after it
/// closes"): a server that answered KEY is closed and holds no keys; one
/// closed by an error after the handshake drops its keys although the
/// object lives on.
#[test]
fn s09_a_closed_live_link_server_holds_no_keys() {
    use cairn_mailbox::link::KEY_REQUEST_LEN;
    let mut s = LinkServer::with_draws(key(), Box::new(draws(1)));
    assert!(!s.holds_keys());
    let mut key_request = u32::try_from(KEY_REQUEST_LEN)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    key_request.extend_from_slice(&[0x10, 0x01]);
    let _ = s.on_bytes(&key_request, &mut NoRelay);
    assert!(s.is_closed());
    assert!(!s.holds_keys());

    // After a handshake and one request the keys are held; an error closes
    // the link and the keys go, although the object lives on.
    let mut pipe = Pipe {
        server: LinkServer::with_draws(key(), Box::new(draws(2))),
        relay: Arc::new(Mutex::new(relay())),
        received: Vec::new(),
        at: 0,
    };
    let pin = key().key_hash();
    let mut d = draws(3);
    {
        let mut link =
            SecureLink::open(&mut pipe, Some(&pin), key().ek(), &mut d).expect("handshake");
        assert!(link.exchange(&create_request()).is_ok());
    }
    assert!(pipe.server.holds_keys(), "open and live: keys held");
    // A record that does not open closes it (L-03).
    let mut junk = 40u32.to_be_bytes().to_vec();
    junk.extend_from_slice(&[0x14; 40]);
    assert!(pipe.server.on_bytes(&junk, &mut NoRelay).is_err());
    assert!(pipe.server.is_closed());
    assert!(!pipe.server.holds_keys(), "closed: no keys");
}

/// A client's stream to a `LinkServer` the test owns.
struct Pipe {
    server: LinkServer,
    relay: SharedRelay,
    received: Vec<u8>,
    at: usize,
}

impl ByteStream for Pipe {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        let mut relay = self.relay.lock().map_err(|_| StreamError::Closed)?;
        let out = self
            .server
            .on_bytes(bytes, &mut *relay)
            .map_err(|_| StreamError::Closed)?;
        self.received.extend_from_slice(&out);
        Ok(())
    }
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), StreamError> {
        let end = self.at + out.len();
        let got = self.received.get(self.at..end).ok_or(StreamError::Closed)?;
        out.copy_from_slice(got);
        self.at = end;
        Ok(())
    }
}

/// T07: a relay that crashes on a request gives no answer: the connection
/// ends and nothing (not even an empty frame) is written back after HELLO_R.
#[test]
fn t07_a_crashed_relay_closes_the_connection_with_no_answer() {
    let relay: SharedRelay = Arc::new(Mutex::new(relay()));
    relay
        .lock()
        .unwrap()
        .store_mut()
        .arm_crash(CrashPoint::BeforeCommit);
    let key = key();
    let pin = key.key_hash();
    let tap = Arc::new(Mutex::new(Vec::new()));
    let server = serve_loopback_with_tap(relay, key, entropy(), 0, tap.clone()).unwrap();
    let mut t = TcpTransport::new(server.port(), Some(pin), Box::new(draws(1)));
    let before = |tap: &Arc<Mutex<Vec<u8>>>| tap.lock().unwrap().len();
    assert_eq!(t.exchange(&create_request()), Err(TransportError::Lost));
    let after_crash = before(&tap);
    // Nothing more crosses after the request: no answer frame.
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(before(&tap), after_crash);
    // The stream ended (not a frame the client refused, as an empty or a
    // garbage answer would be: L-03).
    assert_eq!(t.last_error(), Some(LinkError::Stream));
}

/// T05: the timeouts and the server's default limits are pinned.
#[test]
fn t05_timeouts_and_default_limits_are_pinned() {
    assert_eq!(DEFAULT_TIMEOUT, Duration::from_secs(5));
    assert_eq!(
        ServeLimits::default(),
        ServeLimits {
            max_connections: 64,
            idle: DEFAULT_TIMEOUT,
            frame_deadline: DEFAULT_TIMEOUT,
        }
    );
}

fn entropy() -> cairn_relay::net::DrawFactory {
    let next = Arc::new(Mutex::new(1u64 << 20));
    Arc::new(move || {
        let mut n = next.lock().unwrap();
        *n += 1;
        Box::new(draws(*n))
    })
}
