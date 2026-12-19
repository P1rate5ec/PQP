//! Fix-round review finding F-8 (`stages/03_verify/output/2026-12-02-s1-netfix-review.md`,
//! mutation pass): units for the surviving mutants S06, L09, Y02 and T04.
//! (L02, the bound's exact edge, is pinned by
//! `conformance/tests/s1u4_fix.rs::f1_client_refuses_a_fetch_header_above_the_queues_own_bound`.)
//! AI-written (Claude, review-fixes round of 2026-12-19), no human review.
//! Experimental: no claim of safety. Sockets bind 127.0.0.1 only.
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::control::Addr;
use cairn_mailbox::layer::{Draw32, Mailbox, MbxError, QueueState};
use cairn_mailbox::link::{max_answer_len, open_relay_link, RECORD_OVERHEAD};
use cairn_mailbox::wire::{self, CreateFields};
use cairn_mailbox::{recv_verifier, send_verifier, CellKeys, LinkError, Transport, TransportError};
use cairn_primitives::SecretBytes;
use cairn_relay::net::{serve_loopback, DrawFactory, TcpDialer, TcpTransport, LOOPBACK};
use cairn_relay::{LinkServer, RelayError, RelayKey, RequestHandler, SharedRelay};
use common::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DAY: u32 = 86_400;
const T0: u32 = 1_800_000_000;

fn key() -> Arc<RelayKey> {
    Arc::new(RelayKey::from_seed(SecretBytes::new([0x0F; 32])))
}

/// A draw source that counts what it hands out.
struct Counted(Draws, Arc<AtomicU64>);
impl Draw32 for Counted {
    fn draw32(&mut self) -> Option<SecretBytes<32>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.draw32()
    }
}

fn create_request() -> Vec<u8> {
    let keys = CellKeys::derive(&SecretBytes::new([0x21; 32])).unwrap();
    wire::create_request(&CreateFields {
        recv_verifier: recv_verifier(&SecretBytes::new([0x22; 32])),
        send_verifier: send_verifier(keys.send_cap()),
        cell_len: CL,
        quota_cells: 8,
        retention_s: DAY,
        lifetime_s: 10 * DAY,
        token: Vec::new(),
    })
    .unwrap()
}

/// S06: the relay takes exactly two 32-byte draws per HELLO for `ct_e`'s
/// 64-byte encapsulation randomness (a source that filled half the seed
/// would go unnoticed otherwise), and none for KEY.
#[test]
fn s06_the_relay_takes_two_draws_per_hello_and_none_for_key() {
    let relay: SharedRelay = Arc::new(Mutex::new(relay()));
    let key = key();
    let pin = key.key_hash();
    let taken = Arc::new(AtomicU64::new(0));
    let count = taken.clone();
    let next = Arc::new(AtomicU64::new(1 << 20));
    let draws_of: DrawFactory = Arc::new(move || {
        let n = next.fetch_add(1, Ordering::SeqCst);
        Box::new(Counted(draws(n), count.clone()))
    });
    let server = serve_loopback(relay, key, draws_of, 0).unwrap();
    let mut t = TcpTransport::new(server.port(), Some(pin), Box::new(draws(1)));
    assert!(t.exchange(&create_request()).is_ok());
    assert_eq!(taken.load(Ordering::SeqCst), 2, "one HELLO, one KEY");
    t.end_batch();
    assert!(t.exchange(&create_request()).is_ok());
    assert_eq!(taken.load(Ordering::SeqCst), 4, "a second HELLO");
}

/// L09: `open_relay_link` with no pin dials nothing and refuses with Q-11.
#[test]
fn l09_open_relay_link_with_no_pin_dials_nothing() {
    let mut dialer = TcpDialer::new(1);
    let mut d = draws(1);
    let r = open_relay_link(&mut dialer, &Addr::V4([127, 0, 0, 1], 1), None, &mut d);
    assert!(matches!(r, Err(LinkError::Q11)));
    assert_eq!(dialer.dials(), 0);
}

/// Y02: a configured pin that differs from the one the queue was begun with
/// sends no CREATE: `Config`, nothing dialed, nothing committed.
#[test]
fn y02_a_configured_pin_other_than_the_stored_one_is_config() {
    let mut region = MemRegion::default();
    let mut mbx = Mailbox::create(2, [2; 32], [0xEE; 32], &mut region).unwrap();
    let mut cfg = queue_config(256, 14 * DAY, 30 * DAY);
    cfg.relay_key_hash = [0x77; 32];
    cfg.addr = Addr::V4([127, 0, 0, 1], 7000);
    let mut d = draws(1);
    mbx.begin_rotation(&mut region, &mut d, &cfg).unwrap();
    let commits = region.attempts;
    let mut dialer = TcpDialer::new(7000).with_pin(cfg.addr, [0x78; 32]);
    let mut link_draws = draws(100);
    let err = mbx
        .create_queue_linked(&mut region, &mut dialer, &mut link_draws, T0)
        .unwrap_err();
    assert_eq!(err, MbxError::Config);
    assert_eq!(dialer.dials(), 0, "nothing dialed");
    assert_eq!(region.attempts, commits, "nothing committed");
    assert_eq!(mbx.queue_states(), vec![QueueState::Creating]);
}

struct NoRelay;
impl RequestHandler for NoRelay {
    fn handle_request(&mut self, _request: &[u8]) -> Result<Vec<u8>, RelayError> {
        Err(RelayError::Crashed)
    }
}

/// Serves KEY, then a real HELLO, then answers the first record with a
/// header one byte above what the request can be answered with, and no body.
fn lying_server(listener: TcpListener, key: Arc<RelayKey>, claimed: u32) {
    for _ in 0..2 {
        let (mut s, _) = listener.accept().unwrap();
        let mut server = LinkServer::with_draws(key.clone(), Box::new(draws(9)));
        let mut buf = [0u8; 8192];
        loop {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0);
            let out = server.on_bytes(&buf[..n], &mut NoRelay).unwrap();
            if !out.is_empty() {
                s.write_all(&out).unwrap();
                break;
            }
        }
        if server.is_closed() {
            continue; // KEY: the next connection is the link.
        }
        // The request record: read it, never answer it honestly.
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0);
        s.write_all(&claimed.to_be_bytes()).unwrap();
        // Hold the socket open with no body: a client that waited for the
        // body would hit its timeout.
        std::thread::sleep(Duration::from_millis(1500));
        return;
    }
}

/// T04: `TcpTransport` refuses, on the header alone, an answer longer than
/// the request can be answered with (N-2 over TCP, after a real handshake).
#[test]
fn t04_tcp_transport_refuses_a_lying_header_without_reading_the_body() {
    let key = key();
    let pin = key.key_hash();
    let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let create = create_request();
    let claimed = u32::try_from(max_answer_len(&create) + RECORD_OVERHEAD + 1).unwrap();
    let server = std::thread::spawn(move || lying_server(listener, key, claimed));
    let mut t =
        TcpTransport::with_timeout(port, Some(pin), Box::new(draws(1)), Duration::from_secs(3));
    let start = Instant::now();
    assert_eq!(t.exchange(&create), Err(TransportError::Lost));
    assert!(
        start.elapsed() < Duration::from_millis(1000),
        "refused on the header, not after a timeout"
    );
    assert_eq!(t.last_error(), Some(LinkError::L03));
    server.join().unwrap();
}
