//! Fix-round review findings F-2, F-3, F-4 and N-7 on the loopback server
//! (`stages/03_verify/output/2026-12-02-s1-netfix-review.md`,
//! `2026-12-02-s1-net-review.md`): `stop` ends live links too, the number of
//! connections and the time a started message may take are bounded, and a
//! transport can end its batch so that no idle link is left to the server's
//! idle close. AI-written (Claude, review-fixes round of 2026-12-19), no human
//! review. Experimental: no claim of safety. Sockets bind 127.0.0.1 only.
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::wire::{self, CreateFields, Response};
use cairn_mailbox::{recv_verifier, send_verifier, CellKeys, Transport, TransportError};
use cairn_primitives::SecretBytes;
use cairn_relay::net::{
    serve_loopback, serve_loopback_limited, DrawFactory, ServeLimits, TcpTransport, LOOPBACK,
};
use cairn_relay::{RelayKey, SharedRelay, Store};
use common::*;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn shared() -> SharedRelay {
    Arc::new(Mutex::new(relay()))
}

fn entropy() -> DrawFactory {
    let next = Arc::new(Mutex::new(1u64 << 20));
    Arc::new(move || {
        let mut n = next.lock().unwrap();
        *n += 1;
        Box::new(draws(*n))
    })
}

fn key() -> Arc<RelayKey> {
    Arc::new(RelayKey::from_seed(SecretBytes::new([0x0E; 32])))
}

fn create(tag: u8) -> Vec<u8> {
    let keys = CellKeys::derive(&SecretBytes::new([tag; 32])).unwrap();
    wire::create_request(&CreateFields {
        recv_verifier: recv_verifier(&SecretBytes::new([tag ^ 0x11; 32])),
        send_verifier: send_verifier(keys.send_cap()),
        cell_len: CL,
        quota_cells: 8,
        retention_s: 86_400,
        lifetime_s: 864_000,
        token: Vec::new(),
    })
    .unwrap()
}

fn created(answer: Result<Vec<u8>, TransportError>) -> bool {
    matches!(
        answer.map(|a| wire::parse_response(&a, CL)),
        Ok(Ok(Response::Created { .. }))
    )
}

/// Tries for up to 3 s.
fn retry(mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn queues(relay: &SharedRelay) -> usize {
    relay.lock().unwrap().store().queues().len()
}

/// F-2: after `stop`, a link that was open before it is not served: the next
/// request on it is `Lost` and the relay's store is unchanged.
#[test]
fn f2_a_live_link_is_not_served_after_stop() {
    let relay = shared();
    let key = key();
    let pin = key.key_hash();
    let server = serve_loopback(relay.clone(), key, entropy(), 0).unwrap();
    let mut t = TcpTransport::new(server.port(), Some(pin), Box::new(draws(1)));
    assert!(created(t.exchange(&create(1))));
    assert_eq!(queues(&relay), 1);
    server.stop();
    assert_eq!(t.exchange(&create(2)), Err(TransportError::Lost));
    assert_eq!(queues(&relay), 1, "nothing committed after stop");
}

/// N-7: connections above the cap are closed at once; one that ends frees
/// its place.
#[test]
fn n7_connections_above_the_cap_are_closed() {
    let relay = shared();
    let key = key();
    let pin = key.key_hash();
    let limits = ServeLimits {
        max_connections: 2,
        ..ServeLimits::default()
    };
    let server = serve_loopback_limited(relay.clone(), key, entropy(), 0, limits, None).unwrap();
    let port = server.port();
    // KEY_REQUEST is fetched once per transport on its own connection, which
    // then ends; a held link is one connection.
    let mut a = TcpTransport::new(port, Some(pin), Box::new(draws(1)));
    let mut b = TcpTransport::new(port, Some(pin), Box::new(draws(2)));
    assert!(created(a.exchange(&create(1))));
    // a's KEY connection may not have ended yet when b dials: retry.
    assert!(retry(|| created(b.exchange(&create(2)))));
    // Two links are held: a third connection is refused (its KEY fetch or
    // its HELLO), and nothing is committed.
    let mut c = TcpTransport::new(port, Some(pin), Box::new(draws(3)));
    assert_eq!(c.exchange(&create(3)), Err(TransportError::Lost));
    assert_eq!(queues(&relay), 2);
    // A link that ends frees its place.
    drop(a);
    assert!(
        retry(|| created(c.exchange(&create(3)))),
        "a freed place is used again"
    );
    assert_eq!(queues(&relay), 3);
    drop(b);
}

/// N-7: a message that has started must be whole within the frame deadline,
/// however often its bytes trickle in.
#[test]
fn n7_a_started_message_that_trickles_is_closed_at_the_frame_deadline() {
    let limits = ServeLimits {
        frame_deadline: Duration::from_millis(300),
        idle: Duration::from_secs(3),
        ..ServeLimits::default()
    };
    let server = serve_loopback_limited(shared(), key(), entropy(), 0, limits, None).unwrap();
    let mut s = TcpStream::connect((LOOPBACK, server.port())).unwrap();
    s.set_nodelay(true).unwrap();
    // HELLO's header (the only length besides KEY_REQUEST's that is read
    // before the handshake), then one byte every 100 ms.
    let hello = u32::try_from(cairn_mailbox::link::HELLO_LEN).unwrap();
    s.write_all(&hello.to_be_bytes()).unwrap();
    let start = Instant::now();
    for _ in 0..20 {
        if s.write_all(&[0]).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut b = [0u8; 8];
    let closed = match s.read(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    };
    assert!(closed, "the server closed the connection");
    assert!(start.elapsed() < Duration::from_secs(5));
}

/// F-4 and F-3: `end_batch` drops the transport's link, so no idle link is
/// left for the server's idle close to cut, and the next request opens a
/// fresh link (draft 5.4: one link per queue operation batch).
#[test]
fn f4_end_batch_leaves_no_idle_link_and_the_next_batch_opens_a_new_one() {
    let relay = shared();
    let key = key();
    let pin = key.key_hash();
    let limits = ServeLimits {
        idle: Duration::from_millis(200),
        ..ServeLimits::default()
    };
    let server = serve_loopback_limited(relay.clone(), key, entropy(), 0, limits, None).unwrap();
    let mut t = TcpTransport::new(server.port(), Some(pin), Box::new(draws(1)));
    assert!(created(t.exchange(&create(1))));
    // KEY then HELLO: two connections.
    assert_eq!(server.connections(), 2);
    t.end_batch();
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        created(t.exchange(&create(2))),
        "no request lost to an idle close"
    );
    // The relay key is kept; only a new link was opened.
    assert_eq!(server.connections(), 3);
    assert!(created(t.exchange(&create(3))), "same batch, same link");
    assert_eq!(server.connections(), 3);
    assert_eq!(queues(&relay), 3);
}

/// `end_batch` is a no-op for a transport with no link.
#[test]
fn f4_end_batch_on_a_transport_with_no_link_does_nothing() {
    struct Echo(u32);
    impl Transport for Echo {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.0 += 1;
            Ok(request.to_vec())
        }
    }
    let mut e = Echo(0);
    e.end_batch();
    assert_eq!(e.exchange(&[1]), Ok(vec![1]));
    assert_eq!(e.0, 1);
}
