//! Tests that kill the mutants `make mutants GROUP=link` found surviving in the
//! relay's link server (unit "B", 2026-12-11). AI-written, no human review.
//! Sizes from draft `docs/spec-drafts/v0.4/internet-slice.md` §5.2 and §5.3
//! (SHA-256 `674e889d7db97933ed55615085e850c65a22e8f025a20b03afa7a6ba525c85a3`):
//! KEY_REQUEST is 2 bytes (0x10, version 0x01), KEY 1218, the record limit
//! 1048576.

mod common;

use cairn_mailbox::layer::Draw32;
use cairn_mailbox::link::{ByteStream, SecureLink};
use cairn_primitives::{Entropy, PrimError, SecretBytes};
use cairn_relay::{InProcessStream, LinkClose, LinkServer, RelayKey, SharedRelay};
use common::relay;
use std::sync::{Arc, Mutex};

struct Fill(u8);
impl Entropy for Fill {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = self.0 ^ (i as u8);
        }
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

struct Draws(u8);
impl Draw32 for Draws {
    fn draw32(&mut self) -> Option<SecretBytes<32>> {
        self.0 = self.0.wrapping_add(1);
        Some(SecretBytes::new([self.0; 32]))
    }
}

fn key() -> Arc<RelayKey> {
    Arc::new(RelayKey::from_seed(SecretBytes::new([0x0C; 32])))
}

fn shared() -> SharedRelay {
    Arc::new(Mutex::new(relay()))
}

fn server(seed: u8) -> LinkServer {
    LinkServer::new(key(), Box::new(Fill(seed)))
}

const KEY_REQUEST: [u8; 6] = [0, 0, 0, 2, 0x10, 0x01];

#[test]
fn mut_link_server_header_limit_on_the_header_alone() {
    // server.rs:219 (`>` to `==`, `>=`): 2^20 is not over the limit (at Start
    // it is L-03, the wrong length); 2^20 + 1 is L-04.
    let mut r = relay();
    let mut s = server(1);
    assert_eq!(
        s.on_bytes(&(1u32 << 20).to_be_bytes(), &mut r),
        Err(LinkClose::L03)
    );
    let mut s = server(1);
    assert_eq!(
        s.on_bytes(&((1u32 << 20) + 1).to_be_bytes(), &mut r),
        Err(LinkClose::L04)
    );
}

#[test]
fn mut_link_server_any_error_closes() {
    // server.rs:205 (close to ()), server.rs:393 (is_closed to false).
    let mut r = relay();
    let mut s = server(1);
    assert!(!s.is_closed());
    assert_eq!(
        s.on_bytes(&[0, 0, 0, 2, 0x77, 0x01], &mut r),
        Err(LinkClose::L03)
    );
    assert!(s.is_closed());
    assert_eq!(s.on_bytes(&KEY_REQUEST, &mut r), Err(LinkClose::Closed));
}

#[test]
fn mut_link_server_message_split_anywhere() {
    // server.rs:243 to 265: the header and body arrive a byte at a time.
    let mut r = relay();
    let mut s = server(1);
    let mut out = Vec::new();
    for (i, b) in KEY_REQUEST.iter().enumerate() {
        let got = s.on_bytes(&[*b], &mut r).expect("no close before KEY");
        if i + 1 < KEY_REQUEST.len() {
            assert!(got.is_empty(), "answer after {} bytes", i + 1);
            assert_eq!(s.pending(), i + 1);
        }
        out.extend(got);
    }
    assert_eq!(out.len(), 4 + 1218);
    assert_eq!(&out[..4], &1218u32.to_be_bytes());
    assert_eq!(out[4], 0x11);
    assert!(s.is_closed(), "the relay closes after KEY");
    // The same in two pieces split inside the header, and inside the body.
    for cut in [2usize, 5] {
        let mut s = server(1);
        let a = s.on_bytes(&KEY_REQUEST[..cut], &mut r).unwrap();
        assert!(a.is_empty());
        let b = s.on_bytes(&KEY_REQUEST[cut..], &mut r).unwrap();
        assert_eq!(b, out, "cut at {cut}");
    }
}

/// A client stream over a server this test can inspect.
struct Wire {
    server: LinkServer,
    relay: SharedRelay,
    received: Vec<u8>,
    at: usize,
    sent: Vec<u8>,
}
impl ByteStream for Wire {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), cairn_mailbox::link::StreamError> {
        self.sent.extend_from_slice(bytes);
        let mut r = self.relay.lock().unwrap();
        if let Ok(a) = self.server.on_bytes(bytes, &mut *r) {
            self.received.extend(a);
        }
        Ok(())
    }
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), cairn_mailbox::link::StreamError> {
        let end = self.at + out.len();
        if end > self.received.len() {
            return Err(cairn_mailbox::link::StreamError::Closed);
        }
        out.copy_from_slice(&self.received[self.at..end]);
        self.at = end;
        Ok(())
    }
}

fn wire(server: LinkServer) -> Wire {
    Wire {
        server,
        relay: shared(),
        received: Vec::new(),
        at: 0,
        sent: Vec::new(),
    }
}

#[test]
fn mut_link_server_handshake_counts_and_draws() {
    // server.rs:125 (Source::fill to Ok(())), :341 (`+=` to `*=`), :407.
    let k = key();
    let mut hello_r = Vec::new();
    for seed in [1u8, 2] {
        let mut w = wire(server(seed));
        assert_eq!(w.server.decapsulations(), 0);
        let link = SecureLink::open(&mut w, Some(&k.key_hash()), k.ek(), &mut Draws(0));
        assert!(link.is_ok());
        drop(link);
        assert_eq!(w.server.decapsulations(), 1);
        hello_r.push(w.received.clone());
    }
    assert_ne!(
        hello_r[0], hello_r[1],
        "ct_e must depend on the relay's source"
    );
    // The same through 32-byte draws.
    let mut a = wire(LinkServer::with_draws(k.clone(), Box::new(Draws(10))));
    let mut b = wire(LinkServer::with_draws(k.clone(), Box::new(Draws(20))));
    assert!(SecureLink::open(&mut a, Some(&k.key_hash()), k.ek(), &mut Draws(0)).is_ok());
    assert!(SecureLink::open(&mut b, Some(&k.key_hash()), k.ek(), &mut Draws(0)).is_ok());
    assert_ne!(a.received, b.received);
}

#[test]
fn mut_link_server_answers_the_shortest_record() {
    // server.rs:370 (`<` to `<=`): an empty request is a 17-byte record body.
    let k = key();
    let mut w = wire(server(3));
    let mut link = SecureLink::open(&mut w, Some(&k.key_hash()), k.ek(), &mut Draws(0)).unwrap();
    let answer = link
        .request(b"")
        .expect("the relay answers an empty request");
    assert!(!answer.is_empty());
    assert!(!link.is_closed());
}

#[test]
fn mut_link_in_process_stream_keeps_both_directions() {
    // server.rs:449, :455.
    let k = key();
    let mut s = InProcessStream::new(shared(), k.clone(), Box::new(Fill(4)));
    s.write_all(&KEY_REQUEST).unwrap();
    assert_eq!(s.sent(), &KEY_REQUEST[..]);
    assert_eq!(s.received().len(), 4 + 1218);
}
