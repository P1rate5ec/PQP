//! Fuzz target: the relay link (draft `docs/spec-drafts/v0.4/internet-slice.md`
//! section 5) on bytes an outsider sends (unit "B", 2026-12-11; AI-written, no
//! human review). Mode 0: raw bytes to the relay's `LinkServer`, split where
//! the input says. Mode 1: a real handshake in process, then fuzz request
//! plaintexts sealed by the client (an authenticated but hostile client), then
//! raw bytes on the open link. Mode 2: the client reads a fuzz answer record
//! after a real handshake. Mode 3: `open_record`, `read_frame`, `max_answer_len`
//! on raw bytes. Property: no panic; a failure closes the link and later bytes
//! get nothing.
#![no_main]

use std::cell::Cell;
use std::io::Cursor;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use cairn_mailbox::layer::Draw32;
use cairn_mailbox::link::{max_answer_len, open_record, ByteStream, SecureLink, StreamError};
use cairn_primitives::{Entropy, PrimError, SecretBytes};
use cairn_relay::net::read_frame;
use cairn_relay::{IdSource, InProcessStream, LinkServer, MemStore, Relay, RelayKey, SharedRelay};
use libfuzzer_sys::fuzz_target;

struct Mix(u64);
impl Mix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}
impl Entropy for Mix {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        for b in out.chunks_mut(8) {
            let z = self.next();
            b.copy_from_slice(&z.to_le_bytes()[..b.len()]);
        }
        Ok(())
    }
}
impl Draw32 for Mix {
    fn draw32(&mut self) -> Option<SecretBytes<32>> {
        let mut out = [0u8; 32];
        self.fill(&mut out).ok()?;
        Some(SecretBytes::new(out))
    }
}

struct Ids(u64);
impl IdSource for Ids {
    fn draw_id(&mut self) -> [u8; 16] {
        self.0 += 1;
        let mut id = [0u8; 16];
        id[8..].copy_from_slice(&self.0.to_be_bytes());
        id
    }
}

fn relay_key() -> Arc<RelayKey> {
    Arc::new(RelayKey::from_seed(SecretBytes::new([0x0C; 32])))
}

fn shared_relay() -> SharedRelay {
    Arc::new(Mutex::new(Relay::new(MemStore::new(), Box::new(Ids(0)))))
}

/// After the handshake, reads come from the fuzz input instead of the server.
struct Hostile {
    inner: InProcessStream,
    script: Vec<u8>,
    armed: Rc<Cell<bool>>,
    at: usize,
}
impl ByteStream for Hostile {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        self.inner.write_all(bytes)
    }
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), StreamError> {
        match self.armed.get() {
            false => self.inner.read_exact(out),
            true => {
                let s = &self.script;
                let end = self.at.checked_add(out.len()).filter(|e| *e <= s.len());
                let end = end.ok_or(StreamError::Closed)?;
                out.copy_from_slice(&s[self.at..end]);
                self.at = end;
                Ok(())
            }
        }
    }
}

fn pieces(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut at = data;
    while let Some((&len, tail)) = at.split_first() {
        let len = usize::from(len).min(tail.len());
        let (piece, next) = tail.split_at(len);
        out.push(piece);
        at = next;
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    match mode % 4 {
        0 => {
            let relay = shared_relay();
            let mut server = LinkServer::new(relay_key(), Box::new(Mix(1)));
            let mut closed = false;
            for piece in pieces(rest) {
                let mut r = relay.lock().unwrap();
                let out = server.on_bytes(piece, &mut *r);
                if closed {
                    assert!(out.is_err(), "bytes after a close got an answer");
                }
                if out.is_err() {
                    closed = true;
                    assert!(server.is_closed());
                }
            }
        }
        1 | 2 => {
            let key = relay_key();
            let ek = *key.ek();
            let pin = key.key_hash();
            let relay = shared_relay();
            let inner = InProcessStream::new(relay, key, Box::new(Mix(2)));
            let armed = Rc::new(Cell::new(false));
            let script = if mode % 4 == 2 { rest.to_vec() } else { Vec::new() };
            let mut stream = Hostile { inner, script, armed: armed.clone(), at: 0 };
            let mut draw = Mix(3);
            if mode % 4 == 2 {
                let Ok(mut link) = SecureLink::open(&mut stream, Some(&pin), &ek, &mut draw)
                else {
                    panic!("in-process handshake failed")
                };
                // The client now reads a hostile answer record.
                armed.set(true);
                let first = link.request(b"\x01");
                if first.is_err() {
                    assert!(link.is_closed());
                    assert!(link.request(b"\x01").is_err(), "a closed link answered");
                }
                return;
            }
            let ps = pieces(rest);
            let (requests, raw) = ps.split_at(ps.len() / 2);
            {
                let Ok(mut link) = SecureLink::open(&mut stream, Some(&pin), &ek, &mut draw)
                else {
                    panic!("in-process handshake failed")
                };
                for req in requests {
                    if link.request(req).is_err() {
                        assert!(link.is_closed());
                        break;
                    }
                }
            }
            for piece in raw {
                let _ = stream.write_all(piece);
            }
        }
        _ => {
            let key = SecretBytes::new([0x5A; 32]);
            let counter = rest.first().map_or(0, |c| u64::from(*c));
            let _ = open_record(&key, counter, rest);
            let _ = read_frame(&mut Cursor::new(rest));
            let _ = max_answer_len(rest);
        }
    }
});
