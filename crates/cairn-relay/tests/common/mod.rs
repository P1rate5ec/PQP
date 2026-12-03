//! Shared helpers of the S1-REST relay tests. AI-written, no human review.
#![allow(dead_code)]

use cairn_mailbox::wire::{self, CreateFields, Response};
use cairn_mailbox::{recv_verifier, seal_cell, send_verifier, CellKeys, QueueShape};
use cairn_primitives::SecretBytes;
use cairn_relay::{IdSource, MemStore, Relay};

pub const CL: u16 = 212;

pub struct Ids(pub u64);
impl IdSource for Ids {
    fn draw_id(&mut self) -> [u8; 16] {
        self.0 += 1;
        let mut id = [0u8; 16];
        id[8..].copy_from_slice(&self.0.to_be_bytes());
        id
    }
}

pub fn relay() -> Relay<MemStore> {
    Relay::new(MemStore::new(), Box::new(Ids(0)))
}

/// One queue as its creator holds it.
pub struct Q {
    pub recv_id: [u8; 16],
    pub send_id: [u8; 16],
    pub recv_cap: [u8; 32],
    pub keys: CellKeys,
    pub shape: QueueShape,
}

impl Q {
    pub fn send_cap(&self) -> [u8; 32] {
        *self.keys.send_cap().expose()
    }
}

pub fn create(
    r: &mut Relay<MemStore>,
    tag: u8,
    quota: u16,
    retention_s: u32,
    lifetime_s: u32,
) -> Q {
    let recv_cap = [tag; 32];
    let keys = CellKeys::derive(&SecretBytes::new([tag ^ 0xA5; 32])).unwrap();
    let request = wire::create_request(&CreateFields {
        recv_verifier: recv_verifier(&SecretBytes::new(recv_cap)),
        send_verifier: send_verifier(keys.send_cap()),
        cell_len: CL,
        quota_cells: quota,
        retention_s,
        lifetime_s,
        token: Vec::new(),
    })
    .unwrap();
    let Response::Created {
        recv_id, send_id, ..
    } = wire::parse_response(&r.handle(&request).unwrap(), CL).unwrap()
    else {
        panic!("not created");
    };
    Q {
        recv_id,
        send_id,
        recv_cap,
        keys,
        shape: QueueShape {
            send_id,
            cell_len: CL,
        },
    }
}

/// A distinct frame of the smallest length (21 bytes).
pub fn frame(n: u8) -> Vec<u8> {
    let mut f = vec![0x42u8; 21];
    f[0] = n;
    f
}

pub fn put(r: &mut Relay<MemStore>, q: &Q, n: u8) -> Response {
    let cell = seal_cell(&q.keys, &q.shape, &frame(n)).unwrap();
    let request = wire::put_request(&q.send_id, &q.send_cap(), &cell);
    wire::parse_response(&r.handle(&request).unwrap(), CL).unwrap()
}

pub fn fetch(r: &mut Relay<MemStore>, q: &Q) -> Response {
    let request = wire::fetch_request(&q.recv_id, &q.recv_cap, 0, wire::MAX_PAGE);
    wire::parse_response(&r.handle(&request).unwrap(), CL).unwrap()
}

pub fn answer(r: &mut Relay<MemStore>, request: &[u8]) -> Response {
    wire::parse_response(&r.handle(request).unwrap(), CL).unwrap()
}

// ------------------------------------------------- the session layer's helpers

use cairn_mailbox::control::Addr;
use cairn_mailbox::layer::{Draw32, QueueConfig, Region, RegionError};
use cairn_mailbox::CoreSink;
use cairn_mailbox::Disposition;

/// The mailbox region in memory: it survives a "reboot" (the test drops the
/// layer and boots a new one from `durable`). It can refuse a commit, or lose
/// power at the k-th commit attempt, before or after the write.
#[derive(Default)]
pub struct MemRegion {
    pub durable: Option<Vec<u8>>,
    pub attempts: u64,
    pub fail_next: bool,
    /// (attempt index, the write lands before the power goes).
    pub cut: Option<(u64, bool)>,
}

impl Region for MemRegion {
    fn commit(&mut self, record: &[u8]) -> Result<(), RegionError> {
        let attempt = self.attempts;
        self.attempts += 1;
        if std::mem::take(&mut self.fail_next) {
            return Err(RegionError::Refused);
        }
        if let Some((at, lands)) = self.cut {
            if at == attempt {
                self.cut = None;
                if lands {
                    self.durable = Some(record.to_vec());
                }
                return Err(RegionError::PowerLost);
            }
        }
        self.durable = Some(record.to_vec());
        Ok(())
    }
}

/// A draw source: distinct 32-byte values from a counter (a test stand-in for
/// the node's checked source); `refuse` makes it refuse.
pub struct Draws {
    pub next: u64,
    pub refuse: bool,
}

impl Draw32 for Draws {
    fn draw32(&mut self) -> Option<SecretBytes<32>> {
        if self.refuse {
            return None;
        }
        self.next += 1;
        let mut out = [0x5Au8; 32];
        out[..8].copy_from_slice(&self.next.to_be_bytes());
        Some(SecretBytes::new(out))
    }
}

pub fn draws(seed: u64) -> Draws {
    Draws {
        next: seed << 32,
        refuse: false,
    }
}

pub fn queue_config(cell_len: u16, retention_s: u32, lifetime_s: u32) -> QueueConfig {
    QueueConfig {
        relay_key_hash: [0x77; 32],
        addr: Addr::V4([127, 0, 0, 1], 7000),
        cell_len,
        quota_cells: 64,
        retention_s,
        lifetime_s,
        token: Vec::new(),
    }
}

/// A model of the receiving core, enough for the mailbox layer: message n is
/// a frame whose first four bytes are n (big-endian). It accepts n once, if n
/// is below `next + window` (the look-ahead); a frame it already accepted is
/// `NoTag` (v0.3 M-03); one beyond the look-ahead is `Kept`. `not_committed`
/// makes the next offers answer `NotCommitted` (the commit failed; nothing
/// changed). Its state stands for the core's own store: it survives a reboot
/// of the mailbox layer.
pub struct ModelCore {
    pub delivered: Vec<u32>,
    pub next: u32,
    pub window: u32,
    pub not_committed: u32,
    pub serves: bool,
}

impl ModelCore {
    pub fn new(window: u32) -> ModelCore {
        ModelCore {
            delivered: Vec::new(),
            next: 0,
            window,
            not_committed: 0,
            serves: true,
        }
    }
}

pub fn msg_frame(n: u32) -> Vec<u8> {
    let mut f = vec![0xC3u8; 40];
    f[..4].copy_from_slice(&n.to_be_bytes());
    f
}

impl CoreSink for ModelCore {
    fn serves(&self, _session: u32) -> bool {
        self.serves
    }
    fn offer(&mut self, _session: u32, frame: &[u8]) -> Disposition {
        if self.not_committed > 0 {
            self.not_committed -= 1;
            return Disposition::NotCommitted;
        }
        let n = u32::from_be_bytes(frame[..4].try_into().unwrap());
        if self.delivered.contains(&n) {
            return Disposition::NoTag;
        }
        if n >= self.next + self.window {
            return Disposition::Kept;
        }
        self.delivered.push(n);
        while self.delivered.contains(&self.next) {
            self.next += 1;
        }
        Disposition::Accepted
    }
}

// ------------------------------------------------- the link's test sources

use cairn_primitives::{Entropy, PrimError};

/// The relay's source in tests: distinct bytes from a counter (a stand-in,
/// never a source of secrecy). Test code only: the node's single entropy site
/// is unchanged (`scripts/check_entropy_sites.py` scans `crates/*/src`).
pub struct CountingEntropy(pub u64);

impl Entropy for CountingEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        for chunk in out.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let bytes = self.0.to_be_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}
