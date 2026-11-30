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
