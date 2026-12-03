#![forbid(unsafe_code)]
//! Two-process loopback demonstration (plan unit S1-U9).
//!
//! **Experimental; AI-written, no human review. Requests travel in the clear
//! until S1-U4 (the link) lands.** Binds 127.0.0.1 only (a constant). The
//! queue's keys are fixed demo constants: they protect nothing.
//!
//! ```text
//! cairn-relay-loopback serve                       # prints port and ids; Ctrl-C to stop
//! cairn-relay-loopback send <port> <send_id_hex> <text>
//! cairn-relay-loopback recv <port> <recv_id_hex>
//! ```

use cairn_mailbox::{
    put_frame, recv_verifier, send_verifier, wire, CellKeys, CoreSink, CycleEnd, Disposition,
    PutOutcome, QueueClient, QueueShape, RecvQueue,
};
use cairn_primitives::SecretBytes;
use cairn_relay::net::{serve_loopback, TcpTransport};
use cairn_relay::{IdSource, MemStore, Relay};
use std::sync::{Arc, Mutex};

const CELL_LEN: u16 = 212;
/// Demo constants, public on purpose.
const DEMO_RECV_CAP: [u8; 32] = [0x44; 32];
const DEMO_QUEUE_SECRET: [u8; 32] = [0x77; 32];

struct CounterIds(u64);
impl IdSource for CounterIds {
    fn draw_id(&mut self) -> [u8; 16] {
        self.0 += 1;
        let mut id = [0xD0u8; 16];
        id[8..].copy_from_slice(&self.0.to_be_bytes());
        id
    }
}

struct PrintSink;
impl CoreSink for PrintSink {
    fn serves(&self, _s: u32) -> bool {
        true
    }
    fn offer(&mut self, _s: u32, frame: &[u8]) -> Disposition {
        println!("received: {}", String::from_utf8_lossy(frame).trim_end());
        Disposition::Accepted
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn keys() -> CellKeys {
    CellKeys::derive(&SecretBytes::new(DEMO_QUEUE_SECRET)).expect("derive")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        Some("serve") => serve(),
        Some("send") if args.len() == 5 => send(&args[2], &args[3], &args[4]),
        Some("recv") if args.len() == 4 => recv(&args[2], &args[3]),
        _ => {
            eprintln!("usage: cairn-relay-loopback serve | send <port> <send_id_hex> <text> | recv <port> <recv_id_hex>");
            2
        }
    };
    std::process::exit(code);
}

fn serve() -> i32 {
    eprintln!("cairn-relay-loopback: experimental; AI-written, no human review; requests travel in the clear until S1-U4 (the link) lands; 127.0.0.1 only");
    let relay = Arc::new(Mutex::new(Relay::new(
        MemStore::new(),
        Box::new(CounterIds(0)),
    )));
    let create = wire::create_request(&wire::CreateFields {
        recv_verifier: recv_verifier(&SecretBytes::new(DEMO_RECV_CAP)),
        send_verifier: send_verifier(keys().send_cap()),
        cell_len: CELL_LEN,
        quota_cells: 64,
        retention_s: 86_400,
        lifetime_s: 864_000,
        token: Vec::new(),
    })
    .expect("create request");
    let answer = relay.lock().expect("lock").handle(&create).expect("handle");
    let Ok(wire::Response::Created {
        recv_id, send_id, ..
    }) = wire::parse_response(&answer, CELL_LEN)
    else {
        eprintln!("could not create the demo queue");
        return 1;
    };
    let server = match serve_loopback(relay, 0) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bind failed: {e}");
            return 1;
        }
    };
    println!(
        "port={} send_id={} recv_id={}",
        server.port(),
        hex(&send_id),
        hex(&recv_id)
    );
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

fn send(port: &str, send_id: &str, text: &str) -> i32 {
    let (Ok(port), Some(send_id)) = (port.parse::<u16>(), unhex16(send_id)) else {
        eprintln!("bad port or id");
        return 2;
    };
    let mut frame = text.as_bytes().to_vec();
    if frame.len() < 21 {
        frame.resize(21, b' ');
    }
    let shape = QueueShape {
        send_id,
        cell_len: CELL_LEN,
    };
    match put_frame(&mut TcpTransport::new(port), &shape, &keys(), &frame) {
        Ok(PutOutcome::Stored { .. }) => {
            println!("stored");
            0
        }
        other => {
            eprintln!("not stored: {other:?}");
            1
        }
    }
}

fn recv(port: &str, recv_id: &str) -> i32 {
    let (Ok(port), Some(recv_id)) = (port.parse::<u16>(), unhex16(recv_id)) else {
        eprintln!("bad port or id");
        return 2;
    };
    // The queue's send id is not needed to fetch; the shape is only used to open cells.
    let shape = QueueShape {
        send_id: send_id_of(recv_id),
        cell_len: CELL_LEN,
    };
    let mut client = QueueClient::new(
        RecvQueue {
            session: 0,
            recv_id,
            recv_cap: SecretBytes::new(DEMO_RECV_CAP),
            keys: keys(),
            shape,
        },
        16,
    );
    match client.poll(&mut TcpTransport::new(port), &mut PrintSink) {
        Ok(r) if matches!(r.end, CycleEnd::Drained) => {
            println!("drained; {} deleted", r.deleted);
            0
        }
        other => {
            eprintln!("poll ended: {other:?}");
            1
        }
    }
}

/// The demo server's counter ids: the receive id is the first draw and the send
/// id the second, so the send id is the receive id plus one.
fn send_id_of(recv_id: [u8; 16]) -> [u8; 16] {
    let mut id = recv_id;
    let n = u64::from_be_bytes(id[8..].try_into().expect("8 bytes")) + 1;
    id[8..].copy_from_slice(&n.to_be_bytes());
    id
}
