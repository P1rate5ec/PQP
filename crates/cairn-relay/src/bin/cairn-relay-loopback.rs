#![forbid(unsafe_code)]
//! Two-process loopback demonstration (plan units S1-U9 and S1-U4).
//!
//! **Experimental; AI-written, no human review; no security claim.** Binds
//! 127.0.0.1 only (a constant). Every request travels inside a link opened
//! with the relay's pin (draft 5.1, 5.4): the relay prints its pin, and the
//! clients take it on the command line. A pin of `-` means "no pin
//! configured": nothing is sent and the demo shows Q-11. The queue's keys
//! are fixed demo constants: they protect nothing. Randomness for the relay's
//! key and the links comes from `/dev/urandom`.
//!
//! ```text
//! cairn-relay-loopback serve                                   # prints port, pin and ids; Ctrl-C to stop
//! cairn-relay-loopback send <port> <pin_hex> <send_id_hex> <text>
//! cairn-relay-loopback recv <port> <pin_hex> <recv_id_hex>
//! ```

use cairn_mailbox::layer::{Draw32, NO_PIN_SHOWN};
use cairn_mailbox::{
    put_frame, recv_verifier, send_verifier, wire, CellKeys, CoreSink, CycleEnd, Disposition,
    LinkError, PutOutcome, QueueClient, QueueShape, RecvQueue,
};
use cairn_primitives::SecretBytes;
use cairn_relay::net::{serve_loopback, DrawFactory, TcpTransport};
use cairn_relay::{IdSource, MemStore, Relay, RelayKey};
use std::io::Read;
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

/// 32-byte draws from `/dev/urandom` (host demo only; never in a node). A
/// read that fails refuses the draw, so the link sends nothing.
struct OsDraws;
impl Draw32 for OsDraws {
    fn draw32(&mut self) -> Option<SecretBytes<32>> {
        let mut out = [0u8; 32];
        let mut f = std::fs::File::open("/dev/urandom").ok()?;
        f.read_exact(&mut out).ok()?;
        let s = SecretBytes::new(out);
        out.fill(0);
        Some(s)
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

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `-` is "no pin configured"; anything else must be 64 hex digits.
fn pin_arg(s: &str) -> Result<Option<[u8; 32]>, ()> {
    if s == "-" {
        return Ok(None);
    }
    unhex::<32>(s).map(Some).ok_or(())
}

fn keys() -> Option<CellKeys> {
    CellKeys::derive(&SecretBytes::new(DEMO_QUEUE_SECRET)).ok()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        Some("serve") => serve(),
        Some("send") if args.len() == 6 => send(&args[2], &args[3], &args[4], &args[5]),
        Some("recv") if args.len() == 5 => recv(&args[2], &args[3], &args[4]),
        _ => {
            eprintln!("usage: cairn-relay-loopback serve | send <port> <pin_hex> <send_id_hex> <text> | recv <port> <pin_hex> <recv_id_hex>");
            2
        }
    };
    std::process::exit(code);
}

fn serve() -> i32 {
    eprintln!("cairn-relay-loopback: experimental; AI-written, no human review; every request inside the pinned link; 127.0.0.1 only");
    let Some(keys) = keys() else {
        eprintln!("could not derive the demo keys");
        return 1;
    };
    let Some(seed) = OsDraws.draw32() else {
        eprintln!("no randomness for the relay key");
        return 1;
    };
    let key = Arc::new(RelayKey::from_seed(seed));
    let relay = Arc::new(Mutex::new(Relay::new(
        MemStore::new(),
        Box::new(CounterIds(0)),
    )));
    let Some(create) = wire::create_request(&wire::CreateFields {
        recv_verifier: recv_verifier(&SecretBytes::new(DEMO_RECV_CAP)),
        send_verifier: send_verifier(keys.send_cap()),
        cell_len: CELL_LEN,
        quota_cells: 64,
        retention_s: 86_400,
        lifetime_s: 864_000,
        token: Vec::new(),
    }) else {
        eprintln!("could not build the demo queue's CREATE");
        return 1;
    };
    let answer = match relay.lock() {
        Ok(mut r) => r.handle(&create),
        Err(_) => return 1,
    };
    let Ok(Ok(wire::Response::Created {
        recv_id, send_id, ..
    })) = answer.map(|a| wire::parse_response(&a, CELL_LEN))
    else {
        eprintln!("could not create the demo queue");
        return 1;
    };
    let draws: DrawFactory = Arc::new(|| Box::new(OsDraws));
    let pin = key.key_hash();
    let server = match serve_loopback(relay, key, draws, 0) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bind failed: {e}");
            return 1;
        }
    };
    println!(
        "port={} pin={} send_id={} recv_id={}",
        server.port(),
        hex(&pin),
        hex(&send_id),
        hex(&recv_id)
    );
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

/// Reports a failed transport, showing Q-11's text when no pin was given.
fn report(t: &TcpTransport, what: &str) {
    match t.last_error() {
        Some(LinkError::Q11) => eprintln!("{what}: {NO_PIN_SHOWN}"),
        Some(e) => eprintln!("{what}: the link failed ({e:?})"),
        None => eprintln!("{what}: no answer"),
    }
}

fn send(port: &str, pin: &str, send_id: &str, text: &str) -> i32 {
    let (Ok(port), Ok(pin), Some(send_id), Some(keys)) = (
        port.parse::<u16>(),
        pin_arg(pin),
        unhex::<16>(send_id),
        keys(),
    ) else {
        eprintln!("bad port, pin or id");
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
    let mut t = TcpTransport::new(port, pin, Box::new(OsDraws));
    match put_frame(&mut t, &shape, &keys, &frame) {
        Ok(PutOutcome::Stored { .. }) => {
            println!("stored");
            0
        }
        Err(cairn_mailbox::PutError::Link) => {
            report(&t, "not stored");
            1
        }
        other => {
            eprintln!("not stored: {other:?}");
            1
        }
    }
}

fn recv(port: &str, pin: &str, recv_id: &str) -> i32 {
    let (Ok(port), Ok(pin), Some(recv_id), Some(keys)) = (
        port.parse::<u16>(),
        pin_arg(pin),
        unhex::<16>(recv_id),
        keys(),
    ) else {
        eprintln!("bad port, pin or id");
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
            keys,
            shape,
        },
        16,
    );
    let mut t = TcpTransport::new(port, pin, Box::new(OsDraws));
    match client.poll(&mut t, &mut PrintSink) {
        Ok(r) if matches!(r.end, CycleEnd::Drained) => {
            println!("drained; {} deleted", r.deleted);
            0
        }
        Err(cairn_mailbox::ClientError::Link) => {
            report(&t, "poll ended");
            1
        }
        other => {
            eprintln!("poll ended: {other:?}");
            1
        }
    }
}

/// The demo server's counter ids: the receive id is the first draw and the send
/// id the second, so the send id is the receive id plus one (wrapping, so no
/// input can make it overflow: review N-9).
fn send_id_of(recv_id: [u8; 16]) -> [u8; 16] {
    let mut id = recv_id;
    let mut low = [0u8; 8];
    low.copy_from_slice(&id[8..]);
    let n = u64::from_be_bytes(low).wrapping_add(1);
    id[8..].copy_from_slice(&n.to_be_bytes());
    id
}
