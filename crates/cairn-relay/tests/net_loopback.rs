//! S1-U9 loopback transport tests. AI-written, no human review. Experimental.
//! Sockets bind 127.0.0.1 only (owner note O1, answered 2026-12-02). Since the
//! fix round of review finding N-3, the client transport and the server carry
//! the link: the tests give the client the relay's pin.
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::wire::{self, CreateFields, Response};
use cairn_mailbox::{
    put_frame, recv_verifier, send_verifier, CellKeys, CoreSink, CycleEnd, Disposition, PutOutcome,
    QueueClient, QueueShape, RecvQueue, Transport, TransportError,
};
use cairn_primitives::SecretBytes;
use cairn_relay::net::{
    read_frame, serve_loopback, serve_loopback_with_tap, write_frame, DrawFactory, FrameError,
    TcpTransport, LOOPBACK, MAX_FRAME,
};
use cairn_relay::{MemStore, Relay, RelayKey, SharedRelay};
use common::{draws, Ids};
use std::io::{self, Cursor, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Hands back one byte per read.
struct OneByte<R>(R);
impl<R: Read> Read for OneByte<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0.read(&mut buf[..1])
    }
}

/// Accepts at most 3 bytes per write.
struct Short(Vec<u8>);
impl Write for Short {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(3);
        self.0.extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn frame_round_trips_across_short_writes_and_one_byte_reads() {
    let payload: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
    let mut w = Short(Vec::new());
    write_frame(&mut w, &payload).unwrap();
    assert_eq!(w.0.len(), 4 + 1000);
    assert_eq!(&w.0[..4], &1000u32.to_be_bytes());
    let got = read_frame(&mut OneByte(Cursor::new(w.0))).unwrap();
    assert_eq!(got, payload);
}

#[test]
fn oversize_length_is_refused_on_read_and_write() {
    let mut bytes = u32::try_from(MAX_FRAME + 1).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        read_frame(&mut Cursor::new(bytes)),
        Err(FrameError::TooLong)
    );
    let mut sink = Vec::new();
    assert_eq!(
        write_frame(&mut sink, &vec![0u8; MAX_FRAME + 1]),
        Err(FrameError::TooLong)
    );
    assert!(sink.is_empty());
    // The limit itself is allowed.
    write_frame(&mut sink, &vec![7u8; MAX_FRAME]).unwrap();
    assert_eq!(read_frame(&mut Cursor::new(sink)).unwrap().len(), MAX_FRAME);
}

#[test]
fn truncated_frames_are_errors() {
    assert_eq!(
        read_frame(&mut Cursor::new(Vec::new())),
        Err(FrameError::Closed)
    );
    assert_eq!(
        read_frame(&mut Cursor::new(vec![0, 0])),
        Err(FrameError::Io)
    );
    let mut b = 10u32.to_be_bytes().to_vec();
    b.extend_from_slice(&[1, 2, 3]);
    assert_eq!(read_frame(&mut Cursor::new(b)), Err(FrameError::Io));
}

fn exchange_with(
    script: impl FnOnce(std::net::TcpStream) + Send + 'static,
) -> Result<Vec<u8>, TransportError> {
    let l = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        script(s);
    });
    let mut t = TcpTransport::with_timeout(
        port,
        Some([0x77; 32]),
        Box::new(draws(1)),
        Duration::from_millis(300),
    );
    let r = t.exchange(&[1, 2, 3]);
    h.join().unwrap();
    r
}

#[test]
fn closed_socket_is_lost() {
    assert_eq!(exchange_with(drop), Err(TransportError::Lost));
}

#[test]
fn silent_server_times_out_as_lost() {
    let r = exchange_with(|mut s| {
        let _ = read_frame(&mut s);
        std::thread::sleep(Duration::from_millis(900));
    });
    assert_eq!(r, Err(TransportError::Lost));
}

#[test]
fn partial_and_oversize_and_garbage_responses_are_lost() {
    // Header promises 100 bytes, 10 arrive, then close.
    let r = exchange_with(|mut s| {
        let _ = read_frame(&mut s);
        let mut b = 100u32.to_be_bytes().to_vec();
        b.extend_from_slice(&[9u8; 10]);
        s.write_all(&b).unwrap();
    });
    assert_eq!(r, Err(TransportError::Lost));
    // Oversize length.
    let r = exchange_with(|mut s| {
        let _ = read_frame(&mut s);
        s.write_all(&u32::MAX.to_be_bytes()).unwrap();
        let _ = s.write_all(&[0u8; 64]);
    });
    assert_eq!(r, Err(TransportError::Lost));
    // A cleartext answer frame is no longer an answer: the client sent
    // KEY_REQUEST, not the request, and refuses anything but a KEY that
    // hashes to its pin (N-3: nothing travels in the clear).
    let r = exchange_with(|mut s| {
        let req = read_frame(&mut s).unwrap();
        assert_eq!(req.len(), 2, "KEY_REQUEST, never the request");
        write_frame(&mut s, &[4, 5]).unwrap();
    });
    assert_eq!(r, Err(TransportError::Lost));
}

#[test]
fn nothing_listening_is_lost() {
    let port = {
        let l = TcpListener::bind((LOOPBACK, 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let mut t = TcpTransport::with_timeout(
        port,
        Some([0x77; 32]),
        Box::new(draws(1)),
        Duration::from_millis(300),
    );
    assert_eq!(t.exchange(&[1]), Err(TransportError::Lost));
}

// ----------------------------------------------- the scenario over loopback

const CL: u16 = 212;

/// A core stand-in: accepts each distinct frame once, notes it in order.
struct Sink(Vec<Vec<u8>>);
impl CoreSink for Sink {
    fn serves(&self, _session: u32) -> bool {
        true
    }
    fn offer(&mut self, _session: u32, frame: &[u8]) -> Disposition {
        if self.0.iter().any(|f| f == frame) {
            return Disposition::NoTag;
        }
        self.0.push(frame.to_vec());
        Disposition::Accepted
    }
}

fn shared() -> SharedRelay {
    Arc::new(Mutex::new(Relay::new(MemStore::new(), Box::new(Ids(0)))))
}

/// The relay's per-connection source: distinct test draws.
fn entropy() -> DrawFactory {
    let next = Arc::new(Mutex::new(1u64 << 20));
    Arc::new(move || {
        let mut n = next.lock().unwrap();
        *n += 1;
        Box::new(draws(*n))
    })
}

fn relay_key() -> Arc<RelayKey> {
    Arc::new(RelayKey::from_seed(SecretBytes::new([0x0D; 32])))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn frame(n: u8) -> Vec<u8> {
    let mut f = vec![0x42u8; 21];
    f[0] = n;
    f
}

#[test]
fn internet_basic_shape_over_loopback_two_nodes_and_relay_on_threads() {
    let relay = shared();
    let key = relay_key();
    let pin = key.key_hash();
    let tap = Arc::new(Mutex::new(Vec::new()));
    let server = serve_loopback_with_tap(relay.clone(), key, entropy(), 0, tap.clone()).unwrap();
    let port = server.port();
    assert_ne!(port, 0);

    // Node B creates the queue over the wire.
    let recv_cap = [0x31u8; 32];
    let keys = CellKeys::derive(&SecretBytes::new([0x5Au8; 32])).unwrap();
    let create = wire::create_request(&CreateFields {
        recv_verifier: recv_verifier(&SecretBytes::new(recv_cap)),
        send_verifier: send_verifier(keys.send_cap()),
        cell_len: CL,
        quota_cells: 64,
        retention_s: 86_400,
        lifetime_s: 864_000,
        token: Vec::new(),
    })
    .unwrap();
    let mut admin = TcpTransport::new(port, Some(pin), Box::new(draws(1)));
    let Response::Created {
        recv_id, send_id, ..
    } = wire::parse_response(&admin.exchange(&create).unwrap(), CL).unwrap()
    else {
        panic!("not created");
    };
    let shape = QueueShape {
        send_id,
        cell_len: CL,
    };

    const N: u8 = 25;
    let sender = {
        let keys = CellKeys::derive(&SecretBytes::new([0x5Au8; 32])).unwrap();
        std::thread::spawn(move || {
            let mut link = TcpTransport::new(port, Some(pin), Box::new(draws(2)));
            for n in 0..N {
                let out = put_frame(&mut link, &shape, &keys, &frame(n)).unwrap();
                assert_eq!(out, PutOutcome::Stored { dup: false });
            }
        })
    };
    let receiver = std::thread::spawn(move || {
        let mut link = TcpTransport::new(port, Some(pin), Box::new(draws(3)));
        let mut client = QueueClient::new(
            RecvQueue {
                session: 0,
                recv_id,
                recv_cap: SecretBytes::new(recv_cap),
                keys,
                shape,
            },
            16,
        );
        let mut sink = Sink(Vec::new());
        let mut deleted = 0;
        for _ in 0..2000 {
            let rep = client.poll(&mut link, &mut sink).unwrap();
            assert!(matches!(rep.end, CycleEnd::Drained));
            deleted += rep.deleted;
            if sink.0.len() == usize::from(N) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        (sink.0, deleted)
    });
    sender.join().unwrap();
    let (got, deleted) = receiver.join().unwrap();
    // No loss, no duplication, in order; every cell erased from the relay.
    let want: Vec<Vec<u8>> = (0..N).map(frame).collect();
    assert_eq!(got, want);
    assert_eq!(deleted, usize::from(N));
    let mut client = QueueClient::new(
        RecvQueue {
            session: 0,
            recv_id,
            recv_cap: SecretBytes::new(recv_cap),
            keys: CellKeys::derive(&SecretBytes::new([0x5Au8; 32])).unwrap(),
            shape,
        },
        16,
    );
    let rep = client.poll(&mut admin, &mut Sink(Vec::new())).unwrap();
    assert_eq!(rep.fetched, 0);

    // No capability in the clear (N-3): neither cap occurs in any byte the
    // relay's sockets read or wrote, which did carry the traffic.
    let wire_bytes = tap.lock().unwrap().clone();
    assert!(wire_bytes.len() > usize::from(N) * usize::from(CL));
    assert!(!contains(&wire_bytes, &recv_cap), "recv_cap in the clear");
    assert!(
        !contains(&wire_bytes, keys_send_cap()),
        "send_cap in the clear"
    );

    // After the server stops, the client gets Lost and acts on nothing.
    server.stop();
    drop(admin);
    let mut late = TcpTransport::new(port, Some(pin), Box::new(draws(4)));
    assert_eq!(late.exchange(&create), Err(TransportError::Lost));
}

fn keys_send_cap() -> &'static [u8; 32] {
    static CAP: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    CAP.get_or_init(|| {
        *CellKeys::derive(&SecretBytes::new([0x5Au8; 32]))
            .unwrap()
            .send_cap()
            .expose()
    })
}

/// N-3, Q-11 at the transport: with no pin the client sends nothing at all.
#[test]
fn a_transport_with_no_pin_sends_nothing() {
    let tap = Arc::new(Mutex::new(Vec::new()));
    let server = serve_loopback_with_tap(shared(), relay_key(), entropy(), 0, tap.clone()).unwrap();
    let mut t = TcpTransport::new(server.port(), None, Box::new(draws(1)));
    assert_eq!(t.exchange(&[0xFF]), Err(TransportError::Lost));
    assert_eq!(t.last_error(), Some(cairn_mailbox::LinkError::Q11));
    std::thread::sleep(Duration::from_millis(50));
    assert!(tap.lock().unwrap().is_empty());
}

#[test]
fn server_closes_a_connection_that_sends_an_oversize_length() {
    let key = relay_key();
    let pin = key.key_hash();
    let server = serve_loopback(shared(), key, entropy(), 0).unwrap();
    let mut s = std::net::TcpStream::connect((LOOPBACK, server.port())).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s.write_all(&u32::MAX.to_be_bytes()).unwrap();
    let mut buf = [0u8; 8];
    // Closed with no answer (EOF or reset), never an answer frame.
    assert!(matches!(s.read(&mut buf), Ok(0) | Err(_)));
    // The server still serves the next client.
    let mut t = TcpTransport::new(server.port(), Some(pin), Box::new(draws(1)));
    let answer = t.exchange(&[0xFF]).unwrap();
    assert_eq!(answer, vec![wire::ST_SIZE]);
    server.stop();
}

/// Review finding N-8: the bound address is 127.0.0.1 and nothing else. The
/// constant is pinned, and the running listener reports a loopback address,
/// so a change to 0.0.0.0 (which the client would still reach) fails here.
#[test]
fn n8_the_listener_is_bound_to_127_0_0_1_only() {
    assert_eq!(LOOPBACK, std::net::Ipv4Addr::new(127, 0, 0, 1));
    let key = Arc::new(RelayKey::from_seed(SecretBytes::new([0x0D; 32])));
    let server = serve_loopback(shared(), key, entropy(), 0).unwrap();
    let local = server.local_addr();
    assert_eq!(local.ip(), std::net::IpAddr::V4(LOOPBACK));
    assert!(local.ip().is_loopback());
    assert!(!local.ip().is_unspecified());
    assert_eq!(local.port(), server.port());
}
