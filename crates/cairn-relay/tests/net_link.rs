//! Review finding N-3: the internet base wired end to end. Two mailbox layers
//! and a relay over 127.0.0.1 TCP, every request inside a link opened with the
//! configured pin (draft `docs/spec-drafts/v0.4/internet-slice.md` 5.1, 5.4),
//! and Q-11 in the real flow. AI-written, no human review. Experimental: no
//! claim of safety. Sockets bind 127.0.0.1 only (owner note O1).
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::control::Addr;
use cairn_mailbox::layer::{Draw32, Mailbox, MbxError, Put, QueueState, NO_PIN_SHOWN};
use cairn_mailbox::{wire, CellKeys};
use cairn_primitives::SecretBytes;
use cairn_relay::net::{serve_loopback_with_tap, DrawFactory, LoopbackServer, TcpDialer};
use cairn_relay::{RelayKey, SharedRelay, Store};
use common::*;
use std::sync::{Arc, Mutex};

const DAY: u32 = 86_400;
const T0: u32 = 1_800_000_000;

struct Side {
    mbx: Mailbox,
    region: MemRegion,
}

fn side(session: u32) -> Side {
    let mut region = MemRegion::default();
    let mbx = Mailbox::create(session, [session as u8; 32], [0xEE; 32], &mut region).unwrap();
    Side { mbx, region }
}

fn tell(from: &Side, to: &mut Side) {
    to.mbx
        .accept_control(&mut to.region, &from.mbx.control_message())
        .unwrap();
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

/// A relay on 127.0.0.1 behind the link, with a tap of every byte its
/// sockets read and wrote.
struct Net {
    relay: SharedRelay,
    server: LoopbackServer,
    pin: [u8; 32],
    tap: Arc<Mutex<Vec<u8>>>,
}

fn net() -> Net {
    let relay: SharedRelay = Arc::new(Mutex::new(relay()));
    let key = Arc::new(RelayKey::from_seed(SecretBytes::new([0x0C; 32])));
    let pin = key.key_hash();
    let tap = Arc::new(Mutex::new(Vec::new()));
    let server = serve_loopback_with_tap(relay.clone(), key, entropy(), 0, tap.clone()).unwrap();
    Net {
        relay,
        server,
        pin,
        tap,
    }
}

fn addr(port: u16) -> Addr {
    Addr::V4([127, 0, 0, 1], port)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Q-11 in the real flow (draft 5.1, 8.3): a recipient with no configured pin
/// for its relay sends no CREATE (nothing is even dialed), commits nothing,
/// and is shown that the mailbox's key is not set. Once the pin is
/// configured, the same queue is created through the link.
#[test]
fn n3_q11_no_configured_pin_no_create_and_the_missing_pin_is_shown() {
    let n = net();
    let port = n.server.port();
    let mut b = side(2);
    let mut cfg = queue_config(256, 14 * DAY, 30 * DAY);
    cfg.relay_key_hash = n.pin;
    cfg.addr = addr(port);
    let mut d = draws(1);
    b.mbx.begin_rotation(&mut b.region, &mut d, &cfg).unwrap();
    let commits = b.region.attempts;

    let mut dialer = TcpDialer::new(port);
    let mut link_draws = draws(100);
    let err = b
        .mbx
        .create_queue_linked(&mut b.region, &mut dialer, &mut link_draws, T0)
        .unwrap_err();
    assert_eq!(err, MbxError::NoPin);
    assert_eq!(err.shown(), Some(NO_PIN_SHOWN));
    assert_eq!(NO_PIN_SHOWN, "the mailbox's key is not set");
    assert_eq!(dialer.dials(), 0, "nothing dialed");
    assert_eq!(b.region.attempts, commits, "nothing committed");
    assert!(n.tap.lock().unwrap().is_empty(), "nothing on the wire");
    assert_eq!(n.relay.lock().unwrap().store().queues().len(), 0);
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Creating]);

    let mut dialer = TcpDialer::new(port).with_pin(addr(port), n.pin);
    b.mbx
        .create_queue_linked(&mut b.region, &mut dialer, &mut link_draws, T0)
        .unwrap();
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
    assert_eq!(n.relay.lock().unwrap().store().queues().len(), 1);
}

/// The internet base (finding N-3), the invariants of `internet-basic`: two
/// layers and a relay over loopback, every request inside a pinned link, the
/// sender and the recipient on their own threads. Every frame is delivered
/// once, in order; every cell is erased from the relay; the recipient's
/// generation is acknowledged. No capability is in the clear: neither
/// `recv_cap` nor `send_cap` occurs in any byte the relay's sockets read or
/// wrote.
#[test]
fn n3_internet_tcp_two_layers_and_a_relay_over_loopback_inside_the_link() {
    let n = net();
    let port = n.server.port();
    let (mut a, mut b) = (side(1), side(2));
    let mut cfg = queue_config(256, 14 * DAY, 30 * DAY);
    cfg.relay_key_hash = n.pin;
    cfg.addr = addr(port);
    // B's queue secrets are the first two draws of `draws(1)`: a twin source
    // gives the test the needles without reading the layer's state.
    let mut twin = draws(1);
    let recv_cap = *twin.draw32().unwrap().expose();
    let queue_secret = twin.draw32().unwrap();
    let send_cap = *CellKeys::derive(&queue_secret).unwrap().send_cap().expose();

    let mut d = draws(1);
    b.mbx.begin_rotation(&mut b.region, &mut d, &cfg).unwrap();
    let mut b_dialer = TcpDialer::new(port).with_pin(addr(port), n.pin);
    let mut b_draws = draws(200);
    b.mbx
        .create_queue_linked(&mut b.region, &mut b_dialer, &mut b_draws, T0)
        .unwrap();
    tell(&b, &mut a);

    const N: u32 = 25;
    let sender = std::thread::spawn(move || {
        // A sender has no configured pin: it takes it from the DESCRIPTOR.
        let mut dialer = TcpDialer::new(port);
        let mut link_draws = draws(300);
        for i in 0..N {
            let put = a
                .mbx
                .put_linked(&mut dialer, &mut link_draws, &msg_frame(i), T0)
                .unwrap();
            assert_eq!(put, Put::Stored { dup: false }, "frame {i}");
        }
        a
    });
    let mut core = ModelCore::new(64);
    for _ in 0..2000 {
        let report = b
            .mbx
            .poll_linked(&mut b.region, &mut b_dialer, &mut b_draws, &mut core, T0)
            .unwrap();
        assert!(report.failed.is_empty(), "{report:?}");
        if core.delivered.len() == N as usize {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let a = sender.join().unwrap();
    assert_eq!(
        core.delivered,
        (0..N).collect::<Vec<_>>(),
        "once each, in order"
    );
    // A last poll erases what the previous one fetched.
    b.mbx
        .poll_linked(&mut b.region, &mut b_dialer, &mut b_draws, &mut core, T0)
        .unwrap();
    let held: usize = n
        .relay
        .lock()
        .unwrap()
        .store()
        .queues()
        .iter()
        .map(|q| q.cells.len())
        .sum();
    assert_eq!(held, 0, "every cell erased");
    tell(&a, &mut b);
    assert!(!b.mbx.owed(), "B's generation acknowledged");

    let tap = n.tap.lock().unwrap().clone();
    assert!(
        tap.len() > 25 * 256,
        "the tap saw the traffic ({} bytes)",
        tap.len()
    );
    let relay_ek = *n.relay_ek();
    assert!(contains(&tap, &relay_ek), "the tap saw KEY (public)");
    assert!(!contains(&tap, &recv_cap), "recv_cap in the clear");
    assert!(!contains(&tap, &send_cap), "send_cap in the clear");
    // The needles are the right ones: they are in the requests' plaintext.
    assert!(contains(
        &wire::put_request(&[0; 16], &send_cap, &[0; 212]),
        &send_cap
    ));
    assert!(contains(
        &wire::fetch_request(&[0; 16], &recv_cap, 0, 16),
        &recv_cap
    ));
}

impl Net {
    fn relay_ek(&self) -> &[u8; cairn_primitives::xwing::PK_LEN] {
        self.server.relay_key().ek()
    }
}
