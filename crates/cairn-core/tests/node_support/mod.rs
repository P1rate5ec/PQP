//! Shared fixtures for the `Node` tests (plan Task 15, rebuild plan Q-1, Q-3,
//! Q-5, Q-10). Seeds are fixed test bytes, not values from the specification.
#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;

use cairn_core::node::{InstallStatus, Node, NodeConfig, Output, SessionRow, Status};
use cairn_core::{Audit, AuditEvent, Fingerprint, FullSeed, Role, SessionView, MESHTASTIC};
use cairn_primitives::{x25519, Entropy, PrimError, SecretBytes};
use cairn_store::mem::MemMedium;
use cairn_store::{Medium, SessionStatus};

pub struct SeqEntropy {
    pub next: u128,
}

impl Entropy for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        self.next += 1;
        let mut state = self.next;
        for chunk in out.chunks_mut(16) {
            chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
            state = state.wrapping_mul(0x9E37).wrapping_add(1);
        }
        Ok(())
    }
}

pub type N = Node<MemMedium, SeqEntropy>;

/// Gap between two paced boot RESYNCs in these tests.
pub const GAP_MS: u64 = 1_000;

pub fn config() -> NodeConfig {
    let mut config = NodeConfig::new(MESHTASTIC);
    config.boot_resync_gap_ms = GAP_MS;
    config
}

pub fn fp(n: u8) -> Fingerprint {
    let mut out = [0x44; 32];
    out[0] = n;
    out
}

/// The seed both sides of one pairing derive, here from fixed bytes:
/// I is `fp(i)`, R is `fp(r)`.
pub fn seed(role: Role, i: u8, r: u8) -> FullSeed {
    let mut s0 = [0x5a; 32];
    s0[0] = i;
    s0[1] = r;
    let mut x0 = [0x6b; 32];
    x0[1] = i;
    x0[2] = r;
    let x0 = SecretBytes::new(x0);
    FullSeed {
        role,
        s0: SecretBytes::new(s0),
        th: [0x11; 32],
        fp_i: fp(i),
        fp_r: fp(r),
        x0_public: x25519::public_key(&x0),
        x0_secret: (role == Role::R).then_some(x0),
        b_init: SecretBytes::new([0x7c; 32]),
    }
}

/// Peer and status of every row, as `Node::sessions` lists them.
pub fn rows(node: &N) -> Vec<(Fingerprint, SessionStatus)> {
    let rows = node.sessions().into_iter();
    rows.map(|row| (row.peer, row.status)).collect()
}

/// The row of `peer`.
pub fn row(node: &N, peer: Fingerprint) -> SessionRow {
    let row = node.sessions().into_iter().find(|row| row.peer == peer);
    row.expect("the node lists the peer")
}

/// The view of the session with `peer`.
pub fn view(node: &N, peer: Fingerprint) -> SessionView {
    row(node, peer).view.expect("the session is served")
}

pub fn medium() -> MemMedium {
    MemMedium::new(4, 16)
}

pub fn boot(medium: MemMedium, start: u128) -> (N, Vec<Output>) {
    N::boot(medium, SeqEntropy { next: start }, config()).unwrap()
}

/// Power loss: RAM is gone, the medium is powered again and booted.
pub fn reboot(node: N, start: u128) -> (N, Vec<Output>) {
    boot(node.into_medium().reboot(), start)
}

pub fn carriers(outputs: &[Output]) -> Vec<(Fingerprint, Vec<u8>)> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Carrier { peer, frame } => Some((*peer, frame.clone())),
            _ => None,
        })
        .collect()
}

/// D-BOOT (owner's ruling 2026-11-30): a boot owes a statement as well as a RESYNC, and
/// a tick sends both; the carriers that are boot or repeat RESYNCs (frame type 0x05).
pub fn resync_carriers(outputs: &[Output]) -> Vec<(Fingerprint, Vec<u8>)> {
    carriers(outputs)
        .into_iter()
        .filter(|(_, frame)| frame.first() == Some(&0x05))
        .collect()
}

pub fn frames(outputs: &[Output]) -> Vec<Vec<u8>> {
    carriers(outputs)
        .into_iter()
        .map(|(_, frame)| frame)
        .collect()
}

pub fn delivered(outputs: &[Output]) -> Vec<(Fingerprint, Vec<u8>)> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Deliver { peer, body } => Some((*peer, body.clone())),
            _ => None,
        })
        .collect()
}

pub fn statuses(outputs: &[Output]) -> Vec<(Option<Fingerprint>, Status)> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Status { peer, status } => Some((*peer, *status)),
            _ => None,
        })
        .collect()
}

/// Feed every frame to `node` and collect what it outputs.
pub fn feed(node: &mut N, frames: &[Vec<u8>]) -> Vec<Output> {
    let mut out = Vec::new();
    for frame in frames {
        out.extend(node.on_carrier(frame));
    }
    out
}

/// Node I (`fp(1)`) holds a Paired session with R (`fp(2)`), node R a Pending
/// one with I. Returns I's hello, not yet delivered.
pub fn pair_pending() -> (N, N, Vec<Vec<u8>>) {
    let (mut i, _) = boot(medium(), 1);
    let (mut r, _) = boot(medium(), 1_000);
    let hello = i
        .install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    let pending = r
        .install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    assert!(
        frames(&pending).is_empty(),
        "a Pending session sends nothing"
    );
    (i, r, frames(&hello))
}

/// [`pair_pending`] with the hello delivered: both sides Paired.
pub fn pair() -> (N, N) {
    let (mut i, mut r, hello) = pair_pending();
    let out = feed(&mut r, &hello);
    assert!(statuses(&out).contains(&(Some(fp(1)), Status::Paired)));
    complete_exchange(&mut i, &mut r, 0);
    assert!(
        i.max_user_body(&fp(2)).is_some() && r.max_user_body(&fp(1)).is_some(),
        "the capability exchange opened the gate at both ends"
    );
    (i, r)
}

/// R7-C8 (draft §7.8.5 "Exchange gate"): the capability statements of a
/// fresh pair, carried both ways at ticks at `now_ms` (I's statement, R's
/// answer, I's answer), so that both may send user messages. Every frame of
/// the exchange is carried; each side's message entries after it are moved
/// by the statements it sent (I two, R one). Returns every output of I and
/// of R, in order, for the tests that look at what was shown.
pub fn complete_exchange<M1: Medium, E1: Entropy, M2: Medium, E2: Entropy>(
    i: &mut Node<M1, E1>,
    r: &mut Node<M2, E2>,
    now_ms: u64,
) -> (Vec<Output>, Vec<Output>) {
    let (mut seen_i, mut seen_r) = (Vec::new(), Vec::new());
    for _ in 0..4 {
        let mut moved = false;
        for i_ticks in [true, false] {
            let out = if i_ticks {
                i.tick(now_ms)
            } else {
                r.tick(now_ms)
            };
            let mut queue: Vec<(bool, Vec<u8>)> =
                frames(&out).into_iter().map(|f| (i_ticks, f)).collect();
            if i_ticks {
                seen_i.extend(out)
            } else {
                seen_r.extend(out)
            }
            moved |= !queue.is_empty();
            while !queue.is_empty() {
                let (to_r, frame) = queue.remove(0);
                let out = if to_r {
                    r.on_carrier(&frame)
                } else {
                    i.on_carrier(&frame)
                };
                queue.extend(frames(&out).into_iter().map(|f| (!to_r, f)));
                if to_r {
                    seen_r.extend(out)
                } else {
                    seen_i.extend(out)
                }
            }
        }
        if !moved {
            break;
        }
    }
    (seen_i, seen_r)
}

/// D-BOOT (owner's ruling 2026-11-30): after a reboot of `a` and/or `b`, ticks at 60 s
/// steps from `from_ms` (each step [`complete_exchange`], every frame carried both ways)
/// until both sides may send user messages again: the rebooted side's statement is
/// acknowledged. Returns every output of `a` and of `b`, in order.
pub fn reopen_gates<M1: Medium, E1: Entropy, M2: Medium, E2: Entropy>(
    a: &mut Node<M1, E1>,
    b: &mut Node<M2, E2>,
    peer_of_a: Fingerprint,
    peer_of_b: Fingerprint,
    from_ms: u64,
) -> (Vec<Output>, Vec<Output>) {
    let (mut seen_a, mut seen_b) = (Vec::new(), Vec::new());
    for step in 0..120u64 {
        if a.max_user_body(&peer_of_a).is_some() && b.max_user_body(&peer_of_b).is_some() {
            return (seen_a, seen_b);
        }
        let (out_a, out_b) = complete_exchange(a, b, from_ms + step * 60_000);
        seen_a.extend(out_a);
        seen_b.extend(out_b);
    }
    panic!("the gates did not reopen within two hours of ticks");
}

/// [`complete_exchange`] between one node `i` and several peers, each frame
/// `i` releases carried to the peer it is for: `peers[k]` is `fp_of(k)`.
pub fn complete_exchanges(
    i: &mut N,
    peers: &mut [N],
    fp_of: impl Fn(usize) -> Fingerprint,
    now_ms: u64,
) {
    for _ in 0..4 {
        let mut moved = false;
        let mut to_peers = carriers(&i.tick(now_ms));
        for peer in peers.iter_mut() {
            for frame in frames(&peer.tick(now_ms)) {
                moved = true;
                to_peers.extend(carriers(&i.on_carrier(&frame)));
            }
        }
        moved |= !to_peers.is_empty();
        while !to_peers.is_empty() {
            let (peer, frame) = to_peers.remove(0);
            let Some(k) = (0..peers.len()).find(|&k| fp_of(k) == peer) else {
                continue;
            };
            for back in frames(&peers[k].on_carrier(&frame)) {
                to_peers.extend(carriers(&i.on_carrier(&back)));
            }
        }
        if !moved {
            break;
        }
    }
}

/// R7-C8 (design note section 13, category 1): a test that plays a peer by
/// hand forges its statement, generation 1, acknowledging generation 1 with
/// `wants_ack` clear, so that the node's gates open and it answers nothing.
/// `sender` is the role played, in the pairing of `fp(i)` and `fp(r)`; the
/// frame is sealed under the sender's first message entry (read from a twin
/// that installed the same seed), so a real sender must not send from that
/// entry afterwards.
pub fn forged_statement(sender: Role, i: u8, r: u8) -> Vec<u8> {
    forged_statement_after(sender, i, r, 0, 1)
}

/// D-BOOT (owner's ruling 2026-11-30): [`forged_statement`] sealed under the sender's
/// message entry after `used` earlier ones (the forged statements already fed), and
/// acknowledging `ack_generation`: 2 reopens the gate of a node that has rebooted once.
pub fn forged_statement_after(
    sender: Role,
    i: u8,
    r: u8,
    used: usize,
    ack_generation: u32,
) -> Vec<u8> {
    use cairn_core::caps::{encode_statement, Capabilities, Statement, APP_CAPS};
    let (mut twin, _) = boot(medium(), 77_000);
    let status = match sender {
        Role::I => InstallStatus::Paired,
        Role::R => InstallStatus::Pending,
    };
    twin.install_session(seed(sender, i, r), status).unwrap();
    let mut rng = cairn_primitives::CheckedEntropy::new(SeqEntropy { next: 78_000 });
    let store = cairn_store::Store::boot(twin.into_medium().reboot(), &mut rng)
        .unwrap()
        .0;
    let (hot, cold) = store.load_session(0).unwrap();
    let mut state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
    let (mut entry, _) = state.hot.send.next_entry().unwrap();
    for _ in 0..used {
        entry = state.hot.send.next_entry().unwrap().0;
    }
    let statement = Statement {
        version: 1,
        wants_ack: false,
        generation: 1,
        ack_generation,
        caps: Capabilities::of(&MESHTASTIC),
    };
    let mut body = vec![APP_CAPS];
    body.extend_from_slice(&encode_statement(&statement));
    cairn_core::seal_frame(entry, &cairn_core::Plain::Data { body }).unwrap()
}

/// D-BOOT (owner's ruling 2026-11-30): a statement the real node `peer` would send next
/// (session slot 0), acknowledging `ack_generation`, sealed under that node's next
/// message entry (read from its stored record; `peer` is consumed and must send nothing
/// afterwards). Its generation and capabilities repeat the peer's own, as stated at the
/// exchange (generation 1, the MESHTASTIC profile). It reopens the gate of a rebooted
/// node whose boot statement states generation `ack_generation`, with no frame of the
/// rebooted node reaching the peer.
pub fn forged_ack(peer: N, ack_generation: u32) -> Vec<u8> {
    let mut rng = cairn_primitives::CheckedEntropy::new(SeqEntropy { next: 79_000 });
    let store = cairn_store::Store::boot(peer.into_medium().reboot(), &mut rng)
        .unwrap()
        .0;
    let (hot, cold) = store.load_session(0).unwrap();
    let mut state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
    let (entry, _) = state.hot.send.next_entry().unwrap();
    ack_under(entry, ack_generation)
}

/// D-BOOT (owner's ruling 2026-11-30): the statement of [`forged_ack`] sealed under `entry`,
/// for a test that builds the peer's chain by hand.
pub fn ack_under(entry: cairn_core::Entry, ack_generation: u32) -> Vec<u8> {
    use cairn_core::caps::{encode_statement, Capabilities, Statement, APP_CAPS};
    let statement = Statement {
        version: 1,
        wants_ack: false,
        generation: 1,
        ack_generation,
        caps: Capabilities::of(&MESHTASTIC),
    };
    let mut body = vec![APP_CAPS];
    body.extend_from_slice(&encode_statement(&statement));
    cairn_core::seal_frame(entry, &cairn_core::Plain::Data { body }).unwrap()
}

/// Counts of the audit events the tests look at, shared with the node.
#[derive(Default)]
pub struct Counts {
    pub lookups: u64,
    pub trials: u64,
}

pub struct Counter(pub Rc<RefCell<Counts>>);

impl Audit for Counter {
    fn event(&mut self, event: AuditEvent) {
        let mut counts = self.0.borrow_mut();
        match event {
            AuditEvent::TagLookup => counts.lookups += 1,
            AuditEvent::AeadTrial => counts.trials += 1,
            _ => {}
        }
    }

    fn wants_digests(&self) -> bool {
        false
    }
}

pub fn counting(node: &mut N) -> Rc<RefCell<Counts>> {
    let counts = Rc::new(RefCell::new(Counts::default()));
    node.set_audit(Box::new(Counter(counts.clone())));
    counts
}

/// A small deterministic generator for the fuzz loops.
pub struct XorShift(pub u64);

impl XorShift {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}
