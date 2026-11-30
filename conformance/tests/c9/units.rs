//! The twenty-three units of the U6 outbox (`stages/00_design/output/u6_outbox_design.md`,
//! section 10; proposed ruling R7-C9 at its end). "T1" to "T13" are the rows of
//! the design note's state machine, "O1" and "O2" its two commit rules. Units 11
//! to 21 are round 2 (oracle review `stages/03_verify/output/c9_oracle_review.md`,
//! findings C9O-1 to C9O-7).
//!
//! Real nodes from `Node::boot` and `install_session` (the §9 ratchet's session,
//! `establish_full_as`): I (`fp(1)`) sends through its outbox; R (`fp(2)`) and, in
//! the units with two peers, R2 (`fp(3)`) receive through `Node::on_carrier`. The
//! channel is the test: every frame I hands over is heard by every receiver (a
//! broadcast medium; a frame of another session finds no tag), and the receivers'
//! replies go straight back to I. A power loss is I's device losing power: both
//! of I's media keep their bytes (`MemMedium::reboot`), and I's node and outbox
//! are booted and opened again from them. R and R2 never lose power. Every body
//! they deliver is recorded, so "delivered once" is counted at the receiver,
//! across every reboot of I.
//!
//! Constants come from the specification through the M3 fixtures (frame
//! overhead, the DATA_RK plaintext size, the frame type codes, the cap, the
//! contact limit), never from the code under test. Bodies, seeds and
//! fingerprints are arbitrary test values, not vectors.

use std::collections::VecDeque;

use cairn_conformance::spec::{self, Spec};
use cairn_core::codec::{decode_state, encode_state};
use cairn_core::node::{InstallStatus, Node, NodeConfig, Output, SessionRow};
use cairn_core::resync::SendResync;
use cairn_core::{FullSeed, Profile, Role, MESHCORE, MESHTASTIC};
use cairn_delivery::{
    Body, Carriers, DeliveryError, EntryState, EntryView, Event, MessageId, NotSentReason, Outbox,
    OutboxConfig, Pumped, MAX_ENTRIES, NOT_SENT_RETENTION_MS,
};
use cairn_primitives::{x25519, SecretBytes};
use cairn_store::keyring::decode_slot;
use cairn_store::mem::{MemMedium, MemOp, ReadFault};
use cairn_store::{SessionStatus, Store};

use crate::support::{cap, fp, number_after, overhead, rng, send_chain, type_code, Seq, S0, TH};

type N = Node<MemMedium, Seq>;
type O = Outbox<MemMedium>;

/// The second pairing of `c9-ended-session-shows-not-sent-and-keeps-the-body`.
const S0_B: [u8; 32] = [0x3c; 32];
const TH_B: [u8; 32] = [0x22; 32];
/// I's session with R2 (`fp(3)`), in the units with two peers.
const S0_2: [u8; 32] = [0x3d; 32];
const TH_2: [u8; 32] = [0x33; 32];

/// The v0.4 draft adopted by ruling R7-C8 (`docs/spec-drafts/v0.4/capabilities.md`,
/// a C8 oracle file), read with the same reader as the C8 units.
const DRAFT: &str = include_str!("../../../docs/spec-drafts/v0.4/capabilities.md");

/// R7-C8 adjustment. The largest user body a session of profile `own` sends to
/// a peer of profile `peer` once their statements are exchanged (draft §7.8.4:
/// `F = min(own.max_frame, peer.max_frame)`, `B = min(F - 21 - 33, peer.max_body)`,
/// content `B - 1`), with the peer's `max_body` what a side states for its
/// profile (draft §7.8.2: `max_frame - 21 - 33`). The 21 and 33 are the frozen
/// §7.1 totals, the 1 the draft's "Frame: application message" total.
fn user_limit(own: &Profile, peer: &Profile) -> usize {
    let fixed = overhead() + spec::frame_total("DATA_RK plaintext");
    let app_type = Spec::parse(DRAFT).frame_total("application message");
    let frame = own.max_frame.min(peer.max_frame);
    (frame - fixed).min(peer.max_frame - fixed) - app_type
}

// ---------------------------------------------------------------------------
// Compile-time checks (design note section 7, "Heap"): a body handed out by
// the outbox cannot be copied or printed. If `Body` gains `Clone` or `Debug`,
// this file stops compiling, and with it every C9 unit. The method is the
// store's (`crates/cairn-store/tests/secret_hygiene.rs`).
// ---------------------------------------------------------------------------

/// Fails to compile when `$type` implements `$bound`: the call below is then
/// ambiguous between the two blanket implementations.
macro_rules! assert_not_impl {
    ($name:ident, $type:ty, $bound:path) => {
        #[allow(dead_code)]
        fn $name() {
            trait Probe<Marker> {
                fn probe() {}
            }
            struct Implements;
            impl<T: ?Sized> Probe<()> for T {}
            impl<T: ?Sized + $bound> Probe<Implements> for T {}
            let _ = <$type as Probe<_>>::probe;
        }
    };
}

assert_not_impl!(body_is_not_clone, Body, Clone);
assert_not_impl!(body_is_not_debug, Body, core::fmt::Debug);

// ---------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------

fn ok<T, E: core::fmt::Debug>(result: Result<T, E>, what: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{what}: {error:?}"),
    }
}

/// The seed both sides of one pairing of I (`fp(1)`) with R (`fp(2)`). With
/// `S0` and `TH` it is the M3 fixtures' session, so `send_chain` derives I's
/// own block keys (§7.2, §9.1).
fn seed(role: Role, s0: [u8; 32], th: [u8; 32]) -> FullSeed {
    seed_with(role, s0, th, fp(2))
}

/// The seed of a pairing of I with `responder`.
fn seed_with(role: Role, s0: [u8; 32], th: [u8; 32], responder: [u8; 32]) -> FullSeed {
    let x0 = SecretBytes::new([0x6b; 32]);
    let x0_public = x25519::public_key(&x0);
    FullSeed {
        role,
        s0: SecretBytes::new(s0),
        th,
        fp_i: fp(1),
        fp_r: responder,
        x0_public,
        x0_secret: (role == Role::R).then_some(x0),
        b_init: SecretBytes::new([0x7c; 32]),
    }
}

fn boot(medium: MemMedium, start: u128) -> (N, Vec<Output>) {
    boot_cfg(medium, start, NodeConfig::new(MESHTASTIC))
}

fn boot_cfg(medium: MemMedium, start: u128, config: NodeConfig) -> (N, Vec<Output>) {
    ok(N::boot(medium, Seq { next: start }, config), "Node::boot")
}

/// A platform whose RNG startup test fails (§6.5): the node boots with
/// `rng_ok()` false and draws nothing until the next boot.
fn rng_fails(_: &[u8]) -> bool {
    false
}

fn failing_rng() -> NodeConfig {
    NodeConfig {
        rng_startup_test: rng_fails,
        ..NodeConfig::new(MESHTASTIC)
    }
}

fn open(node: &mut N, medium: MemMedium, config: OutboxConfig) -> (O, Vec<Event>) {
    match O::open(medium, node, config) {
        Ok(opened) => opened,
        Err(refused) => panic!("Outbox::open: {:?}", refused.error),
    }
}

/// `OutboxConfig::new(MESHTASTIC)`: capacity 32, 8 per peer (design note 9.1).
fn cfg() -> OutboxConfig {
    OutboxConfig::new(MESHTASTIC)
}

/// D-BOOT (owner's ruling 2026-11-30, item 1): a node `i` just booted with
/// `boot_out` and its peer `r` (`fp(2)`). The boot outputs reach `r`, then
/// both tick, 60 s apart, every frame carried both ways, until `r`
/// acknowledged `i`'s statement of the boot and `i`'s gate is open again.
/// `r`'s deliveries are returned.
fn open_gate_after_boot(i: &mut N, r: &mut N, boot_out: &[Output], start: u64) -> Vec<Vec<u8>> {
    let mut got = Vec::new();
    let mut for_r: Vec<Vec<u8>> = carrier_frames(boot_out);
    let mut now = start;
    for _ in 0..8 {
        if i.max_user_body(&fp(2)).is_some() {
            break;
        }
        for_r.extend(carrier_frames(&i.tick(now)));
        for _ in 0..16 {
            let mut for_i = Vec::new();
            for frame in for_r.drain(..) {
                for output in r.on_carrier(&frame) {
                    match output {
                        Output::Deliver { body, .. } => got.push(body),
                        Output::Carrier { frame, .. } => for_i.push(frame),
                        _ => {}
                    }
                }
            }
            for_i.extend(carrier_frames(&r.tick(now)));
            for frame in for_i {
                for_r.extend(carrier_frames(&i.on_carrier(&frame)));
            }
            if for_r.is_empty() {
                break;
            }
        }
        now += 60_000;
    }
    assert!(
        i.max_user_body(&fp(2)).is_some(),
        "D-BOOT: the gate did not open again"
    );
    got
}

fn carrier_frames(outputs: &[Output]) -> Vec<Vec<u8>> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Carrier { frame, .. } => Some(frame.clone()),
            _ => None,
        })
        .collect()
}

fn event_frames(events: &[Event]) -> Vec<(MessageId, Vec<u8>)> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Carrier { id, frame, .. } => Some((*id, frame.clone())),
            _ => None,
        })
        .collect()
}

/// The frames of the node's own outputs passed through by the outbox
/// (`Event::Node(Output::Carrier)`), with their peer.
fn node_frames(events: &[Event]) -> Vec<([u8; 32], Vec<u8>)> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Node(Output::Carrier { peer, frame }) => Some((*peer, frame.clone())),
            _ => None,
        })
        .collect()
}

/// The ids that have `Carrier` events, each once, in order of first frame.
fn event_ids(events: &[Event]) -> Vec<MessageId> {
    let mut ids = Vec::new();
    for (id, _) in event_frames(events) {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

fn frames_of(events: &[Event], id: MessageId) -> Vec<Vec<u8>> {
    event_frames(events)
        .into_iter()
        .filter(|(of, _)| *of == id)
        .map(|(_, frame)| frame)
        .collect()
}

/// Message frames (DATA or DATA_RK, §7.1 table of types) among `frames`.
fn message_frames(frames: &[Vec<u8>]) -> usize {
    let data = type_code("DATA");
    let data_rk = type_code("DATA_RK");
    frames
        .iter()
        .filter(|frame| {
            frame
                .first()
                .is_some_and(|ty| *ty == data || *ty == data_rk)
        })
        .count()
}

fn row(node: &N, peer: [u8; 32]) -> SessionRow {
    let found = node.sessions().into_iter().find(|row| row.peer == peer);
    found.expect("the node lists the peer")
}

fn body_of(ob: &O, id: &MessageId) -> Result<Vec<u8>, DeliveryError> {
    ob.body(id).map(|body| body.expose().to_vec())
}

fn entry(ob: &O, id: &MessageId) -> EntryView {
    let found = ob.entries().into_iter().find(|e| e.id == *id);
    found.expect("the outbox lists the entry")
}

fn listed(ob: &O, id: &MessageId) -> bool {
    ob.entries().iter().any(|e| e.id == *id)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|window| window == needle)
}

/// (generation, wrapping key) of every complete key-slot program logged since
/// `mark` that claims `record_id` (§8 "Frame: wrap key slot").
fn keys_logged(ob: &O, mark: usize, record_id: u16) -> Vec<(u64, Vec<u8>)> {
    let mut keys = Vec::new();
    for op in &ob.medium().op_log()[mark..] {
        if let MemOp::WriteKeySlot {
            bytes,
            complete: true,
            ..
        } = op
        {
            if let Some(slot) = decode_slot(bytes) {
                if slot.record_id == record_id {
                    keys.push((slot.generation, slot.key.expose().to_vec()));
                }
            }
        }
    }
    keys
}

/// The record id of the first key slot programmed since `mark` that is not
/// the region's global record (id 0): the hot record of the entry created
/// then (§8 "Session creation": its key is written first).
fn first_entry_record(ob: &O, mark: usize) -> u16 {
    for op in &ob.medium().op_log()[mark..] {
        if let MemOp::WriteKeySlot {
            bytes,
            complete: true,
            ..
        } = op
        {
            if let Some(slot) = decode_slot(bytes) {
                if slot.record_id != 0 {
                    return slot.record_id;
                }
            }
        }
    }
    panic!("no entry key was programmed since the mark");
}

/// R10 after an erase: no wrapping key that `record_id` had since `mark` is
/// on the region's dump, and neither is `marker`.
fn assert_erased(ob: &O, mark: usize, record_id: u16, marker: &[u8], what: &str) {
    let dump = ob.medium().dump();
    let keys = keys_logged(ob, mark, record_id);
    assert!(!keys.is_empty(), "{what}: premise: the entry had keys");
    for (g, key) in &keys {
        assert!(!contains(&dump, key), "{what}: key of generation {g} kept");
    }
    assert!(!contains(&dump, marker), "{what}: a body on flash");
}

/// Everything of a `World` except I's node and outbox, which a power loss
/// rebuilds.
struct Rest {
    r: N,
    r2: Option<N>,
    config: OutboxConfig,
    got: Vec<Vec<u8>>,
    got2: Vec<Vec<u8>>,
    now: u64,
    boots: u128,
}

impl Rest {
    fn world(self, i: N, ob: O) -> World {
        World {
            i,
            ob,
            r: self.r,
            r2: self.r2,
            config: self.config,
            got: self.got,
            got2: self.got2,
            now: self.now,
            boots: self.boots,
        }
    }
}

/// How I's device comes back after a power loss.
#[derive(Clone, Copy)]
struct Reboot {
    /// Armed on I's node medium before `Node::boot`.
    node_fault: Option<ReadFault>,
    /// Armed on the outbox region before `Outbox::open`.
    outbox_fault: Option<ReadFault>,
    node_config: fn() -> NodeConfig,
}

fn plain_config() -> NodeConfig {
    NodeConfig::new(MESHTASTIC)
}

const PLAIN: Reboot = Reboot {
    node_fault: None,
    outbox_fault: None,
    node_config: plain_config,
};

/// I with its outbox, R (and R2), and everything they have delivered.
struct World {
    i: N,
    r: N,
    r2: Option<N>,
    ob: O,
    config: OutboxConfig,
    /// Every body R delivered, in order, across every reboot of I.
    got: Vec<Vec<u8>>,
    /// The same for R2.
    got2: Vec<Vec<u8>>,
    now: u64,
    boots: u128,
}

impl World {
    /// I and R paired (I's hello delivered, R promoted), their capability
    /// statements exchanged (R7-C8), I's outbox open on a blank region.
    fn new(config: OutboxConfig) -> Self {
        Self::build(config, false, MemMedium::new(8, 16))
    }

    /// As `new`, and I paired with R2 (`fp(3)`) as well, after R.
    fn new2(config: OutboxConfig) -> Self {
        Self::build(config, true, MemMedium::new(8, 16))
    }

    fn build(config: OutboxConfig, two: bool, region: MemMedium) -> Self {
        let mut world = Self::paired(config, two, region, MESHTASTIC);
        world.exchange_caps();
        world
    }

    /// As `build`, with R on `r_profile`, and the capability statements not
    /// yet exchanged: every user send of I is refused by the exchange gate
    /// (K-09, draft §7.8.5) until `exchange_caps`.
    fn paired(config: OutboxConfig, two: bool, region: MemMedium, r_profile: Profile) -> Self {
        let (mut i, _) = boot(MemMedium::new(8, 16), 1);
        let (mut r, _) = boot_cfg(MemMedium::new(8, 16), 1_000, NodeConfig::new(r_profile));
        let mut hellos = carrier_frames(&ok(
            i.install_session(seed(Role::I, S0, TH), InstallStatus::Paired),
            "I's install",
        ));
        ok(
            r.install_session(seed(Role::R, S0, TH), InstallStatus::Pending),
            "R's install",
        );
        let r2 = two.then(|| {
            let (mut r2, _) = boot(MemMedium::new(8, 16), 2_000);
            hellos.extend(carrier_frames(&ok(
                i.install_session(seed_with(Role::I, S0_2, TH_2, fp(3)), InstallStatus::Paired),
                "I's install with R2",
            )));
            ok(
                r2.install_session(
                    seed_with(Role::R, S0_2, TH_2, fp(3)),
                    InstallStatus::Pending,
                ),
                "R2's install",
            );
            r2
        });
        let (ob, recovered) = open(&mut i, region, config);
        assert!(recovered.is_empty(), "a blank region recovers nothing");
        let mut world = World {
            i,
            r,
            r2,
            ob,
            config,
            got: Vec::new(),
            got2: Vec::new(),
            now: 0,
            boots: 1,
        };
        world.exchange(hellos);
        assert_eq!(
            row(&world.r, fp(1)).status,
            SessionStatus::Paired,
            "premise: R promoted by I's hello"
        );
        if let Some(r2) = &world.r2 {
            assert_eq!(
                row(r2, fp(1)).status,
                SessionStatus::Paired,
                "premise: R2 promoted by I's hello"
            );
        }
        world
    }

    fn parts(self) -> (N, O, Rest) {
        let World {
            i,
            r,
            r2,
            ob,
            config,
            got,
            got2,
            now,
            boots,
        } = self;
        let rest = Rest {
            r,
            r2,
            config,
            got,
            got2,
            now,
            boots,
        };
        (i, ob, rest)
    }

    /// Every receiver hears `frames` in order; their frames go back to I, and
    /// I's answers to every receiver, until all are quiet.
    fn exchange(&mut self, frames: Vec<Vec<u8>>) {
        let mut for_r: VecDeque<Vec<u8>> = frames.into();
        let mut for_i: VecDeque<Vec<u8>> = VecDeque::new();
        for _ in 0..64 {
            if for_r.is_empty() && for_i.is_empty() {
                return;
            }
            while let Some(frame) = for_r.pop_front() {
                for output in self.r.on_carrier(&frame) {
                    match output {
                        Output::Deliver { body, .. } => self.got.push(body),
                        Output::Carrier { frame, .. } => for_i.push_back(frame),
                        _ => {}
                    }
                }
                if let Some(r2) = self.r2.as_mut() {
                    for output in r2.on_carrier(&frame) {
                        match output {
                            Output::Deliver { body, .. } => self.got2.push(body),
                            Output::Carrier { frame, .. } => for_i.push_back(frame),
                            _ => {}
                        }
                    }
                }
            }
            while let Some(frame) = for_i.pop_front() {
                for output in self.i.on_carrier(&frame) {
                    if let Output::Carrier { frame, .. } = output {
                        for_r.push_back(frame);
                    }
                }
            }
        }
        panic!("I and its peers did not go quiet");
    }

    fn accept(&mut self, body: &[u8]) -> Result<MessageId, DeliveryError> {
        self.ob.accept(&mut self.i, &fp(2), body, Carriers::MESH)
    }

    fn accept_to(&mut self, peer: [u8; 32], body: &[u8]) -> Result<MessageId, DeliveryError> {
        self.ob.accept(&mut self.i, &peer, body, Carriers::MESH)
    }

    fn pump(&mut self) -> Pumped {
        self.now += 1_000;
        self.ob.pump(&mut self.i, self.now)
    }

    fn pump_at(&mut self, now: u64) -> Pumped {
        self.now = now;
        self.ob.pump(&mut self.i, now)
    }

    fn tick(&mut self) {
        let out = self.i.tick(self.now);
        self.exchange(carrier_frames(&out));
        self.answer_after_boot();
    }

    /// D-BOOT (owner's ruling 2026-11-30, item 1; draft §7.8.5 "After a
    /// boot"): after a reboot of I, I's sends are refused (K-09) until a peer
    /// acknowledges I's statement of that boot. Statements leave only at a
    /// tick, so while a gate of I is shut after the exchange was once
    /// completed (R holds a statement of I: a reboot shut it), every receiver
    /// ticks too and its frames are carried both ways (as `exchange_caps`
    /// does). Before the first exchange, or with every gate open, nothing
    /// changes.
    fn answer_after_boot(&mut self) {
        let exchanged = self
            .r
            .capabilities(&fp(1))
            .is_some_and(|c| c.peer.is_some());
        if !exchanged || self.gates_open() {
            return;
        }
        let mut answers = carrier_frames(&self.r.tick(self.now));
        if let Some(r2) = self.r2.as_mut() {
            answers.extend(carrier_frames(&r2.tick(self.now)));
        }
        let mut back = Vec::new();
        for frame in answers {
            for output in self.i.on_carrier(&frame) {
                if let Output::Carrier { frame, .. } = output {
                    back.push(frame);
                }
            }
        }
        self.exchange(back);
    }

    /// D-BOOT: tick (I, then every receiver while a gate of I is shut) until
    /// every gate of I is open again after a reboot: I's statement of the
    /// boot acknowledged. At most 8 ticks, 60 s apart (the statement's base
    /// interval, draft §7.8.5).
    fn open_gates_after_boot(&mut self) {
        for _ in 0..8 {
            if self.gates_open() {
                return;
            }
            self.tick();
            self.now += 60_000;
        }
        assert!(self.gates_open(), "D-BOOT: I's gates did not open again");
    }

    /// Every session of I that is Paired has its exchange gate open.
    fn gates_open(&self) -> bool {
        self.i
            .sessions()
            .iter()
            .filter(|row| row.status == SessionStatus::Paired)
            .all(|row| self.i.max_user_body(&row.peer).is_some())
    }

    /// R7-C8 adjustment: complete the capability exchange (draft §7.8.5) as
    /// unit `c8-no-user-body-before-the-exchange` does, and as design note
    /// `u5_capabilities_design.md` section 13 category 1 does in the shared
    /// pairing helpers. Statements leave only at a tick: I ticks (its
    /// statement reaches every receiver), every receiver ticks (its answer,
    /// acknowledging I's, reaches I, whose gate opens), and I ticks again (its
    /// answer reaches them). Every frame is carried both ways. Each statement
    /// takes a message entry of its session.
    fn exchange_caps(&mut self) {
        self.tick();
        let mut answers = carrier_frames(&self.r.tick(self.now));
        if let Some(r2) = self.r2.as_mut() {
            answers.extend(carrier_frames(&r2.tick(self.now)));
        }
        let mut back = Vec::new();
        for frame in answers {
            for output in self.i.on_carrier(&frame) {
                if let Output::Carrier { frame, .. } = output {
                    back.push(frame);
                }
            }
        }
        self.exchange(back);
        self.tick();
        let mut peers = vec![fp(2)];
        if self.r2.is_some() {
            peers.push(fp(3));
        }
        for peer in peers {
            assert!(
                self.i.max_user_body(&peer).is_some(),
                "premise: I's exchange gate is open for {:?}",
                peer[0]
            );
        }
        assert!(
            self.r
                .capabilities(&fp(1))
                .is_some_and(|c| c.peer.is_some()),
            "premise: R accepted I's statement"
        );
        if let Some(r2) = &self.r2 {
            assert!(
                r2.capabilities(&fp(1)).is_some_and(|c| c.peer.is_some()),
                "premise: R2 accepted I's statement"
            );
        }
    }

    /// Hand every frame of `events` to the receivers (the outbox's own and
    /// the node's passed through), then report each entry id carried (T8).
    fn carry(&mut self, events: &[Event]) {
        let mut frames: Vec<Vec<u8>> = Vec::new();
        for event in events {
            match event {
                Event::Carrier { frame, .. } => frames.push(frame.clone()),
                Event::Node(Output::Carrier { frame, .. }) => frames.push(frame.clone()),
                _ => {}
            }
        }
        self.exchange(frames);
        for id in event_ids(events) {
            ok(self.ob.carried(&mut self.i, &id), "carried");
        }
    }

    fn pump_and_carry(&mut self) {
        let pumped = self.pump();
        assert_eq!(pumped.error, None, "pump: {pumped:?}");
        self.carry(&pumped.events);
    }

    /// Power loss of I's device: RAM is gone, both media keep their bytes.
    /// Returns I's boot outputs (not yet sent) and what `open` recovered.
    fn reboot(self) -> (World, Vec<Output>, Vec<Event>) {
        self.reboot_as(PLAIN)
    }

    fn reboot_as(self, how: Reboot) -> (World, Vec<Output>, Vec<Event>) {
        let (i, ob, mut rest) = self.parts();
        let mut ob_medium = ob.into_medium().reboot();
        let mut node_medium = i.into_medium().reboot();
        if let Some(fault) = how.node_fault {
            node_medium.fail_reads(fault);
        }
        if let Some(fault) = how.outbox_fault {
            ob_medium.fail_reads(fault);
        }
        rest.boots += 1;
        let (mut i, boot_out) = boot_cfg(node_medium, 10_000 * rest.boots, (how.node_config)());
        let (ob, recovered) = open(&mut i, ob_medium, rest.config);
        (rest.world(i, ob), boot_out, recovered)
    }

    /// `reboot` in the order of the design note's O-3 (ruling item 9): the
    /// recovered frames first, reported carried, then I's boot outputs.
    fn resume(self) -> World {
        let (mut world, boot_out, recovered) = self.reboot();
        world.carry(&recovered);
        world.exchange(carrier_frames(&boot_out));
        world
    }

    /// `reboot` in the literal order of line 602 rule (a): I's boot outputs
    /// first, then the recovered frames (C9O-7).
    fn resume_boot_resync_first(self) -> World {
        let (mut world, boot_out, recovered) = self.reboot();
        world.exchange(carrier_frames(&boot_out));
        world.carry(&recovered);
        world
    }

    /// Tick, pump and carry until no entry is `Queued` or `Sealed`.
    fn settle(&mut self, rounds: usize) {
        for _ in 0..rounds {
            let busy = self
                .ob
                .entries()
                .iter()
                .any(|e| matches!(e.state, EntryState::Queued | EntryState::Sealed));
            if !busy {
                return;
            }
            self.tick();
            self.pump_and_carry();
        }
        panic!(
            "the outbox did not settle in {rounds} rounds: {:?}",
            self.ob.entries()
        );
    }

    fn count(&self, body: &[u8]) -> usize {
        self.got.iter().filter(|b| b.as_slice() == body).count()
    }

    /// Every record of every row listed on I's outbox region, opened with the
    /// store itself (`Store::load_session`: hot, then cold), as a reader of the
    /// region that holds no RAM of the outbox would open them. The outbox is
    /// opened again afterwards; I's node keeps running.
    fn records(self) -> (World, Vec<Vec<u8>>) {
        let (mut i, ob, rest) = self.parts();
        let mut read_rng = rng(88_000 + rest.boots);
        let (store, _) = ok(
            Store::boot(ob.into_medium().reboot(), &mut read_rng),
            "Store::boot of the outbox region",
        );
        let mut records = Vec::new();
        for (index, listed) in store.table().entries.iter().enumerate() {
            if listed.is_some() {
                let index = u8::try_from(index).unwrap();
                let (hot, cold) = ok(store.load_session(index), "load an entry");
                records.push(hot);
                records.push(cold);
            }
        }
        let (ob, _) = open(&mut i, store.into_medium(), rest.config);
        (rest.world(i, ob), records)
    }

    /// Power loss of I's device, and I's stored sending chain moved to block
    /// A + 240 with A = 0 and the lease there, through the codec (the M3
    /// fixture `boot_at`): I is capped from load (§7.6 line 603, G2). Returns
    /// I's boot outputs, not yet sent.
    fn cap_i(self) -> (World, Vec<Output>) {
        let (i, ob, mut rest) = self.parts();
        let ob_medium = ob.into_medium().reboot();
        let mut edit_rng = rng(77_000);
        let (mut store, _) = ok(
            Store::boot(i.into_medium().reboot(), &mut edit_rng),
            "Store::boot of I's medium",
        );
        let (hot, cold) = ok(store.load_session(0), "load I's session");
        let mut state = ok(decode_state(&hot, &cold), "decode_state");
        let c = cap();
        state.hot.send = send_chain("i2r", c, None, c);
        state.hot.send_resync = SendResync {
            announced: 0,
            last: None,
            sealed_since: false,
            acked: 0,
        };
        let (hot, cold) = ok(encode_state(&state), "encode_state");
        ok(
            store.commit_session::<Seq>(0, &hot, Some(&cold), None),
            "commit the capped state",
        );
        rest.boots += 1;
        let (mut i, boot_out) = boot(store.into_medium(), 10_000 * rest.boots);
        let (ob, recovered) = open(&mut i, ob_medium, rest.config);
        assert!(recovered.is_empty());
        (rest.world(i, ob), boot_out)
    }
}

// ---------------------------------------------------------------------------
// The units.
// ---------------------------------------------------------------------------

/// Unit `c9-accept-commits-before-the-core-is-asked` (O1, T1, T1r; design
/// note sections 3 and 4). The body limit is the specification's: a body any
/// send may have to carry with a proposal, `max_frame - 21 - 33` (lines 484,
/// 516; R7-11), less the one-byte application type of ruling R7-C8 (draft
/// §7.8.4, for a peer of the same profile; R7-C8 adjustment). A refusal
/// writes nothing. An accept changes nothing on the
/// node's medium, so the core has not been asked; it commits the whole entry,
/// which a power loss right after it does not lose. A power loss at every
/// mutation of an accept leaves no entry or the whole entry, returns
/// `Unknown` with the id the next open decides, and delivers that body at most
/// once.
pub fn c9_accept_commits_before_the_core_is_asked() {
    let config = cfg();
    let max_body = user_limit(&MESHTASTIC, &MESHTASTIC);
    assert_eq!(
        max_body,
        MESHTASTIC.max_frame - overhead() - spec::frame_total("DATA_RK plaintext") - 1,
        "premise: max_frame - 21 - 33 - 1 for a peer of the same profile"
    );
    assert_eq!(config.max_body, max_body, "R7-C8: max_frame - 21 - 33 - 1");
    let contact_limit = usize::try_from(number_after("| Contact limit | ")).unwrap();
    assert_eq!(
        MAX_ENTRIES, contact_limit,
        "one store row per entry (line 62)"
    );
    assert!(config.capacity >= 1 && config.capacity <= MAX_ENTRIES);
    assert!(config.per_peer >= 1 && config.per_peer <= config.capacity);

    let mut w = World::new(config);
    let before = w.ob.medium().mutations();
    assert_eq!(w.accept(b""), Err(DeliveryError::BodyEmpty));
    assert_eq!(
        w.accept(&vec![7u8; max_body + 1]),
        Err(DeliveryError::BodyTooLong)
    );
    for bits in [0u8, Carriers::MESH.bits() | 0x02, 0x80] {
        assert_eq!(
            w.ob.accept(&mut w.i, &fp(2), b"x", Carriers::from_bits(bits)),
            Err(DeliveryError::Carrier),
            "carriers {bits:#04x}"
        );
    }
    assert_eq!(
        w.ob.accept(&mut w.i, &fp(9), b"x", Carriers::MESH),
        Err(DeliveryError::NoSession)
    );
    assert_eq!(w.ob.medium().mutations(), before, "a refusal wrote");
    assert!(w.ob.entries().is_empty());

    assert_eq!(
        w.i.max_user_body(&fp(2)),
        Some(max_body),
        "premise: the node's limit after the exchange"
    );
    let body = vec![0x5c; max_body];
    let node_before = w.i.medium().mutations();
    let id = ok(w.accept(&body), "accept of a body of max_body bytes");
    assert_eq!(
        w.i.medium().mutations(),
        node_before,
        "O1: accept asks nothing of the core"
    );
    assert!(w.ob.medium().mutations() > before, "accept committed");
    let e = w.ob.entries();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].id, id);
    assert_eq!(e[0].state, EntryState::Queued);
    assert_eq!(e[0].peer, Some(fp(2)));
    assert_eq!(
        e[0].th,
        Some(TH),
        "the session generation is the pairing's th"
    );
    assert_eq!(e[0].carriers, Carriers::MESH);
    assert_eq!((e[0].attempts, e[0].next_retry_ms), (0, None));
    assert_eq!(body_of(&w.ob, &id), Ok(body.clone()));

    let mut w = w.resume();
    assert_eq!(entry(&w.ob, &id).state, EntryState::Queued, "durable");
    assert_eq!(body_of(&w.ob, &id), Ok(body.clone()));
    w.settle(5);
    assert_eq!(w.got, vec![body], "the core takes a body of max_body bytes");

    let m = b"c9 interrupted accept".to_vec();
    let (from, to) = {
        let mut v = World::new(cfg());
        let from = v.ob.medium().mutations();
        ok(v.accept(&m), "clean accept");
        (from, v.ob.medium().mutations())
    };
    assert!(to > from);
    for n in from..to {
        for torn in [false, true] {
            let what = format!("power lost at mutation {n} (torn {torn})");
            let mut v = World::new(cfg());
            v.ob.medium_mut().fail_at(n, torn);
            let id = match v.accept(&m) {
                Err(DeliveryError::Unknown { id }) => id,
                other => panic!("{what}: accept returned {other:?}, not Unknown"),
            };
            assert!(v.ob.poisoned().is_some(), "{what}: poisoned");
            assert!(
                matches!(v.accept(b"later"), Err(DeliveryError::Poisoned(_))),
                "{what}: a poisoned outbox refuses"
            );
            let mut v = v.resume();
            let found = v.ob.entries();
            match found.as_slice() {
                [] => {}
                [one] => {
                    assert_eq!(one.id, id, "{what}: the id Unknown named");
                    assert_eq!(one.state, EntryState::Queued, "{what}");
                    assert_eq!(body_of(&v.ob, &id), Ok(m.clone()), "{what}: whole body");
                }
                more => panic!("{what}: {} entries", more.len()),
            }
            v.settle(5);
            assert_eq!(v.count(&m), found.len(), "{what}: delivered iff found");
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Accept(usize),
    Pump,
    Carried(usize),
}

/// Three messages, each through T1, T2 and T8, overlapping.
const SCRIPT: [Step; 9] = [
    Step::Accept(0),
    Step::Accept(1),
    Step::Pump,
    Step::Carried(0),
    Step::Pump,
    Step::Accept(2),
    Step::Carried(1),
    Step::Pump,
    Step::Carried(2),
];

fn script_body(k: usize) -> Vec<u8> {
    format!("c9 boundary message {k}").into_bytes()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fate {
    NotStarted,
    /// The accept during which power failed.
    Interrupted,
    Accepted,
}

#[derive(Clone, Copy, Debug)]
enum Medium {
    Outbox,
    Node,
}

struct Run {
    world: World,
    fates: [Fate; 3],
    ids: [Option<MessageId>; 3],
    crashed: bool,
}

/// Run `SCRIPT`; with a fault, stop at the step during which the armed
/// mutation failed (power loss of the device: nothing runs after it).
fn run_script(fault: Option<(Medium, u64, bool)>) -> Run {
    let mut w = World::new(cfg());
    match fault {
        Some((Medium::Outbox, n, torn)) => w.ob.medium_mut().fail_at(n, torn),
        Some((Medium::Node, n, torn)) => w.i.medium_mut().fail_at(n, torn),
        None => {}
    }
    let fired = |w: &World| match fault {
        Some((Medium::Outbox, n, _)) => w.ob.medium().mutations() > n,
        Some((Medium::Node, n, _)) => w.i.medium().mutations() > n,
        None => false,
    };
    let mut fates = [Fate::NotStarted; 3];
    let mut ids = [None; 3];
    let mut pumps = 0;
    for step in SCRIPT {
        match step {
            Step::Accept(k) => {
                fates[k] = Fate::Interrupted;
                let result = w.accept(&script_body(k));
                match result {
                    Ok(id) => {
                        fates[k] = Fate::Accepted;
                        ids[k] = Some(id);
                    }
                    Err(DeliveryError::Unknown { id }) => ids[k] = Some(id),
                    Err(_) => {}
                }
                if fired(&w) {
                    assert!(result.is_err(), "accept {k} returned Ok after a power loss");
                    return Run {
                        world: w,
                        fates,
                        ids,
                        crashed: true,
                    };
                }
                assert!(result.is_ok(), "accept {k}: {result:?}");
            }
            Step::Pump => {
                let pumped = w.pump();
                if fired(&w) {
                    assert!(
                        event_frames(&pumped.events).is_empty(),
                        "O2: the pump during which power failed emitted a frame"
                    );
                    return Run {
                        world: w,
                        fates,
                        ids,
                        crashed: true,
                    };
                }
                assert_eq!(pumped.error, None);
                let sealed = event_ids(&pumped.events);
                assert_eq!(
                    sealed,
                    vec![ids[pumps].unwrap()],
                    "pump {pumps} seals its head"
                );
                pumps += 1;
                let frames = event_frames(&pumped.events);
                w.exchange(frames.into_iter().map(|(_, f)| f).collect());
            }
            Step::Carried(k) => {
                let result = w.ob.carried(&mut w.i, &ids[k].unwrap());
                if fired(&w) {
                    assert!(
                        result.is_err(),
                        "carried {k} returned Ok after a power loss"
                    );
                    return Run {
                        world: w,
                        fates,
                        ids,
                        crashed: true,
                    };
                }
                assert_eq!(result, Ok(()), "carried {k}");
            }
        }
    }
    Run {
        world: w,
        fates,
        ids,
        crashed: false,
    }
}

/// Unit `c9-power-loss-at-every-write-boundary` (design note section 5, every
/// row; §8 commit procedure and boot, lines 667 to 682; R5). `SCRIPT` sends
/// three overlapping messages. A power loss, plain and torn, is placed at
/// every mutation the script makes on I's outbox region and at every one it
/// makes on I's node medium. The call during which power failed emits no
/// frame (O2). After the reboot and recovery in the order of O-3, every body
/// whose accept returned is delivered exactly once, the body of an
/// interrupted accept once if the open found it and never otherwise, a body
/// not yet offered never, and the outbox ends empty.
pub fn c9_power_loss_at_every_write_boundary() {
    let base = World::new(cfg());
    let (ob0, i0) = (base.ob.medium().mutations(), base.i.medium().mutations());
    drop(base);
    let clean = run_script(None);
    assert!(!clean.crashed);
    assert_eq!(clean.fates, [Fate::Accepted; 3]);
    let bodies: Vec<Vec<u8>> = (0..3).map(script_body).collect();
    assert_eq!(
        clean.world.got, bodies,
        "the clean script delivers in order"
    );
    assert!(clean.world.ob.entries().is_empty());
    let (ob1, i1) = (
        clean.world.ob.medium().mutations(),
        clean.world.i.medium().mutations(),
    );
    assert!(
        ob1 - ob0 >= 9,
        "premise: three commits per message on the region"
    );
    assert!(i1 - i0 >= 3, "premise: one node commit per message");

    let mut faults = Vec::new();
    for n in ob0..ob1 {
        faults.push((Medium::Outbox, n));
    }
    for n in i0..i1 {
        faults.push((Medium::Node, n));
    }
    for (medium, n) in faults {
        for torn in [false, true] {
            let what = format!("{medium:?} mutation {n} (torn {torn})");
            let run = run_script(Some((medium, n, torn)));
            assert!(run.crashed, "{what}: the fault did not fire");
            let (w, boot_out, recovered) = run.world.reboot();
            let found: Vec<MessageId> = w.ob.entries().iter().map(|e| e.id).collect();
            let mut w = w;
            w.carry(&recovered);
            w.exchange(carrier_frames(&boot_out));
            w.settle(20);
            for (k, body) in bodies.iter().enumerate() {
                let count = w.count(body);
                match run.fates[k] {
                    Fate::Accepted => assert_eq!(count, 1, "{what}: message {k}"),
                    Fate::Interrupted => {
                        let listed = run.ids[k].is_some_and(|id| found.contains(&id));
                        assert_eq!(count, usize::from(listed), "{what}: message {k}");
                    }
                    Fate::NotStarted => assert_eq!(count, 0, "{what}: message {k}"),
                }
            }
            assert!(w.ob.entries().is_empty(), "{what}: {:?}", w.ob.entries());
        }
    }
}

/// Unit `c9-no-body-sent-twice-as-two-messages` (design note section 5;
/// §7.4 step 3 and line 581, M2 line 613; ruling item 5). Row by row:
/// (a) power lost after the core's commit, at the first mutation of the seal
/// commit: no frame was emitted, the entry is `Queued` again, and the new
/// frame is delivered once; at the last mutation: the seal is durable, `open`
/// emits the frames for the first time, delivered once. (b) The seal
/// committed and the frames never reached R: `open` returns them
/// byte-identical, delivered once. (c) They reached R: the re-released copy
/// is rejected, delivered once in all. (b) and (c): a `Sealed` entry is never
/// offered to the core again. (d) Power lost at every mutation of `carried`:
/// delivered once.
pub fn c9_no_body_sent_twice_as_two_messages() {
    let m = b"c9 sent once".to_vec();

    let (seal_from, seal_to) = {
        let mut v = World::new(cfg());
        ok(v.accept(&m), "accept");
        let from = v.ob.medium().mutations();
        let pumped = v.pump();
        assert_eq!(event_ids(&pumped.events).len(), 1, "the clean pump seals");
        (from, v.ob.medium().mutations())
    };
    assert!(seal_to > seal_from, "the seal is a commit (O2)");
    for (n, durable) in [(seal_from, false), (seal_to - 1, true)] {
        let what = format!("(a) seal mutation {n}");
        let mut w = World::new(cfg());
        let id = ok(w.accept(&m), "accept");
        w.ob.medium_mut().fail_at(n, false);
        let node_before = w.i.medium().mutations();
        let pumped = w.pump();
        assert!(
            w.i.medium().mutations() > node_before,
            "{what}: premise: the core committed its frame"
        );
        assert!(event_frames(&pumped.events).is_empty(), "{what}: O2");
        assert!(
            pumped.error.is_some(),
            "{what}: the failed seal is reported"
        );
        let (mut w, boot_out, recovered) = w.reboot();
        if durable {
            assert_eq!(entry(&w.ob, &id).state, EntryState::Sealed, "{what}");
            assert_eq!(event_ids(&recovered), vec![id], "{what}");
            assert_eq!(message_frames(&frames_of(&recovered, id)), 1, "{what}");
        } else {
            assert_eq!(entry(&w.ob, &id).state, EntryState::Queued, "{what}");
            assert!(recovered.is_empty(), "{what}");
        }
        w.carry(&recovered);
        w.exchange(carrier_frames(&boot_out));
        w.settle(10);
        assert_eq!(w.count(&m), 1, "{what}");
        assert!(w.ob.entries().is_empty(), "{what}");
    }

    for reached in [false, true] {
        let what = if reached {
            "(c) frames reached R"
        } else {
            "(b) frames lost"
        };
        let mut w = World::new(cfg());
        let id = ok(w.accept(&m), "accept");
        let pumped = w.pump();
        assert_eq!(pumped.error, None);
        let sent = frames_of(&pumped.events, id);
        assert_eq!(message_frames(&sent), 1, "{what}: one message frame");
        if reached {
            w.exchange(sent.clone());
            assert_eq!(w.count(&m), 1, "{what}");
        }
        let (mut w, boot_out, recovered) = w.reboot();
        assert_eq!(entry(&w.ob, &id).state, EntryState::Sealed, "{what}");
        assert_eq!(
            frames_of(&recovered, id),
            sent,
            "{what}: byte-identical, in order"
        );
        assert_eq!(event_frames(&recovered).len(), sent.len(), "{what}");
        let node_before = w.i.medium().mutations();
        for _ in 0..3 {
            let pumped = w.pump();
            assert!(
                event_frames(&pumped.events).is_empty(),
                "{what}: offered again"
            );
        }
        assert_eq!(
            w.i.medium().mutations(),
            node_before,
            "{what}: a Sealed entry was offered to the core"
        );
        w.carry(&recovered);
        w.exchange(carrier_frames(&boot_out));
        assert_eq!(w.count(&m), 1, "{what}: delivered once in all");
        assert!(w.ob.entries().is_empty(), "{what}");
    }

    let (carry_from, carry_to) = {
        let mut v = World::new(cfg());
        let id = ok(v.accept(&m), "accept");
        let pumped = v.pump();
        v.exchange(frames_of(&pumped.events, id));
        let from = v.ob.medium().mutations();
        ok(v.ob.carried(&mut v.i, &id), "carried");
        (from, v.ob.medium().mutations())
    };
    assert!(carry_to > carry_from, "carried is a commit");
    for n in carry_from..carry_to {
        for torn in [false, true] {
            let what = format!("(d) carried mutation {n} (torn {torn})");
            let mut w = World::new(cfg());
            let id = ok(w.accept(&m), "accept");
            let pumped = w.pump();
            let sent = frames_of(&pumped.events, id);
            w.exchange(sent.clone());
            w.ob.medium_mut().fail_at(n, torn);
            assert!(w.ob.carried(&mut w.i, &id).is_err(), "{what}");
            let (mut w, boot_out, recovered) = w.reboot();
            let again = frames_of(&recovered, id);
            assert!(again.is_empty() || again == sent, "{what}: {again:?}");
            w.carry(&recovered);
            w.exchange(carrier_frames(&boot_out));
            w.settle(5);
            assert_eq!(w.count(&m), 1, "{what}");
            assert!(w.ob.entries().is_empty(), "{what}");
        }
    }
}

/// Unit `c9-capped-session-keeps-the-body-and-sends-it-after-recovery`
/// (R7-37 (iii) and (iv); §7.6 line 603; T3). I is capped from load. Its
/// entry is shown `Waiting` once, is not offered, counts no attempt, and
/// writes nothing on either of I's media. It survives a power loss while
/// capped. After I's flagged RESYNC reaches R and R's reply reaches I (claim
/// (3) of line 607), the next pump sends it as exactly one message frame, and
/// R delivers it once.
pub fn c9_capped_session_keeps_the_body_and_sends_it_after_recovery() {
    let m = b"c9 waits for the peer".to_vec();
    let (mut w, boot_out) = World::new(cfg()).cap_i();
    assert!(row(&w.i, fp(2)).capped(), "premise: I capped from load");
    assert!(
        !carrier_frames(&boot_out).is_empty(),
        "premise: I announces its cap"
    );
    let id = ok(w.accept(&m), "accept while capped");
    let (node_before, ob_before) = (w.i.medium().mutations(), w.ob.medium().mutations());
    let mut shown = 0;
    for _ in 0..4 {
        let pumped = w.pump();
        assert_eq!(pumped.error, None);
        for event in &pumped.events {
            assert_eq!(*event, Event::Waiting { id }, "only Waiting while capped");
            shown += 1;
        }
    }
    assert_eq!(shown, 1, "Waiting is shown once per episode");
    assert_eq!(
        w.i.medium().mutations(),
        node_before,
        "a wait wrote on the node"
    );
    assert_eq!(
        w.ob.medium().mutations(),
        ob_before,
        "a wait wrote on the region"
    );
    let e = entry(&w.ob, &id);
    assert_eq!(e.state, EntryState::Queued);
    assert!(e.waiting);
    assert_eq!(
        (e.attempts, e.next_retry_ms),
        (0, None),
        "a wait counts no attempt"
    );
    assert_eq!(body_of(&w.ob, &id), Ok(m.clone()), "the body is kept");

    let (mut w, boot_out, recovered) = w.reboot();
    assert!(recovered.is_empty());
    assert!(row(&w.i, fp(2)).capped(), "still capped after the reboot");
    assert_eq!(
        entry(&w.ob, &id).state,
        EntryState::Queued,
        "kept across the reboot"
    );
    let pumped = w.pump();
    assert_eq!(pumped.events, vec![Event::Waiting { id }]);

    w.exchange(carrier_frames(&boot_out));
    if row(&w.i, fp(2)).capped() {
        // The retransmission at the node's pacing (§7.6 line 603).
        w.now += NodeConfig::new(MESHTASTIC).capped_resync_gap_ms + 1;
        w.tick();
    }
    assert!(!row(&w.i, fp(2)).capped(), "premise: I released");
    assert!(w.got.is_empty(), "nothing was sent while capped");
    w.open_gates_after_boot();
    let pumped = w.pump();
    assert_eq!(pumped.error, None);
    assert_eq!(event_ids(&pumped.events), vec![id]);
    assert_eq!(message_frames(&frames_of(&pumped.events, id)), 1);
    w.carry(&pumped.events);
    assert_eq!(w.got, vec![m]);
    assert!(w.ob.entries().is_empty());
    assert!(w.pump().events.is_empty());
}

/// Unit `c9-full-outbox-refuses-and-loses-nothing` (design note section 4;
/// ruling item 6). At `capacity` an accept is `Full`, at `per_peer` it is
/// `PeerFull`; either writes nothing and changes no entry. After a power loss
/// every accepted message is delivered once, in order, and the room is there
/// again once they are carried.
pub fn c9_full_outbox_refuses_and_loses_nothing() {
    let bodies: Vec<Vec<u8>> = (0..4)
        .map(|k| format!("c9 full {k}").into_bytes())
        .collect();

    let mut config = cfg();
    config.capacity = 4;
    config.per_peer = 2;
    let mut v = World::new(config);
    ok(v.accept(&bodies[0]), "accept 0");
    ok(v.accept(&bodies[1]), "accept 1");
    let (before, entries) = (v.ob.medium().mutations(), v.ob.entries());
    assert_eq!(v.accept(&bodies[2]), Err(DeliveryError::PeerFull));
    assert_eq!(v.ob.medium().mutations(), before, "PeerFull wrote");
    assert_eq!(v.ob.entries(), entries, "PeerFull changed an entry");

    let mut config = cfg();
    config.capacity = 3;
    config.per_peer = 3;
    let mut w = World::new(config);
    for (k, body) in bodies[..3].iter().enumerate() {
        ok(w.accept(body), &format!("accept {k}"));
    }
    let (before, entries) = (w.ob.medium().mutations(), w.ob.entries());
    assert_eq!(w.accept(&bodies[3]), Err(DeliveryError::Full));
    assert_eq!(w.ob.medium().mutations(), before, "Full wrote");
    assert_eq!(w.ob.entries(), entries, "Full changed an entry");

    let mut w = w.resume();
    assert_eq!(w.ob.entries().len(), 3, "nothing accepted is lost");
    w.settle(10);
    assert_eq!(w.got, bodies[..3].to_vec(), "each once, in order");
    ok(w.accept(&bodies[3]), "room again after carried");
    w.settle(5);
    assert_eq!(w.got, bodies);
}

/// Unit `c9-retry-timing-obeys-its-bound` (T4; design note section 2, the
/// retry bound; ruling item 6). I's node store refuses every commit (its
/// medium lost power and keeps running), so every send is a retryable
/// refusal. With base 1 s and ceiling 8 s: after a refusal at t with a
/// attempts the entry is not offered before t + min(1 s * 2^(a-1), 8 s), is
/// offered at that time, and the delay never exceeds the ceiling. A timer that
/// went back counts as passed (`node/carrier.rs` `gap_passed`). Refusals
/// write nothing on the region. After the reboot the attempts are gone (RAM
/// state) and the message is delivered once.
pub fn c9_retry_timing_obeys_its_bound() {
    let mut config = cfg();
    config.retry_base_ms = 1_000;
    config.retry_max_ms = 8_000;
    let mut w = World::new(config);
    let m = b"c9 retried".to_vec();
    let id = ok(w.accept(&m), "accept");
    let dead = w.i.medium().mutations();
    w.i.medium_mut().fail_at(dead, false);
    let ob_before = w.ob.medium().mutations();

    let at = |w: &mut World, t: u64| {
        let pumped = w.ob.pump(&mut w.i, t);
        assert!(event_frames(&pumped.events).is_empty(), "at {t}: a frame");
        assert_eq!(pumped.error, None, "at {t}");
        let e = entry(&w.ob, &id);
        assert_eq!(e.state, EntryState::Queued, "at {t}");
        (e.attempts, e.next_retry_ms)
    };
    assert_eq!(at(&mut w, 10_000), (1, Some(11_000)));
    // (offered at, attempts after, next retry): delays 2, 4, 8, 8, 8 seconds.
    for (t, attempts, next) in [
        (11_000, 2, 13_000),
        (13_000, 3, 17_000),
        (17_000, 4, 25_000),
        (25_000, 5, 33_000),
        (33_000, 6, 41_000),
    ] {
        let early = at(&mut w, t - 1);
        assert_eq!(early.0, attempts - 1, "offered before {t}");
        assert_eq!(at(&mut w, t), (attempts, Some(next)), "at {t}");
        assert!(next - t <= 8_000, "the ceiling");
    }
    assert_eq!(
        at(&mut w, 20_000),
        (7, Some(28_000)),
        "a timer that went back counts as passed"
    );
    assert_eq!(w.ob.medium().mutations(), ob_before, "a refusal wrote");

    let mut w = w.resume();
    let e = entry(&w.ob, &id);
    assert_eq!((e.attempts, e.next_retry_ms), (0, None), "RAM state only");
    w.settle(5);
    assert_eq!(w.got, vec![m]);
}

/// Unit `c9-cancelled-and-delivered-entries-are-erased` (R10, line 1086;
/// design note section 7; ruling item 7). No body is ever on the region's
/// dump. Once an entry is sealed, no wrapping key of its hot record older
/// than the newest is on the dump, so its body's cold key is gone (§8 line
/// 672), and no record the store opens on the region holds the body (T2
/// writes the frames in its place). After `carried` (T8) and after `cancel` (T9) no wrapping key the
/// entry ever had is on the dump, the entry is not listed and its body is
/// `NotFound`; the same after a reboot. `Body` is neither `Clone` nor `Debug`
/// (compile-time checks at the top of this file).
pub fn c9_cancelled_and_delivered_entries_are_erased() {
    let mut w = World::new(cfg());
    let mut markers = Vec::new();
    for carried in [true, false] {
        let marker = format!("c9 erasure marker, carried {carried}").into_bytes();
        let mark = w.ob.medium().op_log().len();
        let id = ok(w.accept(&marker), "accept");
        assert!(!contains(&w.ob.medium().dump(), &marker), "a body on flash");
        let hot = first_entry_record(&w.ob, mark);
        if carried {
            let pumped = w.pump();
            assert_eq!(pumped.error, None);
            w.exchange(frames_of(&pumped.events, id));
            assert_eq!(body_of(&w.ob, &id), Err(DeliveryError::WrongState));
            let keys = keys_logged(&w.ob, mark, hot);
            let newest = keys.iter().map(|(g, _)| *g).max().unwrap();
            let dump = w.ob.medium().dump();
            for (g, key) in &keys {
                if *g < newest {
                    assert!(!contains(&dump, key), "sealed: key of generation {g} kept");
                }
            }
            let (back, records) = w.records();
            w = back;
            assert!(
                records.iter().all(|record| !contains(record, &marker)),
                "sealed: a record on the region still opens to the body"
            );
            ok(w.ob.carried(&mut w.i, &id), "carried");
        } else {
            let (back, records) = w.records();
            w = back;
            assert!(
                records.iter().any(|record| contains(record, &marker)),
                "premise: a queued entry's record opens to its body"
            );
            ok(w.ob.cancel(&mut w.i, &id), "cancel");
        }
        assert!(w.ob.entries().iter().all(|e| e.id != id), "still listed");
        assert_eq!(body_of(&w.ob, &id), Err(DeliveryError::NotFound));
        let dump = w.ob.medium().dump();
        let keys = keys_logged(&w.ob, mark, hot);
        assert!(!keys.is_empty());
        for (g, key) in &keys {
            assert!(!contains(&dump, key), "erased: key of generation {g} kept");
        }
        assert!(!contains(&dump, &marker), "a body on flash");
        markers.push((marker, keys, id));
    }

    let w = w.resume();
    let dump = w.ob.medium().dump();
    for (marker, keys, id) in &markers {
        assert!(!contains(&dump, marker));
        for (g, key) in keys {
            assert!(!contains(&dump, key), "after reboot: generation {g} kept");
        }
        assert_eq!(body_of(&w.ob, id), Err(DeliveryError::NotFound));
    }
    assert!(w.ob.entries().is_empty());
    assert_eq!(
        w.count(&markers[0].0),
        1,
        "the carried message was delivered"
    );
    assert_eq!(w.count(&markers[1].0), 0, "the cancelled one never");
}

/// Unit `c9-reboot-resumes-every-pending-entry-exactly-once` (T6, T2; R7-37
/// (iii) "in order and one pass at a time"). At the power loss: a sealed and
/// delivered, b sealed and not delivered, c and d queued. `open` returns the
/// frames of a and b, byte-identical, in `seq` order, once each, and nothing
/// else. The pumps then offer c and d, one per pump, in order, and never a or
/// b again. R delivers a, b, c, d once each, in order.
pub fn c9_reboot_resumes_every_pending_entry_exactly_once() {
    let mut w = World::new(cfg());
    let bodies: Vec<Vec<u8>> = (0..4)
        .map(|k| format!("c9 resume {k}").into_bytes())
        .collect();
    let ids: Vec<MessageId> = bodies
        .iter()
        .map(|body| ok(w.accept(body), "accept"))
        .collect();
    let pumped = w.pump();
    assert_eq!(event_ids(&pumped.events), vec![ids[0]]);
    let fa = frames_of(&pumped.events, ids[0]);
    w.exchange(fa.clone());
    let pumped = w.pump();
    assert_eq!(event_ids(&pumped.events), vec![ids[1]]);
    let fb = frames_of(&pumped.events, ids[1]);
    assert_eq!(w.got, vec![bodies[0].clone()]);

    let (mut w, boot_out, recovered) = w.reboot();
    assert_eq!(
        event_ids(&recovered),
        vec![ids[0], ids[1]],
        "sealed, in seq order"
    );
    assert_eq!(frames_of(&recovered, ids[0]), fa);
    assert_eq!(frames_of(&recovered, ids[1]), fb);
    assert_eq!(
        event_frames(&recovered).len(),
        fa.len() + fb.len(),
        "nothing else"
    );
    let states: Vec<(MessageId, EntryState)> =
        w.ob.entries().iter().map(|e| (e.id, e.state)).collect();
    assert_eq!(
        states,
        vec![
            (ids[0], EntryState::Sealed),
            (ids[1], EntryState::Sealed),
            (ids[2], EntryState::Queued),
            (ids[3], EntryState::Queued),
        ],
        "entries() in seq order"
    );
    w.carry(&recovered);
    w.exchange(carrier_frames(&boot_out));
    let mut offered = Vec::new();
    for _ in 0..6 {
        w.tick();
        let pumped = w.pump();
        assert_eq!(pumped.error, None);
        let sealed = event_ids(&pumped.events);
        assert!(sealed.len() <= 1, "one offer per peer per pump: {sealed:?}");
        offered.extend(sealed);
        w.carry(&pumped.events);
    }
    assert_eq!(
        offered,
        vec![ids[2], ids[3]],
        "each queued entry once, in order"
    );
    assert_eq!(w.got, bodies, "each once, in order");
    assert!(w.ob.entries().is_empty());
}

/// Unit `c9-ended-session-shows-not-sent-and-keeps-the-body` (R7-37 (v); T5,
/// T9; ruling item 10). (1) I deletes its session with R: the entry becomes
/// `NotSent(NoSession)`, shown once, never offered; its body stays readable
/// across a reboot until `cancel` erases it. (2) I and R pair again (another
/// `th`): the old entry becomes `NotSent(Replaced)` and is never offered to
/// the new session, which carries a new message once.
pub fn c9_ended_session_shows_not_sent_and_keeps_the_body() {
    let m = b"c9 for the old session".to_vec();

    let mut w = World::new(cfg());
    let id = ok(w.accept(&m), "accept");
    ok(w.i.delete_session(&fp(2)), "I deletes the session");
    let pumped = w.pump();
    assert_eq!(pumped.error, None);
    let shown = Event::NotSent {
        id,
        reason: NotSentReason::NoSession,
    };
    assert_eq!(pumped.events, vec![shown]);
    assert!(w.pump().events.is_empty(), "shown once, never offered");
    let w = w.resume();
    assert_eq!(
        entry(&w.ob, &id).state,
        EntryState::NotSent(NotSentReason::NoSession),
        "kept across the reboot"
    );
    assert_eq!(body_of(&w.ob, &id), Ok(m.clone()));
    let mut w = w;
    ok(w.ob.cancel(&mut w.i, &id), "cancel");
    assert!(w.ob.entries().is_empty());
    assert_eq!(body_of(&w.ob, &id), Err(DeliveryError::NotFound));
    assert!(w.got.is_empty());

    let mut w = World::new(cfg());
    let id = ok(w.accept(&m), "accept");
    ok(w.i.delete_session(&fp(2)), "I deletes the session");
    ok(w.r.delete_session(&fp(1)), "R deletes the session");
    let hello = ok(
        w.i.install_session(seed(Role::I, S0_B, TH_B), InstallStatus::Paired),
        "I pairs again",
    );
    ok(
        w.r.install_session(seed(Role::R, S0_B, TH_B), InstallStatus::Pending),
        "R pairs again",
    );
    w.exchange(carrier_frames(&hello));
    w.exchange_caps();
    let pumped = w.pump();
    assert_eq!(pumped.error, None);
    let shown = Event::NotSent {
        id,
        reason: NotSentReason::Replaced,
    };
    assert_eq!(pumped.events, vec![shown]);
    let m2 = b"c9 for the new session".to_vec();
    let id2 = ok(w.accept(&m2), "accept for the new session");
    assert_eq!(entry(&w.ob, &id2).th, Some(TH_B));
    w.settle(5);
    assert_eq!(
        w.got,
        vec![m2],
        "the old body never went to the new session"
    );
    assert_eq!(
        entry(&w.ob, &id).state,
        EntryState::NotSent(NotSentReason::Replaced)
    );
    assert_eq!(entry(&w.ob, &id).th, Some(TH));
    assert_eq!(body_of(&w.ob, &id), Ok(m));
}

/// Unit `c9-a-region-that-is-not-an-outbox-is-refused` (design note section
/// 6, "Opening a region" and "Domain separation"). (1) `Outbox::open` on I's
/// node medium is `NotAnOutbox`, and I then boots from that medium with its
/// session, which still carries a message to R. (2) `Node::boot` on an
/// outbox region lists every row as Lost and destroys nothing (R7-20): the
/// outbox opens from it again with its entry and body.
pub fn c9_a_region_that_is_not_an_outbox_is_refused() {
    let World { i, r, .. } = World::new(cfg());
    let mut r = r;
    let refused = match O::open(i.into_medium().reboot(), &mut r, cfg()) {
        Ok(_) => panic!("a node's region opened as an outbox"),
        Err(refused) => refused,
    };
    assert_eq!(refused.error, DeliveryError::NotAnOutbox);
    let (mut i, boot_out) = boot(refused.medium.reboot(), 50_000);
    assert_eq!(
        row(&i, fp(2)).status,
        SessionStatus::Paired,
        "the session stays"
    );
    let mut delivered = open_gate_after_boot(&mut i, &mut r, &boot_out, 0);
    let mut frames = carrier_frames(&boot_out);
    frames.extend(carrier_frames(&ok(i.send(&fp(2), b"after"), "I sends")));
    for frame in frames {
        for output in r.on_carrier(&frame) {
            if let Output::Deliver { body, .. } = output {
                delivered.push(body);
            }
        }
    }
    assert_eq!(delivered, vec![b"after".to_vec()]);

    let mut w = World::new(cfg());
    let m = b"c9 kept by its region".to_vec();
    let id = ok(w.accept(&m), "accept");
    let World { i, ob, .. } = w;
    let (stranger, _) = boot(ob.into_medium().reboot(), 60_000);
    let rows = stranger.sessions();
    assert!(!rows.is_empty(), "the node lists the region's rows");
    assert!(
        rows.iter().all(|row| row.status == SessionStatus::Lost),
        "an outbox row is no session: {rows:?}"
    );
    let ob_medium = stranger.into_medium().reboot();
    let (mut i, _) = boot(i.into_medium().reboot(), 70_000);
    let (ob, recovered) = open(&mut i, ob_medium, cfg());
    assert!(recovered.is_empty());
    let e = ob.entries();
    assert_eq!(e.len(), 1);
    assert_eq!((e[0].id, e[0].state), (id, EntryState::Queued));
    assert_eq!(body_of(&ob, &id), Ok(m));
}

// ---------------------------------------------------------------------------
// Round 2 (oracle review C9O-1 to C9O-7).
// ---------------------------------------------------------------------------

/// Unit `c9-sealed-entry-of-an-ended-session-is-not-sent` (T6, T7; C9O-1 (a),
/// C9O-2; ruling item 10). A `Sealed` entry whose frames never reached R:
/// (1) I deletes the session and loses power. `open` releases none of its
/// frames; the next pump commits it `NotSent(NoSession)`, shown once, never
/// `Erased`. Its body was erased at the seal, so `body` is `WrongState`; the
/// state is durable; `cancel` erases every key it had. (2) I and R pair
/// again (another `th`) and I loses power: `open` releases nothing, the pump
/// shows `NotSent(Replaced)`, the old message is never delivered, and the new
/// session carries a new message once.
pub fn c9_sealed_entry_of_an_ended_session_is_not_sent() {
    let m = b"c9 sealed, then its session ended".to_vec();

    let mut w = World::new(cfg());
    let mark = w.ob.medium().op_log().len();
    let id = ok(w.accept(&m), "accept");
    let hot = first_entry_record(&w.ob, mark);
    let pumped = w.pump();
    assert_eq!(event_ids(&pumped.events), vec![id], "sealed; frames lost");
    ok(w.i.delete_session(&fp(2)), "I deletes the session");
    let (mut w, boot_out, recovered) = w.reboot();
    assert!(
        recovered.is_empty(),
        "(1) open released frames of a deleted session"
    );
    assert_eq!(entry(&w.ob, &id).state, EntryState::Sealed);
    w.exchange(carrier_frames(&boot_out));
    let pumped = w.pump();
    assert_eq!(pumped.error, None);
    let shown = Event::NotSent {
        id,
        reason: NotSentReason::NoSession,
    };
    assert_eq!(pumped.events, vec![shown], "(1) not sent, not erased");
    let e = entry(&w.ob, &id);
    assert_eq!(e.state, EntryState::NotSent(NotSentReason::NoSession));
    assert!(!e.body_kept, "(1) the body went at the seal");
    assert_eq!(body_of(&w.ob, &id), Err(DeliveryError::WrongState));
    assert!(w.pump().events.is_empty(), "(1) shown once");
    let mut w = w.resume();
    assert_eq!(
        entry(&w.ob, &id).state,
        EntryState::NotSent(NotSentReason::NoSession),
        "(1) durable"
    );
    ok(w.ob.cancel(&mut w.i, &id), "(1) cancel");
    assert!(!listed(&w.ob, &id));
    assert_erased(&w.ob, mark, hot, &m, "(1)");
    assert_eq!(w.count(&m), 0);

    let mut w = World::new(cfg());
    let id = ok(w.accept(&m), "accept");
    let pumped = w.pump();
    assert_eq!(event_ids(&pumped.events), vec![id], "sealed; frames lost");
    ok(w.i.delete_session(&fp(2)), "I deletes the session");
    ok(w.r.delete_session(&fp(1)), "R deletes the session");
    let hello = ok(
        w.i.install_session(seed(Role::I, S0_B, TH_B), InstallStatus::Paired),
        "I pairs again",
    );
    ok(
        w.r.install_session(seed(Role::R, S0_B, TH_B), InstallStatus::Pending),
        "R pairs again",
    );
    w.exchange(carrier_frames(&hello));
    w.exchange_caps();
    let (mut w, boot_out, recovered) = w.reboot();
    assert!(
        recovered.is_empty(),
        "(2) open released frames to a replaced session"
    );
    w.exchange(carrier_frames(&boot_out));
    let pumped = w.pump();
    assert_eq!(pumped.error, None);
    let shown = Event::NotSent {
        id,
        reason: NotSentReason::Replaced,
    };
    assert_eq!(pumped.events, vec![shown], "(2) not sent, not erased");
    let m2 = b"c9 for the session that replaced it".to_vec();
    ok(w.accept(&m2), "accept for the new session");
    w.settle(5);
    assert_eq!(w.got, vec![m2], "(2) the old message never went");
    assert_eq!(
        entry(&w.ob, &id).state,
        EntryState::NotSent(NotSentReason::Replaced)
    );
}

/// Unit `c9-unavailable-session-keeps-a-sealed-entry` (C9O-2, the review's
/// probe P1). a is sealed and its frames never reached R; b is queued. I boots
/// with the hot record of its session unreadable (`ReadFault::Record(1)`), so
/// the table lists the session and the node does not serve it this boot.
/// `open` releases nothing and decides nothing; the pumps keep a `Sealed`,
/// show b `Waiting` once, and write nothing. At the next boot, with the record
/// readable, `open` releases a's frames byte-identical, and R delivers a and b
/// once each, in order.
pub fn c9_unavailable_session_keeps_a_sealed_entry() {
    let (ma, mb) = (b"c9 sealed a".to_vec(), b"c9 queued b".to_vec());
    let mut w = World::new(cfg());
    let a = ok(w.accept(&ma), "accept a");
    let pumped = w.pump();
    let sent_a = frames_of(&pumped.events, a);
    assert_eq!(message_frames(&sent_a), 1, "a sealed; frames lost");
    let b = ok(w.accept(&mb), "accept b");
    let unavailable = Reboot {
        node_fault: Some(ReadFault::Record(1)),
        ..PLAIN
    };
    let (mut w, boot_out, recovered) = w.reboot_as(unavailable);
    assert!(
        row(&w.i, fp(2)).view.is_none() && w.i.session_th(&fp(2)).is_none(),
        "premise: listed, not served at this boot"
    );
    assert!(recovered.is_empty(), "nothing released while unavailable");
    let before = w.ob.medium().mutations();
    let mut shown = Vec::new();
    for _ in 0..3 {
        let pumped = w.pump();
        assert_eq!(pumped.error, None);
        shown.extend(pumped.events);
    }
    assert_eq!(
        shown,
        vec![Event::Waiting { id: b }],
        "unavailable is not gone"
    );
    assert_eq!(w.ob.medium().mutations(), before, "a pump wrote");
    assert_eq!(entry(&w.ob, &a).state, EntryState::Sealed);
    assert_eq!(entry(&w.ob, &b).state, EntryState::Queued);
    assert_eq!(body_of(&w.ob, &b), Ok(mb.clone()));
    w.exchange(carrier_frames(&boot_out));

    let (mut w, boot_out, recovered) = w.reboot();
    assert_eq!(
        frames_of(&recovered, a),
        sent_a,
        "released at the next boot, byte-identical"
    );
    w.carry(&recovered);
    w.exchange(carrier_frames(&boot_out));
    w.settle(5);
    assert_eq!(w.got, vec![ma, mb], "each once, in order");
}

/// Unit `c9-unreadable-entry-is-kept-and-loads-later` (T10, O-7; C9O-1 (b);
/// R7-20). With one entry's hot record unreadable at an open, the row is
/// listed `NotSent(Unreadable)` with no peer and no body, is never offered,
/// expires never (retention 0 here), its key stays on the region (the open
/// writes only the store's own boot commit, §8 boot), and the pumps write
/// nothing. At the next open the record reads again: the entry is `Queued`
/// with its whole body and is delivered once.
pub fn c9_unreadable_entry_is_kept_and_loads_later() {
    let m = b"c9 read once, failed once".to_vec();
    let mut config = cfg();
    config.not_sent_retention_ms = 0;
    let mut w = World::new(config);
    let mark = w.ob.medium().op_log().len();
    let id = ok(w.accept(&m), "accept");
    let hot = first_entry_record(&w.ob, mark);
    let unreadable = Reboot {
        outbox_fault: Some(ReadFault::Record(hot)),
        ..PLAIN
    };
    let (mut w, boot_out, recovered) = w.reboot_as(unreadable);
    assert!(recovered.is_empty());
    w.exchange(carrier_frames(&boot_out));
    let e = entry(&w.ob, &id);
    assert_eq!(e.state, EntryState::NotSent(NotSentReason::Unreadable));
    assert_eq!((e.peer, e.th, e.body_kept), (None, None, false));
    assert!(body_of(&w.ob, &id).is_err());
    let keys = keys_logged(&w.ob, mark, hot);
    let dump = w.ob.medium().dump();
    assert!(
        keys.iter().any(|(_, key)| contains(&dump, key)),
        "the open destroyed the unreadable row's key"
    );
    let before = w.ob.medium().mutations();
    for _ in 0..3 {
        let pumped = w.pump();
        assert_eq!(pumped.error, None);
        assert!(pumped.events.is_empty(), "{:?}", pumped.events);
    }
    assert_eq!(
        w.ob.medium().mutations(),
        before,
        "a pump wrote on a region with an unreadable row"
    );
    assert!(w.got.is_empty());

    let (mut w, boot_out, recovered) = w.reboot();
    assert!(recovered.is_empty());
    w.exchange(carrier_frames(&boot_out));
    let e = entry(&w.ob, &id);
    assert_eq!((e.state, e.peer), (EntryState::Queued, Some(fp(2))));
    assert_eq!(body_of(&w.ob, &id), Ok(m.clone()), "loaded whole");
    w.settle(5);
    assert_eq!(w.got, vec![m]);
}

/// Unit `c9-wrong-state-calls-change-nothing` (T11, T12; C9O-1 (c)). `carried`
/// on a `Queued` or `NotSent` entry and `cancel` on a `Sealed` one return
/// `WrongState`, write on neither medium and change no entry; an unknown id
/// is `NotFound`. The message is then delivered once.
pub fn c9_wrong_state_calls_change_nothing() {
    let m = b"c9 wrong calls".to_vec();
    let mut w = World::new(cfg());
    let id = ok(w.accept(&m), "accept");
    let still = |w: &World| {
        (
            w.ob.medium().mutations(),
            w.i.medium().mutations(),
            w.ob.entries(),
        )
    };
    let before = still(&w);
    assert_eq!(
        w.ob.carried(&mut w.i, &id),
        Err(DeliveryError::WrongState),
        "carried on a Queued entry"
    );
    assert_eq!(still(&w), before, "carried on Queued changed something");
    assert_eq!(body_of(&w.ob, &id), Ok(m.clone()));

    let pumped = w.pump();
    let sent = frames_of(&pumped.events, id);
    let before = still(&w);
    assert_eq!(
        w.ob.cancel(&mut w.i, &id),
        Err(DeliveryError::WrongState),
        "cancel on a Sealed entry"
    );
    assert_eq!(still(&w), before, "cancel on Sealed changed something");
    w.exchange(sent);
    ok(w.ob.carried(&mut w.i, &id), "carried");
    assert_eq!(w.ob.carried(&mut w.i, &id), Err(DeliveryError::NotFound));
    assert_eq!(w.ob.cancel(&mut w.i, &id), Err(DeliveryError::NotFound));
    let unknown = MessageId([0xee; 16]);
    assert_eq!(
        w.ob.cancel(&mut w.i, &unknown),
        Err(DeliveryError::NotFound)
    );

    let m2 = b"c9 not sent".to_vec();
    let id2 = ok(w.accept(&m2), "accept");
    ok(w.i.delete_session(&fp(2)), "I deletes the session");
    let pumped = w.pump();
    assert_eq!(pumped.error, None);
    let before = still(&w);
    assert_eq!(
        w.ob.carried(&mut w.i, &id2),
        Err(DeliveryError::WrongState),
        "carried on a NotSent entry"
    );
    assert_eq!(still(&w), before);
    assert_eq!(body_of(&w.ob, &id2), Ok(m2.clone()));
    assert_eq!((w.count(&m), w.count(&m2)), (1, 0));
}

/// Unit `c9-each-peer-gets-one-offer-per-pump` (T2; C9O-1 (d), the review's
/// probe P3; R7-37 (iii) "one pass at a time"). With two entries for R and
/// two for R2, the first pump offers the head of each peer, in `seq` order of
/// the heads, and the second the next of each; R and R2 each deliver theirs
/// once, in order.
pub fn c9_each_peer_gets_one_offer_per_pump() {
    let mut w = World::new2(cfg());
    let bodies: Vec<Vec<u8>> = (0..4)
        .map(|k| format!("c9 two peers {k}").into_bytes())
        .collect();
    let a1 = ok(w.accept_to(fp(2), &bodies[0]), "a1");
    let b1 = ok(w.accept_to(fp(3), &bodies[1]), "b1");
    let a2 = ok(w.accept_to(fp(2), &bodies[2]), "a2");
    let b2 = ok(w.accept_to(fp(3), &bodies[3]), "b2");
    let pumped = w.pump();
    assert_eq!(pumped.error, None);
    assert_eq!(event_ids(&pumped.events), vec![a1, b1], "one per peer");
    w.carry(&pumped.events);
    let pumped = w.pump();
    assert_eq!(event_ids(&pumped.events), vec![a2, b2], "one per peer");
    w.carry(&pumped.events);
    assert!(event_frames(&w.pump().events).is_empty());
    assert_eq!(w.got, vec![bodies[0].clone(), bodies[2].clone()]);
    assert_eq!(w.got2, vec![bodies[1].clone(), bodies[3].clone()]);
    assert!(w.ob.entries().is_empty());
}

/// Unit `c9-a-failed-rng-refuses-and-writes-nothing` (C9O-1 (e), the review's
/// probe P2; §6.5; design note 9.2). With I's node booted after a failed RNG
/// startup test (`rng_ok()` false): `accept` and `cancel` return `Rng`, and
/// `open` returns `Rng` with the region unchanged; neither medium is written.
/// The next boot with a passing test opens the region with the entry whole,
/// and the message is delivered once.
pub fn c9_a_failed_rng_refuses_and_writes_nothing() {
    let m = b"c9 waits for a good RNG".to_vec();
    let mut w = World::new(cfg());
    let id = ok(w.accept(&m), "accept");
    let (i, mut ob, rest) = w.parts();
    let (mut bad, _) = boot_cfg(i.into_medium().reboot(), 31_000, failing_rng());
    assert!(!bad.rng_ok(), "premise: the startup test failed");
    let (ob_before, node_before) = (ob.medium().mutations(), bad.medium().mutations());
    assert_eq!(
        ob.accept(&mut bad, &fp(2), b"x", Carriers::MESH),
        Err(DeliveryError::Rng)
    );
    assert_eq!(ob.cancel(&mut bad, &id), Err(DeliveryError::Rng));
    assert_eq!(ob.medium().mutations(), ob_before, "a refusal wrote");
    assert_eq!(entry(&ob, &id).state, EntryState::Queued);
    assert_eq!(body_of(&ob, &id), Ok(m.clone()));

    let region = ob.into_medium().reboot();
    let log = region.op_log().len();
    let refused = match O::open(region, &mut bad, cfg()) {
        Ok(_) => panic!("open with a failed RNG test"),
        Err(refused) => refused,
    };
    assert_eq!(refused.error, DeliveryError::Rng);
    assert_eq!(refused.medium.mutations(), ob_before, "open wrote");
    assert_eq!(refused.medium.op_log().len(), log, "open wrote");
    assert_eq!(bad.medium().mutations(), node_before, "the node wrote");

    let (mut good, boot_out) = boot(bad.into_medium().reboot(), 32_000);
    let (ob, recovered) = open(&mut good, refused.medium.reboot(), cfg());
    assert!(recovered.is_empty());
    let mut w = rest.world(good, ob);
    w.exchange(carrier_frames(&boot_out));
    assert_eq!(body_of(&w.ob, &id), Ok(m.clone()), "kept whole");
    w.settle(5);
    assert_eq!(w.got, vec![m]);
}

/// The `.rs` files under `dir`, recursively, with their text.
fn rust_sources(dir: &std::path::Path) -> Vec<(std::path::PathBuf, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let listing = ok(std::fs::read_dir(&dir), "read_dir");
        for item in listing {
            let path = ok(item, "dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = ok(std::fs::read_to_string(&path), "read a source");
                out.push((path, text));
            }
        }
    }
    out.sort();
    out
}

/// Unit `c9-the-node-lends-no-entropy-source` (C9O-3, the review's probe P4;
/// threat T7; design note 9.2). The node gives a holder narrow store calls
/// that draw from its checked source, never the source itself: no public
/// function of `Node` (`node.rs` and `node/`) takes or returns a
/// `CheckedEntropy` in its signature, and `cairn-delivery` never names
/// `CheckedEntropy` at all, so it can neither replace the node's source nor
/// swap it with another. A static check of the source text: a reference that
/// is never handed out cannot be written through.
pub fn c9_the_node_lends_no_entropy_source() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let core = root.join("crates/cairn-core/src");
    let mut node = vec![(
        core.join("node.rs"),
        ok(std::fs::read_to_string(core.join("node.rs")), "node.rs"),
    )];
    node.extend(rust_sources(&core.join("node")));
    assert!(
        node[0].1.contains("CheckedEntropy"),
        "premise: the node holds its checked source"
    );
    for (path, text) in &node {
        for (at, _) in text.match_indices("pub fn ") {
            let rest = &text[at..];
            let end = rest
                .find('{')
                .unwrap_or(rest.len())
                .min(rest.find(';').unwrap_or(rest.len()));
            let signature = &rest[..end];
            assert!(
                !signature.contains("CheckedEntropy"),
                "{}: a public node method hands out the entropy source: {signature}",
                path.display()
            );
        }
    }
    let delivery = rust_sources(&root.join("crates/cairn-delivery/src"));
    assert!(!delivery.is_empty(), "premise: the crate's sources");
    for (path, text) in &delivery {
        assert!(
            !text.contains("CheckedEntropy"),
            "{}: the outbox names CheckedEntropy",
            path.display()
        );
    }
}

/// The mutations one operation makes on the outbox region, in a fresh run:
/// `setup` builds the state, `op` runs the operation.
fn mutations_of(setup: impl Fn() -> World, op: impl Fn(&mut World)) -> (u64, u64) {
    let mut v = setup();
    let from = v.ob.medium().mutations();
    op(&mut v);
    let to = v.ob.medium().mutations();
    assert!(to > from, "premise: the operation writes");
    (from, to)
}

/// Unit `c9-power-loss-inside-cancel-not-sent-and-first-open` (C9O-1 (f);
/// §8 lines 667 to 688; T9, T5, T7, T6). Power lost, plain and torn, at every
/// mutation of: (1) `cancel` of a queued entry: after the reboot the entry is
/// either listed whole (and a second `cancel` erases it) or gone, and no key
/// it ever had is on the region's dump (boot step 3, line 680), nor its body;
/// (2) the commit that makes a queued entry `NotSent` (T5): after the reboot
/// it is `Queued` or `NotSent(NoSession)` with its whole body, and the next
/// pump makes it `NotSent`; (3) the same commit of a `Sealed` entry (T7);
/// (4) the first open of a blank region (format and marker commit): the
/// region comes back, the next open succeeds and the outbox works. Nothing is
/// ever delivered of (1) to (3).
pub fn c9_power_loss_inside_cancel_not_sent_and_first_open() {
    let m = b"c9 interrupted erase".to_vec();

    let (from, to) = mutations_of(
        || {
            let mut v = World::new(cfg());
            ok(v.accept(&m), "accept");
            v
        },
        |v| {
            let id = v.ob.entries()[0].id;
            ok(v.ob.cancel(&mut v.i, &id), "cancel");
        },
    );
    for n in from..to {
        for torn in [false, true] {
            let what = format!("(1) cancel mutation {n} (torn {torn})");
            let mut w = World::new(cfg());
            let mark = w.ob.medium().op_log().len();
            let id = ok(w.accept(&m), "accept");
            let hot = first_entry_record(&w.ob, mark);
            w.ob.medium_mut().fail_at(n, torn);
            assert!(w.ob.cancel(&mut w.i, &id).is_err(), "{what}");
            let mut w = w.resume();
            if listed(&w.ob, &id) {
                assert_eq!(entry(&w.ob, &id).state, EntryState::Queued, "{what}");
                assert_eq!(body_of(&w.ob, &id), Ok(m.clone()), "{what}");
                ok(w.ob.cancel(&mut w.i, &id), "second cancel");
            }
            assert_erased(&w.ob, mark, hot, &m, &what);
            for _ in 0..2 {
                w.pump_and_carry();
            }
            assert_eq!(w.count(&m), 0, "{what}");
        }
    }

    for sealed in [false, true] {
        let setup = || {
            let mut v = World::new(cfg());
            ok(v.accept(&m), "accept");
            if sealed {
                let pumped = v.pump();
                assert_eq!(event_ids(&pumped.events).len(), 1, "sealed; frames lost");
            }
            ok(v.i.delete_session(&fp(2)), "I deletes the session");
            v
        };
        let (from, to) = mutations_of(setup, |v| {
            let pumped = v.pump();
            assert_eq!(pumped.events.len(), 1, "the not-sent commit");
        });
        for n in from..to {
            for torn in [false, true] {
                let part = if sealed { "(3) sealed" } else { "(2) queued" };
                let what = format!("{part} not-sent mutation {n} (torn {torn})");
                let mut w = setup();
                let id = w.ob.entries()[0].id;
                w.ob.medium_mut().fail_at(n, torn);
                let pumped = w.pump();
                assert!(pumped.error.is_some(), "{what}");
                assert!(event_frames(&pumped.events).is_empty(), "{what}");
                let (mut w, boot_out, recovered) = w.reboot();
                assert!(recovered.is_empty(), "{what}");
                w.exchange(carrier_frames(&boot_out));
                let was = entry(&w.ob, &id).state;
                let pumped = w.pump();
                let gone = EntryState::NotSent(NotSentReason::NoSession);
                match was {
                    EntryState::Queued | EntryState::Sealed => assert_eq!(
                        pumped.events,
                        vec![Event::NotSent {
                            id,
                            reason: NotSentReason::NoSession
                        }],
                        "{what}"
                    ),
                    state => {
                        assert_eq!(state, gone, "{what}");
                        assert!(pumped.events.is_empty(), "{what}");
                    }
                }
                assert_eq!(entry(&w.ob, &id).state, gone, "{what}");
                if sealed {
                    assert_eq!(body_of(&w.ob, &id), Err(DeliveryError::WrongState));
                } else {
                    assert_eq!(body_of(&w.ob, &id), Ok(m.clone()), "{what}");
                }
                assert_eq!(w.count(&m), 0, "{what}");
            }
        }
    }

    let mut w = World::new(cfg());
    let (_, to) = {
        let (fresh, _) = open(&mut w.i, MemMedium::new(8, 16), cfg());
        (0, fresh.medium().mutations())
    };
    assert!(to > 0, "premise: the first open writes");
    for n in 0..to {
        for torn in [false, true] {
            let what = format!("(4) first open mutation {n} (torn {torn})");
            let mut region = MemMedium::new(8, 16);
            region.fail_at(n, torn);
            let refused = match O::open(region, &mut w.i, cfg()) {
                Ok(_) => panic!("{what}: open returned Ok"),
                Err(refused) => refused,
            };
            let (ob, recovered) = open(&mut w.i, refused.medium.reboot(), cfg());
            assert!(recovered.is_empty(), "{what}");
            assert!(ob.entries().is_empty(), "{what}");
            w.ob = ob;
            let body = format!("c9 after {what}").into_bytes();
            ok(w.accept(&body), "accept after the interrupted open");
            w.settle(5);
            assert_eq!(w.count(&body), 1, "{what}");
        }
    }
}

/// The geometry of `c9-a-refused-seal-backs-off-and-keeps-the-resync`: an
/// outbox region of 3 sectors of 2 key locations, too small for `FILL`
/// entries (`crates/cairn-store/README.md`, "The medium": the ring keeps one
/// sector's worth of erased locations in reserve). On it, after a reboot, the
/// seal of the first of `FILL` entries finds no erased key location: a refusal
/// of §8 step 1 with nothing written, which does not poison the store
/// (`cairn-store` `poison_from`; "the caller may make room and call again").
const FILL: usize = 4;

/// Unit `c9-a-refused-seal-backs-off-and-keeps-the-resync` (C9O-5; T2f, T4;
/// O2 for bodies only), as changed by D-BOOT (owner's ruling of 2026-11-30,
/// item 1; the lead's ruling of the same day). The unit's first form had I
/// reboot and still hold R2's boot RESYNC when it offered an entry for R2;
/// under D, I's sends to R2 after a boot are refused (K-09) until R2
/// acknowledges I's statement of that boot, and that statement leaves only
/// once the held RESYNC has gone (`Node::tick` polls no row whose boot
/// RESYNC is held), so that state cannot be reached. This replacement pins
/// the same property with a RESYNC the core releases with the send instead:
/// I's chain for R2 went through a whole block in which nothing of R2 was
/// heard, so the send at the next block start carries rule (b)'s RESYNC
/// (§7.6 "At the start of a block"; G1, G6 item 1) before its message.
/// The seal of an entry for R2 is refused with nothing written. That pump
/// hands the RESYNC frame to the platform and drops only the message frame;
/// the entry stays `Queued`, counts one attempt and is not offered again
/// before `retry_base_ms`; I's sending position for R2 moves once per
/// allowed offer and not between offers. Every body stays whole and none is
/// sent. (Such a region is undersized for `capacity`, design note section 4:
/// it cannot make room by itself, and nothing is lost.)
pub fn c9_a_refused_seal_backs_off_and_keeps_the_core_resync() {
    let mut config = cfg();
    config.capacity = 8;
    config.per_peer = 8;
    config.retry_base_ms = 1_000;
    config.retry_max_ms = 8_000;
    let mut w = World::build(config, true, MemMedium::new(3, 2));
    // I sends to R2 straight through its node, nothing carried (R2 hears
    // none and answers none), through the whole of the next block, until
    // I's next entry for R2 is the start of the block after it.
    let block_of = |w: &World| ok(w.i.send_position(&fp(3)).ok_or("no position"), "position").1;
    let start = block_of(&w);
    let mut sent = 0u8;
    while block_of(&w) < start + 2 {
        ok(w.i.send(&fp(3), &[0xc9, sent]), "I sends to R2, unheard");
        sent += 1;
        assert!(sent < 96, "premise: two blocks hold fewer entries");
    }
    let bodies: Vec<Vec<u8>> = (0..FILL)
        .map(|k| format!("c9 refused seal {k}").into_bytes())
        .collect();
    let ids: Vec<MessageId> = bodies
        .iter()
        .map(|body| ok(w.accept_to(fp(3), body), "accept for R2"))
        .collect();

    let position = |w: &World| w.i.send_position(&fp(3));
    let p0 = position(&w);
    let pumped = w.pump_at(20_000);
    assert!(
        matches!(pumped.error, Some(DeliveryError::Store(_))),
        "premise: the seal is refused: {pumped:?}"
    );
    assert_eq!(w.ob.poisoned(), None, "premise: nothing written");
    assert!(
        event_frames(&pumped.events).is_empty(),
        "O2: no message frame"
    );
    let passed = node_frames(&pumped.events);
    assert!(
        !passed.is_empty() && passed.iter().all(|(peer, _)| *peer == fp(3)),
        "the RESYNC frames go to the platform: {passed:?}"
    );
    let resync = type_code("RESYNC");
    assert!(
        passed
            .iter()
            .any(|(_, frame)| frame.first() == Some(&resync)),
        "R2's RESYNC was dropped"
    );
    assert_eq!(
        message_frames(&passed.iter().map(|(_, f)| f.clone()).collect::<Vec<_>>()),
        0,
        "a message frame passed with the RESYNC"
    );
    let p1 = position(&w);
    assert_ne!(p1, p0, "premise: the core spent an entry");
    let e = entry(&w.ob, &ids[0]);
    assert_eq!(e.state, EntryState::Queued);
    assert_eq!((e.attempts, e.next_retry_ms), (1, Some(21_000)));
    w.carry(&pumped.events);

    let pumped = w.pump_at(20_999);
    assert!(pumped.events.is_empty(), "offered before the backoff");
    assert_eq!(position(&w), p1, "an entry spent while backing off");
    let pumped = w.pump_at(21_000);
    assert!(pumped.error.is_some(), "the ring is still full");
    let p2 = position(&w);
    assert_ne!(p2, p1, "offered at the backoff");
    assert_eq!(entry(&w.ob, &ids[0]).attempts, 2);
    assert_eq!(entry(&w.ob, &ids[0]).next_retry_ms, Some(23_000));
    w.carry(&pumped.events);
    let pumped = w.pump_at(22_999);
    assert!(pumped.events.is_empty(), "offered before the backoff");
    assert_eq!(position(&w), p2);
    for (id, body) in ids.iter().zip(&bodies) {
        assert_eq!(entry(&w.ob, id).state, EntryState::Queued);
        assert_eq!(body_of(&w.ob, id), Ok(body.clone()), "nothing is lost");
    }
    assert!(w.got2.is_empty(), "a message frame went out unsealed");
}

/// Unit `c9-a-not-sent-body-expires` (C9O-4; T13; ruling item 7). A `NotSent`
/// entry is erased once `not_sent_retention_ms` of the node's clock have
/// passed since it became not sent, and shown `Expired`; a clock that went
/// back counts as passed (erasure wins). The time it became not sent is
/// stored, so a reboot does not restart it. A sealed entry that became not
/// sent expires the same way. The default is `NOT_SENT_RETENTION_MS`, 72
/// hours.
pub fn c9_a_not_sent_body_expires() {
    assert_eq!(cfg().not_sent_retention_ms, NOT_SENT_RETENTION_MS);
    assert_eq!(NOT_SENT_RETENTION_MS, 72 * 3_600_000, "72 hours");
    let mut config = cfg();
    config.not_sent_retention_ms = 10_000;

    let m = b"c9 expires".to_vec();
    let mut w = World::new(config);
    let mark = w.ob.medium().op_log().len();
    let id = ok(w.accept(&m), "accept");
    let hot = first_entry_record(&w.ob, mark);
    ok(w.i.delete_session(&fp(2)), "I deletes the session");
    let pumped = w.pump_at(1_000);
    assert_eq!(pumped.events.len(), 1, "not sent at 1 000");
    assert_eq!(entry(&w.ob, &id).not_sent_at_ms, Some(1_000));
    let (mut w, boot_out, _) = w.reboot();
    w.exchange(carrier_frames(&boot_out));
    assert!(w.pump_at(10_999).events.is_empty(), "expired early");
    assert_eq!(body_of(&w.ob, &id), Ok(m.clone()));
    assert_eq!(w.pump_at(11_000).events, vec![Event::Expired { id }]);
    assert!(!listed(&w.ob, &id));
    assert_erased(&w.ob, mark, hot, &m, "expired");

    let mut w = World::new(config);
    let id = ok(w.accept(&m), "accept");
    ok(w.i.delete_session(&fp(2)), "I deletes the session");
    assert_eq!(w.pump_at(50_000).events.len(), 1);
    assert_eq!(
        w.pump_at(49_999).events,
        vec![Event::Expired { id }],
        "a clock that went back counts as passed"
    );

    let mut w = World::new(config);
    let id = ok(w.accept(&m), "accept");
    assert_eq!(event_ids(&w.pump_at(1_000).events), vec![id], "sealed");
    ok(w.i.delete_session(&fp(2)), "I deletes the session");
    assert_eq!(w.pump_at(2_000).events.len(), 1, "sealed, then not sent");
    assert!(w.pump_at(11_999).events.is_empty());
    assert_eq!(w.pump_at(12_000).events, vec![Event::Expired { id }]);
    assert!(w.ob.entries().is_empty());
}

/// Unit `c9-boot-resync-first-order-delivers-at-most-once` (C9O-7; line 602
/// rule (a), read literally: the boot RESYNC "before any other frame"). The
/// rows of section 5 with the platform sending I's boot outputs first and the
/// recovered frames after them: (a) the seal durable although power was lost
/// in its last mutation, (b) sealed and the frames lost, (c) sealed and the
/// frames delivered, (d) power lost at every mutation of `carried`. In every
/// row the body is delivered at most once (exactly once where it reached R
/// before the power loss) and the outbox ends empty.
pub fn c9_boot_resync_first_order_delivers_at_most_once() {
    /// (row, the fault: mutation and torn, whether R had the frames).
    type OrderRow = (String, Option<(u64, bool)>, bool);
    let m = b"c9 boot RESYNC first".to_vec();
    let (_, seal_to) = mutations_of(
        || {
            let mut v = World::new(cfg());
            ok(v.accept(&m), "accept");
            v
        },
        |v| {
            v.pump();
        },
    );
    let (carry_from, carry_to) = mutations_of(
        || {
            let mut v = World::new(cfg());
            let id = ok(v.accept(&m), "accept");
            let pumped = v.pump();
            v.exchange(frames_of(&pumped.events, id));
            v
        },
        |v| {
            let id = v.ob.entries()[0].id;
            ok(v.ob.carried(&mut v.i, &id), "carried");
        },
    );
    let mut rows: Vec<OrderRow> = vec![
        ("(a) seal".into(), Some((seal_to - 1, false)), false),
        ("(b) frames lost".into(), None, false),
        ("(c) frames delivered".into(), None, true),
    ];
    for n in carry_from..carry_to {
        for torn in [false, true] {
            rows.push((
                format!("(d) carried {n} torn {torn}"),
                Some((n, torn)),
                true,
            ));
        }
    }
    for (what, fault, reached) in rows {
        let mut w = World::new(cfg());
        let id = ok(w.accept(&m), "accept");
        let carried = what.starts_with("(d)");
        if let (Some((n, torn)), false) = (fault, carried) {
            w.ob.medium_mut().fail_at(n, torn);
        }
        let pumped = w.pump();
        if reached {
            w.exchange(frames_of(&pumped.events, id));
        }
        if let (Some((n, torn)), true) = (fault, carried) {
            w.ob.medium_mut().fail_at(n, torn);
            assert!(w.ob.carried(&mut w.i, &id).is_err(), "{what}");
        }
        let mut w = w.resume_boot_resync_first();
        w.settle(10);
        let count = w.count(&m);
        assert!(count <= 1, "{what}: delivered {count} times");
        if reached {
            assert_eq!(count, 1, "{what}");
        }
        assert!(w.ob.entries().is_empty(), "{what}");
    }
}

// ---------------------------------------------------------------------------
// R7-C8 adjustment (2026-11-27): the exchange gate and the per-peer limit of
// ruling R7-C8 (draft `docs/spec-drafts/v0.4/capabilities.md` §7.8.4, §7.8.5)
// met by the outbox (design note, "R7-C8 adjustment").
// ---------------------------------------------------------------------------

/// Unit `c9-a-body-queued-before-the-exchange-waits-and-is-sent-once` (design
/// note "R7-C8 adjustment" rule 1; T3; K-09, draft §7.8.5). A body accepted
/// before the capability statements are exchanged is held: the exchange gate
/// refusing the send (K-09) is a wait, like the cap. It is shown `Waiting`
/// once, counts no attempt, writes nothing on either of I's media, and keeps
/// its body across a power loss. Once the exchange completes, the next pump
/// sends it as exactly one message frame and R delivers it once; it is never
/// offered again.
pub fn c9_a_body_queued_before_the_exchange_waits_and_is_sent_once() {
    let m = b"c9 queued before the exchange".to_vec();
    let mut w = World::paired(cfg(), false, MemMedium::new(8, 16), MESHTASTIC);
    assert_eq!(
        w.i.max_user_body(&fp(2)),
        None,
        "premise: the exchange gate is shut"
    );
    let id = ok(w.accept(&m), "accept before the exchange");
    let (node_before, ob_before) = (w.i.medium().mutations(), w.ob.medium().mutations());
    let mut shown = Vec::new();
    for _ in 0..4 {
        let pumped = w.pump();
        assert_eq!(pumped.error, None, "a gated send is no error");
        assert!(event_frames(&pumped.events).is_empty(), "a frame went out");
        shown.extend(pumped.events);
    }
    assert_eq!(shown, vec![Event::Waiting { id }], "Waiting, shown once");
    assert_eq!(w.i.medium().mutations(), node_before, "a gated send wrote");
    assert_eq!(w.ob.medium().mutations(), ob_before, "a wait wrote");
    let e = entry(&w.ob, &id);
    assert_eq!(e.state, EntryState::Queued);
    assert!(e.waiting);
    assert_eq!(
        (e.attempts, e.next_retry_ms),
        (0, None),
        "the gate is a wait, not a retryable refusal"
    );
    assert_eq!(body_of(&w.ob, &id), Ok(m.clone()), "the body is held");

    let mut w = w.resume();
    assert_eq!(
        entry(&w.ob, &id).state,
        EntryState::Queued,
        "held, not lost"
    );
    assert_eq!(body_of(&w.ob, &id), Ok(m.clone()));
    let pumped = w.pump();
    assert!(
        event_frames(&pumped.events).is_empty(),
        "sent through the gate"
    );
    assert!(w.got.is_empty(), "nothing delivered before the exchange");

    w.exchange_caps();
    let pumped = w.pump();
    assert_eq!(pumped.error, None);
    assert_eq!(
        event_ids(&pumped.events),
        vec![id],
        "sent at the first pump after the exchange"
    );
    assert_eq!(message_frames(&frames_of(&pumped.events, id)), 1);
    w.carry(&pumped.events);
    assert_eq!(w.got, vec![m.clone()]);
    assert!(w.ob.entries().is_empty());
    for _ in 0..3 {
        w.tick();
        assert!(event_frames(&w.pump().events).is_empty(), "offered again");
    }
    assert_eq!(w.count(&m), 1, "never sent twice");
}

/// Unit `c9-a-body-over-the-peer-limit-is-refused-and-blocks-nothing` (design
/// note "R7-C8 adjustment" rules 2 and 3; T1r, T5; draft §7.8.4). I on
/// Meshtastic, R on MeshCore. Before the exchange I's outbox takes a body up
/// to its configured limit (the same-profile limit; the peer's is not known
/// yet). After the exchange the peer's limit is `user_limit(MESHTASTIC,
/// MESHCORE)`: an accept above it is `BodyTooLong` and writes nothing, one at
/// it is taken. The body taken before the exchange that is now too long is
/// made `NotSent(TooLong)`, shown once, kept with its body, never offered
/// again, and does not block the entries behind it: they are delivered once
/// each, in order.
pub fn c9_a_body_over_the_peer_limit_is_refused_and_blocks_nothing() {
    let limit = user_limit(&MESHTASTIC, &MESHCORE);
    let config = cfg();
    assert!(
        config.max_body > limit,
        "premise: the configured limit is above the peer's"
    );
    let mut w = World::paired(config, false, MemMedium::new(8, 16), MESHCORE);
    let long = vec![0x6c; config.max_body];
    let small = b"c9 behind the long one".to_vec();
    let too_long = ok(w.accept(&long), "accept at the configured limit");
    let behind = ok(w.accept(&small), "accept behind it");

    w.exchange_caps();
    assert_eq!(
        w.i.max_user_body(&fp(2)),
        Some(limit),
        "premise: the node's limit for R is the draft's"
    );
    let before = (w.ob.medium().mutations(), w.ob.entries());
    assert_eq!(
        w.accept(&vec![0x6d; limit + 1]),
        Err(DeliveryError::BodyTooLong),
        "over the peer's limit"
    );
    assert_eq!(
        (w.ob.medium().mutations(), w.ob.entries()),
        before,
        "a refusal wrote or changed an entry"
    );
    let fits = vec![0x6e; limit];
    let at_limit = ok(w.accept(&fits), "accept at the peer's limit");

    let mut not_sent = Vec::new();
    for _ in 0..6 {
        w.tick();
        let pumped = w.pump();
        assert_eq!(pumped.error, None, "pump: {pumped:?}");
        assert!(
            frames_of(&pumped.events, too_long).is_empty(),
            "the long body was sent"
        );
        for event in &pumped.events {
            if let Event::NotSent { id, reason } = event {
                not_sent.push((*id, *reason));
            }
        }
        w.carry(&pumped.events);
    }
    assert_eq!(
        not_sent,
        vec![(too_long, NotSentReason::TooLong)],
        "shown once, loudly"
    );
    assert_eq!(w.got, vec![small, fits], "the queue is not blocked");
    let e = entry(&w.ob, &too_long);
    assert_eq!(e.state, EntryState::NotSent(NotSentReason::TooLong));
    assert!(e.body_kept);
    assert_eq!(
        body_of(&w.ob, &too_long),
        Ok(long.clone()),
        "the body is kept"
    );
    assert!(!listed(&w.ob, &behind) && !listed(&w.ob, &at_limit));
    assert_eq!(w.count(&long), 0);
}
