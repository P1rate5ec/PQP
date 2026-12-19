//! The Stage 1 exit gate of the P=QP plan (section 4), end to end over the
//! in-memory relay: offline send and receive, reboot at every commit boundary,
//! duplicated and reordered mailbox delivery, expired descriptors and
//! rotation, with no loss, no duplication and no rollback.
//!
//! **What "no duplication" means here (review S-M2, 2026-11-30).** With the
//! model core (`ModelCore`), the core itself answers `NoTag` for any copy, so
//! `check_delivered`'s duplicate check judges the model, not the layer. The
//! `real_nodes_*` tests (unit s1-rest of 2026-12-19) run the same scenario
//! and sweeps over two real paired `cairn-core` nodes instead: A seals each
//! message once with `Node::send`, every frame it returns travels through
//! the mailbox, and B's `Node::on_carrier_with_disposition` decides; the
//! delivered list is what B output as `Deliver`, so a duplicate or a loss is
//! the real core's and the layer's together. Each power loss of a device
//! reboots its node from its medium as well as its mailbox layer; the "core's
//! receipt commit fails" event is a power loss inside B's receipt commit.
//! The sender's outbox (the sealed frames, not yet STORED) is still test RAM
//! that survives a power loss, standing in for `cairn-delivery`'s outbox.
//!
//! AI-written (unit S1-REST, 2026-11-30), no human review. Experimental. No
//! sockets, no network, no radio.
//!
//! **What stands in for what.** In the model runs the receiving core is `ModelCore` (common):
//! it accepts a message once, inside a look-ahead window, answers `NoTag` for
//! a copy and `Kept` beyond the window, as v0.3 §7.4 and the S1-U1a
//! dispositions say; the real core's dispositions are tested by S1-U1a and by
//! the `cairn-accept` internet cells, not here. The sender's outbox is a list
//! of message numbers that leaves a message only on STORED. Control messages
//! travel on a lossy, duplicating, reordering side channel (the session over
//! another carrier), as the draft's section 2.3 allows.
//!
//! **Commit boundaries swept.** One power loss per run, at each commit of the
//! baseline run: every mailbox-region commit of the receiver and of the sender
//! (the write lands or not), every relay store commit (the relay dies before
//! or after the commit), and the point between the core's receipt commit and
//! the DELETE of its cell (the receiver dies there).
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::control::{self, ControlError};
use cairn_mailbox::layer::{Mailbox, MbxError, Put, QueueState, Wait};
use cairn_mailbox::{wire, Transport, TransportError};
use cairn_relay::{CrashPoint, InProcessLink, SharedRelay, Store};
use common::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[path = "../../cairn-core/tests/node_support/mod.rs"]
mod node_support;

use cairn_core::node::Output;
use cairn_core::{CoreError, Role};
use cairn_mailbox::{CoreSink, Disposition};
use node_support::{complete_exchange, config, fp, medium, reopen_gates, seed, SeqEntropy, N};

const T0: u32 = 1_800_000_000;
/// One step of the scenario is six hours.
const STEP_S: u32 = 6 * 3_600;
const DAY: u32 = 86_400;
/// Messages sent in all.
const MESSAGES: u32 = 30;
/// Steps of the sending phase; then a quiet phase until everything settles.
const SEND_STEPS: u32 = 80;
const QUIET_STEPS_MAX: u32 = 160;
/// Queue lifetime 9 days (the rotation margin is 7 days, so a rotation is due
/// two days after a queue is created); retention 12 days, longer than any
/// offline period of the scenario, so no cell is lost to retention.
const LIFETIME_S: u32 = 9 * DAY;
const RETENTION_S: u32 = 12 * DAY;
/// The receiver is offline (no internet) for 10 days: longer than a queue's
/// lifetime, so the sender's descriptor expires.
const B_OFFLINE: core::ops::Range<u32> = 16..56;
const A_OFFLINE: core::ops::Range<u32> = 60..66;
const WINDOW: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    None,
    /// The receiver's region: (commit attempt, the write lands).
    RegionB(u64, bool),
    /// The sender's region.
    RegionA(u64, bool),
    /// The relay dies at its k-th store commit.
    Relay(u64, CrashPoint),
    /// The receiver dies after the core's receipt commit, before the k-th DELETE.
    BeforeDelete(u64),
}

/// A small deterministic generator (xorshift64*), so no dependency is added.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn coin(&mut self, one_in: u64) -> bool {
        self.next().is_multiple_of(one_in)
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
}

/// The transport, with the relay's crash and the receiver's death before a
/// DELETE injected at their boundaries. A dead relay restarts before the next
/// request (its store is what survives).
struct CutLink {
    inner: InProcessLink,
    relay: SharedRelay,
    crash: Option<(u64, CrashPoint)>,
    delete_cut: Option<u64>,
    deletes: u64,
    died_before_delete: bool,
}

impl CutLink {
    fn arm(&mut self) {
        let mut r = self.relay.lock().unwrap();
        r.restart();
        if let Some((k, point)) = self.crash {
            if r.store().commit_count() == k {
                r.store_mut().arm_crash(point);
                self.crash = None;
            }
        }
    }
}

impl Transport for CutLink {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.arm();
        if request.first() == Some(&wire::OP_DELETE) {
            let index = self.deletes;
            self.deletes += 1;
            if self.delete_cut == Some(index) {
                self.delete_cut = None;
                self.died_before_delete = true;
                return Err(TransportError::Lost);
            }
        }
        self.inner.exchange(request)
    }
}

#[derive(Default, Debug)]
struct Stats {
    rotations: u32,
    destroyed: u32,
    expired_waits: u32,
    noqueue_waits: u32,
    d03: u32,
    dup_stored: u32,
    reputs: u32,
    out_of_order: u32,
    lost_shown: u32,
    reboots: u32,
    region_attempts_a: u64,
    region_attempts_b: u64,
    relay_commits: u64,
    deletes: u64,
}

/// Two real paired nodes: A (`fp(1)`, I) sends, B (`fp(2)`, R) receives.
/// The mailbox layer offers B's frames to B's node.
struct RealCore {
    a: Option<N>,
    b: Option<N>,
    delivered: Vec<u32>,
    /// The next offer meets a power loss inside B's receipt commit.
    cut_next_offer: bool,
    /// B lost power (that cut): reboot B before anything else.
    b_power_lost: bool,
    boots: u128,
}

impl RealCore {
    fn new() -> RealCore {
        let (mut a, _) = N::boot(medium(), SeqEntropy { next: 1 }, config()).unwrap();
        let (mut b, _) = N::boot(medium(), SeqEntropy { next: 1_000 }, config()).unwrap();
        let hello = a
            .install_session(seed(Role::I, 1, 2), cairn_core::node::InstallStatus::Paired)
            .unwrap();
        b.install_session(
            seed(Role::R, 1, 2),
            cairn_core::node::InstallStatus::Pending,
        )
        .unwrap();
        for frame in carried(&hello) {
            b.on_carrier(&frame);
        }
        complete_exchange(&mut a, &mut b, 0);
        assert!(a.max_user_body(&fp(2)).is_some(), "A may send");
        RealCore {
            a: Some(a),
            b: Some(b),
            delivered: Vec::new(),
            cut_next_offer: false,
            b_power_lost: false,
            boots: 10_000,
        }
    }

    fn reboot(node: &mut Option<N>, boots: &mut u128) {
        *boots += 10_000;
        let medium = node.take().expect("a node").into_medium().reboot();
        let (n, _) =
            N::boot(medium, SeqEntropy { next: *boots }, config()).expect("the node boots");
        *node = Some(n);
    }

    /// A seals message `n` once: the frames its send released, in order.
    fn seal(&mut self, n: u32, now: u32) -> Vec<Vec<u8>> {
        let now_ms = u64::from(now - T0) * 1_000;
        for _ in 0..2 {
            let a = self.a.as_mut().expect("A");
            match a.send(&fp(2), &n.to_be_bytes()) {
                Ok(out) => return carried(&out),
                // D-BOOT after A's reboot: the session's other carrier carries
                // the statements, at the nodes' own pace, until B acknowledged
                // A's post-boot one.
                Err(CoreError::Capability(cairn_core::caps::CapsFailure::K09)) => {
                    let b = self.b.as_mut().expect("B");
                    reopen_gates(a, b, fp(2), fp(1), now_ms);
                }
                Err(e) => panic!("A's send of {n}: {e:?}"),
            }
        }
        panic!("A's gate did not reopen");
    }
}

fn carried(outputs: &[Output]) -> Vec<Vec<u8>> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::Carrier { frame, .. } => Some(frame.clone()),
            _ => None,
        })
        .collect()
}

impl CoreSink for RealCore {
    fn serves(&self, _session: u32) -> bool {
        true
    }
    fn offer(&mut self, _session: u32, frame: &[u8]) -> Disposition {
        let b = self.b.as_mut().expect("B");
        if std::mem::take(&mut self.cut_next_offer) {
            let at = b.medium().mutations();
            b.medium_mut().fail_at(at, false);
            self.b_power_lost = true;
        }
        let (out, disposition) = b.on_carrier_with_disposition(frame);
        for o in &out {
            if let Output::Deliver { peer, body } = o {
                assert_eq!(*peer, fp(1));
                assert_eq!(
                    disposition,
                    Disposition::Accepted,
                    "delivered, not accepted"
                );
                self.delivered.push(u32::from_be_bytes(
                    body[..].try_into().expect("a message number"),
                ));
            }
        }
        disposition
    }
}

enum Core {
    Model(ModelCore),
    Real(Box<RealCore>),
}

impl Core {
    fn delivered(&self) -> &[u32] {
        match self {
            Core::Model(m) => &m.delivered,
            Core::Real(r) => &r.delivered,
        }
    }
    /// The next offer's receipt commit fails.
    fn fail_next_commit(&mut self) {
        match self {
            Core::Model(m) => m.not_committed = 1,
            Core::Real(r) => r.cut_next_offer = true,
        }
    }
    fn frames_of(&mut self, n: u32, now: u32) -> Vec<Vec<u8>> {
        match self {
            Core::Model(_) => vec![msg_frame(n)],
            Core::Real(r) => r.seal(n, now),
        }
    }
    fn reboot_a(&mut self) {
        if let Core::Real(r) = self {
            RealCore::reboot(&mut r.a, &mut r.boots);
        }
    }
    fn reboot_b(&mut self) {
        if let Core::Real(r) = self {
            r.b_power_lost = false;
            RealCore::reboot(&mut r.b, &mut r.boots);
        }
    }
    fn b_power_lost(&self) -> bool {
        matches!(self, Core::Real(r) if r.b_power_lost)
    }
}

impl CoreSink for Core {
    fn serves(&self, session: u32) -> bool {
        match self {
            Core::Model(m) => m.serves(session),
            Core::Real(r) => r.serves(session),
        }
    }
    fn offer(&mut self, session: u32, frame: &[u8]) -> Disposition {
        match self {
            Core::Model(m) => m.offer(session, frame),
            Core::Real(r) => r.offer(session, frame),
        }
    }
}

struct Party {
    session: u32,
    mbx: Mailbox,
    region: MemRegion,
}

impl Party {
    fn new(session: u32, cut: Option<(u64, bool)>) -> Party {
        let mut region = MemRegion {
            cut,
            ..MemRegion::default()
        };
        loop {
            match Mailbox::create(session, [session as u8; 32], [0xEE; 32], &mut region) {
                Ok(mbx) => {
                    return Party {
                        session,
                        mbx,
                        region,
                    }
                }
                Err(MbxError::PowerLost) => {
                    if let Some(bytes) = region.durable.clone() {
                        let mbx = Mailbox::boot(session, &bytes, T0).unwrap();
                        return Party {
                            session,
                            mbx,
                            region,
                        };
                    }
                }
                Err(e) => panic!("create: {e:?}"),
            }
        }
    }

    /// Power came back: the layer is what its region holds.
    fn reboot(&mut self, now: u32, stats: &mut Stats) {
        stats.reboots += 1;
        let bytes = self.region.durable.clone().expect("a committed record");
        self.mbx = Mailbox::boot(self.session, &bytes, now).expect("the record reads");
    }
}

struct World {
    rng: Rng,
    relay: SharedRelay,
    link: CutLink,
    a: Party,
    b: Party,
    core: Core,
    draws: Draws,
    /// The sender's outbox: messages not yet STORED.
    pending: Vec<u32>,
    /// The frames of each message, sealed once (byte-identical on every put).
    sealed: HashMap<u32, Vec<Vec<u8>>>,
    stored: Vec<u32>,
    next_msg: u32,
    /// Control messages in flight: (to the receiver B?, bytes).
    inflight: Vec<(bool, Vec<u8>)>,
    stats: Stats,
    /// No rollback: the highest values seen so far.
    max_a_peer_gen: u32,
    max_b_own_gen: u32,
    /// Every generation B ever stated, with its state digest.
    b_states: HashMap<u32, [u8; 8]>,
}

impl World {
    fn new(seed: u64, cut: Cut) -> World {
        World::with_core(seed, cut, false)
    }

    fn real(seed: u64, cut: Cut) -> World {
        World::with_core(seed, cut, true)
    }

    fn with_core(seed: u64, cut: Cut, real: bool) -> World {
        let relay: SharedRelay = Arc::new(Mutex::new(relay()));
        let (crash, delete_cut) = match cut {
            Cut::Relay(k, p) => (Some((k, p)), None),
            Cut::BeforeDelete(k) => (None, Some(k)),
            _ => (None, None),
        };
        let link = CutLink {
            inner: InProcessLink::new(relay.clone()),
            relay: relay.clone(),
            crash,
            delete_cut,
            deletes: 0,
            died_before_delete: false,
        };
        let a_cut = match cut {
            Cut::RegionA(k, lands) => Some((k, lands)),
            _ => None,
        };
        let b_cut = match cut {
            Cut::RegionB(k, lands) => Some((k, lands)),
            _ => None,
        };
        World {
            rng: Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
            relay,
            link,
            a: Party::new(1, a_cut),
            b: Party::new(2, b_cut),
            core: if real {
                Core::Real(Box::new(RealCore::new()))
            } else {
                Core::Model(ModelCore::new(WINDOW))
            },
            draws: draws(seed),
            pending: Vec::new(),
            sealed: HashMap::new(),
            stored: Vec::new(),
            next_msg: 0,
            inflight: Vec::new(),
            stats: Stats::default(),
            max_a_peer_gen: 0,
            max_b_own_gen: 0,
            b_states: HashMap::new(),
        }
    }

    /// B's device lost power: its mailbox layer and its node come back from
    /// what their storage holds.
    fn reboot_b(&mut self, now: u32) {
        self.b.reboot(now, &mut self.stats);
        self.core.reboot_b();
    }

    fn handle_b(&mut self, result: Result<(), MbxError>, now: u32) {
        let core_lost = self.core.b_power_lost();
        match result {
            Err(MbxError::PowerLost) => self.reboot_b(now),
            Err(
                MbxError::Link
                | MbxError::Backoff
                | MbxError::Store
                | MbxError::RotationWaits
                | MbxError::NoCreating,
            )
            | Ok(()) => {}
            Err(e) => panic!("receiver: {e:?}"),
        }
        if std::mem::take(&mut self.link.died_before_delete)
            || (core_lost && self.core.b_power_lost())
        {
            self.reboot_b(now);
        }
    }

    fn receiver_step(&mut self, now: u32) {
        let before = self.b.mbx.queue_states().len();
        let poll = self
            .b
            .mbx
            .poll(&mut self.b.region, &mut self.link, &mut self.core, now);
        let mut due = false;
        let result = poll.map(|report| {
            self.stats.lost_shown += report.lost_shown;
            due = report.rotation_due;
        });
        self.handle_b(result, now);
        if self.b.mbx.queue_states().len() < before {
            self.stats.destroyed += 1;
        }
        let states = self.b.mbx.queue_states();
        if !states.contains(&QueueState::Creating) && (states.is_empty() || due) {
            let cfg = queue_config(256, RETENTION_S, LIFETIME_S);
            let r = self
                .b
                .mbx
                .begin_rotation(&mut self.b.region, &mut self.draws, &cfg);
            self.handle_b(r, now);
        }
        if self.b.mbx.queue_states().contains(&QueueState::Creating) {
            let gen = self.b.mbx.own_generation();
            let r = self
                .b
                .mbx
                .create_queue(&mut self.b.region, &mut self.link, now);
            self.handle_b(r, now);
            if self.b.mbx.own_generation() > gen {
                self.stats.rotations += 1;
            }
        }
    }

    fn sender_step(&mut self, now: u32, chaos: bool) {
        let mut order = self.pending.clone();
        self.rng.shuffle(&mut order);
        // Reordering: now and then the lowest message is held back a step (as
        // a lost put would), so later ones reach the receiver first.
        if chaos && self.rng.coin(2) {
            let lowest = self.pending.iter().copied().min();
            order.retain(|m| Some(*m) != lowest);
        }
        'messages: for n in order.into_iter().take(6) {
            let lowest = self.pending.iter().copied().min();
            let frames = self.sealed.get(&n).cloned().unwrap_or_default();
            let mut dup = false;
            for frame in &frames {
                match self.a.mbx.put(&mut self.link, frame, now) {
                    Ok(Put::Stored { dup: d }) => dup |= d,
                    Ok(Put::Wait(w)) => {
                        match w {
                            Wait::Expired => self.stats.expired_waits += 1,
                            Wait::NoQueue => self.stats.noqueue_waits += 1,
                            _ => {}
                        }
                        break 'messages;
                    }
                    Err(MbxError::Link) => break 'messages,
                    Err(e) => panic!("sender: {e:?}"),
                }
            }
            // Every frame of the message is STORED: it leaves the outbox.
            if dup {
                self.stats.dup_stored += 1;
            }
            if Some(n) != lowest {
                self.stats.out_of_order += 1;
            }
            self.pending.retain(|m| *m != n);
            self.stored.push(n);
        }
        // A duplicated put: a message already stored, put again.
        if chaos && !self.stored.is_empty() && self.rng.coin(3) {
            let n = self.stored[self.rng.below(self.stored.len())];
            self.stats.reputs += 1;
            let frames = self.sealed.get(&n).cloned().unwrap_or_default();
            // One frame of it; no draw for a one-frame message (the model's).
            let k = if frames.len() > 1 {
                self.rng.below(frames.len())
            } else {
                0
            };
            let Some(frame) = frames.get(k) else { return };
            match self.a.mbx.put(&mut self.link, frame, now) {
                Ok(Put::Stored { dup: true }) => self.stats.dup_stored += 1,
                Ok(Put::Wait(Wait::NoQueue)) => self.stats.noqueue_waits += 1,
                Ok(Put::Wait(Wait::Expired)) => self.stats.expired_waits += 1,
                _ => {}
            }
        }
    }

    /// Each side states its own state on the side channel; the channel loses,
    /// delays (so reorders) and duplicates, unless `reliable`.
    fn control_step(&mut self, step: u32, now: u32, reliable: bool) {
        for to_b in [true, false] {
            let from = if to_b { &self.a } else { &self.b };
            if from.mbx.owed() || step.is_multiple_of(4) {
                let bytes = from.mbx.control_message();
                if !to_b {
                    let m = control::parse(&bytes).unwrap();
                    let digest = control::state_digest(m.generation, &m.state);
                    let first = *self.b_states.entry(m.generation).or_insert(digest);
                    assert_eq!(first, digest, "B stated generation {} twice", m.generation);
                }
                self.inflight.push((to_b, bytes));
            }
        }
        let mut flight = std::mem::take(&mut self.inflight);
        self.rng.shuffle(&mut flight);
        for (to_b, bytes) in flight {
            if !reliable && self.rng.coin(4) {
                continue; // lost
            }
            if !reliable && self.rng.coin(2) {
                self.inflight.push((to_b, bytes)); // delayed
                continue;
            }
            if !reliable && self.rng.coin(5) {
                self.inflight.push((to_b, bytes.clone())); // duplicated
            }
            let to = if to_b { &mut self.b } else { &mut self.a };
            match to.mbx.accept_control(&mut to.region, &bytes) {
                Ok(_) | Err(MbxError::Store) => {}
                Err(MbxError::D03) => self.stats.d03 += 1,
                Err(MbxError::PowerLost) => {
                    to.reboot(now, &mut self.stats);
                    if to_b {
                        self.core.reboot_b();
                    } else {
                        self.core.reboot_a();
                    }
                }
                Err(MbxError::Control(ControlError::D01 | ControlError::D02)) | Err(_) => {
                    panic!("control: unexpected refusal")
                }
            }
        }
    }

    fn check_no_rollback(&mut self) {
        let a_peer = self.a.mbx.peer_generation();
        assert!(
            a_peer >= self.max_a_peer_gen,
            "the sender's peer generation went back"
        );
        self.max_a_peer_gen = a_peer;
        let b_own = self.b.mbx.own_generation();
        assert!(
            b_own >= self.max_b_own_gen,
            "the receiver's own generation went back"
        );
        self.max_b_own_gen = b_own;
        assert!(self.b.mbx.queue_states().len() <= 2, "at most two queues");
    }

    fn settled(&self) -> bool {
        let relay = self.relay.lock().unwrap();
        let queues = relay.store().queues();
        self.next_msg == MESSAGES
            && self.pending.is_empty()
            && self.core.delivered().len() == MESSAGES as usize
            && self.b.mbx.queue_states() == vec![QueueState::Live]
            && queues.len() == 1
            && queues.iter().all(|q| q.cells.is_empty())
    }

    fn run(mut self) -> (Stats, Vec<u32>) {
        let mut step = 0;
        loop {
            let quiet = step >= SEND_STEPS;
            if quiet && self.settled() {
                break;
            }
            assert!(
                step < SEND_STEPS + QUIET_STEPS_MAX,
                "did not settle: delivered {} of {}, pending {:?}, B queues {:?}, relay {:?}, stats {:?}",
                self.core.delivered().len(),
                MESSAGES,
                self.pending,
                self.b.mbx.queue_states(),
                self.relay
                    .lock()
                    .unwrap()
                    .store()
                    .queues()
                    .iter()
                    .map(|q| (q.closed, q.cells.len()))
                    .collect::<Vec<_>>(),
                self.stats
            );
            let now = T0 + step * STEP_S;
            self.link.arm();
            let crashed = self
                .relay
                .lock()
                .unwrap()
                .advance_to(u64::from(step * STEP_S))
                .is_err();
            if crashed {
                self.link.arm();
            }
            // The user writes a message every other step while sending.
            if !quiet && step.is_multiple_of(2) && self.next_msg < MESSAGES {
                let n = self.next_msg;
                let frames = self.core.frames_of(n, now);
                self.sealed.insert(n, frames);
                self.pending.push(n);
                self.next_msg += 1;
            }
            // Now and then the core's receipt commit fails (NotCommitted).
            if !quiet && self.rng.coin(10) {
                self.core.fail_next_commit();
            }
            self.control_step(step, now, quiet);
            if quiet || !A_OFFLINE.contains(&step) {
                self.sender_step(now, !quiet);
            }
            if quiet || !B_OFFLINE.contains(&step) {
                self.receiver_step(now);
            }
            self.check_no_rollback();
            step += 1;
        }
        self.stats.region_attempts_a = self.a.region.attempts;
        self.stats.region_attempts_b = self.b.region.attempts;
        self.stats.relay_commits = self.relay.lock().unwrap().store().commit_count();
        self.stats.deletes = self.link.deletes;
        (self.stats, self.core.delivered().to_vec())
    }
}

/// No loss, no duplication: every message delivered exactly once.
fn check_delivered(delivered: &[u32], cut: Cut) {
    let mut sorted = delivered.to_vec();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        (0..MESSAGES).collect::<Vec<_>>(),
        "{cut:?}: loss or duplication"
    );
}

/// The pinned seed: its baseline exercises every path the gate names (the
/// first test checks that it does).
const SEED: u64 = 16;

fn baseline() -> Stats {
    let (stats, delivered) = World::new(SEED, Cut::None).run();
    check_delivered(&delivered, Cut::None);
    stats
}

#[test]
fn the_baseline_meets_the_gate_and_exercises_every_path() {
    let stats = baseline();
    // The scenario does what the gate names; a run that skipped a path would
    // prove nothing about it.
    assert!(stats.rotations >= 3, "{stats:?}");
    assert!(stats.destroyed >= 2, "{stats:?}");
    assert!(stats.expired_waits > 0, "expired descriptors: {stats:?}");
    assert!(stats.d03 > 0, "older descriptors refused: {stats:?}");
    assert!(
        stats.dup_stored > 0 && stats.reputs > 0,
        "duplicates: {stats:?}"
    );
    assert!(stats.out_of_order > 0, "reordered: {stats:?}");
    assert!(
        stats.noqueue_waits > 0,
        "a queue past its lifetime: {stats:?}"
    );
    // Q-07 may over-report (draft 4.6 "Residue"): a re-put copy of a frame
    // already accepted waits for retention. Never more than the copies re-put.
    assert!(stats.lost_shown <= stats.reputs, "{stats:?}");
}

#[test]
fn other_seeds_meet_the_gate() {
    for seed in 1..=6u64 {
        let (_, delivered) = World::new(seed, Cut::None).run();
        check_delivered(&delivered, Cut::None);
    }
}

#[test]
fn a_power_loss_at_every_commit_of_the_receivers_region() {
    let stats = baseline();
    for k in 0..stats.region_attempts_b {
        for lands in [false, true] {
            let cut = Cut::RegionB(k, lands);
            let (_, delivered) = World::new(SEED, cut).run();
            check_delivered(&delivered, cut);
        }
    }
}

#[test]
fn a_power_loss_at_every_commit_of_the_senders_region() {
    let stats = baseline();
    for k in 0..stats.region_attempts_a {
        for lands in [false, true] {
            let cut = Cut::RegionA(k, lands);
            let (_, delivered) = World::new(SEED, cut).run();
            check_delivered(&delivered, cut);
        }
    }
}

#[test]
fn a_relay_death_at_every_commit_of_its_store() {
    let stats = baseline();
    for k in 0..stats.relay_commits {
        for point in [CrashPoint::BeforeCommit, CrashPoint::AfterCommit] {
            let cut = Cut::Relay(k, point);
            let (_, delivered) = World::new(SEED, cut).run();
            check_delivered(&delivered, cut);
        }
    }
}

#[test]
fn a_power_loss_between_every_receipt_commit_and_its_delete() {
    let stats = baseline();
    for k in 0..stats.deletes {
        let cut = Cut::BeforeDelete(k);
        let (_, delivered) = World::new(SEED, cut).run();
        check_delivered(&delivered, cut);
    }
}

// ------------------------------------------- the same over real paired nodes

/// Review S-M2: the baseline over two real paired nodes. Every message is
/// delivered by B's core exactly once, and the run exercises the paths the
/// gate names.
#[test]
fn real_nodes_baseline_meets_the_gate() {
    let world = World::real(SEED, Cut::None);
    assert!(matches!(world.core, Core::Real(_)));
    let (stats, delivered) = world.run();
    check_delivered(&delivered, Cut::None);
    assert!(stats.rotations >= 3, "{stats:?}");
    assert!(stats.destroyed >= 2, "{stats:?}");
    assert!(stats.expired_waits > 0, "{stats:?}");
    assert!(stats.dup_stored > 0 && stats.reputs > 0, "{stats:?}");
    assert!(stats.out_of_order > 0, "{stats:?}");
    assert!(stats.reboots > 0, "B's receipt commit cut: {stats:?}");
    assert!(stats.lost_shown <= stats.reputs, "{stats:?}");
}

#[test]
fn real_nodes_other_seeds_meet_the_gate() {
    for seed in 1..=6u64 {
        let (_, delivered) = World::real(seed, Cut::None).run();
        check_delivered(&delivered, Cut::None);
    }
}

fn real_baseline() -> Stats {
    World::real(SEED, Cut::None).run().0
}

#[test]
fn real_nodes_a_power_loss_at_every_commit_of_the_receivers_region() {
    let stats = real_baseline();
    for k in 0..stats.region_attempts_b {
        for lands in [false, true] {
            let cut = Cut::RegionB(k, lands);
            let (_, delivered) = World::real(SEED, cut).run();
            check_delivered(&delivered, cut);
        }
    }
}

#[test]
fn real_nodes_a_power_loss_at_every_commit_of_the_senders_region() {
    let stats = real_baseline();
    for k in 0..stats.region_attempts_a {
        for lands in [false, true] {
            let cut = Cut::RegionA(k, lands);
            let (_, delivered) = World::real(SEED, cut).run();
            check_delivered(&delivered, cut);
        }
    }
}

#[test]
fn real_nodes_a_relay_death_at_every_commit_of_its_store() {
    let stats = real_baseline();
    for k in 0..stats.relay_commits {
        for point in [CrashPoint::BeforeCommit, CrashPoint::AfterCommit] {
            let cut = Cut::Relay(k, point);
            let (_, delivered) = World::real(SEED, cut).run();
            check_delivered(&delivered, cut);
        }
    }
}

#[test]
fn real_nodes_a_power_loss_between_every_receipt_commit_and_its_delete() {
    let stats = real_baseline();
    for k in 0..stats.deletes {
        let cut = Cut::BeforeDelete(k);
        let (_, delivered) = World::real(SEED, cut).run();
        check_delivered(&delivered, cut);
    }
}
