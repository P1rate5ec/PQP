//! Shared harness of the M5 (C1a) oracle. AI-written 2026-11-30, no human review.
//!
//! Two parties, I and R, each a `cairn_core::rekey::Rekey` plus the record a
//! caller would have committed (`stored`, the draft §6 cold record). A step is
//! committed by storing `next.encode()`; a reboot reloads from `stored`. The
//! network carries CHUNK and ACK plaintexts; `Chaos` drops, duplicates and
//! reorders them from a seed. Absorption (the classical step of §9) is modelled
//! as instant and lossless: one party sends `Propose`, the other `PeerAbsorb`.
//!
//! The rule list under test is `docs/spec-drafts/v0.4/pq-rekey-c1a.md`.
#![allow(dead_code)]

use std::cell::Cell;
use std::rc::Rc;

use cairn_chunk::{Chunker, Reassembler};
use cairn_core::rekey::{
    object_id, Effect, Event, Fail, Kind, Params, Phase, Rekey, RekeyError, Step,
};
use cairn_core::Role;
use cairn_primitives::{CheckedEntropy, Entropy, PrimError, SecretBytes};

// ---- draft §6 cold record offsets -------------------------------------------
pub const OFF_VERSION: usize = 0;
pub const OFF_ROLE: usize = 1;
pub const OFF_EPOCH: usize = 2;
pub const OFF_PHASE: usize = 10;
pub const OFF_HALT: usize = 11;
pub const OFF_AUTH: usize = 12; // 64 bytes: root then mac
pub const OFF_QLEN: usize = 76;
pub const OFF_QEPOCH: usize = 77;
pub const OFF_QCONF: usize = 85;
pub const OFF_QKEY: usize = 86; // 32 bytes
pub const OFF_CONFP: usize = 118;
pub const OFF_CONF: usize = 119; // 32 bytes
pub const OFF_ALLOW: usize = 151;
pub const OFF_EMIT: usize = 153;
pub const OFF_BODY: usize = 154;

// ---- entropy -----------------------------------------------------------------

/// Deterministic source; counts draws in a shared cell so a test can assert
/// "no randomness drawn".
pub struct SeqEntropy {
    next: u128,
    count: Rc<Cell<u32>>,
    fail: Rc<Cell<bool>>,
}

impl Entropy for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        if self.fail.get() {
            return Err(PrimError::Entropy);
        }
        self.count.set(self.count.get() + 1);
        self.next += 1;
        fill_from(self.next, out);
        Ok(())
    }
}

fn fill_from(start: u128, out: &mut [u8]) {
    let mut state = start;
    for chunk in out.chunks_mut(16) {
        chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
        state = state.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    }
}

/// The bytes the `n`-th draw (1-based) of a source started at `start` gives.
pub fn draw_bytes(start: u128, n: u128, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    fill_from(start + n, &mut out);
    out
}

pub type Rng = CheckedEntropy<SeqEntropy>;

pub struct RngHandle {
    pub rng: Rng,
    pub draws: Rc<Cell<u32>>,
    pub fail: Rc<Cell<bool>>,
}

pub fn rng(start: u128) -> RngHandle {
    let draws = Rc::new(Cell::new(0));
    let fail = Rc::new(Cell::new(false));
    RngHandle {
        rng: CheckedEntropy::new(SeqEntropy {
            next: start,
            count: draws.clone(),
            fail: fail.clone(),
        }),
        draws,
        fail,
    }
}

/// `None` with the right type, for events that must not draw.
pub fn no_rng() -> Option<&'static mut Rng> {
    None
}

// ---- constants ---------------------------------------------------------------

pub const B_INIT: [u8; 32] = [0x5A; 32];

pub fn b_init() -> SecretBytes<32> {
    SecretBytes::new(B_INIT)
}

/// Meshtastic at 20% loss (draft §12): P = 206, n_A = 10, n_B = 11.
pub const MESHTASTIC: Params = Params {
    payload: 206,
    allowance_sender: 10,
    allowance_receiver: 11,
};

/// Allowances large enough that a lossy test never needs a refill.
pub const ROOMY: Params = Params {
    payload: 206,
    allowance_sender: 2000,
    allowance_receiver: 2000,
};

pub fn other(role: Role) -> Role {
    match role {
        Role::I => Role::R,
        Role::R => Role::I,
    }
}

// ---- one party -----------------------------------------------------------------

pub struct Party {
    pub role: Role,
    pub st: Rekey,
    pub stored: Vec<u8>,
    pub rng: RngHandle,
    pub rng_start: u128,
    pub halted: Option<Fail>,
    /// Keys handed to the classical step, in order.
    pub absorbed: Vec<(u64, [u8; 32])>,
    pub rejects: Vec<Fail>,
    /// Every chunk and ACK this party released, in order.
    pub sent: Vec<Msg>,
    pub commits: usize,
}

impl Party {
    pub fn new(role: Role, rng_start: u128) -> Party {
        let st = Rekey::init(role, b_init()).expect("Rekey::init");
        let stored = st.encode();
        Party {
            role,
            st,
            stored,
            rng: rng(rng_start),
            rng_start,
            halted: None,
            absorbed: Vec::new(),
            rejects: Vec::new(),
            sent: Vec::new(),
            commits: 0,
        }
    }

    /// Runs one event without committing it.
    pub fn try_event(&mut self, p: &Params, ev: Event<'_>) -> Result<Step, RekeyError> {
        self.st.on_event(p, ev, Some(&mut self.rng.rng))
    }

    /// Commits `step` (stores the record first), then returns its effects.
    pub fn commit(&mut self, step: Step) -> Vec<Effect> {
        self.st = step.next;
        self.stored = self.st.encode();
        self.commits += 1;
        if let Some(k) = step.absorbed {
            self.absorbed.push((k.epoch, *k.key.expose()));
        }
        for e in &step.effects {
            if let Effect::Halt(id) = e {
                self.halted.get_or_insert(*id);
            }
        }
        step.effects
    }

    /// Runs and commits one event; rejected events are returned as errors.
    pub fn event(&mut self, p: &Params, ev: Event<'_>) -> Result<Vec<Effect>, RekeyError> {
        let step = self.try_event(p, ev)?;
        Ok(self.commit(step))
    }

    /// Power cycle: reload the last committed record.
    pub fn reboot(&mut self) {
        self.st = Rekey::decode(&self.stored).expect("reload of a committed record");
    }

    pub fn phase(&self) -> Phase {
        self.st.phase()
    }
}

// ---- network -----------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Msg {
    Chunk(Vec<u8>),
    Ack(Vec<u8>),
}

/// Seeded loss, duplication and reordering.
#[derive(Clone, Copy, Debug)]
pub struct Chaos {
    pub seed: u64,
    pub loss_pct: u64,
    pub dup_pct: u64,
    pub reorder: bool,
}

struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn pct(&mut self, p: u64) -> bool {
        self.next() % 100 < p
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Crash {
    /// Power fails before the step's commit: the step is lost.
    BeforeCommit,
    /// Power fails after the commit, before any effect is released.
    AfterCommit,
}

/// When eager, a party whose key is confirmed proposes at once (ABS path);
/// otherwise the classical step waits until both keys are confirmed (CONF path).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Absorb {
    BothConfirmed,
    Eager,
    Never,
}

/// Drops a message when it returns true.
pub type Filter = Box<dyn FnMut(Role, &Msg) -> bool>;

pub struct Sim {
    pub i: Party,
    pub r: Party,
    pub to_i: Vec<Msg>,
    pub to_r: Vec<Msg>,
    pub p: Params,
    pub chaos: Option<Chaos>,
    rand: XorShift,
    pub absorb: Absorb,
    /// Crash at the n-th state-changing commit (1-based) of this party.
    pub crash: Option<(Role, usize, Crash)>,
    pub crash_seen: usize,
    pub crashed: bool,
    /// Drop every message for which this returns true (applied before chaos).
    pub filter: Option<Filter>,
    pub rounds: usize,
    /// Every this many rounds each party gets REFILL (draft §8 T11): the model of
    /// "200 more user-body frames sent" (v0.3 §10.5). 0 disables it.
    pub refill_every: usize,
}

impl Sim {
    pub fn new(p: Params) -> Sim {
        Sim {
            i: Party::new(Role::I, 1_000),
            r: Party::new(Role::R, 9_000_000),
            to_i: Vec::new(),
            to_r: Vec::new(),
            p,
            chaos: None,
            rand: XorShift(0x9E37_79B9),
            absorb: Absorb::BothConfirmed,
            crash: None,
            crash_seen: 0,
            crashed: false,
            filter: None,
            rounds: 0,
            refill_every: 25,
        }
    }

    pub fn with_chaos(mut self, c: Chaos) -> Sim {
        self.rand = XorShift(c.seed.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1);
        self.chaos = Some(c);
        self
    }

    pub fn party(&mut self, who: Role) -> &mut Party {
        match who {
            Role::I => &mut self.i,
            Role::R => &mut self.r,
        }
    }

    fn post(&mut self, from: Role, effects: Vec<Effect>) {
        for e in effects {
            let m = match e {
                Effect::SendChunk(c) => Msg::Chunk(c),
                Effect::SendAck(a) => Msg::Ack(a),
                _ => continue,
            };
            self.party(from).sent.push(m.clone());
            if let Some(f) = self.filter.as_mut() {
                if f(from, &m) {
                    continue;
                }
            }
            match from {
                Role::I => self.to_r.push(m),
                Role::R => self.to_i.push(m),
            }
        }
    }

    /// One event at `who`, with crash injection and rejection bookkeeping.
    /// Honest rejections (B-01 and C-08) are recorded; anything else panics.
    pub fn step(&mut self, who: Role, ev: Event<'_>) {
        let p = self.p;
        let before = self.party(who).st.encode();
        let res = self.party(who).try_event(&p, ev);
        let step = match res {
            Ok(s) => s,
            Err(RekeyError::Reject(id)) => {
                assert!(
                    matches!(id, Fail::B01 | Fail::C08),
                    "{who:?}: honest schedule rejected with {}",
                    id.as_str()
                );
                self.party(who).rejects.push(id);
                return;
            }
            Err(e) => panic!("{who:?}: {e:?}"),
        };
        let changes = step.next.encode() != before;
        let is_absorb = matches!(ev, Event::Propose | Event::PeerAbsorb);
        if changes && !is_absorb {
            if let Some((cw, n, kind)) = self.crash {
                if cw == who && !self.crashed {
                    self.crash_seen += 1;
                    if self.crash_seen == n {
                        self.crashed = true;
                        match kind {
                            Crash::BeforeCommit => drop(step),
                            Crash::AfterCommit => {
                                let party = self.party(who);
                                party.st = step.next;
                                party.stored = party.st.encode();
                                party.commits += 1;
                            }
                        }
                        self.party(who).reboot();
                        return;
                    }
                }
            }
        }
        let effects = self.party(who).commit(step);
        self.post(who, effects);
    }

    fn deliver(&mut self, to: Role) {
        let mut inbox = match to {
            Role::I => std::mem::take(&mut self.to_i),
            Role::R => std::mem::take(&mut self.to_r),
        };
        if let Some(c) = self.chaos {
            let mut out = Vec::new();
            for m in inbox {
                if self.rand.pct(c.loss_pct) {
                    continue;
                }
                if self.rand.pct(c.dup_pct) {
                    out.push(m.clone());
                }
                out.push(m);
            }
            if c.reorder {
                for k in (1..out.len()).rev() {
                    let j = (self.rand.next() % (k as u64 + 1)) as usize;
                    out.swap(k, j);
                }
            }
            inbox = out;
        }
        for m in inbox {
            match &m {
                Msg::Chunk(c) => self.step(to, Event::Chunk(c)),
                Msg::Ack(a) => self.step(to, Event::Ack(a)),
            }
        }
    }

    fn absorb_round(&mut self) {
        if self.absorb == Absorb::Never {
            return;
        }
        let iq = self.i.st.queued();
        let rq = self.r.st.queued();
        let proposer = match (iq, rq, self.absorb) {
            (Some((_, true)), Some((_, true)), _) => Some(Role::I),
            (Some((_, true)), _, Absorb::Eager) => Some(Role::I),
            (_, Some((_, true)), Absorb::Eager) => Some(Role::R),
            _ => None,
        };
        if let Some(who) = proposer {
            self.step(who, Event::Propose);
            self.step(other(who), Event::PeerAbsorb);
        }
    }

    /// One round: DUE and SLOT at both parties, then delivery, then absorption.
    pub fn round(&mut self, epochs: u64) {
        self.rounds += 1;
        if self.refill_every > 0 && self.rounds.is_multiple_of(self.refill_every) {
            for who in [Role::I, Role::R] {
                if self.party(who).halted.is_none() {
                    self.step(who, Event::Refill);
                }
            }
        }
        for who in [Role::I, Role::R] {
            if self.party(who).halted.is_some() {
                continue;
            }
            let done = self.party(who).absorbed.len() as u64 >= epochs;
            if !done && self.party(who).phase() == Phase::Idle {
                self.step(who, Event::Due);
            }
            self.step(who, Event::Slot);
        }
        self.deliver(Role::R);
        self.deliver(Role::I);
        self.absorb_round();
    }

    /// Runs until both parties have absorbed `epochs` keys, or panics.
    pub fn run(&mut self, epochs: u64, max_rounds: usize) {
        for _ in 0..max_rounds {
            assert!(self.i.halted.is_none(), "I halted: {:?}", self.i.halted);
            assert!(self.r.halted.is_none(), "R halted: {:?}", self.r.halted);
            if self.i.absorbed.len() as u64 >= epochs && self.r.absorbed.len() as u64 >= epochs {
                return;
            }
            self.round(epochs);
        }
        panic!(
            "no completion in {max_rounds} rounds: I {:?} e{} absorbed {}, R {:?} e{} absorbed {}",
            self.i.phase(),
            self.i.st.epoch(),
            self.i.absorbed.len(),
            self.r.phase(),
            self.r.st.epoch(),
            self.r.absorbed.len()
        );
    }

    /// Both parties absorbed the same keys, epochs 1, 2, 3, ... in order, each once.
    pub fn assert_keys_agree(&self, epochs: u64) {
        assert_eq!(self.i.absorbed.len() as u64, epochs, "I absorbed count");
        assert_eq!(self.r.absorbed.len() as u64, epochs, "R absorbed count");
        for (n, (a, b)) in self.i.absorbed.iter().zip(&self.r.absorbed).enumerate() {
            assert_eq!(a.0, n as u64 + 1, "I absorbed epochs in order");
            assert_eq!(a.0, b.0, "same epoch at both");
            assert_eq!(a.1, b.1, "same key at both, epoch {}", a.0);
        }
    }
}

// ---- objects and chunks ------------------------------------------------------

/// The first `k` chunks (data) and `extra` parity chunks of an object.
pub fn chunks_of(id: u16, object: &[u8], payload: usize, extra: u8) -> Vec<Vec<u8>> {
    let mut c = Chunker::new(id, object, payload).expect("chunker");
    let k = c.k();
    (0..k + extra)
        .map(|i| c.chunk_at(i).expect("chunk"))
        .collect()
}

/// Rebuilds the object of `id` from the chunks in `msgs`.
pub fn rebuild(msgs: &[Msg], id: u16) -> Option<Vec<u8>> {
    let mut r = Reassembler::new(2);
    for m in msgs {
        if let Msg::Chunk(c) = m {
            if c.len() >= 2 && u16::from_be_bytes([c[0], c[1]]) == id {
                if let Ok(Some((_, obj))) = r.push(c) {
                    return Some(obj);
                }
            }
        }
    }
    None
}

pub fn chunk_index(c: &[u8]) -> u8 {
    c[3]
}

pub fn ek_id(e: u64) -> u16 {
    object_id(e, Kind::Ek)
}

pub fn ct_id(e: u64) -> u16 {
    object_id(e, Kind::Ct)
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Drives the sim until `pred` holds, or panics after `max` rounds.
pub fn run_until(sim: &mut Sim, epochs: u64, max: usize, mut pred: impl FnMut(&Sim) -> bool) {
    for _ in 0..max {
        if pred(sim) {
            return;
        }
        sim.round(epochs);
    }
    assert!(pred(sim), "condition not reached in {max} rounds");
}
