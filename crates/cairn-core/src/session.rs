//! A session over a [`cairn_store::Store`] (plan 2026-11-21, 1.1, 1.5, 1.6.4).
//!
//! Every session holds one persisted [`SessionState`], encoded by the
//! version-2 codec into the hot and the cold record, and RAM rebuilt at load.
//! A frame or a body is returned only after the commit that records it. The
//! chains themselves do not touch the store; `session/commit.rs` is the only
//! file of this module that calls it (D-1).
//!
//! The entry points are those of 1.6.4 (`establish_full`, `load`,
//! `send_message`, `on_frame`, `poll`, `view`, `tags`, `encode_state`): one
//! commit per call through `commit_and_release`; on any failure
//! `encode_state()` is what it was before the call (1.5). F0 changes the state
//! in place after taking a zeroizing copy of the encoded hot record and
//! decodes that copy back on failure (decision of 2026-11-23 in
//! `stages/00_design/output/decisions.md`). They run the one §9 machine of
//! `crate::ratchet` (`session/ratchet.rs`) and the one §7.6 machine of
//! `crate::resync` (`session/sync.rs`).
//!
//! With the feature `test-hooks` (conformance and this crate's M2 and M3 tests
//! only) `session/legacy.rs` adds the calls of plan 1.9. A normal build holds
//! none of them.

use alloc::boxed::Box;
use alloc::vec::Vec;
use cairn_primitives::hash::sha256;
use cairn_primitives::{CheckedEntropy, Entropy, SecretBytes};
use cairn_store::{Medium, SessionStatus, Store};
use zeroize::Zeroizing;

use crate::audit::{Audit, AuditEvent};
use crate::braid::BraidHot;
use crate::caps::CapsState;
use crate::chain::{counter_at, MAX_BLOCK};
use crate::codec;
use crate::error::{CoreError, FailureId};
use crate::frame::{seal_with, FrameType, FRAME_OVERHEAD, MAX_CANDIDATES};
use crate::profile::Profile;
use crate::ratchet::RatchetState;
use crate::resync::{ReplyLimiter, SendResyncRam};
use crate::{Dir, Fingerprint, Role};
use commit::{Staged, StateDelta};
use ram::RamDelta;
use ratchet::Seal;
pub(crate) use receive::Reached;
use receive::Receipt;

mod commit;
mod compose;
mod create;
mod epochs;
mod heal;
#[cfg(feature = "test-hooks")]
mod hooks;
pub(crate) mod inbox;
#[cfg(test)]
mod inbox_guard_tests;
#[cfg(feature = "test-hooks")]
pub use hooks::TEST_REFUSE_AFTER_OPEN;
#[cfg(feature = "test-hooks")]
mod legacy;
mod load;
mod notice;
mod place;
mod ram;
mod ratchet;
mod receive;
mod send;
mod state;
mod statement;
mod sync;
mod window;

pub(crate) use commit::CreateHow;
use create::fresh_send_resync;
pub(crate) use create::CreateAs;
pub use notice::{Body, Notice, Released, ShowError};
pub(crate) use place::scrub_stack;
pub use state::{
    ChainRole, ColdState, FullSeed, HotState, OtherRecvChain, ProposedChain, SessionCounters,
    SessionState, SessionView,
};

/// §7.1 "DATA_RK plaintext": `ratchet_pk` (32) and `absorb` (1) before the
/// body. R7-11 (D-16): every body is limited as if it were sent in DATA_RK.
pub(super) const DATA_RK_FIXED: usize = 32 + 1;

/// What the legacy constructors of `session/legacy.rs` take (`test-hooks`
/// only). Nothing in a normal build takes or makes one; the type stays because
/// the frozen crate root re-exports it.
pub struct SessionSeed {
    pub role: Role,
    pub s0: SecretBytes<32>,
    pub th: [u8; 32],
    pub fp_i: Fingerprint,
    pub fp_r: Fingerprint,
}

/// The per-contact counters §13 calls "count": shown in diagnostics, kept in
/// RAM only, and never part of a decision.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Diagnostics {
    /// M-04: frames whose tag matched a held entry and which no candidate opened.
    pub aead_failures: u32,
    /// M-06: authentic frames whose plaintext was invalid for their type.
    pub invalid_plaintexts: u32,
}

pub struct Session {
    diagnostics: Diagnostics,
    profile: Profile,
    index: u8,
    status: SessionStatus,
    /// Peer fingerprint, used as the audit session id.
    peer: Fingerprint,
    /// What the store holds after the last successful commit (1.1). Boxed:
    /// the cold Braid slots make it several kilobytes.
    state: Box<SessionState>,
    /// R7-26 (iii): a halting commit failed; the session is halted in RAM.
    ram_halt: bool,
    /// G1 RAM of the current sending chain ("Not stored"): boot RESYNC due,
    /// "heard", the rule (g) block and whether rule (g) waits for the next
    /// block start. Rebuilt at load.
    sync: SendResyncRam,
    /// Rules (c) and (f) a legacy receipt left owed for the next
    /// `take_resync` (`RuleSet` bits; Q-17). RAM only.
    #[cfg(feature = "test-hooks")]
    deferred: u8,
    /// The window tags of every live receive chain, current first, then the
    /// ahead chains (G12: each live chain holds a window; a retained chain
    /// has none, G14); line 604 "Tags are kept in RAM". Each carries the
    /// state its chain was built for.
    windows: Vec<sync::Window>,
    /// Line 606, R7-24: RAM only, restarts at boot.
    limiter: ReplyLimiter,
    /// D-BOOT, R1D (draft §7.8.5 "After a boot"): line 606's pacing of the
    /// repeated boot RESYNC. RAM only, restarts at boot.
    boot_again: ReplyLimiter,
    now_ms: u64,
    /// The ratchet changed the cold state since the last commit that wrote
    /// the cold record: the next commit writes it with the hot record. RAM
    /// only. A failed call puts it back, except a failed legacy commit
    /// (`test-hooks`), which leaves RAM ahead of the store.
    cold_dirty: bool,
    /// R7-C8: the RAM half of the capability state (`session/statement.rs`).
    caps: statement::CapsRam,
    /// R7-C11: the held body and its mark (`session/inbox.rs`).
    inbox: inbox::Inbox,
    /// M5-WIRE (draft §8 DUE): the user asked for healing. RAM only.
    heal_requested: bool,
    /// M5-WIRE: when the last rekey chunk left (pacing, §12 `chunk_gap_ms`).
    /// RAM only.
    last_chunk_ms: Option<u64>,
    /// Draft C1a §8 T13: the DUE periods already reported to the rekey
    /// (`Event::Overdue`'s `seen`). RAM only: zero after a boot, so a
    /// stall that outlasts a reboot is shown again.
    stall_seen: u16,
}

/// What one session did with a frame whose trials the node shares.
pub(crate) struct Shared {
    /// AEAD-Open calls run, for the node's budget.
    pub(crate) trials: usize,
    /// `None` when no held entry opened the frame (M-03, M-04).
    pub(crate) released: Option<Released>,
    /// R7-C8: the frame was an accepted K-06 statement (draft §7.8.6), which
    /// `on_frame` reports as `Capability(K06)` after its commit.
    pub(crate) k06: bool,
    /// R7-C11: the receipt commit holds the frame's body; the node releases
    /// it as `Output::Received` (draft §8.6.3 item 2).
    pub(crate) held: bool,
    /// R7-C11 H-01: the body was above the budget and is delivered as in
    /// v0.3; `true` the first time for this session.
    pub(crate) not_held_shown: bool,
    /// Internet-slice draft §1.1: the content of an accepted mailbox control
    /// message, which the node holds for `Node::take_controls`; never a
    /// `Released::deliver`.
    pub(crate) control: Option<Body>,
    /// P2S-1: an accepted contacts message with its type byte, which the node
    /// holds for `Node::take_contact_messages`.
    pub(crate) contact: Option<Body>,
}

/// The counters of a new session (N13: only constructors and the decoder
/// write `halted: false`).
fn establish_counters() -> SessionCounters {
    SessionCounters {
        halted: false,
        cadence_a: 0,
        retention: 0,
        braid: BraidHot::default(),
        caps: CapsState::default(),
    }
}

impl Session {
    /// The session around `state`, with fresh RAM.
    fn from_state(
        state: Box<SessionState>,
        profile: Profile,
        index: u8,
        status: SessionStatus,
        peer: Fingerprint,
    ) -> Self {
        let mut session = Self {
            diagnostics: Diagnostics::default(),
            profile,
            index,
            status,
            peer,
            state,
            ram_halt: false,
            sync: SendResyncRam::default(),
            #[cfg(feature = "test-hooks")]
            deferred: 0,
            windows: Vec::new(),
            limiter: ReplyLimiter::new(),
            boot_again: ReplyLimiter::new(),
            now_ms: 0,
            cold_dirty: false,
            caps: statement::CapsRam::default(),
            inbox: inbox::Inbox::default(),
            heal_requested: false,
            last_chunk_ms: None,
            stall_seen: 0,
        };
        session.ensure_window();
        session
    }

    pub(super) fn role(&self) -> Role {
        self.state.cold.role
    }

    /// Halted in the store, in RAM after a failed halting commit, or by M2's
    /// ratchet (R7-26, §10.3).
    pub(crate) fn halted(&self) -> bool {
        self.ram_halt || self.state.hot.counters.halted || self.status == SessionStatus::Halted
    }

    /// Halted in RAM after a failed restore or a failed halting commit: its
    /// state is no longer trusted, so it makes no commit, not even the
    /// inbox's removal (draft §8.6.3 item 6, D-14).
    pub(crate) fn ram_halted(&self) -> bool {
        self.ram_halt
    }

    /// Halted or lost: no frame is sent or accepted (§10.3).
    pub(super) fn refuses_all(&self) -> bool {
        self.halted() || self.status == SessionStatus::Lost
    }

    /// Made by `establish_full`: its ratchet and Braid are M4's and M5's.
    pub(super) fn is_full(&self) -> bool {
        self.state.cold.braid.is_some()
    }

    /// Monotonic time for the reply limiter only. A repeated, earlier or wrapped value grants no extra reply.
    pub fn tick(&mut self, monotonic_ms: u64) {
        self.now_ms = monotonic_ms;
    }

    /// The epoch, block and index of the entry the next send would use, or
    /// `None` at the counter limit. Read only: a position, never a key.
    pub fn next_send_position(&self) -> Option<(u32, u32, u8)> {
        let (epoch, _, _) = self.state.hot.send.position();
        let (block, index, _) = self.state.hot.send.next_position().ok()?;
        Some((epoch, block, index))
    }

    /// The M-04 and M-06 counts of this contact since the session was loaded.
    pub fn diagnostics(&self) -> Diagnostics {
        self.diagnostics
    }

    pub fn set_status(&mut self, status: SessionStatus) {
        self.status = status;
    }

    /// The status this session runs under (RAM; §6.4, §10.3).
    pub fn status(&self) -> SessionStatus {
        self.status
    }

    /// The peer's fingerprint.
    pub fn peer(&self) -> Fingerprint {
        self.peer
    }

    /// The pairing transcript hash `th` (§6) of this session: a public value
    /// (§9), fixed for the session's life and new at every pairing. Read
    /// only; no key is derived from what this returns. F0 holds it in the
    /// cold record (`state.cold.th`, 1.1).
    pub fn transcript_hash(&self) -> [u8; 32] {
        self.state.cold.th
    }

    pub fn expands(&self) -> u64 {
        self.state
            .hot
            .send
            .expands()
            .saturating_add(self.state.hot.recv.expands())
    }

    /// §7.3 steps 2 to 4 in place: entering the block (`enter` runs first,
    /// with the block number), sealing `seal` under the front entry where it
    /// lies and erasing it. The ratchet already ran (`ratchet_send`); this
    /// only seals what it decided. `events` gets `BlockEntered` and `Sealed`,
    /// in that order, for the caller to emit.
    fn seal_message(
        &mut self,
        seal: &Seal,
        body: &[u8],
        wants_digests: bool,
        events: &mut Vec<AuditEvent>,
        enter: impl FnOnce(&mut Self, u32) -> Result<(), CoreError>,
    ) -> Result<Vec<u8>, CoreError> {
        let dir = self.dir();
        let epoch = self.state.hot.send.position().0;
        let (block, index, enters) = self.state.hot.send.next_position()?;
        if enters {
            enter(self, block)?;
        }
        let (frame, entry_digest) = {
            let (entry, entered) = self.state.hot.send.front()?;
            if entered {
                events.push(AuditEvent::BlockEntered {
                    session: self.peer,
                    dir,
                    epoch,
                    block,
                });
            }
            let frame = match seal {
                Seal::Rk { x, absorb } => {
                    // DATA_RK plaintext: ratchet_pk, absorb, body (§7.1).
                    let mut plaintext = Zeroizing::new(Vec::with_capacity(
                        DATA_RK_FIXED.saturating_add(body.len()),
                    ));
                    plaintext.extend_from_slice(x);
                    plaintext.push(u8::from(*absorb));
                    plaintext.extend_from_slice(body);
                    seal_with(entry, FrameType::DataRk, &plaintext)?
                }
                Seal::Data => seal_with(entry, FrameType::Data, body)?,
                Seal::Control(ty) => seal_with(entry, *ty, body)?,
            };
            (frame, wants_digests.then(|| entry.digest()))
        };
        self.state.hot.send.erase_front();
        if let Some(entry_digest) = entry_digest {
            events.push(AuditEvent::Sealed {
                session: self.peer,
                dir,
                epoch,
                counter: counter_at(block, index),
                resync: false,
                entry_digest,
                frame_digest: sha256(&[&frame]),
            });
        }
        Ok(frame)
    }

    pub(super) fn dir(&self) -> Dir {
        match self.role() {
            Role::I => Dir::I2R,
            Role::R => Dir::R2I,
        }
    }

    /// A zeroizing copy of the hot record of the state now (1.5, F0 staging).
    pub(super) fn snapshot(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        codec::encode_hot(&self.state.hot)
    }

    /// Put the hot state back as `before` holds it. A copy that does not
    /// decode (never expected: it was encoded from a valid state) halts the
    /// session in RAM rather than leave it changed.
    pub(super) fn restore(&mut self, before: &[u8]) {
        match codec::decode_hot(before) {
            Ok(hot) => place::put_hot(&mut self.state.hot, hot),
            Err(_) => self.ram_halt = true,
        }
    }
}

/// The new public API of 1.6.4. F0 fills `establish_full`, `load`,
/// `send_message`, `on_frame` (epoch-0 traffic), `encode_state`, `view` and
/// `tags`; M3 to M5 fill `on_slot`, `poll` and `request_healing`.
impl Session {
    /// The commit of the state now, releasing `frames` (1.5): the hot record,
    /// and the cold record when the ratchet changed it.
    pub(super) fn stage_hot(
        &self,
        frames: Vec<Vec<u8>>,
        audit: Vec<AuditEvent>,
        halts: bool,
    ) -> Result<Staged, CoreError> {
        Ok(Staged {
            hot: codec::encode_hot(&self.state.hot)?,
            cold: self.changed_cold()?,
            delta: StateDelta {},
            ram: RamDelta::none(),
            reseed: false,
            halts,
            release: Released {
                frames,
                deliver: None,
                notices: Vec::new(),
            },
            audit,
        })
    }

    /// One carrier frame (§7.4), with the receipt commit before anything is
    /// released (1.5).
    ///
    /// # Errors
    /// `Halted` for a halted or lost session, before any lookup; M-01 to M-04
    /// with nothing changed; M-05 and M-06 after the commit that consumed the
    /// entry; `HaltedBy(cause)` after the commit that stored the halt;
    /// `Reject(M09)` when the receipt commit fails (nothing released, the
    /// store is stopped, a failed halting commit halts in RAM).
    pub fn on_frame<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        frame: &[u8],
        monotonic_ms: u64,
        audit: &mut dyn Audit,
        _rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Released, CoreError> {
        if self.refuses_all() {
            return Err(CoreError::Halted);
        }
        self.tick(monotonic_ms);
        // R7-C8 K-04: a frame longer than this side's own max_frame whose
        // tag this full session holds, before any AEAD trial, nothing changed.
        if frame.len() > self.profile.max_frame && self.is_full() {
            let held = frame
                .get(1..5)
                .and_then(|tag| <[u8; 4]>::try_from(tag).ok())
                .is_some_and(|tag| self.holds_tag(tag));
            if held {
                self.note_oversize();
                return Err(CoreError::Capability(crate::caps::CapsFailure::K04));
            }
        }
        // Steps 1 and 2 (M-01, M-02), before the tag table.
        if frame.len() > self.profile.max_frame || frame.len() < FRAME_OVERHEAD {
            return Err(CoreError::Reject(FailureId::M01));
        }
        let Some(ty) = frame.first().copied().and_then(FrameType::from_code) else {
            return Err(CoreError::Reject(FailureId::M02));
        };
        // M5-WIRE: CHUNK and ACK go to the C1a rekey after the receipt's
        // checks (`session/receive.rs`).
        let _ = ty;
        audit.event(AuditEvent::TagLookup);
        let shared = self.on_frame_shared::<M, E>(store, frame, audit, MAX_CANDIDATES)?;
        match shared.released {
            // R7-C8: a K-06 statement is reported after its commit; frames
            // the emission commit released are returned instead.
            Some(released) if shared.k06 && released.frames.is_empty() => {
                Err(CoreError::Capability(crate::caps::CapsFailure::K06))
            }
            Some(released) => Ok(released),
            None if shared.trials > 0 => Err(CoreError::Reject(FailureId::M04)),
            None => Err(CoreError::Reject(FailureId::M03)),
        }
    }

    /// §7.4 steps 3 to 7 and the emission commit for this session, with at
    /// most `budget` of the frame's four AEAD trials (step 4): the node shares
    /// them among the sessions that hold the tag. The caller did steps 1 and
    /// 2, refused CHUNK and ACK, emitted `TagLookup` and set the time.
    ///
    /// # Errors
    /// As [`Session::on_frame`] from M-05 on. An error means that this session
    /// opened the frame, so no other session is tried.
    pub(crate) fn on_frame_shared<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        frame: &[u8],
        audit: &mut dyn Audit,
        budget: usize,
    ) -> Result<Shared, CoreError> {
        self.on_frame_traced::<M, E>(store, frame, audit, budget).0
    }

    /// [`Session::on_frame_shared`] with how far the receipt commit got, which
    /// the commit itself recorded: the node's disposition (draft §1.3).
    pub(crate) fn on_frame_traced<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        frame: &[u8],
        audit: &mut dyn Audit,
        budget: usize,
    ) -> (Result<Shared, CoreError>, Reached) {
        let mut receipt = Receipt::staged();
        let result = self.receive_traced::<M, E>(store, frame, audit, budget, &mut receipt);
        (result, receipt.reached)
    }

    fn receive_traced<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        frame: &[u8],
        audit: &mut dyn Audit,
        budget: usize,
        receipt: &mut Receipt,
    ) -> Result<Shared, CoreError> {
        let received = self.receive_mode::<M, E>(store, frame, audit, budget, receipt)?;
        if !received.opened {
            return Ok(Shared {
                trials: received.trials,
                released: None,
                k06: false,
                held: false,
                not_held_shown: false,
                control: None,
                contact: None,
            });
        }
        if received.accepted {
            self.caps_accepted();
        }
        let mut released = Released::default();
        if received.promoted {
            released.notices.push(Notice::PromoteToPaired);
        }
        released.deliver = received.body.map(Body::new);
        let control = received.control.map(Body::new);
        let contact = received.contact.map(Body::new);
        // 1.7 receive step 12: the emission commit, after the receipt's.
        self.emit::<M, E>(store, received.owed, audit, &mut released);
        // M5-WIRE: the rekey ACK the receipt owes, in a commit of its own.
        if let Some(ack) = received.rekey_ack.as_deref() {
            self.emit_rekey_ack::<M, E>(store, ack, audit, &mut released);
        }
        // 1.5 item 2: capped before the call, not after its last successful
        // commit (an emission may cap the session again).
        if received.cap_released && !self.capped_now() {
            released.notices.push(Notice::CapReleased);
        }
        self.ensure_window();
        Ok(Shared {
            trials: received.trials,
            released: Some(released),
            k06: received.k06,
            held: received.held,
            not_held_shown: received.not_held_shown,
            control,
            contact,
        })
    }

    /// M5-WIRE: one rekey chunk slot now (draft §8 SLOT), unpaced; `poll`
    /// offers the same slot at the profile's pace.
    ///
    /// # Errors
    /// `Halted` for a halted or lost session; as `poll` otherwise.
    pub fn on_slot<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        monotonic_ms: u64,
        audit: &mut dyn Audit,
        rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Released, CoreError> {
        if self.refuses_all() {
            return Err(CoreError::Halted);
        }
        self.tick(monotonic_ms);
        self.last_chunk_ms = None;
        self.poll_rekey::<M, E>(store, audit, rng)
    }

    /// M5-WIRE: RAM DUE (draft §8 DUE, "a user request"). The next `poll`
    /// starts a rekey epoch when this party is the ek sender in Idle; a
    /// reboot forgets the request.
    pub fn request_healing(&mut self) {
        self.heal_requested = true;
    }

    /// R7-37 item 3: `send_lease >= A + 240` for the current sending chain,
    /// from stored state (G2 right after a load), in exact arithmetic.
    fn capped_level(&self) -> bool {
        let hot = &self.state.hot;
        u64::from(hot.send.send_lease())
            >= u64::from(hot.send_resync.acked).saturating_add(u64::from(Self::params().cap))
    }

    /// The levels of 1.5 read from the state this session holds.
    pub fn view(&self) -> SessionView {
        let cold = &self.state.cold;
        let ratchet = cold.ratchet.as_ref().map(|r| r.state);
        // R7-33: the next message entry at or past block 2^19 - 1, and either
        // Wait or no entry of that block left; false in Turn and in Proposing
        // while entries of that block remain (a SEND is the proposal or its
        // repeat, 1.6.4). At c = 2^32 - 1 the refusal is `EpochLimit`, not
        // LIMIT, so a spent Turn chain there shows no limit either.
        let limit = match self.state.hot.send.next_position() {
            Err(_) => !self.at_epoch_limit(),
            Ok((block, _, _)) => {
                block.saturating_add(1) >= MAX_BLOCK && ratchet == Some(RatchetState::Wait)
            }
        };
        SessionView {
            halted: self.halted(),
            capped: self.capped_now(),
            limit,
            ratchet,
            cs: cold.ratchet.as_ref().map_or(0, |r| r.cs),
            braid: cold.braid.as_ref().map(|b| (b.phase(), b.epoch())),
            queue_len: u8::try_from(self.absorb_len()).unwrap_or(u8::MAX),
        }
    }

    /// Every tag this session holds an entry for (§7.4 step 3). Empty when
    /// halted or lost (R7-26 (iv)).
    pub fn tags(&self) -> Vec<[u8; 4]> {
        if self.refuses_all() {
            return Vec::new();
        }
        self.held_tags()
    }

    /// The records the store must hold now.
    pub fn encode_state(&self) -> Result<codec::Records, CoreError> {
        codec::encode_state(&self.state)
    }
}
