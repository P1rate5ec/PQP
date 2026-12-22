//! Sending (§7.3; §7.6 "When to send"; plan 2026-11-21, 1.7 "Order of
//! evaluation on send"): the refusals before any change, the block-start
//! rules, and the one-commit `send_message`.

use alloc::vec::Vec;
use cairn_primitives::{CheckedEntropy, Entropy};
use cairn_store::{Medium, SessionStatus, Store};

use super::commit::Undo;
use super::ratchet::SendPlan;
use super::sync::bit;
use super::{place, Notice, Released, Session, DATA_RK_FIXED};
use crate::audit::Audit;
use crate::caps::CapsFailure;
use crate::error::{CoreError, FailureId};
use crate::frame::FRAME_OVERHEAD;
use crate::resync::{self, DecisionPoint, MessageGate, ResyncDecision, ResyncRule};

impl Session {
    /// The refusals of a send that come before any change (§7.3 step 1,
    /// M-10, R7-37 item 1), without changing anything: halted or lost, then
    /// Pending, then the body (R7-11: the DATA_RK limit for every body), then
    /// the counter limit and the send cap (G2).
    pub(crate) fn send_check(&self, body: &[u8]) -> Result<(), CoreError> {
        if self.refuses_all() {
            return Err(CoreError::Halted);
        }
        if self.status == SessionStatus::Pending {
            return Err(CoreError::Pending);
        }
        if body.is_empty() {
            return Err(CoreError::BodyEmpty);
        }
        if self.is_full() {
            // R7-C8: the exchange gate (K-09), then the limits of draft §7.8.4.
            self.caps_send_check(body)?;
        }
        let framed = body.len().saturating_add(FRAME_OVERHEAD + DATA_RK_FIXED);
        if framed > self.profile.max_frame {
            return Err(CoreError::BodyTooLong);
        }
        self.message_gate_check()?;
        // D-BOOT (draft §7.8.5 "After a boot"): K-09 until the peer has
        // acknowledged the statement of this boot; after the other refusals,
        // which leave nothing either.
        if self.boot_owed() {
            return Err(CoreError::Capability(CapsFailure::K09));
        }
        Ok(())
    }

    /// The next message entry is entry 0 of a block that a RESYNC has not
    /// just announced (§7.6 "At the start of a block (i = 0)"; G6 item 2:
    /// at (a, 0) with F current the block start was served by F).
    pub(super) fn at_block_start(&self) -> bool {
        matches!(self.state.hot.send.next_position(), Ok((_, 0, true))) && !self.at_announced()
    }

    /// The rules owed at a block start: (a) while due, (b) when nothing was
    /// heard since the previous block began (not at block 0, G6 item 1), (d)
    /// while due (G1), (g) while pending (G6 item 2).
    pub(super) fn block_start_rules(&self) -> u8 {
        let block = self
            .state
            .hot
            .send
            .next_position()
            .map_or(0, |(block, _, _)| block);
        let mut owed = 0u8;
        if self.sync.boot_due {
            owed |= bit(ResyncRule::Boot);
        }
        if !self.sync.heard && block >= 1 {
            owed |= bit(ResyncRule::QuietBlock);
        }
        if self.hello_due() {
            owed |= bit(ResyncRule::Hello);
        }
        if self.sync.rule_g_owed > 0 {
            owed |= bit(ResyncRule::PeerBehind);
        }
        owed
    }

    /// The rules decided at `Poll` (decisions.md 2026-11-23, M3 item 5): (a)
    /// while due, (d) while due, and (c) from stored state (G10, N10).
    pub(super) fn poll_rules(&self) -> u8 {
        let mut owed = 0u8;
        if self.sync.boot_due {
            owed |= bit(ResyncRule::Boot);
        }
        if self.hello_due() {
            owed |= bit(ResyncRule::Hello);
        }
        if self.rule_c_due() {
            owed |= bit(ResyncRule::ReportStale);
        }
        owed
    }

    /// A block entered without a RESYNC: "heard" is false (G1) and rule (g)
    /// acts at the next block start, which this is (G6 item 2).
    pub(super) fn entered_unannounced(&mut self) {
        self.sync.heard = false;
        self.sync.rule_g_owed = 0;
    }

    /// One user message (§7.3), with the RESYNC the block-start rules call
    /// for sealed before it, both released after the one commit that records
    /// them (1.5, 1.7 step 7).
    ///
    /// # Errors
    /// `Halted`, `Pending`, `BodyEmpty`, `BodyTooLong`, `Capped`, M-10 at the
    /// counter limit and at LIMIT, `EpochLimit` (R7-12), with nothing changed;
    /// `Reject(M08)` when the commit fails (the store is stopped), `Store(e)`
    /// when the store refused without writing; in each case `encode_state()`
    /// is unchanged.
    pub fn send_message<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        body: &[u8],
        monotonic_ms: u64,
        audit: &mut dyn Audit,
        rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Released, CoreError> {
        if let Err(error) = self.send_check(body) {
            if error == CoreError::Capability(CapsFailure::K09) {
                self.note_gated_send(monotonic_ms);
            }
            return Err(error);
        }
        self.tick(monotonic_ms);
        // R7-C8: in a full session the body travels as a user message (§7.8.1).
        let wrapped = self.is_full().then(|| Self::user_message(body));
        let body = wrapped.as_ref().map_or(body, |wrapped| wrapped.as_slice());
        let mut undo = self.undo_point()?;
        // M5-WIRE: a user body counts toward the rekey's DUE and REFILL
        // (draft §8), in this send's commit.
        let counts = self.state.hot.counters.braid;
        if self.is_full() {
            self.note_user_frame();
        }
        let result = self.send_staged::<M, E>(store, body, audit, rng, &mut undo);
        match &result {
            Err(_) => self.roll_back(undo),
            // Nothing was sealed or committed (R7-33): nothing counted.
            Ok(released) if released.frames.is_empty() => self.state.hot.counters.braid = counts,
            Ok(_) => {}
        }
        // A proposal computed an ahead chain: its window is live now (G12).
        self.ensure_window();
        result
    }

    /// One mailbox control message (internet-slice draft §1.1): `0x02 ||
    /// content` through the §9.2 SEND row, like a capability statement, with
    /// the RESYNC the block-start rules call for, all released after the one
    /// commit. A message frame for the send cap. Not held behind the
    /// exchange gate, nor behind the gate after a boot (both refuse user
    /// sends only).
    ///
    /// # Errors
    /// `Halted`, `Pending`, K-10, `BodyEmpty`, `BodyTooLong`, `Capped`, M-10
    /// at the counter limit and at LIMIT, `EpochLimit`, with nothing
    /// changed; then as [`Session::send_message`].
    pub(crate) fn send_control_message<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        content: &[u8],
        monotonic_ms: u64,
        audit: &mut dyn Audit,
        rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Released, CoreError> {
        if self.refuses_all() {
            return Err(CoreError::Halted);
        }
        if self.status == SessionStatus::Pending {
            return Err(CoreError::Pending);
        }
        self.control_send_check(content)?;
        let framed = content
            .len()
            .saturating_add(1 + FRAME_OVERHEAD + DATA_RK_FIXED);
        if framed > self.profile.max_frame {
            return Err(CoreError::BodyTooLong);
        }
        self.message_gate_check()?;
        self.tick(monotonic_ms);
        let mut body = zeroize::Zeroizing::new(Vec::with_capacity(content.len().saturating_add(1)));
        body.push(crate::caps::APP_MAILBOX);
        body.extend_from_slice(content);
        let mut undo = self.undo_point()?;
        let result = self.send_staged::<M, E>(store, &body, audit, rng, &mut undo);
        if result.is_err() {
            self.roll_back(undo);
        }
        self.ensure_window();
        result
    }

    /// One contacts message (contacts draft §7.8.1 change, P2S-1): `body`,
    /// type byte first (0x03 or 0x04), through the §9.2 SEND row as a mailbox
    /// control message goes, with the RESYNC the block-start rules call for,
    /// all released after the one commit. Not held by the exchange gate.
    ///
    /// # Errors
    /// `Halted`, `Pending`, K-10 (no contacts layer, or not a full session),
    /// `BodyEmpty`, K-07 (another type), `BodyTooLong`, `Capped`, M-10 at the
    /// counter limit and at LIMIT, `EpochLimit`, with nothing changed; then
    /// as [`Session::send_message`].
    pub(crate) fn send_contact_message<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        body: &[u8],
        monotonic_ms: u64,
        audit: &mut dyn Audit,
        rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Released, CoreError> {
        if self.refuses_all() {
            return Err(CoreError::Halted);
        }
        if self.status == SessionStatus::Pending {
            return Err(CoreError::Pending);
        }
        if !self.is_full() || !self.contacts_on() {
            return Err(CoreError::Capability(CapsFailure::K10));
        }
        match body.first() {
            None => return Err(CoreError::BodyEmpty),
            Some(&crate::caps::APP_INTRODUCTION | &crate::caps::APP_GROUP_KEY) => {}
            Some(_) => return Err(CoreError::Capability(CapsFailure::K07)),
        }
        let framed = body.len().saturating_add(FRAME_OVERHEAD + DATA_RK_FIXED);
        if body.len().saturating_sub(1) > self.caps_limits().max_user_body
            || framed > self.profile.max_frame
        {
            return Err(CoreError::BodyTooLong);
        }
        self.message_gate_check()?;
        self.tick(monotonic_ms);
        let mut undo = self.undo_point()?;
        let result = self.send_staged::<M, E>(store, body, audit, rng, &mut undo);
        if result.is_err() {
            self.roll_back(undo);
        }
        self.ensure_window();
        result
    }

    /// The counter limit and the send cap of a message frame (G2; R7-12).
    fn message_gate_check(&self) -> Result<(), CoreError> {
        match resync::gate(
            &Self::params(),
            &self.send_view(),
            &self.state.hot.send_resync,
        ) {
            // R7-12: a turn holder at c = 2^32 - 1 gets `EpochLimit` from the
            // ratchet, also when no entry is left.
            MessageGate::Spent if self.at_epoch_limit() => Ok(()),
            MessageGate::Spent => Err(CoreError::Reject(FailureId::M10)),
            MessageGate::Capped => Err(CoreError::Capped),
            MessageGate::Open | MessageGate::Limit => Ok(()),
        }
    }

    /// Steps 4 to 7 of 1.7, on the state in place: the ratchet's SEND row,
    /// the block-start RESYNC, the message frame, then the one commit.
    pub(super) fn send_staged<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        body: &[u8],
        audit: &mut dyn Audit,
        rng: Option<&mut CheckedEntropy<E>>,
        undo: &mut Undo,
    ) -> Result<Released, CoreError> {
        let wants = audit.wants_digests();
        let mut frames = Vec::new();
        let mut events = Vec::new();
        let (seal, notice) = match self.ratchet_send(rng, Some(undo))? {
            SendPlan::Frame { seal, notice } => (seal, notice),
            SendPlan::Nothing(error) => {
                return Ok(Released {
                    notices: alloc::vec![Notice::ShowError(error)],
                    ..Released::default()
                });
            }
        };
        if self.at_block_start() {
            let owed = self.with_capped_bit(self.block_start_rules());
            match self.decide_now(owed, DecisionPoint::BlockStart) {
                ResyncDecision::Fresh {
                    block,
                    capped,
                    report,
                    rules,
                } => {
                    let (frame, event) = self.seal_resync(block, capped, report, rules, wants)?;
                    frames.push(frame);
                    events.extend(event);
                }
                ResyncDecision::Retransmit | ResyncDecision::Nothing => self.entered_unannounced(),
            }
        }
        let frame = self.seal_message(&seal, body, wants, &mut events, |session, block| {
            // §7.3 step 2: the lease is raised before the block is derived
            // and is written by the one commit below (I3).
            session.state.hot.send.raise_lease(block.saturating_add(1));
            Ok(())
        })?;
        self.note_message_sealed();
        frames.push(frame);
        let mut staged = self.stage_hot(frames, events, false)?;
        staged.release.notices.extend(notice.map(Notice::ShowError));
        self.commit_and_release::<M, E>(store, staged, None, FailureId::M08, audit)
    }

    /// A message frame was sealed under an entry of the sending chain: m = 1
    /// (G1) and one more for cadence (a) (R7-25).
    pub(super) fn note_message_sealed(&mut self) {
        let hot = &mut self.state.hot;
        let sealed = resync::message_sealed(&hot.send_resync);
        place::put_send_resync(&mut hot.send_resync, sealed);
        hot.counters.cadence_a = hot.counters.cadence_a.saturating_add(1);
    }

    /// G6 item 2: a decision serves rule (g) when it is a fresh RESYNC, or F
    /// while capped or at (a, 0) with F current.
    pub(super) fn serves_rule_g(&self, decision: &ResyncDecision) -> bool {
        match decision {
            ResyncDecision::Fresh { .. } => true,
            ResyncDecision::Retransmit => self.capped_now() || self.at_announced(),
            ResyncDecision::Nothing => false,
        }
    }

    /// Rule (g) waits for the next block start (G6 item 2).
    pub(super) fn rule_g_pending(&mut self) {
        self.sync.rule_g_owed = 1;
        self.sync.rule_g_block = Some(self.state.hot.send.position().1);
    }
}
