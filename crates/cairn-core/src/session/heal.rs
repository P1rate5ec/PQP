//! M5-WIRE: the C1a post-quantum rekey (draft
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md`) in the session. AI-written
//! (2026-11-30), no human review, no security claim.
//!
//! `crate::rekey` decides and is pure; this file reads the stored record into
//! it, applies its step in place for the caller's single commit, and seals
//! the CHUNK and ACK frames it asks for under the current sending chain
//! (draft §11: they are message-chain frames). Every row that changes the
//! record commits it in the same commit as the frame it produces, before
//! that frame is released (§8, §11 "Commit before release").
//!
//! Events: DUE (200 user-body frames since this party's last completed epoch,
//! or `request_healing`), REFILL (200 user-body frames since the allowance
//! ran out), SLOT (offered by `poll` at the profile's chunk pace while a
//! message-chain frame may be sealed), CHUNK and ACK (`session/receive.rs`),
//! PROPOSE and PEER_ABSORB (`session/ratchet.rs`, when the classical
//! ratchet pops the key).

use alloc::vec::Vec;
use cairn_primitives::{CheckedEntropy, Entropy, SecretBytes};
use cairn_store::{Medium, SessionStatus, Store};
use zeroize::Zeroizing;

use super::ratchet::Seal;
use super::{place, Notice, Released, Session, ShowError};
use crate::audit::{Audit, AuditEvent};
use crate::error::{CoreError, FailureId, HaltCause, RuledFailure};
use crate::frame::FrameType;
use crate::ratchet::AbsorbQueue;
use crate::rekey::{self, Effect, Event, Fail, Params, Phase, RekeyError, Step};
use crate::resync::{self, DecisionPoint, MessageGate, ResyncDecision};

/// v0.3 §10.5 and draft §8: user-body frames that make DUE, and REFILL.
pub(super) const CADENCE: u16 = 200;

const S02: CoreError = CoreError::Reject(FailureId::S02);

/// The §13 id of a rejecting rekey row.
pub(super) fn fail_id(fail: Fail) -> FailureId {
    match fail {
        Fail::B02 => FailureId::B02,
        Fail::B03 => FailureId::B03,
        Fail::B04 => FailureId::B04,
        Fail::B05 => FailureId::B05,
        Fail::R02 => FailureId::R02,
        Fail::C01 => FailureId::C01,
        Fail::C02 => FailureId::C02,
        Fail::C03 => FailureId::C03,
        Fail::C04 => FailureId::C04,
        Fail::C05 => FailureId::C05,
        Fail::C06 => FailureId::C06,
        Fail::C07 => FailureId::C07,
        Fail::C08 => FailureId::C08,
        Fail::S02 => FailureId::S02,
        Fail::B01 | Fail::B06 | Fail::R05 => FailureId::B01,
    }
}

/// The session halt of a halting rekey row (draft §10 "Halt"): the whole
/// session halts, as v0.3's Braid halts did.
pub(super) fn halt_cause(effects: &[Effect]) -> Option<HaltCause> {
    effects.iter().find_map(|effect| match effect {
        Effect::Halt(Fail::B06) => Some(HaltCause::Ruled(RuledFailure::B06)),
        Effect::Halt(Fail::R05) => Some(HaltCause::Ruled(RuledFailure::R05)),
        Effect::Halt(fail) => Some(HaltCause::Table(fail_id(*fail))),
        _ => None,
    })
}

impl Session {
    /// Draft §12 parameters of this session's profile.
    pub(super) fn rekey_params(&self) -> Params {
        rekey::params_for(&self.profile)
    }

    /// The rekey's row for `event` on the stored record. Pure. `Ok(None)`
    /// for a legacy session, which has no rekey.
    pub(super) fn rekey_event<E: Entropy>(
        &self,
        event: Event<'_>,
        rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Option<Step>, RekeyError> {
        let Some(record) = self.state.cold.braid.as_ref() else {
            return Ok(None);
        };
        record.on_event(&self.rekey_params(), event, rng).map(Some)
    }

    /// The absorb queue as the classical ratchet sees it: the keys the R7-16
    /// conformance hook placed, then the rekey's one key (capacity one, draft
    /// §9). Copies, wiped when dropped.
    pub(super) fn absorb_view(&self) -> Result<AbsorbQueue, CoreError> {
        let cold = &self.state.cold;
        let mut view = AbsorbQueue::new();
        for queued in cold.queue.slots.iter().flatten() {
            let key = SecretBytes::new(*queued.key.expose());
            view.push(queued.epoch, key, queued.confirmed)
                .map_err(|_| S02)?;
        }
        if let Some((epoch, confirmed, key)) = cold.braid.as_ref().and_then(|r| r.queued_copy()) {
            view.push(epoch, key, confirmed).map_err(|_| S02)?;
        }
        Ok(view)
    }

    /// Keys in [`Session::absorb_view`].
    pub(super) fn absorb_len(&self) -> usize {
        let cold = &self.state.cold;
        let rekey = cold.braid.as_ref().and_then(|r| r.queued()).is_some();
        cold.queue.len() + usize::from(rekey)
    }

    /// The ratchet absorbed the rekey's key: T10 when this party proposes,
    /// else T8 or T9. The ratchet used its copy; the popped key is wiped
    /// here. The caller already kept the cold record for its undo. `E` is
    /// the node's entropy type, named only so the row has one: this event
    /// draws nothing and is given no entropy (T7: no second `Entropy` impl).
    pub(super) fn pop_rekey_key<E: Entropy>(&mut self, proposes: bool) -> Result<(), CoreError> {
        let event = if proposes {
            Event::Propose
        } else {
            Event::PeerAbsorb
        };
        let step = self
            .rekey_event::<E>(event, None)
            .map_err(|_| CoreError::Reject(FailureId::R02))?
            .ok_or(CoreError::Reject(FailureId::R02))?;
        // The ratchet's view held the key, so a pop cannot halt here; if it
        // would, nothing is applied and the caller puts the state back.
        if step.absorbed.is_none() || halt_cause(&step.effects).is_some() {
            return Err(CoreError::Reject(FailureId::R02));
        }
        self.apply_rekey_step(step);
        Ok(())
    }

    /// `step.next` in place of the stored record (the caller commits it);
    /// an epoch completed resets the DUE and REFILL counts. Returns the
    /// effects.
    pub(super) fn apply_rekey_step(&mut self, step: Step) -> Vec<Effect> {
        let Step {
            next,
            effects,
            absorbed,
        } = step;
        drop(absorbed);
        place::put(&mut self.state.cold.braid, Some(next));
        self.cold_dirty = true;
        if effects
            .iter()
            .any(|effect| matches!(effect, Effect::EpochAdvanced { .. }))
        {
            let counts = &mut self.state.hot.counters.braid;
            counts.user_frames = 0;
            counts.refill_user_frames = 0;
        }
        effects
    }

    /// A user body is about to be sealed (draft §8 DUE and REFILL counts).
    pub(super) fn note_user_frame(&mut self) {
        let p = self.rekey_params();
        let spent = self
            .state
            .cold
            .braid
            .as_ref()
            .is_some_and(|r| match r.phase() {
                Phase::EkSending => r.allowance_used() >= p.allowance_sender,
                Phase::CtSending => r.allowance_used() >= p.allowance_receiver,
                _ => false,
            });
        let counts = &mut self.state.hot.counters.braid;
        counts.user_frames = counts.user_frames.saturating_add(1);
        if spent {
            counts.refill_user_frames = counts.refill_user_frames.saturating_add(1);
        }
    }

    /// Draft §11 "Resync and the boot gate": a CHUNK or ACK is a
    /// message-chain frame, sealed only while one may be: Paired, not
    /// halted, the boot acknowledged (D-BOOT), the send gate open.
    pub(super) fn may_seal_rekey(&self) -> bool {
        self.is_full()
            && !self.refuses_all()
            && self.status == SessionStatus::Paired
            && !self.boot_owed()
            && matches!(
                resync::gate(
                    &Self::params(),
                    &self.send_view(),
                    &self.state.hot.send_resync
                ),
                MessageGate::Open
            )
    }

    /// Seal `plain` as a CHUNK or ACK under the next message entry, after the
    /// block-start RESYNC it needs (§7.6), as `send_staged` does for a body.
    fn seal_rekey_frame(
        &mut self,
        ty: FrameType,
        plain: &[u8],
        wants: bool,
        frames: &mut Vec<Vec<u8>>,
        events: &mut Vec<AuditEvent>,
    ) -> Result<(), CoreError> {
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
        let frame = self.seal_message(
            &Seal::Control(ty),
            plain,
            wants,
            events,
            |session, block| {
                session.state.hot.send.raise_lease(block.saturating_add(1));
                Ok(())
            },
        )?;
        self.note_message_sealed();
        frames.push(frame);
        Ok(())
    }

    /// Apply `step`, seal what it sends, and commit it all at once. On any
    /// failure the state is put back and nothing is released.
    fn commit_rekey<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        step: Step,
        audit: &mut dyn Audit,
    ) -> Result<Vec<Vec<u8>>, CoreError> {
        let mut undo = self.undo_point()?;
        undo.save_cold(&self.state.cold)?;
        let result = self.commit_rekey_inner::<M, E>(store, step, audit);
        if result.is_err() {
            self.roll_back(undo);
        }
        result
    }

    fn commit_rekey_inner<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        step: Step,
        audit: &mut dyn Audit,
    ) -> Result<Vec<Vec<u8>>, CoreError> {
        let wants = audit.wants_digests();
        let effects = self.apply_rekey_step(step);
        let mut frames = Vec::new();
        let mut events = Vec::new();
        for effect in &effects {
            match effect {
                Effect::SendChunk(plain) => {
                    self.seal_rekey_frame(FrameType::Chunk, plain, wants, &mut frames, &mut events)?
                }
                Effect::SendAck(plain) => {
                    self.seal_rekey_frame(FrameType::Ack, plain, wants, &mut frames, &mut events)?
                }
                _ => {}
            }
        }
        let staged = self.stage_hot(frames, events, false)?;
        let released =
            self.commit_and_release::<M, E>(store, staged, None, FailureId::M08, audit)?;
        Ok(released.frames)
    }

    /// A halting rekey row: the record goes Halted and the session halts in
    /// one commit, before anything else (draft §10 "Halt").
    fn halt_rekey<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        step: Step,
        cause: HaltCause,
        audit: &mut dyn Audit,
    ) -> CoreError {
        let Ok(mut undo) = self.undo_point() else {
            return S02;
        };
        if let Err(error) = undo.save_cold(&self.state.cold) {
            return error;
        }
        drop(self.apply_rekey_step(step));
        self.state.hot.counters.halted = true;
        let result = self
            .stage_hot(Vec::new(), Vec::new(), true)
            .and_then(|staged| {
                self.commit_and_release::<M, E>(store, staged, None, FailureId::M08, audit)
            });
        match result {
            Ok(_) => {
                self.status = SessionStatus::Halted;
                CoreError::HaltedBy(cause)
            }
            Err(error) => {
                self.roll_back(undo);
                error
            }
        }
    }

    /// One locally driven event (DUE, REFILL, SLOT): its frames, or nothing.
    /// A row that changes no stored byte and sends nothing commits nothing.
    fn drive_rekey<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        event: Event<'_>,
        rng: Option<&mut CheckedEntropy<E>>,
        audit: &mut dyn Audit,
        released: &mut Released,
        shown: ShowError,
    ) -> Result<bool, CoreError> {
        let step = match self.rekey_event(event, rng) {
            Ok(Some(step)) => step,
            Ok(None) => return Ok(false),
            Err(RekeyError::Halted(_)) => return Err(CoreError::Halted),
            Err(RekeyError::Reject(fail)) => return Err(CoreError::Reject(fail_id(fail))),
            Err(RekeyError::Internal) => return Err(S02),
        };
        if let Some(cause) = halt_cause(&step.effects) {
            return Err(self.halt_rekey::<M, E>(store, step, cause, audit));
        }
        if step
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::ShowError))
        {
            released.notices.push(Notice::ShowError(shown));
            return Ok(false);
        }
        let sends = step
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::SendChunk(_) | Effect::SendAck(_)));
        let changed = match self.state.cold.braid.as_ref() {
            Some(record) => Zeroizing::new(record.encode()) != Zeroizing::new(step.next.encode()),
            None => true,
        };
        if !sends && !changed {
            return Ok(false);
        }
        let frames = self.commit_rekey::<M, E>(store, step, audit)?;
        let sent = !frames.is_empty();
        released.frames.extend(frames);
        Ok(sent || changed)
    }

    /// Draft §8 T13 (council round 2; AI-written, no human review):
    /// `periods` whole DUE periods of this party's user frames have passed
    /// since its epoch last advanced (the stored count is reset by
    /// `apply_rekey_step`). The rekey decides; a stall becomes a notice.
    /// Nothing is drawn, sealed or committed, and a refusal shows nothing.
    fn note_overdue<E: Entropy>(&mut self, periods: u16, released: &mut Released) {
        let seen = core::mem::replace(&mut self.stall_seen, periods);
        if periods == seen {
            return;
        }
        let event = Event::Overdue { periods, seen };
        if let Ok(Some(step)) = self.rekey_event::<E>(event, None) {
            if step
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::HealingStalled))
            {
                released.notices.push(Notice::HealingStalled);
            }
        }
    }

    /// `poll`'s rekey work (M5-WIRE): DUE, then REFILL, then one SLOT at the
    /// profile's chunk pace (§12 `chunk_gap_ms`) while a message-chain frame
    /// may be sealed.
    ///
    /// # Errors
    /// `HaltedBy` after the commit of a halting row; `Reject(M08)` or
    /// `Store(e)` when a commit fails, with the state put back.
    pub(crate) fn poll_rekey<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        audit: &mut dyn Audit,
        mut rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Released, CoreError> {
        let mut released = Released::default();
        if !self.is_full() || self.refuses_all() || self.status != SessionStatus::Paired {
            return Ok(released);
        }
        let Some(phase) = self.state.cold.braid.as_ref().map(|r| r.phase()) else {
            return Ok(released);
        };
        let counts = self.state.hot.counters.braid;
        self.note_overdue::<E>(counts.user_frames / CADENCE, &mut released);
        if phase == Phase::Idle && (self.heal_requested || counts.user_frames >= CADENCE) {
            let moved = self.drive_rekey::<M, E>(
                store,
                Event::Due,
                rng.as_deref_mut(),
                audit,
                &mut released,
                ShowError::BraidDueRngFailed,
            )?;
            if moved {
                self.heal_requested = false;
            }
        }
        if counts.refill_user_frames >= CADENCE {
            self.state.hot.counters.braid.refill_user_frames = 0;
            let moved = self.drive_rekey::<M, E>(
                store,
                Event::Refill,
                None,
                audit,
                &mut released,
                ShowError::BraidSlotRngFailed,
            );
            if !matches!(moved, Ok(true)) {
                self.state.hot.counters.braid.refill_user_frames = counts.refill_user_frames;
            }
            moved?;
        }
        let phase = self.state.cold.braid.as_ref().map(|r| r.phase());
        let slot_phase = matches!(
            phase,
            Some(Phase::EkSending | Phase::CtSending | Phase::EkReceived)
        );
        let gap = u64::from(self.profile.chunk_gap_ms);
        let paced = self
            .last_chunk_ms
            .is_none_or(|last| self.now_ms < last || self.now_ms.saturating_sub(last) >= gap);
        if slot_phase && paced && self.may_seal_rekey() {
            let before = released.frames.len();
            self.drive_rekey::<M, E>(
                store,
                Event::Slot,
                rng,
                audit,
                &mut released,
                ShowError::BraidSlotRngFailed,
            )?;
            if released.frames.len() > before {
                self.last_chunk_ms = Some(self.now_ms);
            }
        }
        Ok(released)
    }

    /// After a receipt commit: the ACK a CHUNK made this party owe (T4, or
    /// a Late CT chunk re-sending the stored CONF), sealed in an emission
    /// commit of its own when a message-chain frame may be sealed. Otherwise
    /// (or when that commit fails) it is not sent: the stored state already
    /// holds it, and the peer's next CT chunk asks again (draft §11).
    pub(super) fn emit_rekey_ack<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        ack: &[u8],
        audit: &mut dyn Audit,
        released: &mut Released,
    ) {
        if !self.may_seal_rekey() {
            return;
        }
        let Ok(undo) = self.undo_point() else {
            return;
        };
        let wants = audit.wants_digests();
        let mut frames = Vec::new();
        let mut events = Vec::new();
        let result = self
            .seal_rekey_frame(FrameType::Ack, ack, wants, &mut frames, &mut events)
            .and_then(|()| self.stage_hot(frames, events, false))
            .and_then(|staged| {
                self.commit_and_release::<M, E>(store, staged, None, FailureId::M08, audit)
            });
        match result {
            Ok(done) => released.frames.extend(done.frames),
            Err(error) => {
                self.roll_back(undo);
                if error == CoreError::Reject(FailureId::M08) {
                    released
                        .notices
                        .push(Notice::ShowError(ShowError::CommitFailed));
                }
            }
        }
    }
}
