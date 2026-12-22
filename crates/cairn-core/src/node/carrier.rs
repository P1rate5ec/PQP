//! Traffic of a [`Node`]: frames from the carrier (§7.4), sends (§7.3) and
//! time (§7.6, Q-3). Each call maps to one call of each session it concerns.

use alloc::vec::Vec;
use cairn_primitives::Entropy;
use cairn_store::{Medium, SessionStatus, MAX_SESSIONS};

use super::{Disposition, Node, Output, Outputs, Status};
use crate::audit::AuditEvent;
use crate::caps::CapsFailure;
use crate::error::{CoreError, FailureId};
use crate::frame::{FrameType, FRAME_OVERHEAD, MAX_CANDIDATES};
use crate::session::{Notice, Reached, Released, Session};
use crate::Fingerprint;

/// Whether `gap` has passed since `last`. A timer that went back counts as
/// passed: it restarts the interval, so it never blocks longer than `gap`.
/// Rate only, never a security decision (§7.6).
fn gap_passed(now: u64, last: Option<u64>, gap: u64) -> bool {
    last.is_none_or(|last| now < last || now >= last.saturating_add(gap))
}

impl<M: Medium, E: Entropy> Node<M, E> {
    /// No pairing runs in a build without the `pairing` feature.
    #[cfg(not(feature = "pairing"))]
    #[allow(clippy::unused_self)]
    fn pairing_runs(&self) -> bool {
        false
    }

    /// One frame from the carrier (§7.4). The tag is looked up once in the
    /// union of every served session's held tags; a frame no session holds
    /// costs no AEAD trial. The sessions that hold it are tried in table
    /// order and share the four trials of step 4. A body is output only after
    /// its commit. A Pending session that accepts a frame is promoted, and
    /// the node then commits the table (Q-5) before a reply is released.
    ///
    /// CHUNK and ACK frames belong to the Braid, which is not built (M5): they
    /// cost the one lookup event and are dropped. No trial runs, no entry is
    /// consumed, nothing is written, delivered or sent.
    pub fn on_carrier(&mut self, frame: &[u8]) -> Vec<Output> {
        self.carried(frame).0.into_vec()
    }

    /// [`Node::on_carrier`] and what the node did with the frame (draft
    /// §1.3): the outputs are the same, byte for byte, and the disposition is
    /// one of [`Disposition`], taken from the path the frame took and from
    /// what its receipt commit did, never from the outputs.
    ///
    /// `NotCommitted` is reported whenever the receipt commit did not return
    /// `Ok`, including a failure at its last step (the destruction of the old
    /// key slot), after which the new state may already be durable and the
    /// entry consumed. That asymmetry is accepted: it is the safe direction
    /// (the cell is kept, and a later fetch finds no tag).
    pub fn on_carrier_with_disposition(&mut self, frame: &[u8]) -> (Vec<Output>, Disposition) {
        let (outputs, disposition) = self.carried(frame);
        (outputs.into_vec(), disposition)
    }

    /// [`Node::on_carrier_with_disposition`], its outputs still held for the
    /// call that asked.
    pub(super) fn carried(&mut self, frame: &[u8]) -> (Outputs, Disposition) {
        let mut outputs = Outputs::new();
        if frame.len() > self.config.profile.max_frame {
            let held = self.oversize(frame, &mut outputs);
            let disposition = if held {
                Disposition::Kept
            } else {
                Disposition::NoTag
            };
            return (outputs, disposition);
        }
        // §7.4 steps 1 and 2 (M-01, M-02), before the tag table.
        if frame.len() < FRAME_OVERHEAD {
            return (outputs, Disposition::NoTag);
        }
        let Some(ty) = frame.first().copied().and_then(FrameType::from_code) else {
            return (outputs, Disposition::NoTag);
        };
        // Step 3 (M-03).
        self.audit.event(AuditEvent::TagLookup);
        // M5-WIRE: CHUNK and ACK are tried like every other type; the
        // session hands them to the C1a rekey after they opened.
        let _ = ty;
        let Some(Ok(tag)) = frame.get(1..5).map(<[u8; 4]>::try_from) else {
            return (outputs, Disposition::NoTag);
        };
        let matched: Vec<usize> = (0..MAX_SESSIONS)
            .filter(|index| {
                self.session(*index)
                    .is_some_and(|session| session.holds_tag(tag))
            })
            .collect();
        let mut budget = MAX_CANDIDATES;
        let mut disposition = Disposition::NoTag;
        for index in matched {
            if budget == 0 {
                break;
            }
            let Some(session) = self
                .rows
                .get_mut(index)
                .and_then(|row| row.session.as_mut())
            else {
                continue;
            };
            let peer = session.peer();
            // R7-C11 H-05 (draft §8.6.5), after the tag lookup and K-04: a
            // session holding an unmarked body is not tried for the frame;
            // nothing of it changes. Other sessions holding the tag are tried
            // as usual; `Kept` if none takes it.
            if session.holds_unmarked() {
                if session.note_unkept() {
                    outputs.shown(peer, Status::Unkept);
                }
                disposition = Disposition::Kept;
                continue;
            }
            session.tick(self.now_ms);
            let (result, reached) =
                session.on_frame_traced::<M, E>(&mut self.store, frame, &mut *self.audit, budget);
            match result {
                Ok(shared) => {
                    budget = budget.saturating_sub(shared.trials);
                    if shared.trials > 0 {
                        // An entry was tried and none opened (M-04), unless a
                        // later session accepts.
                        disposition = Disposition::Kept;
                    }
                    let Some(released) = shared.released else {
                        continue;
                    };
                    disposition = Disposition::Accepted;
                    if shared.held {
                        // Draft §8.6.3 item 2: after the receipt commit that
                        // holds it, in the place of `Deliver`.
                        if let Some(session) = self.session(index) {
                            super::inbox::push_held(&mut outputs, usize::MAX, session);
                        }
                    }
                    // Internet-slice draft §1.1: after the receipt commit,
                    // for the mailbox layer; never an output, never a user
                    // body.
                    // P2S-1: the same for the contacts layer, type byte
                    // included.
                    if let Some(content) = shared.contact {
                        if self.contact_msgs.len() >= super::MAX_HELD_CONTROLS {
                            self.contact_msgs.pop_front();
                        }
                        self.contact_msgs.push_back((
                            peer,
                            zeroize::Zeroizing::new(content.as_bytes().to_vec()),
                        ));
                    }
                    if let Some(content) = shared.control {
                        if self.controls.len() >= super::MAX_HELD_CONTROLS {
                            self.controls.pop_front();
                        }
                        self.controls.push_back((
                            peer,
                            zeroize::Zeroizing::new(content.as_bytes().to_vec()),
                        ));
                    }
                    self.accepted(index, peer, released, &mut outputs);
                    if shared.not_held_shown {
                        outputs.shown(peer, Status::NotHeld);
                    }
                }
                // M-09, or a store already stopped: nothing was released.
                Err(CoreError::Reject(FailureId::M09) | CoreError::Store(_)) => {
                    disposition = Self::after_error(reached);
                    outputs.shown(peer, Status::StoreError);
                }
                // R7-C8: an authentic body dropped by a capability row is
                // shown, never answered on air (draft §7.8.6).
                Err(CoreError::Capability(row)) => {
                    disposition = Self::after_error(reached);
                    outputs.shown(peer, Status::Capability(row));
                }
                // Authentic and dropped (M-05 to M-07), or halted by it.
                Err(_) => disposition = Self::after_error(reached),
            }
            self.show_caps(index, peer, &mut outputs);
            self.report_halt(index, peer, &mut outputs);
            break;
        }
        (outputs, disposition)
    }

    /// The disposition of a call a session ended with an error, from how far
    /// its receipt commit got: returned (`Accepted`: the row erased the entry
    /// and committed, or the commit that stored a halt), tried and not
    /// returned (`NotCommitted`), or never tried (`Kept`: refused before any
    /// commit, rolled back).
    fn after_error(reached: Reached) -> Disposition {
        match reached {
            Reached::Done => Disposition::Accepted,
            Reached::Tried => Disposition::NotCommitted,
            Reached::Untried => Disposition::Kept,
        }
    }

    /// R7-C8 K-04 (draft §7.8.6): a frame longer than this side's own
    /// max_frame under a tag a served session holds is refused before any
    /// AEAD trial, counted and shown once until a frame of that session is
    /// accepted. No entry is used and nothing is written. Not authenticated.
    /// With no held tag it stays silent (M-03). `true` when a session holds
    /// the tag.
    fn oversize(&mut self, frame: &[u8], outputs: &mut Outputs) -> bool {
        let Some(Ok(tag)) = frame.get(1..5).map(<[u8; 4]>::try_from) else {
            return false;
        };
        let held = (0..MAX_SESSIONS).find(|index| {
            self.session(*index)
                .is_some_and(|session| session.holds_tag(tag))
        });
        let Some(session) = held
            .and_then(|index| self.rows.get_mut(index))
            .and_then(|row| row.session.as_mut())
        else {
            return false;
        };
        let peer = session.peer();
        if session.note_oversize() {
            outputs.shown(peer, Status::Capability(CapsFailure::K04));
        }
        true
    }

    /// A capability row the session asks to show for `peer` (K-06, K-08).
    fn show_caps(&mut self, index: usize, peer: Fingerprint, outputs: &mut Outputs) {
        let row = self
            .rows
            .get_mut(index)
            .and_then(|row| row.session.as_mut())
            .and_then(Session::take_caps_shown);
        if let Some(row) = row {
            outputs.shown(peer, Status::Capability(row));
        }
    }

    /// What an accepted frame releases, in order: the body, the promotion, the
    /// notices, then the reply frames.
    fn accepted(
        &mut self,
        index: usize,
        peer: Fingerprint,
        released: Released,
        outputs: &mut Outputs,
    ) {
        let Released {
            frames,
            deliver,
            notices,
        } = released;
        if let Some(body) = deliver {
            outputs.deliver(peer, body.as_bytes().to_vec());
        }
        let mut may_send = true;
        for notice in notices {
            if notice != Notice::PromoteToPaired {
                self.show(peer, notice, outputs);
                continue;
            }
            // While the table still says Pending the reply is withheld (a lost
            // RESYNC): a Pending session sends no frame.
            if self.finish_promotion(index).is_err() {
                may_send = false;
                outputs.shown(peer, Status::StoreError);
            }
            self.show_promotion(index, peer, outputs);
        }
        if may_send {
            self.release(index, peer, frames, outputs);
        }
    }

    /// Q-5: the table commit that follows a session's own promotion. Nothing to
    /// do when the table agrees with the session. A session whose table commit
    /// failed sends nothing until a later call's commit succeeds. What the
    /// promotion shows is owed from then on ([`Self::show_promotion`]): the
    /// call that committed it may still fail for a reason of its own. So is
    /// the `InboxDiscarded` of a peer's other row it removed (R7-C11 O-6,
    /// review finding O6-R2-1).
    fn finish_promotion(&mut self, index: usize) -> Result<(), CoreError> {
        let listed = self.entry(index).map(|(_, status)| status);
        let session = self.session(index).map(Session::status);
        if listed != Some(SessionStatus::Pending) || session != Some(SessionStatus::Paired) {
            return Ok(());
        }
        self.promote(index)?;
        if let Some(row) = self.rows.get_mut(index) {
            row.promotion_owed = true;
            row.result_owed = true;
        }
        Ok(())
    }

    /// The status Paired and the RESULT paired to R's phone (§6.4 Session
    /// status), each once, after the table commit of the promotion. Gone with
    /// the row when the session is deleted or replaced. The RESULT is dropped,
    /// not held, while a pairing runs, as at PAIR_START and when a later
    /// pairing saves a session (M7FR-1, `Node::forget_owed_results`; ruling of
    /// 2026-11-26, item 1): it names no peer, and R's phone takes it for the
    /// answer to the ceremony in hand (lines 424, 428). Before Paired, every
    /// `InboxDiscarded` owed the peer (R7-C11 O-6, O6-R2-1, O6-R3-1): taken
    /// from the node's owed list as it is output, so no path shows one twice.
    fn show_promotion(&mut self, index: usize, peer: Fingerprint, outputs: &mut Outputs) {
        let dropped = self.pairing_runs();
        if self.rows.get(index).is_none() {
            return;
        }
        // R7-C11 O-6: each removed unmarked body, once, before Paired, over
        // wiped stack as every inbox status is.
        self.show_owed_discards(Some(peer), outputs);
        let Some(row) = self.rows.get_mut(index) else {
            return;
        };
        if core::mem::take(&mut row.promotion_owed) {
            outputs.shown(peer, Status::Paired);
        }
        let result = core::mem::take(&mut row.result_owed) && !dropped;
        #[cfg(feature = "pairing")]
        if result {
            outputs.controller(
                crate::controller::ControllerMsg::Result(crate::controller::PairResult::Paired)
                    .encode(),
            );
        }
        // No controller link without the `pairing` feature.
        #[cfg(not(feature = "pairing"))]
        let _ = result;
    }

    /// Frames of row `index`, each already committed. A boot RESYNC still held
    /// for the row goes first (§7.6 rule (a): "before any other frame").
    fn release(
        &mut self,
        index: usize,
        peer: Fingerprint,
        frames: Vec<Vec<u8>>,
        outputs: &mut Outputs,
    ) {
        if frames.is_empty() {
            return;
        }
        while let Some(at) = self.held.iter().position(|held| held.index == index) {
            if let Some(held) = self.held.remove(at) {
                outputs.carrier(held.peer, held.frame);
            }
        }
        for frame in frames {
            outputs.carrier(peer, frame);
        }
        self.note_frame(index);
    }

    fn note_frame(&mut self, index: usize) {
        if let Some(row) = self.rows.get_mut(index) {
            row.last_frame_ms = Some(self.now_ms);
        }
    }

    /// The next held boot RESYNC (Q-3). One of a session that halted since it
    /// was sealed is dropped (line 894: no frame is sent).
    pub(super) fn release_next_held(&mut self, outputs: &mut Outputs) {
        while let Some(held) = self.held.pop_front() {
            if self.session(held.index).is_none_or(Session::halted) {
                continue;
            }
            self.note_frame(held.index);
            outputs.carrier(held.peer, held.frame);
            return;
        }
    }

    /// Send `body` to `peer` (§7.3, §9.2): the ratchet's SEND row, the RESYNC
    /// the rules call for, then the message, all recorded by one commit before
    /// they are output. A boot RESYNC still held for that session goes first
    /// (§7.6 rule (a)). R-04 (a proposal was due and the RNG test failed) is a
    /// `Status::RngError` beside the message, which went out as DATA.
    ///
    /// # Errors
    /// [`CoreError::UnknownPeer`] for a fingerprint the node does not store;
    /// [`CoreError::Halted`] for a session halted, lost or out of service;
    /// [`CoreError::Pending`]; [`CoreError::BodyEmpty`],
    /// [`CoreError::BodyTooLong`]; [`CoreError::Capped`] at the send cap;
    /// M-10 at LIMIT while the peer must step, and at the counter limit;
    /// [`CoreError::EpochLimit`] at the last epoch (re-pair in person); R-04
    /// when the message could only go out as a proposal and the RNG test
    /// failed; M-08 when a commit fails. In each case the node keeps no copy
    /// of the body (Q-1) and outputs nothing; a promotion this call committed
    /// first, and the `InboxDiscarded` of the peer's other row it removed
    /// with an unmarked body (R7-C11 O-6), are owed: the promotion is shown
    /// by the next call that shows it (`tick`, `send` or `on_carrier`), the
    /// discard by the next call that shows a promotion, installs or deletes
    /// for the peer, and at the latest by the next `tick` (O6L-1). `send`
    /// also fails with P-12, before any store call and with nothing changed,
    /// when that promotion would remove an unmarked body while the owed list
    /// already holds `MAX_SESSIONS` entries (O6L-3). Only the test hook
    /// `Node::hook_fill_owed_discards` (feature `test-hooks`) fills the list
    /// that far today; no public call of a normal build does.
    pub fn send(&mut self, peer: &Fingerprint, body: &[u8]) -> Result<Vec<Output>, CoreError> {
        self.send_app(peer, body, AppKind::User)
    }

    /// Send one mailbox control message to `peer` (internet-slice draft
    /// §1.1, a proposal; AI-written, no human review): `0x02 || content`
    /// through the §9.2 SEND row, as [`Node::send`] sends a user body, and a
    /// message frame for the send cap. The peer's node hands `content` to
    /// its mailbox layer ([`Node::take_controls`]), never as a user message.
    ///
    /// # Errors
    /// As [`Node::send`], except that the exchange gate does not hold it
    /// (no K-09, also after a boot), and with K-10
    /// ([`CoreError::Capability`]) while this node is not configured with
    /// `mailbox_control` or the peer's accepted statement has feature bit 0
    /// clear. `BodyTooLong` when `1 + content.len()` exceeds the body limit
    /// B. Each refusal changes nothing.
    pub fn send_control(
        &mut self,
        peer: &Fingerprint,
        content: &[u8],
    ) -> Result<Vec<Output>, CoreError> {
        self.send_app(peer, content, AppKind::Control)
    }

    /// Send one contacts application message to `peer` (contacts draft
    /// §7.8.1 change, P2S-1): `body` starts with its type, 0x03 or 0x04, and
    /// goes through the §9.2 SEND row as a mailbox control message does
    /// (not held by the exchange gate). The peer's node hands it to its
    /// contacts layer ([`Node::take_contact_messages`]). The caller wipes
    /// `body`.
    ///
    /// # Errors
    /// K-10 ([`CoreError::Capability`]) while this node is not configured
    /// with `contacts`; K-07 when `body` does not start with 0x03 or 0x04;
    /// then as [`Node::send_control`]. Each refusal changes nothing.
    pub fn send_contact(
        &mut self,
        peer: &Fingerprint,
        body: &[u8],
    ) -> Result<Vec<Output>, CoreError> {
        if !self.config.contacts {
            return Err(CoreError::Capability(crate::caps::CapsFailure::K10));
        }
        self.send_app(peer, body, AppKind::Contact)
    }

    fn send_app(
        &mut self,
        peer: &Fingerprint,
        body: &[u8],
        kind: AppKind,
    ) -> Result<Vec<Output>, CoreError> {
        let index = self.send_row_of(peer).ok_or(CoreError::UnknownPeer)?;
        let mut outputs = Outputs::new();
        self.finish_promotion(index)?;
        let session = self
            .rows
            .get_mut(index)
            .and_then(|row| row.session.as_mut())
            .ok_or(CoreError::Halted)?;
        let rng = Self::proposal_rng(self.rng_ok, &mut self.rng);
        let (store, now, audit) = (&mut self.store, self.now_ms, &mut *self.audit);
        let result = match kind {
            AppKind::Control => session.send_control_message::<M, E>(store, body, now, audit, rng),
            AppKind::Contact => session.send_contact_message::<M, E>(store, body, now, audit, rng),
            AppKind::User => session.send_message::<M, E>(store, body, now, audit, rng),
        };
        let released = match result {
            Ok(released) => released,
            Err(error) => {
                // No send halts (N11); a state that could not be put back is
                // halted in RAM, and then listed so.
                let _ = self.mirror(index);
                return Err(error);
            }
        };
        let mut notices = Outputs::new();
        for notice in released.notices {
            self.show(*peer, notice, &mut notices);
        }
        if released.frames.is_empty() {
            // Turn at LIMIT with the RNG test failed (R7-33): nothing was
            // sealed, so the message was not taken.
            return Err(CoreError::Reject(FailureId::R04));
        }
        self.show_promotion(index, *peer, &mut outputs);
        outputs.append(notices);
        self.release(index, *peer, released.frames, &mut outputs);
        Ok(outputs.into_vec())
    }

    /// Monotonic time: the reply limiter of each session, the pacing of the
    /// held boot RESYNCs (Q-3), one per `boot_resync_gap_ms`, and the RESYNCs
    /// each Paired session owes (§7.6; `Session::poll`). A capped session is
    /// asked only when `capped_resync_gap_ms` passed since its last frame, so
    /// its byte-identical retransmission keeps that pace. Never a security
    /// decision. Every `Status::InboxDiscarded` still owed (R7-C11 O-6) is
    /// output, for a peer whose row has gone and on a stopped store too
    /// (O6-R3-1, O6-R3-2).
    pub fn tick(&mut self, monotonic_ms: u64) -> Vec<Output> {
        self.now_ms = monotonic_ms;
        let mut outputs = Outputs::new();
        // R7-C11 (draft §8.6.3 item 6): the removals come before the held
        // boot RESYNCs and before every other tick work of each session.
        self.remove_marked(&mut outputs);
        let gap = self.config.boot_resync_gap_ms;
        if !self.held.is_empty() && gap_passed(monotonic_ms, self.last_release_ms, gap) {
            self.release_next_held(&mut outputs);
            self.last_release_ms = Some(monotonic_ms);
        }
        for index in 0..MAX_SESSIONS {
            self.poll_row(index, &mut outputs);
        }
        // R7-C11 O-6: what no row's promotion showed above; needs no store.
        self.show_owed_discards(None, &mut outputs);
        #[cfg(feature = "pairing")]
        self.mirror_on_link(&mut outputs);
        outputs.into_vec()
    }

    fn poll_row(&mut self, index: usize, outputs: &mut Outputs) {
        if let Some((peer, _)) = self.entry(index) {
            self.show_promotion(index, peer, outputs);
        }
        // A boot RESYNC comes before any other frame of its session.
        if self.held.iter().any(|held| held.index == index) {
            return;
        }
        let Some(row) = self.rows.get_mut(index) else {
            return;
        };
        let last = row.last_frame_ms;
        let Some(session) = row.session.as_mut() else {
            return;
        };
        session.tick(self.now_ms);
        if session.halted() || session.status() != SessionStatus::Paired {
            return;
        }
        let gap = self.config.capped_resync_gap_ms;
        if session.view().capped && !gap_passed(self.now_ms, last, gap) {
            return;
        }
        let peer = session.peer();
        // M-08: a promotion commit that stops the store is shown by this tick
        // (ruling of 2026-11-30). A refusal was shown by the call that
        // accepted the frame, and a store already stopped by the call that
        // stopped it: both stay silent here.
        let running = self.store.poisoned().is_none();
        if self.finish_promotion(index).is_err() {
            if running && self.store.poisoned().is_some() {
                outputs.shown(peer, Status::StoreError);
            }
            return;
        }
        self.show_promotion(index, peer, outputs);
        let Some(session) = self
            .rows
            .get_mut(index)
            .and_then(|row| row.session.as_mut())
        else {
            return;
        };
        // R7-C8: `poll` releases an owed statement or an answer after any
        // RESYNC (draft §7.8.5 "Sending").
        let rng = Self::proposal_rng(self.rng_ok, &mut self.rng);
        let result = session.poll::<M, E>(&mut self.store, self.now_ms, &mut *self.audit, rng);
        self.polled(index, peer, result, outputs);
    }

    /// What one poll of row `index` released or refused.
    fn polled(
        &mut self,
        index: usize,
        peer: Fingerprint,
        result: Result<Released, CoreError>,
        outputs: &mut Outputs,
    ) {
        match result {
            Ok(released) => {
                if let Some(row) = self.rows.get_mut(index) {
                    row.refusal_shown = false;
                }
                for notice in released.notices {
                    self.show(peer, notice, outputs);
                }
                self.release(index, peer, released.frames, outputs);
            }
            // M-08: shown once, by the call that stopped the store. A stopped
            // store refuses every later call with `Store`.
            Err(CoreError::Reject(FailureId::M08)) => {
                outputs.shown(peer, Status::StoreError);
            }
            // M-08 too: the commit was refused with nothing written (1.4a) and
            // the store goes on. Shown once, until a poll succeeds.
            Err(CoreError::Store(_)) if self.store.poisoned().is_none() => {
                if let Some(row) = self.rows.get_mut(index) {
                    if !core::mem::replace(&mut row.refusal_shown, true) {
                        outputs.shown(peer, Status::StoreError);
                    }
                }
            }
            // W-1: a rekey row driven by this poll halted the session (B-03,
            // B-05). Shown and mirrored as a halt by a frame is.
            Err(CoreError::HaltedBy(_)) => self.report_halt(index, peer, outputs),
            Err(_) => {}
        }
    }

    /// A session this frame or this poll halted (§10.3, R7-26): shown, and mirrored into
    /// the table (Q-10).
    fn report_halt(&mut self, index: usize, peer: Fingerprint, outputs: &mut Outputs) {
        if !self.session(index).is_some_and(|session| session.halted()) {
            return;
        }
        self.show_promotion(index, peer, outputs);
        outputs.shown(peer, Status::RePairInPerson);
        if self.mirror(index).is_err() {
            outputs.shown(peer, Status::StoreError);
        }
    }
}

#[cfg(test)]
mod tests {
    use cairn_primitives::PrimError;
    use cairn_store::mem::MemMedium;

    use super::*;

    /// Never asked for bytes: `after_error` does not draw.
    struct NoEntropy;

    impl Entropy for NoEntropy {
        fn fill(&mut self, _out: &mut [u8]) -> Result<(), PrimError> {
            Err(PrimError::Entropy)
        }
    }

    type TestNode = Node<MemMedium, NoEntropy>;

    /// Review S1A-2: the mapping from how far the receipt commit got to the
    /// disposition, every arm. An error before any commit is `Kept`, never
    /// `Accepted` (a rolled-back frame must not make the client delete its
    /// cell) and never `NotCommitted` (nothing was tried); an error after the
    /// commit returned is `Accepted`; one after it was tried is `NotCommitted`.
    #[test]
    fn after_error_maps_every_stage_of_the_receipt_commit() {
        assert_eq!(TestNode::after_error(Reached::Untried), Disposition::Kept);
        assert_eq!(
            TestNode::after_error(Reached::Tried),
            Disposition::NotCommitted
        );
        assert_eq!(TestNode::after_error(Reached::Done), Disposition::Accepted);
    }
}

/// What `send_app` sends: a user message, a mailbox control message or a
/// contacts message (P2S-1).
#[derive(Clone, Copy)]
enum AppKind {
    User,
    Control,
    Contact,
}
