//! Receiving a frame: specification §7.4 steps 1 to 7 for one session.
//!
//! Nothing is changed before a candidate entry has opened the frame. A frame
//! that is too long, too short, of an unknown type, or whose tag matches no
//! held entry leaves the session exactly as it was (§13 M-01 to M-04).
//!
//! `on_frame` is staged: the receipt commit goes through `commit_and_release`,
//! and on any failure before it succeeded the hot state is put back as it was.
//! The legacy `recv` of `test-hooks` builds runs the same path with M2's
//! commit and M2's results.

use alloc::vec::Vec;
use cairn_primitives::Entropy;
use cairn_store::{Medium, SessionStatus, Store};

use super::commit::Undo;
use super::statement::App;
use super::Session;
use crate::audit::{Audit, AuditEvent};
use crate::caps::APP_TYPE_LEN;
use crate::chain::{EntryRef, ENTRIES_PER_BLOCK};
use crate::error::{CoreError, FailureId, HaltCause};
use crate::frame::{open_counted, Entry, FrameType, Plain, FRAME_OVERHEAD, MAX_CANDIDATES};
use crate::resync;
use crate::{Dir, Role};
use zeroize::Zeroize;

/// A held message entry, named without borrowing it.
#[derive(Clone, Copy)]
enum Held {
    /// In the current receive chain.
    Live(EntryRef),
    /// In the retained chain or an ahead chain, named by its epoch (R7-07).
    Other(u32, EntryRef),
    /// A skipped key (§7.5).
    Skipped { epoch: u32, counter: u32 },
}

/// What one session did with one frame.
#[derive(Default)]
pub(crate) struct Received {
    /// The delivered body, returned only after the commit that records it.
    pub(crate) body: Option<Vec<u8>>,
    /// A held entry of this session opened the frame: it is this session's,
    /// whatever happened next, so no other session is tried.
    pub(crate) opened: bool,
    /// The frame was accepted (§7.4 step 7, or an accepted RESYNC).
    pub(crate) accepted: bool,
    /// The session was Pending and is now Paired in RAM (§7.4 step 7). The
    /// global table is the node's to commit (rebuild plan Q-5).
    pub(crate) promoted: bool,
    /// AEAD-Open calls run for this frame.
    pub(crate) trials: usize,
    /// The §7.6 rules the receipt left owed (`RuleSet` bits): emitted by
    /// `on_frame`, kept for `take_resync` by the legacy path of `test-hooks`.
    pub(super) owed: u8,
    /// The receipt commit ended a capped period (1.5 item 2, `CapReleased`).
    pub(super) cap_released: bool,
    /// R7-C8: an accepted statement showed K-06 (draft §7.8.6).
    pub(crate) k06: bool,
    /// R7-C11: the receipt commit held the body (draft §8.6.3 item 1).
    pub(crate) held: bool,
    /// R7-C11 H-01: a body above the budget, shown the first time.
    pub(crate) not_held_shown: bool,
    /// M5-WIRE: the rekey ACK this CHUNK made this party owe (T4, Late).
    pub(super) rekey_ack: Option<Vec<u8>>,
    /// Internet-slice draft §1.1: the content of an accepted mailbox control
    /// message, returned only after the commit that consumed its entry.
    pub(crate) control: Option<Vec<u8>>,
    /// Contacts draft §7.8.1 change (P2S-1): an accepted contacts message
    /// with its type byte, returned only after the commit that consumed its
    /// entry.
    pub(crate) contact: Option<Vec<u8>>,
}

/// How one receipt commits: M2's commit, or the staged commit of 1.5. A
/// staged receipt holds the state as it was before the frame until its commit
/// succeeded; `None` after that, so a later error (M-05 after the consuming
/// commit, a stored halt) puts nothing back.
pub(super) struct Receipt {
    /// M2's commit and results (`session/legacy.rs`).
    #[cfg(feature = "test-hooks")]
    legacy: bool,
    pub(super) undo: Option<Undo>,
    /// How far this frame's receipt commit got, recorded by the commit itself.
    pub(super) reached: Reached,
}

/// How far a staged receipt commit got. Written by `commit_receipt` as it
/// runs, never inferred afterwards from the outputs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reached {
    /// No receipt commit was tried (M-03, M-04, a refusal before the commit,
    /// a reopened kept entry).
    Untried,
    /// The receipt commit was tried and did not return `Ok`.
    Tried,
    /// The receipt commit returned `Ok`.
    Done,
}

impl Receipt {
    /// The staged receipt of 1.5: the only kind a normal build has.
    pub(super) fn staged() -> Self {
        Self {
            #[cfg(feature = "test-hooks")]
            legacy: false,
            undo: None,
            reached: Reached::Untried,
        }
    }

    #[cfg(feature = "test-hooks")]
    pub(super) fn legacy() -> Self {
        Self {
            legacy: true,
            undo: None,
            reached: Reached::Untried,
        }
    }

    #[cfg(feature = "test-hooks")]
    pub(super) fn is_legacy(&self) -> bool {
        self.legacy
    }

    #[cfg(not(feature = "test-hooks"))]
    pub(super) fn is_legacy(&self) -> bool {
        false
    }
}

/// The content of a user message (§7.8.1): the body after its application
/// type byte.
fn user_content(plain: &Plain) -> Option<&[u8]> {
    match plain {
        Plain::Data { body } | Plain::DataRk { body, .. } => body.get(APP_TYPE_LEN..),
        _ => None,
    }
}

impl Session {
    /// Whether a held entry of this session carries `tag`, of a message or of
    /// the resync window (§7.4 step 3). Changes nothing and runs no AEAD. A
    /// halted or lost session holds none (R7-26 (iv)).
    pub(crate) fn holds_tag(&self, tag: [u8; 4]) -> bool {
        !self.refuses_all()
            && (!self.message_candidates(tag, 1).is_empty() || !self.window_hits(tag).is_empty())
    }

    /// Every tag of a held message entry and of the resync window, in table
    /// order (§7.4 step 3).
    pub(super) fn held_tags(&self) -> Vec<[u8; 4]> {
        let hot = &self.state.hot;
        let mut tags: Vec<[u8; 4]> = hot.recv.held().map(|(_, entry)| entry.tag()).collect();
        for other in &hot.others {
            tags.extend(other.chain.held().map(|(_, entry)| entry.tag()));
        }
        tags.extend(hot.skipped.held().map(|(_, _, entry)| entry.tag()));
        for window in &self.windows {
            tags.extend(window.tags.all().map(|(tag, _)| tag));
        }
        tags
    }

    /// §7.4 steps 1 to 7 for this session with at most `budget` AEAD trials,
    /// the share of the four of step 4 that the sessions before it in the
    /// node's table order left. Emits no `TagLookup`: the caller looked up.
    /// On any error before a staged receipt's commit succeeded, the state is
    /// what it was (1.5).
    pub(super) fn receive_mode<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        frame: &[u8],
        audit: &mut dyn Audit,
        budget: usize,
        receipt: &mut Receipt,
    ) -> Result<Received, CoreError> {
        self.ensure_window();
        let result = self.receive_inner::<M, E>(store, frame, audit, budget, receipt);
        if result.is_err() {
            if let Some(undo) = receipt.undo.take() {
                self.roll_back(undo);
            }
        }
        self.ensure_window();
        result
    }

    fn receive_inner<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        frame: &[u8],
        audit: &mut dyn Audit,
        budget: usize,
        receipt: &mut Receipt,
    ) -> Result<Received, CoreError> {
        if self.refuses_all() {
            return Err(CoreError::Halted);
        }
        // R7-C11 H-05 (draft §8.6.5, IB7, IB8; INB-R-3): a session holding
        // an unmarked body tries no frame, whatever path reached it. No AEAD
        // trial, no entry consumed, no commit, nothing released: the body
        // stays held under its id, and the frame's entry stays held for
        // after the mark. The node skips such a session before this point.
        if self.holds_unmarked() {
            return Ok(Received::default());
        }
        if frame.len() > self.profile.max_frame || frame.len() < FRAME_OVERHEAD {
            return Ok(Received::default());
        }
        let Some(ty) = frame.first().copied().and_then(FrameType::from_code) else {
            return Ok(Received::default());
        };
        let budget = budget.min(MAX_CANDIDATES);
        let Some(Ok(tag)) = frame.get(1..5).map(<[u8; 4]>::try_from) else {
            return Ok(Received::default());
        };
        let mut trials = 0usize;
        let (opened, tried) = {
            let candidates = self.message_candidates(tag, budget);
            let entries: Vec<&Entry> = candidates.iter().map(|candidate| candidate.1).collect();
            // Step 4: one AeadTrial event per AEAD-Open that is run.
            let result = open_counted(&entries, frame, &mut || {
                trials = trials.saturating_add(1);
                audit.event(AuditEvent::AeadTrial);
            });
            match result {
                Ok((index, _, bytes)) => match candidates.get(index) {
                    Some(&(held, entry)) => {
                        let digest = audit.wants_digests().then(|| entry.digest());
                        (Some((held, digest, bytes)), candidates.len())
                    }
                    None => (None, candidates.len()),
                },
                Err(_) => (None, candidates.len()),
            }
        };
        let Some((held, entry_digest, bytes)) = opened else {
            if tried < budget {
                // Resync entries come after message entries in table order and
                // share the four trials (§7.4 step 3, every frame type).
                return self.recv_window::<M, E>(
                    store,
                    frame,
                    audit,
                    budget.saturating_sub(tried),
                    tried,
                    receipt,
                );
            }
            // M-03 (no candidate) or M-04 (none opened): entries kept, nothing
            // stored changes. M-04 is counted for diagnostics (§13 "count").
            if tried > 0 {
                self.count_aead_failure();
            }
            return Ok(Received {
                trials,
                ..Received::default()
            });
        };
        // The frame is authentic: from here on the entry is consumed.
        if !receipt.is_legacy() {
            receipt.undo = Some(self.undo_point()?);
        }
        #[cfg(feature = "test-hooks")]
        if super::hooks::TEST_REFUSE_AFTER_OPEN.swap(false, core::sync::atomic::Ordering::SeqCst) {
            return Err(CoreError::Reject(FailureId::M07));
        }
        let mut outcome = Received {
            opened: true,
            trials,
            ..Received::default()
        };
        // Step 5 (M-05): a RESYNC type under a message entry. The frame was
        // authentic, so the entry is consumed.
        if ty == FrameType::Resync {
            self.erase(held)?;
            self.commit_receipt::<M, E>(store, receipt, false, audit)?;
            return Err(CoreError::Reject(FailureId::M05));
        }
        // M5-WIRE: a full session's CHUNK and ACK go to the C1a rekey as they
        // opened (draft §3: the ACK plaintext is 34 bytes; v0.3's parse of
        // these two types stays the legacy sessions'). The stand-in plaintext
        // is what the ratchet's row reads: RX of a message frame.
        let rekey_frame = self.is_full() && matches!(ty, FrameType::Chunk | FrameType::Ack);
        // Step 6 (M-06).
        let parsed = if rekey_frame {
            Ok(Plain::Chunk { chunk: Vec::new() })
        } else {
            Plain::parse(ty, &bytes)
        };
        let mut plain = match parsed {
            Ok(plain) => plain,
            Err(FailureId::M06) => {
                self.count_invalid_plaintext();
                self.erase(held)?;
                self.commit_receipt::<M, E>(store, receipt, false, audit)?;
                if receipt.is_legacy() {
                    return Ok(outcome);
                }
                return Err(CoreError::Reject(FailureId::M06));
            }
            Err(other) => return Err(CoreError::Reject(other)),
        };
        // R7-C8 (draft §7.8.1, §7.8.6): the application envelope of a full
        // session and the K-rows, still at step 6, before any §9 row. A
        // refused body is dropped like M-06: its entry erased and committed.
        let app = self.app_check(&plain);
        match app {
            App::Refuse(row, counted) => {
                if counted {
                    self.count_invalid_plaintext();
                }
                self.erase(held)?;
                self.commit_receipt::<M, E>(store, receipt, false, audit)?;
                self.after_refused(row);
                return Err(CoreError::Capability(row));
            }
            App::EmptyUser => {
                self.count_invalid_plaintext();
                self.erase(held)?;
                self.commit_receipt::<M, E>(store, receipt, false, audit)?;
                return Err(CoreError::Reject(FailureId::M06));
            }
            App::Legacy
            | App::Empty
            | App::User
            | App::Statement { .. }
            | App::Control
            | App::Contact => {}
        }
        // Step 7. The ratchet's row first (1.7 step 5): it is pure, so a halt
        // changes nothing but the consumed entry and Halted (R7-26 (i)).
        let (epoch, counter) = self.position_of(held);
        let row = self.ratchet_frame::<E>(epoch, &plain)?;
        if let Some(cause) = Self::halt_of(row.as_ref()) {
            self.erase(held)?;
            return self.halt_receipt::<M, E>(store, receipt, cause, audit);
        }
        // M5-WIRE: the rekey's row (draft §7, §8), pure, before anything
        // changes. A rejected CHUNK or ACK is dropped like M-06: its entry
        // erased and committed, nothing else (B-01, C-01 to C-07).
        let rekey_step = if rekey_frame {
            let event = if ty == FrameType::Chunk {
                crate::rekey::Event::Chunk(&bytes)
            } else {
                crate::rekey::Event::Ack(&bytes)
            };
            match self.rekey_event::<E>(event, None) {
                Ok(step) => step,
                Err(refused) => {
                    let id = match refused {
                        crate::rekey::RekeyError::Reject(fail) => super::heal::fail_id(fail),
                        crate::rekey::RekeyError::Halted(_) => FailureId::B01,
                        crate::rekey::RekeyError::Internal => FailureId::M06,
                    };
                    self.count_invalid_plaintext();
                    self.erase(held)?;
                    self.commit_receipt::<M, E>(store, receipt, false, audit)?;
                    return Err(CoreError::Reject(id));
                }
            }
        } else {
            None
        };
        if let Some(cause) = rekey_step
            .as_ref()
            .and_then(|step| super::heal::halt_cause(&step.effects))
        {
            self.erase(held)?;
            if let Some(undo) = receipt.undo.as_mut() {
                undo.save_cold(&self.state.cold)?;
            }
            if let Some(step) = rekey_step {
                drop(self.apply_rekey_step(step));
            }
            return self.halt_receipt::<M, E>(store, receipt, cause, audit);
        }
        let capped_before = self.capped_now();
        // Then the entry where it is held, R7-07 item 2, and the row's
        // effects, which may replace the sending chain (G14).
        self.erase(held)?;
        self.advance_recv_epoch(epoch)?;
        if let Some(row) = row {
            self.apply_ratchet::<E>(row, receipt.undo.as_mut())?;
        }
        if let Some(step) = rekey_step {
            if let Some(undo) = receipt.undo.as_mut() {
                undo.save_cold(&self.state.cold)?;
            }
            for effect in self.apply_rekey_step(step) {
                if let crate::rekey::Effect::SendAck(ack) = effect {
                    outcome.rekey_ack = Some(ack);
                }
            }
        }
        if epoch == self.state.hot.recv.epoch() {
            // G12 (R7-29): k is cleared by a frame of block k or later.
            let block = counter
                .checked_div(u32::from(ENTRIES_PER_BLOCK))
                .unwrap_or(0);
            let hot = &mut self.state.hot;
            hot.recv_resync = resync::on_message_frame(&hot.recv_resync, block);
        }
        self.count_accepted();
        // D-BOOT: whether this boot was owed before the statement.
        let boot_owed = self.boot_owed();
        // A statement's accepted state goes in the receipt commit (§7.8.5 step 5).
        if let App::Statement { judged, .. } = &app {
            self.state.hot.counters.caps = judged.next;
        }
        // R7-C11 (draft §8.6.3 item 1): every decision row has passed; a user
        // content within the budget goes into this receipt commit. A
        // refused or failed commit drops it (`roll_back`).
        let mut held_body = false;
        if matches!(app, App::User) {
            if let Some(content) = user_content(&plain) {
                if self.holds_content_of(content.len()) {
                    self.stage_incoming(epoch, counter, content);
                    held_body = true;
                }
            }
        }
        self.commit_receipt::<M, E>(store, receipt, false, audit)?;
        if let App::Statement { judged, wants_ack } = &app {
            self.after_statement(judged, *wants_ack, boot_owed);
            outcome.k06 = judged.shown == Some(crate::caps::CapsFailure::K06);
        }
        // After the receipt commit: "heard" (G1), the limiter reset by any
        // other authenticated frame (line 606), then what the frame owes.
        self.sync.heard = true;
        self.limiter.reset();
        outcome.owed = self.receipt_rules(0);
        if let Some(entry_digest) = entry_digest {
            audit.event(AuditEvent::Opened {
                session: self.peer,
                dir: self.receive_dir(),
                epoch,
                counter,
                resync: false,
                reopen_of_kept: false,
                entry_digest,
            });
        }
        // 1.5 item 2: only a frame that replaced the sending chain can have
        // released the cap here; the caller checks its last commit too.
        outcome.cap_released = capped_before && !self.capped_now();
        outcome.accepted = true;
        outcome.promoted = self.promote();
        if held_body {
            // Released by the node from the session's held body, with its
            // identifier; nothing is delivered (draft §8.6.3 item 2).
            outcome.held = true;
            return Ok(outcome);
        }
        if matches!(app, App::User) && self.inbox_on() {
            // H-01: above the budget, delivered as in v0.3.
            outcome.not_held_shown = self.note_not_held();
        }
        outcome.body = match app {
            App::Legacy => plain.take_body(),
            // The content of a user message (§7.8.1); a statement, or an
            // empty DATA_RK body, delivers nothing.
            App::User => plain.take_body().map(|mut body| {
                let content = body.get(APP_TYPE_LEN..).unwrap_or_default().to_vec();
                body.zeroize();
                content
            }),
            _ => None,
        };
        // Internet-slice draft §1.1: the content of a control message, for
        // the mailbox layer, after the commit above; never a user body.
        if matches!(app, App::Control) {
            outcome.control = plain.take_body().map(|mut body| {
                let content = body.get(APP_TYPE_LEN..).unwrap_or_default().to_vec();
                body.zeroize();
                content
            });
        }
        // P2S-1: the whole body, type byte included, for the contacts layer.
        if matches!(app, App::Contact) {
            outcome.contact = plain.take_body();
        }
        Ok(outcome)
    }

    /// R7-26 (i): the receipt commit that stores Halted, its entry already
    /// consumed by the caller. The new API reports `HaltedBy`, the legacy path
    /// M2's `Reject` of the row. R-06 has no `FailureId` (R7-12) and reports
    /// `HaltedBy` on both.
    pub(super) fn halt_receipt<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        receipt: &mut Receipt,
        cause: HaltCause,
        audit: &mut dyn Audit,
    ) -> Result<Received, CoreError> {
        self.state.hot.counters.halted = true;
        self.commit_receipt::<M, E>(store, receipt, true, audit)?;
        self.status = SessionStatus::Halted;
        Err(match cause {
            HaltCause::Table(id) if receipt.is_legacy() => CoreError::Reject(id),
            cause => CoreError::HaltedBy(cause),
        })
    }

    /// The receipt commit: M2's for the legacy path, `commit_and_release`
    /// for a staged one (whose undo is dropped once it succeeded). The
    /// skipped-key cap holds in every record it writes.
    pub(super) fn commit_receipt<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        receipt: &mut Receipt,
        halts: bool,
        audit: &mut dyn Audit,
    ) -> Result<(), CoreError> {
        receipt.reached = Reached::Tried;
        self.enforce_skipped_cap();
        #[cfg(feature = "test-hooks")]
        if receipt.is_legacy() {
            return self.legacy_commit::<M, E>(store, None, FailureId::M09);
        }
        let staged = self.stage_hot(Vec::new(), Vec::new(), halts)?;
        self.commit_and_release::<M, E>(store, staged, None, FailureId::M09, audit)?;
        receipt.undo = None;
        receipt.reached = Reached::Done;
        Ok(())
    }

    /// §6.4, §7.4 step 7: a Pending session becomes Paired on the first frame
    /// it accepts, after that frame's commit. `true` when this call promoted.
    pub(super) fn promote(&mut self) -> bool {
        if self.status == SessionStatus::Pending {
            self.status = SessionStatus::Paired;
            return true;
        }
        false
    }

    /// The direction of the frames this party receives.
    pub(super) fn receive_dir(&self) -> Dir {
        match self.role() {
            Role::I => Dir::R2I,
            Role::R => Dir::I2R,
        }
    }

    pub(super) fn count_aead_failure(&mut self) {
        self.diagnostics.aead_failures = self.diagnostics.aead_failures.saturating_add(1);
    }

    pub(super) fn count_invalid_plaintext(&mut self) {
        self.diagnostics.invalid_plaintexts = self.diagnostics.invalid_plaintexts.saturating_add(1);
    }

    /// Held message entries whose tag is `tag`, held and skipped together, in
    /// table order: by epoch, then counter (R7-27); cut at `limit`, at most
    /// the four candidates of §7.4 step 4.
    fn message_candidates(&self, tag: [u8; 4], limit: usize) -> Vec<(Held, &Entry)> {
        let hot = &self.state.hot;
        let live = hot
            .recv
            .held()
            .map(|(reference, entry)| (Held::Live(reference), entry));
        let others = hot.others.iter().flat_map(|other| {
            let epoch = other.chain.epoch();
            other
                .chain
                .held()
                .map(move |(reference, entry)| (Held::Other(epoch, reference), entry))
        });
        let skipped = hot
            .skipped
            .held()
            .map(|(epoch, counter, entry)| (Held::Skipped { epoch, counter }, entry));
        // Tags travel in clear (§7.1); comparing them is not a secret comparison.
        let mut found: Vec<(Held, &Entry)> = live
            .chain(others)
            .chain(skipped)
            .filter(|(_, entry)| entry.tag() == tag)
            .collect();
        found.sort_by_key(|(held, _)| self.position_of(*held));
        found.truncate(limit.min(MAX_CANDIDATES));
        found
    }

    /// Classical epoch and message counter of a held entry.
    fn position_of(&self, held: Held) -> (u32, u32) {
        let recv = &self.state.hot.recv;
        match held {
            Held::Live(reference) => (recv.epoch(), recv.counter_of(reference)),
            Held::Other(epoch, reference) => {
                let chain = self.state.hot.others.iter().map(|other| &other.chain);
                let counter = chain
                    .filter(|chain| chain.epoch() == epoch)
                    .map(|chain| chain.counter_of(reference))
                    .next();
                (epoch, counter.unwrap_or(0))
            }
            Held::Skipped { epoch, counter } => (epoch, counter),
        }
    }

    /// Erase the entry that opened a frame, in the chain that holds it. Runs
    /// after an AEAD success only.
    fn erase(&mut self, held: Held) -> Result<(), CoreError> {
        let hot = &mut self.state.hot;
        match held {
            Held::Live(reference) => hot.recv.take(reference, &mut hot.skipped).map(drop),
            Held::Other(epoch, reference) => {
                let found = hot.others.iter_mut().find(|o| o.chain.epoch() == epoch);
                match found {
                    Some(other) => other.chain.take(reference, &mut hot.skipped).map(drop),
                    None => Err(CoreError::Reject(FailureId::M03)),
                }
            }
            Held::Skipped { epoch, counter } => {
                if hot.skipped.take(epoch, counter) {
                    Ok(())
                } else {
                    Err(CoreError::Reject(FailureId::M03))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review S1A-2 (mutant X19): a fresh staged receipt has reached no
    /// commit. Starting at `Done` would make a refusal before any commit read
    /// as a returned commit, so the node would report `Accepted` for a frame
    /// that was rolled back.
    #[test]
    fn a_fresh_staged_receipt_has_tried_no_commit() {
        let receipt = Receipt::staged();
        assert!(receipt.reached == Reached::Untried);
        assert!(receipt.undo.is_none());
    }
}
