//! The rows of a [`Node`]: loading them at boot, installing, deleting,
//! promoting and halting sessions (§6.4, §8, §10.3, §13 S-01 to S-04).

use alloc::boxed::Box;
use alloc::vec::Vec;
use cairn_primitives::{CheckedEntropy, Entropy};
use cairn_store::{Medium, SessionStatus, StoreError, MAX_SESSIONS};

use super::{inbox, InstallStatus, Node, Output, Status};
use crate::error::{CoreError, FailureId};
use crate::session::{scrub_stack, CreateAs, CreateHow, FullSeed, Notice, Session};
use crate::{Fingerprint, Role};

/// What the node holds in RAM for one session index.
#[derive(Default)]
pub(super) struct Row {
    /// `None` for an empty row, and for a row that is lost or out of service
    /// at this boot.
    pub(super) session: Option<Session>,
    /// The row's records did not load or were refused at this boot.
    pub(super) lost: bool,
    /// Time of the last frame released for the row, for the pacing of a
    /// capped session; `None` before the first.
    pub(super) last_frame_ms: Option<u64>,
    /// The table commit of this row's promotion succeeded and its status
    /// Paired was not output yet (§6.4).
    pub(super) promotion_owed: bool,
    /// The same, for the RESULT paired to the phone (§6.4 Session status).
    /// PAIR_START drops it, and so does a pairing that runs when it falls due
    /// (M7FR-1; ruling of 2026-11-26, item 1): RESULT names no peer, so the
    /// phone reads it as the answer to the latest ceremony.
    pub(super) result_owed: bool,
    /// A RESYNC commit refused with nothing written was shown (M-08), and no
    /// poll of this row has succeeded since.
    pub(super) refusal_shown: bool,
    /// R7-C11 H-02: the tick's removal was refused with nothing written and
    /// shown, and no removal of this row has succeeded since.
    pub(super) removal_refusal_shown: bool,
}

/// A boot RESYNC, sealed and committed at boot, not yet released (Q-3).
pub(super) struct Held {
    pub(super) index: usize,
    pub(super) peer: Fingerprint,
    pub(super) frame: Vec<u8>,
}

/// The status output for `peer`.
pub(super) fn shown(peer: Fingerprint, status: Status) -> Output {
    Output::Status {
        peer: Some(peer),
        status,
    }
}

/// Push a status output built over wiped stack (finding HSR-1). An
/// `Output::Status` writes 36 of the 64 bytes of an `Output` on a 64-bit host,
/// and moving it into the vector copies the other bytes from the slot it was
/// built in: at boot, what the previous row's load or earlier calls left there,
/// which the caller frees unwiped. [`scrub_stack`] and [`push_built`] are
/// called from one frame, so the value is built in bytes just wiped. Cost: one
/// stack wipe per status output.
pub(super) fn push_shown(outputs: &mut Vec<Output>, peer: Option<Fingerprint>, status: Status) {
    scrub_stack();
    push_built(outputs, peer, status);
}

#[inline(never)]
fn push_built(outputs: &mut Vec<Output>, peer: Option<Fingerprint>, status: Status) {
    outputs.push(Output::Status { peer, status });
}

/// Push an `Output::PairingLink` over wiped stack (HSR-1, the wiring arms).
/// The record is moved in as a `Vec`, and the `Output` is built only inside
/// [`push_link_built`], so the bytes of its slot that the variant does not
/// write come from stack just wiped. Reproduced on x86_64 Linux by
/// `wiring_outputs_keep_no_stale_stack_at_any_offset` (CI of 2026-12-03).
#[cfg(feature = "pairing")]
pub(super) fn push_link(outputs: &mut Vec<Output>, record: Vec<u8>) {
    scrub_stack();
    push_link_built(outputs, record);
}

#[cfg(feature = "pairing")]
#[inline(never)]
fn push_link_built(outputs: &mut Vec<Output>, record: Vec<u8>) {
    outputs.push(Output::PairingLink(record));
}

/// Push an `Output::Controller` over wiped stack (HSR-1), as [`push_link`].
#[cfg(feature = "pairing")]
pub(super) fn push_controller(outputs: &mut Vec<Output>, msg: Vec<u8>) {
    scrub_stack();
    push_controller_built(outputs, msg);
}

#[cfg(feature = "pairing")]
#[inline(never)]
fn push_controller_built(outputs: &mut Vec<Output>, msg: Vec<u8>) {
    outputs.push(Output::Controller(msg));
}

/// Push an `Output::Carrier` over wiped stack (HSR-1), as [`push_link`].
#[cfg(feature = "pairing")]
pub(super) fn push_carrier(outputs: &mut Vec<Output>, peer: Fingerprint, frame: Vec<u8>) {
    scrub_stack();
    push_carrier_built(outputs, peer, frame);
}

#[cfg(feature = "pairing")]
#[inline(never)]
fn push_carrier_built(outputs: &mut Vec<Output>, peer: Fingerprint, frame: Vec<u8>) {
    outputs.push(Output::Carrier { peer, frame });
}

impl<M: Medium, E: Entropy> Node<M, E> {
    /// Load every listed session (§8 boot). A row that does not load stops
    /// alone (R7-22) and nothing of it is written or destroyed.
    pub(super) fn load_rows(&mut self, outputs: &mut Vec<Output>) {
        // R7-C11 (draft §8.6.3 item 3): where each loaded session's outputs
        // begin, so its held body is released before any other output for
        // it, once every commit of this boot returned.
        let mut releases: Vec<(usize, usize)> = Vec::new();
        for index in 0..MAX_SESSIONS {
            let Some((peer, status)) = self.entry(index) else {
                continue;
            };
            let Ok(s) = u8::try_from(index) else {
                continue;
            };
            if status == SessionStatus::Lost {
                self.refuse_row(index, peer, outputs);
                continue;
            }
            let loaded = Session::load_served::<M, E>(
                &mut self.store,
                s,
                &peer,
                self.config.profile,
                self.config.mailbox_control,
                &mut *self.audit,
            );
            match loaded {
                Ok((mut session, released)) => {
                    session.set_caps_resend_gap(self.config.caps_resend_gap_ms);
                    session.set_inbox_budget(self.inbox_budget());
                    releases.push((index, outputs.len()));
                    if let Some(row) = session.take_caps_shown() {
                        push_shown(outputs, Some(peer), Status::Capability(row));
                    }
                    if session.status() == SessionStatus::Pending {
                        push_shown(outputs, Some(peer), Status::Pending);
                    }
                    if let Some(row) = self.rows.get_mut(index) {
                        row.session = Some(session);
                    }
                    for notice in released.notices {
                        match notice {
                            // Q-10: the halt in the hot record is the truth.
                            Notice::HaltedAtLoad => {
                                push_shown(outputs, Some(peer), Status::RePairInPerson);
                                if self.mirror(index).is_err() {
                                    push_shown(outputs, Some(peer), Status::StoreError);
                                }
                            }
                            other => self.show(peer, other, outputs),
                        }
                    }
                    self.held
                        .extend(released.frames.into_iter().map(|frame| Held {
                            index,
                            peer,
                            frame,
                        }));
                }
                // M-08: the boot RESYNC's commit failed. S-04 and read errors
                // (R7-22): out of service for this boot.
                Err(CoreError::Reject(FailureId::M08)) => {
                    push_shown(outputs, Some(peer), Status::StoreError);
                }
                // S-01, S-02: the records do not load or do not parse, name
                // another peer, or hold no ratchet.
                Err(
                    CoreError::Store(StoreError::Lost | StoreError::Parse) | CoreError::Reject(_),
                ) => self.refuse_row(index, peer, outputs),
                Err(_) => push_shown(outputs, Some(peer), Status::StoreError),
            }
        }
        // In reverse, so that each insertion leaves the earlier positions.
        for (index, at) in releases.into_iter().rev() {
            if let Some(session) = self.session(index) {
                inbox::push_held(outputs, at, session);
            }
        }
    }

    fn refuse_row(&mut self, index: usize, peer: Fingerprint, outputs: &mut Vec<Output>) {
        if let Some(row) = self.rows.get_mut(index) {
            row.lost = true;
        }
        push_shown(outputs, Some(peer), Status::SessionLost);
    }

    /// Save a new session from a completed pairing, committed (§8 Session
    /// creation) before this returns, so R's flight 4 may be released after
    /// it (§6.4). R saves it `Pending`: it sends nothing until its first
    /// accepted frame from I promotes it. I saves it `Paired` and its hello
    /// (§7.6 rule (d), a RESYNC announcing block 1) is returned as a
    /// `Carrier` output; the pairing wiring may send it over the pairing link
    /// instead. The session starts at epoch 0 of the §9 ratchet. The secrets
    /// of `seed` are wiped on every path (R10).
    ///
    /// # Errors
    /// [`FailureId::P10`] when the RNG test failed (no key generation);
    /// [`FailureId::P12`] when a session with this peer exists or the contact
    /// limit is reached; a store error (P-15: the store destroys what it wrote
    /// of the session, §8).
    ///
    /// On Ok the outputs may also hold `Status::InboxDiscarded` for the peer:
    /// every discard still owed it by an earlier returned commit, and, for a
    /// replacing pairing, one for each removed row that held a body the
    /// platform had not signalled (R7-C11 O-6, O6L-2).
    pub fn install_session(
        &mut self,
        seed: FullSeed,
        status: InstallStatus,
    ) -> Result<Vec<Output>, CoreError> {
        self.install(seed.into_box(), status, CreateAs::Fresh)
    }

    /// [`Node::install_session`] with the store call a replacing pairing
    /// needs: `Beside` keeps the old row until promotion (R beside a row that
    /// is not Pending), `Replacing` removes the old row and every other row of
    /// the peer in the same commit (I at Done; R replacing a Pending row,
    /// which §6.4 erases when a later pairing reaches Done on R).
    pub(super) fn install(
        &mut self,
        seed: Box<FullSeed>,
        status: InstallStatus,
        how: CreateAs,
    ) -> Result<Vec<Output>, CoreError> {
        // A pairing has just left its secrets in this part of the stack, and
        // the outputs made below have unused bytes of their own (M7R-4).
        scrub_stack();
        self.install_scrubbed(seed, status, how)
    }

    #[inline(never)]
    fn install_scrubbed(
        &mut self,
        seed: Box<FullSeed>,
        status: InstallStatus,
        how: CreateAs,
    ) -> Result<Vec<Output>, CoreError> {
        if !self.rng_ok {
            return Err(CoreError::Reject(FailureId::P10));
        }
        let role = seed.role;
        let peer = match role {
            Role::I => seed.fp_r,
            Role::R => seed.fp_i,
        };
        let listed = self.rows_of(&peer);
        let allowed = match how {
            CreateAs::Fresh => listed.is_empty(),
            CreateAs::Beside => listed.len() == 1 && status == InstallStatus::Pending,
            CreateAs::Replacing(old) => listed.contains(&usize::from(old)),
        };
        if !allowed {
            return Err(CoreError::Reject(FailureId::P12));
        }
        let index = (0..MAX_SESSIONS)
            .find(|index| self.entry(*index).is_none())
            .ok_or(CoreError::Reject(FailureId::P12))?;
        let s = u8::try_from(index).map_err(|_| CoreError::Reject(FailureId::P12))?;
        let (stored, show) = match status {
            InstallStatus::Pending => (SessionStatus::Pending, Status::Pending),
            InstallStatus::Paired => (SessionStatus::Paired, Status::Paired),
        };
        let create = CreateHow {
            index: s,
            peer,
            status: stored,
            how,
        };
        let profile = self.config.profile;
        // R7-C11 O-6 (review finding O6-R-1): the commit removes every row of
        // the peer, not only the one named `old`; each removed row that holds
        // an unmarked body is shown, one status per body, once the commit
        // returned. Noted before the store call, as in `delete_session`. A
        // discard an earlier promotion owes the peer (O6-R2-1) is in the
        // node's owed list, which no removal touches (O6-R3-1).
        let replacing_discards = match how {
            CreateAs::Replacing(_) => listed
                .iter()
                .copied()
                .filter(|index| self.session(*index).is_some_and(Session::holds_unmarked))
                .count(),
            _ => 0,
        };
        let made = Session::establish_full_as(
            &mut self.store,
            create,
            seed,
            profile,
            self.config.mailbox_control,
            &mut self.rng,
        );
        let mut session = match made {
            Ok(mut session) => {
                session.set_caps_resend_gap(self.config.caps_resend_gap_ms);
                session.set_inbox_budget(self.inbox_budget());
                session
            }
            Err(error) => {
                if error == CoreError::Store(StoreError::Entropy) {
                    // The continuous test refused the draw (§6.5).
                    self.rng_ok = false;
                }
                // O6-R2-2: after a poisoned call (the commit may have landed,
                // and a key destruction after it failed) the outcome is not
                // known; the RAM state of every row the commit may have
                // removed goes, with any boot RESYNC held for it, as in
                // `promote` and `delete_session`. Nothing of these rows is
                // shown (O-6 call 3); the next boot takes the store as the
                // truth. A discard owed the peer stays owed (O6-R3-2).
                if matches!(how, CreateAs::Replacing(_)) && self.store.poisoned().is_some() {
                    for old in listed {
                        self.clear_row(old);
                    }
                }
                return Err(error);
            }
        };
        if let CreateAs::Replacing(_) = how {
            // Every older row of the peer went in the commit that listed this
            // one (the store's `create_replacing`).
            for old in listed {
                self.clear_row(old);
            }
        }
        let mut outputs = Vec::new();
        // R7-C11 O-6 (O6-R3-1): a discard owed the peer is shown by the
        // first call that shows a promotion, installs or deletes for it
        // after its commit returned, or by the next `tick` (O6L-1).
        self.show_owed_discards(Some(peer), &mut outputs);
        for _ in 0..replacing_discards {
            // The removed rows' unmarked bodies, shown before the new row's
            // status, over wiped stack as every inbox status is.
            inbox::push_status(&mut outputs, peer, Status::InboxDiscarded);
        }
        push_shown(&mut outputs, Some(peer), show);
        let mut last_frame_ms = None;
        if role == Role::I && stored == SessionStatus::Paired {
            let hello = session.poll_resync::<M, E>(&mut self.store, self.now_ms, &mut *self.audit);
            match hello {
                Ok(released) => {
                    last_frame_ms = Some(self.now_ms);
                    let frames = released.frames.into_iter();
                    outputs.extend(frames.map(|frame| Output::Carrier { peer, frame }));
                }
                // The session is saved; its hello is still due (rule (d) is
                // read from stored state) and `tick` asks again.
                Err(_) => outputs.push(shown(peer, Status::StoreError)),
            }
        }
        if let Some(row) = self.rows.get_mut(index) {
            *row = Row {
                session: Some(session),
                last_frame_ms,
                ..Row::default()
            };
        }
        Ok(outputs)
    }

    /// DELETE_SESSION (§6.1, §8 Session deletion): commit the table without
    /// the session, destroy its hot key slots, then discard its RAM state and
    /// any boot RESYNC held for it. A lost or out-of-service session is
    /// deleted the same way. While a replacement is in progress the peer has
    /// two rows; then only the Pending one is deleted and the working session
    /// stays, and a second call deletes the remaining row (controller's
    /// ruling of 2026-11-22, `stages/00_design/output/decisions.md`).
    ///
    /// On Ok the outputs hold `Status::InboxDiscarded` for the peer when the
    /// deleted row held a body the platform had not signalled, plus one for
    /// each discard an earlier returned commit still owes the peer (a row
    /// holding no body can therefore return one, and an unmarked row two:
    /// O6-R2-1, O6L-2), and nothing otherwise (R7-C11 O-6, ruling of
    /// 2026-11-29, `stages/00_design/output/decisions.md`).
    ///
    /// # Errors
    /// [`FailureId::P14`] when no stored session has this fingerprint, and
    /// nothing changes; a store error otherwise. A commit that did not return
    /// shows nothing.
    pub fn delete_session(&mut self, peer: &Fingerprint) -> Result<Vec<Output>, CoreError> {
        let first = self.row_of(peer).ok_or(CoreError::Reject(FailureId::P14))?;
        let index = self.pending_row_of(peer).unwrap_or(first);
        // R7-C11 O-6: the deletion goes ahead even with an unmarked body; the
        // discard is shown once the commit returns. Note it before the store
        // call; a row that did not load holds nothing.
        let discards_unmarked = self.session(index).is_some_and(Session::holds_unmarked);
        let s = u8::try_from(index).map_err(|_| CoreError::Reject(FailureId::P14))?;
        let result = self.store.delete_session(s, &mut self.rng);
        // After a poisoned call the outcome is not known; the RAM state goes
        // either way, and the next boot takes the store as the truth. A
        // discard owed the peer by an earlier returned commit is not tied to
        // the row and stays owed: the next `tick` shows it (O6-R3-2).
        if result.is_ok() || self.store.poisoned().is_some() {
            self.clear_row(index);
        }
        result.map_err(CoreError::Store)?;
        let mut outputs = Vec::new();
        // O6-R2-1, O6-R3-1: first what an earlier promotion owes the peer,
        // then this row's own body.
        self.show_owed_discards(Some(*peer), &mut outputs);
        if discards_unmarked {
            inbox::push_status(&mut outputs, *peer, Status::InboxDiscarded);
        }
        Ok(outputs)
    }

    /// The RAM state of row `index` and any boot RESYNC held for it, gone.
    /// The node's owed discards are not the row's and stay (O6-R3-1).
    fn clear_row(&mut self, index: usize) {
        if let Some(row) = self.rows.get_mut(index) {
            *row = Row::default();
        }
        self.held.retain(|held| held.index != index);
    }

    /// The table's entry at `index`.
    pub(super) fn entry(&self, index: usize) -> Option<(Fingerprint, SessionStatus)> {
        self.store.table().entries.get(index).copied().flatten()
    }

    /// The session served in row `index`.
    pub(super) fn session(&self, index: usize) -> Option<&Session> {
        self.rows.get(index)?.session.as_ref()
    }

    /// The table rows of `peer`, whatever their status.
    fn rows_of(&self, peer: &Fingerprint) -> Vec<usize> {
        (0..MAX_SESSIONS)
            .filter(|index| self.entry(*index).is_some_and(|(held, _)| held == *peer))
            .collect()
    }

    /// The first table row of `peer`, whatever its status.
    pub(super) fn row_of(&self, peer: &Fingerprint) -> Option<usize> {
        self.rows_of(peer).first().copied()
    }

    /// The Pending row of `peer` when the table lists the peer twice (a
    /// replacement in progress), by the status the node runs it under.
    fn pending_row_of(&self, peer: &Fingerprint) -> Option<usize> {
        let rows = self.rows_of(peer);
        if rows.len() < 2 {
            return None;
        }
        rows.into_iter()
            .find(|index| self.status_at(*index) == Some(SessionStatus::Pending))
    }

    /// The row a send to `peer` uses: while a replacing pairing on R holds an
    /// old row and a Pending one for the peer, the old one (a Pending session
    /// sends nothing, §6.4).
    pub(super) fn send_row_of(&self, peer: &Fingerprint) -> Option<usize> {
        let rows = self.rows_of(peer);
        let served = rows.iter().copied().find(|index| {
            let session = self.session(*index);
            !session.is_some_and(|session| session.status() == SessionStatus::Pending)
        });
        served.or_else(|| rows.first().copied())
    }

    /// The status row `index` runs under: the loaded session's, `Lost` for a
    /// row refused at this boot, or the table's.
    pub(super) fn status_at(&self, index: usize) -> Option<SessionStatus> {
        let (_, stored) = self.entry(index)?;
        let row = self.rows.get(index)?;
        Some(match &row.session {
            Some(session) if session.halted() => SessionStatus::Halted,
            Some(session) => session.status(),
            None if row.lost => SessionStatus::Lost,
            None => stored,
        })
    }

    /// Promotion of the Pending session in row `index` (§7.4 step 7, Q-5).
    /// When another row lists the same peer (a replacing pairing on R, §6.4
    /// "Re-keying in person"), one global commit promotes this row and
    /// removes the other, whose keys are then destroyed. The other row is
    /// removed only when it is not Pending itself: a Pending row never
    /// supersedes another Pending row (S1 review B1; the node no longer
    /// creates two, and this keeps an older one from winning if a table holds
    /// them). On Ok, when the removed row held a body the platform had not
    /// signalled, `Status::InboxDiscarded` for the peer is owed in the node's
    /// list and shown by the next call that shows a promotion, installs or
    /// deletes for the peer, and at the latest by the next `tick` (R7-C11
    /// O-6, review findings O6L-1, O6-R-2,
    /// O6-R2-1, O6-R3-1, O6-R3-2); nothing on an error.
    ///
    /// # Errors
    /// [`FailureId::P12`], before any store call and with nothing changed,
    /// when the removed row holds an unmarked body and the owed list is full,
    /// so no discard goes unshown; a store error otherwise.
    pub(super) fn promote(&mut self, index: usize) -> Result<(), CoreError> {
        let Some((peer, _)) = self.entry(index) else {
            return Ok(());
        };
        let other = self
            .rows_of(&peer)
            .into_iter()
            .find(|at| *at != index)
            .filter(|at| self.status_at(*at) != Some(SessionStatus::Pending));
        let Some(other) = other else {
            return self.commit_row(index, SessionStatus::Paired);
        };
        let keep = u8::try_from(index).map_err(|_| CoreError::Reject(FailureId::P12))?;
        let drop = u8::try_from(other).map_err(|_| CoreError::Reject(FailureId::P12))?;
        // R7-C11 O-6: the commit removes the peer's other row with whatever
        // it held; noted before the store call, as in `delete_session`.
        let discards_unmarked = self.session(other).is_some_and(Session::holds_unmarked);
        // Fail closed: a discard that could not be owed is not made. The room
        // is taken now and spent after the commit (O6L-3); nothing between
        // adds an entry to the owed list.
        let room = match (discards_unmarked, self.owed_discard_room()) {
            (false, _) => None,
            (true, Some(room)) => Some(room),
            (true, None) => return Err(CoreError::Reject(FailureId::P12)),
        };
        let result = self
            .store
            .supersede(keep, drop, SessionStatus::Paired, &mut self.rng);
        if result.is_ok() || self.store.poisoned().is_some() {
            self.clear_row(other);
        }
        result.map_err(CoreError::Store)?;
        if let Some(room) = room {
            // Owed, not pushed: the call that ran this commit may still fail
            // for a reason of its own (`Node::send`), and this row may be
            // removed before it is shown (O6-R3-1).
            self.owe_discard(room, peer);
        }
        Ok(())
    }

    /// Commit the table with row `index` at `status`. Nothing to do when the
    /// row already says so; a lost row is not the node's to change.
    fn commit_row(&mut self, index: usize, status: SessionStatus) -> Result<(), CoreError> {
        let mut table = self.store.table().clone();
        let Some(Some((_, current))) = table.entries.get_mut(index) else {
            return Ok(());
        };
        if *current == status || *current == SessionStatus::Lost {
            return Ok(());
        }
        *current = status;
        self.store
            .commit_table(&table, &mut self.rng)
            .map_err(CoreError::Store)
    }

    /// Q-10: a session that halted is mirrored into the table for listing, in
    /// a commit after the one that halted it. Nothing to do for any other.
    pub(super) fn mirror(&mut self, index: usize) -> Result<(), CoreError> {
        match self.session(index) {
            Some(session) if session.halted() => self.commit_row(index, SessionStatus::Halted),
            _ => Ok(()),
        }
    }

    /// What a session notice shows on the phone (§13, R7-37). `PromoteToPaired`
    /// is the table commit of `carrier.rs`.
    pub(super) fn show(&mut self, peer: Fingerprint, notice: Notice, outputs: &mut Vec<Output>) {
        use crate::session::ShowError as E;
        let status = match notice {
            Notice::CapReleased => Status::CapReleased,
            Notice::CappedAtLoad => Status::WaitingForPeer,
            Notice::HaltedAtLoad => Status::RePairInPerson,
            Notice::ShowError(E::CommitFailed) => Status::StoreError,
            Notice::ShowError(
                E::RatchetRngFailed | E::BraidDueRngFailed | E::BraidSlotRngFailed,
            ) => {
                // §6.5: a refused draw blocks key generation, pairing and
                // every later proposal.
                self.rng_ok = false;
                Status::RngError
            }
            Notice::PromoteToPaired => return,
        };
        push_shown(outputs, Some(peer), status);
    }

    /// The node's one entropy source for a proposal, or `None` after a failed
    /// RNG test (§6.5, R-04).
    pub(super) fn proposal_rng(
        rng_ok: bool,
        rng: &mut CheckedEntropy<E>,
    ) -> Option<&mut CheckedEntropy<E>> {
        rng_ok.then_some(rng)
    }
}
