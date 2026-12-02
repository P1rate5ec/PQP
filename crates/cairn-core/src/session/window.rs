//! A frame opened by a resync entry of the window (§7.4 steps 3 to 7 for
//! resync entries; line 605; rulings G1, G9, G11, G12, G13, R7-08).
//!
//! The window's entries come after the message entries in table order and
//! share the four trials. A frame one of them opens is consumed whatever
//! happens next: a drop (M-05, M-06, M-07) commits r raised to the entry's
//! block and nothing else (R7-08 (ii)); a fresh RESYNC commits, in one
//! receipt commit, the position change, r and k and the A test (G13); a
//! reopened kept RESYNC changes nothing and owes at most rule (f), subject
//! to the limiter (line 606, R7-24).

use alloc::vec::Vec;
use cairn_primitives::Entropy;
use cairn_store::{Medium, Store};

use super::receive::{Receipt, Received};
use super::sync::{bit, hit_block};
use super::{place, Session};
use crate::audit::{Audit, AuditEvent};
use crate::error::{CoreError, FailureId};
use crate::frame::{open_counted, source_fits, Entry, Plain, ResyncFields};
use crate::resync::{self, Report, ResyncReceipt, ResyncRule};

impl Session {
    /// `budget` is how many of the four AEAD trials of §7.4 step 4 are left
    /// after the message entries that matched the tag; `message_tried` is how
    /// many message entries of this session were tried before (M-04 count).
    pub(super) fn recv_window<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        frame: &[u8],
        audit: &mut dyn Audit,
        budget: usize,
        message_tried: usize,
        receipt: &mut Receipt,
    ) -> Result<Received, CoreError> {
        let mut tag = [0u8; 4];
        tag.copy_from_slice(frame.get(1..5).ok_or(CoreError::Reject(FailureId::M01))?);
        let mut hits = self.window_hits(tag);
        hits.truncate(budget);
        let mut outcome = Received {
            trials: message_tried,
            ..Received::default()
        };
        if hits.is_empty() {
            if message_tried > 0 {
                // Message entries were tried and none opened: M-04.
                self.count_aead_failure();
            }
            return Ok(outcome);
        }
        // Each entry is built under the `RSK` of the chain whose window held
        // the hit (the current chain or an ahead chain, G12).
        let mut entries: Vec<Entry> = Vec::with_capacity(hits.len());
        for (epoch, hit) in &hits {
            let Some((_, _, rsk)) = self.live_chain(*epoch) else {
                return Err(CoreError::Reject(FailureId::M03));
            };
            entries.push(resync::resync_entry(rsk, hit_block(*hit)));
        }
        let borrowed: Vec<&Entry> = entries.iter().collect();
        let trials = &mut outcome.trials;
        let opened = open_counted(&borrowed, frame, &mut || {
            *trials = trials.saturating_add(1);
            audit.event(AuditEvent::AeadTrial);
        });
        let (index, ty, bytes) = match opened {
            Ok(opened) => opened,
            Err(FailureId::M04) => {
                self.count_aead_failure();
                return Ok(outcome);
            }
            Err(FailureId::M01 | FailureId::M02 | FailureId::M03) => return Ok(outcome),
            Err(other) => return Err(CoreError::Reject(other)),
        };
        let (Some((epoch, hit)), Some(entry)) = (hits.get(index).copied(), entries.get(index))
        else {
            return Err(CoreError::Reject(FailureId::M03));
        };
        let entry_digest = audit.wants_digests().then(|| entry.digest());
        outcome.opened = true;
        // The frame is authentic: from here on the entry is consumed.
        if !receipt.is_legacy() {
            receipt.undo = Some(self.undo_point()?);
        }
        let block = hit_block(hit);
        let at = (epoch, block);
        if let Err(id) = source_fits(entry.is_resync(), ty) {
            return self.drop_resync::<M, E>(store, at, id, receipt, audit, outcome);
        }
        let fields = match Plain::parse(ty, &bytes) {
            Ok(Plain::Resync(fields)) => fields,
            Ok(_) => {
                let id = FailureId::M05;
                return self.drop_resync::<M, E>(store, at, id, receipt, audit, outcome);
            }
            Err(id) => {
                if id == FailureId::M06 {
                    self.count_invalid_plaintext();
                }
                return self.drop_resync::<M, E>(store, at, id, receipt, audit, outcome);
            }
        };
        // R7-08 first, against the chain whose entry opened the frame (G13).
        let Some((b, chain_resync, _)) = self.live_chain(epoch) else {
            return Err(CoreError::Reject(FailureId::M03));
        };
        let accepted = resync::on_resync(&Self::params(), &chain_resync, epoch, b, hit, &fields);
        let (recv_resync, kind) = match accepted {
            Ok(accepted) => accepted,
            Err(id) => {
                return self.drop_resync::<M, E>(store, at, id, receipt, audit, outcome);
            }
        };
        let opened_event = |reopen_of_kept: bool, session: &Session| {
            entry_digest.map(|entry_digest| AuditEvent::Opened {
                session: session.peer,
                dir: session.receive_dir(),
                epoch: fields.epoch,
                counter: block,
                resync: true,
                reopen_of_kept,
                entry_digest,
            })
        };
        let ResyncReceipt::Accepted { jump_to } = kind else {
            // Reopened kept: changes nothing, owes only rule (f) (G13), and
            // the limiter governs that reply (line 606, R7-24).
            if let Some(event) = opened_event(true, self) {
                audit.event(event);
            }
            receipt.undo = None;
            if fields.capped && self.limiter.allow(self.now_ms) {
                outcome.owed = bit(ResyncRule::Reply);
            }
            outcome.accepted = true;
            outcome.promoted = self.promote();
            return Ok(outcome);
        };
        let capped_before = self.capped_now();
        // G13: the §9.2 effect of a frame under that epoch, which may replace
        // the sending chain, and R7-07 item 2, before the position change and
        // the A test.
        let outcome_of_row = self.ratchet_frame::<E>(epoch, &Plain::Resync(fields))?;
        if let Some(cause) = Self::halt_of(outcome_of_row.as_ref()) {
            // No row halts on RX_D; fail closed, as `receive_inner` does.
            self.raise_opened(epoch, block);
            return self.halt_receipt::<M, E>(store, receipt, cause, audit);
        }
        self.advance_recv_epoch(epoch)?;
        if let Some(row) = outcome_of_row {
            self.apply_ratchet::<E>(row, receipt.undo.as_mut())?;
        }
        let owed = self.accept_fresh_resync(&fields, recv_resync, jump_to)?;
        self.count_accepted();
        self.commit_receipt::<M, E>(store, receipt, false, audit)?;
        // After the receipt commit: "heard" (G1), the limiter reset by any
        // other authenticated frame (line 606), the audit event (N6).
        self.sync.heard = true;
        self.limiter.reset();
        if let Some(event) = opened_event(false, self) {
            audit.event(event);
        }
        outcome.owed = self.receipt_rules(owed);
        outcome.cap_released = capped_before && !self.capped_now();
        outcome.accepted = true;
        outcome.promoted = self.promote();
        Ok(outcome)
    }

    /// G13 in place, before the receipt commit: the position change of line
    /// 605, r and k, the A test against the sending epoch, then the rules the
    /// frame triggers: (f) for a flagged frame, (g) and G11, with (g) gated by
    /// R7-C7 item 3. Returns them.
    fn accept_fresh_resync(
        &mut self,
        fields: &ResyncFields,
        recv_resync: crate::resync::RecvResync,
        jump_to: Option<u32>,
    ) -> Result<u8, CoreError> {
        let hot = &mut self.state.hot;
        if let Some(block) = jump_to {
            hot.recv.jump_to(block, &mut hot.skipped)?;
        }
        hot.recv_resync = recv_resync;
        let (sending_epoch, sending_block, _) = hot.send.position();
        let ack = Report {
            ack_epoch: fields.ack_epoch,
            ack_block: fields.ack_block,
        };
        // R7-C7 items 2 and 3: a report of the sending epoch older than the
        // one already acted on (A, read before it is raised) changes nothing,
        // so rule (g) does not act on it. The ruling notes that such a report
        // arises only across receive chains.
        let older = fields.ack_epoch == sending_epoch && fields.ack_block < hot.send_resync.acked;
        let acked = resync::on_peer_ack(&hot.send_resync, ack, sending_epoch);
        place::put_send_resync(&mut hot.send_resync, acked);
        let mut owed = 0u8;
        if fields.capped {
            owed |= bit(ResyncRule::Reply);
        }
        // Rule (g): the peer reports a block at least two behind ours; G11:
        // a report of an older epoch counts as block 0 from block 2 on.
        let reported = if older {
            None
        } else if fields.ack_epoch == sending_epoch {
            Some(u64::from(fields.ack_block))
        } else if fields.ack_epoch < sending_epoch {
            Some(0)
        } else {
            None
        };
        let behind = u64::from(Self::params().behind);
        let block = u64::from(sending_block);
        if let Some(reported) = reported {
            if reported.saturating_add(behind) <= block
                && (self.sync.rule_g_block != Some(sending_block) || self.at_announced())
            {
                owed |= bit(ResyncRule::PeerBehind);
            }
        }
        Ok(owed)
    }

    /// R7-08 (ii): the entry is consumed (r raised to its block, nothing
    /// else), committed, and the frame dropped with `id`. The legacy path
    /// keeps M2's result for M-06 (`Ok`, nothing delivered).
    fn drop_resync<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        (epoch, block): (u32, u32),
        id: FailureId,
        receipt: &mut Receipt,
        audit: &mut dyn Audit,
        outcome: Received,
    ) -> Result<Received, CoreError> {
        self.raise_opened(epoch, block);
        self.commit_receipt::<M, E>(store, receipt, false, audit)?;
        if receipt.is_legacy() && id == FailureId::M06 {
            return Ok(outcome);
        }
        Err(CoreError::Reject(id))
    }
}
