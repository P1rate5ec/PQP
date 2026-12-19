//! The node's half of receipt-durable delivery (ruling R7-C11, draft
//! `docs/spec-drafts/v0.4/inbox.md` §8.6): releasing held bodies, the
//! removal `tick` makes for every marked body, and the outputs of the new
//! rows, each built over wiped stack (finding HSR-1).

use alloc::vec::Vec;
use cairn_primitives::Entropy;
use cairn_store::{Medium, MAX_SESSIONS};

use super::{InboxId, Node, Outputs, Status};
use crate::error::{CoreError, FailureId};
use crate::session::Session;
use crate::Fingerprint;

/// Push `Output::Received` for the body `session` holds, if any (draft
/// §8.6.3 items 2 and 3), at `at`. The platform's copy of the content is made
/// in a vector of exact size; [`Outputs`] builds the value over wiped stack.
pub(super) fn push_held(outputs: &mut Outputs, at: usize, session: &Session) {
    let Some((id, content)) = session.held_release() else {
        return;
    };
    let mut body = Vec::with_capacity(content.len());
    body.extend_from_slice(content);
    outputs.received_at(at, session.peer(), InboxId(id), body);
}

/// Proof that the owed-discard list had room for one more entry (R7-C11 O-6,
/// review finding O6L-3). Only [`Node::owed_discard_room`] builds one (the
/// field is private to this module), it is neither `Clone` nor `Copy`, and
/// [`Node::owe_discard`] takes it by value: an entry cannot be added without
/// the bound check, and one check adds at most one entry.
#[must_use]
pub(super) struct OwedRoom(());

impl<M: Medium, E: Entropy> Node<M, E> {
    /// R7-C11 O-6 (residuals O6-R3-1, O6-R3-2, finding O6L-3): an
    /// [`OwedRoom`] when the owed-discard list holds fewer than
    /// `MAX_SESSIONS` entries, `None` when it is full. A commit that would
    /// remove an unmarked body takes the token before the store call and is
    /// refused when there is none, so a discard is never dropped unshown.
    pub(super) fn owed_discard_room(&self) -> Option<OwedRoom> {
        (self.owed_discards.len() < MAX_SESSIONS).then_some(OwedRoom(()))
    }

    /// Record that a returned commit removed an unmarked body of `peer`
    /// (R7-C11 O-6), spending the `room` that [`Self::owed_discard_room`]
    /// gave before the store call. Called only after the commit returned.
    /// This is the only call that adds an entry, so the list stays within
    /// `MAX_SESSIONS` as long as no other entry is added while the token is
    /// held. Its two callers add none meanwhile: `promote` holds it across
    /// its own store call only, and the test hook spends each token at once.
    pub(super) fn owe_discard(&mut self, room: OwedRoom, peer: Fingerprint) {
        let OwedRoom(()) = room;
        self.owed_discards.push(peer);
    }

    /// Test hook, compiled only with the feature `test-hooks`; never enabled
    /// by a product crate. Findings O6L-3 and O6L-4: adds owed
    /// `Status::InboxDiscarded` entries for `peer`, one at a time, through
    /// the node's own path ([`Self::owed_discard_room`], then
    /// [`Self::owe_discard`]), until the list has no room, and returns how
    /// many entries the list then holds (`MAX_SESSIONS`). A second call adds
    /// nothing and returns the same number. No public call can fill the
    /// list otherwise.
    #[cfg(feature = "test-hooks")]
    pub fn hook_fill_owed_discards(&mut self, peer: Fingerprint) -> usize {
        while let Some(room) = self.owed_discard_room() {
            self.owe_discard(room, peer);
        }
        self.owed_discards.len()
    }

    /// Output, and forget, every owed `Status::InboxDiscarded` for `peer`, or
    /// for every peer when `None`, in the order owed: each entry once, over
    /// wiped stack. Needs no store, so a stopped store still shows them.
    pub(super) fn show_owed_discards(&mut self, peer: Option<Fingerprint>, outputs: &mut Outputs) {
        self.owed_discards.retain(|owed| {
            if peer.is_some_and(|peer| peer != *owed) {
                return true;
            }
            outputs.shown(*owed, Status::InboxDiscarded);
            false
        });
    }

    /// Draft §8.6.3 item 6: at each `tick`, before any other tick work, a
    /// hot commit of its own for every loaded session holding a marked body,
    /// whatever its state (Pending, Paired, holding a boot RESYNC, halted by
    /// a protocol row, capped). A session halted in RAM makes no commit; its
    /// body waits for the reboot. A removal refused without stopping the
    /// store (H-02) is retried at the next tick and shown once; one that
    /// stops the store is shown as any failed commit (H-03).
    pub(super) fn remove_marked(&mut self, outputs: &mut Outputs) {
        for index in 0..MAX_SESSIONS {
            let Some(row) = self.rows.get_mut(index) else {
                continue;
            };
            let Some(session) = row.session.as_mut() else {
                continue;
            };
            if !session.holds_marked() || session.ram_halted() {
                continue;
            }
            let peer = session.peer();
            let result = session.commit_removal::<M, E>(&mut self.store);
            match result {
                Ok(()) => row.removal_refusal_shown = false,
                Err(CoreError::Reject(FailureId::M08)) => {
                    outputs.shown(peer, Status::StoreError);
                }
                Err(CoreError::Store(_)) if self.store.poisoned().is_none() => {
                    if !core::mem::replace(&mut row.removal_refusal_shown, true) {
                        outputs.shown(peer, Status::StoreError);
                    }
                }
                Err(_) => {}
            }
        }
    }
}
