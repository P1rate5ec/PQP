//! Loading a stored session after a boot (§8; G8; R7-22, R7-26): the records
//! through the version-2 decoder, the chain resumed at its lease, and the one
//! boot RESYNC, committed before it is released.

use cairn_primitives::{CheckedEntropy, Entropy};
use cairn_store::{Medium, SessionStatus, Store, StoreError};

use super::{commit, inbox, place, ColdState, Notice, Released, Session, SessionState};
use crate::audit::Audit;
use crate::codec;
use crate::error::{CoreError, FailureId};
use crate::profile::Profile;
use crate::resync::SendResyncRam;
use crate::{Fingerprint, Role};

impl Session {
    /// G8: a chain that sealed anything before the boot resumes at
    /// `(send_lease, 0)` and, if not capped, seals its boot RESYNC there,
    /// committed before it is released; a capped chain without a capped
    /// announcement seals its rule (e) RESYNC instead (G7 item 1), and one
    /// with a capped announcement releases nothing. `CappedAtLoad`,
    /// `HaltedAtLoad` (seals nothing). Refuses an out-of-service index alone
    /// (1.4a). `rng` is never drawn from by an ordinary commit; it gives `E`
    /// a value (Section 8 item 2).
    ///
    /// # Errors
    /// `Store(e)` for a record the store does not hand out (lost, out of
    /// service, unavailable, unreadable); `Reject(S02)` for records that do
    /// not decode or fail the cross-record checks. No session is created and
    /// nothing is written. `Reject(M08)` or `Store(e)` when the commit of the
    /// boot RESYNC fails; nothing is released.
    ///
    /// D-BOOT: this load does not apply the boot gate of draft §7.8.5 "After
    /// a boot" (sends refused after a boot until the peer acknowledges a
    /// statement made after it): it is for the oracle (the conformance
    /// package) and the node's internals. The node loads its sessions through
    /// `load_served`, which applies it (the lead's ruling of 2026-11-30).
    pub fn load<M: Medium, E: Entropy>(
        store: &mut Store<M>,
        index: u8,
        profile: Profile,
        _busy_mesh: bool,
        audit: &mut dyn Audit,
        _rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<(Session, Released), CoreError> {
        Self::load_checked::<M, E>(store, index, profile, audit, false, false, |_| true)
    }

    /// [`Session::load`] for the node: the records must also name `peer` and
    /// hold a ratchet and a Braid state, as every session `establish_full_as`
    /// makes does. Records of the retired epoch-0 path hold neither; they are
    /// refused as contents that do not parse (S-02), before anything is sealed
    /// or written, and stay in the store.
    ///
    /// # Errors
    /// As [`Session::load`]; `Reject(S02)` for records that fail these checks.
    /// Applies the D-BOOT boot gate (draft §7.8.5 "After a boot").
    pub(crate) fn load_served<M: Medium, E: Entropy>(
        store: &mut Store<M>,
        index: u8,
        peer: &Fingerprint,
        profile: Profile,
        mailbox: bool,
        audit: &mut dyn Audit,
    ) -> Result<(Session, Released), CoreError> {
        Self::load_checked::<M, E>(store, index, profile, audit, true, mailbox, |cold| {
            peer_of(cold) == *peer && cold.ratchet.is_some() && cold.braid.is_some()
        })
    }

    fn load_checked<M: Medium, E: Entropy>(
        store: &mut Store<M>,
        index: u8,
        profile: Profile,
        audit: &mut dyn Audit,
        boot_gate: bool,
        mailbox: bool,
        served: impl FnOnce(&ColdState) -> bool,
    ) -> Result<(Session, Released), CoreError> {
        let (hot, cold) = commit::read_records(store, index)?;
        // R7-C11 (draft §8.6.1): a held body's wrapper is split off before
        // the unchanged codec decodes the version-3 bytes behind it. The
        // split reads no configuration; a bad wrapper is S-02.
        let (held, inner) = inbox::split(&hot)?;
        let state = place::boxed(codec::decode_state(inner, &cold)?);
        drop((hot, cold));
        let status = stored_status(store, index, &state);
        if status == SessionStatus::Lost {
            return Err(CoreError::Store(StoreError::Lost));
        }
        if !served(&state.cold) {
            return Err(CoreError::Reject(FailureId::S02));
        }
        let peer = peer_of(&state.cold);
        let mut session = Self::from_state(state, profile, index, status, peer);
        // Before any commit of this load, so the boot RESYNC's commit carries
        // the body (draft §8.6.3 item 3).
        session.put_loaded_body(held);
        session.boot()?;
        // R7-C8: a changed profile is stated as the next generation.
        // Internet-slice draft §1.2: feature bit 0 is one of those fields.
        session.set_mailbox_control(mailbox);
        session.restate_at_load(boot_gate);
        let mut released = Released::default();
        if session.halted() {
            released.notices.push(Notice::HaltedAtLoad);
            return Ok((session, released));
        }
        if session.capped_level() {
            released.notices.push(Notice::CappedAtLoad);
        }
        if session.status != SessionStatus::Pending {
            released.frames = session.boot_resync::<M, E>(store, audit)?;
        }
        Ok((session, released))
    }

    /// G1 RAM at boot: the boot RESYNC due if the chain sealed anything
    /// (G8), "heard" false; the chain resumes at `(send_lease, 0)` (line 589;
    /// decisions.md 2026-11-23, M3 item 1), in RAM until the next commit.
    pub(super) fn boot(&mut self) -> Result<(), CoreError> {
        self.sync = SendResyncRam {
            boot_due: self.boot_due_at_load(),
            ..SendResyncRam::default()
        };
        self.move_to_lease()
    }
}

/// The status the global table lists for `index`; a stored halt is Halted.
pub(super) fn stored_status<M: Medium>(
    store: &Store<M>,
    index: u8,
    state: &SessionState,
) -> SessionStatus {
    if state.hot.counters.halted {
        return SessionStatus::Halted;
    }
    store
        .table()
        .entries
        .get(usize::from(index))
        .copied()
        .flatten()
        .map_or(SessionStatus::Paired, |(_, status)| status)
}

/// The cold record names the peer: the other party's fingerprint.
pub(super) fn peer_of(cold: &ColdState) -> Fingerprint {
    match cold.role {
        Role::I => cold.fp_r,
        Role::R => cold.fp_i,
    }
}
